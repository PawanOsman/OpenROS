# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Opt-in local SMS, service-provider observations and eUICC profile control."""
from contextlib import suppress
import hashlib
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

import openros_https as https
import openros_lte as lte
import openros_mbim_sms as sms
import openros_provider as provider
import openros_storage as storage

SMS = "tool/sms"
INBOX = SMS + "/inbox"
SCAN = "interface/lte-scanner"
PPP = "ppp/ppp-scanner"
CELL = lte.CELL
ESIM = "interface/lte/esim"
SMS_FIELDS = "?receive-enabled modem-type port #channel interface allowed-numbers"
SCHEMAS = {
    SMS: ("set refresh send", SMS_FIELDS + " phone message ?accept-charges !sim-bound !status !last-refresh "
          "!inbox-count !filtered !unsupported !last-send !send-status !message-reference"),
    INBOX: ("remove", "!phone !timestamp !~message !index !status !reference !part !parts !interface"),
    SCAN: ("refresh", "!operator !mcc-mnc !access-technology !rssi !state !frame-error-rate !interface !age"),
    PPP: ("refresh", "!operator !code !access-technology !signal-strength !state !interface !age"),
    CELL: ("refresh", lte.SCHEMAS[CELL][1] + " !phy-cell-id !band !psc !earfcn !rsrp !rsrq !sinr !rscp !ec-no !ec-io "
           "!?serving !cell-id !technology !lac !tac !arfcn !nrarfcn !uarfcn"),
    ESIM: ("refresh set activate deactivate remove provision", "!interface nickname !profile-name !spn !iccid !eid "
           "!?active !profile-class !?editable !status !board !serial-number !last-refresh "
           "activation-code expected-eid ?accept-charges"),
}
HINTS = {
    SMS: "Select MBIM mode and a dedicated interface in LTE Settings. Set the same interface here to bind its SIM. "
         "Use international numbers separated by commas. This list filters both directions. An empty list allows "
         "all incoming senders and no sending. Receive polls the modem once per minute and can mark SMS as read. "
         "Send requires explicit charge consent for one home-network message. Incoming messages never run commands.",
    INBOX: "Refresh from SMS Settings. Remove deletes the selected SMS from modem storage after checking its identity. "
           "Parts of a long message are displayed separately. Disabling reception clears the local view only.",
    SCAN: "Refresh queries visible carrier networks on the selected idle MBIM modem. The modem may take several "
          "minutes. This does not register, connect or change the preferred carrier.",
    PPP: "Refresh queries carriers on the idle MBIM modem selected in LTE Settings. Signal strength is the "
         "modem RSSI index. This shares its sample with LTE Scanner and does not dial a PPP connection.",
    CELL: "Refresh reads the selected modem's signal and supported serving and neighboring cell measurements. "
          "RSSI is a 0–31 index for MBIM signal state. Other measurements retain their reported units.",
    ESIM: "Refresh lists the current slot's EID and profiles on an idle local MBIM eUICC. Stop SMS and data "
          "before changes. Provision requires the expected EID, a carrier activation code and explicit consent. "
          "Only a disabled local profile can be deleted. Peer profiles are display-only.",
}
SINGLE = {SMS}
SEND_FIELDS = {"phone", "message", "accept-charges"}
SECRET_FIELDS = {SMS: {"message"}, ESIM: {"activation-code"}}
CACHE = Path("/run/openros-sms-inbox.json")
LAST = Path("/run/openros-sms-send.json")
CELLS = Path("/run/openros-cell-sample.json")
PROVIDERS = Path("/run/openros-carrier-list.json")
PROFILES = Path("/run/openros-esim-profiles.json")
DEFAULTS = {SMS: {"receive-enabled": False, "modem-type": "mbim", "port": "", "channel": 0,
                  "interface": "", "allowed-numbers": "", "sim-digest": ""}}


def _numbers(c):
    value = c["allowed-numbers"]
    nums = [s.strip() for s in value.split(",")] if value else []
    if len(nums) > 32 or len(set(nums)) != len(nums) or not all(sms.PHONE.fullmatch(n) for n in nums):
        raise ValueError("Choose up to 32 distinct international phone numbers, e.g. +12025550123")
    return set(nums)


def _validate(t):
    c = t[SMS][0]
    if c["modem-type"] != "mbim" or c["channel"] != 0:
        raise ValueError("Choose MBIM and control channel zero")
    if c["port"] and not re.fullmatch("cdc-wdm[0-9]{1,4}", c["port"]):
        raise ValueError("Select the modem's cdc-wdm port or leave it blank")
    if c["interface"]:
        if not lte.DEVICE.fullmatch(c["interface"]) or not re.fullmatch("[0-9a-f]{64}", c["sim-digest"]):
            raise ValueError("A selected SMS interface requires a bound SIM")
    elif c["receive-enabled"] or c["sim-digest"] or c["port"]:
        raise ValueError("Select and bind the SMS interface first")
    _numbers(c)


DB = provider.Database("sms", {SMS: ("set", SMS_FIELDS + " sim-digest")}, DEFAULTS, SINGLE,
                       _validate, secrets_map={SMS: {"sim-digest"}})
validate_settings = DB.validate_settings


def _id(*parts):
    return "*" + hashlib.sha256(json.dumps(parts).encode()).hexdigest()[:12].upper()


def _save(path, data):
    storage._write(path, json.dumps(data, separators=(",", ":")).encode())


def _load(path):
    try:
        return json.loads(storage._read(path, 4 << 20))
    except FileNotFoundError:
        return {}


def _selected():
    settings = lte.DB.load()[lte.SETTINGS][0]
    device = lte._devices().get(settings["interface"])
    return device if settings["mode"] == "mbim" else None


def _device(c=None):
    device = _selected()
    if not device:
        raise ValueError("Select a dedicated MBIM interface in LTE Settings first")
    if c is not None and (device["name"] != c["interface"] or c["port"] not in ("", Path(device["control"]).name)):
        raise ValueError("SMS interface and port must match the selected MBIM modem")
    return device


def _unchanged(device):
    if (_selected() or {}).get("token") != device["token"]:
        raise ValueError("Selected cellular device changed during the operation")


def _bound(modem, c):
    if modem.sim() != c["sim-digest"]:
        raise ValueError("SIM changed. Disable reception and explicitly select the interface again")


def _view(c):
    selected = _selected() or {}
    if not c["receive-enabled"]:
        return {"status": "disabled"}
    if c["interface"] != selected.get("name"):
        return {"status": "selected modem unavailable"}
    cache = _load(CACHE)
    if cache.get("token") != selected["token"] or cache.get("config") != _id(c):
        return {"status": "waiting for refresh"}
    return cache


def _settings(c):
    sample = _view(c)
    row = {**DB.public(SMS, c), "sim-bound": bool(c["sim-digest"]), "status": sample["status"],
           "inbox-count": len(sample.get("messages", []))}
    row.update({k: sample[k] for k in ("last-refresh", "filtered", "unsupported") if k in sample})
    sent = _load(LAST)
    if c["sim-digest"] and sent.get("sim") == c["sim-digest"]:
        row.update({k: sent[k] for k in ("last-send", "send-status", "message-reference") if k in sent})
    return row


def _set(attrs):
    if not attrs or attrs.keys() - (DEFAULTS[SMS].keys() - {"sim-digest"}):
        raise ValueError("Specify SMS settings. Use Send for a message")
    c = DB.load()[SMS][0]
    if attrs.get("interface") == "none":
        attrs.update({"interface": "", "sim-digest": "", "port": "", "receive-enabled": False})
    merged = {**c, **attrs}
    _numbers(merged)
    if "interface" in attrs and attrs["interface"]:
        if c["receive-enabled"]:
            raise ValueError("Disable SMS reception before binding a SIM")
        device = _device(merged)
        with sms.channel(device) as modem:
            attrs["sim-digest"] = modem.sim()
        _unchanged(device)
    elif merged["receive-enabled"] and (not c["receive-enabled"] or "port" in attrs):
        device = _device(merged)
        with sms.channel(device) as modem:
            _bound(modem, merged)
    DB.change(SMS, "set", attrs)
    CACHE.unlink(missing_ok=True)
    boot()
    return _settings(DB.load()[SMS][0])


def _capture(device, c, modem):
    _bound(modem, c)
    rows = []
    allowed, rejected, skipped = _numbers(c), 0, 0
    for slot, state, pdu in modem.messages():
        try:
            info = sms.deliver(pdu)
        except (ValueError, OverflowError):
            skipped += 1
            continue
        if allowed and info["phone"] not in allowed:
            rejected += 1
            continue
        ref = _id(c["sim-digest"], device["token"], slot, hashlib.sha256(pdu).hexdigest())
        rows.append({".id": ref, **info, "index": slot, "status": "unread" if not state else "read",
                     "interface": device["name"]})
    _unchanged(device)
    return {"token": device["token"], "config": _id(c), "last-refresh": int(time.time()), "status": "ready",
            "messages": rows, "filtered": rejected, "unsupported": skipped}


def _receive(c, remove=None):
    if not c["receive-enabled"]:
        raise ValueError("Enable SMS reception first")
    device = _device(c)
    previous = _view(c)
    if remove is not None and not any(r[".id"] == remove for r in previous.get("messages", [])):
        raise ValueError("Select an existing inbox entry")
    try:
        with sms.channel(device) as modem:
            sample = _capture(device, c, modem)
            if remove is not None:
                match = [r for r in sample["messages"] if r[".id"] == remove]
                if len(match) != 1:
                    raise ValueError("The selected SMS changed. Refresh the inbox")
                _bound(modem, c)
                modem.delete(match[0]["index"])
                sample = _capture(device, c, modem)
                if any(r[".id"] == remove for r in sample["messages"]):
                    raise ValueError("Deletion could not be confirmed. Refresh the inbox")
        _save(CACHE, sample)
    except (ValueError, OSError):
        _save(CACHE, {"token": device["token"], "config": _id(c), "status": "refresh required"})
        raise
    if remove is not None:
        return {".id": remove, "removed": True}
    return _settings(c)


def _send(c, attrs):
    if set(attrs) != SEND_FIELDS or attrs["accept-charges"] is not True:
        raise ValueError("Specify phone, message and accept-charges=yes")
    if attrs["phone"] not in _numbers(c):
        raise ValueError("Choose one permitted international recipient")
    pdu = sms.submit(attrs["phone"], attrs["message"])
    device = _device(c)
    if time.monotonic() - _load(LAST).get("attempt", -61) < 60:
        raise ValueError("Wait at least one minute between SMS submissions")
    with sms.channel(device) as modem:
        _bound(modem, c)
        modem.registration()
        _unchanged(device)
        # Never automatically retry an uncertain submission or retain the
        # message text, recipient, or complete SIM number.
        stamp = {"sim": c["sim-digest"], "attempt": time.monotonic(), "last-send": int(time.time()),
                 "send-status": "unconfirmed"}
        _save(LAST, stamp)
        try:
            reference = modem.send(pdu)
        except (ValueError, OSError):
            raise ValueError("SMS submission unconfirmed. Check carrier records before sending again") from None
        stamp.update({"message-reference": reference, "send-status": "accepted by modem"})
        _save(LAST, stamp)
    return {".id": "*1", "message-reference": reference, "send-status": stamp["send-status"]}


def boot():
    if DB.load()[SMS][0]["receive-enabled"]:
        provider.worker(__file__, "sms-poll")


def _worker():
    while True:
        try:
            with provider.locked("lte-session", wait=False):
                c = DB.load()[SMS][0]
                if not c["receive-enabled"]:
                    return
                _receive(c)
        except (ValueError, OSError):
            pass
        time.sleep(60)


# TS 36.101 table 5.7.3-1. Each group contains adjacent lower bounds
# followed by the first excluded channel. Leave unassigned gaps blank.
_EARFCN = ((1, (0, 600, 1200, 1950, 2400, 2650, 2750, 3450, 3800, 4150, 4750, 4950)),
           (12, (5010, 5180, 5280, 5380)), (17, (5730, 5850, 6000, 6150, 6450, 6600, 7400)),
           (23, (7500, 7700, 8040, 8690, 9040, 9210, 9660, 9770, 9870, 9920, 10360)),
           (33, (36000, 36200, 36350, 36950, 37550, 37750, 38250, 38650, 39650, 41590, 43590,
                 45590, 46590, 46790, 54540, 55240, 56740, 58240, 59090, 59140, 60140, 60255, 60305)),
           (65, (65536, 66436, 67336, 67536, 67836, 68336, 68586, 68936, 68986, 69036, 69466, 70316, 70366)),
           (85, (70366, 70546)), (87, (70546, 70596, 70646)), (103, (70646, 70656)))


def _band(channel):
    for first, starts in _EARFCN:
        for i, low in enumerate(starts[:-1]):
            if low <= channel < starts[i+1]:
                return "B" + str(first+i)
    return ""


def _cell_records(text):
    labels = {"physical cell id": "phy-cell-id", "primary scrambling code": "psc", "cell id": "cell-id",
              "nci": "cell-id", "provider id": "operator-code", "rx level": "rssi",
              "ec/no": "ec-no", "ecno": "ec-no", "ec/io": "ec-io", "ecio": "ec-io"}
    simple = {"earfcn", "rsrp", "rsrq", "sinr", "rscp", "lac", "tac", "arfcn", "nrarfcn", "uarfcn"}
    records, row, family = [], None, ""
    for line in text.splitlines():
        key, sep, val = line.strip().partition(":")
        key, val = key.lower(), val.strip()
        if not sep:
            continue
        if key == "cdma cells":
            row, family = None, ""
            continue
        group = re.fullmatch(r"(?:(neighboring|serving) (gsm|umts|tdscdma|lte|nr) cells|"
                             r"(gsm|umts|tdscdma|lte|nr) serving cell)", key)
        if group:
            family = (group[2] or group[3]).upper()
            row = None
            if not group[3] or val:
                continue
            key = "serving cell [0]"
        numbered = re.fullmatch(r"(serving|neighboring) cell \[[0-9]+\]", key)
        if numbered and family:
            row = {"technology": family, "serving": numbered[1] == "serving"}
            records.append(row)
            continue
        if row is None:
            continue
        if key == "provider id":
            if re.fullmatch("[0-9]{5,6}", val):
                row["operator-code"] = val
        elif (key in labels or key in simple) and re.fullmatch(r"-?[0-9]{1,20}(?:\.\d{1,3})?(?: dBm?)?", val):
            name = labels.get(key, key)
            row[name] = val if " " in val or "." in val or name == "cell-id" else int(val)
            if name == "earfcn" and val.isdecimal():
                row["band"] = _band(int(val))
    return [r for r in records if len(r) > 2][:256]


def _cells(device):
    state = lte._load(lte.ACTIVE)
    if state and (state.get("phase") != "configured" or device["token"] != state["token"]):
        raise ValueError("Finish configuring or disconnect the cellular session first")
    try:
        sample = lte._sample(device, state, details=True)
        records = []
        # Base Stations Info is optional. Keep the serving signal on modems
        # exposing only the standard Basic Connect measurements.
        with suppress(ValueError):
            records = _cell_records(lte._mbim(device, state, "--ms-query-base-stations-info"))
    finally:
        if not state.get("owned") and state.get("trid"):
            lte._mbim(device, state, "--noop", close=True)
    _unchanged(device)
    serving = {k: sample[k] for k in ("registration-status", "current-operator", "data-class", "operator-code",
                                     "highest-data-class", "frame-error-rate", "rssi", "roaming")}
    if not any(r["serving"] for r in records):
        records.insert(0, {"serving": True, "technology": sample["highest-data-class"]})
    rows = []
    for n, cell in enumerate(records):
        ref = _id(device["token"], "cell", n, cell.get("cell-id"), cell.get("phy-cell-id"), cell.get("technology"))
        rows.append({".id": ref, "interface": device["name"], **(serving if cell["serving"] else {}), **cell})
    _save(CELLS, {"token": device["token"], "time": time.monotonic(), "rows": rows})
    return {"interface": device["name"], "cells": len(rows), "measurements": "extended" if records[0].get(
        "cell-id") is not None or len(records) > 1 else "basic"}


def _operators(device):
    if lte.ACTIVE.exists():
        raise ValueError("Disconnect the active session before requesting visible providers")
    lte._unused(device["name"])
    text = lte._mbim(device, {}, "--query-visible-providers", close=True)
    _unchanged(device)
    rows = []
    chunks = re.split(r"(?m)^[ \t]*Provider \[[0-9]+\]:[ \t]*\r?$", text)
    if len(chunks) > 257 or (len(chunks) == 1 and "No visible providers given" not in text):
        raise ValueError("Modem returned an unrecognized provider list")
    for n, block in enumerate(chunks[1:]):
        plmn = lte._field(block, "Provider ID")
        if not re.fullmatch("[0-9]{5,6}", plmn):
            continue
        technology = lte._field(block, "Cellular class")
        row = {".id": _id(device["token"], "provider", n, plmn, technology),
               "operator": lte._field(block, "Provider name"), "mcc-mnc": plmn, "interface": device["name"],
               "access-technology": technology, "state": lte._field(block, "State")}
        for key, label, high in (("rssi", "RSSI", 31), ("frame-error-rate", "Error rate", 7)):
            value = lte._field(block, label)
            if value.isdecimal() and int(value) <= high:
                row[key] = int(value)
        rows.append(row)
    if len(chunks) > 1 and not rows:
        raise ValueError("No usable cellular operator identifiers in response")
    _save(PROVIDERS, {"token": device["token"], "time": time.monotonic(), "rows": rows})
    return {"interface": device["name"], "operators": len(rows)}


def _observations(path):
    device = _selected()
    data = _load(CELLS if path == CELL else PROVIDERS)
    if not device or data.get("token") != device["token"]:
        return []
    age = max(0, int(time.monotonic() - data["time"]))
    if path == CELL and lte._load(lte.SNAPSHOT).get("time", 0) > data["time"]:
        return []
    return [{**row, "age": age} for row in data["rows"]]


def serving(device):
    data = _load(CELLS)
    if data.get("token") != device["token"] or lte._load(lte.SNAPSHOT).get("time", 0) > data["time"]:
        return {}
    cells = [r for r in data.get("rows", []) if r.get("serving")]
    row = next((r for r in cells if r.get("technology") == "LTE"), cells[0] if cells else {})
    nr = next((r for r in cells if r.get("technology") == "NR"), {})
    fields = {"cell-id": "current-cell-id", "band": "primary-band"}
    summary = {fields.get(k, k): v for k,v in row.items()
               if k in ("cell-id", "band", "lac", "phy-cell-id", "earfcn", "rsrp", "rsrq", "sinr", "rscp",
                        "ec-no", "ec-io")}
    summary.update({"nr-" + key: nr[key] for key in ("rsrp", "rsrq", "sinr") if key in nr})
    if row.get("technology") == "LTE" and str(row.get("cell-id", "")).isdecimal():
        identity = int(row["cell-id"])
        if identity < 2**28:
            summary.update({"enb-id": identity >> 8, "sector-id": identity & 255})
    return summary


LPAC = "/usr/local/libexec/openros-lpac/lpac"
PROFILE_AGE = 300


def _lpac(device, *args, activation=None):
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8",
           "LPAC_APDU": "mbim", "LPAC_APDU_MBIM_DEVICE": device["control"], "LPAC_HTTP": "curl"}
    code = b""
    if activation is not None:
        # Only a plain per-profile SM-DP+ matching ID with an HTTPS DNS name.
        # No URLs, redirects, alternate ports or default profile downloads.
        match = re.fullmatch(r"LPA:1\$([A-Za-z0-9.-]{1,253})\$([A-Za-z0-9._~-]{1,256})", activation)
        if not match:
            raise ValueError("Use an LPA:1 carrier code with an SM-DP+ domain and matching ID")
        host, _ = https.endpoint("https://" + match[1] + "/")
        if not re.fullmatch("[a-z]{2,63}", host.split(".")[-1]):
            raise ValueError("Use a public DNS domain for the carrier")
        addresses = [https.public_address(r[4][0]) for r in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)]
        if not addresses:
            raise ValueError("Carrier server could not be resolved")
        addr = next((v for v in addresses if ":" not in v), "[" + addresses[0] + "]")
        env.update(OPENROS_SMDP_BASE="https://" + host + "/", OPENROS_SMDP_PIN=host + ":443:" + addr)
        code = ("LPA:1$" + host + "$" + match[2]).encode("ascii")
    _unchanged(device)
    try:
        proc = subprocess.run([LPAC, *args], input=code, env=env, timeout=150 if activation else 35,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("The eSIM profile agent is unavailable or timed out") from None
    _unchanged(device)
    if proc.returncode or len(proc.stdout) > 4 << 20:
        raise ValueError("eSIM request failed. Check the slot, carrier and modem support")
    try:
        # Profile downloads also produce separate JSON progress events.
        replies = [json.loads(s) for s in proc.stdout.splitlines() if s.strip()]
        result = next(r["payload"] for r in reversed(replies) if r.get("type") == "lpa")
        if result["code"] == 0:
            return result.get("data")
    except (KeyError, AttributeError, IndexError, StopIteration, TypeError, ValueError, RecursionError):
        pass
    raise ValueError("eSIM profile agent did not confirm the operation")


def _eid(device):
    data = _lpac(device, "chip", "info")
    if not isinstance(data, dict) or not re.fullmatch(r"[0-9]{32}", str(data.get("eidValue", ""))):
        raise ValueError("No eUICC identity reported for the selected slot")
    return str(data["eidValue"])


def _profile_text(data, key):
    value = data.get(key) or ""
    if not isinstance(value, str) or len(value) > 255 or value and not value.isprintable():
        raise ValueError("Invalid eSIM profile metadata")
    return value


def _profiles(device, expected=""):
    eid = _eid(device)
    if expected and eid != expected:
        raise ValueError("eSIM card changed. Refresh the profile list")
    data = _lpac(device, "profile", "list")
    if not isinstance(data, list) or len(data) > 128 or _eid(device) != eid:
        raise ValueError("Unexpected eSIM identity or profile count")
    rows, seen = [], set()
    for item in data:
        if not isinstance(item, dict):
            raise ValueError("Invalid eSIM profile response")
        iccid = _profile_text(item, "iccid")
        if (not re.fullmatch("[0-9]{18,22}", iccid) or iccid in seen
                or item.get("profileState") not in ("enabled", "disabled")):
            raise ValueError("Duplicate or invalid eSIM profile identity")
        seen.add(iccid)
        rows.append({".id": _id("local", device["token"], eid, iccid), "iccid": iccid, "eid": eid,
                     "interface": device["name"], "active": item["profileState"] == "enabled",
                     "status": item["profileState"], "nickname": _profile_text(item, "profileNickname"),
                     "profile-name": _profile_text(item, "profileName"), "spn": _profile_text(item, "serviceProviderName"),
                     "profile-class": _profile_text(item, "profileClass")})
    return {"eid": eid, "rows": rows, "token": device["token"], "last-refresh": int(time.time()),
            "time": time.monotonic()}


def _esim_read():
    import openros_board_peer as board
    # Retain previous read-only board inventory without permitting any
    # remote write or mixing a remote selector with a local eUICC record.
    rows = [{**row, "editable": False, "status": "RouterBOARD peer"} for row in board.read(ESIM)]
    selected = _selected()
    saved = _load(PROFILES)
    if not selected or selected["token"] != saved.get("token"):
        return rows
    editable = (not lte.ACTIVE.exists() and not DB.load()[SMS][0]["receive-enabled"]
                and 0 <= time.monotonic()-saved["time"] <= PROFILE_AGE)
    ids = {r[".id"] for r in rows}
    for row in saved["rows"]:
        if row[".id"] in ids:
            raise ValueError("Ambiguous profile. Remove the conflicting board inventory")
        rows.append({**row, "last-refresh": saved["last-refresh"], "editable": editable})
    if not saved["rows"]:
        rows.append({".id": _id("empty", selected["token"], saved["eid"]), "interface": selected["name"],
                     "eid": saved["eid"], "editable": False, "status": "no profiles",
                     "last-refresh": saved["last-refresh"]})
    return rows


def _esim(verb, attrs):
    device = _device()
    if lte.ACTIVE.exists() or DB.load()[SMS][0]["receive-enabled"]:
        raise ValueError("Disconnect cellular data and disable SMS reception before accessing the eUICC")
    lte._unused(device["name"])
    if verb == "refresh" and not attrs:
        data = _profiles(device)
        _save(PROFILES, data)
        return {"eid": data["eid"], "profile-count": len(data["rows"]), "last-refresh": data["last-refresh"]}
    previous = _load(PROFILES)
    if previous.get("token") != device["token"] or not 0 <= time.monotonic() - previous["time"] <= PROFILE_AGE:
        raise ValueError("Refresh local profiles and review the selected eUICC within five minutes")
    eid = previous["eid"]
    args, activation = (), None
    if verb == "provision":
        if (set(attrs) != {"expected-eid", "activation-code", "accept-charges"} or attrs["expected-eid"] != eid
                or attrs["accept-charges"] is not True or not attrs["activation-code"]):
            raise ValueError("Confirm expected-eid, provide the activation code and specify accept-charges=yes")
        args = ("download", "-a", "-")
        activation = attrs["activation-code"]
    else:
        ref = attrs.pop(".id", "")
        matches = [r for r in previous["rows"] if r[".id"] == ref]
        if len(matches) != 1:
            raise ValueError("Choose a local eSIM profile")
        profile = matches[0]
        iccid = profile["iccid"]
        if verb == "set" and set(attrs) == {"nickname"}:
            name = attrs["nickname"]
            if not name or name.startswith("-") or not name.isprintable() or len(name.encode()) > 64:
                raise ValueError("Use a printable nickname of 1 to 64 bytes")
            args = ("nickname", iccid, name)
        elif not attrs and verb == "activate" and not profile["active"]:
            args = ("enable", iccid)
        elif not attrs and verb == "deactivate" and profile["active"]:
            args = ("disable", iccid)
        elif not attrs and verb == "remove" and not profile["active"]:
            args = ("delete", iccid)
        else:
            raise ValueError("Activate a disabled profile or deactivate an active one. Only disabled profiles may be deleted")
    current = _profiles(device, eid)
    if current["rows"] != previous["rows"]:
        raise ValueError("eSIM profiles changed. Refresh before applying changes")
    for path in (PROFILES, PROVIDERS, CELLS, lte.SNAPSHOT, CACHE):
        path.unlink(missing_ok=True)
    _lpac(device, "profile", *args, activation=activation)
    try:
        after = _profiles(device, eid)
    except (OSError, ValueError):
        raise ValueError("The eSIM operation was submitted. Refresh the card before retrying") from None
    _save(PROFILES, after)
    if verb == "provision":
        existing = {r["iccid"] for r in previous["rows"]}
        fresh = [r for r in after["rows"] if r["iccid"] not in existing]
        if len(fresh) == 1:
            return fresh[0]
    else:
        updated = next((r for r in after["rows"] if r[".id"] == ref), None)
        if verb == "remove" and updated is None:
            return {".id": ref, "removed": True}
        if updated and (verb == "set" and updated["nickname"] == attrs["nickname"]
                        or verb in ("activate", "deactivate") and updated["active"] == (verb == "activate")):
            return updated
    raise ValueError("The requested change could not be confirmed. Review the refreshed profiles")


def read(path):
    if path in (SMS, INBOX):
        c = DB.load()[SMS][0]
        if path == SMS:
            return [_settings(c)]
        return _view(c).get("messages", [])
    if path in (CELL, SCAN, PPP):
        data = _observations(path)
        if path == CELL and not data:
            return lte.read(CELL)
        if path == PPP:
            return [{".id": r[".id"], "operator": r["operator"], "code": r["mcc-mnc"],
                     "access-technology": r["access-technology"], "signal-strength": r.get("rssi", ""),
                     "state": r["state"], "interface": r["interface"], "age": r["age"]} for r in data]
        return data
    if path == ESIM:
        return _esim_read()
    raise ValueError("Unavailable cellular menu")


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported cellular operation")
    fields = dict(attrs)
    with provider.locked("lte-session"):
        if path == SMS:
            if fields.pop(".id", "*1") != "*1":
                raise ValueError("Invalid SMS settings selector")
            if verb == "set":
                return _set(fields)
            c = DB.load()[SMS][0]
            if verb == "send":
                return _send(c, fields)
            if verb == "refresh" and not fields:
                return _receive(c)
        if path == INBOX and verb == "remove" and set(fields) == {".id"} and fields[".id"]:
            return _receive(DB.load()[SMS][0], fields[".id"])
        if path == ESIM:
            return _esim(verb, fields)
        if path in (SCAN, PPP, CELL) and verb == "refresh" and not fields:
            device = _device()
            return _cells(device) if path == CELL else _operators(device)
    raise ValueError("Unexpected arguments for this cellular operation")


def _provision_console():
    import getpass
    import os
    if os.geteuid() or not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("Use an interactive local administrative console")
    selected = change(ESIM, "refresh", {})
    print("Selected eUICC", selected["eid"], "with", selected["profile-count"], "profiles")
    if input("Confirm the full EID to authorize the carrier download and charges: ").strip() != selected["eid"]:
        raise ValueError("Canceled")
    code = getpass.getpass("Carrier activation code: ")
    result = change(ESIM, "provision", {"expected-eid": selected["eid"], "activation-code": code, "accept-charges": True})
    print("Installed profile", result["profile-name"], "on", result["interface"])


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        _worker()
    elif sys.argv[1:] == ["--provision"]:
        try:
            _provision_console()
        except (ValueError, OSError) as exc:
            raise SystemExit(str(exc)) from None
    else:
        raise SystemExit("Expected --worker or --provision")
