# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Authenticated NAS accounting, manual subscriber receipts and HotSpot disconnects."""
import copy
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import re
import secrets
import select
import socket
import struct
import sys
import time

import openros_packages as packages
import openros_provider as provider
import openros_storage as storage
import openros_subscriber as subscriber
import openros_subscriber_limits as limits
import openros_userman_counts as asked

ADV = "user-manager/advanced"
SESSION = "user-manager/session"
PAY = "user-manager/payment"
INCOMING = "radius/incoming"
SINGLE = {ADV, INCOMING}
SCHEMAS = {
    ADV: ("set", "currency ?offline-billing ?require-message-authenticator #inactivity-timeout #interim-update !session-storage !session-limit !receipt-count"),
    PAY: ("add", "*user *profile *price *currency *reference user-message !transaction-start !transaction-end !transaction-status !method"),
    SESSION: ("close-session", "!user !acct-session-id !acct-multi-session-id !nas-port-type !nas-port-id !nas-ip-address !nas-identifier "
              "!calling-station-id !user-address !started !ended !terminate-cause !terminate-code !uptime !download !upload "
              "!status !last-accounting-packet !router !profile !limitations !download-packets !upload-packets "
              "!download-rate !upload-rate !last-interval !accounting-delay !nas-port !called-station-id !class-confirmed"),
    INCOMING: ("set reset-status", "?accept ?allow-timeout-coa src-address #port vrf !status !requests !acknowledged "
               "!rejected !invalid !disconnect-ack !disconnect-nak !coa-ack !coa-nak !last-source !last-event !last-cause"),
}
HINTS = {
    ADV: "Use one three-letter currency for profile prices. Request an accounting update from the NAS every 60–86400 seconds or set zero for the NAS default. Inactivity closes only the local accounting record after this many seconds. "
         "A login always needs a Message-Authenticator. Require it here to demand one for accounting as well. Without that the Request Authenticator, which is made with the shared secret, proves who sent a report.",
    PAY: "Add confirms an offline payment. Supply a unique receipt reference and the agreed price and currency. Additional subscriptions wait in order behind the current profile until it expires.",
    SESSION: "Verified NAS reports only. Rates are bits per second over the last interval. Close Session is local unless the router explicitly enables close-on-nas. Remote closure requires an authenticated acknowledgement.",
    INCOMING: "Authenticated IPv4 or IPv6 Disconnect-Request for an exact managed IPv4 HotSpot session. Configure a dedicated radius service=incoming peer. Optional timeout CoA may only shorten access. Bind to main or one Linux VRF.",
}
# A forged answer to a login is what a Message-Authenticator prevents. A report carries a digest of itself and the
# secret (RFC 2866) that _verify checks each time, and hostapd and most switches send nothing more. So the setting
# is about reports only, and is for those whose routers all sign them.
ADV_DEFAULT = {"currency": "USD", "offline-billing": False, "require-message-authenticator": False,
               "inactivity-timeout": 0, "interim-update": 0}
IN_DEFAULT = {"accept": False, "allow-timeout-coa": False, "src-address": "", "port": 3799, "vrf": "main"}
MAX_ROWS = 512
SKEW = 300
IP_PKTINFO = 8
HEART = Path("/run/openros-radacct.json")
STATS = Path("/run/openros-disconnect.json")
COUNTS = {"requests": 0, "acknowledged": 0, "rejected": 0, "invalid": 0, "disconnect-ack": 0,
          "disconnect-nak": 0, "coa-ack": 0, "coa-nak": 0}
CAUSES = dict(enumerate(("User Request", "Lost Carrier", "Lost Service", "Idle Timeout",
                         "Session Timeout", "Admin Reset", "Admin Reboot", "Port Error",
                         "NAS Error", "NAS Request", "NAS Reboot", "Port Unneeded",
                         "Port Preempted", "Port Suspended", "Service Unavailable", "Callback",
                         "User Error", "Host Request", "Supplicant Restart", "Reauthentication Failure",
                         "Port Reinitialized", "Port Administratively Disabled"), 1))


def _utc(epoch):
    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc).isoformat() if epoch else ""


def _peers(data, path):
    field = "radius" if path == INCOMING else "user-manager/router"
    return {r["address"]: r for r in data["tables"][field]
            if not r["disabled"] and r.get("secret") and (path != INCOMING or r["service"] == "incoming")}


def _receipt(row):
    if not isinstance(row, dict) or set(row) != {
        "user", "profile", "price", "currency", "reference", "user-message", "_time", ".id"
    }:
        raise ValueError("Invalid offline receipt")
    if (not all(isinstance(v, str) for k, v in row.items() if k != "_time")
            or not re.fullmatch(r"\*[1-9A-F][0-9A-F]{0,7}", row[".id"])
            or not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,62}", row[k]) for k in ("user", "profile", "reference"))
            or subscriber.price(row["price"]) != row["price"] or row["price"] == "0.00"
            or not re.fullmatch("[A-Z]{3}", row["currency"])
            or len(row["user-message"]) > 160 or not row["user-message"].isprintable()
            or type(row["_time"]) is not int or not 1 <= row["_time"] <= 0xffffffff):
        raise ValueError("Expected a dated receipt, positive price, currency, simple reference and one short message")


def unicast(value):
    addr = ipaddress.ip_address(value)
    if ("%" in value or addr.is_multicast or addr.is_unspecified or addr.is_reserved or addr.is_loopback
            or addr.is_link_local or getattr(addr, "ipv4_mapped", None)):
        raise ValueError("Choose a nonlocal unicast IPv4 or IPv6 address")
    return str(addr)


def validate(data):
    adv = data.get("advanced", ADV_DEFAULT)
    inc = data.get("radius-incoming", IN_DEFAULT)
    cfg = data.get("server", {})
    if isinstance(adv, dict) and adv.keys() == ADV_DEFAULT.keys() - {"interim-update"}:
        adv["interim-update"] = 0
    if (not isinstance(adv, dict) or adv.keys() != ADV_DEFAULT.keys()
            or not isinstance(adv["currency"], str) or not re.fullmatch("[A-Z]{3}", adv["currency"])
            or type(adv["offline-billing"]) is not bool or type(adv["require-message-authenticator"]) is not bool
            or type(adv["inactivity-timeout"]) is not int
            or adv["inactivity-timeout"] != 0 and not 600 <= adv["inactivity-timeout"] <= 31 * 86400):
        raise ValueError("Use a three-letter uppercase currency and a timeout of zero or 600–2678400 seconds")
    interim = adv["interim-update"]
    if (type(interim) is not int or interim and not 60 <= interim <= 86400
            or interim and adv["inactivity-timeout"] and interim * 2 > adv["inactivity-timeout"]):
        raise ValueError("Set interim-update to zero or 60..86400 seconds, at most half the inactivity timeout")
    if isinstance(inc, dict) and inc.keys() == IN_DEFAULT.keys() - {"allow-timeout-coa"}:
        inc["allow-timeout-coa"] = False
    if (not isinstance(inc, dict) or inc.keys() != IN_DEFAULT.keys()
            or type(inc["allow-timeout-coa"]) is not bool or not isinstance(inc["vrf"], str)
            or not re.fullmatch("[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", inc["vrf"]) or inc["vrf"] in ("all", "default", "lo")
            or type(inc["accept"]) is not bool or type(inc["port"]) is not int or not 1024 <= inc["port"] <= 65535
            or not isinstance(inc["src-address"], str)):
        raise ValueError("Use main or a named VRF, a local IPv4 address and a nonprivileged UDP port")
    # Without an address the listener is there on every IPv4 address. Only configured servers with a secret get an answer.
    if inc["src-address"]:
        inc["src-address"] = unicast(inc["src-address"])
    incoming = _peers(data, INCOMING)
    shared = [r["secret"] for r in data["tables"]["user-manager/router"] + data["tables"]["radius"]
              if r.get("secret") and r.get("service") != "incoming"]
    keys = [r["secret"] for r in incoming.values()]
    if len(keys) != len(set(keys)) or set(keys).intersection(shared):
        raise ValueError("Each incoming disconnect peer requires a dedicated shared secret")
    if inc["accept"] and cfg.get("enabled") and (cfg["src-address"] == inc["src-address"] or "" in (cfg["src-address"], inc["src-address"])) and (
            cfg["authentication-port"] == inc["port"] or cfg["accounting-enabled"] and cfg["accounting-port"] == inc["port"]):
        raise ValueError("Assign distinct ports for RADIUS services")
    if "ledger-key" in data or cfg.get("accounting-enabled"):
        if not isinstance(data.get("ledger-key"), str) or not re.fullmatch("[0-9a-f]{64}", data["ledger-key"]):
            raise ValueError("Missing or invalid accounting ledger key")
    rows = data.get("payments", [])
    if not isinstance(rows, list) or len(rows) > MAX_ROWS:
        raise ValueError("The offline receipt ledger holds 512 payments")
    refs = set()
    for idx, row in enumerate(rows, 1):
        _receipt(row)
        if row["reference"] in refs or row[".id"] != f"*{idx:X}":
            raise ValueError("Duplicate or invalid offline receipt")
        refs.add(row["reference"])


def _payment(row):
    result = dict(row)
    stamp = _utc(result.pop("_time"))
    return {**result, "transaction-start": stamp, "transaction-end": stamp,
            "transaction-status": "recorded", "method": "offline"}


def _record(previous, attrs):
    import openros_access as access
    import openros_radius as radius
    data = copy.deepcopy(previous)
    tables = data["tables"]
    adv = data.get("advanced", ADV_DEFAULT)
    if not adv["offline-billing"]:
        raise ValueError("Enable offline billing before recording receipts")
    required = {"user", "profile", "price", "currency", "reference"}
    if attrs.keys() - {"user-message"} != required:
        raise ValueError("Expected user, profile, price, currency, reference and optional user-message")
    price = subscriber.price(attrs["price"])
    for receipt in data.get("payments", []):
        if receipt["reference"] == attrs["reference"]:
            intended = {"user-message": "", **attrs, "price": price}
            if any(receipt[k] != v for k, v in intended.items()):
                raise ValueError("That receipt reference already describes another payment")
            return _payment(receipt)  # Retried request never renews the subscription twice.
    user = next((r for r in tables[access.USER] if r["name"] == attrs["user"] and not r["disabled"]), None)
    plan = next((r for r in tables[subscriber.PLAN] if r["name"] == attrs["profile"]), None)
    if not user or not plan:
        raise ValueError("Select an enabled subscriber and an existing profile")
    if price != plan.get("price") or price == "0.00" or attrs["currency"] != adv["currency"]:
        raise ValueError("Price and currency must match the current nonzero profile price")
    rows = data.setdefault("payments", [])
    now = int(time.time())
    row = {"user-message": "", **attrs, "price": price, ".id": f"*{len(rows)+1:X}", "_time": now}
    rows.append(row)
    plans = tables[subscriber.ASSIGN]
    current = subscriber.selected(tables, user["name"])
    assignment = {".id": f"*{data['next']:X}", "user": user["name"], "profile": plan["name"]}
    if (current and subscriber.public(current, tables)["state"] == "expired"
            and not any(a["user"] == user["name"] and a.get("_queue") == "waiting" for a in plans)):
        guard_identity(data, user, False)
        subscriber.activate(tables, assignment, now)
    else:
        subscriber.enqueue(tables, assignment, now)
    data["next"] += 1
    plans.append(assignment)
    access.validate_settings(data)
    radius.commit(data, previous, access._server_files(tables))
    return _payment(row)


def _targets(data):
    result = {}
    cfg = data.get("server", {})
    if cfg.get("enabled") and cfg.get("accounting-enabled") and packages.enabled("user-manager"):
        result[SESSION] = (cfg["src-address"], cfg["accounting-port"])
    inc = data.get("radius-incoming", IN_DEFAULT)
    if inc["accept"]:
        result[INCOMING] = (inc["src-address"], inc["port"], inc["vrf"])
    return result


def start(data):
    if _targets(data):
        provider.worker(__file__, "radacct")


def status(data, path):
    endpoint = _targets(data).get(path)
    if not endpoint:
        return "disabled"
    try:
        if abs(time.time() - HEART.stat().st_mtime) < 8:
            result = json.loads(storage._read(HEART)).get(path, {})
            if result.get("endpoint") == list(endpoint):
                return result["status"]
    except (ValueError, KeyError, OSError):
        pass
    return "inactive"


def _counts():
    try:
        return {**COUNTS, **json.loads(storage._read(STATS))}
    except FileNotFoundError:
        return COUNTS.copy()


def _ledger(data):
    key = bytes.fromhex(data["ledger-key"])
    root = storage.RW if storage.status()["persistent"] else Path("/run")
    return root / (".openros-radacct-" + hashlib.sha256(key).hexdigest()[:24]), key


class _History(list):
    """Signed ledger including bounded historical totals and NAS restart epochs."""
    def __init__(self, rows=(), totals=None, epochs=None, quota=None):
        super().__init__(rows)
        self.totals = totals or {}
        self.epochs = epochs or {}
        self.quota = quota or {}


def _save(data, rows):
    path, key = _ledger(data)
    users = {r[".id"] + "/" + r["name"] for r in data["tables"]["user-manager/user"]}
    routers = {r[".id"] + "/" + r["name"] for r in data["tables"]["user-manager/router"]}
    tables = data["tables"]
    limit_ids = {r["name"]: r[".id"] for r in tables[subscriber.LIMIT]}
    profiles = {}
    for binding in tables[subscriber.BIND]:
        profiles.setdefault(binding["profile"], set()).add(limit_ids[binding["limitation"]])
    subscriptions = set()
    for item in tables[subscriber.ASSIGN]:
        subscriptions.add(item[".id"])
        subscriptions.update(item[".id"] + "/" + ref for ref in profiles.get(item["profile"], ()))
    history = {"sessions": rows,
               "totals": {k: v for k, v in rows.totals.items() if k in users or k in routers},
               "epochs": {k: v for k, v in rows.epochs.items() if k in routers},
               "quota": {k: v for k, v in rows.quota.items() if k in subscriptions}}
    payload = json.dumps(history, separators=(",", ":")).encode()
    storage._write(path, hmac.digest(key, payload, "sha256") + payload)


def _rows(data):
    if "ledger-key" not in data:
        return _History()
    path, key = _ledger(data)
    try:
        raw = storage._read(path)
    except FileNotFoundError:
        return _History()
    if not hmac.compare_digest(hmac.digest(key, raw[32:], "sha256"), raw[:32]):
        raise ValueError("Accounting ledger integrity failure")
    history = json.loads(raw[32:])
    if isinstance(history, list):
        return _History(history)
    return _History(history["sessions"], history["totals"], history["epochs"], history.get("quota"))


def _retire(rows, row):
    user = rows.totals.setdefault(row["_user"] + "/" + row["user"], {})
    for key in ("uptime", "upload", "download"):
        user[key] = user.get(key, 0) + row[key]
    peer = rows.totals.setdefault(row["_peer"] + "/" + row["router"], {})
    peer["packets"] = peer.get("packets", 0) + row.get("_packets", 0)
    peer["last"] = max(peer.get("last", 0), row["last-accounting-packet"])
    rows.remove(row)


def compact(data):
    now = int(time.time())
    rows = _rows(data)
    _expire(data, rows, now)
    before = len(rows)
    for row in list(rows):
        if row["ended"] and now - max(row["ended"], row["last-accounting-packet"]) > 2 * SKEW:
            _retire(rows, row)
    if before != len(rows):
        _save(data, rows)
    return {".id": "*1", "compacted": before - len(rows), "sessions": len(rows)}


def guard_identity(data, record, router):
    rows = _rows(data)
    _expire(data, rows, int(time.time()))
    key = "_peer" if router else "_user"
    if any(row[key] == record[".id"] and not row["ended"] for row in rows):
        raise ValueError("Close this identity's active accounting sessions before changing its name or address or removing it")


def reset_router(data, peer):
    if "ledger-key" not in data:
        return
    rows = _rows(data)
    key = peer[".id"] + "/" + peer["name"]
    held = rows.totals.setdefault(key, {})
    held.update(dict.fromkeys(("packets", *ROUTER_COUNTERS), 0))
    # The server goes on counting, so what it has now is taken off.
    held.update({field: -number for field, number in asked.live(peer.get("address", "")).items()})
    for row in rows:
        if row["_peer"] == peer[".id"] and row["router"] == peer["name"]:
            row["_packets"] = 0
    _save(data, rows)


def _finish(row, now, cause):
    row.update({"ended": now, "status": "closed", "terminate-cause": cause})


def _expire(data, rows, now):
    timeout = data.get("advanced", ADV_DEFAULT)["inactivity-timeout"]
    changed = False
    if timeout:
        for row in rows:
            deadline = row["last-accounting-packet"] + timeout
            if not row["ended"] and now >= deadline:
                _finish(row, deadline, "local-inactivity")
                changed = True
    if changed:
        _save(data, rows)


def _public(row):
    result = {k: v for k, v in row.items() if not k.startswith("_")}
    cause = result.get("terminate-cause", "")
    if cause.isdecimal():
        result["terminate-code"] = int(cause)
        result["terminate-cause"] = CAUSES.get(int(cause), cause)
    for name in ("started", "ended", "last-accounting-packet"):
        result[name] = _utc(result[name])
    return result


ROUTER_COUNTERS = ("disconnect-ack", "disconnect-nak", "disconnect-timeouts", "accounting-failures", "sent-from-cache")


def assignments(data):
    tables = data["tables"]
    users = [{".id": u[".id"], "name": u["name"], "disabled": u["disabled"], "shared-users": u.get("shared-users", 0),
              "session-timeout": u.get("session-timeout", 0)} for u in tables["user-manager/user"]]
    enrich(data, users, False)
    summary = {u["name"]: {k: u[k] for k in ("admission", "active-limitations", "quota-usage", "quota-remaining",
                                            "quota-reset-time") if k in u} for u in users}
    return [{**subscriber.public(r, tables), **({} if r.get("_queue") else summary[r["user"]])}
            for r in tables[subscriber.ASSIGN]]


def _advance(data, rows, now):
    """Advance eligible queues together in one service transaction under the access lock."""
    import openros_access as access
    import openros_radius as radius
    tables = data["tables"]
    busy = {r["user"] for r in rows if not r["ended"]}
    enabled = {u["name"] for u in tables[access.USER] if not u["disabled"]}
    ready = set()
    for item in tables[subscriber.ASSIGN]:
        if item.get("_queue") or item["user"] in busy or item["user"] not in enabled:
            continue
        end = subscriber._expiry(item, tables)
        if end and end <= now:
            ready.add(item["user"])
    if not ready or not any(r["user"] in ready and r.get("_queue") == "waiting" for r in tables[subscriber.ASSIGN]):
        return data
    updated = copy.deepcopy(data)
    for entry in updated["tables"][subscriber.ASSIGN]:
        if entry["user"] in ready and entry.get("_queue") == "waiting":
            subscriber.activate(updated["tables"], entry, now)
            ready.remove(entry["user"])
    access.validate_settings(updated)
    radius.commit(updated, data, access._server_files(updated["tables"]))
    return updated


def enrich(data, records, routers):
    rows = _rows(data)
    _expire(data, rows, int(time.time()))
    tables = data["tables"]
    constraints = limits.policies(data)
    profiles = {a["user"]: a["profile"] for a in tables[subscriber.ASSIGN]
                if subscriber.public(a, tables)["state"] == "active"}
    sessions = {}
    for row in rows:
        key = (row["_peer"], row["router"]) if routers else (row["_user"], row["user"])
        sessions.setdefault(key, []).append(row)
    for record in records:
        matches = sessions.get((record[".id"], record["name"]), [])
        saved = rows.totals.get(record[".id"] + "/" + record["name"], {})
        record["active-sessions"] = sum(not r["ended"] for r in matches)
        if routers:
            record.setdefault("coa-port", 3799)
            record.setdefault("close-on-nas", False)
            record.update({field: saved.get(field, 0) for field in ROUTER_COUNTERS})
            record.update({field: saved.get(field, 0) + number for field, number in asked.live(record.get("address", "")).items()})
            # The User Manager ends sessions and changes none of them.
            record.update({"coa-ack": 0, "coa-nak": 0})
            record["accounting-requests"] = saved.get("packets", 0) + sum(r.get("_packets", 0) for r in matches)
            record["last-accounting-packet"] = _utc(max([saved.get("last", 0)] + [r["last-accounting-packet"] for r in matches]))
        else:
            record["active-sub-sessions"] = sum(bool(r.get("acct-multi-session-id")) and not r["ended"] for r in matches)
            record.update(limits.details(constraints, record, rows, int(time.time())))
            if data.get("server", {}).get("use-profiles") and record["name"] not in constraints.assignments:
                record["admission"] = "profile required"
            for field in ("uptime", "upload", "download"):
                record["total-" + field] = saved.get(field, 0) + sum(r[field] for r in matches)
            record["actual-profile"] = profiles.get(record["name"], "")
            record["attributes-details"] = ",".join(f"{k}:{v}" for k, v in subscriber.effective_replies(record, tables).items())


def _read(data, path):
    if path == PAY:
        return [_payment(r) for r in reversed(data.get("payments", []))]
    if path == SESSION:
        rows = _rows(data)
        _expire(data, rows, int(time.time()))
        return [_public(r) for r in reversed(rows)]
    if path == ADV:
        return [{".id": "*1", **data.get("advanced", ADV_DEFAULT),
                 "session-storage": "data disk" if storage.status()["persistent"] else "memory",
                 "session-limit": MAX_ROWS, "receipt-count": len(data.get("payments", []))}]
    if path == INCOMING:
        return [{".id": "*1", **data.get("radius-incoming", IN_DEFAULT),
                 "status": status(data, path), **_counts()}]
    raise ValueError("Unsupported service")


def read(path):
    import openros_access as access
    if path != INCOMING:
        packages.require("user-manager")
    with access._locked():
        return _read(access._load(), path)


def _increment(rows, peer, field):
    key = peer[".id"] + "/" + peer["name"]
    counts = rows.totals.setdefault(key, {})
    counts[field] = counts.get(field, 0) + 1


def _disconnect_ack(reply, request, secret):
    if (not 20 <= len(reply) <= 4096 or reply[0] not in (41, 42) or reply[1] != request[1]
            or int.from_bytes(reply[2:4], "big") != len(reply)):
        return False
    body = reply[:4] + request[4:20] + reply[20:]
    if not hmac.compare_digest(reply[4:20], hashlib.md5(body + secret).digest()):
        return False
    offset, signed = 20, False
    while offset < len(reply):
        if offset + 2 > len(reply):
            return False
        kind, length = reply[offset:offset+2]
        if length < 2 or offset + length > len(reply):
            return False
        if kind == 80:
            if signed or length != 18:
                return False
            value = body[:offset+2] + bytes(16) + body[offset+18:]
            if not hmac.compare_digest(reply[offset+2:offset+18], hmac.digest(secret, value, "md5")):
                return False
            signed = True
        offset += length
    return signed


def _close_on_nas(data, rows, session):
    peer = next((p for p in data["tables"]["user-manager/router"] if p[".id"] == session["_peer"]
                 and p["address"] == session["nas-ip-address"] and p["name"] == session["router"]), None)
    if not peer or not peer.get("close-on-nas"):
        return "local-admin"
    endpoint = _targets(data).get(SESSION)
    if peer["disabled"] or not endpoint or status(data, SESSION) != "listening":
        raise ValueError("Remote closure requires an enabled router and active accounting")
    # The target and all selectors come only from the configured NAS and
    # authenticated ledger. A management client supplies a local row ID.
    secret = peer["secret"].encode("ascii")
    attrs = [(1, session["user"].encode("ascii")), (4, socket.inet_aton(peer["address"])),
             (44, session["acct-session-id"].encode("ascii")), (55, struct.pack("!I", int(time.time())))]
    if session.get("user-address"):
        attrs.append((8, socket.inet_aton(session["user-address"])))
    if session.get("calling-station-id"):
        attrs.append((31, session["calling-station-id"].encode("ascii")))
    fields = b"".join(bytes((kind, len(value) + 2)) + value for kind, value in attrs) + b"\x50\x12"
    header = struct.pack("!BBH", 40, secrets.randbelow(256), len(fields) + 36)
    fields += hmac.digest(secret, header + bytes(16) + fields + bytes(16), "md5")
    request = header + hashlib.md5(header + bytes(16) + fields + secret).digest() + fields
    outcome = "disconnect-timeouts"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1.5)
            sock.bind((endpoint[0], 0))
            sock.connect((peer["address"], peer.get("coa-port", 3799)))
            sock.send(request)
            reply = sock.recv(4097)
            if _disconnect_ack(reply, request, secret):
                outcome = "disconnect-ack" if reply[0] == 41 else "disconnect-nak"
    except OSError:
        pass
    _increment(rows, peer, outcome)
    if outcome != "disconnect-ack":
        _save(data, rows)
        raise ValueError("NAS refused closure" if outcome == "disconnect-nak" else "No authenticated NAS acknowledgement")
    return "NAS disconnect acknowledged"


def change(path, verb, attrs):
    import openros_access as access
    if path != INCOMING:
        packages.require("user-manager")
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported accounting action")
    with access._locked():
        data = access._load()
        if path == PAY:
            return _record(data, attrs)
        if path == SESSION:
            rows = _rows(data)
            _expire(data, rows, int(time.time()))
            row = next((r for r in rows if r[".id"] == attrs.get(".id") and not r["ended"]), None)
            if attrs.keys() != {".id"} or not row:
                raise ValueError("Select an open accounting record")
            cause = _close_on_nas(data, rows, row)
            _finish(row, int(time.time()), cause)
            _save(data, rows)
            if status(data, SESSION) == "listening":
                limits.publish(data, rows)
            return _public(row)
        values = attrs.copy()
        if values.pop(".id", "*1") != "*1":
            raise ValueError("Invalid settings identifier")
        if verb == "reset-status":
            if values:
                raise ValueError("Unexpected counter reset options")
            storage._write(STATS, json.dumps(COUNTS).encode())
        else:
            key, default = ("advanced", ADV_DEFAULT) if path == ADV else ("radius-incoming", IN_DEFAULT)
            if not values or values.keys() - default.keys():
                raise ValueError("Invalid accounting setting")
            previous = data.copy()
            data[key] = {**data.get(key, default), **values}
            access.validate_settings(data)
            if path == ADV and "interim-update" in values:
                import openros_radius as radius
                radius.commit(data, previous, {})
            else:
                access._save(data, {})
        return _read(data, path)[0]


# Only the fixed header and source address are consulted before checking the
# RADIUS Request Authenticator. Attribute decoders never accept ambiguous
# duplicate selectors, even in authenticated requests.
def _verify(raw, secret, required):
    if not 20 <= len(raw) <= 4096 or int.from_bytes(raw[2:4], "big") != len(raw):
        raise ValueError("Invalid RADIUS length")
    zero = raw[:4] + bytes(16) + raw[20:]
    if not hmac.compare_digest(raw[4:20], hashlib.md5(zero + secret).digest()):
        raise ValueError("Invalid Request Authenticator")
    attrs, offset, mac = {}, 20, None
    while offset < len(raw):
        if len(raw) - offset < 2:
            raise ValueError("Incomplete RADIUS attribute")
        kind, size = raw[offset:offset+2]
        if size < 2 or offset + size > len(raw) or not kind or kind in (2, 3, 33, 79):
            raise ValueError("Unsupported RADIUS attribute")
        value = raw[offset+2:offset+size]
        if kind == 25 and kind in attrs:
            # Multiple unrelated Class values are permitted by RADIUS.
            # Strict binding below requires exactly one OpenROS value.
            attrs.setdefault("_classes", [attrs[25]]).append(value)
        if kind in attrs and kind not in (25, 26, 11, 22):
            raise ValueError("Duplicate RADIUS attribute")
        attrs[kind] = value
        if kind == 80:
            mac = offset + 2
        offset += size
    if mac is not None:
        payload = zero[:mac] + bytes(16) + zero[mac+16:]
        if not hmac.compare_digest(attrs[80], hmac.digest(secret, payload, "md5")):
            raise ValueError("Invalid Message-Authenticator")
    elif required:
        raise ValueError("Message-Authenticator required")
    return attrs


def _reply(raw, secret, code, signed, cause=None):
    body = struct.pack("!BBI", 101, 6, cause) if cause is not None else b""
    header = struct.pack("!BBH", code, raw[1], 20 + len(body) + (18 if signed else 0))
    if signed:
        body += b"\x50\x12"
        body += hmac.digest(secret, header + raw[4:20] + body + bytes(16), "md5")
    digest = hashlib.md5(header + raw[4:20] + body + secret).digest()
    return header + digest + body


def _revision(path):
    try:
        st = path.stat()
        return st.st_ino, st.st_size, st.st_mtime_ns
    except FileNotFoundError:
        return None


def _number(attrs, kind, fallback=None):
    if kind not in attrs and fallback is not None:
        return fallback
    value = attrs.get(kind, b"")
    if len(value) != 4:
        raise ValueError("Expected a RADIUS integer")
    return int.from_bytes(value, "big")


def _text(attrs, kind, optional=False):
    if optional and kind not in attrs:
        return ""
    value = attrs.get(kind, b"").decode("ascii")
    if not value or len(value) > 128 or not value.isprintable():
        raise ValueError("Expected printable RADIUS text")
    return value


def _ip(attrs, kind):
    return str(ipaddress.IPv4Address(attrs.get(kind, b"")))


def _octets(attrs, low, high, known):
    return _number(attrs, low) + (_number(attrs, high, 0) << 32) if low in attrs else known


def _new_id(rows):
    ids = {r[".id"] for r in rows}
    while True:
        ident = "*" + secrets.token_hex(4).upper()
        if ident not in ids:
            return ident


def _bind_caller(data, record, caller):
    """From its first session on the user signs in from this device only."""
    import openros_access as access
    import openros_radius as radius
    previous = copy.deepcopy(data)
    record["caller-id"] = caller
    access.validate_settings(data)
    radius.commit(data, previous, access._server_files(data["tables"]))


def _account(data, peer, attrs, now):
    kind, event = _number(attrs, 40), _number(attrs, 55)
    # A client names itself by its address or by a name. Who it is was checked before, by its source and its secret.
    if kind not in (1, 2, 3, 7, 8) or not {4, 32} & attrs.keys() or 4 in attrs and _ip(attrs, 4) != peer["address"]:
        raise ValueError("Unsupported accounting event or NAS mismatch")
    rows = _rows(data)
    _expire(data, rows, now)
    key = peer[".id"] + "/" + peer["name"]
    stamp, status = rows.epochs.get(key, [0, 0])
    if event < stamp or event == stamp and kind != status and (kind in (7, 8) or status == 8):
        raise ValueError("Stale event from a previous NAS accounting epoch")
    if kind in (7, 8):
        if event == stamp and kind == status:
            return
        # A port or a network that starts names itself. The other sessions of that router go on.
        part = _text(attrs, 30, True)
        for row in rows:
            if (row["_peer"] == peer[".id"] and row["nas-ip-address"] == peer["address"] and not row["ended"]
                    and part in ("", row["called-station-id"])
                    and (row["_event"] < event or row["_event"] == event and kind == 8)):
                _finish(row, event, "NAS restart" if kind == 7 else "NAS shutdown")
        if not part:
            rows.epochs[key] = [event, kind]
        counters = rows.totals.setdefault(key, {})
        counters["packets"] = counters.get("packets", 0) + 1
        counters["last"] = max(counters.get("last", 0), now)
        _save(data, rows)
        return
    user, sid = _text(attrs, 1), _text(attrs, 44)
    record = next((r for r in data["tables"]["user-manager/user"] if r["name"] == user), None)
    if record is None:
        raise ValueError("Unknown subscriber")
    matches = [r for r in rows if (r["nas-ip-address"], r["acct-session-id"]) == (peer["address"], sid)]
    row = matches[-1] if matches else None
    start = kind == 1
    if row and row["ended"] and start and (event > row["ended"] + 2 * SKEW
            or status == 7 and row["_event"] < stamp <= event):
        row = None
    if row and (row["_peer"] != peer[".id"] or row["user"] != user or row["_user"] != record[".id"]):
        raise ValueError("Accounting session owner changed")
    confirmed = False
    binding = ""
    if data.get("server", {}).get("require-class"):
        classes = [v for v in attrs.get("_classes", [attrs.get(25, b"")]) if v.startswith(b"OR1-")]
        if len(classes) != 1:
            raise ValueError("Expected one subscriber Class in accounting")
        # Store the digest only. A later plan update cannot prevent an
        # existing session from reporting its final authenticated counters.
        binding = hashlib.sha256(classes[0]).hexdigest()
        expected = (row.get("_class") if row else
                    hashlib.sha256(subscriber.accounting_class(record, data["tables"], data["ledger-key"])).hexdigest())
        if not expected or not hmac.compare_digest(expected, binding):
            raise ValueError("Accounting Class does not match the subscriber or assignment")
        confirmed = True
    # A switch that counts no bytes leaves them out. What it told before stays.
    uploaded = _octets(attrs, 42, 52, row["upload"] if row and not start else 0)
    downloaded = _octets(attrs, 43, 53, row["download"] if row and not start else 0)
    seconds = _number(attrs, 46, 0 if start else None)
    address = _ip(attrs, 8) if 8 in attrs else ""
    if address and record.get("address") and address != record["address"]:
        raise ValueError("Subscriber address mismatch")
    meta = {"acct-multi-session-id": _text(attrs, 50, True), "nas-identifier": _text(attrs, 32, True),
            "nas-port-id": _text(attrs, 87, True), "nas-port-type": str(_number(attrs, 61)) if 61 in attrs else "",
            "nas-port": str(_number(attrs, 5)) if 5 in attrs else "", "called-station-id": _text(attrs, 30, True),
            "calling-station-id": _text(attrs, 31, True), "user-address": address}
    delay = _number(attrs, 41, 0)
    packets = {field: _number(attrs, num) for field, num in (("upload-packets", 47), ("download-packets", 48)) if num in attrs}
    if start:
        if seconds or uploaded or downloaded:
            raise ValueError("Start must have zero duration and counters")
        if row:
            if event == row["started"]:
                return  # Retransmit the response without creating or reopening a row.
            raise ValueError("Session ID already in use")
        if record["disabled"]:
            raise ValueError("Disabled subscriber")
        if data.get("server", {}).get("use-profiles") and not subscriber.selected(data["tables"], user):
            raise ValueError("A profile is required for a new subscriber session")
        if record.get("caller-id", "bind") != "bind" and record["caller-id"] != meta["calling-station-id"]:
            raise ValueError("Unexpected subscriber calling station")
        if record.get("caller-id") == "bind" and meta["calling-station-id"]:
            _bind_caller(data, record, meta["calling-station-id"])
        if len(rows) >= MAX_ROWS:
            expired = next((r for r in rows if r["ended"] and now - max(r["ended"], r["last-accounting-packet"]) > 2 * SKEW), None)
            if not expired:
                raise ValueError("Accounting ledger is full")
            _retire(rows, expired)
        row = {".id": _new_id(rows), "_user": record[".id"], "_peer": peer[".id"], "user": user,
               "class-confirmed": confirmed, "_class": binding,
               "acct-session-id": sid, "nas-ip-address": peer["address"], "router": peer["name"],
               "started": event, "ended": 0, "terminate-cause": "", "status": "active", **meta}
        rows.append(row)
    else:
        if not row or event < row["_event"] or seconds < row["uptime"] or event + SKEW < row["started"] + seconds:
            raise ValueError("Missing Start or out-of-order NAS accounting update")
        if uploaded < row["upload"] or downloaded < row["download"]:
            raise ValueError("Counter regression. Supply Gigawords after rollover")
        for key, value in meta.items():
            if value:
                if row.get(key) and row[key] != value:
                    raise ValueError("Session metadata mismatch")
                row[key] = value
        if (event, kind, uploaded, downloaded, seconds) == (
                row["_event"], row["_kind"], row["upload"], row["download"], row["uptime"]):
            return
        if row["ended"] and not (kind == 2 and row.get("_kind") != 2
                                 and row["terminate-cause"] == "NAS disconnect acknowledged"
                                 and abs(event - row["ended"]) <= SKEW):
            raise ValueError("Closed accounting record")
        interval = seconds - row["uptime"]
        if interval:
            row.update({"last-interval": interval, "upload-rate": (uploaded-row["upload"]) * 8 // interval,
                        "download-rate": (downloaded-row["download"]) * 8 // interval})
        if kind == 2:
            _finish(row, event, str(_number(attrs, 49)) if 49 in attrs else "NAS stop")
    limits.charge(data, rows, record, row, event, seconds, uploaded, downloaded, now)
    row.update({"_event": event, "_kind": kind, "_packets": row.get("_packets", 0) + 1, "last-accounting-packet": now,
                "uptime": seconds, "upload": uploaded, "download": downloaded, "accounting-delay": delay, **packets})
    _save(data, rows)


def _addresses():
    from openros_network import command
    return {socket.inet_aton(address["local"]) for link in json.loads(command("ip", "-j", "-4", "address", "show"))
            for address in link.get("addr_info", ())}


def _disconnect(attrs, target, coa=False):
    """Revoke or shorten exactly one local session while holding its policy lock."""
    import openros_hotspot as hotspot
    nas = 95 if ":" in target else 4
    if set(attrs) - ({1, nas, 8, 31, 32, 44, 55, 80} | ({27} if coa else set())):
        return 401
    if not {1, nas, 8, 44} <= attrs.keys() or coa and 27 not in attrs:
        return 402
    if target and attrs[nas] != ipaddress.ip_address(target).packed or not target and attrs[nas] not in _addresses():
        return 403
    key = (_text(attrs, 1), _ip(attrs, 8), _text(attrs, 44))
    with provider.locked("hotspot"):
        rows = hotspot._sessions()
        matches = [r for r in rows if (r["user"], r["to"], r[".id"]) == key
                   and (31 not in attrs or _text(attrs, 31).lower() == r["mac-address"].lower())
                   and (32 not in attrs or _text(attrs, 32) == r["server"])]
        if len(matches) != 1:
            return 503
        if coa:
            seconds = _number(attrs, 27)
            now = time.monotonic()
            if seconds > 86400 or now + seconds > matches[0]["until"]:
                return 407
            if seconds:
                matches[0]["until"] = now + seconds
            else:
                rows.remove(matches[0])
        else:
            rows.remove(matches[0])
        hotspot._commit(hotspot.DB.load(), rows)
    return None


def _process(path, endpoint, peer, raw, cache, accounting_cache):
    import openros_access as access
    if not raw or raw[0] not in ((4,) if path == SESSION else (40, 43)):
        raise ValueError("Unsupported RADIUS code")
    secret = peer["secret"].encode("ascii")
    # A report that lacks what the administrator demands is counted below, once it is known who sent it.
    attrs = _verify(raw, secret, path == INCOMING)
    now = int(time.time())
    event = _number(attrs, 55)
    if abs(now - event) > SKEW:
        raise ValueError("Stale or future accounting timestamp")
    with access._locked():
        data = access._load()
        if (_targets(data).get(path) != endpoint or _peers(data, path).get(peer["address"]) != peer):
            raise ValueError("Source or endpoint changed")
        if path == SESSION:
            key = (endpoint, peer[".id"], hashlib.sha256(raw).digest())
            if key in accounting_cache:
                expiry, response = accounting_cache[key]
                if now < expiry:
                    rows = _rows(data)
                    _increment(rows, peer, "sent-from-cache")
                    _save(data, rows)
                    return response
            try:
                if data.get("advanced", ADV_DEFAULT)["require-message-authenticator"] and 80 not in attrs:
                    raise ValueError("Missing Message-Authenticator")
                _account(data, peer, attrs, now)
            except ValueError:
                # Count only rejected events from a verified NAS. Never
                # persist state based on unverified network packets.
                rows = _rows(data)
                _increment(rows, peer, "accounting-failures")
                _save(data, rows)
                raise
            limits.publish(data, _rows(data))
            # Clients do not agree on how to sign an answer to accounting. All of them check the authenticator.
            response = _reply(raw, secret, 5, False)
            if len(accounting_cache) >= 256:
                del accounting_cache[next(iter(accounting_cache))]
            accounting_cache[key] = (now + 20, response)
            return response
        key = (endpoint, peer[".id"], hashlib.sha256(raw).digest())
        if key in cache:
            return cache[key][1]
        if len(cache) >= 1024:
            for item, (expiry, _) in list(cache.items()):
                if expiry < now:
                    del cache[item]
            if len(cache) >= 1024:
                raise ValueError("Disconnect replay cache full")
        coa = raw[0] == 43
        permitted = data.get("radius-incoming", IN_DEFAULT)["allow-timeout-coa"]
        cause = 405 if coa and not permitted else _disconnect(attrs, endpoint[0], coa)
        code = (45 if cause else 44) if coa else (42 if cause else 41)
        response = _reply(raw, secret, code, True, cause)
        cache[key] = (event + SKEW, response)
        return response


def _bind(sock, endpoint):
    if sock.family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    if len(endpoint) == 3 and endpoint[2] != "main":
        from openros_network import command
        vrf = endpoint[2]
        dev = json.loads(command("ip", "-d", "-j", "link", "show", "dev", vrf))
        if len(dev) != 1 or dev[0].get("linkinfo", {}).get("info_kind") != "vrf":
            raise ValueError("The incoming RADIUS device must be a VRF")
        links = json.loads(command("ip", "-j", "-6" if ":" in endpoint[0] else "-4", "address", "show"))
        if endpoint[0] and not any(endpoint[0] == a["local"] for link in links if link.get("master") == vrf or link["ifname"] == vrf
                                   for a in link.get("addr_info", ())):
            raise ValueError("The selected address does not belong to the incoming VRF")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, vrf.encode("ascii") + b"\0")
    if not endpoint[0]:
        sock.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
    sock.bind(endpoint[:2])


def _refresh(listeners, data):
    targets = _targets(data)
    for path, (endpoint, sock) in list(listeners.items()):
        if targets.get(path) != endpoint:
            sock.close()
            del listeners[path]
    status = {}
    for path, endpoint in targets.items():
        if path not in listeners:
            sock = socket.socket(socket.AF_INET6 if ":" in endpoint[0] else socket.AF_INET, socket.SOCK_DGRAM)
            try:
                _bind(sock, endpoint)
                sock.setblocking(False)
                listeners[path] = (endpoint, sock)
            except (OSError, ValueError, KeyError):
                sock.close()
        status[path] = {"endpoint": endpoint, "status": "listening" if path in listeners else "bind failed"}
    if status:
        storage._write(HEART, json.dumps(status).encode())
    else:
        HEART.unlink(missing_ok=True)
    return {path: _peers(data, path) for path in targets}


def _count(field, response=None, peer=None):
    import openros_access as access
    with access._locked():
        counts = _counts()
        counts["requests"] += 1
        counts[field] += 1
        if response is not None:
            counts[{41: "disconnect-ack", 42: "disconnect-nak", 44: "coa-ack", 45: "coa-nak"}[response[0]]] += 1
            counts.update({"last-source": peer["address"], "last-event": _utc(int(time.time())),
                           "last-cause": int.from_bytes(response[22:26], "big") if response[20:22] == b"\x65\x06" else 0})
        storage._write(STATS, json.dumps(counts).encode())


def serve():
    import openros_access as access
    listeners, cache, peers, rates = {}, {}, {}, {}
    accounting_cache = {}
    revision = None
    refresh = 0
    publication = 0
    while True:
        try:
            if time.monotonic() >= refresh:
                with access._locked():
                    current = (_revision(access.STATE), _revision(packages.ACTIVE))
                    if current != revision or peers.keys() != listeners.keys():
                        peers = _refresh(listeners, access._load())
                        accounting_cache.clear()
                        revision = current
                        publication = 0
                    elif listeners:
                        HEART.touch(mode=0o600)
                    if SESSION in listeners and time.monotonic() >= publication:
                        data = access._load()
                        constraints = limits.policies(data)
                        if constraints.required(data["tables"]):
                            rows = _rows(data)
                            _expire(data, rows, int(time.time()))
                            if constraints.queued:
                                data = _advance(data, rows, int(time.time()))
                            limits.publish(data, rows)
                        publication = time.monotonic() + 3
                refresh = time.monotonic() + 1
                rates.clear()
            # Stay idle between activations. Changing or disabling an endpoint
            # invalidates authorization immediately via _process's locked reload.
            if not listeners:
                time.sleep(1)
                continue
            sockets = {s: (p, e) for p, (e, s) in listeners.items()}
            ready, _, _ = select.select(list(sockets), [], [], max(0, refresh - time.monotonic()))
            for sock in ready:
                path, endpoint = sockets[sock]
                raw, notes, _, source = sock.recvmsg(4097, 256)
                # An answer leaves from the address that was asked.
                notes = [(level, kind, struct.pack("I4s4s", 0, value[4:8], bytes(4))) for level, kind, value in notes
                         if (level, kind) == (socket.IPPROTO_IP, IP_PKTINFO)]
                if path == INCOMING and endpoint[2] != "main" and (
                        sock.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16).rstrip(b"\0") != endpoint[2].encode()):
                    raise ValueError("Incoming RADIUS binding changed")
                peer = peers[path].get(source[0])
                limit = (path, source[0])
                if peer is None or rates.get(limit, 0) >= (10 if path == INCOMING else 64):
                    continue
                rates[limit] = rates.get(limit, 0) + 1
                try:
                    response = _process(path, endpoint, peer, raw, cache, accounting_cache)
                except (ValueError, KeyError, OSError, OverflowError):
                    if path == INCOMING:
                        _count("invalid")
                    continue
                sock.sendmsg([response], notes, 0, source)
                if path == INCOMING:
                    _count("acknowledged" if response[0] in (41, 44) else "rejected", response, peer)
        except (ValueError, KeyError, OSError):
            for _, sock in listeners.values():
                sock.close()
            listeners.clear()
            revision = None
            time.sleep(2)
            refresh = 0


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    serve()
