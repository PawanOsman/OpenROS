# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Loopback Semtech UDP v2 gateway for explicitly enrolled LoRaWAN uplinks."""
import base64
from collections import Counter
from contextlib import ExitStack
import hashlib
import ipaddress
import json
import re
import secrets
import select
import socket
import sys
import time

import openros_iot_events as events
import openros_packages as packages
import openros_provider as provider
import openros_storage as storage

BASE = "iot/lora/"
DEVICES, CHANNELS, RADIOS, TRAFFIC, OPTIONS, NODES, SERVERS, JOIN, NET = (
    BASE + part for part in ("devices", "channels", "radios", "traffic", "traffic-options",
                             "lora", "servers", "joineui", "netid"))
SINGLE = {OPTIONS}
LIMIT = "limit-number-of-packets-in-log"
LISTEN = ("127.0.0.1", 1700)
SCHEMAS = {
    DEVICES: (provider.EDIT + " reset", "*name *gateway-id network-servers forward ?disabled channel-plan "
              "!status !listen-address !rx-packets !forwarded !rejected !crc-errors !last-seen "
              "!tx-packets !gateway-received !gateway-valid !gateway-forwarded !last-stat !ack-rate !channels "
              "!version !band !last-source !plan-rejected !last-server !active-servers"),
    CHANNELS: (provider.EDIT, "*device *#channel *radio *#freq freq-off #bandwidth spread-factor data-rate ?disabled "
               "!type !histogram !rx-packets !last-rate !snr-min-db !snr-max-db !last-seen"),
    RADIOS: ("set reset", "!name !device !type #center-freq #min-freq #max-freq rssi-offset !last-freq "
             "!rx-packets !last-seen !observed-min-freq !observed-max-freq !channels !calibrated !last-rssi "
             "!min-rssi !max-rssi !average-rssi !rejected"),
    TRAFFIC: ("clear", "!type !time !gateway-id !message-type !major-version !join-eui !dev-eui "
              "!dev-nonce !net-id !dev-addr !freq-mhz !modulation !bandwidth !datarate !coderate "
              "!fcnt !if-chain !crc-status !counter-us !rf-chain !rssi-db !snr-db !snr-min-db !snr-max-db !size !payload !servers "
              "!rejoin-type !rejoin-counter !home-net-id !raw-rssi-db !device !data-rate !crc"),
    OPTIONS: ("set", "?show-crc-errors ?show-payload #" + LIMIT + " log-device log-type !stored !overwritten !filtered"),
    NODES: (provider.EDIT, "dev-addr net-id dev-eui join-eui ?disabled comment !rx-packets !last-seen "
                           "gateways !last-gateway !last-frequency !last-rssi !last-snr !last-fcnt !joins !data-packets "
                           "!rejoins !last-rejoin-counter !rejected"),
    SERVERS: (provider.EDIT + " reset", "*name *address protocol #up-port #port netid joineui "
              "?disabled comment #refresh-interval !sent !acked !expired !errors !last-ack !pending !ack-percent "
              "!response-ms !status !statistics-sent !last-stat !last-data !last-gateway"),
    JOIN: ("add set remove", "*name joineui-range type ?logging comment !matched !blocked !last-match !last-value !servers"),
    NET: ("add set remove", "*name netid-range type ?logging comment !matched !blocked !last-match !last-value !servers"),
}
DEFAULTS = {
    DEVICES: {"network-servers": "", "forward": "none", "disabled": True},
    CHANNELS: {"bandwidth": 125, "spread-factor": "multi", "disabled": True},
    OPTIONS: {"show-crc-errors": False, "show-payload": False, LIMIT: 128},
    NODES: {"dev-addr": "", "net-id": "", "dev-eui": "", "join-eui": "", "disabled": True},
    SERVERS: {"protocol": "udp", "up-port": 1700, "netid": "", "joineui": "", "disabled": True},
    JOIN: {"type": "whitelist", "logging": False, "joineui-range": ""},
    NET: {"type": "whitelist", "logging": False, "netid-range": ""},
}
HINTS = {
    DEVICES: "Private local Semtech UDP v2 PUSH_DATA receiver on 127.0.0.1:1700. Set a 16-digit hex "
             "gateway ID. Choose custom, EU868, US915 or AU915 receive policy. Use forward=none or uplink and a comma-separated server list. Reset restarts "
             "the receiver and clears all volatile LoRa counters and history.",
    CHANNELS: "Ingress policy for a named gateway. Use channel 0–15, radio0–3, frequency in Hz, "
              "bandwidth 125, 250 or 500 kHz and spread-factor multi or SF7–SF12. Optional signed offset in Hz "
              "is relative to a common center frequency for this radio. Use data-rate=any or a numeric regional DR.",
    NODES: "Allow a specific DevAddr and assigned NetID (8 and 6 hex digits), a DevEUI and JoinEUI "
           "(16 hex digits each) or both pairs. Restrict gateways by comma-separated name or all.",
    RADIOS: "Receive policy per named gateway chain. Set center and limits in Hz, or calibrate RSSI by up to "
            "30 dB. Frequencies must contain every enabled channel. Reset restores automatic limits. This controls "
            "the local relay, not the concentrator firmware.",
    TRAFFIC: "Enrolled uplinks only. Payload logging is off by default. Clear removes traffic history.",
    OPTIONS: "Keep 1–1024 rows in volatile memory. Log one device or all and choose all, join, rejoin or data. "
             "CRC errors can be displayed but are never forwarded.",
    SERVERS: "Private IPv4 Semtech UDP uplinks. Port is an alias for Up Port. Filter lists accept comma-separated names. "
             "A matching blacklist blocks. At least one whitelist must match when present. Refresh interval 10–3600 "
             "seconds forwards aggregate statistics on receipt, 0 disables. Reset clears volatile state.",
    JOIN: "Whitelist or blacklist a hex JoinEUI or inclusive start-end range. Logging adds the last match time.",
    NET: "Whitelist or blacklist an enrolled hex NetID or inclusive start-end range. Logging adds the last match time.",
}
PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
RATE = re.compile(r"SF(7|8|9|10|11|12)BW(125|250|500)")


def _hex(value, length):
    if not re.fullmatch("[0-9a-fA-F]{" + str(length) + "}", value):
        raise ValueError(f"Expected {length} hexadecimal digits")
    return value.upper()


def _bounds(path, row):
    size = 16 if path == JOIN else 6
    pairs = []
    # A filter without a range matches nothing.
    for item in filter(None, row[path.split("/")[-1] + "-range"].split(",")):
        pieces = item.strip().split("-")
        low, high = _hex(pieces[0], size), _hex(pieces[-1], size)
        if (len(pieces) > 2 or high < low or len(pairs) >= 32
                or any(low <= b and a <= high for a, b in pairs)):
            raise ValueError("Use at most 32 disjoint hexadecimal ranges")
        pairs.append((low, high))
    return pairs


def _servers(row):
    return [item.strip() for item in row["network-servers"].split(",")] if row["network-servers"] else []


def _filters(row, field):
    return [item.strip() for item in row[field].split(",")] if row[field] else []


def _center(row):
    offset = row.get("freq-off")
    if not offset:
        return None
    if not re.fullmatch(r"[+-]?[0-9]{1,7}", offset) or abs(int(offset)) > 1000000:
        raise ValueError("Frequency offset must be within one MHz of the radio center")
    center = row["freq"] - int(offset)
    if not 100000000 <= center <= 1000000000:
        raise ValueError("Radio center outside the supported frequency range")
    return center


_CSS = {str(i): ("SF" + str(12-i), 125) for i in range(6)}
DR = {"EU868": {**_CSS, "6": ("SF7", 250)},
      "AU915": {**_CSS, "6": ("SF8", 500)},
      "US915": {**{str(i): ("SF" + str(10-i), 125) for i in range(4)}, "4": ("SF8", 500)}}


def _rate_ok(plan, chan, sf, bw):
    if chan["bandwidth"] != bw or chan["spread-factor"] not in ("multi", sf):
        return False
    wanted = chan.get("data-rate") or "any"
    if plan == "custom":
        return wanted == "any"
    choices = DR[plan]
    if wanted == "any":
        return (sf, bw) in choices.values()
    return choices.get(wanted) == (sf, bw)


def _channel_ok(plan, chan):
    freq, bw = chan["freq"], chan["bandwidth"]
    if not any(_rate_ok(plan, chan, f"SF{i}", bw) for i in range(7, 13)):
        return False
    if plan == "custom":
        return True
    if plan == "EU868":
        return 863000000 + bw*500 <= freq <= 870000000 - bw*500
    if bw == 500:
        start = 903000000 if plan == "US915" else 915900000
        return freq in range(start, start+8*1600000, 1600000)
    start = 902300000 if plan == "US915" else 915200000
    return freq in range(start, start+64*200000, 200000)


def _gateways(node):
    if node.get("gateways", "") in ("", "all"):
        return []
    return _filters(node, "gateways")


def _radio_ref(device, radio):
    return "*" + hashlib.sha256((device[".id"] + "/" + radio).encode()).hexdigest()[:8].upper()


def _radios(tables):
    """Associate a calibration with one enrolled gateway and one RF chain."""
    grouped = {}
    for r in tables[CHANNELS]:
        grouped.setdefault((r["device"], r["radio"]), []).append(r)
    devices = {r["name"]: r for r in tables[DEVICES]}
    overrides = {r[".id"]: r for r in tables.get(RADIOS, [])}
    result, ids = {}, set()
    for pair, group in grouped.items():
        dev, name = pair
        device = devices[dev]
        ref = _radio_ref(device, name)
        if ref in ids:
            raise ValueError("Ambiguous RF chain. Recreate the gateway definition")
        ids.add(ref)
        row = overrides.pop(ref, {})
        if row and (row["gateway-id"].upper() != device["gateway-id"].upper() or row["radio"] != name):
            raise ValueError("Reset the radio before changing its gateway identity")
        live = [c for c in group if not c["disabled"]]
        frequencies = [c["freq"] for c in live or group]
        implied = next((_center(c) for c in live if _center(c) is not None), None)
        center = row.get("center-freq", implied or (max(frequencies)+min(frequencies))//2)
        low = row.get("min-freq", min(*frequencies, center))
        high = row.get("max-freq", max(*frequencies, center))
        offset = row.get("rssi-offset", "0")
        if not re.fullmatch(r"[+-]?[0-9]{1,2}(?:\.[0-9]{1,2})?", offset) or abs(float(offset)) > 30:
            raise ValueError("Use an RSSI correction from -30 through 30 dB, up to two decimal places")
        if (not 100000000 <= low <= center <= high <= 1000000000
                or implied is not None and implied != center
                or any(not low <= c["freq"] <= high or "center-freq" in row and abs(c["freq"] - center) > 1000000
                       for c in live)):
            raise ValueError("Set a consistent receive window, center and offset covering the enabled channels")
        result[pair] = {".id": ref, "device": dev, "name": name, "type": "LoRa", "center-freq": center,
                        "min-freq": low, "max-freq": high, "rssi-offset": offset,
                        "channels": ",".join(str(c["channel"]) for c in live), "calibrated": bool(row)}
    if overrides:
        raise ValueError("Reset radio calibration before moving or removing its last channel")
    return result


def _validate(tables):
    if not 1 <= tables[OPTIONS][0][LIMIT] <= 1024:
        raise ValueError("Choose a history length from 1 to 1024")
    plans = {d["name"]: d.get("channel-plan", "custom") for d in tables[DEVICES]}
    if any(p != "custom" and p not in DR for p in plans.values()):
        raise ValueError("Choose custom, EU868, US915 or AU915")
    options = tables[OPTIONS][0]
    if (options.get("log-device", "all") not in ("", "all", *plans)
            or options.get("log-type", "all") not in ("all", "join", "rejoin", "data")):
        raise ValueError("Select a configured device or all, and a valid log type")
    for path in DEFAULTS:
        if len(tables[path]) > {DEVICES: 8, CHANNELS: 128, SERVERS: 8, NODES: 1024}.get(path, 64):
            raise ValueError("Too many entries for " + path)
    for path in (JOIN, NET):
        for row in tables[path]:
            if row["type"] not in ("whitelist", "blacklist"):
                raise ValueError("Choose whitelist or blacklist")
            _bounds(path, row)
    endpoints = set()
    for row in tables[SERVERS]:
        if row.get("refresh-interval") and not 10 <= row["refresh-interval"] <= 3600:
            raise ValueError("Set statistics forwarding interval to 0 or 10–3600 seconds")
        addr = ipaddress.IPv4Address(row["address"])
        endpoint = (row["address"], row["up-port"])
        if row.get("port", row["up-port"]) != row["up-port"] or row["protocol"] != "udp" or not 1024 <= row["up-port"] <= 65535:
            raise ValueError("Use Semtech UDP on an unprivileged port")
        if ((addr != ipaddress.IPv4Address("127.0.0.1") and
             (not any(addr in net for net in PRIVATE) or addr.packed[-1] in (0, 255)))
                or endpoint == LISTEN or endpoint in endpoints):
            raise ValueError("Choose a unique private unicast endpoint distinct from the listener")
        endpoints.add(endpoint)
        for field, path in (("netid", NET), ("joineui", JOIN)):
            names = _filters(row, field)
            if len(names) > 16 or len(names) != len(set(names)) or set(names) - {r["name"] for r in tables[path]}:
                raise ValueError("Unknown or referenced " + field + " filter")
    ids = set()
    for row in tables[DEVICES]:
        gateway = _hex(row["gateway-id"], 16)
        if gateway in ids or gateway in ("0"*16, "F"*16):
            raise ValueError("Invalid or duplicate gateway EUI")
        ids.add(gateway)
        names = _servers(row)
        if len(names) != len(set(names)) or set(names) - {r["name"] for r in tables[SERVERS]}:
            raise ValueError("Unknown, duplicate or referenced LoRa server")
        if row["forward"] not in ("none", "uplink") or (row["forward"] == "uplink" and not names):
            raise ValueError("Select forward=none or uplink with network-servers")
    channels, centers = set(), {}
    for row in tables[CHANNELS]:
        identity = row["device"], row["channel"]
        if row["device"] not in {r["name"] for r in tables[DEVICES]} or identity in channels:
            raise ValueError("Unknown or referenced device, or duplicate channel")
        channels.add(identity)
        center = _center(row)
        if center is not None and not row["disabled"] and centers.setdefault((row["device"], row["radio"]), center) != center:
            raise ValueError("Enabled channels on a radio must agree on its center frequency")
        if row["channel"] > 15 or not re.fullmatch(r"radio[0-3]", row["radio"]):
            raise ValueError("Choose channel 0–15 and radio0–3")
        if (not 100000000 <= row["freq"] <= 1000000000 or row["bandwidth"] not in (125, 250, 500)
                or not re.fullmatch(r"multi|SF(?:[7-9]|1[0-2])", row["spread-factor"])):
            raise ValueError("Invalid channel frequency, bandwidth or spread factor")
        if not _channel_ok(plans[row["device"]], row):
            raise ValueError("Receive channel does not match the gateway plan and selected regional data rate")
    _radios(tables)
    seen = set()
    for row in tables[NODES]:
        gateways = _gateways(row)
        if len(gateways) != len(set(gateways)) or set(gateways) - plans.keys():
            raise ValueError("Unknown, duplicate or referenced gateway")
        if not row["dev-addr"] and not row["dev-eui"]:
            raise ValueError("Enroll a data or join identity")
        for key, other, width, n in (("dev-addr", "net-id", 8, 6), ("dev-eui", "join-eui", 16, 16)):
            if row[key] or row[other]:
                identity = _hex(row[key], width)
                _hex(row[other], n)
                if identity in seen:
                    raise ValueError("Duplicate enrolled device identifier")
                seen.add(identity)


class _Database(provider.Database):
    def validate_settings(self, data):
        if isinstance(data, dict) and isinstance(data.get("tables"), dict):
            # Schema 1 did not originally store explicit RF windows.
            data["tables"].setdefault(RADIOS, [])
        super().validate_settings(data)


_STORED = {**SCHEMAS, RADIOS: ("", "*radio *gateway-id #center-freq #min-freq #max-freq rssi-offset")}
DB = _Database("iot-lora", _STORED, {**DEFAULTS, RADIOS: {}}, SINGLE, _validate)
validate_settings = DB.validate_settings


def _adjust_radio(verb, attrs):
    fields = dict(attrs)
    ref = fields.pop(".id", "")
    with provider.locked(DB.name):
        tables = DB.load()
        radio = next((r for r in _radios(tables).values() if r[".id"] == ref), None)
        if not radio:
            raise ValueError("Select a configured gateway radio")
        previous = next((r for r in tables[RADIOS] if r[".id"] == ref), None)
        if previous:
            tables[RADIOS].remove(previous)
        if verb == "set" and fields and not fields.keys() - {"center-freq", "min-freq", "max-freq", "rssi-offset"}:
            device = next(r for r in tables[DEVICES] if r["name"] == radio["device"])
            tables[RADIOS].append({".id": ref, "radio": radio["name"], "gateway-id": device["gateway-id"],
                                    **(previous or {}), **fields})
        elif verb != "reset" or fields:
            raise ValueError("Set a radio receive window or reset this calibration")
        document = {"schema": 1, "tables": tables}
        DB.validate_settings(document)
        result = _radios(tables)[radio["device"], radio["name"]]
        _start(tables, {})
        storage._write(DB.path, (json.dumps(document, sort_keys=True) + "\n").encode())
        return result


def _active(tables):
    return any(not r["disabled"] for r in tables[DEVICES])


def _start(tables, previous=None):
    if previous is not None:
        events.discard(DB)
    if _active(tables):
        provider.worker(__file__, DB.name)


def boot():
    if packages.enabled("iot") and DB.path.is_file():
        with provider.locked(DB.name):
            _start(DB.load())


def change(path, verb, attrs):
    packages.require("iot")
    if path == RADIOS:
        return _adjust_radio(verb, attrs)
    if (verb == "clear" and path == TRAFFIC) or (verb == "reset" and path in (SERVERS, DEVICES)):
        if attrs.keys() - {".id"}:
            raise ValueError("Unexpected properties")
        if verb == "reset":
            boot()
        return events.clear(DB, TRAFFIC if verb == "clear" else None)
    if path == SERVERS and "port" in attrs:
        attrs = dict(attrs)
        if "up-port" in attrs and attrs["up-port"] != attrs["port"]:
            raise ValueError("Port and Up Port must agree")
        attrs["up-port"] = attrs.pop("port")
    return DB.change(path, verb, attrs, apply=_start)


def read(path):
    packages.require("iot")
    with provider.locked(DB.name):
        tables = DB.load()
        rows = tables.get(path, [])
        state = events.snapshot(DB)
    if path == TRAFFIC:
        return state.get(path, [])
    if path == RADIOS:
        result = []
        for radio in _radios(tables).values():
            stats = state.get(RADIOS, {}).get(radio[".id"], {})
            result.append({"rx-packets": 0, "rejected": 0, **radio, **stats})
        return result
    for row in rows:
        row.update(state.get(path, {}).get(row[".id"], {}))
        if path == OPTIONS:
            row.setdefault("log-device", "all")
            row.setdefault("log-type", "all")
            row.update({"stored": len(state.get(TRAFFIC, [])), "overwritten": state.get("overwritten", 0),
                        "filtered": state.get("filtered", 0)})
        if path == DEVICES:
            for key in ("rx-packets", "forwarded", "rejected", "crc-errors"):
                row.setdefault(key, 0)
            row["listen-address"] = "127.0.0.1:1700"
            row["channels"] = ",".join(f"{r['channel']}={r['freq']}" for r in tables[CHANNELS]
                                       if r["device"] == row["name"] and not r["disabled"])
            row.setdefault("channel-plan", "custom")
            row["band"] = row["channel-plan"]
            row["active-servers"] = ",".join(s["name"] for s in tables[SERVERS]
                                            if not s["disabled"] and s["name"] in _servers(row)
                                            and row["forward"] == "uplink" and not row["disabled"])
            row.setdefault("plan-rejected", 0)
            row["status"] = "disabled" if row["disabled"] else state.get("status", "waiting")
        if path == SERVERS:
            row.setdefault("refresh-interval", 0)
            row.setdefault("statistics-sent", 0)
            for key in ("sent", "acked", "expired", "errors"):
                row.setdefault(key, 0)
            row["port"] = row["up-port"]
            row["pending"] = row["sent"] - row["acked"] - row["expired"]
            completed = row["sent"] - row["pending"]
            if completed:
                row["ack-percent"] = round(100*row["acked"]/completed, 2)
            row["status"] = ("disabled" if row["disabled"] else "waiting for ACK" if row["pending"] else
                             "degraded" if row["errors"] or row["expired"] else "acknowledged" if row["acked"] else "idle")
        if path in (NODES, CHANNELS):
            row.setdefault("rx-packets", 0)
        if path == NODES:
            row.setdefault("gateways", "all")
            row.setdefault("rejoins", 0)
            row.setdefault("rejected", 0)
        if path in (JOIN, NET):
            field = path.rsplit("/", 1)[1]
            row["servers"] = ",".join(s["name"] for s in tables[SERVERS] if row["name"] in _filters(s, field))
            for key in ("matched", "blocked"):
                row.setdefault(key, 0)
        if path == CHANNELS:
            row.setdefault("data-rate", "any")
            row["type"] = "LoRa"
            row["histogram"] = ",".join(k + "=" + str(v) for k, v in sorted(row.get("histogram", {}).items()))
    return rows


def _number(value, low, high, *, real=False):
    if type(value) not in ((int, float) if real else (int,)) or not low <= value <= high:
        raise ValueError("Invalid uplink parameter")
    return value


def _decode(packet, nodes):
    """Extract only public routing headers. MIC validation belongs to the network server."""
    if not isinstance(packet, dict) or packet.get("modu") != "LORA":
        return None
    data = {k: packet[k] for k in ("tmst", "chan", "rfch", "freq", "stat", "modu", "datr",
                                    "codr", "rssi", "lsnr", "size", "data")}
    _number(data["chan"], 0, 15)
    _number(data["rfch"], 0, 3)
    _number(data["tmst"], 0, 0xffffffff)
    _number(data["freq"], 100, 1000, real=True)
    _number(data["stat"], -1, 1)
    _number(data["rssi"], -255, 64)
    _number(data["lsnr"], -100, 100, real=True)
    _number(data["size"], 12, 255)
    rate = RATE.fullmatch(data["datr"])
    if not rate or data["codr"] not in ("4/5", "4/6", "4/7", "4/8") or len(data["data"]) > 340:
        return None
    frame = base64.b64decode(data["data"], validate=True)
    if len(frame) != data["size"]:
        return None
    if frame[0] == 0 and len(frame) == 23:
        address = frame[9:17][::-1].hex().upper()
        join = frame[1:9][::-1].hex().upper()
        if address not in nodes or nodes[address]["join-eui"].upper() != join:
            return None
        info = {"message-type": "join-request", "join-eui": join, "dev-eui": address,
                "dev-nonce": int.from_bytes(frame[17:19], "little")}
    elif frame[0] == 0xc0 and frame[1] in (0, 1, 2):
        # LoRaWAN 1.1 rejoin. Match both the device and its enrolled
        # JoinEUI (type 1) or home NetID (types 0 and 2).
        width = 8 if frame[1] == 1 else 3
        if len(frame) != 16 + width:
            return None
        key = "join-eui" if width == 8 else "net-id"
        network = frame[2:2+width][::-1].hex().upper()
        address = frame[2+width:10+width][::-1].hex().upper()
        if address not in nodes or nodes[address][key].upper() != network:
            return None
        info = {"message-type": "rejoin-request", "rejoin-type": frame[1], "dev-eui": address, key: network,
                "rejoin-counter": int.from_bytes(frame[-6:-4], "little")}
        if width == 3:
            info["home-net-id"] = network
    elif frame[0] in (0x40, 0x80) and len(frame) >= 12 + (frame[5] & 15):
        address = frame[1:5][::-1].hex().upper()
        if address not in nodes:
            return None
        info = {"message-type": "confirmed-up" if frame[0] == 0x80 else "unconfirmed-up",
                "dev-addr": address, "net-id": nodes[address]["net-id"].upper(),
                "fcnt": int.from_bytes(frame[6:8], "little")}
    else:
        return None
    return data, nodes[address], info, "SF" + rate[1], int(rate[2])


class Relay:
    def __init__(self, session):
        self.session = session
        tables = session.tables
        self.options = tables[OPTIONS][0]
        self.devices = {r["gateway-id"].upper(): r for r in tables[DEVICES] if not r["disabled"]}
        self.channels = {(r["device"], r["channel"]): r for r in tables[CHANNELS] if not r["disabled"]}
        self.nodes = {r[k].upper(): r for r in tables[NODES] if not r["disabled"]
                      for k in ("dev-addr", "dev-eui") if r[k]}
        self.servers = {r["name"]: r for r in tables[SERVERS] if not r["disabled"]}
        self.rules = {(p, r["name"]): (r, _bounds(p, r)) for p in (NET, JOIN) for r in tables[p]}
        self.radios = _radios(tables)
        self.reported = {}
        self.pending = {}

    def counters(self, path, row):
        return self.session.state.setdefault(path, {}).setdefault(row[".id"], Counter())

    def permit(self, server, info):
        path, key, field = (JOIN, "joineui", "join-eui") if "join-eui" in info else (NET, "netid", "net-id")
        checks = []
        for name in _filters(server, key):
            row, bounds = self.rules[path, name]
            matched = any(lo <= info[field] <= hi for lo, hi in bounds)
            counters = self.counters(path, row)
            if matched:
                counters["matched"] += 1
                if row["logging"]:
                    counters["last-match"] = events.utc()
                    counters["last-value"] = info[field]
            checks.append((row["type"], matched, counters))
        denied = [c for kind, match, c in checks if kind == "blacklist" and match]
        required = [(match, c) for kind, match, c in checks if kind == "whitelist"]
        if required and not any(match for match, _ in required):
            denied.extend(c for _, c in required)
        for counters in denied:
            counters["blocked"] += 1
        return not denied

    def gateway_stats(self, device, report):
        # Only accept aggregate packet-forwarder statistics. Coordinates and
        # other information are excluded from logs and forwarding.
        if not isinstance(report, dict):
            return
        stats, public = {}, {}
        for key, field in (("rxnb", "gateway-received"), ("rxok", "gateway-valid"),
                           ("rxfw", "gateway-forwarded"), ("txnb", "tx-packets")):
            value = report.get(key)
            if type(value) is int and 0 <= value <= 0xffffffff:
                stats[field] = value
                public[key] = value
        value = report.get("ackr")
        if type(value) in (int, float) and 0 <= value <= 100:
            stats["ack-rate"] = value
            public["ackr"] = value
        if stats:
            counts = self.counters(DEVICES, device)
            for key, value in stats.items():
                counts[key] = value
            counts["last-stat"] = events.utc()
            return public

    def process(self, device, packet):
        counts = self.counters(DEVICES, device)
        try:
            result = _decode(packet, self.nodes)
        except (KeyError, ValueError, TypeError, OverflowError):
            result = None
        if not result:
            counts["rejected"] += 1
            return
        data, node, info, sf, bw = result
        allowed = _gateways(node)
        if allowed and device["name"] not in allowed:
            self.counters(NODES, node)["rejected"] += 1
            counts["rejected"] += 1
            return
        chan = self.channels.get((device["name"], data["chan"]))
        freq = round(data["freq"] * 1e6)
        plan = device.get("channel-plan", "custom")
        config = self.radios.get((device["name"], "radio" + str(data["rfch"])))
        if (not chan or chan["radio"] != "radio" + str(data["rfch"]) or chan["freq"] != freq
                or not config or not config["min-freq"] <= freq <= config["max-freq"]
                or not _rate_ok(plan, chan, sf, bw)):
            counts["rejected"] += 1
            counts["plan-rejected"] += 1
            if config:
                self.counters(RADIOS, config)["rejected"] += 1
            return
        corrected = round(data["rssi"] + float(config["rssi-offset"]), 2)
        if not -255 <= corrected <= 64:
            counts["rejected"] += 1
            self.counters(RADIOS, config)["rejected"] += 1
            return
        info["raw-rssi-db"] = data["rssi"]
        data["rssi"] = round(corrected)
        if plan in DR:
            info["data-rate"] = next(d for d, value in DR[plan].items() if value == (sf, bw))
        if type(packet.get("crc")) is int and 0 <= packet["crc"] <= 65535:
            info["crc"] = packet["crc"]
        ok = data["stat"] == 1
        if not ok:
            counts["crc-errors"] += 1
            if not self.options["show-crc-errors"]:
                return
        now = events.utc()
        targets = []
        if ok:
            for table, row in ((DEVICES, device), (NODES, node)):
                entry = self.counters(table, row)
                entry["rx-packets"] += 1
                entry["last-seen"] = now
            channel = self.counters(CHANNELS, chan)
            channel["rx-packets"] += 1
            channel.setdefault("histogram", Counter())[sf] += 1
            channel["last-rate"], channel["last-seen"] = data["datr"], now
            channel["snr-min-db"] = min(channel.get("snr-min-db", data["lsnr"]), data["lsnr"])
            channel["snr-max-db"] = max(channel.get("snr-max-db", data["lsnr"]), data["lsnr"])
            observed = self.counters(NODES, node)
            observed["last-gateway"], observed["last-frequency"] = device["name"], freq
            observed["last-rssi"], observed["last-snr"] = corrected, data["lsnr"]
            if "fcnt" in info:
                observed["last-fcnt"] = info["fcnt"]
                observed["data-packets"] += 1
            elif "rejoin-counter" in info:
                observed["rejoins"] += 1
                observed["last-rejoin-counter"] = info["rejoin-counter"]
            else:
                observed["joins"] += 1
            radio = self.counters(RADIOS, config)
            total = radio["rx-packets"] + 1
            avg = radio.get("average-rssi", corrected)
            # Counter.update adds numeric values, so assign metadata directly.
            radio["rx-packets"] = total
            radio["last-seen"], radio["last-freq"] = now, freq
            radio["observed-min-freq"] = min(radio.get("observed-min-freq", freq), freq)
            radio["observed-max-freq"] = max(radio.get("observed-max-freq", freq), freq)
            radio["last-rssi"] = corrected
            radio["min-rssi"] = min(radio.get("min-rssi", corrected), corrected)
            radio["max-rssi"] = max(radio.get("max-rssi", corrected), corrected)
            radio["average-rssi"] = avg + (corrected-avg)/total
            if device["forward"] == "uplink":
                targets = [s for s in _servers(device) if s in self.servers and self.permit(self.servers[s], info)]
        kind = "data" if "dev-addr" in info else "rejoin" if "rejoin-counter" in info else "join"
        if (self.options.get("log-device", "all") not in ("", "all", device["name"])
                or self.options.get("log-type", "all") not in ("all", kind)):
            self.session.state["filtered"] = self.session.state.get("filtered", 0) + 1
            return data, targets
        if ok and self.options["show-payload"] and "dev-addr" in info:
            info["payload"] = data["data"]
        for source, field in (("lsnr_min", "snr-min-db"), ("lsnr_max", "snr-max-db")):
            value = packet.get(source)
            if type(value) in (int, float) and -100 <= value <= 100:
                info[field] = value
        if len(self.session.streams[TRAFFIC]) == self.options[LIMIT]:
            self.session.state["overwritten"] = self.session.state.get("overwritten", 0) + 1
        self.session.record(TRAFFIC, {"type": "rx", "time": now, "gateway-id": device["gateway-id"],
            **info, "major-version": 0, "freq-mhz": data["freq"], "modulation": "LoRa", "bandwidth": bw,
            "datarate": data["datr"], "coderate": data["codr"], "if-chain": data["chan"],
            "crc-status": {1: "ok", -1: "bad", 0: "absent"}[data["stat"]], "counter-us": data["tmst"],
            "device": device["name"], "rf-chain": data["rfch"], "rssi-db": corrected, "snr-db": data["lsnr"],
            "size": data["size"], "servers": ",".join(targets)})
        return data, targets

    def _send(self, output, identity, device, server, payload, *, statistics=False):
        addr = (server["address"], server["up-port"])
        token = secrets.token_bytes(2)
        key = (addr, token)
        stats = self.counters(SERVERS, server)
        if len(self.pending) >= 512 or key in self.pending:
            stats["errors"] += 1
            return False
        if not self.session.current():
            return False
        try:
            output.sendto(b"\x02" + token + identity + payload, addr)
        except OSError:
            stats["errors"] += 1
            return False
        self.pending[key] = (time.monotonic() + 3, stats)
        stats["sent"] += 1
        stats["last-gateway"] = device["name"]
        stats["last-stat" if statistics else "last-data"] = events.utc()
        if statistics:
            stats["statistics-sent"] += 1
        self.counters(DEVICES, device)["last-server"] = server["name"]
        return True

    def receive(self, sock, output):
        raw, source = sock.recvfrom(16385)
        if (not 12 < len(raw) <= 16384 or source[0] != LISTEN[0] or raw[0] != 2 or raw[3] != 0):
            return
        device = self.devices.get(raw[4:12].hex().upper())
        if not device:
            return
        try:
            body = json.loads(raw[12:].decode("utf-8"))
        except (ValueError, RecursionError):
            return
        if not isinstance(body, dict):
            return
        packets = body.get("rxpk", [])
        if not isinstance(packets, list) or len(packets) > 32 or not self.session.current():
            return
        sock.sendto(raw[:3] + b"\x01", source)
        received = self.counters(DEVICES, device)
        received["version"] = "Semtech UDP v2"
        received["last-source"] = source[0]
        report = self.gateway_stats(device, body.get("stat"))
        if report and device["forward"] == "uplink":
            now = time.monotonic()
            report["time"] = time.strftime("%Y-%m-%d %H:%M:%S GMT", time.gmtime())
            payload = json.dumps({"stat": report}, separators=(",", ":")).encode()
            for name in _servers(device):
                server = self.servers.get(name)
                interval = server.get("refresh-interval", 0) if server else 0
                pair = device[".id"], name
                if not interval or now < self.reported.get(pair, 0):
                    continue
                self.reported[pair] = now + interval
                self._send(output, raw[3:12], device, server, payload, statistics=True)
        for packet in packets:
            accepted = self.process(device, packet)
            if not accepted:
                continue
            data, targets = accepted
            if not targets:
                continue
            payload = json.dumps({"rxpk": [data]}, separators=(",", ":")).encode()
            sent = False
            for name in targets:
                if self._send(output, raw[3:12], device, self.servers[name], payload):
                    sent = True
            if sent:
                self.counters(DEVICES, device)["forwarded"] += 1

    def acknowledge(self, sock):
        ack, addr = sock.recvfrom(5)
        if len(ack) == 4 and ack[0] == 2 and ack[3] == 1:
            entry = self.pending.pop((addr, ack[1:3]), None)
            if entry:
                stats = entry[1]
                now = time.monotonic()
                if now > entry[0]:
                    stats["expired"] += 1
                    return
                stats["response-ms"] = round((now + 3 - entry[0]) * 1000, 2)
                stats["acked"] += 1
                stats["last-ack"] = events.utc()

    def expire(self):
        now = time.monotonic()
        while self.pending:
            key = next(iter(self.pending))
            deadline, stats = self.pending[key]
            if deadline > now:
                break
            self.pending.pop(key)
            stats["expired"] += 1


def _serve(session):
    relay = Relay(session)
    with ExitStack() as stack:
        source, upstream = [stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) for _ in range(2)]
        try:
            source.bind(LISTEN)
            upstream.bind(("0.0.0.0", 0))
        except OSError:
            session.save("UDP socket unavailable")
            time.sleep(3)
            return
        source.setblocking(False)
        upstream.setblocking(False)
        while session.current():
            session.save("listening")
            relay.expire()
            ready, _, _ = select.select([source, upstream], [], [], 0.4)
            if source in ready:
                relay.receive(source, upstream)
            if upstream in ready:
                relay.acknowledge(upstream)


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("Expected --worker")
    events.run(DB, OPTIONS, {TRAFFIC: LIMIT}, _active, _serve)
