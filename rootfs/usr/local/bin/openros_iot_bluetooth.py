# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Linux Bluetooth management events and short-lived, non-connectable beacons.

This module never powers the controller, initiates discovery, creates a link,
issues a scan request or accesses the BlueZ pairing database.
"""
from contextlib import closing
import ctypes
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
import re
import socket
import struct
import time

import openros_extras as extras
import openros_provider as provider
import openros_storage as storage

BASE = "iot/bluetooth/"
DEVICE, PERIPHERAL, ADS, STRUCT, SCANNERS, REPORTS, ALLOW = (
    BASE + s for s in ("devices", "peripheral-devices", "advertisers", "ad-structures",
                       "scanners", "advertising-reports", "whitelist"))
SCHEMAS = {
    DEVICE: ("reset-counters", "!name !public-address !type !rx-bytes !tx-bytes !rx-errors !tx-errors !rx-events !tx-commands !rx-acl !tx-acl"),
    PERIPHERAL: ("add set remove", "*name *device *address address-type ?persist !storage !source !rssi !last-pdu !beacon-types "
                 "!last-update !packet-count !uuid !major !minor !rssi-at-1m !battery !flags !version !encrypted "
                 "!acc-x !acc-y !acc-z !temperature !uptime !namespace !instance !battery-voltage !advertisements "
                 "!rssi-at-0m !trigger !advertising-flags"),
    ALLOW: (provider.EDIT, "*device address-type *address ?disabled comment !reports !received !duplicates "
                           "!replaced !last-update !last-rssi"),
    SCANNERS: (provider.EDIT, "*device type #interval #window filter-duplicates #duplicate-timeout ?disabled "
                             "!own-address !filter-policy !status !reports !received !duplicates !replaced !outside-window"),
    STRUCT: ("add set remove", "*name *type *data !length !encoded !advertisers"),
    ADS: (provider.EDIT, "*device *ad-structures #minimum-interval #maximum-interval ?disabled !status !bytes "
          "!leases !own-address !lease-expires !remaining-bytes !interval-source"),
    REPORTS: ("clear", "!device !pdu-type !time !epoch-ms !address-type !address !rssi-dbm !length "
              "!advertisement-hex !filter-comment !beacon-types !structures !event-flags !peripheral"),
}
DEFAULTS = {
    PERIPHERAL: {"address-type": "public"},
    ALLOW: {"address-type": "public", "disabled": True},
    SCANNERS: {"type": "passive", "filter-duplicates": "off", "disabled": True},
    STRUCT: {},
    ADS: {"disabled": True},
}
HINTS = {
    DEVICE: "Local Bluetooth adapters and driver counters. Reset Counters resets the selected Linux HCI "
            "statistics for all consumers without restarting the controller.",
    PERIPHERAL: "Give a public or random sensor address a name. Requires a matching whitelist rule. "
                "Persist saves the last decoded measurement on a data disk every minute. Recognizes iBeacon, Eddystone UID/TLM and public "
                "MikroTik tag telemetry. No pairing or connections.",
    ALLOW: "Accept only these addresses on an opted-in local event receiver. Use public or random.",
    SCANNERS: "Passive Linux LE events from enabled whitelist entries. Interval and Window in ms gate local event acceptance. "
              "Choose off, keep-newest, keep-oldest, keep-unique or recent per scanner. Recent uses Duplicate Timeout "
              "in seconds, default 30. Own Address shows the local adapter identity. No controller scanning is initiated.",
    STRUCT: "Use name, short-name, uuid16/32/128 (comma-separated hex), service16/32/128 and manufacturer (wire order hex), "
            "appearance (four hex digits), tx-power (signed dBm), battery (percentage), or flags=04 for LE-only.",
    ADS: "Use a dedicated, already powered LE adapter with Connectable off. Comma-separated structures. "
         "One non-connectable beacon per controller, up to 31 bytes. Set both intervals in ms, "
         "100 to 10240 in steps of five, or both zero for controller defaults. Custom timing needs Linux "
         "extended advertising support. Disabling stops renewal of the 15-second lease.",
    REPORTS: "Latest 128 whitelisted Linux LE reports. Clear removes the volatile observations.",
}
MAC = re.compile(r"(?:[A-F0-9]{2}:){5}[A-F0-9]{2}")
LEASE = 15
SAVED = storage.RW / ".openros-iot-sensors.json"
DUPLICATE_MODES = ("off", "keep-newest", "keep-oldest", "keep-unique", "recent")


def _mode(value):
    # Earlier installations stored a boolean for the rolling, immediately
    # preceding payload comparison. Preserve that distinct behavior on load.
    name = str(value).lower()
    if name in ("1", "yes", "true", "on"):
        return "recent"
    if name in ("0", "no", "false"):
        return "off"
    if name not in DUPLICATE_MODES:
        raise ValueError("Use off, keep-newest, keep-oldest, keep-unique or recent for duplicate filtering")
    return name


class SettingsDatabase(provider.Database):
    def validate_settings(self, data):
        tables = data.get("tables") if isinstance(data, dict) else None
        rows = tables.get(SCANNERS) if isinstance(tables, dict) else None
        if isinstance(rows, list) and len(rows) <= 4:
            for row in rows:
                if isinstance(row, dict) and type(row.get("filter-duplicates")) in (bool, str):
                    row["filter-duplicates"] = _mode(row["filter-duplicates"])
        super().validate_settings(data)


def key(row):
    return row["device"], row["address-type"], row["address"].upper()


def encode(row):
    kind, value = row["type"], row["data"]
    if kind in ("name", "short-name") and value.isprintable() and 1 <= len(value.encode()) <= 29:
        code, data = (9 if kind == "name" else 8), value.encode()
    elif kind in ("uuid16", "uuid32", "uuid128", "appearance"):
        code, size = {"uuid16": (3, 2), "uuid32": (5, 4), "uuid128": (7, 16), "appearance": (0x19, 2)}[kind]
        parts = [part.strip().lower() for part in value.split(",")]
        if (len(parts) != len(set(parts)) or size * len(parts) > 29 or kind == "appearance" and len(parts) != 1
                or any(len(part) != size * 2 or not re.fullmatch(r"[0-9a-f]+", part) for part in parts)):
            raise ValueError("Use distinct fixed-size hexadecimal identifiers fitting one structure")
        data = b"".join(bytes.fromhex(part)[::-1] for part in parts)
    elif kind == "flags" and value == "04":
        code, data = 1, b"\x04"
    elif kind in ("service16", "service32", "service128") and re.fullmatch(r"(?:[0-9a-fA-F]{2}){2,29}", value):
        code, size = {"service16": (0x16, 2), "service32": (0x20, 4), "service128": (0x21, 16)}[kind]
        data = bytes.fromhex(value)
        if len(data) < size:
            raise ValueError("The service identifier is incomplete")
    elif kind == "manufacturer" and re.fullmatch(r"(?:[0-9a-fA-F]{2}){2,29}", value):
        code, data = 0xff, bytes.fromhex(value)
    elif kind == "tx-power" and re.fullmatch(r"-?[0-9]{1,3}", value) and -127 <= int(value) <= 127:
        code, data = 0x0a, struct.pack("b", int(value))
    elif kind == "battery" and re.fullmatch(r"[0-9]{1,3}", value) and int(value) <= 100:
        code, data = 0x16, b"\x0f\x18" + bytes([int(value)])
    else:
        raise ValueError("Unsupported advertising structure type or data")
    return bytes([len(data) + 1, code]) + data


def payload(tables, row):
    names = [n.strip() for n in row["ad-structures"].split(",")]
    fields = {r["name"]: encode(r) for r in tables[STRUCT]}
    if len(names) != len(set(names)) or set(names) - fields.keys():
        raise ValueError("Select distinct existing structures")
    types = [fields[name][1] for name in names]
    if types.count(1) > 1 or 1 in types and types[0] != 1:
        raise ValueError("Supply at most one flags structure and put it first")
    data = b"".join(fields[name] for name in names)
    if not 1 <= len(data) <= 31:
        raise ValueError("An advertising packet must fit 31 bytes")
    return data


def validate(tables):
    for path in DEFAULTS:
        cap = 4 if path in (SCANNERS, ADS) else 64
        if len(tables[path]) > cap:
            raise ValueError(f"At most {cap} records for {path}")
        seen = set()
        for row in tables[path]:
            if path == STRUCT:
                encode(row)
                continue
            dev = row["device"]
            if not re.fullmatch(r"hci(?:0|[1-9]\d{0,3})", dev):
                raise ValueError("Use a Linux controller such as hci0")
            identity = dev
            if path in (PERIPHERAL, ALLOW):
                identity = key(row)
                if (row["address-type"] not in ("public", "random") or not MAC.fullmatch(identity[2])
                        or identity[2] in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF")):
                    raise ValueError("Choose a public or random Bluetooth address")
            if identity in seen:
                raise ValueError("Duplicate controller or sensor")
            seen.add(identity)
            if path == SCANNERS:
                if row["type"] != "passive":
                    raise ValueError("Only passive event reception is supported")
                _mode(row["filter-duplicates"])
                if not 1 <= row.get("duplicate-timeout", 30) <= 3600:
                    raise ValueError("Choose a duplicate timeout of 1–3600 seconds")
                if not 250 <= row.get("window", row.get("interval", 1000)) <= row.get("interval", 1000) <= 60000:
                    raise ValueError("Use 250–60000 ms and a window no longer than the interval")
            if path == ADS:
                payload(tables, row)
                _intervals(row)
    allowed = {key(row) for row in tables[ALLOW]}
    if any(key(row) not in allowed for row in tables[PERIPHERAL]):
        raise ValueError("Create a matching whitelist record for each named sensor")


def _control():
    # Some CPython versions only support raw HCI device addresses in bind().
    # Bind this socket explicitly to HCI_DEV_NONE, HCI_CHANNEL_CONTROL.
    sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_RAW, socket.BTPROTO_HCI)
    try:
        bind = ctypes.CDLL(None, use_errno=True).bind
        bind.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        bind.restype = ctypes.c_int
        addr = struct.pack("=HHH", socket.AF_BLUETOOTH, 0xffff, 3)
        if bind(sock.fileno(), addr, len(addr)) < 0:
            raise OSError(ctypes.get_errno(), "Bluetooth management unavailable")
        return sock
    except Exception:
        sock.close()
        raise


def _receive(sock):
    data = sock.recv(4096)
    if len(data) < 6:
        return None, None, b""
    event, index, length = struct.unpack_from("<HHH", data)
    if length != len(data) - 6:
        return None, None, b""
    return event, index, data[6:]


def _command(sock, index, op, data=b""):
    sock.settimeout(1)
    sock.sendall(struct.pack("<HHH", op, index, len(data)) + data)
    end = time.monotonic() + 2
    while time.monotonic() < end:
        event, device, body = _receive(sock)
        if event not in (1, 2) or device != index or len(body) < 3:
            continue
        opcode, status = struct.unpack_from("<HB", body)
        if opcode != op:
            continue
        if status:
            raise ValueError(f"Controller declined request ({status})")
        if event == 1:
            return body[3:]
    raise TimeoutError("Bluetooth management timed out")


def _intervals(row):
    low, high = row.get("minimum-interval", 0), row.get("maximum-interval", 0)
    if low == high == 0:
        return None
    if not 100 <= low <= high <= 10240 or low % 5 or high % 5:
        raise ValueError("Choose ordered advertising intervals of 100–10240 ms in steps of 5, or set both to 0")
    return low * 8 // 5, high * 8 // 5


def _advertise(row, packet):
    index = int(row["device"][3:])
    with closing(_control()) as sock:
        info = _command(sock, index, 4)
        if len(info) < 17:
            raise ValueError("Missing controller settings")
        settings = struct.unpack_from("<I", info, 13)[0]
        if settings & 0x201 != 0x201 or settings & 0x402:
            raise ValueError("Requires powered LE with Connectable and global Advertising off")
        features = _command(sock, index, 0x3d)
        if len(features) < 8 or not features[6] or features[4] < len(packet):
            raise ValueError("Controller has no suitable advertising slot")
        if features[7]:
            raise ValueError("Advertising slot is occupied")
        # A finite timeout ensures that a stopped worker leaves no ongoing
        # beacon. Never remove, or intentionally overwrite, another instance.
        timing = _intervals(row)
        if timing:
            # ADD_EXT_ADV_PARAMS / DATA, with explicit timeout and intervals.
            # Never silently replace requested timing with controller defaults.
            flags = (1 << 13) | (1 << 14)
            if struct.unpack_from("<I", features)[0] & flags != flags:
                raise ValueError("Controller cannot guarantee advertising timeout and interval settings")
            request = struct.pack("<BIHHIIb", 1, flags, 0, LEASE, *timing, 127)
            response = _command(sock, index, 0x54, request)
            if len(response) != 4 or response[0] != 1 or response[2] < len(packet):
                raise ValueError("Advertising data exceeds the granted parameter slot")
            request = struct.pack("<BBB", 1, len(packet), 0) + packet
            result = _command(sock, index, 0x55, request)
        else:
            request = struct.pack("<BIHHBB", 1, 0, 0, LEASE, len(packet), 0) + packet
            result = _command(sock, index, 0x3e, request)
        if result != b"\x01":
            raise ValueError("Unexpected controller reply")
        return info[:6][::-1].hex(":").upper()


def _report(device, data, allow):
    if len(data) < 14:
        return None
    raw, addr_type, rssi, flags, length = struct.unpack_from("<6sBbIH", data)
    if addr_type not in (1, 2) or length != len(data) - 14 or length > 255:
        return None
    address = raw[::-1].hex(":").upper()
    kind = "public" if addr_type == 1 else "random"
    rule = allow.get((device, kind, address))
    if not rule:
        return None
    stamp = datetime.now(timezone.utc)
    return {"device": device, "pdu-type": "le-device-found", "event-flags": flags, "time": stamp.isoformat(timespec="milliseconds"),
            "epoch-ms": int(stamp.timestamp() * 1000), "address": address, "address-type": kind,
            "rssi-dbm": rssi if rssi != 127 else "", "length": length, "advertisement-hex": data[14:].hex(),
            "filter-comment": rule.get("comment", "")[:96]}


def _fields(packet):
    pos = 0
    while pos < len(packet):
        size = packet[pos]
        if size < 1 or pos + size >= len(packet):
            break
        yield packet[pos+1], packet[pos+2:pos+1+size]
        pos += size + 1


def _tag(out, data):
    out.update(version=data[2], encrypted=bool(data[3] & 1))
    if out["encrypted"] or data[2] != 1:
        return
    x, y, z, temp, seconds, flags, battery = struct.unpack_from("<hhhhIBB", data, 6)
    names = ("reed-switch", "tilt", "free-fall", "impact-x", "impact-y", "impact-z", "accelerometer-disabled")
    out.update(uptime=seconds, flags=flags, trigger=",".join(n for i, n in enumerate(names) if flags & (1 << i)))
    if not flags & 64:
        out.update({"acc-x": x / 256, "acc-y": y / 256, "acc-z": z / 256})
    if temp != -32768:
        out["temperature"] = temp / 256
    if battery <= 100:
        out["battery"] = battery


def _details(report):
    from uuid import UUID
    out = {"rssi": report["rssi-dbm"], "last-pdu": report["pdu-type"], "last-update": report["time"]}
    kinds = []
    for kind, payload_data in _fields(bytes.fromhex(report["advertisement-hex"])):
        if kind == 1 and payload_data:
            out["advertising-flags"] = payload_data[0]
            out.setdefault("flags", payload_data[0])
        if kind == 0xff and len(payload_data) == 20 and payload_data[:2] == b"\x4f\x09":
            kinds.append("MikroTik")
            _tag(out, payload_data)
        if kind == 0x16 and payload_data[:2] == b"\xaa\xfe":
            if len(payload_data) in (20, 22) and payload_data[2] == 0:
                kinds.append("Eddystone-UID")
                out.update({"namespace": payload_data[4:14].hex(), "instance": payload_data[14:20].hex(),
                            "rssi-at-0m": struct.unpack_from("b", payload_data, 3)[0]})
            elif len(payload_data) == 16 and payload_data[2:4] == b"\x20\x00":
                kinds.append("Eddystone-TLM")
                voltage, temp, count, time_ds = struct.unpack_from(">HhII", payload_data, 4)
                out.update(version=0, encrypted=False, advertisements=count, uptime=time_ds / 10)
                if voltage:
                    out["battery-voltage"] = voltage
                if temp != -32768:
                    out["temperature"] = temp / 256
        if kind == 0xff and len(payload_data) >= 25 and payload_data.startswith(b"\x4c\x00\x02\x15"):
            kinds.append("iBeacon")
            out["uuid"] = str(UUID(bytes=payload_data[4:20]))
            out["major"], out["minor"], out["rssi-at-1m"] = struct.unpack_from(">HHb", payload_data, 20)
        if kind == 0x16 and len(payload_data) >= 3 and payload_data[:2] == b"\x0f\x18" and payload_data[2] <= 100:
            kinds.append("battery")
            out["battery"] = payload_data[2]
    out["beacon-types"] = ",".join(kinds)
    return out


def _measurement(report, pair):
    # TLM and UID normally alternate. The per-sensor cache contains decoded
    # fields only and remains independent of report replacement and eviction.
    out = _details(report)
    kind = out["beacon-types"]
    if kind in ("Eddystone-UID", "Eddystone-TLM"):
        now = report["epoch-ms"]
        pair[kind] = now, out
        other = "Eddystone-TLM" if kind == "Eddystone-UID" else "Eddystone-UID"
        if other in pair:
            at, previous = pair[other]
            if 0 <= now - at <= 30000:
                return {**previous, **out, "beacon-types": "Eddystone-UID,Eddystone-TLM"}
            del pair[other]
    return out


def _peripheral(reports):
    pair, current = {}, {}
    for report in reports:
        current = _measurement(report, pair)
    return current


def _hci(row, reset=False):
    # Linux x86 HCI socket ABI. Issue only GETDEVINFO and the statistics-only
    # RESTAT operation. The socket is never bound to a device or used for I/O.
    if os.uname().machine not in ("x86_64", "i686", "i586"):
        raise ValueError("HCI counter operations require the x86 Linux ABI")
    index = int(row["name"][3:])
    if not 0 <= index < 65535:
        raise ValueError("Invalid controller index")
    layout = struct.Struct("@H8s6sIB8sIIIHHHH10I")
    buf = bytearray(layout.size)
    struct.pack_into("@H", buf, 0, index)
    with socket.socket(socket.AF_BLUETOOTH, socket.SOCK_RAW, socket.BTPROTO_HCI) as sock:
        fcntl.ioctl(sock, 0x800448d3, buf, True)
        data = layout.unpack(buf)
        if data[0] != index or data[1].rstrip(b"\0") != row["name"].encode("ascii"):
            raise ValueError("Controller changed")
        if reset:
            fcntl.ioctl(sock, 0x400448cc, index)
            return
    if any(data[2]):
        row["public-address"] = data[2][::-1].hex(":").upper()
    stats = ("rx-errors", "tx-errors", "tx-commands", "rx-events", "tx-acl", "rx-acl", "", "", "rx-bytes", "tx-bytes")
    row.update({k: v for k, v in zip(stats, data[-10:]) if k})


def reset_counters(attrs):
    if attrs.keys() != {".id"}:
        raise ValueError("Select one Bluetooth controller")
    row = next((r for r in extras._bluetooth() if r[".id"] == attrs[".id"]), None)
    if row is None:
        raise ValueError("Unknown Bluetooth controller")
    try:
        _hci(row, reset=True)
    except (OSError, AttributeError):
        raise ValueError("Controller statistics reset unavailable") from None
    return {".id": row[".id"], "reset": True}


def _identity(row):
    return hashlib.sha256(repr((row[".id"], key(row))).encode()).hexdigest()


def _eligible(tables):
    allowed = {key(row) for row in tables[ALLOW] if not row["disabled"]}
    return {_identity(row) for row in tables[PERIPHERAL] if row.get("persist") and key(row) in allowed}


def _stored(tables):
    fields = {field.lstrip("!") for field in SCHEMAS[PERIPHERAL][1].split() if field.startswith("!")}
    try:
        records = json.loads(storage._read(SAVED, 128 << 10))
        if not isinstance(records, dict):
            return {}
        return {k: {name:v for name, v in records[k].items() if name in fields and
                    type(v) in (str, bool, int, float) and len(str(v)) <= 200 and str(v).isprintable()}
                for k in _eligible(tables) if isinstance(records.get(k), dict)}
    except (ValueError, OSError, RecursionError):
        return {}


def archive(tables, state, clear=False):
    """Called while the IoT provider lock excludes whitelist edits and clears."""
    if not storage.status()["persistent"]:
        return
    if clear:
        SAVED.unlink(missing_ok=True)
        return
    existing = _stored(tables)
    for ident in _eligible(tables):
        current = state.get("sensors", {}).get(ident)
        if current:
            existing[ident] = current
    if existing:
        raw = json.dumps(existing, separators=(",", ":"), allow_nan=False).encode()
        try:
            if storage._read(SAVED, 128 << 10) == raw:
                return
        except (OSError, ValueError):
            pass
        storage._write(SAVED, raw)
    else:
        SAVED.unlink(missing_ok=True)


def read(path, tables, state):
    if path == DEVICE:
        from pathlib import Path
        rows = extras._bluetooth()
        for row in rows:
            folder = Path("/sys/class/bluetooth") / row["name"] / "statistics"
            for field, item in (("rx-events", "evt_rx"), ("tx-commands", "cmd_tx"),
                                ("rx-acl", "acl_rx"), ("tx-acl", "acl_tx")):
                row[field] = extras._text(folder / item)
            try:
                _hci(row)
            except (ValueError, OSError, AttributeError):
                pass
        return rows
    reports = state.get("reports", [])
    if path == REPORTS:
        labels = {key(row):row["name"] for row in tables[PERIPHERAL]}
        return [{**r, "peripheral": labels.get(key(r), ""), "beacon-types": _details(r)["beacon-types"],
                 "structures": ",".join(f"{code:02x}" for code, _ in _fields(bytes.fromhex(r["advertisement-hex"])))}
                for r in reversed(reports)]
    saved = {}
    if path == PERIPHERAL and _eligible(tables):
        try:
            if storage.status()["persistent"]:
                saved = _stored(tables)
        except (ValueError, OSError):
            pass
    result = []
    for row in tables[path]:
        fields = {}
        if path == STRUCT:
            data = encode(row)
            fields = {"length": len(data), "encoded": data.hex(), "advertisers": ",".join(
                r["device"] for r in tables[ADS] if row["name"] in [s.strip() for s in r["ad-structures"].split(",")])}
        if path == ADS:
            fields = {"bytes": len(payload(tables, row)), **state.get("advertisers", {}).get(row["device"], {})}
            fields.pop("lease-until", None)
            fields["interval-source"] = "configured" if _intervals(row) else "controller"
            fields["remaining-bytes"] = 31 - fields["bytes"]
            fields.setdefault("status", "disabled" if row["disabled"] else "waiting")
        if path == SCANNERS:
            fields = {"status": "disabled" if row["disabled"] else state.get("receiver", "waiting"),
                      "filter-policy": "whitelist", "filter-duplicates": _mode(row["filter-duplicates"]),
                      "reports": sum(r["device"] == row["device"] for r in reports),
                      **state.get("scanners", {}).get(row["device"], {})}
            controller = {"name": row["device"]}
            try:
                _hci(controller)
                if "public-address" in controller:
                    fields["own-address"] = controller["public-address"]
            except (ValueError, OSError, AttributeError):
                if not row["disabled"]:
                    fields["status"] = "adapter information unavailable"
        if path in (PERIPHERAL, ALLOW):
            matched = [r for r in reports if key(r) == key(row)]
            if path == ALLOW:
                fields = {"reports": len(matched), **state.get("allowed", {}).get(row[".id"], {})}
            else:
                ident = _identity(row)
                current = state.get("sensors", {}).get(ident)
                fields = {"packet-count": 0, "persist": row.get("persist", False), **(current or saved.get(ident, {})),
                          "source": "live" if current and state.get("receiver") != "stale" else "stale" if current else
                                    "saved" if ident in saved else "waiting",
                          "storage": "memory" if not row.get("persist") else
                                     "saved" if ident in saved else state.get("storage", "pending")}
        result.append({**row, **fields})
    return result


class Receiver:
    def __init__(self, tables):
        self.scanners = {row["device"]: row for row in tables[SCANNERS] if not row["disabled"]}
        self.sensors = {key(r):_identity(r) for r in tables[PERIPHERAL]}
        self.start = time.monotonic()
        self.allowed = {key(row): row for row in tables[ALLOW] if not row["disabled"] and row["device"] in self.scanners}
        self.ads = [(r, payload(tables, r)) for r in tables[ADS] if not r["disabled"]]
        self.sock = None
        self.state = {"reports": [], "advertisers": {}, "sensors": {}, "scanners": {}, "allowed": {}}
        self.last = {}
        self.pairs = {}
        self.due = {}
        self.sequence = 0

    def close(self):
        if self.sock:
            self.sock.close()
            self.sock = None

    def clear(self):
        # Discard any queued events that predate the management clear.
        self.close()
        for field in ("reports", "sensors", "scanners", "allowed"):
            self.state[field].clear()
        self.last.clear()
        self.pairs.clear()

    def _retain(self, row, config, now):
        identity = key(row)
        mode = _mode(config["filter-duplicates"])
        fingerprint = row["advertisement-hex"]
        reports = self.state["reports"]
        replaced = False
        if mode == "recent":
            previous, at = self.last.get(identity, ("", -3601))
            if previous == fingerprint and now - at < config.get("duplicate-timeout", 30):
                return "duplicates"
            self.last[identity] = fingerprint, now
        elif mode != "off":
            for index, previous in enumerate(reports):
                if key(previous) != identity:
                    continue
                if mode == "keep-newest":
                    del reports[index]
                    replaced = True
                    break
                if mode == "keep-oldest" or previous["advertisement-hex"] == fingerprint:
                    return "duplicates"
        self.sequence += 1
        reports.append(extras._row(REPORTS, self.sequence, **row))
        if len(reports) > 128:
            del reports[0]
        return "replaced" if replaced else None

    def _ingest(self):
        if not self.allowed:
            self.state["receiver"] = "no enabled whitelist"
            return
        if not self.sock:
            self.sock = _control()
            self.sock.setblocking(False)
        self.state["receiver"] = "listening for existing events"
        for _ in range(64):
            try:
                event, index, body = _receive(self.sock)
            except BlockingIOError:
                return
            device = "hci" + str(index)
            if event != 0x12 or device not in self.scanners:
                continue
            row = _report(device, body, self.allowed)
            if not row:
                continue
            k = key(row)
            now = time.monotonic()
            config = self.scanners[device]
            counters = self.state["scanners"].setdefault(device, {"received": 0, "outside-window": 0,
                                                                   "duplicates": 0, "replaced": 0})
            interval = config.get("interval", 1000)
            if ((now-self.start) * 1000) % interval >= config.get("window", interval):
                counters["outside-window"] += 1
                continue
            counters["received"] += 1
            summary = self.state["allowed"].setdefault(self.allowed[k][".id"], {"received": 0, "duplicates": 0,
                                                                                "replaced": 0})
            summary["received"] += 1
            summary.update({"last-update": row["time"], "last-rssi": row["rssi-dbm"]})
            outcome = self._retain(row, config, now)
            if outcome:
                counters[outcome] += 1
                summary[outcome] += 1
            if k in self.sensors:
                measurement = _measurement(row, self.pairs.setdefault(k, {}))
                self.state["sensors"][self.sensors[k]] = {**measurement, "packet-count": summary["received"]}

    def tick(self, current):
        try:
            self._ingest()
        except (OSError, AttributeError):
            self.close()
            self.state["receiver"] = "controller events unavailable"
        for row, data in self.ads:
            dev = row["device"]
            if self.due.get(dev, 0) > time.monotonic() or not current():
                continue
            status = self.state["advertisers"].setdefault(dev, {"leases": 0})
            try:
                status["own-address"] = _advertise(row, data)
                status["leases"] += 1
                status["lease-expires"] = datetime.fromtimestamp(time.time() + LEASE, timezone.utc).isoformat(timespec="seconds")
                status["lease-until"] = time.monotonic() + LEASE
                status["status"] = "lease accepted"
                self.due[dev] = time.monotonic() + LEASE + 0.2
            except (OSError, ValueError, AttributeError) as error:
                status["status"] = str(error) if isinstance(error, ValueError) else "controller unavailable"
                self.due[dev] = time.monotonic() + 5
