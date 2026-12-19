# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Managed EoIP and EoIPv6 virtual Ethernet interfaces on Linux TAP."""
import errno
import fcntl
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import socket
import struct
import sys
import time

import openros_network as net
import openros_provider as provider

V4, V6 = "interface/eoip", "interface/eoipv6"
FIELDS = ("*+name *local-address *remote-address *#tunnel-id #mtu mac-address keepalive #dscp "
          "?disabled comment !actual-mtu !running !status !rx-packets !tx-packets !rx-bytes !tx-bytes !drops")
SCHEMAS = {p: (provider.EDIT, FIELDS) for p in (V4, V6)}
HINTS = {p: "Unencrypted Ethernet tunnel. Use trusted endpoints or a protected underlay. "
         "Set both endpoint addresses and a shared tunnel ID. Disable before editing the tunnel. "
         "Keepalive accepts 10s,10 or disabled. " + extra for p, extra in (
         (V4, "Uses IP protocol 47 and IDs 0–65535."), (V6, "Uses next header 97 and IDs 0–4095."))}
DEFAULTS = {p: {"disabled": True, "mtu": 1458 if p == V4 else 1444, "keepalive": "10s,10", "dscp": 0}
            for p in SCHEMAS}
SYS = Path("/sys/class/net")
RUN = Path("/run/openros-eoip")
LIVE = RUN / "state.json"
TUNSETIFF, TUNSETCARRIER = 0x400454ca, 0x400454e2


def _timer(value):
    if value == "disabled":
        return 0, 0
    match = re.fullmatch(r"([0-9]{1,4})(s|m)?,([0-9]{1,3})", value)
    if not match:
        raise ValueError("Use an interval and a retry count, for example 10s,10")
    return (net.number(int(match[1]) * (60 if match[2] == "m" else 1), 1, 3600),
            net.number(match[3], 1, 255))


def _rows(tables):
    return {r["name"]: r for p in SCHEMAS for r in tables[p]}


def _validate(tables):
    seen, names, macs = set(), set(), set()
    for key in SCHEMAS:
        for row in tables[key]:
            name = net.name(row["name"])
            if name in names or name == "lo" or len(names) >= 32:
                raise ValueError("Expected at most 32 distinct EoIP names")
            names.add(name)
            addresses = []
            for field in ("local-address", "remote-address"):
                address = ip.ip_address(row[field])
                if (address.version != (4 if key == V4 else 6) or address.is_multicast or address.is_unspecified
                        or address.is_loopback or address.is_link_local or address.is_reserved
                        or "%" in row[field] or address.version == 6 and address.ipv4_mapped):
                    raise ValueError("Specify two unscoped unicast addresses of the tunnel family")
                addresses.append(address)
            tid = net.number(row["tunnel-id"], 0, 65535 if key == V4 else 4095)
            identity = (*addresses, tid)
            if addresses[0] == addresses[1] or identity in seen or (addresses[1], addresses[0], tid) in seen:
                raise ValueError("Duplicate or reversed tunnel endpoints and ID")
            seen.add(identity)
            mac = row.get("mac-address", "").lower()
            if (not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac)
                    or int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00" or mac in macs):
                raise ValueError("Expected a unique unicast MAC address")
            macs.add(mac)
            net.number(row["mtu"], 576, 9000)
            net.number(row["dscp"], 0, 63)
            _timer(row["keepalive"])


DB = provider.Database("eoip", SCHEMAS, DEFAULTS, set(), _validate)
validate_settings = DB.validate_settings


def _text(path):
    try:
        return path.read_text().strip()
    except OSError:
        return ""


def _owned(row):
    name = row["name"]
    dev = SYS/name
    marker = _text(RUN/name)
    return bool(marker and (dev/"tun_flags").is_file() and marker == row[".id"] + ":" + _text(dev/"ifindex")
                and _text(dev/"ifalias") == "openros-eoip-" + row[".id"][1:])


def owns(name):
    return DB.path.is_file() and name in _rows(DB.load())


def _unused(name):
    cfg = net.load()
    if (any(name in cfg[k] for k in ("ports", "settings", "dhcp", "dhcp-clients", "servers", "queues"))
            or any(r.get("link") == name for r in cfg["links"].values())
            or any(d == name for d, _ in cfg["addresses"])
            or any(r.get("interface") == name for r in cfg["routes"])
            or (SYS/name/"master").exists()):
        raise ValueError("Detach the EoIP interface and remove its network settings first")
    from openros_switching import check_detach
    check_detach({name})


def _configure(row):
    name = row["name"]
    new = not (SYS/name).exists()
    if new:
        if name in net.load()["links"]:
            raise ValueError("Name already assigned in network settings")
        net.command("ip", "tuntap", "add", "dev", name, "mode", "tap")
    elif not _owned(row):
        raise ValueError("EoIP device name is already in use")
    try:
        if new:
            net.command("ip", "link", "set", "dev", name, "alias", "openros-eoip-"+row[".id"][1:])
            net.atomic(RUN/name, row[".id"] + ":" + _text(SYS/name/"ifindex"))
        net.command("ip", "link", "set", "dev", name, "down")
        net.command("ip", "link", "set", "dev", name, "address", row["mac-address"], "mtu", row["mtu"])
        if not row["disabled"]:
            net.command("ip", "link", "set", "dev", name, "up")
    except Exception:
        if new:
            net.command("ip", "tuntap", "del", "dev", name, "mode", "tap")
        raise


def _remove(row):
    if _owned(row):
        net.command("ip", "tuntap", "del", "dev", row["name"], "mode", "tap")
        (RUN/row["name"]).unlink(missing_ok=True)


def _apply(new, old):
    before, after = _rows(old), _rows(new)
    RUN.mkdir(mode=0o700, exist_ok=True)
    for name in before.keys() - after.keys():
        _unused(name)
        _remove(before[name])
    for name, row in after.items():
        if row == before.get(name):
            continue
        try:
            _configure(row)
            if not row["disabled"]:
                provider.worker(__file__, "eoip")
        except Exception:
            if name in before:
                _configure(before[name])
            else:
                _remove(row)
            raise


def change(path, verb, attrs):
    attrs = attrs.copy()
    if verb == "add":
        attrs.setdefault("mac-address", "02:" + secrets.token_bytes(5).hex(":"))
    with provider.locked("network"):
        if verb in ("remove", "set"):
            old = next((r for r in DB.load()[path] if r[".id"] == attrs.get(".id")), None)
            if not old or not old["disabled"] or "name" in attrs:
                raise ValueError("Select a disabled EoIP interface. Its name is fixed")
        return DB.change(path, verb, attrs, apply=_apply)


def prepare():
    """Create ports before bridge membership, but send no traffic yet."""
    if DB.path.exists():
        with provider.locked("eoip"):
            RUN.mkdir(mode=0o700, exist_ok=True)
            for row in _rows(DB.load()).values():
                _configure(row)


def boot():
    if DB.path.exists() and any(not r["disabled"] for r in _rows(DB.load()).values()):
        provider.worker(__file__, "eoip")


def read(path):
    try:
        live = json.loads(LIVE.read_text())
        if time.monotonic() - live["time"] > 5:
            live = {}
    except (OSError, ValueError, KeyError):
        live = {}
    result = DB.read(path)
    for row in result:
        dev = SYS/row["name"]
        stat = live.get(row[".id"], {}) if _owned(row) and not row["disabled"] else {}
        row.update({"actual-mtu": _text(dev/"mtu") if _owned(row) else "", "running": stat.get("up", False),
                    "status": "disabled" if row["disabled"] else stat.get("status", "waiting"),
                    "drops": stat.get("drops", 0)})
        for key in ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes"):
            row[key.replace("_", "-")] = int(_text(dev/"statistics"/key) or "0") if _owned(row) else 0
    return result


def encode(ipv6, tid, frame):
    if ipv6:
        return bytes([(tid >> 8) << 4 | 3, tid & 255]) + frame
    return struct.pack("!HHH", 0x2001, 0x6400, len(frame)) + struct.pack("<H", tid) + frame


def decode(ipv6, tid, payload):
    if ipv6:
        if payload[:2] != encode(True, tid, b""):
            return None
        return payload[2:]
    if len(payload) < 28 or payload[0] >> 4 != 4 or payload[9] != 47:
        return None
    offset = (payload[0] & 15) * 4
    if offset < 20 or len(payload) < offset + 8:
        return None
    frame = payload[offset+8:]
    if payload[offset:offset+8] != encode(False, tid, b"")[:4] + struct.pack("!H", len(frame)) + struct.pack("<H", tid):
        return None
    return frame


class Tunnel:
    def __init__(self, row, selector):
        self.row, self.selector = row, selector
        self.fd, self.sock, self.up = None, None, None
        self.drops, self.last, self.next = 0, 0, 0
        self.interval, self.count = _timer(row["keepalive"])
        self.remote = ip.ip_address(row["remote-address"])
        self.v6 = self.remote.version == 6
        self.limit = row["mtu"] + 22
        self.tid = row["tunnel-id"]
        try:
            self.sock = socket.socket(socket.AF_INET6 if self.v6 else socket.AF_INET, socket.SOCK_RAW,
                                      97 if self.v6 else 47)
            self.sock.setblocking(False)
            self.sock.bind((row["local-address"], 0))
            self.sock.connect((str(self.remote), 0))
            if self.v6:
                self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
                self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_TCLASS, row["dscp"] << 2)
            else:
                self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, row["dscp"] << 2)
            if not _owned(row):
                raise ValueError("Tap unavailable")
            self.fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
            fcntl.ioctl(self.fd, TUNSETIFF, struct.pack("16sH22x", row["name"].encode(), 0x1002))
            self.carrier(not self.interval)
            selector.register(self.sock, selectors.EVENT_READ, self)
            selector.register(self.fd, selectors.EVENT_READ, self)
        except BaseException:
            self.close()
            raise

    def close(self):
        for handle in (self.fd, self.sock):
            if handle is None:
                continue
            if handle in self.selector.get_map():
                self.selector.unregister(handle)
            if handle is self.sock:
                handle.close()
            else:
                os.close(handle)

    def carrier(self, up):
        if self.up != up:
            fcntl.ioctl(self.fd, TUNSETCARRIER, struct.pack("i", int(up)))
            self.up = up

    def transmit(self, frame):
        try:
            self.sock.send(encode(self.v6, self.tid, frame))
        except OSError:
            self.drops += 1

    def tick(self, now):
        if self.interval:
            if now >= self.next:
                self.transmit(b"")
                self.next = now + self.interval
            self.carrier(bool(self.last and now - self.last < self.interval * self.count))

    def process(self, handle):
        if handle == self.fd:
            frame = os.read(self.fd, self.limit+1)
            if self.up and 14 <= len(frame) <= self.limit:
                self.transmit(frame)
            else:
                self.drops += 1
            return
        payload, _, flags, peer = self.sock.recvmsg(self.limit+68)
        if flags & socket.MSG_TRUNC or ip.ip_address(peer[0]) != self.remote:
            return
        frame = decode(self.v6, self.tid, payload)
        if frame is None or len(frame) > self.limit or 0 < len(frame) < 14:
            return
        self.last = time.monotonic()
        self.carrier(True)
        if frame:
            os.write(self.fd, frame)


def serve():
    selector = selectors.DefaultSelector()
    active, next_config = {}, 0
    while True:
        now = time.monotonic()
        if now >= next_config:
            with provider.locked("eoip"):
                wanted = {k: r for k,r in _rows(DB.load()).items() if not r["disabled"]}
                for name, t in list(active.items()):
                    if wanted.get(name) != t.row or not _owned(t.row):
                        active.pop(name).close()
                state = {"time": now}
                for name, row in wanted.items():
                    try:
                        if name not in active:
                            active[name] = Tunnel(row, selector)
                        t = active[name]
                        t.tick(now)
                        state[row[".id"]] = {"up": t.up, "drops": t.drops,
                                             "status": "running" if t.up else "waiting for peer"}
                    except (OSError, ValueError):
                        if name in active:
                            active.pop(name).close()
                        state[row[".id"]] = {"status": "endpoint unavailable"}
                net.atomic(LIVE, json.dumps(state))
            next_config = now + .75
        for key, _ in selector.select(max(0, next_config-time.monotonic())):
            t = key.data
            try:
                t.process(key.fileobj)
            except OSError as exc:
                t.drops += 1
                if exc.errno in (errno.EBADF, errno.ENODEV, errno.EIO):
                    if active.get(t.row["name"]) is t:
                        active.pop(t.row["name"]).close()


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    serve()
