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

import openros_names as names
import openros_network as net
import openros_provider as provider

V4, V6 = "interface/eoip", "interface/eoipv6"
FIELDS = ("*name local-address *remote-address *#tunnel-id #mtu mac-address keepalive dscp {}arp arp-timeout ?clamp-tcp-mss ipsec-secret "
          "?disabled comment !actual-mtu !running !status !rx-packets !tx-packets !rx-bytes !tx-bytes !drops")
SCHEMAS = {V4: (provider.EDIT, FIELDS.format("dont-fragment ?allow-fast-path ")), V6: (provider.EDIT, FIELDS.format(""))}
SECRET_FIELDS = {path: {"ipsec-secret"} for path in SCHEMAS}
HINTS = {p: "Ethernet tunnel. It is encrypted only with an ipsec-secret, which both ends need. "
         "Both ends need the same tunnel ID. MTU 0 uses the size that fits. "
         "Without a local address the route to the peer decides. "
         "Keepalive accepts 10s,10 or disabled. " + extra for p, extra in (
         (V4, "Uses IP protocol 47 and IDs 0–65535."),
         (V6, "Uses next header 97 and IDs 0–4095."))}
SIZE = {V4: 1458, V6: 1444}
DEFAULTS = {p: {"disabled": False, "mtu": 0, "keepalive": "10s,10", "dscp": "inherit"} for p in SCHEMAS}
# Options that entries of earlier versions lack.
LATER = {"dont-fragment": "no", "allow-fast-path": True, "arp": "enabled", "arp-timeout": "auto", "clamp-tcp-mss": True}
SYS = Path("/sys/class/net")
RUN = Path("/run/openros-eoip")
LIVE = RUN / "state.json"
# The addresses that the worker may send to for the names of other ends: {entry: address}.
ENDS = RUN / "ends.json"
TUNSETIFF, TUNSETCARRIER = 0x400454ca, 0x400454e2
IP_MTU_DISCOVER, IP_PMTUDISC_DONT, IP_PMTUDISC_DO = 10, 0, 2


def _timer(value):
    if value == "disabled":
        return 0, 0
    match = re.fullmatch(r"(?:([0-9]{1,2})h)?(?:([0-9]{1,4})m)?(?:([0-9]{1,4})s?)?,([0-9]{1,3})", value)
    if not match or not any(match.groups()[:3]):
        raise ValueError("Use an interval and a retry count, for example 10s,10")
    hours, minutes, seconds = (int(part or 0) for part in match.groups()[:3])
    return net.number(hours * 3600 + minutes * 60 + seconds, 1, 3600), net.number(match[4], 1, 255)


def _size(row):
    return row["mtu"] or SIZE[V6 if row["family"] == 6 else V4]


def _rows(tables):
    return {r["name"]: {**r, "family": 6 if p == V6 else 4} for p in SCHEMAS for r in tables[p]}


def _validate(tables):
    seen, taken, macs = set(), set(), set()
    for key in SCHEMAS:
        for row in tables[key]:
            far = row["remote-address"]
            name = net.name(row["name"])
            if name in taken or name == "lo" or len(taken) >= 32:
                raise ValueError("Expected at most 32 distinct EoIP names")
            taken.add(name)
            addresses = []
            for field in ("local-address", "remote-address"):
                if field == "local-address" and row.get(field, "") in ("", "0.0.0.0", "::"):
                    addresses.append("")
                    continue
                if field == "remote-address" and names.is_name(far):
                    addresses.append(far.lower().rstrip("."))
                    continue
                try:
                    address = ip.ip_address(row[field])
                except ValueError:
                    raise ValueError(f"{row[field]} is neither an address nor a DNS name") from None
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
            if row["mtu"]:
                net.number(row["mtu"], 576, 9000)
            if row["dscp"] != "inherit":
                net.number(row["dscp"], 0, 63)
            if row.get("dont-fragment", "no") not in ("no", "inherit"):
                raise ValueError("Use dont-fragment=no or inherit")
            if row.get("arp", "enabled") not in ("enabled", "disabled", "proxy-arp", "local-proxy-arp"):
                raise ValueError("Use arp=enabled, disabled, proxy-arp or local-proxy-arp")
            _timer(row["keepalive"])
            if key == V4 and row.get("ipsec-secret") and row.get("allow-fast-path", True):
                raise ValueError("Fast path and IPsec do not go together. Set allow-fast-path=no")


class Store(provider.Database):
    def validate_settings(self, data):
        for rows in data["tables"].values() if isinstance(data, dict) and isinstance(data.get("tables"), dict) else ():
            for row in rows if isinstance(rows, list) else ():
                # Earlier versions kept a number here.
                if isinstance(row, dict) and type(row.get("dscp")) is int:
                    row["dscp"] = str(row["dscp"])
        super().validate_settings(data)


DB = Store("eoip", SCHEMAS, DEFAULTS, set(), _validate, secrets_map=SECRET_FIELDS)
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
    from openros_interfaces import set_arp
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
        net.command("ip", "link", "set", "dev", name, "address", row["mac-address"], "mtu", str(_size(row)))
        net.command("ip", "link", "set", "dev", name, "down" if row["disabled"] else "up")
        set_arp(name, {key: row.get(key, LATER[key]) for key in ("arp", "arp-timeout")})
    except Exception:
        if new:
            net.command("ip", "tuntap", "del", "dev", name, "mode", "tap")
        raise


def _remove(row):
    if _owned(row):
        # The worker may have the device open. It closes it when it sees that the device is gone.
        net.command("ip", "link", "del", "dev", row["name"])
        (RUN/row["name"]).unlink(missing_ok=True)


def _rename(row, name):
    """Give the device of row another name. It keeps its number and its marker."""
    if _owned(row):
        _unused(row["name"])
        net.command("ip", "link", "set", "dev", row["name"], "name", net.name(name))
        (RUN/row["name"]).rename(RUN/name)


def _sealed(rows):
    """The tunnels with an ipsec-secret that are on, as openros_ipsec takes them."""
    return {name: {"secret": row["ipsec-secret"], "remote": row["remote-address"], "port": "any",
                   "protocols": ["etherip" if row["family"] == 6 else "gre"], "family": row["family"],
                   **({"local": row["local-address"]} if row.get("local-address", "") not in ("", "0.0.0.0", "::") else {})}
            for name, row in rows.items() if row.get("ipsec-secret") and not row["disabled"]}


def _settle(rows):
    """Tell the worker where the names of other ends are now. A tunnel without an entry sends nothing."""
    from openros_ipsec import covers
    ends, taken = {}, set()
    for row in rows.values():
        address = ip.ip_address(row["remote-address"]) if not names.is_name(row["remote-address"]) else None
        if address:
            taken.add((address, row["tunnel-id"]))
    for name, row in rows.items():
        far, item = row["remote-address"], "eoip " + name
        if not names.is_name(far) or row["disabled"]:
            names.tell(item)
            continue
        address, trouble = names.current(far, row["family"]), None
        if address:
            place = ip.ip_address(address), row["tunnel-id"]
            if place in taken:
                trouble = f"another tunnel has the address {address} and this tunnel ID"
            elif row.get("local-address") and place[0] == ip.ip_address(row["local-address"]):
                trouble = f"the address {address} is this end of the tunnel"
            elif row.get("ipsec-secret") and not covers("eoip", name):
                trouble = f"IPsec cannot protect it at the address {address}"
            else:
                ends[row[".id"]] = address
                taken.add(place)
        names.tell(item, trouble)
    if ends != _ends():
        net.atomic(ENDS, json.dumps(ends))


def _ends():
    try:
        return json.loads(ENDS.read_text())
    except (OSError, ValueError):
        return {}


def called():
    """The names of the tunnels that are on, for openros_names."""
    return [(row["remote-address"], row["family"]) for row in _rows(DB.load()).values()
            if not row["disabled"] and names.is_name(row["remote-address"])]


def follow():
    """Take the tunnels to the addresses that their names have now."""
    with provider.locked("network"), provider.locked("eoip"):
        RUN.mkdir(mode=0o700, exist_ok=True)
        _settle(_rows(DB.load()))


def _apply(new, old):
    from openros_interfaces import clamp
    from openros_ipsec import moving, tunnels
    names = {row[".id"]: row["name"] for row in _rows(new).values()}
    moved = [(row, names[row[".id"]]) for row in _rows(old).values() if names.get(row[".id"], row["name"]) != row["name"]]
    RUN.mkdir(mode=0o700, exist_ok=True)
    for row, name in moved:
        if (SYS/name).exists():
            raise ValueError("An interface has this name already")
        _rename(row, name)
    before = {names.get(row[".id"], name): {**row, "name": names.get(row[".id"], name)} for name, row in _rows(old).items()}
    after = _rows(new)
    try:
        tunnels("eoip", moving(_sealed(before), _sealed(after)))
        _settle(after)
        _change(before, after)
    except Exception:
        for row, name in moved:
            _rename({**row, "name": name}, row["name"])
        tunnels("eoip", _sealed(_rows(old)))
        _settle(_rows(old))
        raise
    tunnels("eoip", _sealed(after))
    clamp(net.load(), list(after.values()))


def _change(before, after):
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
        return DB.change(path, verb, attrs, apply=_apply)


def prepare():
    """Create ports before bridge membership, but send no traffic yet."""
    if DB.path.exists():
        with provider.locked("eoip"):
            RUN.mkdir(mode=0o700, exist_ok=True)
            for row in _rows(DB.load()).values():
                _configure(row)
            from openros_interfaces import clamp
            clamp(net.load())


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
    result, family = DB.read(path), 6 if path == V6 else 4
    private = {row[".id"] for row in DB.load()[path] if row.get("ipsec-secret")}
    for row in result:
        row["has-ipsec-secret"] = row[".id"] in private
        for key, value in LATER.items():
            if key not in ("dont-fragment", "allow-fast-path") or path == V4:
                row.setdefault(key, value)
        dev = SYS/row["name"]
        stat = live.get(row[".id"], {}) if _owned(row) and not row["disabled"] else {}
        row.update({"actual-mtu": _text(dev/"mtu") if _owned(row) else "", "running": stat.get("up", False),
                    "status": "disabled" if row["disabled"] else stat.get("status", "waiting"),
                    "drops": stat.get("drops", 0)})
        if names.is_name(row["remote-address"]):
            if not row["disabled"] and (reason := names.why(row["remote-address"], family, "eoip " + row["name"])):
                row["status"] = "waiting: " + reason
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
        self.limit = _size(row) + 22
        self.tid = row["tunnel-id"]
        self.dscp = None if row["dscp"] == "inherit" else int(row["dscp"]) << 2
        self.whole = row.get("dont-fragment", "no") == "inherit"
        # What the socket marks its packets with: the type of service and whether they may be split.
        self.marks = {}
        try:
            self.sock = socket.socket(socket.AF_INET6 if self.v6 else socket.AF_INET, socket.SOCK_RAW,
                                      97 if self.v6 else 47)
            self.sock.setblocking(False)
            if row.get("local-address", "") not in ("", "0.0.0.0", "::"):
                self.sock.bind((row["local-address"], 0))
            self.sock.connect((str(self.remote), 0))
            self.here = self.sock.getsockname()[0]
            if self.v6:
                self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
            self.mark(b"")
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

    def moved(self):
        """Whether the way to the other end starts at another address of this router now. The socket would keep the one it had."""
        if self.row.get("local-address", "") not in ("", "0.0.0.0", "::"):
            return False
        try:
            with socket.socket(self.sock.family, socket.SOCK_DGRAM) as probe:
                probe.connect((str(self.remote), 9))
                return probe.getsockname()[0] != self.here
        except OSError:
            return False  # There is no way at all for now.

    def carrier(self, up):
        if self.up != up:
            fcntl.ioctl(self.fd, TUNSETCARRIER, struct.pack("i", int(up)))
            self.up = up

    def mark(self, frame):
        """Set the marks of the next packet. Those that the tunnel passes on come from the packet inside."""
        tos, whole = self.dscp or 0, False
        if frame[12:14] == b"\x08\x00" and len(frame) >= 34:
            tos, whole = frame[15] & 252 if self.dscp is None else tos, self.whole and bool(frame[20] & 64)
        elif frame[12:14] == b"\x86\xdd" and len(frame) >= 54 and self.dscp is None:
            tos = (frame[14] << 4 | frame[15] >> 4) & 252
        level = socket.IPPROTO_IPV6 if self.v6 else socket.IPPROTO_IP
        wanted = {socket.IPV6_TCLASS if self.v6 else socket.IP_TOS: tos}
        if not self.v6:
            wanted[IP_MTU_DISCOVER] = IP_PMTUDISC_DO if whole else IP_PMTUDISC_DONT
        for option, value in wanted.items():
            if self.marks.get(option) != value:
                self.sock.setsockopt(level, option, value)
                self.marks[option] = value

    def transmit(self, frame):
        try:
            self.mark(frame)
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
                ends = _ends()
                wanted = {k: {**r, "remote-address": ends[r[".id"]]} if names.is_name(r["remote-address"]) else r
                          for k, r in _rows(DB.load()).items()
                          if not r["disabled"] and (not names.is_name(r["remote-address"]) or r[".id"] in ends)}
                for name, t in list(active.items()):
                    if wanted.get(name) != t.row or not _owned(t.row) or t.moved():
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
