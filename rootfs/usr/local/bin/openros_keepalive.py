# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Keepalive of the IP tunnels that the kernel makes: GRE, IPIP, 6to4, GRE6 and IPIPv6.

One end sends a packet through the tunnel that holds another packet of the same kind, addressed to the sender. The far end
only has to pass it on for it to come back. Linux does not, since the packet inside has one of its own addresses as the
source. So the worker sends that answer itself, for the exact packet that a configured tunnel can get and for nothing else.
A 6to4 tunnel has no answer: each end sends forty empty bytes, and hears those of the other.

A tunnel with keepalive=... whose far end stays silent is marked dormant. The kernel calls it not running then, and the
static routes through it leave the table until the far end is heard again. The worker runs while there are such tunnels.
"""
from __future__ import annotations

from contextlib import suppress
import ctypes
import ipaddress as ip
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import syslog
import time

from openros_names import current
import openros_network as net
import openros_workers as workers

STATE = Path("/run/openros-keepalive.json")
SYS = Path("/sys/class/net")
# The IP version outside, the protocol number, and what stands before the packet inside.
WIRE = {"gre": (4, 47, b"\0\0\x08\0"), "ipip": (4, 4, b""), "sit": (4, 41, b""),
        "ip6gre": (6, 47, b"\0\0\x86\xdd"), "ip6tnl": (6, 41, b"")}
# What the packet inside carries. The answer is this alone.
CORE = {"gre": bytes(4), "ip6gre": b"\0\0\x86\xdd"}
# No keepalive is longer. The sockets do not see the traffic of the tunnels.
LONGEST = 64
# Seconds without a tunnel before the worker ends, and the answers that one far end gets in a second.
IDLE, ANSWERS = 30, 10
ERRORS = (OSError, ValueError, LookupError, subprocess.SubprocessError)


# ---- for the code that keeps interfaces and routes ----
def timer(text):
    """The seconds between two packets and how many may stay without an answer. None without a keepalive."""
    if not text:
        return None
    from openros_interfaces import seconds
    interval, _, count = str(text).partition(",")
    return net.number(int(seconds(interval)), 1, 86400), net.number(count or 10, 1, 65535)


def states():
    """{interface: {"up", "downs", "nets", "seen"}} of the tunnels with a keepalive. seen: the uptime of the last changes."""
    try:
        return json.loads(STATE.read_text())
    except (OSError, ValueError):
        return {}


def through(row, dev, nets):
    """Whether a route leaves through a tunnel, by its name or by a gateway on its network."""
    if row.get("interface"):
        return row["interface"] == dev
    gateway = row.get("gateway")
    return bool(gateway) and any(ip.ip_address(gateway) in ip.ip_network(part) for part in nets)


def lost(row):
    """Whether the far end of the tunnel that a route uses is silent."""
    return any(not item["up"] and through(row, dev, item["nets"]) for dev, item in states().items())


def start():
    from openros_provider import worker
    with suppress(OSError):
        worker(__file__, "keepalive")


def settle(config):
    if any(link["kind"] == "tunnel" and link.get("remote") for link in config["links"].values()):
        start()


# ---- packets ----
def header(version, protocol, source, target, body):
    """An IP header with the body behind it."""
    source, target = ip.ip_address(source).packed, ip.ip_address(target).packed
    if version == 6:
        return struct.pack("!IHBB", 6 << 28, len(body), protocol, 255) + source + target + body
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), 0, 0, 255, protocol, 0) + source + target
    total = sum(struct.unpack("!10H", head))
    total = (total >> 16) + (total & 0xFFFF)
    total = ~(total + (total >> 16)) & 0xFFFF
    return head[:10] + struct.pack("!H", total) + head[12:] + body


def request(kind, near, far):
    if kind == "sit":
        return bytes(40)
    version, protocol, lead = WIRE[kind]
    return lead + header(version, protocol, far, near, CORE.get(kind, b""))


def answer(kind, near, far, data):
    """What goes back for a packet of the far end. None when it is no keepalive that asks for something."""
    if kind == "sit":
        return None
    version, protocol, lead = WIRE[kind]
    inner, core = data[len(lead):], CORE.get(kind, b"")
    size = 40 if version == 6 else 20
    if data[:len(lead)] != lead or len(inner) != size + len(core) or inner[size:] != core:
        return None
    ends = ip.ip_address(near).packed + ip.ip_address(far).packed
    if version == 6:
        # The reference writes this length with its bytes the wrong way round.
        good = (inner[0] >> 4 == 6 and inner[4:6] in (struct.pack(order, len(core)) for order in ("!H", "<H"))
                and inner[6] == protocol and inner[8:40] == ends)
    else:
        good = inner[0] == 0x45 and inner[2:4] == struct.pack("!H", len(inner)) and inner[9] == protocol and inner[12:20] == ends
    return core if good else None


def opened(version, protocol):
    """A socket that gets the short packets of a protocol."""
    six = version == 6
    sock = socket.socket(socket.AF_INET6 if six else socket.AF_INET, socket.SOCK_RAW | socket.SOCK_CLOEXEC, protocol)
    try:
        # ld len; jgt LONGEST, drop, keep; drop: ret 0; keep: ret all
        code = b"".join(struct.pack("HBBI", *line) for line in (
            (0x80, 0, 0, 0), (0x25, 0, 1, LONGEST), (0x06, 0, 0, 0), (0x06, 0, 0, 0xFFFF)))
        held = ctypes.create_string_buffer(code)
        sock.setsockopt(socket.SOL_SOCKET, 26, struct.pack("HP", 4, ctypes.addressof(held)))
        if six:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
        else:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 255)
        sock.setblocking(False)
    except OSError:
        sock.close()
        raise
    return sock


def read(version, sock):
    """(address of this router, sender, what the packet carries) of the next packet."""
    data, extra, _, peer = sock.recvmsg(256, 128)
    far = peer[0].partition("%")[0]
    if version == 6:
        for level, what, value in extra:
            if level == socket.IPPROTO_IPV6 and what == socket.IPV6_PKTINFO:
                return str(ip.IPv6Address(value[:16])), str(ip.IPv6Address(far)), data
        return None
    return str(ip.IPv4Address(data[16:20])), far, data[(data[0] & 15) * 4:]


def send(sock, version, near, far, data):
    packed = ip.ip_address(near).packed
    if version == 6:
        extra = socket.IPPROTO_IPV6, socket.IPV6_PKTINFO, packed + struct.pack("I", 0)
        sock.sendmsg([data], [extra], 0, (far, 0, 0, 0))
    else:
        sock.sendmsg([data], [(socket.IPPROTO_IP, 8, struct.pack("I", 0) + packed + bytes(4))], 0, (far, 0))


def source(version, far):
    """The address that this router uses towards another."""
    with socket.socket(socket.AF_INET6 if version == 6 else socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((far, 9))
        return sock.getsockname()[0]


# ---- the worker ----
def _text(path, usual=""):
    try:
        return path.read_text().strip()
    except OSError:
        return usual


def networks():
    """{interface: the networks that its own addresses make reachable}"""
    return {link["ifname"]: sorted({str(ip.ip_network(f"{item.get('address') or item['local']}/{item['prefixlen']}", strict=False))
                                    for item in link.get("addr_info", ()) if item.get("scope") != "link"})
            for link in json.loads(net.command("ip", "-j", "address", "show")) if link.get("ifname")}


class Tunnel:
    def __init__(self, dev, kind, near, far, held, number, before, now):
        self.dev, self.kind, self.near, self.far, self.timer, self.number = dev, kind, near, far, held, number
        self.version = WIRE[kind][0]
        # A new one is not running until its far end is heard, as on the reference.
        self.up, self.downs, self.seen = before.get("up", False), before.get("downs", 0), before.get("seen", {})
        self.nets, self.heard, self.due = before.get("nets", []), now, now
        self.packets, self.answers = _text(SYS / dev / "statistics/rx_packets"), (0, 0)

    @property
    def same(self):
        return self.kind, self.near, self.far, self.timer, self.number

    def said(self, now):
        """The far end is there. Whatever comes through the tunnel says so too."""
        self.heard = now
        return self.become(True)

    def become(self, up):
        if up == self.up:
            return False
        self.up, self.downs = up, self.downs + (not up)
        self.seen["up" if up else "down"] = time.clock_gettime(time.CLOCK_BOOTTIME)
        return True

    def turn(self, now):
        packets = _text(SYS / self.dev / "statistics/rx_packets")
        if packets != self.packets:
            self.packets = packets
            return self.said(now)
        interval, count = self.timer
        return now - self.heard >= interval * count and self.become(False)

    def mark(self):
        """Tell the kernel. Its own changes of the state stop at dormant while the mode says so."""
        held, folder = self.timer is not None, SYS / self.dev
        args = [] if _text(folder / "link_mode", "0") == str(int(held)) else ["mode", "dormant" if held else "default"]
        state = _text(folder / "operstate")
        if not self.up and held:
            args += ["state", "dormant"] if state in ("up", "unknown") else []
        elif state == "dormant" or held and state == "unknown":
            args += ["state", "up"]
        if args:
            net.command("ip", "link", "set", "dev", self.dev, *args)


class Watch:
    def __init__(self, clock=time.monotonic):
        self.clock, self.tunnels, self.sockets = clock, {}, {}
        self.look, self.idle = 0.0, clock()
        self.stamp, self.links, self.places = None, {}, 0.0

    def wanted(self):
        """The tunnels that are on, from the saved network state."""
        info, found = net.STATE.stat(), {}
        stamp = info.st_mtime_ns, info.st_ino, info.st_size
        if stamp != self.stamp:
            self.links, self.stamp, self.places = net.load()["links"], stamp, 0.0
        for dev, link in self.links.items():
            kind, folder = link.get("proto", "gre"), SYS / dev
            if link["kind"] != "tunnel" or not link.get("remote") or not int(_text(folder / "flags", "0"), 16) & 1:
                continue
            far = current(link["remote"], 6 if kind.startswith("ip6") else 4)
            if not far:
                continue  # Its name has no address yet.
            far = str(ip.ip_address(far))
            near = str(ip.ip_address(link["local"])) if link.get("local") else ""
            found[dev] = kind, near, far, timer(link.get("options", {}).get("keepalive")), int(_text(folder / "ifindex", "0"))
        return found

    def reload(self, now):
        before = {item["index"]: item for item in states().values()}
        wanted, kept = self.wanted(), {}
        for dev, asked in wanted.items():
            old = self.tunnels.get(dev)
            kept[dev] = old if old and old.same == asked else Tunnel(dev, *asked, before.get(asked[-1], {}), now)
        self.tunnels = kept
        for key in {WIRE[item.kind][:2] for item in kept.values()} - self.sockets.keys():
            self.sockets[key] = opened(*key)
        if now >= self.places and any(item.timer for item in kept.values()):
            self.places, found = now + 10, networks()
            for item in kept.values():
                item.nets = found.get(item.dev, [])
        for item in kept.values():
            with suppress(*ERRORS):
                item.mark()
        self.publish()

    def publish(self):
        found = {item.dev: {"up": item.up, "downs": item.downs, "nets": item.nets, "seen": item.seen, "index": item.number}
                 for item in self.tunnels.values() if item.timer}
        old = states()
        if found == old:
            return
        from openros_route_check import locked
        from openros_safemode import consistent
        with consistent(), locked():
            net.atomic(STATE, json.dumps(found))
            self.routes(old, found)

    @staticmethod
    def routes(old, new):
        """Take the static routes through a silent tunnel out of the table, and put back those of one that is heard again."""
        config = net.load()
        for dev in old.keys() | new.keys():
            was, item = old.get(dev, {"up": True, "nets": []}), new.get(dev, {"up": True, "nets": []})
            if was["up"] == item["up"] and was["nets"] == item["nets"]:
                continue
            for row in config["routes"]:
                if through(row, dev, {*was["nets"], *item["nets"]}):
                    with suppress(*ERRORS):
                        net.route(row, not item["up"], config=config)

    def turn(self):
        now = self.clock()
        if now >= self.look:
            self.look = now + 1
            self.reload(now)
        if self.tunnels:
            self.idle = now
        elif now - self.idle >= IDLE:
            self.finish()
        changed = []
        for item in self.tunnels.values():
            if item.timer:
                if item.turn(now):
                    changed.append(item)
                if now >= item.due:
                    item.due = now + item.timer[0]
                    self.ask(item)
        ready, _, _ = select.select(list(self.sockets.values()), [], [], 0 if changed else max(0.0, min(1.0, self.look - self.clock())))
        for key, sock in self.sockets.items():
            if sock in ready:
                self.listen(key, sock, changed)
        if changed:
            for item in changed:
                syslog.syslog(syslog.LOG_NOTICE, f"Tunnel {item.dev}: the far end {'answers' if item.up else 'does not answer'}")
                item.mark()
            self.publish()

    def ask(self, item):
        with suppress(OSError):
            near = item.near or source(item.version, item.far)
            send(self.sockets[WIRE[item.kind][:2]], item.version, near, item.far, request(item.kind, near, item.far))

    def listen(self, key, sock, changed):
        now = self.clock()
        for _ in range(256):
            try:
                found = read(key[0], sock)
            except BlockingIOError:
                return
            except (OSError, ValueError, IndexError):
                continue
            for item in self.tunnels.values() if found else ():
                near, far, data = found
                if WIRE[item.kind][:2] != key or item.far != far or item.near not in ("", near):
                    continue
                if key[1] == 47 and data[:2] != b"\0\0":
                    # EoIP and PPTP use the same protocol number, with a key.
                    continue
                if item.timer and item.said(now) and item not in changed:
                    changed.append(item)
                back = answer(item.kind, near, far, data)
                second, count = item.answers if item.answers[0] == int(now) else (int(now), 0)
                if back is not None and count < ANSWERS:
                    item.answers = second, count + 1
                    with suppress(OSError):
                        send(sock, key[0], near, far, back)

    def finish(self):
        """End while nobody can add a tunnel, so that the next one starts a new worker."""
        from openros_route_check import locked
        with locked():
            if not self.wanted():
                STATE.unlink(missing_ok=True)
                workers.leave()
        self.idle = self.clock()


def main():
    syslog.openlog("openros-keepalive", 0, syslog.LOG_DAEMON)
    watch, warned = Watch(), 0.0
    while True:
        try:
            watch.turn()
        except ERRORS as exc:
            if time.monotonic() >= warned:
                warned = time.monotonic() + 60
                syslog.syslog(syslog.LOG_WARNING, f"The keepalives of the tunnels stopped for a moment: {type(exc).__name__}")
            time.sleep(1)


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("This is the worker of the tunnel keepalives")
    workers.begin()
    main()
