# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Watch the gateways of the static routes that ask for it (check-gateway), and the interfaces of those that share traffic.

A route whose gateway stays silent leaves the kernel's table, so that a route of a higher distance takes over. It comes
back with the next answer. Linux drops a route with several ways as a whole when one of their interfaces goes away. The
others are put back at once. The worker runs only while there are such routes. What it found is in /run, where the code
that installs routes looks.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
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

import openros_dhcp_client as clients
import openros_network as net
import openros_workers as workers

METHODS = ("none", "arp", "ping", "bfd")
STATE = Path("/run/openros-gateways.json")
# The saved settings of the routing menus are lines of this file.
SETTINGS = Path("/etc/frr/frr.conf")
SYS = Path("/sys/class/net")
# Seconds without a route to check before the worker ends.
IDLE = 30
ARP, SOL_RAW, ICMP_FILTER, ICMP6_FILTER = 0x0806, 255, 1, 1


def target(row):
    """What the check of a route asks: the way, the gateway, the interface and the table. None without a check."""
    method = row.get("check-gateway", "none")
    if method == "none" or row.get("disabled") or row.get("blackhole") or not (row.get("gateway") or row.get("interface")):
        return None
    return method, row.get("gateway", ""), row.get("interface", ""), row.get("routing-table", "main")


def states():
    """{target: whether the gateway answers} of the routes that are watched."""
    try:
        return {tuple(key.split("|")): value for key, value in json.loads(STATE.read_text()).items()}
    except (OSError, ValueError, AttributeError):
        return {}


def silent(row):
    """Whether the gateway of a route is known not to answer."""
    asked = target(row)
    return asked is not None and states().get(asked) is False


def start():
    from openros_provider import worker
    worker(__file__, "route-check")


def devices():
    """{interface: (its number, whether it is on)}"""
    found = {}
    for number, name in socket.if_nameindex():
        try:
            found[name] = number, int((SYS / name / "flags").read_text(), 16) & 1
        except (OSError, ValueError):
            pass  # It went away just now.
    return found


def peer(device):
    """The other end of a point-to-point interface, the only device that is a gateway one can ask."""
    try:
        if not int((SYS / device / "flags").read_text(), 16) & 0x10:
            return ""
        for link in json.loads(net.command("ip", "-j", "addr", "show", "dev", device)):
            for item in link.get("addr_info", []):
                if item.get("address"):
                    return item["address"]
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return ""


def nobody(row):
    """Whether a check has nobody to ask: an interface with many neighbours, and no address of a gateway. No answer ever
    comes, so the route leaves the table, as on the reference."""
    if (target(row) or ("none",))[0] not in ("arp", "ping") or row.get("gateway"):
        return False
    try:
        return not int((SYS / row["interface"] / "flags").read_text(), 16) & 0x10
    except (OSError, ValueError):
        return False


def checked(row):
    """Refuse a check that no gateway could ever pass."""
    if (target(row) or ("none",))[0] == "bfd" and not row.get("gateway"):
        raise ValueError("check-gateway=bfd needs the address of a gateway")


def settings():
    """How often a gateway is asked, how long an answer may take, both in seconds, and how many may be missed."""
    row, mark = {}, '["routing/settings",'
    try:
        for line in SETTINGS.read_text().splitlines():
            if mark in line[:64]:
                row = json.loads(line[line.index(mark):])[1]
    except (OSError, ValueError):
        pass

    def seconds(key, usual):
        value = str(row.get(key, usual))
        return float(value[:-2]) / 1000 if value.endswith("ms") else float(value)
    try:
        return (seconds("check-gateway-ping-interval", 10), seconds("check-gateway-ping-timeout", 1),
                int(row.get("check-gateway-ping-count", 2)))
    except ValueError:
        return 10.0, 1.0, 2


def way(gateway, device, table, links):
    """The interface and the router's address towards a gateway on a connected network. None when there is none."""
    args = ["ip", "-j", "-6" if ":" in gateway else "-4", "route", "get", gateway]
    if device:
        args += ["oif", device]
    elif links.get(table, {}).get("kind") == "vrf":
        args += ["vrf", table]
    try:
        found = json.loads(net.command(*args))[0]
    except (OSError, ValueError, LookupError, subprocess.SubprocessError):
        return None
    if "gateway" in found or "via" in found or not found.get("dev") or found.get("type", "unicast") != "unicast":
        return None
    return found["dev"], found.get("prefsrc", "")


def checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    return ~(total + (total >> 16)) & 0xFFFF


class Target:
    def __init__(self, asked, up, now):
        self.method, self.gateway, self.device, self.table = asked
        self.token = os.urandom(8)
        self.sequence, self.missed, self.due, self.until, self.heard = 0, 0, now, None, False
        self.up = up
        # A BFD session that has never been up says nothing about the gateway.
        self.met = not up


class Watch:
    def __init__(self, clock=time.monotonic):
        self.clock, self.targets, self.sockets = clock, {}, {}
        self.stamp, self.look, self.idle = None, 0.0, clock()
        self.interval, self.timeout, self.count = settings()
        self.links, self.shared, self.devices = {}, False, None

    def reload(self, now):
        def of(path):
            try:
                info = path.stat()
                return info.st_mtime_ns, info.st_ino, info.st_size
            except OSError:
                return None
        stamp = of(net.STATE), of(SETTINGS), of(clients.RUN)
        if stamp == self.stamp:
            return
        config = net.load()
        self.interval, self.timeout, self.count = settings()
        self.links, self.shared = config["links"], bool(net.sharing(config))
        known, wanted = states(), {asked for asked in map(target, config["routes"]) if asked} | clients.watched()
        self.targets = {asked: self.targets.get(asked) or Target(asked, known.get(asked, True), now) for asked in wanted}
        for item in self.targets.values():
            item.due = min(item.due, now + self.interval)
        self.stamp = stamp
        with locked():
            self.publish()

    def publish(self):
        """The state file, written with the network lock held, since the code that installs routes reads it."""
        wanted = {"|".join(asked): item.up for asked, item in sorted(self.targets.items())}
        if wanted != {"|".join(asked): up for asked, up in states().items()}:
            net.atomic(STATE, json.dumps(wanted))

    def turn(self):
        now = self.clock()
        if now >= self.look:
            self.look = now + 1
            self.reload(now)
            self.follow()
        if self.targets or self.shared:
            self.idle = now
        elif now - self.idle >= IDLE:
            self.finish()
        changed, sessions = [], None
        for item in self.targets.values():
            if item.until is not None and (item.heard or now >= item.until):
                self.conclude(item, item.heard, changed)
                item.until = None
            if item.until is None and now >= item.due:
                if item.method == "bfd":
                    sessions = self.sessions() if sessions is None else sessions
                    item.due = now + 1
                    self.session(item, sessions, changed)
                else:
                    item.due, item.until, item.heard = now + self.interval, now + self.timeout, False
                    self.ask(item)
        if changed:
            self.apply(changed)
            return
        events = [self.look, *(item.due if item.until is None else item.until for item in self.targets.values())]
        ready, _, _ = select.select(list(self.sockets.values()), [], [], max(0.0, min(1.0, min(events) - self.clock())))
        for sock in ready:
            self.listen(next(key for key, held in self.sockets.items() if held is sock), sock)

    def follow(self):
        """Put the routes that share traffic back into the table when an interface came, went or changed its state."""
        if not self.shared:
            self.devices = None
            return
        found = devices()
        if found == self.devices:
            return
        self.devices = found
        from openros_safemode import consistent
        with consistent(), locked():
            config = net.load()
            for row in net.sharing(config):
                try:
                    net.route(row, config=config)
                except (OSError, ValueError, subprocess.SubprocessError):
                    pass  # Its interface is not there, or something else is in its place.

    def conclude(self, item, answered, changed):
        item.missed = 0 if answered else item.missed + 1
        up = answered or item.up and item.missed < self.count
        if up != item.up:
            item.up = up
            changed.append(item)

    def sessions(self):
        """{(peer, VRF): state} of FRR's BFD sessions."""
        import openros_routing
        peers = openros_routing._show("bfdd", "show bfd peers json")
        return {(row.get("peer"), "main" if row.get("vrf", "default") == "default" else row["vrf"]): row.get("status")
                for row in (peers.get("peers", []) if isinstance(peers, dict) else peers)}

    def session(self, item, sessions, changed):
        table = item.table if self.links.get(item.table, {}).get("kind") == "vrf" else "main"
        state = sessions.get((item.gateway, table))
        up = state != "down" or not item.met
        item.met = state == "up" or item.met and state is not None
        if up != item.up:
            item.up = up
            changed.append(item)

    def apply(self, items):
        from openros_safemode import consistent
        with consistent(), locked():
            config = net.load()
            self.publish()
            for item in items:
                syslog.syslog(syslog.LOG_NOTICE, f"Gateway {item.gateway or item.device} "
                              + ("answers again" if item.up else "does not answer") + f" ({item.method})")
                asked = item.method, item.gateway, item.device, item.table
                if item.table == "dhcp-client":
                    clients.answered(asked, item.up)
                    continue
                for row in config["routes"]:
                    if target(row) == asked:
                        try:
                            net.route(row, not item.up, config=config)
                        except (OSError, ValueError, subprocess.SubprocessError) as exc:
                            syslog.syslog(syslog.LOG_WARNING, f"The route to {row['dst-address']} could not be changed: {exc}")

    def finish(self):
        """End while nobody can add a route, so that the next one starts a new worker."""
        with locked():
            config = net.load()
            if not any(map(target, config["routes"])) and not net.sharing(config) and not clients.watched():
                STATE.unlink(missing_ok=True)
                workers.leave()
        self.idle, self.stamp = self.clock(), None

    # ---- questions and answers ----
    def opened(self, kind, device):
        # A socket stays with the device it was bound to. One that is made again under the same name has a new number.
        key = kind, socket.if_nametoindex(device)
        if key not in self.sockets:
            here = {number for number, _ in socket.if_nameindex()}
            for old in [old for old in self.sockets if old[1] not in here]:
                self.sockets.pop(old).close()
            if kind == "arp":
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW | socket.SOCK_CLOEXEC, socket.htons(ARP))
                sock.bind((device, ARP))
            elif kind == "4":
                sock = socket.socket(socket.AF_INET, socket.SOCK_RAW | socket.SOCK_CLOEXEC, socket.IPPROTO_ICMP)
                sock.setsockopt(SOL_RAW, ICMP_FILTER, struct.pack("I", 0xFFFFFFFF & ~1))
            else:
                sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW | socket.SOCK_CLOEXEC, socket.IPPROTO_ICMPV6)
                blocked = [0xFFFFFFFF] * 8
                for kept in (129, 136):
                    blocked[kept >> 5] &= ~(1 << (kept & 31))
                sock.setsockopt(socket.IPPROTO_ICMPV6, ICMP6_FILTER, struct.pack("8I", *blocked))
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
            if kind != "arp":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode() + b"\0")
            sock.setblocking(False)
            self.sockets[key] = sock
        return self.sockets[key]

    def ask(self, item):
        gateway = item.gateway or peer(item.device)
        found = way(gateway, item.device, item.table, self.links) if gateway else None
        item.sequence = item.sequence + 1 & 0xFFFF
        if not found:
            return
        device, source = found
        item.asked = gateway
        six = ":" in gateway
        kind = "6" if six else "arp" if item.method == "arp" else "4"
        try:
            sock = self.opened(kind, device)
            if kind == "arp":
                mac = bytes.fromhex((SYS / device / "address").read_text().strip().replace(":", ""))
                if len(mac) != 6 or not source:
                    return
                sock.send(b"\xff" * 6 + mac + struct.pack("!HHHBBH", ARP, 1, 0x0800, 6, 4, 1) + mac
                          + ip.ip_address(source).packed + bytes(6) + ip.ip_address(gateway).packed)
            elif item.method == "arp":
                # The neighbour solicitation of IPv6, which asks the same.
                packed = ip.ip_address(gateway).packed
                mac = bytes.fromhex((SYS / device / "address").read_text().strip().replace(":", ""))
                group = str(ip.ip_address(ip.ip_address("ff02::1:ff00:0").packed[:13] + packed[13:]))
                sock.sendto(struct.pack("!BBHI", 135, 0, 0, 0) + packed + b"\1\1" + mac,
                            (group, 0, 0, socket.if_nametoindex(device)))
            else:
                head = struct.pack("!BBHHH", 128 if six else 8, 0, 0, os.getpid() & 0xFFFF, item.sequence)
                if six:
                    sock.sendto(head + item.token, (gateway, 0, 0, socket.if_nametoindex(device)))
                else:
                    head = head[:2] + struct.pack("!H", checksum(head + item.token)) + head[4:]
                    sock.sendto(head + item.token, (gateway, 0))
        except (OSError, ValueError):
            pass

    def listen(self, key, sock):
        for _ in range(256):
            try:
                data, sender = sock.recvfrom(2048)
            except BlockingIOError:
                return
            except OSError:
                self.sockets.pop(key, None)
                sock.close()
                return
            answer = self.read(key[0], data, sender)
            for item in self.targets.values() if answer else ():
                if item.until is not None and (item.method, getattr(item, "asked", ""), *(
                        (item.token, item.sequence) if item.method == "ping" else ())) == answer:
                    item.heard = True

    @staticmethod
    def read(kind, data, sender):
        """What an answer is about: the kind of check, the gateway, and for a ping the token and the number."""
        try:
            if kind == "arp":
                body = data[14:42]
                if len(body) == 28 and body[:8] == struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2):
                    return "arp", str(ip.ip_address(body[14:18]))
                return None
            if kind == "4":
                data = data[(data[0] & 15) * 4:]
            elif data[0] == 136:
                return "arp", str(ip.ip_address(data[8:24]))
            if data[0] != (0 if kind == "4" else 129) or len(data) != 16:
                return None
            return "ping", str(ip.ip_address(sender[0].partition("%")[0])), data[8:16], struct.unpack("!H", data[6:8])[0]
        except (IndexError, ValueError, struct.error):
            return None


@contextmanager
def locked():
    with Path("/run/openros-network.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def main():
    syslog.openlog("openros-route-check", 0, syslog.LOG_DAEMON)
    watch, warned = Watch(), 0.0
    while True:
        try:
            watch.turn()
        except (OSError, ValueError, LookupError, subprocess.SubprocessError) as exc:
            if time.monotonic() >= warned:
                warned = time.monotonic() + 60
                syslog.syslog(syslog.LOG_WARNING, f"The gateways of the routes were not checked: {exc}")
            time.sleep(1)


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("This is the worker of check-gateway")
    workers.begin()
    main()
