# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Rapid spanning tree on the bridges of the kernel: the program behind openros_rstp and openros_mstp, and what the menus
need of it.

The kernel leaves the ports of such a bridge to this program. One that was added, or whose link came back, is closed until
the program opens it. It hears from the kernel over netlink and from the neighbours over one packet socket for each port,
and has no rights but the two that takes. /etc/openros/services.d/openros-rstp closes every port when it ends.

RUN/<number of the bridge> holds the options of a bridge, written by root. /sbin/bridge-stp tells the kernel by it whether
the bridge is ours. RUN/state/<number> is what the program says about the bridge. Interfaces go by their number, so that a
new name changes nothing."""
from contextlib import suppress
import ctypes
import errno
import fcntl
import json
import os
from pathlib import Path
import resource
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import time

import openros_mstp as mstp
import openros_rstp as rstp

RUN = Path("/run/openros-rstp")
STATE = RUN / "state"
LOCK = RUN / "running"
SYS = Path("/sys/class/net")
SERVICE = "openros-rstp"
HELPER = Path("/sbin/bridge-stp")
# An account of its own, so that no other program without rights can stop this one.
ACCOUNT = 64060
NET_ADMIN, NET_RAW = 12, 13
# The neighbours take three hellos of two seconds without a word for a dead link. A program that hangs has to be gone by then.
WATCHDOG = 5
# A neighbour sends ten frames a second at most. Several may share a link.
FRAMES = 40
GROUP = bytes.fromhex("0180c2000000")
USER = "2"
BLOCKING, LEARNING, FORWARDING = 4, 2, 3
KERNEL = {rstp.DISCARDING: BLOCKING, rstp.LEARNING: LEARNING, rstp.FORWARDING: FORWARDING}
# mst: {instance: [priority, cost]} for those that differ from what the port has otherwise, with 0 for none.
OPTIONS = {"priority": 0x80, "path-cost": 0, "internal-path-cost": 0, "edge": "auto", "point-to-point": "auto", "restricted-role": False,
           "restricted-tcn": False, "bpdu-guard": False, "mst": {}}
EDGE = {"auto": (False, True), "no-discover": (False, True), "yes": (True, False), "yes-discover": (True, True), "no": (False, False)}
# IEEE 802.1D-1998 for the short costs. The long ones of 802.1t are 20 000 000 divided by the speed in Mbit/s.
SHORT = ((10000, 2), (1000, 4), (100, 19), (10, 100), (0, 250))
# The longest frame of the protocol: 64 instances behind the part of the CIST, and the header.
LONGEST = 14 + 3 + 102 + 64 * 16


# ---- netlink ----
HEADER, LINK, ATTR = struct.Struct("=IHHII"), struct.Struct("=BxHiII"), struct.Struct("=HH")
NEWLINK, DELLINK, GETLINK, SETLINK = 16, 17, 18, 19
ADDRESS, IFNAME, MASTER, PROTINFO, LINKINFO, CARRIER_CHANGES = 1, 3, 10, 12, 18, 35
SLAVE_KIND, SLAVE_DATA = 4, 5
PORT_STATE, PORT_NUMBER, PORT_FLUSH = 1, 18, 24
UP, RUNNING = 1, 64
# Instances: which VLAN is in which, and the state of a port in each. A bridge has them once it was told so.
VLAN, NEWVLAN, DELVLAN, GETVLAN, VLAN_EVENTS = struct.Struct("=BxxxI"), 112, 113, 114, 33
BRIDGE_DATA, BOOLEANS, BY_INSTANCE = 2, 46, 1 << 2
AF_SPEC, STATES, ENTRY, ENTRY_INSTANCE, ENTRY_STATE = 26, 6, 1, 1, 2
GLOBAL, FIRST, LAST, INSTANCE = 2, 1, 2, 18


def attribute(key, payload):
    length = ATTR.size + len(payload)
    return ATTR.pack(length, key) + payload + b"\0" * (-length % 4)


def pairs(data):
    while len(data) >= ATTR.size:
        length, key = ATTR.unpack_from(data)
        if not ATTR.size <= length <= len(data):
            raise RuntimeError("the kernel sent an attribute that cannot be read")
        yield key & 0x3FFF, data[ATTR.size:length]
        data = data[(length + 3) & ~3:]


def attributes(data):
    return dict(pairs(data))


def messages(data):
    while len(data) >= HEADER.size:
        length, kind, flags, sequence, _ = HEADER.unpack_from(data)
        if not HEADER.size <= length <= len(data):
            raise RuntimeError("the kernel sent a message that cannot be read")
        yield kind, sequence, data[HEADER.size:length]
        data = data[(length + 3) & ~3:]


def order(conn, kind, body):
    """Tell the kernel to change something. The number of the error it answers with, or 0."""
    conn.sendto(HEADER.pack(HEADER.size + len(body), kind, 5, 1, 0) + body, (0, 0))
    while True:
        for kind, _, answer in messages(conn.recv(1 << 16)):
            if kind == 2:
                return -struct.unpack_from("=i", answer)[0]


def change(conn, index, *options):
    """Set options of a bridge port."""
    return order(conn, SETLINK, LINK.pack(socket.AF_BRIDGE, 0, index, 0, 0)
                 + attribute(0x8000 | PROTINFO, b"".join(attribute(*pair) for pair in options)))


def change_tree(conn, index, msti, state):
    """Set the state of a port for the VLANs of one instance."""
    entry = attribute(ENTRY_INSTANCE, struct.pack("=H", msti)) + attribute(ENTRY_STATE, bytes([state]))
    return order(conn, SETLINK, LINK.pack(socket.AF_BRIDGE, 0, index, 0, 0)
                 + attribute(AF_SPEC, attribute(STATES, attribute(0x8000 | ENTRY, entry))))


def assign(conn, index, first, last, msti):
    """Put VLANs that are on the bridge into an instance."""
    given = attribute(FIRST, struct.pack("=H", first)) + attribute(LAST, struct.pack("=H", last)) * (last > first)
    return order(conn, NEWVLAN, VLAN.pack(socket.AF_BRIDGE, index) + attribute(0x8000 | GLOBAL, given + attribute(INSTANCE, struct.pack("=H", msti))))


def assigned(conn, index):
    """{VLAN: instance} of the VLANs that are on a bridge now."""
    body, found = VLAN.pack(socket.AF_BRIDGE, index) + attribute(1, struct.pack("=I", GLOBAL)), {}
    conn.sendto(HEADER.pack(HEADER.size + len(body), GETVLAN, 0x301, 1, 0) + body, (0, 0))
    while True:
        for kind, _, answer in messages(conn.recv(1 << 17)):
            if kind in (2, 3):
                error = -struct.unpack_from("=i", answer)[0] if len(answer) >= 4 else 0
                if error not in (0, errno.ENODEV):
                    raise OSError(error, "the kernel does not list the VLANs of a bridge")
                return found
            for key, value in pairs(answer[VLAN.size:]) if kind == NEWVLAN else ():
                if key == GLOBAL:
                    value = {name: struct.unpack("=H", number)[0] for name, number in pairs(value) if name in (FIRST, LAST, INSTANCE)}
                    found.update(dict.fromkeys(range(value[FIRST], value.get(LAST, value[FIRST]) + 1), value.get(INSTANCE, 0)))


def ask(conn, index):
    """What the kernel says about one interface, or None."""
    body = LINK.pack(0, 0, index, 0, 0)
    conn.sendto(HEADER.pack(HEADER.size + len(body), GETLINK, 1, 1, 0) + body, (0, 0))
    return next((answer for kind, _, answer in messages(conn.recv(1 << 17)) if kind == NEWLINK), None)


def by_instance(bridge):
    """Whether the ports of a bridge have a state for each instance."""
    with netlink() as conn:
        conn.settimeout(2)
        if answer := ask(conn, index_of(bridge)):
            info = attributes(attributes(answer[LINK.size:]).get(LINKINFO, b""))
            value = attributes(info.get(BRIDGE_DATA, b"")).get(BOOLEANS, bytes(8))
            return bool(struct.unpack_from("=I", value)[0] & BY_INSTANCE)
    return False


def netlink(groups=0):
    conn = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_CLOEXEC, socket.NETLINK_ROUTE)
    conn.bind((0, groups))
    return conn


class Link:
    """What the kernel says about an interface."""
    __slots__ = ("index", "name", "address", "flags", "master", "changes", "number", "state")

    def __init__(self, body):
        _, _, self.index, self.flags, _ = LINK.unpack_from(body)
        found = attributes(body[LINK.size:])
        self.name = found.get(IFNAME, b"").rstrip(b"\0").decode("ascii", "replace")
        self.address = found.get(ADDRESS, b"")
        self.master = struct.unpack("=I", found[MASTER])[0] if MASTER in found else 0
        self.changes = struct.unpack("=I", found[CARRIER_CHANGES])[0] if CARRIER_CHANGES in found else 0
        info = attributes(found.get(LINKINFO, b""))
        port = attributes(info.get(SLAVE_DATA, b"")) if info.get(SLAVE_KIND, b"").rstrip(b"\0") == b"bridge" else {}
        self.number = struct.unpack("=H", port[PORT_NUMBER])[0] if PORT_NUMBER in port else 0
        self.state = port[PORT_STATE][0] if PORT_STATE in port else None


# ---- the program ----
def _text(*path):
    try:
        with open("/".join(map(str, path))) as file:
            return file.read(256).strip()
    except (OSError, UnicodeDecodeError):
        return ""


def path_cost(name, mode):
    """The cost of a port nobody gave one, by the speed of its link."""
    speed = _text(SYS, name, "speed")
    speed = int(speed) if speed.isdecimal() and int(speed) else 1000
    if mode == "short":
        return next(cost for least, cost in SHORT if speed >= least)
    return max(20000000 // speed, 1)


def _filter(sock):
    """Let nothing into the socket but a frame to the group address of the bridges with the LLC of the protocol."""
    code = b"".join(struct.pack("=HBBI", *line) for line in (
        (0x20, 0, 0, 0), (0x15, 0, 7, 0x0180C200), (0x28, 0, 0, 4), (0x15, 0, 5, 0), (0x28, 0, 0, 14), (0x15, 0, 3, 0x4242),
        (0x30, 0, 0, 16), (0x15, 0, 1, 3), (0x06, 0, 0, LONGEST), (0x06, 0, 0, 0)))
    program = ctypes.create_string_buffer(code, len(code))
    sock.setsockopt(socket.SOL_SOCKET, 26, struct.pack("@HP", len(code) // 8, ctypes.addressof(program)))


def payload(frame):
    """The part of a frame behind its Ethernet header that its length field covers, or None."""
    if len(frame) < 14 + 7 or frame[:6] != GROUP:
        return None
    length = frame[12] << 8 | frame[13]
    return frame[14:14 + length] if 7 <= length <= len(frame) - 14 else None


class Member:
    """A port of one of our bridges, and its socket."""

    def __init__(self, link, options):
        self.index, self.name, self.address, self.changes = link.index, link.name, link.address, link.changes
        self.options, self.sock, self.room = options, None, FRAMES

    def open(self):
        self.close()
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW | socket.SOCK_CLOEXEC | socket.SOCK_NONBLOCK, 0)
        try:
            _filter(sock)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_PRIORITY, 6)
            sock.bind((self.name, 4))
        except OSError:
            sock.close()
            raise
        self.sock = sock

    def close(self):
        if self.sock:
            self.sock.close()
        self.sock = None


class Tree:
    """One bridge: its options, its ports by the number of their interface, and the protocol."""

    def __init__(self, daemon, link, options):
        self.daemon, self.index, self.options, self.members = daemon, link.index, options, {}
        self.values = self.read(link)
        self.up = self.awake(link)
        # The options of the instances, or None without them. loose: the kernel may have VLANs that are in none yet.
        self.several, self.loose = options.get("mst"), True
        common = {"send": self.send, "flush": self.flush, "max_age": self.values[1], "forward_delay": self.values[2], "hold": self.values[3]}
        if self.several:
            self.bridge = mstp.Bridge(self.values[0], state=self.set_tree, **common, **self.region())
        else:
            self.bridge = rstp.Bridge(self.values[0], state=self.set_state, **common)

    def region(self):
        """What the protocol has to know about the instances."""
        given = self.several
        return {"hops": given["hops"], "name": given["name"], "revision": given["revision"],
                "instances": {int(msti): priority for msti, priority in given["instances"].items()},
                "vlans": {vid: msti for first, last, msti in given["vlans"] for vid in range(first, last + 1)}}

    def read(self, link):
        """The identifier and the times as the kernel has them, which the menus set there."""
        def seconds(name, low, high, usual):
            text = _text(SYS, link.name, "bridge", name)
            return min(max(int(text) // 100, low), high) if text.isdecimal() else usual
        priority, _, address = _text(SYS, link.name, "bridge/bridge_id").partition(".")
        if len(priority) != 4 or len(address) != 12:
            return self.values if hasattr(self, "values") else (rstp.identity(0x8000, link.address.hex() or "0"), 20, 15, 6)
        return (int(priority, 16) << 48 | int(address, 16), seconds("max_age", 6, 40, 20), seconds("forward_delay", 4, 30, 15),
                self.options.get("hold", 6))

    def awake(self, link):
        """Whether the bridge is on. One without an address has no name of its own, and would seem the best root of all."""
        return bool(link.flags & UP and self.values[0] & (1 << 48) - 1)

    # ---- what the protocol asks for ----
    def send(self, port, data):
        member = self.members.get(port.key)
        if member and member.sock:
            try:
                member.sock.send(GROUP + member.address + struct.pack(">H", len(data)) + data + b"\0" * (46 - len(data)))
            except OSError as exc:
                # The link is going, which the kernel tells in a moment, or its queue is full.
                if exc.errno not in (errno.ENETDOWN, errno.ENXIO, errno.ENODEV, errno.ENOBUFS, errno.EAGAIN):
                    raise

    def set_state(self, port, state):
        self.daemon.put(port.key, (PORT_STATE, bytes([KERNEL[state]])))

    def set_tree(self, port, msti, state):
        if msti == mstp.CIST:
            self.set_state(port, state)
        else:
            self.daemon.put_tree(self.index, port.key, msti, KERNEL[state])

    def tie(self):
        """Bring the VLANs and their ports in the kernel in step with the instances. A VLAN that is new on the bridge is in
        none, and one that is new on a port begins there with the state that the port has in the CIST."""
        if not self.several:
            return
        wanted, runs = {vid: msti for first, last, msti in self.several["vlans"] for vid in range(first, last + 1)}, []
        for vid, msti in sorted(assigned(self.daemon.kernel, self.index).items()):
            if msti != wanted.get(vid, 0):
                if runs and runs[-1][1:] == [vid - 1, wanted.get(vid, 0)]:
                    runs[-1][1] = vid
                else:
                    runs.append([vid, vid, wanted.get(vid, 0)])
        # One that went away in the meantime is asked for again with the next event.
        self.loose = any([self.daemon.assign(self.index, *run) for run in runs])
        for port in self.bridge.ports.values():
            for msti, tree in port.trees.items():
                if msti != mstp.CIST:
                    self.daemon.put_tree(self.index, port.key, msti, KERNEL[tree.state])

    def flush(self, port):
        self.daemon.put(port.key, (PORT_FLUSH, b""))

    # ---- what the kernel says ----
    def port(self, link, member):
        given = member.options
        edge, discover = EDGE[given["edge"]]
        point, usual = given["point-to-point"], path_cost(link.name, self.options.get("cost-mode", "long"))
        common = {"priority": given["priority"], "edge": edge, "auto_edge": discover, "cost": given["path-cost"] or usual,
                  "point_to_point": point == "yes" or point == "auto" and _text(SYS, link.name, "duplex") != "half",
                  "restricted_role": given["restricted-role"], "restricted_tcn": given["restricted-tcn"], "guard": given["bpdu-guard"]}
        if not self.several:
            return rstp.Port(link.index, link.number, **common)
        return mstp.Port(link.index, link.number, **common, internal_cost=given["internal-path-cost"] or usual,
                         instances={int(msti): tuple(own) for msti, own in given["mst"].items()})

    def wanted(self, index):
        return {**OPTIONS, **self.options.get("ports", {}).get(str(index), {})}

    def follow(self, link):
        """An interface that is a port here changed, or is new."""
        # The bridge may have got another address with it.
        self.changed(self.daemon.links[self.index])
        member = self.members.get(link.index)
        up = self.up and bool(link.flags & RUNNING)
        if member is None:
            # It may have been a port here a moment ago, with other options.
            options = self.daemon.load(str(self.index))
            if options is not None and options is not self.options and bool(options.get("mst")) == bool(self.several):
                self.configure(self.daemon.links[self.index], options)
            member = self.members[link.index] = Member(link, self.wanted(link.index))
            self.bridge.add(self.port(link, member))
        elif member.changes != link.changes and self.bridge.ports[link.index].enabled:
            # The link was away for a moment. What the neighbour said before may not be true for the one that is there now.
            self.bridge.enable(link.index, False)
            member.close()
        member.name, member.address, member.changes = link.name, link.address, link.changes
        port = self.bridge.ports[link.index]
        if up and not port.enabled:
            try:
                member.open()
            except OSError as exc:
                if exc.errno in (errno.ENETDOWN, errno.ENODEV, errno.ENXIO):
                    return
                raise
            # The speed and the duplex mode are known now.
            self.renew(link, member)
            self.bridge.enable(link.index, True)
        elif not up and port.enabled:
            self.bridge.enable(link.index, False)
            member.close()

    def renew(self, link, member):
        """Begin anew with a port, with the options as they are now."""
        old, new = self.bridge.ports[link.index], self.port(link, member)
        for name in ("received", "sent", "received_tc", "sent_tc"):
            setattr(new, name, getattr(old, name))
        if self.several:
            new.grow(self.bridge.instances)
        for msti, tree in new.trees.items() if self.several else ((0, new),):
            before = old if not self.several else old.trees.get(msti)
            for name in ("forwards", "discards", "changes", "changed") if before else ():
                setattr(tree, name, getattr(before, name))
        self.bridge.add(new)

    def leave(self, index):
        member = self.members.pop(index, None)
        if member:
            member.close()
            self.bridge.remove(index)

    def configure(self, link, options):
        """Take over other options and values. A port whose own did not change is left alone."""
        mode = self.options.get("cost-mode", "long")
        self.options = options
        for index, member in self.members.items():
            wanted = self.wanted(index)
            if wanted != member.options or mode != options.get("cost-mode", "long") and not wanted["path-cost"]:
                member.options, port = wanted, self.daemon.links.get(index)
                if port:
                    up = self.bridge.ports[index].enabled
                    if up:
                        self.bridge.enable(index, False)
                    self.renew(port, member)
                    self.bridge.enable(index, up)
        self.look(link)

    def changed(self, link):
        """The bridge itself changed."""
        self.look(link)
        if self.awake(link) != self.up:
            self.up = not self.up
            for index in [*self.members]:
                if index in self.daemon.links:
                    self.follow(self.daemon.links[index])

    def look(self, link):
        values, several = self.read(link), self.options.get("mst")
        if (values, several) != (self.values, self.several):
            self.values, self.several = values, several
            self.bridge.configure(identifier=values[0], times=(0, values[1], 2, values[2]), hold=values[3], **(self.region() if several else {}))
            self.tie()

    def close(self):
        for member in self.members.values():
            member.close()

    # ---- what the menus show ----
    def report(self):
        bridge, several = self.bridge, bool(self.several)
        ports = {}
        for index, port in bridge.ports.items():
            tree = port.cist if several else port

            def part(tree):
                return {"role": tree.role, "state": tree.state, "id": tree.port_id, "forwards": tree.forwards, "discards": tree.discards,
                        "changes": tree.changes, "changed": None if tree.changed is None else bridge.clock - tree.changed}
            ports[str(index)] = {
                "enabled": port.enabled, "guarded": port.guarded, "flooded": port.flooded, "cost": port.cost, "edge": port.oper_edge,
                "auto-edge": port.auto_edge, "point-to-point": port.point_to_point, "rstp": port.send_rstp, "tx": port.sent, "rx": port.received,
                "tx-tc": port.sent_tc, "rx-tc": port.received_tc, **part(tree), "vector": whole(tree.port_priority),
                "times": [int(value) for value in full(tree.port_times)], "internal-cost": tree.cost, "internal": several and port.rcvd_internal and port.send_rstp,
                "inside": self.inside(port, tree),
                "trees": {str(msti): {**part(tree), "cost": tree.cost, "vector": list(tree.port_priority[:-1]), "hops": tree.port_times[0]}
                          for msti, tree in port.trees.items() if msti != mstp.CIST} if several else {}}
        roots = bridge.roots if several else {mstp.CIST: (whole(bridge.root_priority), None, bridge.root_port)}
        best, _, chosen = roots[mstp.CIST]
        return {"serial": self.options.get("serial", 0), "at": int(time.monotonic()), "identifier": bridge.identifier,
                "root": best[0], "root-cost": best[1], "root-port": chosen.key if chosen else 0, "regional": best[2], "internal-cost": best[3],
                "digest": bridge.region[-16:].hex() if several else "",
                "trees": {str(msti): {"identifier": bridge.own(msti), "root": best[0], "cost": best[1], "port": chosen.key if chosen else 0}
                          for msti, (best, _, chosen) in roots.items() if msti != mstp.CIST},
                "ports": ports}

    @staticmethod
    def inside(port, tree):
        """The variables of the state machines, for who wants to see them. Times are in parts of 256 of a second."""
        heard = tree.message if tree.message and tree.message.vector else None
        nothing = (0,) * len(tree.port_priority), (0,) * len(tree.port_times)

        def said(vector, times):
            *parts, hops = full(times)
            return [*whole(vector), *(round(value * 256) for value in parts), hops]
        return {"heard": heard.role if heard else rstp.DISABLED, "info": tree.info_is, "migration": port.ppm, "topology": tree.tcm,
                "flags": {name: bool(getattr(tree if hasattr(tree, key) else port, key)) for name, key in FLAGS.items()},
                "timers": {name: getattr(tree if hasattr(tree, key) else port, key) for name, key in TIMERS.items()},
                "said": [said(heard.vector, heard.times) if heard else said(*nothing), said(tree.port_priority, tree.port_times),
                         said(tree.designated_priority, tree.designated_times)]}


# What the variables of the state machines are called where they are shown.
FLAGS = {"learn": "learning", "forward": "forwarding", "proposing": "proposing", "agreed": "agreed", "agree": "agree", "synced": "synced",
         "sync": "sync", "newInfo": "new_info", "disputed": "disputed", "tcProp": "tc_prop", "isolate": "isolate"}
TIMERS = {"mdelayWhile": "mdelay_while", "edgeDelayWhile": "edge_delay_while", "helloWhen": "hello_when", "rcvdInfoWhile": "rcvd_info_while",
          "tcWhile": "tc_while", "fdWhile": "fd_while", "rrWhile": "rr_while", "rbWhile": "rb_while"}


def whole(vector):
    """A priority vector as a bridge with instances has it. Without them the bridge is a region of its own."""
    return list(vector) if len(vector) == 7 else [vector[0], vector[1], vector[2], 0, *vector[2:]]


def full(times):
    return times if len(times) == 5 else (*times, 20)


class Daemon:
    def __init__(self):
        self.folder = os.open(RUN, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.states = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.links, self.trees, self.configs, self.stamps = {}, {}, {}, {}
        self.kernel = netlink()
        self.kernel.settimeout(2)
        self.events = netlink(1)
        self.events.setsockopt(socket.SOL_SOCKET, 33, 4 << 20)
        self.events.setsockopt(270, 1, VLAN_EVENTS)

    def put(self, index, option):
        """Tell the kernel something about a port. One that is gone or without a link is closed already."""
        error = change(self.kernel, index, option)
        if error not in (0, errno.ENETDOWN, errno.ENODEV, errno.EOPNOTSUPP, errno.EINVAL):
            raise OSError(error, "the kernel refused to change a port")
        if error in (errno.EOPNOTSUPP, errno.EINVAL) and index in self.links and _text(SYS, self.links[index].name, "brport/state"):
            raise OSError(error, "the kernel refused to change a port")

    def put_tree(self, bridge, index, msti, state):
        """The same for the VLANs of one instance. A bridge that leaves the protocol loses its instances first."""
        error = change_tree(self.kernel, index, msti, state)
        if error not in (0, errno.ENETDOWN, errno.ENODEV) and self.ours(bridge) and _text(SYS, self.links[index].name, "brport/state"):
            raise OSError(error, "the kernel refused to change a port in an instance")

    def assign(self, bridge, first, last, msti):
        """Put VLANs into an instance. Returns whether one of them is gone."""
        error = assign(self.kernel, bridge, first, last, msti)
        if error not in (0, errno.ENOENT, errno.ENODEV) and self.ours(bridge):
            raise OSError(error, "the kernel refused to put a VLAN into an instance")
        return bool(error)

    # ---- the kernel's side ----
    def dump(self):
        body = LINK.pack(0, 0, 0, 0, 0)
        self.events.sendto(HEADER.pack(HEADER.size + len(body), GETLINK, 0x301, 7, 0) + body, (0, 0))
        self.events.settimeout(3)
        while self.heard():
            pass
        self.events.setblocking(False)

    def heard(self):
        """Read once from the kernel. False at the end of a list that was asked for."""
        data, _, flags, sender = self.events.recvmsg(1 << 18)
        if flags & socket.MSG_TRUNC:
            raise RuntimeError("a message of the kernel was cut off")
        for kind, sequence, body in messages(data) if not sender[0] else ():
            if kind == 3 and sequence == 7:
                return False
            if kind == 2:
                raise RuntimeError("the kernel does not list its interfaces")
            if kind in (NEWLINK, DELLINK) and len(body) >= LINK.size:
                self.event(kind, body)
            if kind in (NEWVLAN, DELVLAN) and len(body) >= VLAN.size:
                _, index = VLAN.unpack_from(body)
                for tree in self.trees.values():
                    tree.loose = tree.loose or index == tree.index or index in tree.members
        return True

    def event(self, kind, body):
        family, _, index, _, _ = LINK.unpack_from(body)
        if kind == DELLINK:
            # For the bridge family only the port is gone, otherwise the interface. A port that lost a VLAN may look the same.
            if family == socket.AF_BRIDGE and self.stays(index):
                return
            for tree in self.trees.values():
                tree.leave(index)
            if family != socket.AF_BRIDGE:
                self.links.pop(index, None)
                self.drop(index)
            elif index in self.links:
                self.links[index].master = 0
            return
        if family:
            return
        link, old = Link(body), self.links.get(index)
        self.links[index] = link
        if old and old.master != link.master:
            for tree in self.trees.values():
                tree.leave(index)
        if index in self.trees:
            self.trees[index].changed(link)
        if link.master in self.trees and link.number:
            self.trees[link.master].follow(link)

    def stays(self, index):
        """Whether an interface still is a port of the bridge that it was in."""
        found, old = ask(self.kernel, index), self.links.get(index)
        return bool(found and old and old.master) and Link(found).master == old.master

    def drop(self, index):
        tree = self.trees.pop(index, None)
        if tree:
            tree.close()
            with suppress(OSError):
                os.unlink(str(index), dir_fd=self.states)

    # ---- the options ----
    def load(self, name):
        """The options of a bridge, read again when the file is another one. None when there is none."""
        try:
            info = os.stat(name, dir_fd=self.folder)
            if (stamp := (info.st_ino, info.st_mtime_ns)) != self.stamps.get(name):
                with open(os.open(name, os.O_RDONLY | os.O_CLOEXEC, dir_fd=self.folder)) as file:
                    self.configs[int(name)] = json.load(file)
                self.stamps[name] = stamp
            return self.configs[int(name)]
        except FileNotFoundError:
            return None

    def options(self):
        """Read the options that changed, and begin and end with bridges."""
        found = {int(name): options for name in os.listdir(self.folder) if name.isdecimal() and (options := self.load(name)) is not None}
        for index in [index for index in self.trees if index not in found or not self.ours(index)]:
            self.drop(index)
        for index in [index for index in self.configs if index not in found]:
            del self.configs[index]
            self.stamps.pop(str(index), None)
        for index, options in found.items():
            link = self.links.get(index)
            if index in self.trees and bool(options.get("mst")) != bool(self.trees[index].several):
                # The protocol with instances is another one, and begins with closed ports.
                self.drop(index)
            if index in self.trees:
                if options is not self.trees[index].options:
                    self.trees[index].configure(link, options)
                    self.report(index)
            elif link and self.ours(index):
                tree = self.trees[index] = Tree(self, link, options)
                for port in [port for port in self.links.values() if port.master == index and port.number]:
                    tree.follow(port)
                tree.tie()
                self.report(index)
        return bool(found)

    def ours(self, index):
        return index in self.links and _text(SYS, self.links[index].name, "bridge/stp_state") == USER

    def check(self):
        """What the kernel does with each port has to be what the protocol says. A difference closes the port."""
        for tree in self.trees.values():
            tree.changed(self.links[tree.index])
            for index, member in [*tree.members.items()]:
                port, now = tree.bridge.ports[index], _text(SYS, member.name, "brport/state")
                if port.enabled and now.isdecimal() and int(now) != KERNEL[(port.cist if tree.several else port).state]:
                    tree.bridge.enable(index, False)
                    self.put(index, (PORT_STATE, bytes([BLOCKING])))
                    tree.bridge.enable(index, True)

    def report(self, index):
        name, text = str(index), json.dumps(self.trees[index].report())
        with open(os.open(name + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o644, dir_fd=self.states), "w") as file:
            file.write(text)
        os.rename(name + ".new", name, src_dir_fd=self.states, dst_dir_fd=self.states)

    # ---- running ----
    def frames(self, member, tree):
        while member.room:
            try:
                frame = member.sock.recv(LONGEST)
            except BlockingIOError:
                return
            except OSError as exc:
                if exc.errno not in (errno.ENETDOWN, errno.ENODEV, errno.ENXIO):
                    raise
                return
            member.room -= 1
            data = payload(frame)
            if data:
                tree.bridge.receive(member.index, data)
        # The rest waits in the socket, which holds little, and is lost without work for anybody.
        tree.bridge.ports[member.index].flooded = True

    def serve(self):
        self.dump()
        tick, idle = time.monotonic() + 1, 0
        self.options()
        while True:
            signal.alarm(WATCHDOG)
            poll, sockets = select.poll(), {member.sock.fileno(): (member, tree) for tree in self.trees.values() for member in tree.members.values()
                                            if member.sock and member.room}
            for number in (self.events.fileno(), *sockets):
                poll.register(number, select.POLLIN)
            ready = [number for number, _ in poll.poll(max(tick - time.monotonic(), 0) * 1000 + 1)]
            if self.events.fileno() in ready:
                # What the kernel says comes first: a frame may be from a link that is new.
                try:
                    while True:
                        self.heard()
                except BlockingIOError:
                    pass
                for tree in self.trees.values():
                    if tree.loose:
                        tree.tie()
            for number in ready:
                member, tree = sockets.get(number, (None, None))
                # The number may belong to another socket by now, or to none.
                if member and member.sock and member.sock.fileno() == number and tree.members.get(member.index) is member:
                    self.frames(member, tree)
            now = time.monotonic()
            if now < tick:
                continue
            # A pause of the whole machine is not made up for with many ticks at once.
            tick = max(tick + 1, now + 0.5)
            idle = 0 if self.options() else idle + 1
            for index, tree in self.trees.items():
                tree.bridge.tick()
                for member in tree.members.values():
                    tree.bridge.ports[member.index].flooded = False
                    member.room = FRAMES
                if tree.loose or not tree.bridge.clock % 5:
                    tree.tie()
            self.check()
            for index in self.trees:
                self.report(index)
            if idle >= 3:
                return


def confine(account=ACCOUNT):
    """Give up every right but the two for the ports and for the raw sockets, for good."""
    libc = ctypes.CDLL(None, use_errno=True)

    def control(option, value):
        if libc.prctl(option, ctypes.c_ulong(value), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)):
            raise OSError(ctypes.get_errno(), "the rights of the program cannot be given up")
    for capability in range(int(_text("/proc/sys/kernel/cap_last_cap")) + 1):
        control(24, capability)
    control(8, 1)
    os.setgroups([])
    os.setresgid(account, account, account)
    os.setresuid(account, account, account)
    kept = 1 << NET_ADMIN | 1 << NET_RAW
    header = struct.pack("=Ii", 0x20080522, 0)
    if libc.capset(header, struct.pack("=6I", kept, kept, 0, 0, 0, 0)):
        raise OSError(ctypes.get_errno(), "the rights of the program cannot be given up")
    control(8, 0)
    control(38, 1)
    resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    now = dict(line.split(":\t") for line in Path("/proc/self/status").read_text().splitlines() if ":\t" in line)
    if any(int(now["Cap" + name], 16) != (kept if name in ("Eff", "Prm") else 0) for name in ("Eff", "Prm", "Inh", "Bnd", "Amb")):
        raise RuntimeError("the program still has rights it does not need")


def main():
    signal.alarm(WATCHDOG)
    folders()
    lock = LOCK.open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        # Without an error, so that it is not started once more.
        return print("Another one is running", file=sys.stderr)
    for file in STATE.iterdir():
        with suppress(OSError):
            file.unlink()
    os.nice(-10)
    Path("/proc/self/oom_score_adj").write_text("-900")
    daemon = Daemon()
    confine()
    daemon.serve()
    # A bridge may have come in the last moment. Whoever brought it saw that this program runs, or starts another.
    lock.close()
    if any(name.isdecimal() for name in os.listdir(daemon.folder)):
        sys.exit("A bridge came while the program ended")


# ---- the menus' side ----
def folders():
    for folder in (RUN, STATE):
        folder.mkdir(exist_ok=True)
        folder.chmod(0o755)  # A command has a strict umask, and the program reads both without rights.
    os.chown(STATE, ACCOUNT, ACCOUNT)


def running(path=None):
    """Whether the program runs, which holds its lock."""
    try:
        with (path or LOCK).open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return False
    except BlockingIOError:
        return True
    except OSError:
        return False


def launch(service=SERVICE, alive=None):
    # Two bridges of a configuration can ask within a moment. The program that comes up for the first serves both, and
    # a second supervisor would end without it and leave it alone.
    until = time.monotonic() + 5
    while time.monotonic() < until and subprocess.run(["pgrep", "-f", "/etc/openros/services.d/" + service + "$"],
                                                      capture_output=True, timeout=5).returncode == 0:
        if (alive or running)():
            return
        time.sleep(.05)
    # A supervisor that waits before its next try would start a second one later.
    subprocess.run(["pkill", "-f", "/etc/openros/supervise " + service + "$"], capture_output=True, timeout=5)
    subprocess.Popen(["/etc/openros/supervise", service], start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})


def index_of(dev):
    text = _text(SYS, dev, "ifindex")
    if not text.isdecimal():
        raise ValueError("No such interface")
    return int(text)


def _option(values):
    """The options of a port as the program takes them."""
    number = values.get("priority", "0x80")
    return {"priority": int(number, 0), "path-cost": int(values.get("path-cost") or 0),
            "internal-path-cost": int(values.get("internal-path-cost") or 0), "edge": values.get("edge", "auto"),
            "point-to-point": values.get("point-to-point", "auto"),
            **{name: values.get(name) in ("true", "yes") for name in ("restricted-role", "restricted-tcn", "bpdu-guard")}}


def write(config, bridge):
    """Put down the options of a bridge and its ports. The program reads them within a second."""
    import openros_interfaces as links
    own = links.saved(config, bridge)
    ports, several = {}, links.instances(config, bridge) if by_instance(bridge) else None
    for dev, master in config["ports"].items():
        if master == bridge and (SYS / dev).exists():
            options = {**OPTIONS, **_option(links.port_options(config, dev)), "mst": links.overrides(config, dev) if several else {}}
            if options != OPTIONS:
                ports[str(index_of(dev))] = options
    wanted = {"hold": int(own.get("transmit-hold-count", "6")), "cost-mode": own.get("port-cost-mode", "long"), "ports": ports,
              **({"mst": several} if several else {})}
    path = RUN / str(index_of(bridge))
    try:
        old = json.loads(path.read_text())
    except (OSError, ValueError):
        old = {}
    if {key: value for key, value in old.items() if key != "serial"} == wanted:
        return old["serial"]
    wanted["serial"] = time.monotonic_ns()
    fresh = path.with_name(path.name + ".new")
    fresh.write_text(json.dumps(wanted))
    fresh.chmod(0o644)
    fresh.rename(path)
    return wanted["serial"]


def settle(config):
    """Bring the options in step with the saved ones, for every bridge that uses the program."""
    wanted = False
    for path in RUN.glob("[0-9]*") if RUN.exists() else ():
        name = next((name for name, link in config["links"].items() if link["kind"] == "bridge" and
                     _text(SYS, name, "ifindex") == path.name), None)
        if name and _text(SYS, name, "bridge/stp_state") == USER:
            write(config, name)
            wanted = True
        elif not path.name.endswith(".new"):
            path.unlink(missing_ok=True)
    if wanted and not running():
        launch()


def _mode(bridge, value):
    (SYS / bridge / "bridge/stp_state").write_text(str(value))


def close(bridge, state=BLOCKING):
    """Close every port of a bridge, or open them when no protocol does it."""
    with netlink() as conn:
        conn.settimeout(2)
        for port in (SYS / bridge / "brif").iterdir():
            error = change(conn, index_of(port.name), (PORT_STATE, bytes([state])))
            if error not in (0, errno.ENETDOWN, errno.ENODEV):
                raise OSError(error, "the kernel refused to change a port")


def active(bridge):
    return _text(SYS, bridge, "bridge/stp_state") == USER


def turn_on(config, bridge, wait=8):
    """Leave the ports of a bridge to the program. It has to answer, otherwise everything is as before.
    wait: 0 leaves the ports closed until it does. A bridge that had this protocol before the restart is brought up so."""
    if active(bridge):
        write(config, bridge)
        return None if running() else launch()
    if not os.access(HELPER, os.X_OK):
        raise ValueError("Rapid spanning tree is not part of this image")
    folders()
    before = _text(SYS, bridge, "bridge/stp_state")
    path = RUN / str(index_of(bridge))
    path.unlink(missing_ok=True)
    try:
        serial = write(config, bridge)
        if before != "0":
            _mode(bridge, 0)
        _mode(bridge, 1)
        if not active(bridge):
            raise ValueError("The kernel did not leave the ports of the bridge to the rapid spanning tree")
        close(bridge)
        launched = 0
        until = time.monotonic() + wait
        while True:
            if not running() and time.monotonic() - launched > 2:
                launch()
                launched = time.monotonic()
            # One that runs already is known to work. Without ports there is nothing to wait for.
            if (not wait or not launched and not any((SYS / bridge / "brif").iterdir())
                    or (found := status(index_of(bridge))) and found["serial"] >= serial):
                return
            if time.monotonic() > until:
                raise ValueError("The rapid spanning tree does not answer")
            time.sleep(0.1)
    except Exception:
        path.unlink(missing_ok=True)
        _mode(bridge, 0)
        if before == "1":
            _mode(bridge, 1)
        else:
            close(bridge, FORWARDING)
        raise


def turn_off(bridge, stp, halted=False):
    """Give the ports back to the kernel, with its own protocol or with none. halted: after halt()."""
    if halted or active(bridge):
        (RUN / str(index_of(bridge))).unlink(missing_ok=True)
        # With its own protocol the kernel goes on from closed ports. With none it leaves them as they are.
        _mode(bridge, 0)
        if stp:
            _mode(bridge, 1)
        else:
            close(bridge, FORWARDING)


def halt(bridge):
    """Take a bridge from the program and leave its ports closed, until turn_on or turn_off goes on with them."""
    if _text(SYS, bridge, "bridge/stp_state") != "0":
        (RUN / str(index_of(bridge))).unlink(missing_ok=True)
        _mode(bridge, 0)
    close(bridge)


BRIDGE_NUMBERS = ("serial", "at", "identifier", "root", "root-cost", "root-port", "regional", "internal-cost")
TREE_FORM = {"role": str, "state": str, "id": int, "cost": int, "forwards": int, "discards": int, "changes": int}
PORT_FORM = {**TREE_FORM, "enabled": bool, "guarded": bool, "flooded": bool, "edge": bool, "auto-edge": bool, "point-to-point": bool, "rstp": bool,
             "tx": int, "rx": int, "tx-tc": int, "rx-tc": int, "internal-cost": int, "internal": bool}
ROLES = {rstp.DISABLED, rstp.ROOT, rstp.DESIGNATED, rstp.ALTERNATE, rstp.BACKUP, mstp.MASTER}
INSIDE = {"heard": ROLES, "info": {"disabled", "aged", "mine", "received"}, "migration": {"CHECKING_RSTP", "SELECTING_STP", "SENSING"},
          "topology": {"INACTIVE", "LEARNING", "ACTIVE"}}


def _numbers(data, form, vector):
    """The numbers in a part of the report, or None when it has another form."""
    if (any(type(data[name]) is not kind for name, kind in form.items()) or data["role"] not in ROLES or data["state"] not in KERNEL
            or len(data["vector"]) != vector):
        return None
    return [*data["vector"], *([] if data["changed"] is None else [data["changed"]]), *(data[name] for name, kind in form.items() if kind is int)]


def _checked(data):
    """Whether a report has the form that report() gives it."""
    numbers = [data[name] for name in BRIDGE_NUMBERS]
    if type(data["digest"]) is not str or len(data["digest"]) not in (0, 32) or data["digest"].strip("0123456789abcdef"):
        return False
    for msti, tree in data["trees"].items():
        numbers += [int(msti), *(tree[name] for name in ("identifier", "root", "cost", "port"))]
    for port in data["ports"].values():
        parts = [_numbers(port, PORT_FORM, 7), *(_numbers(tree, TREE_FORM, 4) for tree in port["trees"].values())]
        inside = port["inside"]
        if (None in parts or len(port["times"]) != 5 or any(inside[name] not in known for name, known in INSIDE.items())
                or any(type(inside["flags"][name]) is not bool for name in FLAGS) or [len(row) for row in inside["said"]] != [12] * 3):
            return False
        numbers += [*sum(parts, []), *port["times"], *(inside["timers"][name] for name in TIMERS), *sum(inside["said"], []),
                    *map(int, port["trees"]), *(tree["hops"] for tree in port["trees"].values())]
    return all(type(value) is int and 0 <= value < 1 << 64 for value in numbers)


def status(index):
    """What the program says about a bridge, or None. It has no rights, so its word is checked like that of a stranger."""
    try:
        with open(os.open(STATE / str(index), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)) as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 1 << 20:
                return None
            data = json.loads(file.read(1 << 20))
        if not _checked(data):
            return None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None
    # A program that ended or hangs says nothing new.
    return data if -1 <= time.monotonic() - data["at"] <= WATCHDOG + 1 else None


if __name__ == "__main__":
    main()
