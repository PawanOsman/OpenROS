# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The Multiple Spanning Tree Protocol of IEEE 802.1Q, clause 13.

One tree, the CIST, reaches every bridge. Bridges with the same configuration identifier are a region, and have further
trees among themselves, each for some of the VLANs. To the rest of the network a region looks like one bridge.

This is the counterpart of openros_rstp for such a bridge and knows as little about the kernel. Tree 0 is the CIST. The names
of the variables, timers and states are those of the standard."""
from __future__ import annotations

import hashlib
import hmac
import struct

from openros_rstp import (AGREEMENT, ALTERNATE, BACKUP, CONFIG, DESIGNATED, DISABLED, DISCARDING, FORWARD, FORWARDING, LEARN, LEARNING, LIMITS, LLC,
                          MIGRATE_TIME, MOST_STEPS, PROPOSAL, ROOT, RST, TC, TC_ACK, TCN)

MASTER = "master"
CIST = 0
VERSION = 3
MASTERED = 128
# What the two bits for the role mean in the message of an instance. In that of the CIST 0 is no role.
CODES = {3: DESIGNATED, 2: ROOT, 1: ALTERNATE, 0: MASTER}
ROLES = {DESIGNATED: 3, ROOT: 2, ALTERNATE: 1, BACKUP: 1, DISABLED: 0, MASTER: 0}
ACTIVE = (ROOT, DESIGNATED, MASTER)
ADDRESS = (1 << 48) - 1
# 13.7, the key that every bridge uses for the digest of its table.
KEY = bytes.fromhex("13AC06A62E47FD51F95D2BA243CD0346")


def digest(vlans):
    """13.7: what stands for the table of the VLANs. vlans: {VLAN: instance}, the others are in the CIST."""
    table = b"".join(struct.pack(">H", vlans.get(vid, 0) if 0 < vid < 4095 else 0) for vid in range(4096))
    return hmac.new(KEY, table, hashlib.md5).digest()


def region(name, revision, vlans):
    """13.7: the configuration identifier, as it stands in a BPDU."""
    return b"\0" + name.encode()[:32].ljust(32, b"\0") + struct.pack(">H", revision) + digest(vlans)


class Message:
    """What a BPDU says about one tree. An instance has the message of the CIST that it came with."""
    __slots__ = ("type", "flags", "role", "vector", "times", "internal", "instances", "cist")

    def __init__(self, kind, flags=0, role=DESIGNATED, vector=None, times=None, internal=False, cist=None):
        self.type, self.flags, self.role, self.vector, self.times, self.internal = kind, flags, role, vector, times, internal
        self.instances, self.cist = {}, cist

    def __repr__(self):
        return f"<{self.type:02x} {self.role} {self.flags:02x} {self.vector} {self.times} {self.internal} {self.instances}>"


def parse(data, number, mine, hops):
    """A Message for the bytes behind an Ethernet header, or None when they are no BPDU. number: the port it came in on.
    mine: the configuration identifier here. hops: what counts for one that comes from outside the region."""
    if len(data) < 7 or data[:3] != LLC or data[3:5] != b"\0\0":
        return None
    version, kind, body = data[5], data[6], data[3:]
    if kind == TCN:
        return Message(TCN)
    if kind == RST and version >= 2:
        if len(body) < 36:
            return None
    elif kind != CONFIG or len(body) < 35:
        return None
    flags, root, cost, regional, port, age, most, hello, delay = struct.unpack_from(">BQIQHHHHH", body, 4)
    if kind == CONFIG and age >= most:
        return None
    role = DESIGNATED if kind == CONFIG else {3: DESIGNATED, 2: ROOT, 1: ALTERNATE}.get(flags >> 2 & 3)
    if role is None:
        # Without a role it counts as a configuration BPDU.
        kind, role = CONFIG, DESIGNATED
    if kind == CONFIG:
        flags &= TC | TC_ACK

    def within(name, value):
        low, high = LIMITS[name]
        return min(max(round(value / 256), low), high)
    # 14.4: an MST BPDU has no part for version 1 and a whole number of messages. What is otherwise is read as an RST BPDU.
    length = struct.unpack_from(">H", body, 36)[0] if kind == RST and version >= VERSION and len(body) >= 102 and not body[35] else 0
    full = 64 <= length <= 64 + 64 * 16 and length % 16 == 0 and len(body) >= 38 + length
    inner, bridge, left = struct.unpack_from(">IQB", body, 89) if full else (0, regional, 0)
    internal = full and body[38:89] == mine
    found = Message(kind, flags, role, (root, cost, regional, inner, bridge, port, number),
                    (min(age / 256, 255), within("max-age", most), within("hello", hello), within("forward-delay", delay),
                     min(left, 40) if internal else hops), internal)
    for at in range(102, 38 + length, 16) if internal else ():
        flags, root, cost, bridges, ports, left = struct.unpack_from(">BQIBBB", body, at)
        msti = root >> 48 & 0xFFF
        found.instances.setdefault(msti, Message(
            RST, flags, CODES[flags >> 2 & 3], (root, cost, (bridges & 0xF0) << 56 | msti << 48 | bridge & ADDRESS, (ports & 0xF0) << 8 | port & 0xFFF, number),
            (min(left, 40),), True, found))
    return found


def superior(new, old):
    """13.9: better, or from the port that sent what is known."""
    return new[:-1] < old[:-1] or (new[-3] & ADDRESS == old[-3] & ADDRESS and new[-2] & 0xFFF == old[-2] & 0xFFF)


def holds(new, old):
    """Whether an agreement about old information still stands. As in openros_rstp only one about the very same does."""
    return new[:-1] == old[:-1]


class Tree:
    """The variables of one port in one tree."""

    def __init__(self, port, msti, priority, cost):
        self.port, self.msti, self.cost = port, msti, cost
        self.port_id = (priority & 0xF0) << 8 | port.number & 0xFFF
        self.forwards = self.discards = self.changes = 0
        self.changed = None
        self.state = DISCARDING
        self.begin()

    def begin(self):
        nothing, most = (0,) * (7 if self.msti == CIST else 5), 20
        self.role, self.selected_role, self.info_is = DISABLED, DISABLED, "disabled"
        self.state = DISCARDING
        self.pim, self.tcm, self.prt = "DISABLED", "INACTIVE", "INIT_PORT"
        self.port_priority = self.designated_priority = nothing
        self.port_times = self.designated_times = (0, 20, 2, 15, most) if self.msti == CIST else (most,)
        self.learn = self.forward = self.learning = self.forwarding = False
        self.agree = self.agreed = self.proposed = self.proposing = self.disputed = self.mastered = False
        self.sync = self.re_root = True
        self.synced = False
        self.reselect, self.selected, self.updt_info = True, False, False
        self.rcvd_msg = self.rcvd_tc = self.tc_prop = False
        self.message, self.told = None, 0
        self.fdb_flush = True
        self.fd_while, self.rr_while = 20, 15
        self.rb_while = self.rcvd_info_while = self.tc_while = 0


class Port:
    """The variables that all trees of a port share. key is its owner's name for it. instances: {instance: (priority, cost)}
    for those that differ from what the port has in the CIST."""

    def __init__(self, key, number, *, priority=0x80, cost=20000, internal_cost=0, instances=None, edge=False, auto_edge=True, point_to_point=True,
                 restricted_role=False, restricted_tcn=False, guard=False):
        self.key, self.number, self.cost, self.admin_edge, self.auto_edge = key, number, cost, edge, auto_edge
        self.point_to_point, self.restricted_role, self.restricted_tcn = point_to_point, restricted_role, restricted_tcn
        self.guard, self.guarded = guard, False
        self.internal_cost, self.instances = internal_cost or cost, instances or {}
        self.trees = {CIST: Tree(self, CIST, priority, self.internal_cost)}
        self.enabled = self.heard = False
        self.message = None
        self.received = self.sent = self.received_tc = self.sent_tc = 0
        self.flooded = False
        self.begin()

    def grow(self, wanted):
        """Have a part in these instances and no others. Returns the parts that are new."""
        for msti in [msti for msti in self.trees if msti != CIST and msti not in wanted]:
            del self.trees[msti]
        new = [Tree(self, msti, *(own or usual for own, usual in zip(self.instances.get(msti, (0x80, 0)), (0, self.internal_cost))))
               for msti in wanted if msti not in self.trees]
        self.trees.update((tree.msti, tree) for tree in new)
        return new

    def begin(self):
        for tree in self.trees.values():
            tree.begin()
        self.prx, self.ppm = "DISCARD", "CHECKING_RSTP"
        self.bdm = "EDGE" if self.admin_edge else "NOT_EDGE"
        self.oper_edge, self.isolate = self.admin_edge, False
        self.info_internal = self.rcvd_internal = False
        # The region goes by another bridge than the one that the neighbour outside knows. It takes that for somebody else
        # with worse news and does not listen until its old news is too old, so a port must not open as fast as usual.
        self.renamed = False
        # Whether both ends of a link inside the region know the same way out of it, see Bridge._confirm.
        self.confirmed, self.confirm_while = False, 0
        self.rcvd_bpdu = self.rcvd_rstp = self.rcvd_stp = self.rcvd_tcn = self.rcvd_tc_ack = self.tc_ack = False
        self.new_info, self.new_info_msti, self.send_rstp, self.mcheck = True, True, True, False
        self.tx_count = self.hello_when = 0
        self.edge_delay_while = self.mdelay_while = MIGRATE_TIME

    @property
    def cist(self):
        return self.trees[CIST]

    @property
    def usable(self):
        return self.enabled and not self.guarded

    @property
    def hello(self):
        return self.cist.designated_times[2]

    @property
    def max_age(self):
        return self.cist.designated_times[1]

    @property
    def fwd_delay(self):
        return self.cist.designated_times[3]

    @property
    def forward_delay(self):
        return self.hello if self.send_rstp and not self.renamed else self.fwd_delay

    @property
    def edge_delay(self):
        return MIGRATE_TIME if self.point_to_point else self.max_age


class Bridge:
    """The state machines of one bridge and its ports. instances: {instance: priority}"""

    def __init__(self, identifier, *, send, state, flush, max_age=20, hello=2, forward_delay=15, hold=6, hops=20, name="", revision=0,
                 vlans=None, instances=None):
        self.identifier, self._send, self._state, self._flush = identifier, send, state, flush
        self.times, self.hold, self.hops = (0, max_age, hello, forward_delay), hold, hops
        self.region, self.instances = region(name, revision, vlans or {}), dict(instances or {})
        self.ports = {}
        self.roots = {}
        self._forget()
        self.clock = 0

    def own(self, msti):
        """The identifier of this bridge in a tree."""
        return self.identifier if msti == CIST else self.instances[msti] << 48 | msti << 48 | self.identifier & ADDRESS

    def _forget(self):
        """{tree: (root priority, root times, root port)} of a bridge that knows no other."""
        self.roots = {CIST: ((self.identifier, 0, self.identifier, 0, self.identifier, 0, 0), (*self.times, self.hops), None)}
        for msti in self.instances:
            own = self.own(msti)
            self.roots[msti] = (own, 0, own, 0, 0), (self.hops,), None

    # ---- what the owner does ----
    def configure(self, identifier=None, times=None, hold=None, hops=None, name="", revision=0, vlans=None, instances=None):
        """Other values of the bridge. What the neighbours agreed to is about the old ones, so every port with a neighbour
        closes first and asks again."""
        self.identifier, self.times = identifier or self.identifier, times or self.times
        self.hold, self.hops = hold or self.hold, hops or self.hops
        if vlans is not None:
            self.region, self.instances = region(name, revision, vlans), dict(instances or {})
        self._forget()
        for port in self.ports.values():
            new = port.grow(self.instances)
            if not port.oper_edge:
                for tree in port.trees.values():
                    self._state(port, tree.msti, DISCARDING)
                port.begin()
                if port.heard:
                    # The neighbour may hold on to what it was told before for three hellos, and say nothing.
                    port.edge_delay_while = 3 * self.times[2] + 2
            else:
                for tree in new:
                    self._state(port, tree.msti, DISCARDING)
            for tree in port.trees.values():
                tree.reselect, tree.selected = True, False
        self.run()

    def add(self, port):
        port.grow(self.instances)
        self.ports[port.key] = port
        for msti in port.trees:
            self._state(port, msti, DISCARDING)
        self.run()
        return port

    def remove(self, key):
        self.ports.pop(key, None)
        for port in self.ports.values():
            for tree in port.trees.values():
                tree.reselect, tree.selected = True, False
        self.run()

    def enable(self, key, up):
        """The link of a port came or went. One that comes back begins anew, also after its guard has closed it."""
        port = self.ports[key]
        if up and not port.enabled:
            port.guarded = False
        port.enabled = up
        port.heard = port.heard and up
        self.run()

    def receive(self, key, data):
        """The bytes behind the Ethernet header of a frame for the bridges."""
        port = self.ports.get(key)
        if not port or not port.usable:
            return
        message = parse(data, port.cist.port_id, self.region, self.hops)
        if not message:
            return
        port.received += 1
        port.heard = True
        if port.guard:
            port.guarded = True
            return self.run()
        if message.type != TCN and message.role == DESIGNATED and message.vector[4] == self.identifier and message.vector[5] == port.cist.port_id:
            # What this port sent comes back to it. It has nobody on the other side but a loop, and stays closed.
            port.oper_edge, port.edge_delay_while = False, MIGRATE_TIME
            for tree in port.trees.values():
                tree.agreed, tree.disputed, tree.fd_while = False, tree.learn or tree.forward, port.max_age
            return self.run()
        port.received_tc += message.type == TCN or bool(message.flags & TC)
        port.message, port.rcvd_bpdu = message, True
        self.run()

    def tick(self):
        """One second has passed."""
        self.clock += 1
        for port in self.ports.values():
            for timer in ("hello_when", "mdelay_while", "edge_delay_while", "confirm_while", "tx_count"):
                setattr(port, timer, max(getattr(port, timer) - 1, 0))
            for tree in port.trees.values():
                for timer in ("tc_while", "fd_while", "rcvd_info_while", "rr_while", "rb_while"):
                    setattr(tree, timer, max(getattr(tree, timer) - 1, 0))
            if port.flooded:
                port.oper_edge = port.oper_edge and port.admin_edge
                port.edge_delay_while = MIGRATE_TIME
                for tree in port.trees.values():
                    tree.fd_while = tree.fd_while if tree.forward else max(tree.fd_while, 2)
                    if tree.info_is == "received":
                        tree.rcvd_info_while = max(tree.rcvd_info_while, 3)
        self.run()

    # ---- running ----
    def run(self):
        """Take every transition whose condition holds, until there is none."""
        steps, moved = 0, True

        def count():
            nonlocal steps, moved
            moved, steps = True, steps + 1
            if steps > MOST_STEPS:
                raise RuntimeError("the state machines do not settle")
        while moved:
            moved = False
            for port in list(self.ports.values()):
                for machine in (self._receive, self._migrate, self._confirm):
                    while machine(port):
                        count()
                for tree in port.trees.values():
                    while self._information(port, tree):
                        count()
                while self._bridge_detection(port):
                    count()
                for tree in port.trees.values():
                    for machine in (self._transition, self._port_state, self._topology):
                        while machine(port, tree):
                            count()
            if any(tree.reselect for port in self.ports.values() for tree in port.trees.values()):
                self._select()
                moved = True
        for port in self.ports.values():
            while self._transmit(port):
                pass

    def _receive(self, p):
        """Port receive"""
        if not p.usable:
            if p.rcvd_bpdu or p.edge_delay_while != MIGRATE_TIME:
                p.rcvd_bpdu = p.rcvd_rstp = p.rcvd_stp = False
                for tree in p.trees.values():
                    tree.rcvd_msg = False
                p.edge_delay_while, p.prx = MIGRATE_TIME, "DISCARD"
                return True
            return False
        if not p.rcvd_bpdu or p.prx == "RECEIVE" and any(tree.rcvd_msg for tree in p.trees.values()):
            return False
        m = p.message
        if m.type == RST:
            p.rcvd_rstp = True
        else:
            p.rcvd_stp = True
        p.oper_edge = p.isolate = p.rcvd_bpdu = False
        # As in openros_rstp: one frame that is late or lost does not make the neighbour go away.
        p.prx, p.edge_delay_while = "RECEIVE", 3 * p.hello
        if m.internal and not p.rcvd_internal:
            self._doubt(p)
        p.rcvd_internal = m.internal
        p.cist.message, p.cist.rcvd_msg = m, True
        for msti, tree in p.trees.items():
            if msti != CIST and m.internal and msti in m.instances:
                tree.message, tree.rcvd_msg = m.instances[msti], True
            elif msti != CIST and tree.info_is == "received" and not m.internal:
                # The neighbour is not of this region any more, and speaks for no instance of it.
                tree.rcvd_info_while = 0
        return True

    def _migrate(self, p):
        """Port protocol migration"""
        def checking():
            self._speak(p, True)
            p.ppm, p.mcheck, p.mdelay_while = "CHECKING_RSTP", False, MIGRATE_TIME

        def sensing():
            p.ppm, p.rcvd_rstp, p.rcvd_stp = "SENSING", False, False
        if p.ppm == "CHECKING_RSTP":
            if p.mdelay_while == 0:
                sensing()
            elif p.mdelay_while != MIGRATE_TIME and not p.usable:
                checking()
            else:
                return False
        elif p.ppm == "SENSING":
            if not p.usable or p.mcheck or not p.send_rstp and p.rcvd_rstp:
                checking()
            elif p.send_rstp and p.rcvd_stp:
                self._speak(p, False)
                p.ppm, p.mdelay_while = "SELECTING_STP", MIGRATE_TIME
            else:
                return False
        elif p.mdelay_while == 0 or not p.usable or p.mcheck:
            sensing()
        else:
            return False
        return True

    @staticmethod
    def _speak(p, rapid):
        """An STP bridge is told this bridge as the designated one, and not the root of the region."""
        if p.send_rstp != rapid:
            p.send_rstp = rapid
            p.cist.reselect, p.cist.selected = True, False

    def _bridge_detection(self, p):
        """Whether a port has no bridge behind it. See openros_rstp."""
        if p.bdm == "EDGE":
            if not p.usable and not p.admin_edge or not p.oper_edge:
                p.bdm, p.oper_edge = "NOT_EDGE", False
                return True
        elif (not p.usable and p.admin_edge
              or p.edge_delay_while == 0 and p.auto_edge and p.send_rstp and p.cist.proposing and not p.flooded):
            p.bdm, p.oper_edge = "EDGE", True
            return True
        elif p.isolate and not p.usable:
            p.isolate = False
            return True
        elif (not p.isolate and p.usable and p.edge_delay_while == 0 and not p.admin_edge and not p.auto_edge and p.send_rstp
              and p.cist.proposing and p.point_to_point):
            p.isolate = True
            return True
        return False

    # ---- sending ----
    def _transmit(self, p):
        """Port transmit"""
        cist, others = p.cist, [tree for msti, tree in p.trees.items() if msti != CIST]
        if not p.usable or not all(tree.selected and not tree.updt_info for tree in p.trees.values()):
            return False
        if p.hello_when == 0:
            p.new_info = p.new_info or cist.role == DESIGNATED or cist.role == ROOT and cist.tc_while != 0
            p.new_info_msti = p.new_info_msti or any(tree.role == DESIGNATED or tree.role == ROOT and tree.tc_while != 0 for tree in others)
            p.hello_when = p.hello
            return True
        # Nobody behind a master port knows the instances.
        if not (p.new_info or p.new_info_msti and p.send_rstp and not any(tree.role == MASTER for tree in others)) or p.tx_count >= self.hold:
            return False
        if cist.role == DISABLED:
            return False
        if p.send_rstp:
            self._put(p, RST)
            p.tc_ack = False
        elif cist.role == DESIGNATED:
            self._put(p, CONFIG)
            p.tc_ack = False
        elif cist.role == ROOT:
            self._put(p, TCN)
        else:
            return False
        p.new_info = p.new_info_msti = False
        p.tx_count += 1
        p.hello_when = p.hello
        return True

    @staticmethod
    def _flags(tree):
        return (TC * bool(tree.tc_while) | PROPOSAL * tree.proposing | ROLES[tree.role] << 2 | LEARN * tree.learning | FORWARD * tree.forwarding
                | AGREEMENT * tree.agree)

    def _put(self, p, kind):
        cist = p.cist
        if kind == TCN:
            data = b"\0\0\0" + bytes([TCN])
        else:
            flags = self._flags(cist) if kind == RST else TC * bool(cist.tc_while) | TC_ACK * p.tc_ack
            root, cost, regional, inner, bridge, port, _ = cist.designated_priority
            *times, hops = cist.designated_times
            data = struct.pack(">HBBBQIQHHHHH", 0, VERSION if kind == RST else 0, kind, flags, root, min(cost, 0xFFFFFFFF), regional, port,
                               *(round(value * 256) for value in times))
            if kind == RST:
                messages = b"".join(self._message(p, tree) for msti, tree in sorted(p.trees.items()) if msti != CIST and tree.role != DISABLED)
                data += struct.pack(">BH", 0, 64 + len(messages)) + self.region + struct.pack(">IQB", min(inner, 0xFFFFFFFF), bridge, hops) + messages
        p.sent += 1
        p.sent_tc += kind == TCN or bool(cist.tc_while)
        self._send(p, LLC + data)

    def _message(self, p, tree):
        root, cost, bridge, port, _ = tree.designated_priority
        return struct.pack(">BQIBBB", self._flags(tree) | MASTERED * self._master(p, tree), root, min(cost, 0xFFFFFFFF), bridge >> 56 & 0xF0,
                           port >> 8 & 0xF0, tree.designated_times[0])

    def _master(self, p, tree):
        """Whether the way out of the region is behind this bridge."""
        return tree.role in (ROOT, DESIGNATED) and any(
            other.role == MASTER or other.mastered and other.role in (ROOT, DESIGNATED) and port is not p
            for port in self.ports.values() if (other := port.trees.get(tree.msti)))

    # ---- port information ----
    @staticmethod
    def _tell(p, tree):
        if tree.msti == CIST:
            p.new_info = True
        else:
            p.new_info_msti = True

    def _information(self, p, t):
        cist = p.cist
        if not p.usable:
            if t.info_is != "disabled" or t.rcvd_msg:
                t.rcvd_msg = t.proposing = t.proposed = t.agree = t.agreed = t.mastered = False
                t.rcvd_info_while = 0
                t.info_is, t.pim = "disabled", "DISABLED"
                p.info_internal = p.rcvd_internal = p.rcvd_internal and t is not cist
                t.reselect, t.selected = True, False
                return True
            return False
        # An instance waits until the CIST has worked on the same frame, or has told others its news.
        waits, there = t.updt_info or cist.updt_info, t.rcvd_msg and (t is cist or not cist.rcvd_msg)
        if t.pim == "DISABLED":
            self._aged(t)
        elif t.selected and t.updt_info:
            t.proposing = t.proposed = False
            t.agreed = t.agreed and t.info_is == "mine" and holds(t.designated_priority, t.port_priority)
            t.synced = t.synced and t.agreed
            if t is cist and t.info_is == "mine" and not p.rcvd_internal and p.send_rstp and t.port_priority[2] != t.designated_priority[2]:
                p.renamed = True
            t.port_priority, t.port_times = t.designated_priority, t.designated_times
            t.updt_info, t.info_is, t.pim, t.told = False, "mine", "CURRENT", self.clock
            self._tell(p, t)
        elif t.pim == "CURRENT" and t.info_is == "received" and t.rcvd_info_while == 0 and not waits and not t.rcvd_msg:
            self._aged(t)
        elif t.pim == "CURRENT" and there and not waits:
            self._take(p, t, t.message)
            t.rcvd_msg = False
        else:
            return False
        return True

    @staticmethod
    def _aged(t):
        t.info_is, t.pim, t.reselect, t.selected = "aged", "AGED", True, False

    def _take(self, p, t, m):
        """What a BPDU says about one tree"""
        cist = t.msti == CIST
        # A change of the topology outside the region is one for all trees.
        others = [tree for tree in p.trees.values() if tree is not t] if cist and not p.rcvd_internal else []
        if m.type == TCN:
            p.rcvd_tcn = True
            for tree in others:
                tree.rcvd_tc = True
            return
        for tree in others:
            tree.mastered = False
        if not cist:
            t.mastered = p.point_to_point and bool(m.flags & MASTERED)
        same = m.vector[:-1] == t.port_priority[:-1]
        if m.role == DESIGNATED:
            repeated = same and m.times == t.port_times and (not cist or p.info_internal == p.rcvd_internal)
            if not same and not superior(m.vector, t.port_priority):
                # Somebody with worse news who already learns addresses has not heard this port.
                if m.type == RST and m.flags & LEARN:
                    t.disputed, t.agreed = True, False
                return
            if not repeated:
                t.agreed = t.proposing = False
            p.info_internal = p.rcvd_internal
            if m.type == RST and m.flags & PROPOSAL:
                t.proposed = True
            self._tc_flags(p, t, m, others)
            if not repeated:
                t.agree = t.agree and t.info_is == "received" and holds(m.vector, t.port_priority)
                t.port_priority, t.port_times = m.vector, m.times
                t.info_is, t.reselect, t.selected = "received", True, False
            hello = p.cist.port_times[2]
            alive = t.port_times[-1] > 1 if p.rcvd_internal else round(t.port_times[0] + 1) <= t.port_times[1]
            t.rcvd_info_while = 3 * hello if alive else 0
        elif m.role in (ROOT, ALTERNATE) and m.vector[:-1] >= t.port_priority[:-1]:
            # Nothing in the word of an alternate port tells which news it is about, so what may have crossed the last does not
            # count. It says it again when it is asked again.
            late = m.role == ROOT or t.agreed or self.clock > t.told + 1
            t.agreed = late and p.point_to_point and bool(m.flags & AGREEMENT) and self._agrees(p, t, m, same)
            if t.agreed:
                t.proposing = False
                p.renamed = p.renamed and not cist
            self._tc_flags(p, t, m, others)

    @staticmethod
    def _agrees(p, t, m, same):
        """Whether an agreement is about what this port says. One about another root was sent before the neighbour heard of
        this one, and so was one from its root port that does not add to the cost and the age of what is told here."""
        ours = t.port_priority
        if t.msti != CIST:
            # 13.16: with another way through the CIST the instances may be connected in another way too.
            return (m.cist.vector[:3] == p.cist.port_priority[:3] and m.vector[0] == ours[0]
                    and (m.role != ROOT or same or m.vector[1] > ours[1] and m.times[0] <= t.port_times[0]))
        if m.vector[0] != ours[0] or m.role != ROOT or same:
            return m.vector[0] == ours[0]
        if p.rcvd_internal:
            return m.vector[1:3] == ours[1:3] and m.vector[3] > ours[3] and m.times[4] <= t.port_times[4]
        return m.vector[1] > ours[1] and m.times[0] >= t.port_times[0]

    @staticmethod
    def _tc_flags(p, t, m, others):
        if m.flags & TC:
            for tree in (t, *others):
                tree.rcvd_tc = True
        if t.msti == CIST and m.type == CONFIG:
            p.rcvd_tc_ack = p.rcvd_tc_ack or bool(m.flags & TC_ACK)

    # ---- the instances and the way out of the region ----
    def _doubt(self, p):
        p.confirmed, p.confirm_while = False, 2 * self.roots[CIST][1][3]

    def _confirm(self, p):
        """Outside the region it counts as one bridge, and the CIST keeps loops over it away. That holds for an instance only
        among bridges that have the same way out: another one may still use an old one. So each of them closes the instances
        inside the region when the way changes, and opens them to a neighbour that has agreed to the new one in the CIST.
        Without an agreement it takes the time of the first protocol. The standard asks for less, see syncMaster in 13.26, and
        has loops for some seconds when two parts of a region meet."""
        t = p.cist
        if p.confirmed or not p.rcvd_internal or not t.selected or t.updt_info or t.role != t.selected_role:
            return False
        if t.role == DESIGNATED:
            known = t.forward and (t.synced and t.agreed or p.confirm_while == 0)
        else:
            known = t.role != DISABLED and (t.agree or p.confirm_while == 0)
        p.confirmed = known
        return known

    # ---- port role selection ----
    def _select(self):
        """The instances look at the roles in the CIST, so they follow it."""
        trees = [tree for port in self.ports.values() for tree in port.trees.values()]
        changed = {tree.msti for tree in trees if tree.reselect}
        for tree in trees:
            tree.reselect = False
        if CIST in changed:
            self._select_cist()
            changed = {CIST, *self.instances}
        for msti in changed - {CIST}:
            self._select_instance(msti)
        for tree in trees:
            tree.selected = True

    def _select_cist(self):
        own, ports = self.identifier, list(self.ports.values())
        best, times, chosen = (own, 0, own, 0, own, 0, 0), (*self.times, self.hops), None
        for p in ports:
            t = p.cist
            if t.info_is != "received" or p.restricted_role:
                continue
            root, cost, regional, inner, bridge, port, inside = t.port_priority
            vector = ((root, cost, regional, inner + t.cost, bridge, port, inside) if p.info_internal
                      else (root, cost + p.cost, own, 0, bridge, port, inside))
            if bridge & ADDRESS != own & ADDRESS and vector < best:
                age, most, hello, delay, hops = t.port_times
                best, chosen = vector, p
                times = (age, most, hello, delay, hops - 1) if p.info_internal else (round(age + 1), most, hello, delay, self.hops)
        before = self.roots[CIST][0]
        self.roots[CIST] = best, times, chosen
        if before[:3] != best[:3] and (before[1] or best[1]):
            for p in ports:
                self._doubt(p)
        for p in ports:
            t = p.cist
            t.designated_priority = (best[0], best[1], best[2] if p.send_rstp else own, best[3], own, t.port_id, t.port_id)
            t.designated_times = (times[0], times[1], self.times[2], times[3], times[4])
            self._role(t, p is chosen, own)

    def _select_instance(self, msti):
        own, ports = self.own(msti), list(self.ports.values())
        best, hops, chosen = (own, 0, own, 0, 0), self.hops, None
        for p in ports:
            t = p.trees[msti]
            if t.info_is != "received" or p.restricted_role or not p.info_internal:
                continue
            root, cost, bridge, port, inside = t.port_priority
            vector = (root, cost + t.cost, bridge, port, inside)
            if bridge & ADDRESS != own & ADDRESS and vector < best:
                best, hops, chosen = vector, t.port_times[0] - 1, p
        self.roots[msti] = best, (hops,), chosen
        for p in ports:
            t = p.trees[msti]
            t.designated_priority, t.designated_times = (best[0], best[1], own, t.port_id, t.port_id), (hops,)
            outside = p.cist.info_is == "received" and not p.info_internal and p.cist.selected_role
            if t.info_is != "disabled" and outside in (ROOT, ALTERNATE, BACKUP):
                # At the edge of the region an instance does what the CIST does.
                t.selected_role = MASTER if outside == ROOT else ALTERNATE
                t.updt_info = t.info_is != "mine" or t.port_priority != t.designated_priority or t.port_times != t.designated_times
            else:
                self._role(t, p is chosen, own)

    @staticmethod
    def _role(t, chosen, own):
        if t.info_is == "disabled":
            t.selected_role, t.updt_info = DISABLED, False
        elif t.info_is == "aged":
            t.selected_role, t.updt_info = DESIGNATED, True
        elif t.info_is == "mine":
            t.selected_role = DESIGNATED
            t.updt_info = t.port_priority != t.designated_priority or t.port_times != t.designated_times
        elif chosen:
            t.selected_role, t.updt_info = ROOT, False
        elif t.designated_priority[:-1] < t.port_priority[:-1]:
            t.selected_role, t.updt_info = DESIGNATED, True
        else:
            t.selected_role, t.updt_info = BACKUP if t.port_priority[-3] & ADDRESS == own & ADDRESS else ALTERNATE, False

    # ---- port role transitions ----
    def _tree(self, msti):
        return [port.trees[msti] for port in self.ports.values()]

    def _all_synced(self, t):
        return all(o.selected and o.role == o.selected_role and not o.updt_info and (o.synced or o.role == ROOT) for o in self._tree(t.msti))

    def _set_all(self, msti, name):
        for tree in self._tree(msti):
            setattr(tree, name, True)

    def _transition(self, p, t):
        if not t.selected or t.updt_info:
            return False
        if t.msti != CIST and not p.rcvd_internal and t.selected_role != DISABLED:
            return self._edge_of_region(p, t)
        return {DISABLED: self._disabled_port, ROOT: self._root_port, DESIGNATED: self._designated_port}.get(
            t.selected_role, self._blocked_port)(p, t)

    @staticmethod
    def _disabled_port(p, t):
        if t.role != DISABLED or t.prt == "INIT_PORT":
            t.role, t.prt = DISABLED, "DISABLE_PORT"
            t.learn = t.forward = False
        elif t.prt == "DISABLE_PORT":
            if t.learning or t.forwarding:
                return False
            t.prt = "DISABLED_PORT"
        elif t.fd_while == p.max_age and not t.sync and not t.re_root and t.synced and t.rr_while == 0:
            return False
        if t.prt == "DISABLED_PORT":
            t.fd_while, t.rr_while, t.synced = p.max_age, 0, True
            t.sync = t.re_root = False
        return True

    def _root_port(self, p, t):
        if t.role != ROOT:
            t.role, t.prt, t.rr_while = ROOT, "ROOT_PORT", p.fwd_delay
        elif t.proposed and not t.agree:
            self._set_all(t.msti, "sync")
            t.proposed = False
        elif not t.agree and self._all_synced(t) or t.proposed and t.agree:
            t.proposed = t.sync = False
            t.agree = True
            self._tell(p, t)
        elif t.msti != CIST and not p.confirmed:
            if not t.learn and not t.forward:
                return False
            t.learn = t.forward = False
        elif not t.forward and not t.re_root:
            self._set_all(t.msti, "re_root")
        elif t.re_root and t.forward:
            t.re_root = False
        elif t.rr_while != p.fwd_delay:
            t.rr_while = p.fwd_delay
        elif not t.forward and (t.fd_while == 0 or t.rb_while == 0 and all(o.rr_while == 0 for o in self._tree(t.msti) if o is not t)):
            if not t.learn:
                t.fd_while, t.learn = p.forward_delay, True
            else:
                t.fd_while, t.forward = 0, True
        else:
            return False
        return True

    @staticmethod
    def _edge_of_region(p, t):
        """Here the VLANs of an instance are open when the CIST is."""
        given = t.role, t.learn, t.forward, t.synced, t.sync, t.re_root, t.proposed, t.proposing, t.disputed
        opens = t.selected_role in (MASTER, DESIGNATED)
        wanted = t.selected_role, opens and p.cist.learn, opens and p.cist.forward, True, False, False, False, False, False
        t.role, t.learn, t.forward, t.synced, t.sync, t.re_root, t.proposed, t.proposing, t.disputed = wanted
        t.prt, t.rr_while, t.fd_while = "BLOCK_PORT", 0, p.fwd_delay
        return given != wanted

    @staticmethod
    def _closes(p, t):
        return ((t.sync and not t.synced or t.re_root and t.rr_while != 0 or t.disputed or p.isolate or t.msti != CIST and not p.confirmed)
                and not p.oper_edge and (t.learn or t.forward))

    @staticmethod
    def _settles(p, t):
        return (not t.learning and not t.forwarding or t.agreed or p.oper_edge) and not t.synced or t.sync and t.synced

    @staticmethod
    def _shut(p, t):
        t.learn = t.forward = t.disputed = False
        t.fd_while = p.forward_delay

    def _designated_port(self, p, t):
        ready = ((t.fd_while == 0 or t.agreed or p.oper_edge) and (t.rr_while == 0 or not t.re_root) and not t.sync and not p.isolate
                 and (t.msti == CIST or p.confirmed or p.oper_edge))
        if t.role != DESIGNATED:
            t.role, t.prt = DESIGNATED, "DESIGNATED_PORT"
        elif not t.forward and not t.agreed and not t.proposing and not p.oper_edge:
            t.proposing = True
            if t.msti == CIST:
                p.edge_delay_while = max(p.edge_delay, p.edge_delay_while)
            self._tell(p, t)
        elif self._settles(p, t):
            t.rr_while, t.synced, t.sync = 0, True, False
        elif t.rr_while == 0 and t.re_root:
            t.re_root = False
        elif self._closes(p, t):
            self._shut(p, t)
        elif ready and not t.learn:
            t.learn, t.fd_while = True, p.forward_delay
        elif ready and not t.forward:
            t.forward, t.fd_while, t.agreed = True, 0, p.send_rstp
        else:
            return False
        return True

    def _blocked_port(self, p, t):
        if t.role != t.selected_role:
            t.role, t.prt = t.selected_role, "BLOCK_PORT"
            t.learn = t.forward = False
        elif t.prt == "BLOCK_PORT":
            if t.learning or t.forwarding:
                return False
            t.prt = "ALTERNATE_PORT"
            self._alternate(p, t)
        elif t.proposed and not t.agree:
            self._set_all(t.msti, "sync")
            t.proposed = False
        elif not t.agree and self._all_synced(t) or t.proposed and t.agree:
            t.proposed, t.agree = False, True
            self._tell(p, t)
        elif t.role == BACKUP and t.rb_while != 2 * p.hello:
            t.rb_while = 2 * p.hello
        elif t.fd_while != p.fwd_delay or t.sync or t.re_root or not t.synced:
            self._alternate(p, t)
        else:
            return False
        return True

    @staticmethod
    def _alternate(p, t):
        t.fd_while, t.synced, t.rr_while = p.fwd_delay, True, 0
        t.sync = t.re_root = False

    # ---- port state transition ----
    def _port_state(self, p, t):
        if t.state == DISCARDING and t.learn:
            new = LEARNING
        elif t.state == LEARNING and t.forward and t.learn:
            new = FORWARDING
        elif t.state != DISCARDING and not t.learn or t.state == FORWARDING and not t.forward:
            new = DISCARDING
        else:
            return False
        # The owner has done it when this returns. Only then may the others hear of it.
        self._state(p, t.msti, new)
        t.forwards += new == FORWARDING
        t.discards += new == DISCARDING
        t.state, t.learning, t.forwarding = new, new != DISCARDING, new == FORWARDING
        return True

    # ---- topology change ----
    def _topology(self, p, t):
        if t.fdb_flush:
            self._flush(p)
            t.fdb_flush = False
            return True
        cist, active = t.msti == CIST, t.role in ACTIVE

        def quiet():
            t.rcvd_tc = t.tc_prop = False
            if cist:
                p.rcvd_tcn = p.rcvd_tc_ack = False
        if t.tcm == "INACTIVE":
            if not t.learn:
                return False
            t.tcm = "LEARNING"
            quiet()
        elif t.tcm == "LEARNING":
            if active and t.forward and not p.oper_edge:
                self._new_tc_while(p, t)
                self._propagate(p, t)
                self._tell(p, t)
                t.tcm, t.changes, t.changed = "ACTIVE", t.changes + 1, self.clock
            elif t.rcvd_tc or t.tc_prop or cist and (p.rcvd_tcn or p.rcvd_tc_ack):
                quiet()
            elif not active and not t.learn and not t.learning:
                t.tcm, t.fdb_flush, t.tc_while = "INACTIVE", True, 0
                p.tc_ack = p.tc_ack and not cist
            else:
                return False
        elif not active or p.oper_edge:
            t.tcm = "LEARNING"
            quiet()
        elif t.rcvd_tc or cist and p.rcvd_tcn:
            if cist and p.rcvd_tcn:
                self._new_tc_while(p, t)
            if cist:
                p.rcvd_tcn, p.tc_ack = False, p.tc_ack or t.role == DESIGNATED
            t.rcvd_tc = False
            self._propagate(p, t)
        elif t.tc_prop:
            self._new_tc_while(p, t)
            t.fdb_flush, t.tc_prop = True, False
        elif cist and p.rcvd_tc_ack:
            t.tc_while, p.rcvd_tc_ack = 0, False
        else:
            return False
        return True

    def _new_tc_while(self, p, t):
        if t.tc_while == 0:
            if p.send_rstp:
                t.tc_while = p.hello + 1
                self._tell(p, t)
            else:
                times = self.roots[CIST][1]
                t.tc_while = times[1] + times[3]

    def _propagate(self, p, t):
        if not p.restricted_tcn:
            for other in self._tree(t.msti):
                if other is not t:
                    other.tc_prop = True
