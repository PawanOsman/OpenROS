# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The Rapid Spanning Tree Protocol of IEEE 802.1D-2004, clauses 9 and 17.

Nothing here knows the kernel. A Bridge is told about its ports, their links and the frames that arrive, and a tick each
second. It calls its owner back to send a frame, to put a port into a state and to forget the addresses learned on one.
The names of the variables, timers and states are those of the standard, so that they can be compared with it."""
from __future__ import annotations

import struct

DISABLED, ROOT, DESIGNATED, ALTERNATE, BACKUP = "disabled", "root", "designated", "alternate", "backup"
DISCARDING, LEARNING, FORWARDING = "discarding", "learning", "forwarding"
CONFIG, RST, TCN = 0x00, 0x02, 0x80
LLC = b"\x42\x42\x03"
MIGRATE_TIME = 3
# Table 17-1. What a neighbour says is brought into these limits, so that it cannot stop or rush a timer here.
LIMITS = {"max-age": (6, 40), "hello": (1, 10), "forward-delay": (4, 30)}
TC, PROPOSAL, LEARN, FORWARD, AGREEMENT, TC_ACK = 1, 2, 16, 32, 64, 128
ROLES = {DESIGNATED: 3, ROOT: 2, ALTERNATE: 1, BACKUP: 1, DISABLED: 0}
# More steps than any change of a full bridge takes. Beyond it something is wrong, and the owner has to start again.
MOST_STEPS = 200000


def identity(priority, address):
    """A bridge identifier, as the number it is compared as."""
    return priority << 48 | int(address.replace(":", ""), 16)


def text(value):
    """A bridge identifier for people: 0x8000.02:00:00:00:00:01"""
    raw = f"{value:016X}"
    return "0x" + raw[:4].lower() + "." + ":".join(raw[at:at + 2] for at in range(4, 16, 2))


class Message:
    """A BPDU that was received."""
    __slots__ = ("type", "flags", "role", "vector", "times")

    def __init__(self, kind, flags=0, role=DESIGNATED, vector=None, times=None):
        self.type, self.flags, self.role, self.vector, self.times = kind, flags, role, vector, times

    def __repr__(self):
        return f"<{self.type:02x} {self.role} {self.flags:02x} {self.vector} {self.times}>"


def parse(data, number):
    """A Message for the bytes behind an Ethernet header, or None when they are no BPDU. number: the port it came in on."""
    if len(data) < 7 or data[:3] != LLC or data[3:5] != b"\0\0":
        return None
    version, kind = data[5], data[6]
    if kind == TCN:
        return Message(TCN)
    # A version that is newer than RSTP begins with the same fields. An older one has no RST BPDU.
    if kind == RST and version >= 2:
        if len(data) < 3 + 36:
            return None
    elif kind != CONFIG or len(data) < 3 + 35:
        return None
    flags, root, cost, bridge, port, age, most, hello, delay = struct.unpack_from(">BQIQHHHHH", data, 7)
    if kind == CONFIG and age >= most:
        return None
    role = DESIGNATED if kind == CONFIG else {3: DESIGNATED, 2: ROOT, 1: ALTERNATE}.get(flags >> 2 & 3)
    if role is None:
        # 9.3.3: without a role it counts as a configuration BPDU.
        kind, role = CONFIG, DESIGNATED
    if kind == CONFIG:
        flags &= TC | TC_ACK

    def within(name, value):
        low, high = LIMITS[name]
        return min(max(round(value / 256), low), high)
    return Message(kind, flags, role, (root, min(cost, 0xFFFFFFFF), bridge, port, number),
                   (min(age / 256, 255), within("max-age", most), within("hello", hello), within("forward-delay", delay)))


class Port:
    """The variables of one port. key is its owner's name for it."""

    def __init__(self, key, number, *, priority=0x80, cost=20000, edge=False, auto_edge=True, point_to_point=True,
                 restricted_role=False, restricted_tcn=False, guard=False):
        self.key, self.number = key, number
        self.port_id = (priority & 0xF0) << 8 | number & 0xFFF
        self.cost, self.admin_edge, self.auto_edge = cost, edge, auto_edge
        self.point_to_point, self.restricted_role, self.restricted_tcn = point_to_point, restricted_role, restricted_tcn
        self.guard, self.guarded = guard, False
        self.enabled = self.heard = False
        self.message = None
        self.received = self.sent = self.received_tc = self.sent_tc = 0
        self.forwards = self.discards = self.changes = 0
        self.changed = None
        # Set while more arrives than is read. What is known from the port is then neither forgotten nor trusted.
        self.flooded = False
        self.begin()

    def begin(self):
        self.role, self.selected_role, self.info_is = DISABLED, DISABLED, "disabled"
        self.state = DISCARDING
        self.prx, self.ppm, self.pim, self.tcm = "DISCARD", "CHECKING_RSTP", "DISABLED", "INACTIVE"
        self.prt = "INIT_PORT"
        self.bdm = "EDGE" if self.admin_edge else "NOT_EDGE"
        self.oper_edge = self.admin_edge
        self.port_priority = self.designated_priority = (0, 0, 0, 0, 0)
        self.port_times = self.designated_times = (0, 20, 2, 15)
        self.learn = self.forward = self.learning = self.forwarding = False
        self.agree = self.agreed = self.proposed = self.proposing = self.disputed = self.isolate = False
        self.sync = self.re_root = True
        self.synced = False
        self.reselect, self.selected, self.updt_info = True, False, False
        self.rcvd_bpdu = self.rcvd_msg = self.rcvd_rstp = self.rcvd_stp = False
        self.rcvd_tc = self.rcvd_tcn = self.rcvd_tc_ack = self.tc_ack = self.tc_prop = False
        self.new_info, self.send_rstp, self.mcheck = True, True, False
        self.fdb_flush = True
        self.tx_count = 0
        self.edge_delay_while = self.mdelay_while = MIGRATE_TIME
        self.fd_while, self.rr_while, self.told = 20, 15, 0
        self.hello_when = self.rb_while = self.rcvd_info_while = self.tc_while = 0

    @property
    def usable(self):
        return self.enabled and not self.guarded

    # ---- 17.20, conditions ----
    @property
    def hello(self):
        return self.designated_times[2]

    @property
    def max_age(self):
        return self.designated_times[1]

    @property
    def fwd_delay(self):
        return self.designated_times[3]

    @property
    def forward_delay(self):
        return self.hello if self.send_rstp else self.fwd_delay

    @property
    def edge_delay(self):
        return MIGRATE_TIME if self.point_to_point else self.max_age


def superior(new, old):
    """17.6: better, or from the port that sent what is known. Only the address and the port number tell who it is."""
    return new[:4] < old[:4] or (new[2] & 0xFFFFFFFFFFFF == old[2] & 0xFFFFFFFFFFFF and new[3] & 0xFFF == old[3] & 0xFFF)


def holds(new, old):
    """Whether an agreement about old information still stands. For the standard it does whenever the new one is no worse.
    Here it has to be the same. Old news of a root, or of a way to it, can go round for a while after a link is gone (known
    as counting to infinity), and an agreement that is kept over it closes a loop. The neighbour is only asked once more."""
    return new[:4] == old[:4]


class Bridge:
    """The state machines of one bridge and its ports."""

    def __init__(self, identifier, *, send, state, flush, max_age=20, hello=2, forward_delay=15, hold=6):
        self.identifier, self._send, self._state, self._flush = identifier, send, state, flush
        self.times, self.hold = (0, max_age, hello, forward_delay), hold
        self.ports = {}
        self.root_priority, self.root_times, self.root_port = (identifier, 0, identifier, 0, 0), self.times, None
        self.clock = 0

    # ---- what the owner does ----
    def configure(self, identifier=None, times=None, hold=None):
        """17.13: other values of the bridge. What its neighbours agreed to is about the old ones, and could leave a loop
        until they hear of it. So every port with a neighbour closes first and asks again."""
        self.identifier = identifier or self.identifier
        self.times, self.hold = times or self.times, hold or self.hold
        for port in self.ports.values():
            if not port.oper_edge:
                self._state(port, DISCARDING)
                port.begin()
                if port.heard:
                    # The neighbour may hold on to what it was told before for three hellos, and say nothing.
                    port.edge_delay_while = 3 * self.times[2] + 2
            port.reselect, port.selected = True, False
        self.run()

    def add(self, port):
        self.ports[port.key] = port
        self._state(port, DISCARDING)
        self.run()
        return port

    def remove(self, key):
        self.ports.pop(key, None)
        for port in self.ports.values():
            port.reselect, port.selected = True, False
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
        message = parse(data, port.port_id)
        if not message:
            return
        port.received += 1
        port.heard = True
        if port.guard:
            port.guarded = True
            return self.run()
        if message.type != TCN and message.role == DESIGNATED and message.vector[2] == self.identifier and message.vector[3] == port.port_id:
            # What this port sent comes back to it. It has nobody on the other side but a loop, and stays closed.
            port.oper_edge, port.agreed, port.disputed = False, False, port.learn or port.forward
            port.fd_while, port.edge_delay_while = port.max_age, MIGRATE_TIME
            return self.run()
        port.received_tc += message.type == TCN or bool(message.flags & TC)
        port.message, port.rcvd_bpdu = message, True
        self.run()

    def tick(self):
        """17.22: one second has passed."""
        self.clock += 1
        for port in self.ports.values():
            for timer in ("hello_when", "tc_while", "fd_while", "rcvd_info_while", "rr_while", "rb_while", "mdelay_while",
                          "edge_delay_while", "tx_count"):
                value = getattr(port, timer)
                if value > 0:
                    setattr(port, timer, value - 1)
            if port.flooded:
                port.oper_edge = port.oper_edge and port.admin_edge
                port.edge_delay_while = MIGRATE_TIME
                port.fd_while = port.fd_while if port.forward else max(port.fd_while, 2)
                if port.info_is == "received":
                    port.rcvd_info_while = max(port.rcvd_info_while, 3)
        self.run()

    # ---- running ----
    def run(self):
        """Take every transition whose condition holds, until there is none."""
        steps, moved = 0, True
        while moved:
            moved = False
            for port in list(self.ports.values()):
                for machine in (self._receive, self._migrate, self._information, self._bridge_detection, self._transition, self._port_state,
                                self._topology):
                    while machine(port):
                        moved = True
                        steps += 1
                        if steps > MOST_STEPS:
                            raise RuntimeError("the state machines do not settle")
            if any(port.reselect for port in self.ports.values()):
                self._select()
                moved = True
        for port in self.ports.values():
            while self._transmit(port):
                pass

    def _receive(self, p):
        """17.23, port receive"""
        if not p.usable:
            if p.rcvd_bpdu or p.edge_delay_while != MIGRATE_TIME:
                p.rcvd_bpdu = p.rcvd_rstp = p.rcvd_stp = p.rcvd_msg = False
                p.edge_delay_while = MIGRATE_TIME
                p.prx = "DISCARD"
                return True
            return False
        if p.rcvd_bpdu and not (p.prx == "RECEIVE" and p.rcvd_msg):
            if p.message.type == RST:
                p.rcvd_rstp = True
            else:
                p.rcvd_stp = True
            p.oper_edge = p.isolate = p.rcvd_bpdu = False
            # There is a bridge. One frame of it that is late or lost does not make it go away: a timer of three seconds
            # can end after little more than two, which is when its next frame is due.
            p.rcvd_msg, p.edge_delay_while = True, 3 * p.hello
            p.prx = "RECEIVE"
            return True
        return False

    def _migrate(self, p):
        """17.24, port protocol migration"""
        def checking():
            p.ppm, p.mcheck, p.send_rstp, p.mdelay_while = "CHECKING_RSTP", False, True, MIGRATE_TIME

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
                p.ppm, p.send_rstp, p.mdelay_while = "SELECTING_STP", False, MIGRATE_TIME
            else:
                return False
        elif p.mdelay_while == 0 or not p.usable or p.mcheck:
            sensing()
        else:
            return False
        return True

    def _bridge_detection(self, p):
        """17.25, whether a port has no bridge behind it. 802.1Q-2011 added the isolated port: one that is told to have a
        single bridge behind it, and hears nothing. A link that works in one direction only would make a loop."""
        if p.bdm == "EDGE":
            if not p.usable and not p.admin_edge or not p.oper_edge:
                p.bdm, p.oper_edge = "NOT_EDGE", False
                return True
        elif (not p.usable and p.admin_edge
              or p.edge_delay_while == 0 and p.auto_edge and p.send_rstp and p.proposing and not p.flooded):
            p.bdm, p.oper_edge = "EDGE", True
            return True
        elif p.isolate and not p.usable:
            p.isolate = False
            return True
        elif (not p.isolate and p.usable and p.edge_delay_while == 0 and not p.admin_edge and not p.auto_edge and p.send_rstp
              and p.proposing and p.point_to_point):
            p.isolate = True
            return True
        return False

    def _transmit(self, p):
        """17.26, port transmit"""
        if not p.selected or p.updt_info or not p.usable:
            return False
        if p.hello_when == 0:
            p.new_info = p.new_info or p.role == DESIGNATED or p.role == ROOT and p.tc_while != 0
            p.hello_when = p.hello
            return True
        if not p.new_info or p.tx_count >= self.hold:
            return False
        if p.send_rstp:
            if p.role == DISABLED:
                return False
            self._put(p, RST)
            p.tc_ack = False
        elif p.role == DESIGNATED:
            self._put(p, CONFIG)
            p.tc_ack = False
        elif p.role == ROOT:
            self._put(p, TCN)
        else:
            return False
        p.new_info = False
        p.tx_count += 1
        p.hello_when = p.hello
        return True

    def _put(self, p, kind):
        """17.21.19 to 17.21.21"""
        if kind == TCN:
            data = b"\0\0\0" + bytes([TCN])
        else:
            flags = TC if p.tc_while else 0
            if kind == RST:
                flags |= (ROLES[p.role] << 2 | PROPOSAL * p.proposing | LEARN * p.learning | FORWARD * p.forwarding | AGREEMENT * p.agree)
            else:
                flags |= TC_ACK * p.tc_ack
            root, cost, bridge, port, _ = p.designated_priority
            age, most, hello, delay = p.designated_times
            data = struct.pack(">HBBBQIQHHHHH", 0, 2 if kind == RST else 0, kind, flags, root, cost, bridge, port,
                               *(round(value * 256) for value in (age, most, hello, delay)))
            data += b"\0" if kind == RST else b""
        p.sent += 1
        p.sent_tc += kind == TCN or bool(p.tc_while)
        self._send(p, LLC + data)

    # ---- 17.27, port information ----
    def _information(self, p):
        if not p.usable:
            if p.info_is != "disabled" or p.rcvd_msg:
                p.rcvd_msg = p.proposing = p.proposed = p.agree = p.agreed = False
                p.rcvd_info_while = 0
                p.info_is, p.pim = "disabled", "DISABLED"
                p.reselect, p.selected = True, False
                return True
            return False
        if p.pim == "DISABLED":
            self._aged(p)
        elif p.selected and p.updt_info:
            p.proposing = p.proposed = False
            p.agreed = p.agreed and p.info_is == "mine" and holds(p.designated_priority, p.port_priority)
            p.synced = p.synced and p.agreed
            p.port_priority, p.port_times = p.designated_priority, p.designated_times
            p.updt_info, p.info_is, p.new_info = False, "mine", True
            p.pim, p.told = "CURRENT", self.clock
        elif p.pim == "CURRENT" and p.info_is == "received" and p.rcvd_info_while == 0 and not p.updt_info and not p.rcvd_msg:
            self._aged(p)
        elif p.pim == "CURRENT" and p.rcvd_msg and not p.updt_info:
            self._take(p, p.message)
            p.rcvd_msg = False
        else:
            return False
        return True

    @staticmethod
    def _aged(p):
        p.info_is, p.pim, p.reselect, p.selected = "aged", "AGED", True, False

    def _take(self, p, m):
        """One BPDU that was received: 17.21.8 and the states behind RECEIVE"""
        if m.type == TCN:
            p.rcvd_tcn = True
            return
        if m.role == DESIGNATED:
            repeated = m.vector[:4] == p.port_priority[:4] and m.times == p.port_times
            if not repeated and not superior(m.vector, p.port_priority):
                # Somebody with worse news who already learns addresses has not heard this port.
                if m.type == RST and m.flags & LEARN:
                    p.disputed, p.agreed = True, False
                return
            if not repeated:
                p.agreed = p.proposing = False
            if m.type == RST and m.flags & PROPOSAL:
                p.proposed = True
            self._tc_flags(p, m)
            if not repeated:
                p.agree = p.agree and p.info_is == "received" and holds(m.vector, p.port_priority)
                p.port_priority, p.port_times = m.vector, m.times
                p.info_is, p.reselect, p.selected = "received", True, False
            age, most, hello, _ = p.port_times
            p.rcvd_info_while = 3 * hello if round(age + 1) <= most else 0
        elif m.vector[:4] >= p.port_priority[:4]:
            # An agreement about another root was sent before the neighbour heard of this one. So was one from its root port
            # that does not add to the cost and the age of what is told here. Some bridges answer with a copy of the question.
            # Nothing in the word of an alternate port tells which news it is about, so what may have crossed the last does not
            # count. It says it again when it is asked again.
            late = m.role == ROOT or p.agreed or self.clock > p.told + 1
            p.agreed = (late and p.point_to_point and bool(m.flags & AGREEMENT) and m.vector[0] == p.port_priority[0]
                        and (m.role != ROOT or m.vector[:4] == p.port_priority[:4]
                             or m.vector[1] > p.port_priority[1] and m.times[0] >= p.port_times[0]))
            if p.agreed:
                p.proposing = False
            self._tc_flags(p, m)

    @staticmethod
    def _tc_flags(p, m):
        p.rcvd_tc = p.rcvd_tc or bool(m.flags & TC)
        p.rcvd_tc_ack = p.rcvd_tc_ack or bool(m.flags & TC_ACK)

    # ---- 17.28, port role selection ----
    def _select(self):
        """17.21.25"""
        ports = list(self.ports.values())
        for p in ports:
            p.reselect = False
        own = self.identifier
        best, times, chosen = (own, 0, own, 0, 0), self.times, None
        for p in ports:
            if p.info_is != "received" or p.restricted_role:
                continue
            root, cost, bridge, port, inside = p.port_priority
            vector = (root, cost + p.cost, bridge, port, inside)
            if bridge & 0xFFFFFFFFFFFF != own & 0xFFFFFFFFFFFF and vector < best:
                age, most, hello, delay = p.port_times
                best, times, chosen = vector, (round(age + 1), most, hello, delay), p
        self.root_priority, self.root_times, self.root_port = best, times, chosen
        for p in ports:
            p.designated_priority = (best[0], best[1], own, p.port_id, p.port_id)
            p.designated_times = (times[0], times[1], self.times[2], times[3])
            if p.info_is == "disabled":
                p.selected_role = DISABLED
            elif p.info_is == "aged":
                p.updt_info, p.selected_role = True, DESIGNATED
            elif p.info_is == "mine":
                p.selected_role = DESIGNATED
                p.updt_info = p.port_priority != p.designated_priority or p.port_times != p.designated_times
            elif p is chosen:
                p.selected_role, p.updt_info = ROOT, False
            elif p.designated_priority[:4] < p.port_priority[:4]:
                p.selected_role, p.updt_info = DESIGNATED, True
            else:
                mine = p.port_priority[2] & 0xFFFFFFFFFFFF == own & 0xFFFFFFFFFFFF
                p.selected_role, p.updt_info = BACKUP if mine else ALTERNATE, False
        for p in ports:
            p.selected = True

    # ---- 17.29, port role transitions ----
    def _all_synced(self):
        return all(p.selected and p.role == p.selected_role and not p.updt_info and (p.synced or p.role == ROOT) for p in self.ports.values())

    def _set_all(self, name):
        for p in self.ports.values():
            setattr(p, name, True)

    def _transition(self, p):
        if not p.selected or p.updt_info:
            return False
        if p.selected_role == DISABLED:
            return self._disabled_port(p)
        if p.selected_role == ROOT:
            return self._root_port(p)
        if p.selected_role == DESIGNATED:
            return self._designated_port(p)
        return self._blocked_port(p)

    @staticmethod
    def _disabled_port(p):
        if p.role != DISABLED or p.prt == "INIT_PORT":
            p.role, p.prt = DISABLED, "DISABLE_PORT"
            p.learn = p.forward = False
        elif p.prt == "DISABLE_PORT":
            if p.learning or p.forwarding:
                return False
            p.prt = "DISABLED_PORT"
        elif p.fd_while == p.max_age and not p.sync and not p.re_root and p.synced and p.rr_while == 0:
            return False
        if p.prt == "DISABLED_PORT":
            p.fd_while, p.rr_while, p.synced = p.max_age, 0, True
            p.sync = p.re_root = False
        return True

    def _root_port(self, p):
        if p.role != ROOT:
            p.role, p.prt, p.rr_while = ROOT, "ROOT_PORT", p.fwd_delay
        elif p.proposed and not p.agree:
            self._set_all("sync")
            p.proposed = False
        elif self._all_synced() and not p.agree or p.proposed and p.agree:
            p.proposed = p.sync = False
            p.agree = p.new_info = True
        elif not p.forward and not p.re_root:
            self._set_all("re_root")
        elif p.re_root and p.forward:
            p.re_root = False
        elif p.rr_while != p.fwd_delay:
            p.rr_while = p.fwd_delay
        elif (p.fd_while == 0 or p.rb_while == 0 and all(o.rr_while == 0 for o in self.ports.values() if o is not p)) and not p.forward:
            if not p.learn:
                p.fd_while, p.learn = p.forward_delay, True
            else:
                p.fd_while, p.forward = 0, True
        else:
            return False
        return True

    @staticmethod
    def _designated_port(p):
        ready = (p.fd_while == 0 or p.agreed or p.oper_edge) and (p.rr_while == 0 or not p.re_root) and not p.sync and not p.isolate
        if p.role != DESIGNATED:
            p.role, p.prt = DESIGNATED, "DESIGNATED_PORT"
        elif not p.forward and not p.agreed and not p.proposing and not p.oper_edge:
            p.proposing, p.edge_delay_while, p.new_info = True, max(p.edge_delay, p.edge_delay_while), True
        elif (not p.learning and not p.forwarding and not p.synced or p.agreed and not p.synced or p.oper_edge and not p.synced
              or p.sync and p.synced):
            p.rr_while, p.synced, p.sync = 0, True, False
        elif p.rr_while == 0 and p.re_root:
            p.re_root = False
        elif (p.sync and not p.synced or p.re_root and p.rr_while != 0 or p.disputed or p.isolate) and not p.oper_edge and (p.learn or p.forward):
            p.learn = p.forward = p.disputed = False
            p.fd_while = p.forward_delay
        elif ready and not p.learn:
            p.learn, p.fd_while = True, p.forward_delay
        elif ready and not p.forward:
            p.forward, p.fd_while, p.agreed = True, 0, p.send_rstp
        else:
            return False
        return True

    def _blocked_port(self, p):
        if p.role != p.selected_role:
            p.role, p.prt = p.selected_role, "BLOCK_PORT"
            p.learn = p.forward = False
        elif p.prt == "BLOCK_PORT":
            if p.learning or p.forwarding:
                return False
            p.prt = "ALTERNATE_PORT"
            self._alternate(p)
        elif p.proposed and not p.agree:
            self._set_all("sync")
            p.proposed = False
        elif self._all_synced() and not p.agree or p.proposed and p.agree:
            p.proposed, p.agree, p.new_info = False, True, True
        elif p.role == BACKUP and p.rb_while != 2 * p.hello:
            p.rb_while = 2 * p.hello
        elif p.fd_while != p.fwd_delay or p.sync or p.re_root or not p.synced:
            self._alternate(p)
        else:
            return False
        return True

    @staticmethod
    def _alternate(p):
        p.fd_while, p.synced, p.rr_while = p.fwd_delay, True, 0
        p.sync = p.re_root = False

    # ---- 17.30, port state transition ----
    def _port_state(self, p):
        if p.state == DISCARDING and p.learn:
            new = LEARNING
        elif p.state == LEARNING and p.forward and p.learn:
            new = FORWARDING
        elif p.state != DISCARDING and not p.learn or p.state == FORWARDING and not p.forward:
            new = DISCARDING
        else:
            return False
        # The owner has done it when this returns. Only then may the others hear of it.
        self._state(p, new)
        p.forwards += new == FORWARDING
        p.discards += new == DISCARDING
        p.state, p.learning, p.forwarding = new, new != DISCARDING, new == FORWARDING
        return True

    # ---- 17.31, topology change ----
    def _topology(self, p):
        if p.fdb_flush:
            self._flush(p)
            p.fdb_flush = False
            return True
        active, heard = p.role in (ROOT, DESIGNATED), p.rcvd_tc or p.rcvd_tcn or p.rcvd_tc_ack or p.tc_prop
        if p.tcm == "INACTIVE":
            if not p.learn:
                return False
            p.tcm = "LEARNING"
            p.rcvd_tc = p.rcvd_tcn = p.rcvd_tc_ack = p.tc_prop = False
        elif p.tcm == "LEARNING":
            if active and p.forward and not p.oper_edge:
                self._new_tc_while(p)
                self._propagate(p)
                p.new_info, p.tcm = True, "ACTIVE"
                p.changes += 1
                p.changed = self.clock
            elif heard:
                p.rcvd_tc = p.rcvd_tcn = p.rcvd_tc_ack = p.tc_prop = False
            elif not active and not p.learn and not p.learning:
                p.tcm, p.fdb_flush, p.tc_while, p.tc_ack = "INACTIVE", True, 0, False
            else:
                return False
        elif not active or p.oper_edge:
            p.tcm = "LEARNING"
            p.rcvd_tc = p.rcvd_tcn = p.rcvd_tc_ack = p.tc_prop = False
        elif p.rcvd_tcn or p.rcvd_tc:
            if p.rcvd_tcn:
                self._new_tc_while(p)
            p.rcvd_tcn = p.rcvd_tc = False
            p.tc_ack = p.tc_ack or p.role == DESIGNATED
            self._propagate(p)
        elif p.tc_prop:
            self._new_tc_while(p)
            p.fdb_flush, p.tc_prop = True, False
        elif p.rcvd_tc_ack:
            p.tc_while, p.rcvd_tc_ack = 0, False
        else:
            return False
        return True

    def _new_tc_while(self, p):
        """17.21.7"""
        if p.tc_while == 0:
            if p.send_rstp:
                p.tc_while, p.new_info = p.hello + 1, True
            else:
                p.tc_while = self.root_times[1] + self.root_times[3]

    def _propagate(self, p):
        """17.21.18"""
        if not p.restricted_tcn:
            for other in self.ports.values():
                if other is not p:
                    other.tc_prop = True
