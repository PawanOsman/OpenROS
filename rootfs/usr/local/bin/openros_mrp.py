# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""MVRP: how bridges tell each other over a link which VLANs they need behind it (IEEE 802.1Q, clauses 10 and 11.2).

A port declares a VLAN to its neighbour when somebody behind another port wants it, and registers what the neighbour
declares. Nothing here touches the system: openros_mvrpd brings the frames, the time and the states of the ports."""
import random
import struct

GROUP, ETHERTYPE = bytes.fromhex("0180c2000021"), 0x88F5
VLANS = range(1, 4095)
JOIN, LEAVE, LEAVE_ALL = 0.2, 1.0, 10.0
NEW, JOIN_IN, IN, JOIN_EMPTY, EMPTY, LEFT = range(6)
EVENTS = ("New", "JoinIn", "In", "JoinEmpty", "Empty", "Leave")
APPLICANT = {"VO": "Very anxious Observer", "VP": "Very anxious Passive", "VN": "Very anxious New", "AN": "Anxious New", "AA": "Anxious Active",
             "QA": "Quiet Active", "LA": "Leaving Active", "AO": "Anxious Observer", "QO": "Quiet Observer", "AP": "Anxious Passive",
             "QP": "Quiet Passive", "LO": "Leaving Observer"}
REGISTRAR = ("IN", "LV", "MT")
DECLARED = frozenset(("VP", "VN", "AN", "AA", "QA", "AP", "QP"))
# The applicant, by what happens to it. A state that is not there stays as it is.
JOINED = {"VO": "VP", "LA": "AA", "AO": "AP", "QO": "QP", "LO": "VP"}
RENEWED = dict.fromkeys(set(APPLICANT) - {"VN", "AN"}, "VN")
DROPPED = {"VP": "VO", "VN": "LA", "AN": "LA", "AA": "LA", "QA": "LA", "AP": "AO", "QP": "QO"}
HEARD_JOIN = {"AA": "QA", "AO": "QO", "AP": "QP"}
SHARED_JOIN = {**HEARD_JOIN, "VO": "AO", "VP": "AP"}
HEARD_EMPTY = {"QA": "AA", "QO": "AO", "QP": "AP", "LO": "VO"}
HEARD_LEAVE = {"VO": "LO", "AN": "VN", "AA": "VP", "QA": "VP", "AO": "LO", "QO": "LO", "AP": "VP", "QP": "VP"}
# With a chance to send: the state after it, and what is sent. "state" tells only whether the VLAN is registered here.
SENDING = {"VP": ("AA", "join"), "VN": ("AN", "new"), "AN": ("QA", "new"), "AA": ("QA", "join"), "LA": ("VO", "leave"), "AP": ("QA", "join"),
           "LO": ("VO", "state")}
# The same together with the word that everybody is to say again what it wants.
SENDING_ALL = {"VO": ("LO", ""), "VP": ("AA", "state"), "VN": ("AN", "new"), "AN": ("QA", "new"), "AA": ("QA", "join"), "QA": ("QA", "join"),
               "LA": ("LO", ""), "AO": ("LO", ""), "QO": ("LO", ""), "AP": ("QA", "join"), "QP": ("QA", "join")}


def pack(events, everybody=False, room=1500):
    """The frames that tell {VLAN ID: event}. everybody: ask all to say again what they want."""
    runs = []
    for vid in sorted(events):
        if runs and runs[-1][0] + len(runs[-1][1]) == vid:
            runs[-1][1].append(events[vid])
        else:
            runs.append((vid, [events[vid]]))
    vectors = []
    for first, found in runs or ([(0, [])] if everybody else []):
        filled = found + [0] * (-len(found) % 3)
        vectors.append(struct.pack(">HH", len(found) | everybody << 13, first)
                       + bytes((filled[at] * 6 + filled[at + 1]) * 6 + filled[at + 2] for at in range(0, len(filled), 3)))
    result, data = [], b""
    for vector in vectors:
        if data and len(data) + len(vector) > room - 7:
            result.append(data)
            data = b""
        data += vector
    return [b"\0\1\2" + data + bytes(4) for data in (*result, data) if data]


def unpack(data):
    """(whether all are asked to say again what they want, [(VLAN ID, event), …]) of a frame. What cannot be read ends it."""
    everybody, found, at = False, [], 1
    while at + 2 <= len(data) and data[at]:
        kind, size, at = data[at], data[at + 1], at + 2
        while at + 2 <= len(data):
            head, at = struct.unpack_from(">H", data, at)[0], at + 2
            if not head:
                break
            count, end = head & 0x1FFF, at + size + ((head & 0x1FFF) + 2) // 3
            if head >> 13 > 1 or end > len(data):
                return everybody, found
            if kind == 1 and size == 2:
                everybody |= bool(head >> 13)
                first = struct.unpack_from(">H", data, at)[0]
                for number in range(min(count, 4095)):
                    three = data[at + size + number // 3]
                    if three >= 216:
                        return everybody, found
                    if first + number in VLANS:
                        found.append((first + number, three // (36, 6, 1)[number % 3] % 6))
            at = end
        else:
            return everybody, found
    return everybody, found


class Attribute:
    """A VLAN on a port. until: when its registration ends, once the neighbour said that it leaves."""
    __slots__ = ("applicant", "registrar", "until", "event")

    def __init__(self):
        self.applicant, self.registrar, self.until, self.event = "VO", "MT", None, NEW


class Port:
    """One end of a link. static: the VLANs that the configuration gives the port. forbidden: those it never gets. fixed: it
    does not listen to the neighbour. silent: it tells it nothing. send is None for the bridge itself, which has no neighbour."""

    def __init__(self, send, now):
        self.send, self.known, self.static, self.forbidden = send, {}, frozenset(), frozenset()
        self.fixed = self.silent = self.shared = False
        self.due = None  # The next chance to send.
        self.last = now - JOIN
        self.asking = False
        self.rest(now)

    def rest(self, now):
        self.all_at = now + LEAVE_ALL * random.uniform(1, 1.5)

    def configure(self, static, forbidden=(), fixed=False, silent=False, shared=False):
        """Returns whether another VLAN is registered now."""
        before = self.registered()
        if self.fixed > fixed or self.silent > silent or self.forbidden - frozenset(forbidden):
            self.again()
        self.static, self.forbidden, self.fixed, self.silent, self.shared = frozenset(static), frozenset(forbidden), fixed, silent, shared
        for vid, item in self.known.items():
            if vid in self.forbidden or fixed:
                item.registrar, item.until = "MT", None
        for vid in self.static:
            self.known.setdefault(vid, Attribute())
        return self.registered() != before

    def registrar(self, vid):
        """What the configuration gives a port is registered there in any case."""
        return "IN" if vid in self.static else self.known[vid].registrar

    def registered(self):
        return {vid for vid in self.known if self.registrar(vid) != "MT"}

    def learned(self):
        return {vid for vid in self.known if vid not in self.static and self.known[vid].registrar != "MT"}

    def declared(self):
        return {vid for vid, item in self.known.items() if item.applicant in DECLARED}

    def want(self, wanted):
        """Declare these VLANs, and no longer the others."""
        for vid in wanted:
            item = self.known.setdefault(vid, Attribute())
            if item.applicant not in DECLARED:
                item.applicant = (JOINED if item.applicant == "LA" else RENEWED)[item.applicant]
        for vid, item in self.known.items():
            if vid not in wanted:
                item.applicant = DROPPED.get(item.applicant, item.applicant)

    def again(self):
        """Tell the neighbour everything once more with the next frame, and have it do the same."""
        self.asking = True

    def lost(self):
        """The link went away, and with it all that was heard over it."""
        found = bool(self.learned())
        for item in self.known.values():
            item.registrar, item.until = "MT", None
        return found

    def leave(self, item, now):
        item.applicant = HEARD_LEAVE.get(item.applicant, item.applicant)
        if item.registrar == "IN":
            item.registrar, item.until = "LV", now + LEAVE

    def receive(self, data, now):
        """Returns whether another VLAN is registered now."""
        before = self.registered()
        everybody, found = unpack(data)
        if everybody:
            self.rest(now)
            for item in self.known.values():
                self.leave(item, now)
        for vid, event in found:
            item = self.known.get(vid)
            if item is None:
                if event not in (NEW, JOIN_IN, JOIN_EMPTY):
                    continue
                item = self.known[vid] = Attribute()
            if event in (NEW, JOIN_IN, JOIN_EMPTY) and not self.fixed and vid not in self.forbidden:
                item.registrar, item.until = "IN", None
            if event == JOIN_IN:
                item.applicant = (SHARED_JOIN if self.shared else HEARD_JOIN).get(item.applicant, item.applicant)
            elif event == IN and not self.shared and item.applicant == "AA":
                item.applicant = "QA"
            elif event in (JOIN_EMPTY, EMPTY):
                item.applicant = HEARD_EMPTY.get(item.applicant, item.applicant)
            elif event == LEFT:
                self.leave(item, now)
        return self.registered() != before

    def run(self, now):
        """Do what the time has come for. Returns whether another VLAN is registered now."""
        ended = False
        for vid, item in [*self.known.items()]:
            if item.until is not None and now >= item.until:
                ended |= vid not in self.static
                item.registrar, item.until = "MT", None
            if item.registrar == "MT" and item.applicant == "VO" and vid not in self.static:
                del self.known[vid]
        if now >= self.all_at:
            self.again()
            self.rest(now)
        if self.due is None and (self.asking or any(item.applicant in SENDING for item in self.known.values())):
            self.due = max(now + random.uniform(0, JOIN / 2), self.last + JOIN)
        if self.due is not None and now >= self.due:
            self.transmit()
            self.due, self.last = None, now
            if any(item.applicant in SENDING for item in self.known.values()):
                self.due = now + JOIN
        return ended

    def transmit(self):
        events, everybody, self.asking = {}, self.asking, False
        for vid, item in self.known.items():
            following, word = (SENDING_ALL if everybody else SENDING).get(item.applicant, (item.applicant, ""))
            here = self.registrar(vid) == "IN"
            if item.applicant == "AN" and not here:
                following = "AA"
            item.applicant = following
            if word:
                event = {"new": NEW, "leave": LEFT, "join": JOIN_IN if here else JOIN_EMPTY, "state": IN if here else EMPTY}[word]
                events[vid] = event
                item.event = event
        if everybody:
            # What is asked for goes for this end too: who does not answer in time is not registered any longer.
            for item in self.known.values():
                if item.registrar == "IN":
                    item.registrar, item.until = "LV", self.due + LEAVE
        if self.send and not self.silent:
            for data in pack(events, everybody):
                self.send(data)

    def deadline(self):
        return min(self.all_at, *(at for at in (self.due, *(item.until for item in self.known.values())) if at is not None), self.all_at)


class Bridge:
    """The ports of a bridge by a key of the caller, and None for the bridge itself, which wants VLANs like somebody behind a port."""

    def __init__(self, forwards, now):
        """forwards(key, VLAN ID): whether the spanning tree has the port open for this VLAN."""
        self.forwards, self.ports = forwards, {None: Port(None, now)}

    def spread(self):
        """Declare on each open port what is registered on another one, and what the port has itself."""
        behind = {}
        for key, port in self.ports.items():
            for vid in port.registered():
                if key is None or self.forwards(key, vid):
                    behind.setdefault(vid, []).append(key)
        for key, port in self.ports.items():
            port.want({vid for vid, keys in behind.items() if vid not in port.forbidden
                       and (keys != [key] or vid in port.static) and (key is None or self.forwards(key, vid))})

    def run(self, now):
        if any([port.run(now) for port in self.ports.values()]):
            self.spread()

    def deadline(self):
        return min(port.deadline() for port in self.ports.values())

    def rows(self):
        """(key, VLAN ID, registrar, applicant, last event) of what each port has to do with."""
        return [(key, vid, port.registrar(vid), item.applicant, item.event) for key, port in self.ports.items()
                for vid, item in sorted(port.known.items()) if port.registrar(vid) != "MT" or item.applicant not in ("VO", "LO")]
