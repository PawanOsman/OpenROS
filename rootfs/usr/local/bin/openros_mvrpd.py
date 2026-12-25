# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""MVRP on the bridges of the kernel: the program behind openros_mrp, and what the menus need of it.

It puts a port into the VLANs that the neighbour asks for, and takes it out again. It has no rights but those for that and
for one packet socket on each port. RUN/<number of the bridge> holds the options of a bridge, written by root, and
RUN/state/<number> is what the program says about it. Interfaces go by their number, so that a new name changes nothing."""
from contextlib import contextmanager, suppress
import errno
import fcntl
import json
import os
from pathlib import Path
import select
import signal
import socket
import stat
import struct
import sys
import threading
import time

import openros_mrp as mrp
import openros_rstpd as rapid

RUN = Path("/run/openros-mvrp")
STATE = RUN / "state"
LOCK = RUN / "running"
# Who holds it may change the VLANs of a port. The program waits while the configuration does.
TURN = RUN / "turn"
RULES = RUN / "rules"
SYS = Path("/sys/class/net")
SERVICE, TABLE = "openros-mvrp", "openros_mvrp"
# The tables that openros_wifi_ports makes for the ports where devices sign in.
GUARD = b"openros_dot1x_"
ACCOUNT = 64061
WATCHDOG = 10
# A neighbour sends five frames a second and one for each 1400 VLANs. Several may share a link.
FRAMES = 40
_text, attribute = rapid._text, rapid.attribute


def runs(vids):
    result = []
    for vid in sorted(vids):
        if result and result[-1][1] == vid - 1:
            result[-1][1] = vid
        else:
            result.append([vid, vid])
    return result


def spread(spans):
    return {vid for first, last in spans for vid in range(first, last + 1)}


# ---- the program ----
def _filter(sock):
    """Let nothing into the socket but the frames of the protocol."""
    import ctypes
    code = b"".join(struct.pack("=HBBI", *line) for line in (
        # The last pair asks the kernel whether the frame had a VLAN tag. Those are no business of the bridge.
        (0x20, 0, 0, 0), (0x15, 0, 7, 0x0180C200), (0x28, 0, 0, 4), (0x15, 0, 5, 0x0021), (0x28, 0, 0, 12), (0x15, 0, 3, mrp.ETHERTYPE),
        (0x30, 0, 0, 0xFFFFF030), (0x15, 0, 1, 0),
        (0x06, 0, 0, 1518), (0x06, 0, 0, 0)))
    program = ctypes.create_string_buffer(code, len(code))
    sock.setsockopt(socket.SOL_SOCKET, 26, struct.pack("@HP", len(code) // 8, ctypes.addressof(program)))


def rules(kind, body=b""):
    """What the kernel has for the devices in its packet filter: chains (4) or the entries of a set (13)."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_CLOEXEC, 12) as conn:
        conn.settimeout(2)
        body = struct.pack("=BBH", 5, 0, 0) + body
        conn.sendto(rapid.HEADER.pack(rapid.HEADER.size + len(body), 0xA00 | kind, 0x301, 1, 0) + body, (0, 0))
        while True:
            for number, _, answer in rapid.messages(conn.recv(1 << 17)):
                if number in (2, 3):
                    if error := struct.unpack_from("=i", answer)[0]:
                        raise OSError(-error, "the kernel does not list its packet filter")
                    return
                if number == 0xA00 | kind - 1:
                    yield rapid.attributes(answer[4:])


def admitted(dev, address):
    """Whether the frames of a sender may come in at a port. Where devices sign in, only those that did have a say. A packet
    socket gets the frames before the filter that keeps the others out."""
    try:
        for chain in rules(4):
            hook = rapid.attributes(chain.get(4, b""))
            devices = [hook.get(3), *(name for _, name in rapid.pairs(hook.get(4, b"")))]
            if chain.get(1, b"").startswith(GUARD) and chain.get(3) == b"rx\0" and dev.encode() + b"\0" in devices:
                return any(rapid.attributes(rapid.attributes(entry).get(1, b"")).get(1, b"")[:6] == address
                           for found in rules(13, attribute(1, chain[1]) + attribute(2, b"authorized\0"))
                           for _, entry in rapid.pairs(found.get(3, b"")))
    except OSError:
        return False
    return True


def member(conn, kind, index, first, last):
    """Put a port into VLANs or take it out. The number of the error, or 0. This is the way of the bridge command. With the
    newer messages for VLANs the kernel tells everybody that the port itself is gone when it loses one."""
    ends = [(0, first)] if first == last else [(8, first), (16, last)]
    return rapid.order(conn, rapid.SETLINK if kind == rapid.NEWVLAN else rapid.DELLINK, rapid.LINK.pack(socket.AF_BRIDGE, 0, index, 0, 0)
                       + attribute(0x8000 | rapid.AF_SPEC, b"".join(attribute(2, struct.pack("=HH", *end)) for end in ends)))


def present(conn, index):
    """{VLAN ID: whether it is more than a tagged member} of a port in the kernel."""
    body, found, first = rapid.VLAN.pack(socket.AF_BRIDGE, index), {}, 0
    conn.sendto(rapid.HEADER.pack(rapid.HEADER.size + len(body), rapid.GETVLAN, 0x301, 1, 0) + body, (0, 0))
    while True:
        for kind, _, answer in rapid.messages(conn.recv(1 << 17)):
            if kind in (2, 3):
                return found
            for key, entry in rapid.pairs(answer[rapid.VLAN.size:]) if kind == rapid.NEWVLAN else ():
                entry = rapid.attributes(entry) if key == 1 else {}
                if 1 in entry:
                    flags, first = struct.unpack("=HH", entry[1])
                    last = struct.unpack("=H", entry[2])[0] if 2 in entry else first
                    found.update(dict.fromkeys(range(first, last + 1), bool(flags & 6)))


def tree_states(conn):
    """{number of a port: {instance: state}} of the bridges with instances."""
    body, found = rapid.LINK.pack(socket.AF_BRIDGE, 0, 0, 0, 0) + attribute(29, struct.pack("=I", 1 << 7)), {}
    conn.sendto(rapid.HEADER.pack(rapid.HEADER.size + len(body), rapid.GETLINK, 0x301, 1, 0) + body, (0, 0))
    while True:
        for kind, _, answer in rapid.messages(conn.recv(1 << 17)):
            if kind in (2, 3):
                return found
            if kind != rapid.NEWLINK:
                continue
            index, own = rapid.LINK.unpack_from(answer)[2], rapid.attributes(answer[rapid.LINK.size:]).get(rapid.AF_SPEC, b"")
            for _, entry in rapid.pairs(rapid.attributes(own).get(rapid.STATES, b"")):
                entry = rapid.attributes(entry)
                if rapid.ENTRY_INSTANCE in entry and rapid.ENTRY_STATE in entry:
                    found.setdefault(index, {})[struct.unpack("=H", entry[rapid.ENTRY_INSTANCE])[0]] = entry[rapid.ENTRY_STATE][0]


class Wire:
    """A port of a bridge: its socket, and the VLANs that this program put it into."""

    def __init__(self, index, name, given):
        self.index, self.name, self.given, self.sock, self.room = index, name, set(given), None, FRAMES
        self.states = {}

    def open(self):
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW | socket.SOCK_CLOEXEC | socket.SOCK_NONBLOCK, 0)
        try:
            _filter(sock)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_PRIORITY, 6)
            # Not our own frames, and those of the group also when the port does not take everything.
            sock.setsockopt(263, 23, 1)
            sock.setsockopt(263, 1, struct.pack("=iHH8s", self.index, 0, 6, mrp.GROUP))
            # The bridge takes the frames from a socket for their type alone, so this one is for all of them.
            sock.bind((self.name, 3))
        except OSError:
            sock.close()
            raise
        self.sock = sock

    def close(self):
        if self.sock:
            self.sock.close()
        self.sock = None

    def send(self, data):
        if self.sock:
            try:
                self.sock.send(mrp.GROUP + bytes.fromhex(_text(SYS, self.name, "address").replace(":", "")) + struct.pack(">H", mrp.ETHERTYPE)
                               + data + bytes(max(46 - len(data), 0)))
            except OSError as exc:
                if exc.errno not in (errno.ENETDOWN, errno.ENXIO, errno.ENODEV, errno.ENOBUFS, errno.EAGAIN, errno.EMSGSIZE):
                    raise


class Vlans:
    """One bridge."""

    def __init__(self, daemon, index, given):
        """given: {number of a port: the VLANs that an earlier program put it into}."""
        self.daemon, self.index, self.given, self.options, self.wires = daemon, index, given, {}, {}
        self.bridge = mrp.Bridge(self.forwards, time.monotonic())

    def forwards(self, key, vid):
        states = self.wires[key].states
        return states.get(self.instances.get(vid, 0), states.get(0)) == rapid.FORWARDING

    def configure(self, options):
        now, self.options = time.monotonic(), options
        self.instances = {vid: msti for first, last, msti in options["instances"] for vid in range(first, last + 1)}
        ports = {int(key): value for key, value in options["ports"].items()}
        for index in [index for index in self.wires if index not in ports]:
            self.wires.pop(index).close()
            del self.bridge.ports[index]
        for index, own in ports.items():
            if index not in self.wires:
                self.wires[index] = Wire(index, own["name"], self.given.pop(index, ()))
                self.bridge.ports[index] = mrp.Port(self.wires[index].send, now)
            wire = self.wires[index]
            if wire.name != own["name"]:
                wire.close()
                wire.name = own["name"]
            self.bridge.ports[index].configure(spread(own["static"]), spread(own["forbidden"]), own["fixed"], own["silent"], own["shared"])
        self.bridge.ports[None].configure(spread(options["static"]), spread(options["forbidden"]))
        self.look()

    def look(self):
        """See what became of the links and of the ports."""
        trees = tree_states(self.daemon.kernel) if self.instances else {}
        for index, wire in self.wires.items():
            up, state = _text(SYS, wire.name, "carrier") == "1", _text(SYS, wire.name, "brport/state")
            wire.states = {**trees.get(index, {}), 0: int(state) if state.isdecimal() and up else 0}
            if up and not wire.sock:
                with suppress(OSError):
                    wire.open()
                    self.bridge.ports[index].again()
            elif not up and wire.sock:
                wire.close()
                self.bridge.ports[index].lost()
            wire.room = FRAMES
        self.bridge.spread()

    def due(self):
        return any(wire.given != self.bridge.ports[index].learned() for index, wire in self.wires.items())

    def apply(self):
        """Bring the ports in step with what is registered. The report comes before a VLAN and after its end: whatever else is
        on a port belongs to the configuration."""
        for index, wire in self.wires.items():
            port = self.bridge.ports[index]
            wanted, here = port.learned(), present(self.daemon.kernel, index)
            old, wire.given = wire.given - wanted, wire.given | wanted
            if fresh := wanted - here.keys():
                self.report()
                for first, last in runs(fresh):
                    self.daemon.member(rapid.NEWVLAN, wire, first, last)
            for first, last in runs(vid for vid in old - port.static if here.get(vid) is False):
                self.daemon.member(rapid.DELVLAN, wire, first, last)
            wire.given = wanted
        self.report()

    def end(self):
        for wire in self.wires.values():
            static, here = self.bridge.ports[wire.index].static, present(self.daemon.kernel, wire.index)
            for first, last in runs(vid for vid in wire.given - static if here.get(vid) is False):
                self.daemon.member(rapid.DELVLAN, wire, first, last)
            wire.close()
        self.daemon.forget(self.index)

    def report(self):
        self.daemon.write(self.index, {
            "serial": self.options["serial"], "at": int(time.monotonic()),
            "rows": [[key or 0, vid, mrp.REGISTRAR.index(registrar), [*mrp.APPLICANT].index(applicant), event]
                     for key, vid, registrar, applicant, event in self.bridge.rows()],
            "given": {str(index): runs(wire.given) for index, wire in self.wires.items()}})


class Daemon:
    def __init__(self):
        self.folder = os.open(RUN, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.states = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.turn = os.open(TURN, os.O_RDONLY | os.O_CLOEXEC)
        self.bridges, self.stamps = {}, {}
        self.kernel = rapid.netlink()
        self.kernel.settimeout(2)
        self.events = rapid.netlink()
        self.events.setsockopt(270, 1, rapid.VLAN_EVENTS)
        self.events.setblocking(False)

    def member(self, kind, wire, first, last):
        error = member(self.kernel, kind, wire.index, first, last)
        # The port may be gone, or in another bridge by now.
        if error not in (0, errno.ENOENT, errno.ENODEV, errno.EINVAL, errno.EOPNOTSUPP):
            raise OSError(error, "the kernel refused to change the VLANs of a port")

    def write(self, index, data):
        name = str(index)
        with open(os.open(name + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o644, dir_fd=self.states), "w") as file:
            json.dump(data, file)
        os.rename(name + ".new", name, src_dir_fd=self.states, dst_dir_fd=self.states)

    def forget(self, index):
        with suppress(OSError):
            os.unlink(str(index), dir_fd=self.states)

    def options(self):
        """Read the options that changed, and begin and end with bridges. Returns whether there are any."""
        found = {int(name) for name in os.listdir(self.folder) if name.isdecimal()}
        for index in {*self.bridges} - found:
            self.bridges.pop(index).end()
            del self.stamps[index]
        for index in found:
            try:
                info = os.stat(str(index), dir_fd=self.folder)
                if (stamp := (info.st_ino, info.st_mtime_ns)) == self.stamps.get(index):
                    continue
                with open(os.open(str(index), os.O_RDONLY | os.O_CLOEXEC, dir_fd=self.folder)) as file:
                    options = json.load(file)
            except FileNotFoundError:
                continue
            if index not in self.bridges:
                before = status(index, late=True) or {"given": {}}
                self.bridges[index] = Vlans(self, index, {int(key): spread(spans) for key, spans in before["given"].items()})
            self.stamps[index] = stamp
            self.bridges[index].configure(options)
        return bool(found)

    def taken(self):
        """Whether the kernel took a port out of a VLAN. It may be one that the port still needs."""
        found = False
        try:
            while True:
                data, sender = self.events.recvfrom(1 << 17)
                found |= not sender[0] and any(kind == rapid.DELVLAN for kind, _, _ in rapid.messages(data))
        except BlockingIOError:
            return found
        except OSError as exc:
            if exc.errno != errno.ENOBUFS:
                raise
            return True

    def frames(self, vlans, wire):
        port = vlans.bridge.ports[wire.index]
        while wire.room:
            try:
                frame = wire.sock.recv(1518)
            except BlockingIOError:
                return
            except OSError as exc:
                if exc.errno not in (errno.ENETDOWN, errno.ENODEV, errno.ENXIO):
                    raise
                return
            wire.room -= 1
            if len(frame) > 17 and admitted(wire.name, frame[6:12]) and port.receive(frame[14:], time.monotonic()):
                vlans.bridge.spread()

    def step(self):
        """Change the VLANs of the ports, unless the configuration is about to. Returns whether that is done."""
        try:
            fcntl.flock(self.turn, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        try:
            # What the configuration did while it had its turn is in the options.
            self.options()
            for vlans in self.bridges.values():
                vlans.apply()
        finally:
            fcntl.flock(self.turn, fcntl.LOCK_UN)
        return True

    def serve(self):
        idle, tick, waits = 0, 0, False
        while idle < 3:
            signal.alarm(WATCHDOG)
            now = time.monotonic()
            waits |= self.taken()
            if now >= tick:
                tick = now + 1
                idle = 0 if self.options() else idle + 1
                for vlans in self.bridges.values():
                    vlans.look()
                    vlans.report()
            for vlans in self.bridges.values():
                vlans.bridge.run(now)
                waits |= vlans.due()
            waits = waits and not self.step()
            sockets = {wire.sock.fileno(): (vlans, wire) for vlans in self.bridges.values() for wire in vlans.wires.values() if wire.sock and wire.room}
            poll = select.poll()
            for number in (self.events.fileno(), *sockets):
                poll.register(number, select.POLLIN)
            until = min([tick, *([now + .1] if waits else []), *(vlans.bridge.deadline() for vlans in self.bridges.values())])
            for number, _ in poll.poll(max(until - time.monotonic(), 0) * 1000 + 1):
                if number in sockets:
                    self.frames(*sockets[number])


def main():
    signal.alarm(WATCHDOG)
    folders()
    lock = LOCK.open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return print("Another one is running", file=sys.stderr)
    daemon = Daemon()
    rapid.confine(ACCOUNT)
    daemon.serve()
    # A bridge may have come in the last moment. Whoever brought it saw that this program runs, or starts another.
    lock.close()
    if any(name.isdecimal() for name in os.listdir(daemon.folder)):
        sys.exit("A bridge came while the program ended")


# ---- the menus' side ----
def folders():
    for folder in (RUN, STATE):
        folder.mkdir(exist_ok=True)
        folder.chmod(0o755)
    os.chown(STATE, ACCOUNT, ACCOUNT)
    TURN.touch()
    TURN.chmod(0o644)


_held = threading.local()


@contextmanager
def alone(wait=5):
    """While this lasts the program leaves the VLANs of the ports as they are."""
    if getattr(_held, "depth", 0) or not TURN.exists():
        yield
        return
    with TURN.open() as lock:
        until = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > until:
                    raise ValueError("The MVRP program does not answer") from None
                time.sleep(.02)
        _held.depth = 1
        try:
            yield
        finally:
            _held.depth = 0


def running():
    return rapid.running(LOCK)


def _on(dev):
    """{VLAN ID: whether untagged} of a port or a bridge, as the kernel has it."""
    import openros_network as net
    return {vid: "Egress Untagged" in vlan.get("flags", []) for item in json.loads(net.command("bridge", "-j", "vlan", "show", "dev", dev) or "[]")
            for vlan in item.get("vlans", []) for vid in range(vlan["vlan"], vlan.get("vlanEnd", vlan["vlan"]) + 1)}


def options(config, bridge, entries):
    """What the program has to know about a bridge. entries: the rows of the VLAN menu that are on."""
    import openros_interfaces as links
    import openros_switching as switching
    given, fixed, never = (status(rapid.index_of(bridge), late=True) or {"given": {}})["given"], {}, {}
    for row in entries:
        if row["bridge"] == bridge:
            for dev in switching._ports(row):
                fixed.setdefault(dev, set()).update(switching._vids(row))
            for dev in filter(None, (row.get("mvrp-forbidden") or "").split(",")):
                never.setdefault(dev, set()).update(switching._vids(row))

    def static(dev, learned=()):
        here = {vid for vid, untagged in _on(dev).items() if untagged or vid not in learned}
        return runs(here | fixed.get(dev, set()))
    ports = {}
    for dev, master in config["ports"].items():
        if master == bridge and (SYS / dev / "brport").exists():
            own, index = links.port_options(config, dev), str(rapid.index_of(dev))
            ports[index] = {"name": dev, "static": static(dev, spread(given.get(index, []))), "forbidden": runs(never.get(dev, ())),
                            "fixed": own.get("mvrp-registrar-state") == "fixed", "silent": own.get("mvrp-applicant-state") == "non-participant",
                            "shared": _text(SYS, dev, "duplex") == "half"}
    several = links.instances(config, bridge) if rapid.by_instance(bridge) else None
    return {"static": static(bridge), "forbidden": runs(never.get(bridge, ())), "ports": ports, "instances": several["vlans"] if several else []}


def settle(config, entries=None):
    """Bring the options in step with the saved ones, for every bridge that uses the program."""
    import openros_interfaces as links
    import openros_network as net
    wanted = {}
    for name, link in config["links"].items():
        if (link["kind"] == "bridge" and links.saved(config, name).get("mvrp") in ("true", "yes")
                and _text(SYS, name, "bridge/vlan_filtering") == "1"):
            wanted[_text(SYS, name, "ifindex")] = name
    if not wanted and not RUN.exists():
        return
    folders()
    if wanted and entries is None:
        from openros_sections import _load
        from openros_switching import VLANS
        entries = _load()["tables"].get(VLANS, [])
    for path in RUN.glob("[0-9]*"):
        if path.name not in wanted:
            path.unlink(missing_ok=True)
    for index, name in wanted.items():
        fresh, path = options(config, name, [row for row in entries if not row.get("disabled")]), RUN / index
        try:
            old = json.loads(path.read_text())
        except (OSError, ValueError):
            old = {}
        if {key: value for key, value in old.items() if key != "serial"} != fresh:
            place = path.with_name(index + ".new")
            place.write_text(json.dumps({**fresh, "serial": time.monotonic_ns()}))
            place.chmod(0o644)
            place.rename(path)
    # The frames are for the next bridge only. One without the protocol passes them on like any other.
    text = "".join(f'  meta ibrname "{net.name(name)}" ether daddr 01:80:c2:00:00:21 drop\n' for name in sorted(wanted.values()))
    text = text and f"table bridge {TABLE} {{\n chain passed {{\n  type filter hook forward priority -350; policy accept;\n{text} }}\n}}\n"
    if text != (RULES.read_text() if RULES.exists() else ""):
        net.command("nft", "-f", "-", stdin=f"table bridge {TABLE} {{}}\ndelete table bridge {TABLE}\n" + text)
        net.atomic(RULES, text)
    if wanted and not running():
        rapid.launch(SERVICE, running)


def _spans(value):
    return type(value) is list and all(type(span) is list and [type(vid) for vid in span] == [int, int] and 1 <= span[0] <= span[1] <= 4094
                                       for span in value)


def status(index, late=False):
    """What the program says about a bridge, or None. It has no rights, so its word is checked like that of a stranger.
    late: also when it is of a program that ended."""
    limits = (1 << 31, 4095, len(mrp.REGISTRAR), len(mrp.APPLICANT), len(mrp.EVENTS))
    try:
        with open(os.open(STATE / str(index), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)) as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 1 << 22:
                return None
            data = json.loads(file.read(1 << 22))
        if (type(data["at"]) is not int or not all(key.isdecimal() and _spans(spans) for key, spans in data["given"].items())
                or not all(len(row) == 5 and all(type(value) is int and 0 <= value < limit for value, limit in zip(row, limits)) for row in data["rows"])):
            return None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None
    return data if late or -1 <= time.monotonic() - data["at"] <= WATCHDOG + 1 else None


def attributes(bridge):
    """[(name of the port or of the bridge, VLAN ID, registrar, applicant, last event)] of a bridge."""
    found = status(_text(SYS, bridge, "ifindex")) or {"rows": []}
    names = {_text(SYS, dev, "ifindex"): dev for dev in os.listdir(SYS / bridge / "brif")} if found["rows"] else {}
    words = [*mrp.APPLICANT.values()]
    rows = [(names.get(str(key), "") if key else bridge, vid, mrp.REGISTRAR[registrar], words[applicant], mrp.EVENTS[event])
            for key, vid, registrar, applicant, event in found["rows"]]
    return [row for row in rows if row[0]]


def lists(bridge):
    """{port or bridge: (the VLANs declared there, those registered)} of a bridge."""
    result = {}
    names = {text: short for short, text in mrp.APPLICANT.items()}
    for dev, vid, registrar, applicant, _ in attributes(bridge):
        declared, registered = result.setdefault(dev, (set(), set()))
        if names[applicant] in mrp.DECLARED:
            declared.add(vid)
        if registrar != "MT":
            registered.add(vid)
    return result


def learned(bridge):
    """{(port, VLAN ID)} that the program put there."""
    index = _text(SYS, bridge, "ifindex")
    given = (status(index, late=True) or {"given": {}})["given"] if index else {}
    names = {_text(SYS, dev, "ifindex"): dev for dev in os.listdir(SYS / bridge / "brif")} if given else {}
    return {(names[key], vid) for key, spans in given.items() if key in names for vid in spread(spans)}


if __name__ == "__main__":
    main()
