# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Live packet capture for Torch and the packet sniffer.

A capture reads packet sockets, one for each processor. The sniffer runs as its own process, so that it goes on when the
client that started it leaves. It keeps its packets in two files in memory: when the newer one is full the older one goes."""
from collections import defaultdict
from contextlib import contextmanager
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import time
from typing import NamedTuple

import openros_storage as storage
import openros_tools_live as live
import openros_traces as traces

SOL_PACKET, PACKET_AUXDATA, PACKET_FANOUT, FANOUT_CPU, ATTACH_FILTER = 263, 8, 18, 2, 26
AUXDATA = struct.Struct("IIIHHHH")
ETHERNET = (1, 772)
EVERYTHING, OUTGOING, VLAN_VALID = 3, 4, 0x10
MACS = ("mac-address", "src-mac-address", "dst-mac-address")
NETS = ("ip-address", "src-ip-address", "dst-ip-address", "ipv6-address", "src-ipv6-address", "dst-ipv6-address")
PORTS = ("port", "src-port", "dst-port")
FILTERS = (*MACS, "mac-protocol", *NETS, "ip-protocol", *PORTS, "vlan", "cpu", "size")
# Bytes kept of each packet unless the settings say otherwise.
PACKET = 2048
MAC_PROTOCOLS = {"ip": 0x800, "arp": 0x806, "rarp": 0x8035, "appletalk-ddp": 0x809B, "appletalk-aarp": 0x80F3, "vlan": 0x8100,
                 "ipx": 0x8137, "ipv6": 0x86DD, "pppoe-discovery": 0x8863, "pppoe-session": 0x8864}
IP_PROTOCOLS = {"icmp": 1, "igmp": 2, "ggp": 3, "ip-encap": 4, "tcp": 6, "egp": 8, "pup": 12, "udp": 17, "gre": 47, "ipsec": 50,
                "icmpv6": 58, "ospf": 89}
# Names Torch has for protocols besides those above.
OTHER_PROTOCOLS = {"802.2": 4, "loop": 0x60, "pppoe": 0x8864}
SERVICES = {"echo": 7, "discard": 9, "daytime": 13, "ftp-data": 20, "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "time": 37,
            "tacacs": 49, "dns": 53, "bootps": 67, "bootpc": 68, "tftp": 69, "http": 80, "kerberos": 88, "pop3": 110, "ntp": 123,
            "netbios-ns": 137, "netbios-dgm": 138, "netbios-ssn": 139, "imap": 143, "snmp": 161, "snmp-trap": 162, "bgp": 179,
            "ldap": 389, "https": 443, "smb": 445, "smtps": 465, "isakmp": 500, "syslog": 514, "rip": 520, "submission": 587,
            "ldaps": 636, "imaps": 993, "pop3s": 995, "socks": 1080, "openvpn": 1194, "l2tp": 1701, "pptp": 1723, "radius": 1812,
            "radius-acct": 1813, "bandwidth-test": 2000, "mysql": 3306, "rdp": 3389, "ipsec-nat-t": 4500, "sip": 5060,
            "postgresql": 5432, "vnc": 5900, "http-alt": 8080, "winbox": 8291, "api": 8728, "api-ssl": 8729}
RUN = Path("/run/openros-sniffer")
# Time, size on the wire, stored bytes, interface, processor, and whether the router sent it.
RECORD = struct.Struct("<dIIIHB")
MAX_ROWS = 4000


class Frame(NamedTuple):
    time: float
    size: int
    data: bytes
    link: int
    cpu: int
    sent: bool


@contextmanager
def capture(links, snap=65535):
    """Receive the frames of some interfaces, or of all when links is empty. Gives a function frames(seconds)."""
    group, sockets = os.getpid() & 0x7FFF ^ int.from_bytes(os.urandom(2), "big"), []
    chosen = [live.device(name) for name in links]
    try:
        for name, _ in chosen or [("", 0)]:
            for cpu in range(os.cpu_count() or 1):
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0 if name else socket.htons(EVERYTHING))
                sockets.append((sock, cpu))
                sock.setblocking(False)
                sock.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
                _snap(sock, snap)
                if name:
                    sock.bind((name, EVERYTHING))
                # Every processor delivers to its own socket, which tells where a packet was handled.
                sock.setsockopt(SOL_PACKET, PACKET_FANOUT, group & 0xFFFF | FANOUT_CPU << 16)
            group += 1
        numbers = {sock.fileno(): (sock, cpu) for sock, cpu in sockets}
        poll = select.poll()
        for number, (sock, _) in numbers.items():
            poll.register(number, select.POLLIN)
            # A socket heard every processor until the next one joined.
            for _ in range(10000):
                try:
                    sock.recv(1)
                except OSError:
                    break

        def frames(seconds):
            end = time.monotonic() + seconds
            while True:
                left = end - time.monotonic()
                ready = poll.poll(max(0, left * 1000))
                for number, _ in ready:
                    sock, cpu = numbers[number]
                    for _ in range(64):
                        try:
                            yield _receive(sock, cpu, snap)
                        except BlockingIOError:
                            break
                        except OSError:
                            # The interface went down. The socket goes on when it comes back.
                            time.sleep(0.05)
                            break
                if left <= 0:
                    return
        yield frames
    finally:
        for sock, _ in sockets:
            sock.close()


def _snap(sock, size):
    """Let the kernel copy only the first bytes of each packet, with a one-instruction filter."""
    import ctypes
    code = ctypes.create_string_buffer(struct.pack("HBBI", 6, 0, 0, size))
    sock.setsockopt(socket.SOL_SOCKET, ATTACH_FILTER, struct.pack("HP", 1, ctypes.addressof(code)))


def _receive(sock, cpu, snap):
    data, extra, _, (name, protocol, kind, hardware, _) = sock.recvmsg(snap, 64)
    size, stamp = len(data), time.time()
    if hardware not in ETHERNET:
        # A tunnel carries bare IP packets. Empty addresses keep one format for everything.
        data, size = bytes(12) + struct.pack("!H", protocol) + data, size + 14
    for level, number, value in extra:
        if (level, number) == (SOL_PACKET, PACKET_AUXDATA) and len(value) >= AUXDATA.size:
            status, length, _, _, _, tag, tpid = AUXDATA.unpack_from(value)
            size = length + (0 if hardware in ETHERNET else 14)
            if status & VLAN_VALID:
                data, size = data[:12] + struct.pack("!HH", tpid or 0x8100, tag) + data[12:], size + 4
    try:
        link = socket.if_nametoindex(name)
    except OSError:
        link = 0
    return Frame(stamp, size, data, link, cpu, kind == OUTGOING)


def fields(frame):
    """The headers of a frame, named as the console names them. A damaged packet keeps what could be read."""
    try:
        row = traces._wired(memoryview(frame.data), 1)
    except (ValueError, IndexError, struct.error):
        row = {}
        if len(frame.data) >= 14:
            row = {"dst-mac-address": frame.data[:6].hex(":"), "src-mac-address": frame.data[6:12].hex(":"),
                   "protocol": int.from_bytes(frame.data[12:14], "big")}
    if frame.data[:12] == bytes(12):
        row.pop("src-mac-address", None)
        row.pop("dst-mac-address", None)
    row.update(cpu=frame.cpu, direction="tx" if frame.sent else "rx", size=frame.size)
    return row


# ---- filters ----
def entries(value):
    """(inverted, text) of each part of a comma-separated filter."""
    parts = [part.strip() for part in value.split(",") if part.strip()]
    if len(parts) > 16:
        raise ValueError("Use at most 16 entries in one filter")
    return [(part.startswith("!"), part.removeprefix("!").lower()) for part in parts]


def _number(value, names, highest):
    first, _, last = value.partition("-") if value not in names else (value, "", "")
    try:
        edges = [names[edge] if edge in names else int(edge, 0) for edge in (first, last or first)]
    except ValueError:
        raise ValueError(f"{value} is not a number or a known name") from None
    if not 0 <= edges[0] <= edges[1] <= highest:
        raise ValueError(f"{value} is out of range")
    return range(edges[0], edges[1] + 1)


def _mac(value):
    match = re.fullmatch(r"((?:[0-9a-f]{2}:){5}[0-9a-f]{2})(?:/((?:[0-9a-f]{2}:){5}[0-9a-f]{2}))?", value)
    if not match:
        raise ValueError("Enter a MAC address, with a mask after a slash where only part of it counts")
    mask = int((match[2] or "ff:ff:ff:ff:ff:ff").replace(":", ""), 16)
    return int(match[1].replace(":", ""), 16) & mask, mask


def test(key, value):
    """A function that tells whether the headers of a packet fit one filter entry."""
    side, base = ("src", key[4:]) if key.startswith("src-") else ("dst", key[4:]) if key.startswith("dst-") else ("", key)
    sides = [side] if side else ["src", "dst"]
    if base == "mac-address":
        address, mask = _mac(value)
        return lambda row: any(int(row[f"{s}-{base}"].replace(":", ""), 16) & mask == address for s in sides if f"{s}-{base}" in row)
    if base in ("ip-address", "ipv6-address"):
        net = ipaddress.ip_network(value, strict=False)
        if net.version != (6 if base == "ipv6-address" else 4):
            raise ValueError("The address belongs to the other address family")
        return lambda row: any(ipaddress.ip_address(row[f"{s}-address"]) in net for s in sides if f"{s}-address" in row)
    if base == "port":
        numbers = _number(value, SERVICES, 65535)
        return lambda row: any(row.get(f"{s}-port") in numbers for s in sides)
    names, highest = {"mac-protocol": ({**MAC_PROTOCOLS, **OTHER_PROTOCOLS}, 65535), "ip-protocol": (IP_PROTOCOLS, 255),
                      "vlan": ({}, 4095), "size": ({}, 65535), "cpu": ({f"cpu{number}": number for number in range(os.cpu_count() or 1)}, 1023)}[base]
    numbers, field = _number(value, names, highest), "protocol" if base == "mac-protocol" else base
    return lambda row: row.get(field) in numbers


def matcher(attrs):
    """A function that tells whether a packet passes the filters in attrs.

    Entries of one filter are alternatives, inverted ones must all hold. Filters are combined as filter-operation says."""
    direction, rules = attrs.get("direction") or "any", []
    if direction not in ("any", "rx", "tx"):
        raise ValueError("Choose rx, tx or any")
    for key in FILTERS:
        tests = [(inverted, test(key, value)) for inverted, value in entries(attrs.get(key) or "")]
        yes, no = [t for inverted, t in tests if not inverted], [t for inverted, t in tests if inverted]
        if tests:
            rules.append(lambda row, yes=yes, no=no: (not yes or any(t(row) for t in yes)) and not any(t(row) for t in no))
    combine = all if attrs.get("filter-operation") == "and" else any
    return lambda row: direction in ("any", row["direction"]) and (not rules or combine(rule(row) for rule in rules))


# ---- torch ----
def torch(link, attrs, stopped, keep=3.0, by_cpu=False):
    """Follow the flows of one interface. Yields the flows of the last second, once a second, until stopped.

    A flow is seen from the router: its source is the other side, tx is what the router sends to it."""
    rules = matcher({**attrs, "filter-operation": "and"})
    want = _number(attrs["dscp"], {}, 63) if attrs.get("dscp") else None
    flows, count = {}, 0
    with capture([link], 128) as frames:
        due = time.monotonic() + 1
        while not stopped.is_set():
            for frame in frames(min(0.2, max(0, due - time.monotonic()))):
                row = fields(frame)
                if frame.sent:
                    for key in ("address", "port"):
                        row["src-" + key], row["dst-" + key] = row.get("dst-" + key), row.get("src-" + key)
                    row = {key: value for key, value in row.items() if value is not None}
                if not rules(row) or want is not None and row.get("dscp") not in want:
                    continue
                key = tuple(row.get(k) for k in ("protocol", "ip-protocol", "src-address", "src-port", "dst-address", "dst-port",
                                                 "vlan", "dscp")) + (row["cpu"] if by_cpu else None,)
                flow = flows.get(key)
                if flow is None:
                    if len(flows) >= MAX_ROWS:
                        continue
                    count += 1
                    flow = flows[key] = {"id": count, "row": row, "bytes": [0, 0], "packets": [0, 0]}
                flow["bytes"][frame.sent] += frame.size
                flow["packets"][frame.sent] += 1
                flow["seen"] = frame.time
            now = time.monotonic()
            if now < due:
                continue
            due, wall = max(now, due + 1), time.time()
            flows = {key: flow for key, flow in flows.items() if wall - flow["seen"] < keep + 1}
            yield {flow["id"]: {**{k: flow["row"].get(k) for k in ("protocol", "ip-protocol", "src-address", "src-port",
                                                                  "dst-address", "dst-port", "vlan", "dscp")},
                                **({"cpu": flow["row"]["cpu"]} if by_cpu else {}), "rx": flow["bytes"][0] * 8, "tx": flow["bytes"][1] * 8,
                                "rx-packets": flow["packets"][0], "tx-packets": flow["packets"][1]} for flow in flows.values()}
            for flow in flows.values():
                flow["bytes"], flow["packets"] = [0, 0], [0, 0]


# ---- the sniffer process ----
def headers_only(frame):
    """How many bytes of a frame are headers."""
    data = memoryview(frame.data)
    try:
        at, protocol = 14, int.from_bytes(data[12:14], "big")
        while protocol in (0x8100, 0x88A8):
            protocol, at = int.from_bytes(data[at + 2:at + 4], "big"), at + 4
        if protocol not in (0x800, 0x86DD):
            return min(len(data), at + 46)
        carried, at = (data[at + 9], at + (data[at] & 15) * 4) if protocol == 0x800 else (data[at + 6], at + 40)
        return min(len(data), at + ((data[at + 12] >> 4) * 4 if carried == 6 else 8))
    except IndexError:
        return len(data)


class Store:
    """Captured packets in two files, each with half of the memory limit."""

    def __init__(self, limit, scroll):
        self.limit, self.scroll, self.used, self.file = limit * 512, scroll, 0, 0
        RUN.mkdir(mode=0o700, exist_ok=True)
        for name in ("0", "1"):
            (RUN / name).unlink(missing_ok=True)
        self.out = self._open()

    def _open(self):
        return os.fdopen(os.open(RUN / str(self.file % 2), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "wb")

    def add(self, number, frame, data):
        """Keep one packet. False when the memory is full and old packets are not to be dropped."""
        record = struct.pack("<I", number) + RECORD.pack(frame.time, frame.size, len(data), frame.link, frame.cpu, frame.sent) + data
        if self.used + len(record) > self.limit:
            if not self.scroll and self.file:
                return False
            self.out.close()
            self.file, self.used = self.file + 1, 0
            self.out = self._open()
        self.used += len(record)
        self.out.write(record)
        return True


def stored():
    """The captured packets, oldest first: [(number, frame)]."""
    result = []
    for name in ("0", "1"):
        try:
            data, at = (RUN / name).read_bytes(), 0
        except OSError:
            continue
        head = 4 + RECORD.size
        while at + head <= len(data):
            number, = struct.unpack_from("<I", data, at)
            stamp, size, length, link, cpu, sent = RECORD.unpack_from(data, at + 4)
            if at + head + length > len(data):
                break
            result.append((number, Frame(stamp, size, data[at + head:at + head + length], link, cpu, bool(sent))))
            at += head + length
    return sorted(result, key=lambda item: item[0])


def status():
    """{"running": ..., "pid", "since"} of the sniffer process."""
    try:
        state = json.loads(storage._read(RUN / "state"))
    except (OSError, ValueError):
        return {"running": False}
    try:
        words = Path("/proc", str(state["pid"]), "cmdline").read_bytes().split(b"\0")
    except OSError:
        words = ()
    return {**state, "running": b"--capture" in words}


def validate(attrs):
    """Reject settings the sniffer cannot use. An interface may be missing when the settings are read at boot."""
    matcher(attrs)
    if attrs.get("filter-operation", "or") not in ("and", "or"):
        raise ValueError("Combine filters with and or or")
    if not all(live.DEVICE.fullmatch(name) for name in _links(attrs)):
        raise ValueError("Choose existing interfaces")
    if attrs.get("file-name") and (not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", attrs["file-name"]) or ".." in attrs["file-name"]):
        raise ValueError("Use a simple file name of letters, digits, dots and dashes")
    if not 10 <= int(attrs.get("memory-limit") or 100) <= 65536 or not 10 <= int(attrs.get("file-limit") or 1000) <= 1048576:
        raise ValueError("Use 10-65536 KiB of memory and 10-1048576 KiB of disk")
    if not 1 <= int(attrs.get("streaming-port") or 37008) <= 65535:
        raise ValueError("Choose a port from 1 to 65535")
    ipaddress.IPv4Address(attrs.get("streaming-server") or "0.0.0.0")
    if not PACKET <= int(attrs.get("max-packet-size") or PACKET) <= 65536 or not 1 <= int(attrs.get("quick-rows") or 20) < 2**32:
        raise ValueError("Use packets of 2048 to 65536 bytes and at least one row")


def _links(attrs):
    return [name for name in (attrs.get("filter-interface") or "").split(",") if name and name != "all"]


def start(attrs):
    if status()["running"]:
        raise ValueError("The packet sniffer is already running")
    validate(attrs)
    for name in _links(attrs):
        live.device(name)
    RUN.mkdir(mode=0o700, exist_ok=True)
    process = subprocess.Popen([sys.executable, "-B", str(Path(__file__).resolve()), "--capture"], stdin=subprocess.PIPE,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, cwd="/",
                               env={"PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    storage._write(RUN / "state", json.dumps({"pid": process.pid, "since": time.time()}).encode())
    process.stdin.write(json.dumps(attrs).encode())
    process.stdin.close()
    # Collect the process when it ends, so that it does not stay behind as a zombie.
    import threading
    threading.Thread(target=process.wait, daemon=True).start()


def stop():
    state = status()
    if state["running"]:
        os.kill(state["pid"], signal.SIGTERM)
        end = time.monotonic() + 3
        while status()["running"] and time.monotonic() < end:
            time.sleep(0.05)


def clear():
    """Forget the captured packets of a sniffer that is not running."""
    if status()["running"]:
        raise ValueError("Stop the packet sniffer first")
    for name in ("0", "1", "state"):
        (RUN / name).unlink(missing_ok=True)


def tzsp(data):
    """A frame wrapped for a stream server: version 1, received packet, Ethernet, end of options."""
    return b"\x01\x00\x00\x01\x01" + data


def _run(attrs):
    """The body of the sniffer process."""
    stopped = []
    signal.signal(signal.SIGTERM, lambda *_: stopped.append(True))
    passes, number, written = matcher(attrs), 0, 0
    store = Store(int(attrs.get("memory-limit") or 100), attrs.get("memory-scroll", True))
    limit, output, stream, server = 1024 * int(attrs.get("file-limit") or 1000), None, None, None
    if attrs.get("file-name"):
        folder = Path("/rw/diagnostics")
        folder.mkdir(mode=0o700, exist_ok=True)
        output = os.fdopen(os.open(folder / attrs["file-name"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "wb")
        output.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        written = 24
    # Without an address there is nobody to stream to.
    if attrs.get("streaming-enabled") and int(ipaddress.IPv4Address(attrs.get("streaming-server") or "0.0.0.0")):
        server = attrs["streaming-server"], int(attrs.get("streaming-port") or 37008)
        stream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        stream.setblocking(False)
    with capture(_links(attrs), min(int(attrs.get("max-packet-size") or PACKET), 65535)) as frames:
        flushed = time.monotonic()
        while not stopped:
            for frame in frames(0.2):
                row = fields(frame)
                streamed = server and row.get("dst-address") == server[0] and row.get("dst-port") == server[1]
                if streamed and attrs.get("filter-stream") or not passes(row):
                    continue
                number += 1
                data = frame.data[:headers_only(frame)] if attrs.get("only-headers") else frame.data
                if not store.add(number, frame, data):
                    stopped.append(True)
                    break
                if output and written + 16 + len(data) <= limit:
                    output.write(struct.pack("<IIII", int(frame.time), int(frame.time % 1 * 10**6), len(data), frame.size) + data)
                    written += 16 + len(data)
                if stream and not streamed:
                    try:
                        stream.sendto(tzsp(data[:65000]), server)
                    except OSError:
                        pass
            if time.monotonic() - flushed > 0.5:
                store.out.flush()
                flushed = time.monotonic()
    store.out.close()
    if output:
        output.close()


# ---- what the captured packets show ----
def packet(number, frame, since=0.0):
    row = {**fields(frame), "num": number, "time": max(0, frame.time - since), "interface": frame.link, "raw": frame.data}
    tags, at = [], 12
    while frame.data[at:at + 2] in (b"\x81\x00", b"\x88\xa8") and len(tags) < 4:
        tag = int.from_bytes(frame.data[at + 2:at + 4], "big")
        tags.append(f"{tag & 4095}:{tag >> 13}")
        at += 4
    if tags:
        row["vlan"] = ",".join(tags)
    return row


def dump(data):
    """Bytes in hexadecimal with their printable characters, sixteen in a line."""
    lines = []
    for at in range(0, len(data), 16):
        part = data[at:at + 16]
        text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in part)
        lines.append(f"{at:04X}: {' '.join(f'{byte:02X}' for byte in part):<47}  {text}")
    return "\n".join(lines)


def pcap():
    """The captured packets as a PCAP file."""
    parts = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    for _, frame in stored():
        parts += [struct.pack("<IIII", int(frame.time), int(frame.time % 1 * 10**6), len(frame.data), frame.size), frame.data]
    return b"".join(parts)


def packets():
    since = status().get("since", 0)
    return [packet(number, frame, since) for number, frame in stored()]


def connections(rows):
    """TCP connections. The two directions of one connection share a row that starts at the side that opened it."""
    found = {}
    for row in rows:
        if row.get("ip-protocol") != 6 or "src-port" not in row or ":" in row["src-address"]:
            continue
        ends = (row["src-address"], row["src-port"]), (row["dst-address"], row["dst-port"])
        key, back = (ends, 0) if ends in found or ends[::-1] not in found else (ends[::-1], 1)
        if key not in found and row.get("tcp-flags", 0) & 0x12 == 0x12:
            # The answer to an opening is the first thing seen: the other side opened it.
            key, back = ends[::-1], 1
        item = found.setdefault(key, {"src-address": "%s:%d" % key[0], "dst-address": "%s:%d" % key[1], "bytes": [0, 0],
                                      "resends": [0, 0], "mss": [0, 0], "active": True, "_seen": [set(), set()]})
        if "_mss" in row:
            item["mss"][back] = row["_mss"]
        if "_seq" in row:
            item["bytes"][back] += row["_seq"][1]
            item["resends"][back] += row["_seq"] in item["_seen"][back]
            item["_seen"][back].add(row["_seq"])
        if row.get("tcp-flags", 0) & 5:
            item["active"] = False
    return [{**item, ".id": f"*{number:X}"} for number, item in enumerate(found.values(), 1)]


def hosts(rows):
    """IPv4 hosts with the traffic they sent and received: rate in the last second, peak and total."""
    found, newest = defaultdict(lambda: defaultdict(lambda: [0, 0])), max((int(row["time"]) for row in rows), default=0)
    for row in rows:
        for back, key in enumerate(("src-address", "dst-address")):
            if key in row and ":" not in row[key]:
                found[row[key]][int(row["time"])][back] += row["size"]
    return [{".id": f"*{number:X}", "address": address, "rate": [8 * size for size in seconds.get(newest, (0, 0))],
             "peak": [8 * max(sizes) for sizes in zip(*seconds.values())], "total": [sum(sizes) for sizes in zip(*seconds.values())]}
            for number, (address, seconds) in enumerate(found.items(), 1)]


def protocols(rows):
    """Packets by protocol: a row for each Ethernet protocol, for each IP protocol in it, and for each port in that."""
    found, total = {}, sum(row["size"] for row in rows)
    for row in rows:
        keys = [(row.get("protocol", 0),)]
        if "ip-protocol" in row:
            keys.append((*keys[0], row["ip-protocol"]))
            keys += [(*keys[1], port) for port in sorted({row[k] for k in ("src-port", "dst-port") if k in row})]
        for key in keys:
            item = found.setdefault(key, [0, 0])
            item[0] += 1
            item[1] += row["size"]
    return [{".id": f"*{number:X}", **dict(zip(("protocol", "ip-protocol", "port"), key)), "packets": count, "bytes": size,
             "share": 100 * size / total} for number, (key, (count, size)) in enumerate(sorted(found.items()), 1)]


if __name__ == "__main__" and sys.argv[1:] == ["--capture"]:
    _run(json.loads(sys.stdin.buffer.read(1 << 20)))
