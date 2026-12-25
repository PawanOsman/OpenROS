# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Copies of packets for a sniffer elsewhere: the actions sniff-tzsp and sniff-pc of the firewall.

The kernel hands over the packets such a rule matches, together with where to send them. This program wraps each one in a
UDP packet: TZSP holds the whole frame, the format of PacketCable a number, the time and the IP packet. It listens on no
port, runs without rights once its sockets are open, and ends when no rule needs it any more."""
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import time

STATE, LOCK = Path("/run/openros-firewall-sniff.json"), Path("/run/openros-firewall-sniff.lock")
# The group in which the kernel puts these packets, and the priority of what this program sends. A rule never matches that,
# or a copy would be copied again.
GROUP, OWN = 20306, 0x5B000001
PORTS = {"tzsp": 37008}
# A UDP packet holds no more than this. Only packets the kernel put together from several can be longer.
MOST = 65000
SINCE_1900 = 2208988800
WHERE = re.compile(r"(tzsp|pc) (\d{1,10}) (\d{1,3}(?:\.\d{1,3}){3}) (\d{1,5})$")


def statement(action, target, port, number):
    """What a rule tells the kernel. The text of a log entry says where the copy goes."""
    kind = action.removeprefix("sniff-")
    return f'log prefix "{kind} {int(number)} {ipaddress.IPv4Address(target)} {int(port)}" group {GROUP}'


def follow(family, wanted):
    """Start or end the program with the rules that need it."""
    if not wanted and not STATE.exists():
        return
    with STATE.with_suffix(".guard").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            saved = json.loads(STATE.read_text())
        except (OSError, ValueError):
            saved = {}
        if bool(saved.get(str(family))) != wanted:
            saved[str(family)] = wanted
            staged = STATE.with_suffix(".tmp")
            staged.write_text(json.dumps(saved))
            staged.chmod(0o644)
            staged.replace(STATE)
    if wanted:
        start()


def needed():
    try:
        return any(json.loads(STATE.read_text()).values())
    except (OSError, ValueError, AttributeError):
        return False


def start():
    """Start the program unless it runs."""
    with LOCK.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return
    subprocess.Popen([sys.executable, "-I", "-B", __file__, "serve"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True)


def attributes(data):
    found, at = {}, 0
    while at + 4 <= len(data):
        size, kind = struct.unpack_from("=HH", data, at)
        if size < 4 or at + size > len(data):
            break
        found[kind & 0x3FFF] = data[at + 4:at + size]
        at += size + 3 & ~3
    return found


def frame(packet, head):
    """The Ethernet frame of a packet. One that the router sends itself has no header yet."""
    kind = b"\x86\xdd" if packet[0] >> 4 == 6 else b"\x08\x00"
    if len(head) != 14:
        return bytes(12) + kind + packet
    # The destination may hold what openros_firewall_ports wrote there.
    return (bytes(6) if head[1] == 0x4F and head[4:6] == b"\x52\x53" else head[:6]) + head[6:12] + kind + packet


def wrapped(kind, number, packet, head, when):
    if kind == "tzsp":
        # Version 1, a received packet, Ethernet, and the tag that ends the list of tags.
        return struct.pack("!BBHB", 1, 0, 1, 1) + frame(packet, head)[:MOST]
    return struct.pack("!III", number, int(when) + SINCE_1900 & 0xFFFFFFFF, int(when % 1 * (1 << 32))) + packet[:MOST]


def copies(data, now):
    """What to send for one message of the kernel: the bytes and where they go."""
    at = 0
    while at + 16 <= len(data):
        size, kind = struct.unpack_from("=IH", data, at)
        if size < 16 or at + size > len(data):
            return
        if kind == 4 << 8:
            found = attributes(data[at + 20:at + size])
            where = WHERE.match(found.get(10, b"").rstrip(b"\0").decode("ascii", "replace"))
            if where and found.get(9):
                stamp = struct.unpack("!QQ", found[3]) if len(found.get(3, b"")) == 16 else None
                when = stamp[0] + stamp[1] / 1e6 if stamp else now
                yield wrapped(where[1], int(where[2]), found[9], found.get(16, b""), when), (where[3], int(where[4]))
        at += size + 3 & ~3


def _configure(sock, number, kind, data):
    body = struct.pack("!BBH", 0, 0, GROUP) + struct.pack("=HH", 4 + len(data), kind) + data + bytes(-len(data) % 4)
    sock.send(struct.pack("=IHHII", 16 + len(body), 4 << 8 | 1, 1 | 4, number, 0) + body)
    while True:
        # The first packets may come before the answer.
        answer = sock.recv(1 << 20)
        if struct.unpack_from("=IH", answer)[1] == 2:
            code = struct.unpack_from("=i", answer, 16)[0]
            if code:
                raise OSError(-code, os.strerror(-code))
            return


def serve():
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        source = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)
        source.setsockopt(socket.SOL_SOCKET, 33, 8 << 20)
        # A burst that is too long loses packets and is no fault.
        source.setsockopt(270, 5, 1)
        source.bind((0, 0))
        source.settimeout(5)
        _configure(source, 1, 1, b"\x01")
        _configure(source, 2, 2, struct.pack("!IBB", 0xFFFF, 2, 0))
        # Hand over 32 packets at once, or what is there after a hundredth of a second.
        _configure(source, 3, 5, struct.pack("!I", 32))
        _configure(source, 4, 4, struct.pack("!I", 1))
        out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        out.setsockopt(socket.SOL_SOCKET, socket.SO_PRIORITY, OWN)
        out.setsockopt(socket.IPPROTO_IP, 10, 0)
        out.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
        os.setgroups([])
        os.setresgid(65534, 65534, 65534)
        os.setresuid(65534, 65534, 65534)
        source.settimeout(1)
        looked = time.monotonic()
        while True:
            try:
                for data, where in copies(source.recv(1 << 20), time.time()):
                    try:
                        out.sendto(data, where)
                    except OSError:
                        continue
            except TimeoutError:
                pass
            if time.monotonic() - looked >= 1:
                looked = time.monotonic()
                if not needed():
                    return


if __name__ == "__main__" and sys.argv[1:] == ["serve"]:
    try:
        serve()
    except OSError as failure:
        raise SystemExit("could not copy packets: " + str(failure)) from None
