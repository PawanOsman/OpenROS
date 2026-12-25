# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""DHCP relays for IPv4. Each one passes what clients of its interface ask on to its own servers, and brings back the
answers to requests that it has seen."""
import ipaddress as ip
import json
import select
import socket
import struct
import sys
import time

from openros_dhcp import interval
from openros_dhcp_edge import RUN
from openros_network import atomic

MAGIC = b"\x63\x82\x53\x63"
FIXED, MAX_PACKET, MAX_HOPS = 240, 1472, 16
AGENT, PAD, END = 82, 0, 255
WAIT, PENDING = 60, 4096
IP_PKTINFO = 8


def options(data):
    """[(code, value)] of a message. Raise for one that is cut."""
    found, at = [], FIXED
    while at < len(data) and data[at] != END:
        if data[at] == PAD:
            at += 1
            continue
        size = data[at + 1]
        if at + 2 + size > len(data):
            raise ValueError("cut option")
        found.append((data[at], data[at + 2:at + 2 + size]))
        at += 2 + size
    return found


def message(head, items):
    """A message of its fixed part and its options, at least as long as old clients want it."""
    return (head + b"".join(bytes((code, len(value))) + value for code, value in items) + bytes((END,))).ljust(300, b"\0")


def request(row, data):
    """What goes to the servers for a request of a client, or None. A request that another relay passed on keeps its marks."""
    if not FIXED < len(data) <= MAX_PACKET or data[0] != 1 or data[236:240] != MAGIC or data[2] > 16 or data[3] >= MAX_HOPS:
        return None
    if int.from_bytes(data[8:10], "big") < row["wait"]:
        return None
    here, first = ip.IPv4Address(row["local-address"]).packed, data[24:28] == bytes(4)
    if data[24:28] == here:
        return None
    items = options(data)
    head = data[:3] + bytes((data[3] + 1,)) + data[4:24] + (here if first else data[24:28]) + data[28:FIXED]
    if first:
        # Only a relay may add this option, so one from a client is not to be trusted.
        if any(code == AGENT for code, _ in items):
            return None
        if row.get("add-relay-info"):
            remote = row.get("relay-info-remote-id", "").encode() or data[28:28 + data[2]]
            items.append((AGENT, b"".join(bytes((at, len(value))) + value
                                          for at, value in ((1, row["interface"].encode()), (2, remote)))))
    packet = message(head, items)
    return packet if len(packet) <= MAX_PACKET else None


def reply(data):
    """(what the client gets, its hardware address, its new address or None when it wants a broadcast)."""
    if not FIXED < len(data) <= MAX_PACKET or data[0] != 2 or data[236:240] != MAGIC or data[2] > 16:
        raise ValueError("no reply")
    packet = message(data[:FIXED], [item for item in options(data) if item[0] != AGENT])
    whole = int.from_bytes(data[10:12], "big") & 0x8000 or data[16:20] == bytes(4) or data[1:3] != b"\1\6"
    return packet, data[28:34], None if whole else data[16:20]


def datagram(source, target, payload):
    """An IPv4 packet from the port of servers to the one of clients. The client does not answer ARP for the address yet."""
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0xC0, 28 + len(payload), 0, 0, 64, 17, 0, source, target)
    total = sum(struct.unpack("!10H", head))
    total = (total & 0xFFFF) + (total >> 16)
    head = head[:10] + struct.pack("!H", ~(total + (total >> 16)) & 0xFFFF) + head[12:]
    return head + struct.pack("!HHHH", 67, 68, 8 + len(payload), 0) + payload


def sources(server, device, cache={}):
    """The address that the routing table sends from to a server."""
    known = cache.get((server, device))
    if not known or known[0] < time.monotonic():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            if device:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode() + b"\0")
            probe.connect((server, 67))
            known = cache[server, device] = time.monotonic() + 10, socket.inet_aton(probe.getsockname()[0])
    return known[1]


class Relay:
    def __init__(self, row):
        self.row = {**row, "wait": interval(row["delay-threshold"]) if row.get("delay-threshold") else 0}
        self.servers = row["dhcp-server"].split(",")
        self.address = ip.IPv4Address(row["local-address"]).packed
        self.device = "" if row.get("dhcp-server-vrf", "main") == "main" else row["dhcp-server-vrf"]
        self.pending, self.passed = {}, [0, 0]
        self.clients = self.listen(row["interface"], "")
        self.clients.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        # The answers come to the address of this relay, which no other DHCP service of the router listens on by name.
        self.up = self.listen(self.device, "" if self.device else row["local-address"])
        self.raw = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0)

    @staticmethod
    def listen(device, address):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
        if device:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode() + b"\0")
        sock.bind((address, 67))
        sock.setblocking(False)
        return sock

    def ask(self, now):
        data = self.clients.recv(MAX_PACKET + 1)
        packet = request(self.row, data)
        key = data[4:8] + data[28:44]
        if packet is None or key not in self.pending and len(self.pending) >= PENDING:
            return
        self.pending[key] = now + WAIT
        self.passed[0] += 1
        for server in self.servers:
            try:
                source = self.address if self.row.get("local-address-as-src-ip") else sources(server, self.device)
                note = struct.pack("I4s4s", 0, source, bytes(4))
                self.up.sendmsg([packet], [(socket.IPPROTO_IP, IP_PKTINFO, note)], 0, (server, 67))
            except OSError:
                continue

    def answer(self, now):
        data, notes, _, (server, port) = self.up.recvmsg(MAX_PACKET + 1, 256)
        index = next((struct.unpack("I", value[:4])[0] for level, kind, value in notes
                      if (level, kind) == (socket.IPPROTO_IP, IP_PKTINFO)), 0)
        wanted = self.row.get("upstream-interface")
        if (server not in self.servers or port != 67 or data[24:28] != self.address or wanted and index != socket.if_nametoindex(wanted)
                or self.pending.get(data[4:8] + data[28:44], 0) < now):
            return
        packet, mac, target = reply(data)
        self.passed[1] += 1
        if target:
            self.raw.sendto(datagram(self.address, target, packet), (self.row["interface"], 0x0800, 0, 0, mac))
        else:
            self.clients.sendto(packet, ("255.255.255.255", 68))


def main():
    relays = {row[".id"]: Relay(row) for row in json.loads((RUN / "r4.json").read_text())}
    work = {sock: call for relay in relays.values() for sock, call in ((relay.clients, relay.ask), (relay.up, relay.answer))}
    told, flush = None, 0
    (RUN / "r4.zero").unlink(missing_ok=True)
    atomic(RUN / "r4.status", "[]")
    while True:
        ready = select.select([*work], [], [], 1)[0]
        now = time.monotonic()
        if now >= flush:
            flush = now + 1
            for relay in relays.values():
                relay.pending = {key: end for key, end in relay.pending.items() if end > now}
            counts = json.dumps({ident: relay.passed for ident, relay in relays.items()})
            if counts != told:
                told = counts
                atomic(RUN / "r4.count", told)
        for sock in ready:
            try:
                work[sock](now)
            except (ValueError, OSError, IndexError, struct.error):
                # Leave out a broken message, and one that cannot be sent now.
                continue


if __name__ == "__main__" and sys.argv[1:] == ["r4"]:
    main()
