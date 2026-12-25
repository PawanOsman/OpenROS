# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The addresses of hotspot guests. A guest may come with any address and is another one to the rest of the network.

The guest never learns of it: its packets change their source address before the kernel looks at them, and the answers
change back on the way out. The router also answers the ARP requests of a guest whose own network is not here.
"""
import ipaddress as ip
import json
import socket
import struct
import subprocess
import time

import openros_network as net

# One address for each guest device. Any more are refused, as they could empty a pool.
MOST = 4096
REQUEST = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
REPLY = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2)
# Another device on the network can own the address that is asked for. It has this long to answer first.
PATIENCE = 3


def here(dev=None):
    """The addresses of an interface with their networks, or those of the whole router."""
    found = json.loads(net.command("ip", "-j", "-4", "addr", "show", *(("dev", dev) if dev else ())))
    return [ip.IPv4Interface(f"{row['local']}/{row['prefixlen']}") for link in found for row in link.get("addr_info", ()) if "local" in row]


def pool_addresses(name):
    """Every address of a pool and of the pools that follow it."""
    config = net.load()
    if name not in config["pools"]:
        raise ValueError(f"There is no pool {name}")
    for pool in net.pool_chain(config, name):
        for first, last in net.pool_ranges(config["pools"][pool]):
            yield from (ip.IPv4Address(number) for number in range(int(first), int(last) + 1))


def in_use():
    """The addresses somebody has: leases and reservations, and the router itself."""
    from openros_dhcp import lease_rows
    found = {str(item.ip) for item in here()}
    for row in lease_rows(net.load()).values():
        found |= {str(row[key]) for key in ("address", "active-address") if row.get(key)}
    for item in json.loads(net.command("ip", "-j", "-4", "neigh", "show")):
        if item.get("lladdr") and "FAILED" not in item.get("state", ()):
            found.add(item.get("dst"))
    return found


def free(pool, taken):
    """The first address of a pool that nobody has."""
    busy = in_use() | set(taken)
    for address in pool_addresses(pool):
        if str(address) not in busy:
            return str(address)
    raise ValueError(f"The pool {pool} has no free address")


def follow_routes(wanted, before):
    """Lead the addresses that are on no network of their interface to it. Returns what is there now."""
    now = {}
    for address, dev in wanted.items():
        if not any(ip.IPv4Address(address) in item.network for item in here(dev)):
            now[address] = dev
    for address, dev in before.items():
        if now.get(address) != dev:
            subprocess.run(["ip", "route", "del", address + "/32", "dev", dev, "proto", "248"], capture_output=True, timeout=5)
    for address, dev in now.items():
        if before.get(address) != dev:
            net.command("ip", "route", "replace", address + "/32", "dev", dev, "scope", "link", "proto", "248")
    return now


def known_as(address, hardware, dev):
    """Tell the kernel where a guest is that has an address of another network."""
    subprocess.run(["ip", "neigh", "replace", address, "lladdr", hardware, "dev", dev, "nud", "stale"],
                   stdin=subprocess.DEVNULL, capture_output=True, timeout=5)


def asked(frame, own):
    """The sender of an ARP request with its Ethernet address and what it asks for, or None for anything else."""
    if len(frame) < 42 or frame[12:14] != b"\x08\x06" or frame[14:22] != REQUEST:
        return None
    hardware, sender, target = frame[22:28], frame[28:32], frame[38:42]
    source = ip.IPv4Address(sender)
    if (hardware != frame[6:12] or hardware == own or hardware[0] & 1 or not any(hardware) or sender == target
            or source.is_unspecified or source.is_multicast or source.is_loopback or source.is_reserved):
        # Also a device that only looks whether its new address is free.
        return None
    return str(source), hardware, str(ip.IPv4Address(target))


class Answers:
    """Answers the ARP requests of the guests on one interface that are at home in another network."""

    def __init__(self, dev, learn):
        self.dev, self.learn = dev, learn
        self.socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
        self.socket.bind((dev, 0x0806))
        self.own = self.socket.getsockname()[4]
        self.homes, self.looked, self.first, self.told, self.open = [], 0, {}, {}, True

    def fileno(self):
        return self.socket.fileno()

    def close(self):
        self.open = False
        self.socket.close()

    def ready(self):
        """Take one request from the interface."""
        now, found = time.monotonic(), asked(self.socket.recv(2048), self.own)
        if found is None:
            return
        source, hardware, target = found
        if now - self.looked > 5:
            self.homes, self.looked = here(self.dev), now
            self.first = {key: moment for key, moment in self.first.items() if now - moment < PATIENCE}
            self.told = {key: moment for key, moment in self.told.items() if now - moment < 5}
        foreign = not any(ip.IPv4Address(source) in item.network for item in self.homes)
        name = ":".join(f"{part:02x}" for part in hardware)
        if (source, name) not in self.told and len(self.told) < MOST:
            self.told[source, name] = now
            if not self.learn(source, name, foreign):
                self.told.pop((source, name))
                return
        if not foreign:
            return
        key = source, name, target
        if not any(str(item.ip) == target for item in self.homes):
            if now - self.first.get(key, now - PATIENCE) >= PATIENCE:
                if len(self.first) < MOST:
                    self.first[key] = now
                return
        sender, wanted = ip.IPv4Address(source).packed, ip.IPv4Address(target).packed
        self.socket.send(hardware + self.own + b"\x08\x06" + REPLY + self.own + wanted + hardware + sender + bytes(18))
