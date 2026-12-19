# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""One link-scoped DHCPv6 client process, started by openros_dhcp_edge.

Server messages are data only. The client installs finite-lived addresses and
reports delegated pools. It does not change routes, DNS policy or advertisements.
"""
from __future__ import annotations

import fcntl
import ipaddress as ip
import json
import os
from pathlib import Path
import random
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import time

from openros_dhcp import mac
from openros_dhcp_edge import RUN, CLIENT, _load, _key, _status, server6
from openros_network import atomic

SOLICIT, ADVERTISE, REQUEST, RENEW, REBIND, REPLY, RELEASE, INFO = 1, 2, 3, 5, 6, 7, 8, 11
PHASES = {SOLICIT: "searching", REQUEST: "requesting", RENEW: "renewing",
          REBIND: "rebinding", INFO: "requesting-information"}
MAX_PACKET = 4096
MAX_LIFETIME = 30 * 86400
clock = time.monotonic


def option(code, payload):
    return struct.pack("!HH", code, len(payload)) + payload


def parse(data):
    values, offset = {}, 0
    for _ in range(128):
        if offset == len(data):
            return values
        if offset + 4 > len(data):
            break
        code, size = struct.unpack_from("!HH", data, offset)
        offset += 4
        if offset + size > len(data):
            break
        values.setdefault(code, []).append(data[offset:offset + size])
        offset += size
    raise ValueError("invalid DHCPv6 options")


def single(values, code, default=None):
    items = values.get(code, [])
    if not items and default is not None:
        return default
    if len(items) != 1:
        raise ValueError("missing or duplicate DHCPv6 option")
    return items[0]


def success(values):
    status = single(values, 13, b"\0\0")
    return len(status) >= 2 and status[:2] == b"\0\0"


def association(values, code, iaid):
    raw = single(values, code)
    if len(raw) < 12:
        raise ValueError("invalid identity association")
    received, t1, t2 = struct.unpack_from("!III", raw)
    if received != iaid or t1 > t2 > 0:
        raise ValueError("invalid IAID or timers")
    child = parse(raw[12:])
    if not success(child):
        return None
    for item in child.get(5 if code == 3 else 26, []):
        if code == 3:
            packed, preferred, valid = struct.unpack_from("!16sII", item)
            value = str(server6._unicast(str(ip.IPv6Address(packed))))
            suboptions = item[24:]
        else:
            preferred, valid, length, packed = struct.unpack_from("!IIB16s", item)
            value = str(server6._prefix(str(ip.IPv6Address(packed)) + "/" + str(length)))
            suboptions = item[25:]
        nested = parse(suboptions)
        # A server may exclude an on-link subnet. Never hand out a prefix
        # containing an exclusion that this client cannot represent.
        if 67 in nested or not success(nested) or preferred > valid or valid < 10 or not preferred:
            continue
        valid = min(valid, MAX_LIFETIME)
        preferred = min(preferred, valid)
        renew = max(1, min(t1 or preferred // 2, valid - 3))
        rebind = max(renew + 1, min(t2 or preferred * 4 // 5, valid - 1))
        return value, preferred, valid, renew, rebind
    return None


def subnet(cfg, prefix):
    network = ip.IPv6Network(prefix)
    length, index = cfg["pool-prefix-length"], cfg.get("subnet-id", 0)
    if length < network.prefixlen or index >= 1 << (length - network.prefixlen):
        raise ValueError("delegation too small for the configured subnet")
    base = int(network.network_address) + (index << (128 - length))
    return str(ip.IPv6Interface((base + 1, length))) if "downstream-interface" in cfg else None


def lease_from(cfg, values, ids):
    result, timers = {}, []
    wanted = cfg["request"].split(",")
    if wanted == ["info"]:
        refresh = single(values, 32, struct.pack("!I", 86400))
        refresh = max(600, min(struct.unpack("!I", refresh)[0], MAX_LIFETIME))
        result["renew"] = clock() + refresh
    else:
        for field, code in (("prefix", 25), ("address", 3)):
            if field not in wanted:
                continue
            assoc = association(values, code, ids[code]) if code in values else None
            if not assoc:
                if field == "address" and cfg.get("accept-prefix-without-address") and "prefix" in result:
                    continue
                raise ValueError("required DHCPv6 assignment unavailable")
            value, preferred, valid, t1, t2 = assoc
            result[field] = value
            result[field + "-preferred"] = preferred
            result[field + "-valid"] = valid
            timers.append((valid, t1, t2))
        if "prefix" in result:
            down = subnet(cfg, result["prefix"])
            if down:
                result["downstream-address"] = down
            if "address" in result and ip.IPv6Address(result["address"]) in ip.IPv6Network(result["prefix"]):
                raise ValueError("upstream address overlaps delegation")
        now = clock()
        for index, key in enumerate(("expiry", "renew", "rebind")):
            result[key] = now + min(t[index] for t in timers)
    dns = single(values, 23, b"")
    if len(dns) % 16:
        raise ValueError("invalid recursive DNS servers")
    result["dns-servers"] = ",".join(str(ip.IPv6Address(dns[i:i + 16])) for i in range(0, min(len(dns), 128), 16))
    return result


def _ip(*args):
    result = subprocess.run(["ip", *map(str, args)], capture_output=True, timeout=1.5, text=True)
    if result.returncode:
        raise ValueError("IPv6 address operation failed")
    return result.stdout


def _addresses():
    return [(dev["ifname"], dev["ifindex"], addr) for dev in json.loads(_ip("-j", "-6", "address", "show"))
            for addr in dev.get("addr_info", []) if "local" in addr]


def _owned(record, addresses):
    dev, index, cidr, expires = record
    target = ip.IPv6Interface(cidr)
    for current, ifindex, addr in addresses:
        if (dev == current and index == ifindex and target.ip == ip.IPv6Address(addr["local"])
                and target.network.prefixlen == addr["prefixlen"]):
            valid = addr.get("valid_life_time", 0xffffffff)
            return isinstance(valid, int) and abs(valid + clock() - expires) < 4
    return False


def _remove(record):
    if _owned(record, _addresses()):
        _ip("-6", "address", "del", record[2], "dev", record[0])


class Client:
    def __init__(self, key, cfg):
        self.key, self.cfg = key, cfg
        self.dev = cfg["interface"]
        self.ifindex = socket.if_nametoindex(self.dev)
        self.path = RUN / (key + ".status")
        self.owned = {}
        self.lease = self.offer = None
        self.action, self.stopping = None, False
        self.phase = None
        self.ids = {3: cfg.get("custom-iana-id", self.ifindex), 25: cfg.get("custom-iapd-id", self.ifindex)}
        if "custom-client-duid" in cfg:
            self.duid = bytes.fromhex(cfg["custom-client-duid"].replace(":", ""))
        else:
            hw = mac((Path("/sys/class/net") / self.dev / "address").read_text().strip())
            self.duid = struct.pack("!HH", 3, 1) + bytes.fromhex(hw.replace(":", ""))
        self.sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.dev.encode() + b"\0")
        self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, self.ifindex)
        self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 1)
        self.sock.bind(("::", 546))
        self.sock.setblocking(False)
        self.target = ("ff02::1:2", 547, 0, self.ifindex)

    def report(self, status):
        data = {"status": status, "duid": self.duid.hex(":")}
        if self.lease:
            for key in ("prefix", "address", "server", "dns-servers", "downstream-address"):
                if key in self.lease:
                    data[key] = self.lease[key]
            for key in ("prefix", "address"):
                if key in data:
                    data[key + "-expiry"] = self.lease["expiry"]
        atomic(self.path, json.dumps(data))

    def begin(self, phase):
        self.phase = phase
        self.xid = os.urandom(3)
        self.began = self.send_at = clock()
        self.interval = 1
        if phase != REQUEST:
            self.offer = None
        self.report(PHASES[phase])

    def discover(self):
        self.begin(INFO if self.cfg["request"] == "info" else SOLICIT)

    def packet(self, phase):
        active = self.offer if phase == REQUEST else self.lease or {}
        packet = bytes([phase]) + self.xid + option(1, self.duid)
        if phase in (REQUEST, RENEW, RELEASE):
            packet += option(2, active["server-id"])
        packet += option(8, struct.pack("!H", min(65535, int(100 * (clock() - self.began)))))
        if phase != RELEASE:
            packet += option(6, struct.pack("!HH", 23, 32) if phase == INFO else struct.pack("!H", 23))
            for code, data in self.cfg["options"]:
                packet += option(code, bytes.fromhex(data))
        if phase == SOLICIT and self.cfg["rapid-commit"]:
            packet += option(14, b"")
        for field, code in (("address", 3), ("prefix", 25)):
            if field not in self.cfg["request"].split(",") or phase == RELEASE and field not in active:
                continue
            ia = struct.pack("!III", self.ids[code], 0, 0)
            if code == 3 and "address" in active:
                ia += option(5, ip.IPv6Address(active["address"]).packed + bytes(8))
            if code == 25 and (hint := active.get("prefix", self.cfg.get("prefix-hint"))):
                prefix = ip.IPv6Network(hint)
                ia += option(26, struct.pack("!IIB16s", 0, 0, prefix.prefixlen, prefix.network_address.packed))
            packet += option(code, ia)
        return packet

    def transmit(self, phase):
        if socket.if_nametoindex(self.dev) != self.ifindex:
            raise OSError("DHCPv6 interface changed")
        self.sock.sendto(self.packet(phase), self.target)

    def parse_reply(self, packet, peer):
        if (peer[1] != 547 or peer[3] not in (0, self.ifindex) or not 4 <= len(packet) <= MAX_PACKET
                or packet[1:4] != self.xid or packet[0] not in (ADVERTISE, REPLY)):
            return None
        server = ip.IPv6Address(peer[0].split("%", 1)[0])
        if server.is_unspecified or server.is_multicast or server.is_loopback or server.ipv4_mapped:
            return None
        values = parse(packet[4:])
        if single(values, 1) != self.duid or not success(values):
            return None
        server_id = single(values, 2)
        if not 3 <= len(server_id) <= 130 or not any(server_id):
            return None
        if self.phase == SOLICIT:
            if packet[0] == REPLY and not (self.cfg["rapid-commit"] and single(values, 14) == b""):
                return None
        elif packet[0] != REPLY:
            return None
        if self.phase == REQUEST and self.offer["server-id"] != server_id:
            return None
        if self.phase == RENEW and self.lease["server-id"] != server_id:
            return None
        return {**lease_from(self.cfg, values, self.ids), "server": str(server), "server-id": server_id}

    def install(self, lease):
        desired = {}
        if "address" in lease:
            desired[self.dev] = (lease["address"] + "/128", "address")
        if "downstream-address" in lease:
            desired[self.cfg["downstream-interface"]] = (lease["downstream-address"], "prefix")
        addresses = _addresses() if desired or "prefix" in lease else []
        owned = {k: record for k, record in self.owned.items() if _owned(record, addresses)}
        if "prefix" in lease:
            prefix = ip.IPv6Network(lease["prefix"])
            static = server6._load()["tables"]
            if any(ip.IPv6Network(r["prefix"]).overlaps(prefix) for r in static[server6.POOL]):
                raise ValueError("delegation overlaps a static pool")
            for other in _load()["tables"][CLIENT]:
                if _key(other) != self.key and (block := _status(other).get("prefix")):
                    if ip.IPv6Network(block).overlaps(prefix):
                        raise ValueError("delegation overlaps another client")
            for dev, _, addr in addresses:
                local = ip.IPv6Interface((addr["local"], addr["prefixlen"]))
                if local.network.overlaps(prefix) and not (dev in owned and owned[dev][2] == str(local)):
                    raise ValueError("delegation overlaps an existing local network")
        for dev, (cidr, _) in desired.items():
            incoming = ip.IPv6Interface(cidr)
            if any(ip.IPv6Address(a["local"]) == incoming.ip for _, _, a in addresses):
                if dev not in owned or owned[dev][2] != cidr:
                    raise ValueError("refusing to replace an existing address")
        updated = {}
        try:
            for dev, (cidr, field) in desired.items():
                mode = "change" if dev in owned and owned[dev][2] == cidr else "add"
                index = socket.if_nametoindex(dev)
                if dev == self.dev and index != self.ifindex or mode == "change" and index != owned[dev][1]:
                    raise ValueError("DHCPv6 interface changed")
                valid = lease[field + "-valid"]
                expires = clock() + valid
                _ip("-6", "address", mode, cidr, "dev", dev, "valid_lft", valid,
                    "preferred_lft", lease[field + "-preferred"])
                updated[dev] = (dev, index, cidr, expires)
            for dev, record in owned.items():
                if dev not in updated or updated[dev][2] != record[2]:
                    _remove(record)
        except Exception:
            for dev, record in updated.items():
                if dev in owned and owned[dev][2] == record[2]:
                    self.owned[dev] = record
                else:
                    _remove(record)
            raise
        self.owned = updated
        self.phase = None
        self.lease = lease
        self.report("bound")

    def clear(self, release):
        if release and self.lease and "expiry" in self.lease:
            self.xid = os.urandom(3)
            self.began = clock()
            try:
                self.transmit(RELEASE)
            except OSError:
                pass
        for record in self.owned.values():
            try:
                _remove(record)
            except (ValueError, OSError, subprocess.SubprocessError):
                # A finite kernel lifetime bounds stale assignments even if
                # an interface vanished or the address was changed externally.
                pass
        self.owned.clear()
        self.phase = self.lease = self.offer = None
        self.report("released")

    def handle_signal(self, sig, _frame):
        if sig in (signal.SIGTERM, signal.SIGINT):
            self.stopping = True
        else:
            self.action = sig

    def tick(self):
        now = clock()
        action, self.action = self.action, None
        if action == signal.SIGUSR2:
            self.clear(True)
            return
        if self.lease and "expiry" in self.lease and now >= self.lease["expiry"]:
            self.clear(False)
            self.discover()
        elif self.lease and "rebind" in self.lease and now >= self.lease["rebind"]:
            if self.phase != REBIND:
                self.begin(REBIND)
        elif action == signal.SIGUSR1 or self.lease and self.phase is None and now >= self.lease["renew"]:
            if self.lease and "expiry" in self.lease:
                self.begin(RENEW)
            else:
                self.lease = None
                self.discover()
        elif self.phase == REQUEST and now - self.began > 120:
            self.discover()
        if self.phase and now >= self.send_at:
            try:
                self.transmit(self.phase)
            except OSError:
                self.report("waiting-for-link")
            self.send_at = now + self.interval * random.uniform(0.9, 1.1)
            self.interval = min(self.interval * 2, 120)

    def run(self):
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGUSR1, signal.SIGUSR2):
            signal.signal(sig, self.handle_signal)
        self.discover()
        try:
            while not self.stopping:
                self.tick()
                if self.phase is None:
                    time.sleep(0.25)
                    continue
                if not select.select([self.sock], [], [], 0.25)[0]:
                    continue
                for _ in range(32):
                    try:
                        packet, peer = self.sock.recvfrom(MAX_PACKET + 1)
                        lease = self.parse_reply(packet, peer)
                    except BlockingIOError:
                        break
                    except (ValueError, struct.error):
                        continue
                    if not lease:
                        continue
                    if packet[0] == ADVERTISE:
                        self.offer = lease
                        self.begin(REQUEST)
                    else:
                        try:
                            with (RUN / "prefixes.lock").open("a") as lock:
                                fcntl.flock(lock, fcntl.LOCK_EX)
                                self.install(lease)
                        except (OSError, ValueError, subprocess.SubprocessError):
                            self.report("assignment-failed")
                            # Change transaction IDs so duplicates cannot
                            # repeatedly trigger local address operations.
                            self.xid = os.urandom(3)
                            self.send_at = clock() + 10
                    break
                time.sleep(0.02)
        finally:
            self.clear(True)
            self.sock.close()


if __name__ == "__main__":
    if len(sys.argv) != 2 or not re.fullmatch(r"c[1-9A-F][0-9A-F]{0,7}", sys.argv[1]):
        raise SystemExit("expected a managed client ID")
    key = sys.argv[1]
    Client(key, json.loads((RUN / (key + ".json")).read_text())).run()
