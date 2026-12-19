# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""OpenROS management objects and typed adapters for authenticated M2 sessions.

Each write has an explicit field schema and a fixed CLI operation. No supplied
menu, command name, script, file path or executable reaches a subprocess.
"""
from __future__ import annotations

import hashlib
import ipaddress as ip
import json
import os
import pwd
import openros_winbox_dhcp as dhcp
import openros_winbox_jobs as jobs
import openros_winbox_links as links
import openros_winbox_network as net
import openros_winbox_sections as sections
import openros_safemode as safe
import secrets
import socket
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from openros_management import ApiError, change, cli, read_menu, rows_for
from openros_network import command, load as network_config
from openros_winbox_codec import (
    M2, T_BOOL as B, T_DWORD as U, T_QWORD as Q, T_RAW as R, T_STRING as S, T_IP6 as IP6,
    T_DWORD_ARRAY as UINTS, T_MESSAGE as MSG, T_MESSAGE_ARRAY as ARRAY,
    SYS_TO, SYS_FROM, SYS_TYPE, SYS_CMD, SYS_REQID, SYS_STATUS, SYS_ERRNO, SYS_ERRSTR, STD_ID,
)

GET, SET, LIST, ADD, REMOVE = 0xFE0002, 0xFE0003, 0xFE0004, 0xFE0005, 0xFE0006
ITEM_GET, ITEM_SET, SUBSCRIBE, UNSUBSCRIBE = 0xFE000D, 0xFE000E, 0xFE0012, 0xFE0013
OBJECTS, CURSOR, NEXT, DYNAMIC, INVALID, COMMENT = 0xFE0002, 0xFE0003, 0xFE0005, 0xFE0007, 0xFE0008, 0xFE0009
DISABLED, FINISHED, NAME, DEAD, LIMIT, COUNT = 0xFE000A, 0xFE000B, 0xFE0010, 0xFE0013, 0xFE0018, 0xFE0019
NO_ITEM, UNSUPPORTED, DUPLICATE, DENIED, FAILED = 0xFE0004, 0xFE0003, 0xFE0007, 0xFE0009, 0xFE0006
MAX_BODY = 54000
WRITE_LOCK = threading.Lock()
CPU_LOCK = threading.Lock()
CPU_SAMPLE = None
CPU_PERCENT = 0
TABLES = {
    **links.PATHS,
    **dhcp.PATHS, **jobs.PATHS,
    **net.PATHS,
    (20, 0): "interface", (20, 1): "ip/address", (44, 21): "ip/route",
    (20, 3): "ip/firewall/filter", (20, 5): "ip/firewall/nat", (20, 35): "ip/firewall/address-list",
    (24, 0): "system/clock", (24, 1): "system/identity", (24, 2): "system/resource",
    (24, 23): "system/package", (13, 1): "user",
    (24, 24): "system/package/update",
    (14, 2): "ip/dns", (68, 1): "ip/service", (10, 1): "ip/neighbor",
    (3, 4): "log",
    **sections.tables(),
}
# 0.2 exposed a different read-only command and a repeated scalar-message
# encoding. Keep that migration path isolated from all canonical write paths.
LEGACY = {
    (24, 33): "interface", (24, 34): "ip/address", (24, 35): "ip/route",
    (24, 36): "ip/firewall", (24, 37): "ip/route", (24, 38): "system/package",
    (24, 39): "system/resource", (24, 40): "system/identity",
    (24, 41): "system/clock", (24, 42): "user", (24, 43): "ip/service",
}
ITEMS = {"system/clock", "system/identity", "system/resource", "system/package/update", "ip/dns"}
ITEMS.update(sections.singles())
KINDS = {"ether": 1, "bridge": 12, "vlan": 30, "bond": 40, "wireguard": 70,
         "loopback": 80, "dummy": 81, "veth": 82, "vrf": 83, "macvlan": 84, "ipvlan": 85,
         **dict.fromkeys(("gre", "gretap", "erspan", "ipip", "sit", "ip6gre", "ip6tnl"), 86)}
ACTIONS = {0: "accept", 10: "drop", 11: "reject", 20: "src-nat",
           21: "masquerade", 22: "dst-nat", 23: "redirect"}
PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp", 33: "dccp", 47: "gre", 50: "esp",
             51: "ah", 58: "ipv6-icmp", 132: "sctp"}
STATES = ("invalid", "established", "related", "new", "untracked")


class ObjectError(Exception):
    def __init__(self, message, code=FAILED):
        super().__init__(message)
        self.code = code


@dataclass
class Record:
    fields: M2
    data: dict

    @property
    def id(self):
        return self.fields.get(STD_ID)


def number(value):
    """Use real small numeric IDs for managed records, stable keys for kernel rows."""
    if isinstance(value, str) and value.startswith("*") and 1 <= len(value[1:]) <= 8:
        return int(value[1:], 16)
    return int.from_bytes(hashlib.sha256(str(value).encode()).digest()[:4], "big") & 0x7fffffff or 1


def text(msg, key, default=None):
    value = msg.one(S, key)
    if value is None:
        return default
    result = value.decode() if isinstance(value, bytes) else value
    if len(result) > 512 or not result.isprintable():
        raise ValueError("Invalid string value")
    return result


def ipv4(addr):
    return int.from_bytes(ip.IPv4Address(addr).packed, "little")


def dotted(value):
    return str(ip.IPv4Address(value.to_bytes(4, "little")))


def network(obj, key, prefix_key, cidr):
    parsed = ip.IPv4Interface(cidr)
    return obj.add(U, key, ipv4(parsed.ip)).add(U, prefix_key, ipv4(parsed.netmask))


def cidr(msg, key, mask_key):
    value = msg.one(U, key)
    if value is None:
        raise ValueError("An IPv4 address is required")
    mask = msg.one(U, mask_key, 0xFFFFFFFF)
    # Network fields normally use a netmask. Accept explicit prefix lengths
    # from clients when they cannot represent a contiguous mask.
    try:
        return str(ip.IPv4Interface(f"{dotted(value)}/{dotted(mask)}"))
    except ValueError:
        if mask > 32:
            raise
        return str(ip.IPv4Interface(f"{dotted(value)}/{mask}"))


def route_address(cidr):
    addr = ip.IPv4Interface(cidr)
    return M2().add(U, 0xFEFF20, ipv4(addr.ip)).add(U, 0xFEFF25, addr.network.prefixlen)


def interface_rows():
    result = []
    for link in json.loads(command("ip", "-s", "-d", "-j", "link", "show")):
        ident, name = link["ifindex"], link["ifname"]
        info = link.get("linkinfo", {})
        kind = info.get("info_kind", link.get("link_type", "ether"))
        up = "UP" in link["flags"]
        running = up and link.get("operstate") in ("UP", "UNKNOWN")
        obj = M2().add(U, STD_ID, ident).add(S, NAME, name)
        obj.add(S, 0x10006, name).add(S, 0x10031, name).add(U, 0x10001, KINDS.get(kind, 0))
        obj.add(U, 0x10064, link["mtu"]).add(U, 0x10069, link["mtu"])
        obj.add(B, 0x1000E, running).add(B, DISABLED, not up).add(B, 0x10029, "master" in link)
        if link.get("address", "").count(":") == 5 and link.get("link_type") in ("ether", "loopback"):
            obj.add(R, 0x3E9, bytes.fromhex(link["address"].replace(":", "")))
        if kind == "vlan":
            obj.add(U, 0x7D1, info.get("info_data", {}).get("id", 0))
            if "link_index" in link:
                obj.add(U, 0x7D2, link["link_index"])
            elif link.get("link"):
                obj.add(U, 0x7D2, interface_id(link["link"]))
        for i, direction in enumerate(("rx", "tx")):
            stats = link.get("stats64", link.get("stats", {})).get(direction, {})
            for k, offset, typ in (("bytes", 0xFC, Q), ("packets", 0xFE, Q),
                                   ("dropped", 0xF8, U), ("errors", 0xFA, U)):
                if k in stats:
                    obj.add(typ, 0x10000 + offset + i, stats[k] & (0xffffffff if typ == U else 0xffffffffffffffff))
        result.append(Record(obj, {"name": name, "kind": kind}))
    return result


def interface_id(name):
    try:
        return socket.if_nametoindex(name)
    except OSError:
        return 0xffffffff


def interface_name(value):
    if not value or value > 0x7fffffff:
        raise ValueError("Invalid interface reference")
    try:
        return socket.if_indextoname(value)
    except OSError:
        raise ObjectError("Interface no longer exists", NO_ITEM) from None


def cpu_percent():
    """Report recent non-idle ticks over an interval, not system load average."""
    global CPU_SAMPLE, CPU_PERCENT

    def sample():
        counters = [int(n) for n in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
        return time.monotonic(), sum(counters), counters[3] + counters[4]

    with CPU_LOCK:
        if CPU_SAMPLE is None:
            CPU_SAMPLE = sample()
            time.sleep(.08)
        now, total, idle = sample()
        stamp, previous, past_idle = CPU_SAMPLE
        if now - stamp >= .075 and total > previous:
            CPU_PERCENT = max(0, min(100, round(100 * (1 - (idle - past_idle) / (total - previous)))))
            CPU_SAMPLE = now, total, idle
        return CPU_PERCENT


def resource_data(obj):
    mem = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        label, _, value = line.partition(":")
        mem[label] = int(value.split()[0])
    cpu = {}
    for line in Path("/proc/cpuinfo").read_text().split("\n\n", 1)[0].splitlines():
        key, _, value = line.partition(":")
        cpu[key.strip()] = value.strip()
    disk = os.statvfs("/rw" if os.path.ismount("/rw") else "/")
    obj.add(U, 1, int(time.monotonic())).add(U, 0x18, os.cpu_count() or 1)
    obj.add(U, 2, mem["MemTotal"]).add(U, 3, mem.get("MemAvailable", mem["MemFree"]))
    obj.add(S, 4, cpu.get("model name", os.uname().machine)).add(U, 9, cpu_percent())
    if "cpu MHz" in cpu:
        obj.add(U, 5, int(float(cpu["cpu MHz"])))
    obj.add(U, 0xA, min(disk.f_blocks * disk.f_frsize // 1024, 0xffffffff))
    obj.add(U, 0xB, min(disk.f_bavail * disk.f_frsize // 1024, 0xffffffff))
    obj.add(U, 0xC, int(time.time()))
    obj.add(S, 0x16, Path("/etc/openros/version").read_text().strip())
    obj.add(S, 0x1B, "OpenROS").add(S, 0x19, socket.gethostname())
    obj.add(S, 0x1A, os.uname().machine).add(S, 0x2C, "OpenROS " + os.uname().machine)
    return obj


def firewall_row(obj, row):
    obj.add(B, DISABLED, row.get("disabled", False))
    if "comment" in row:
        obj.add(S, COMMENT, row["comment"])
    if "list" in row:
        obj.add(S, NAME, row["list"])
        return network(obj, 3, 4, row["address"])
    obj.add(S, 0x27, row["chain"])
    obj.add(U, 0x28, next(k for k, v in ACTIONS.items() if v == row["action"]))
    for name, key, flag in (("in-interface", 1, 0x190), ("out-interface", 2, 0x191)):
        if name in row:
            obj.add(B, flag, True).add(U, key, interface_id(row[name]))
    if "protocol" in row:
        proto = row["protocol"].replace("icmpv6", "ipv6-icmp")
        obj.add(B, 0x194, True).add(U, 0xB, next(k for k, v in PROTOCOLS.items() if v == proto))
    if "connection-state" in row:
        bits = sum(1 << STATES.index(v) for v in set(row["connection-state"].split(",")))
        obj.add(B, 0x1A1, True).add(U, 0x81, bits)
    for idx, side in enumerate(("src", "dst")):
        if side + "-address" in row:
            network(obj, 0x32 + 2 * idx, 0x33 + 2 * idx, row[side + "-address"])
            obj.add(B, 0x1A2 + idx, True)
        if side + "-address-list" in row:
            obj.add(B, 0x1B3 + idx, True).add(S, 0x59 + idx, row[side + "-address-list"])
        if side + "-port" in row:
            ports = []
            for part in row[side + "-port"].split(","):
                lo, _, hi = part.partition("-")
                ports.extend((int(lo), int(hi or lo)))
            obj.add(B, 0x1B7 + idx, True).add(UINTS, 0x62 + idx, ports)
    if "to-addresses" in row:
        value = ipv4(row["to-addresses"])
        obj.add(B, 0x3EE, True).add(U, 0x3E8, value).add(U, 0x3E9, value)
    if "to-ports" in row:
        lo, _, hi = row["to-ports"].partition("-")
        obj.add(B, 0x3EF, True).add(U, 0x3EA, int(lo)).add(U, 0x3EB, int(hi or lo))
    return obj


def neighbor_row(obj, row):
    """MNDP observations are optional and may expire independently."""
    if row.get("interface"):
        obj.add(U, 4, interface_id(row["interface"]))
    for key in ("ip-address", "ipv6-address", "address"):
        if not row.get(key):
            continue
        try:
            addr = ip.ip_address(str(row[key]).split("%")[0])
        except ValueError:
            continue
        if addr.version == 4 and not obj.has(1):
            obj.add(U, 1, ipv4(addr))
        if addr.version == 6 and not obj.has(0xe):
            obj.add(IP6, 0xe, addr.packed)
    if row.get("mac-address"):
        try:
            mac = bytes.fromhex(row["mac-address"].replace(":", ""))
        except ValueError:
            mac = b""
        if len(mac) == 6:
            obj.add(R, 2, mac)
    for key, field in (("identity", 6), ("platform", 8), ("version", 7), ("board-name", 0xc),
                       ("interface-name", 0xf), ("software-id", 0xb), ("system-description", 0x10)):
        if row.get(key):
            obj.add(S, field, str(row[key])[:512])
    for key, field in (("age", 3), ("uptime", 0xa)):
        if str(row.get(key, "")).removesuffix("s").isdigit():
            obj.add(U, field, min(0xffffffff, int(str(row[key]).removesuffix("s"))))
    if "ipv6" in row or obj.has(0xe):
        obj.add(B, 0xd, obj.has(0xe) or str(row.get("ipv6")).lower() in ("yes", "true", "1"))
    protocols = str(row.get("discovered-by", "")).upper().replace(",", " ").split()
    flags = sum(1 << i for i, name in enumerate(("CDP", "LLDP", "MNDP")) if name in protocols)
    if flags:
        obj.add(U, 0x16, flags)


def records(base):
    if base.startswith(sections.PREFIX):
        return sections.records(base.removeprefix(sections.PREFIX))
    if base == "system/package/update":
        version = Path("/etc/openros/version").read_text().strip()
        obj = M2().add(U, STD_ID, 1).add(S, 1, version).add(U, 5, 0)
        obj.add(S, 3, "Install updates from a verified OpenROS ISO")
        return [Record(obj, {"installed-version": version})]
    if base in links.PATHS.values():
        return links.records(base)
    if base == "interface":
        return interface_rows()
    if base == "system/resource":
        return [Record(resource_data(M2().add(U, STD_ID, 1)), {})]
    if base in dhcp.PATHS.values():
        return dhcp.records(base)
    if base in jobs.PATHS.values():
        return jobs.records(base)
    if base in net.PATHS.values():
        return net.records(base)
    if base == "user":
        raw = [{"name": u.pw_name, "uid": u.pw_uid} for u in pwd.getpwall() if u.pw_uid == 0 or 1000 <= u.pw_uid < 65534]
    else:
        raw = rows_for(base)
    cfg = network_config() if base == "ip/address" else {}
    result = []
    for row in raw:
        stable = row.get(".id", row.get("name", ""))
        if base == "ip/service":
            stable = row["service"]
        elif base == "ip/neighbor" and not stable:
            stable = (row.get("interface"), row.get("mac-address"), row.get("ip-address", row.get("address")))
        obj = M2().add(U, STD_ID, 1 if base in ITEMS else number(stable))
        if base == "ip/address":
            if ":" in row["address"]:
                continue
            network(obj, 1, 3, row["address"]).add(U, 2, ipv4(row["network"]))
            obj.add(U, 0xA, interface_id(row["interface"]))
            obj.add(B, DYNAMIC, [row["interface"], row["address"]] not in cfg["addresses"])
        elif base == "ip/route":
            dest = str(ip.ip_network(row["dst-address"], strict=False))
            obj.add(MSG, 0x105, route_address(dest))
            if row.get("gateway"):
                obj.add(MSG, 0x10D, route_address(row["gateway"]))
            obj.add(U, 0x22, 1).add(U, 0x29, 1)
            obj.add(B, DYNAMIC, not row.get("managed", False))
        elif base.startswith("ip/firewall"):
            firewall_row(obj, row)
        elif base == "system/identity":
            obj.add(S, 0xC, row["name"]).add(S, NAME, row["name"])
        elif base == "system/clock":
            time.tzset()
            now = time.localtime()
            obj.add(U, 0x1E, now.tm_hour * 3600 + now.tm_min * 60 + now.tm_sec)
            obj.add(U, 0x1F, (int(time.time()) + now.tm_gmtoff) // 86400 * 86400).add(S, 0x1A, row["time-zone-name"])
            obj.add(U, 0x1B, now.tm_gmtoff & 0xffffffff).add(B, 0x16, now.tm_isdst > 0)
        elif base == "system/package":
            obj.add(S, 1, row["name"]).add(S, 2, row["version"]).add(B, 11, True)
            obj.add(U, 10, min(row.get("size_kb", 0) * 1024, 0xFFFFFFFF))
        elif base == "user":
            obj.add(S, 1, row["name"]).add(U, 2, 1 if row["uid"] == 0 else 0)
        elif base == "ip/service":
            name = row["service"]
            obj.add(S, 1, name).add(B, DISABLED, row.get("state") != "running")
            if name.rsplit(" ", 1)[-1].isdigit():
                obj.add(U, 2, int(name.rsplit(" ", 1)[-1]))
        elif base == "ip/dns":
            servers = [route_address(s) for s in row["servers"] if ":" not in s]
            obj.add(ARRAY, 0xA, servers).add(B, 3, row["allow-remote-requests"])
        elif base == "log":
            obj.add(S, 3, row["message"][:2048]).add(S, 2, "memory")
        elif base == "ip/neighbor":
            neighbor_row(obj, row)
        if row.get("name") and not obj.has(NAME):
            obj.add(S, NAME, row["name"])
        result.append(Record(obj, row))
    return result


def error(reply, code, reason):
    reply.add(U, SYS_STATUS, 2).add(U, SYS_ERRNO, code)
    return reply.add(S, SYS_ERRSTR, reason[:240])


def selected(rows, ident):
    found = [r for r in rows if r.id == ident]
    if len(found) != 1:
        raise ObjectError("No unique object with that ID", NO_ITEM)
    return found[0]


class ObjectService:
    """One client's cursor snapshots and subscriptions. No cross-client IDs."""

    def __init__(self):
        self.pages = {}
        self.subscriptions = {}
        self.next_poll = 0
        self.dirty = set()

    def list(self, path, base, req, rep, legacy=False):
        limit = min(req.one(U, LIMIT, 0) or 512, 512)
        cursor = req.one(U, CURSOR)
        page = self.pages.get(path)
        if cursor is not None and cursor not in (0, 0xFFFFFFFF):
            if page is None or cursor != page[0] or page[1] < time.monotonic():
                raise ObjectError("Unknown or expired page", NO_ITEM)
            _, _, rows, start = page
        else:
            rows = records(base)
            if not legacy and req.has(STD_ID):
                if any(t == UINTS and k == STD_ID for t, k, _ in req.items):
                    wanted = set(req.one(UINTS, STD_ID))
                else:
                    ident = req.one(U, STD_ID)
                    wanted = {ident} if ident not in (0, 0xffffffff) else None
                if wanted is not None:
                    rows = [row for row in rows if row.id in wanted]
            start = 0
        objs, size = [], 0
        for index in range(start, min(len(rows), start + limit)):
            row = rows[index]
            obj = row.fields
            if base.startswith("ip/firewall"):
                nxt = rows[index + 1].id if index + 1 < len(rows) else 0xFFFFFFFF
                obj = copy_fields(obj).add(U, NEXT, nxt)
            obj_size = len(obj.serialize()) + 6
            if size + obj_size > MAX_BODY:
                if not objs:
                    raise ObjectError("Object exceeds WinBox frame size")
                break
            objs.append(obj)
            size += obj_size
        rep.add(U, COUNT, len(rows))
        if legacy:
            rep.add(U, 0xFE0014, len(rows))
            for obj in objs:
                rep.add(MSG, OBJECTS, obj)
        else:
            rep.add(ARRAY, OBJECTS, objs)
        start += len(objs)
        self.pages.pop(path, None)
        if start < len(rows):
            token = 1 + secrets.randbelow(0x7FFFFFFE)
            self.pages[path] = (token, time.monotonic() + 90, rows, start)
            rep.add(U, CURSOR, token)
        else:
            rep.add(B, FINISHED, True)
        return rep

    def handle(self, path, cmd, req, rep):
        try:
            return self.process(path, cmd, req, rep)
        except ObjectError as exc:
            return error(rep, exc.code, str(exc))
        except ApiError as exc:
            return error(rep, {403: DENIED, 404: NO_ITEM, 405: UNSUPPORTED}.get(exc.status, FAILED), str(exc))
        except (OSError, subprocess.SubprocessError):
            return error(rep, FAILED, "Management service unavailable")
        except (ValueError, TypeError, KeyError, IndexError, OverflowError, StopIteration) as exc:
            return error(rep, FAILED, str(exc) if isinstance(exc, ValueError) else "Invalid object data")

    def process(self, path, cmd, req, rep):
        base = TABLES.get(path)
        if not base:
            if path in LEGACY and cmd in (LIST, SET, GET, ITEM_GET, 0xFE0014):
                return self.list(path, LEGACY[path], req, rep, legacy=True)
            raise ObjectError("Unknown object table", UNSUPPORTED)
        target = tuple(req.one(UINTS, SYS_FROM, []))
        key = path, target
        if cmd == UNSUBSCRIBE:
            self.subscriptions.pop(key, None)
            return rep
        if cmd == 0xFE0001:
            commands = [LIST, GET, SUBSCRIBE, UNSUBSCRIBE]
            if base in ITEMS:
                commands.append(ITEM_GET)
            writes = []
            if base in ("ip/dns", "system/identity", "system/clock"):
                writes.append(ITEM_SET)
            if base == "system/script":
                writes.append(1)
            if base in jobs.PATHS.values() or base in ("ip/address", "ip/route", "interface"):
                writes.append(SET)
            if base.startswith("ip/firewall") or SET in writes:
                writes.extend((ADD, REMOVE))
            if base.startswith("ip/firewall/"):
                writes.append(SET)
                if not base.endswith("address-list"):
                    writes.append(0xfe0009)
            if base.startswith(sections.PREFIX):
                writes = list(sections.commands(base.removeprefix(sections.PREFIX)))
            if base == "interface":
                writes.extend(sections.interface_actions())
            if base in links.PATHS.values() or base in net.PATHS.values():
                writes.extend((ADD, REMOVE))
            writes.extend(sorted(dhcp.WRITABLE.get(base, ())))
            entries = [M2().add(B, 2, True).add(U, STD_ID, op).add(U, 1, 128 if op in writes else 64)
                       for op in commands + writes]
            return rep.add(ARRAY, OBJECTS, entries)
        if cmd == SUBSCRIBE:
            if key not in self.subscriptions and len(self.subscriptions) >= 32:
                raise ObjectError("Subscription limit reached")
            rows = records(base)
            self.subscriptions[key] = snapshot(rows)
            return rep
        if cmd == LIST:
            return self.list(path, base, req, rep)
        if cmd in (GET, ITEM_GET):
            rows = records(base)
            if base in ITEMS:
                row = rows[0]
            else:
                ident = req.one(U, STD_ID)
                if ident in (None, 0xFFFFFFFF):
                    return rep.add(U, STD_ID, 0xFFFFFFFF).add(B, DISABLED, False)
                row = selected(rows, ident)
                if base == sections.PREFIX + "file":
                    sections.file_details(row)
            rep.items.extend(row.fields.items)
            return rep
        if base == "interface" and cmd in sections.interface_actions():
            with safe.consistent(), WRITE_LOCK:
                validate_fields(req, set())
                ident = req.one(U, STD_ID)
                name = selected(interface_rows(), ident).data["name"]
                matches = [r for r in rows_for("interface/ethernet") if r.get("name") == name]
                if len(matches) != 1 or not matches[0].get(".id"):
                    raise ObjectError("Select a managed Ethernet interface", NO_ITEM)
                change("interface/ethernet", sections.interface_actions()[cmd], {".id": matches[0][".id"]})
            for table in (path, sections.paths().get("interface/ethernet")):
                if table:
                    self.pages.pop(table, None)
                    self.dirty.add(table)
            return rep.add(U, STD_ID, ident)
        if base.startswith(sections.PREFIX):
            with safe.consistent(), WRITE_LOCK:
                result = sections.write(base.removeprefix(sections.PREFIX), cmd, req)
            self.pages.pop(path, None)
            self.dirty.add(path)
            if result is not None:
                rep.add(U, STD_ID, result)
            return rep
        if cmd == 0xfe0009 and base in ("ip/firewall/filter", "ip/firewall/nat"):
            with safe.consistent(), WRITE_LOCK:
                rows = records(base)
                src = selected(rows, req.one(U, STD_ID))
                dest = req.one(U, NEXT)
                if dest is None:
                    raise ValueError("Missing move destination")
                target = "end" if dest == 0xffffffff else selected(rows, dest).data[".id"]
                change(base, "move", {".id": src.data[".id"], "destination": target})
            self.dirty.add(path)
            self.pages.pop(path, None)
            return rep
        if base in jobs.PATHS.values() and (cmd in (ADD, SET, REMOVE) or (cmd == 1 and base == "system/script")):
            with safe.guard([*base.split("/"), "run" if cmd == 1 else "set"]):
                result = jobs.change(base, cmd, req)
            self.pages.pop(path, None)
            self.dirty.add(path)
            return rep.add(U, STD_ID, result)
        if cmd in (ADD, SET, REMOVE, ITEM_SET):
            with safe.consistent(), WRITE_LOCK:
                result = mutate(base, cmd, req)
            self.dirty.add(path)
            self.pages.pop(path, None)
            if result is not None:
                rep.add(U, STD_ID, result)
            return rep
        raise ObjectError("Unsupported object operation", UNSUPPORTED)

    def notifications(self):
        """Diff current data so changes from CLI and other clients also reach subscribers."""
        now = time.monotonic()
        check = set(self.dirty)
        self.dirty.clear()
        if now >= self.next_poll:
            self.next_poll = now + 2
            check.update(path for path, _ in self.subscriptions)
        for path in check:
            keys = [key for key in self.subscriptions if key[0] == path]
            if not keys:
                continue
            try:
                rows = records(TABLES[path])
                current = snapshot(rows)
            except (ValueError, KeyError, ObjectError, OSError, subprocess.SubprocessError):
                continue
            for key in keys:
                old = self.subscriptions[key]
                self.subscriptions[key] = current
                changed = [row.fields for row in rows if current[row.id] != old.get(row.id)]
                changed.extend(M2().add(U, STD_ID, ident).add(U, DEAD, 1) for ident in old.keys() - current.keys())
                batch = []
                size = 0
                for obj in changed:
                    n = len(obj.serialize()) + 2
                    if size + n > MAX_BODY and batch:
                        yield event(key, batch, len(rows))
                        batch, size = [], 0
                    batch.append(obj)
                    size += n
                if batch:
                    yield event(key, batch, len(rows))


def copy_fields(obj):
    clone = M2()
    clone.items = list(obj.items)
    return clone


def snapshot(rows):
    return {r.id: hashlib.blake2s(r.fields.serialize(), digest_size=16).digest() for r in rows}


def event(key, batch, count):
    path, target = key
    return (M2().add(UINTS, SYS_TO, list(target)).add(UINTS, SYS_FROM, list(path))
            .add(U, SYS_TYPE, 1).add(U, COUNT, count).add(ARRAY, OBJECTS, batch))


def validate_fields(req, allowed):
    # Reject unknown data especially on firewall rules. Dropping a match from a
    # request could turn a narrow exception into a rule matching all traffic.
    for _, key, _ in req.items:
        if key >= 0xFF0000 or key in (STD_ID, 0xFE000C, 0xFE0026):
            continue
        if key not in allowed:
            raise ObjectError(f"Unsupported write field {key:#x}", UNSUPPORTED)
    for key in (DYNAMIC, INVALID):
        if req.one(B, key, False):
            raise ObjectError("Cannot configure a dynamic or invalid record", DENIED)


def firewall_attrs(base, req):
    standard = {DISABLED, COMMENT, DYNAMIC, INVALID}
    opts = {}
    if req.has(DISABLED):
        opts["disabled"] = "yes" if req.one(B, DISABLED) else "no"
    if text(req, COMMENT):
        opts["comment"] = text(req, COMMENT)
    if base.endswith("address-list"):
        validate_fields(req, standard | {NAME, 3, 4})
        opts["list"] = text(req, NAME, "")
        opts["address"] = cidr(req, 3, 4)
        return opts
    allowed = standard | {0x27, 0x28, 0x1A1, 0x81, 0x194, 0xB, 0x190, 1, 0x191, 2,
                          0x1A2, 0x1A3, 0x32, 0x33, 0x34, 0x35, 0x1B3, 0x1B4, 0x59,
                          0x5A, 0x1B7, 0x1B8, 0x62, 0x63, 0x3EE, 0x3EF, 0x3E8, 0x3E9,
                          0x3EA, 0x3EB}
    validate_fields(req, allowed)
    opts["chain"] = text(req, 0x27, "")
    action = req.one(U, 0x28)
    if not opts["chain"] or action not in ACTIONS:
        raise ValueError("Specify a chain and a supported action")
    opts["action"] = ACTIONS[action]

    def enabled(flag, key):
        present = req.has(key)
        if req.one(B, flag, present) != present:
            raise ValueError("Incomplete optional firewall field")
        return present

    for idx, side in enumerate(("src", "dst")):
        if enabled(0x1A2 + idx, 0x32 + 2 * idx):
            opts[side + "-address"] = cidr(req, 0x32 + 2 * idx, 0x33 + 2 * idx)
        if enabled(0x1B3 + idx, 0x59 + idx):
            opts[side + "-address-list"] = text(req, 0x59 + idx)
        if enabled(0x190 + idx, 1 + idx):
            opts[("in-interface", "out-interface")[idx]] = interface_name(req.one(U, 1 + idx))
        if enabled(0x1B7 + idx, 0x62 + idx):
            ports = req.one(UINTS, 0x62 + idx)
            if not ports or len(ports) % 2 or len(ports) > 128:
                raise ValueError("Expected port range pairs")
            opts[side + "-port"] = ",".join(str(lo) if lo == hi else f"{lo}-{hi}"
                                             for lo, hi in zip(ports[::2], ports[1::2]))
    if enabled(0x194, 0xB):
        proto = req.one(U, 0xB)
        if proto not in PROTOCOLS:
            raise ValueError("Unsupported protocol")
        opts["protocol"] = PROTOCOLS[proto]
    if enabled(0x1A1, 0x81):
        value = req.one(U, 0x81)
        if not 0 < value < (1 << len(STATES)):
            raise ValueError("Unsupported connection state")
        opts["connection-state"] = ",".join(s for i, s in enumerate(STATES) if value & (1 << i))
    if enabled(0x3EE, 0x3E8):
        address = req.one(U, 0x3E8)
        if req.one(U, 0x3E9, address) != address:
            raise ValueError("Only one translation address is supported")
        opts["to-addresses"] = dotted(address)
    if enabled(0x3EF, 0x3EA):
        lo = req.one(U, 0x3EA)
        hi = req.one(U, 0x3EB, lo)
        opts["to-ports"] = str(lo) if lo == hi else f"{lo}-{hi}"
    return opts


def edit_interface(cmd, req, existing):
    if cmd == ADD:
        validate_fields(req, {NAME, DISABLED, 0x10006, 0x10001, 0x7D1, 0x7D2})
        name = text(req, 0x10006, text(req, NAME, ""))
        kind = {12: "bridge", 30: "vlan", 40: "bonding", 70: "wireguard"}.get(req.one(U, 0x10001))
        if not kind or not name:
            raise ValueError("Expected a supported virtual interface type and name")
        args = ["interface", "add", kind, "name=" + name,
                "disabled=" + ("yes" if req.one(B, DISABLED, False) else "no")]
        if kind == "vlan":
            args += ["link=" + interface_name(req.one(U, 0x7D2)), f"vlan-id={req.one(U, 0x7D1)}"]
        cli(*args)
        return socket.if_nametoindex(name)
    name = existing.data["name"]
    if name == "lo":
        raise ObjectError("The loopback interface is reserved", DENIED)
    if cmd == REMOVE:
        if name not in network_config()["links"]:
            raise ObjectError("Cannot remove a physical or unmanaged interface", DENIED)
        cli("interface", "remove", name)
    else:
        validate_fields(req, {NAME, DISABLED, 0x10006, 0x10064})
        if text(req, 0x10006, text(req, NAME, name)) != name:
            raise ObjectError("Interface renaming is not supported", UNSUPPORTED)
        opts = {"name": name}
        if req.has(0x10064):
            opts["mtu"] = str(req.one(U, 0x10064))
        if req.has(DISABLED):
            opts["disabled"] = "true" if req.one(B, DISABLED) else "false"
        change("interface", "set", opts)
    return existing.id


def ip_attrs(base, req, existing):
    if req.one(B, DISABLED, False):
        raise ObjectError("Cannot create a disabled IP object", UNSUPPORTED)
    if base == "ip/address":
        validate_fields(req, {1, 2, 3, 0xA, DISABLED, DYNAMIC, INVALID})
        old = existing.fields if existing else M2()
        values = M2()
        for key in (1, 3, 0xA):
            value = req.one(U, key, old.get(key))
            if value is not None:
                values.add(U, key, value)
        address = cidr(values, 1, 3)
        if req.has(2) and req.one(U, 2) not in (0, ipv4(ip.ip_interface(address).network.network_address)):
            raise ValueError("Custom network addresses are not supported")
        return {"interface": interface_name(values.get(0xA)), "address": address}
    validate_fields(req, {0x105, 0x10D, DISABLED, DYNAMIC, INVALID})
    result = {}
    for field, key in ((0x105, "dst-address"), (0x10D, "gateway")):
        value = req.one(MSG, field)
        if value is None and existing:
            value = existing.fields.get(field)
        if value is None:
            raise ValueError("A destination and gateway are required")
        validate_fields(value, {0xFEFF20, 0xFEFF25})
        address = value.one(U, 0xFEFF20)
        if address is None:
            raise ValueError("Expected an IPv4 address")
        address = dotted(address)
        if key == "dst-address":
            address = str(ip.IPv4Network(f"{address}/{value.one(U, 0xFEFF25, 32)}"))
        result[key] = address
    return result


def edit_ip(base, cmd, req, existing):
    if existing and existing.fields.get(DYNAMIC):
        raise ObjectError("Only managed addresses and static routes can be changed", DENIED)
    if cmd == REMOVE:
        change(base, "remove", {".id": existing.data[".id"]})
        return existing.id
    attrs = ip_attrs(base, req, existing)
    if base == "ip/route":
        # A prefix can be present in several tables at different metrics.
        # Identify existing routes by the saved ID and let the transaction
        # check kernel ownership and collisions while holding the network lock.
        if existing:
            change(base, "set", {".id": existing.data[".id"], **attrs})
            return existing.id
        created = change(base, "add", attrs)
        return number(created[".id"])

    def same(row):
        return all(row.data.get(k) == v for k, v in attrs.items())

    for row in records(base):
        if same(row) and (not existing or row.id != existing.id):
            raise ObjectError("Object already exists", DUPLICATE)
    if existing and base == "ip/address" and same(existing):
        return existing.id
    if existing and base == "ip/address":
        # Linux may delete secondary addresses when a primary is removed.
        # Replace the original first, then restore it on a failed replacement.
        old = {k: existing.data[k] for k in ("interface", "address")}
        change(base, "remove", old)
        try:
            change(base, "add", attrs)
        except Exception:
            change(base, "add", old)
            raise
    else:
        change(base, "add", attrs)
    for row in records(base):
        if same(row):
            return row.id
    raise ObjectError("Object not present after update")


def mutate(base, cmd, req):
    if base in links.PATHS.values():
        return links.mutate(base, cmd, req)
    if base in dhcp.PATHS.values():
        return dhcp.mutate(base, cmd, req)
    if base in net.PATHS.values():
        return net.mutate(base, cmd, req)
    ident = req.one(U, STD_ID)
    if base in ITEMS:
        if cmd not in (SET, ITEM_SET):
            raise ObjectError("Use the settings operation for this item", UNSUPPORTED)
        if base == "system/identity":
            validate_fields(req, {0xC, NAME})
            change(base, "set", {"name": text(req, 0xC, text(req, NAME, ""))})
            return None
        if base == "system/clock":
            validate_fields(req, {0x1A})
            change(base, "set", {"time-zone-name": text(req, 0x1A, "")})
            return None
        if base == "ip/dns":
            validate_fields(req, {0xA, 3})
            options = []
            if req.has(0xA):
                servers = req.one(ARRAY, 0xA)
                if not 1 <= len(servers) <= 16:
                    raise ValueError("Expected one to sixteen DNS servers")
                ips = []
                for server in servers:
                    validate_fields(server, {0xFEFF20, 0xFEFF25})
                    addr = server.one(U, 0xFEFF20)
                    if addr is None:
                        raise ValueError("Only IPv4 DNS entries are supported")
                    ips.append(dotted(addr))
                options.append("servers=" + ",".join(ips))
            if req.has(3):
                options.append("allow-remote-requests=" + ("yes" if req.one(B, 3) else "no"))
            if not options:
                raise ValueError("No DNS settings supplied")
            cli("ip", "dns", "set", *options)
            return None
        raise ObjectError("Read-only settings", DENIED)
    if base not in ("interface", "ip/address", "ip/route", "ip/firewall/filter",
                    "ip/firewall/nat", "ip/firewall/address-list"):
        raise ObjectError("Read-only table", DENIED)
    if cmd == ITEM_SET:
        raise ObjectError("Expected a map operation", UNSUPPORTED)
    if cmd == ADD and ident not in (None, 0, 0xFFFFFFFF):
        raise ValueError("A new object cannot specify an ID")
    existing = None if cmd == ADD else selected(records(base), ident)
    if cmd == REMOVE:
        validate_fields(req, set())
    if base == "interface":
        return edit_interface(cmd, req, existing)
    if base in ("ip/address", "ip/route"):
        return edit_ip(base, cmd, req, existing)
    if cmd == ADD:
        result = change(base, "add", firewall_attrs(base, req))
        return number(result[".id"])
    if cmd == REMOVE:
        change(base, "remove", {".id": existing.data[".id"]})
        return ident
    if cmd == SET:
        # Merge partial fields first, so an edit never silently drops a match.
        # Changing or clearing selectors needs a complete, validated rule.
        incoming = {k for _, k, _ in req.items}
        merged = copy_fields(req)
        for t, k, v in existing.fields.items:
            if k not in incoming and k not in (STD_ID, NEXT):
                merged.add(t, k, v)
        opts = firewall_attrs(base, merged)
        if req.has(COMMENT) and req.one(S, COMMENT) in (b"", ""):
            opts["comment"] = ""
        change(base, "set", {".id": existing.data[".id"], **opts})
        return ident
    raise ObjectError("Unsupported firewall operation", UNSUPPORTED)
