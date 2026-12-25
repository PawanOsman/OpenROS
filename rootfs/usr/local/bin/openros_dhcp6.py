# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Managed DHCPv6 address and prefix assignment using a private Kea instance.

An empty installation starts no listener. Entries are disabled on creation
unless explicitly enabled. No interfaces or routes are changed here.
A server whose interface cannot be used yet is left out until it can.
"""
from __future__ import annotations

from contextlib import contextmanager
import copy
import csv
import fcntl
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import time

from openros_network import atomic, command, name, number, yes
from openros_dhcp import elapsed, interval, label, members, names, shape

STATE = Path("/etc/openros/dhcp6.json")
RUN = Path("/run/openros-dhcp6")
KEA = "/usr/sbin/kea-dhcp6"
CONFIG = RUN / "managed.conf"
EVENT = RUN / "lease-event"
PID = RUN / "managed.kea-dhcp6.pid"
LEASES = RUN / "leases6.csv"
POOL, USED = "ipv6/pool", "ipv6/pool/used"
SERVER = "ipv6/dhcp-server"
BINDING, OPTION, SETS = SERVER + "/binding", SERVER + "/option", SERVER + "/option/sets"
SINGLE = set()
CLEARS = (BINDING,)
SCHEMAS = {
    POOL: ("add set remove", "*name prefix from-pool *#prefix-length !actual-prefix !note comment"),
    USED: ("", "!pool !prefix !owner !info"),
    SERVER: ("add set remove enable disable",
             "*name *interface prefix-pool address-pool lease-time dhcp-options address-lists ?rapid-commit #route-distance #preference "
             "insert-queue-before parent-queue ?allow-dual-stack-queue ~binding-script ?disabled comment !status !subnet"),
    BINDING: ("add set remove enable disable make-static",
              "*address *duid *server binding-type #iaid life-time dhcp-options address-lists rate-limit queue-type "
              "insert-queue-before parent-queue ?allow-dual-stack-queue ?disabled comment !active-server "
              "!expire-time !last-seen !status !dynamic !prefix-or-address-pool !client-address"),
    OPTION: ("add set remove", "*name *#code value !raw-value comment"),
    SETS: ("add set remove", "*name *options comment"),
}
HINTS = {
    POOL: "Choose a routed IPv6 prefix. Use prefix length 128 for addresses, or a shorter length for delegations. "
          "A pool with another pool to come from takes a free part of that one. Its own prefix then says which part, for example ::/60.",
    USED: "Live address and prefix leases and enabled static reservations, grouped by their assigned pool.",
    SERVER: "New servers start disabled. Assign a LAN IPv6 address before enabling. Configure router advertisements separately in ND.",
    BINDING: "Use a client DUID and a server name, or all. The server knows a client by its DUID, so a DUID has one fixed address "
             "and one fixed prefix, whatever its IAID.",
    OPTION: "Use 0x followed by hex bytes, or text in single quotes. A quoted number or address stands for its bytes, with an s in "
            "front of the quotes for its letters. DNS server option 23 also accepts IPv6 addresses, and option 24 accepts domain names.",
    SETS: "Enter comma-separated option names. Assign option sets and individual options through DHCP Options.",
}
# Kea must keep the options for transport, identities, relays, authentication, status and reconfiguration to itself.
RESERVED = {*range(1, 17), 18, 19, 20, 25, 26, 32, 36, 37, 38, 39, 43, 44, 45, 46, 67, 79}
LIMITS = {POOL: 256, SERVER: 64, OPTION: 256, SETS: 128, BINDING: 2048}


class Waits(ValueError):
    """Something outside an entry is missing, such as its interface. The entry is kept and starts when it is there."""


def octets(value):
    """The bytes of an option value: 0x with pairs of hex digits, or text in single quotes, one after another."""
    result, rest = b"", value
    while rest:
        found = re.match(r"0x((?:[0-9a-fA-F]{2})+)(?![0-9a-fA-F])|(s?)'([^']+)'", rest)
        if not found:
            raise ValueError("expected 0x with pairs of hex digits, or text in single quotes")
        rest, text = rest[found.end():], found[3]
        if found[1]:
            result += bytes.fromhex(found[1])
        elif not found[2] and re.fullmatch(r"[0-9]{1,18}", text):
            result += int(text).to_bytes(max(1, (int(text).bit_length() + 7) // 8), "big")
        else:
            try:
                result += text.encode() if found[2] else ip.ip_address(text).packed
            except ValueError:
                result += text.encode()
    return result


def _unicast(value):
    if "%" in value:
        raise ValueError("expected an unscoped IPv6 address")
    addr = ip.IPv6Address(value)
    if addr.is_unspecified or addr.is_link_local or addr.is_loopback or addr.is_multicast or addr.ipv4_mapped:
        raise ValueError("expected a unicast DHCPv6 address")
    return addr


def _prefix(value):
    if "%" in value or "/" not in value:
        raise ValueError("expected an IPv6 prefix")
    net = ip.IPv6Network(value)
    _unicast(str(net.network_address))
    if net.prefixlen < 8:
        raise ValueError("DHCPv6 prefix is too broad")
    return net


def _duid(value):
    value = value.removeprefix("0x")
    if not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){2,129}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{2}){3,130}", value):
        raise ValueError("expected a hexadecimal DUID")
    data = bytes.fromhex(value.replace(":", ""))
    if not any(data):
        raise ValueError("empty DHCPv6 DUID")
    return data.hex(":")


def hardware(duid):
    """The hardware address inside the DUID of a client, when it is of a kind that is made of one."""
    data = bytes.fromhex(duid.replace(":", ""))
    return data[-6:].hex(":").upper() if (data[:4], len(data)) in ((b"\0\1\0\1", 14), (b"\0\3\0\1", 10)) else ""


def _option(item):
    code = number(item["code"], 1, 65535)
    value = item.get("value", "")
    if not value or value.startswith(("0x", "'", "s'")):
        raw = octets(value)
    elif code == 23:
        raw = b"".join(_unicast(addr.strip()).packed for addr in value.split(","))
    elif code == 24:
        raw = bytearray()
        for domain in value.split(","):
            domain = domain.strip().removesuffix(".")
            if len(domain) > 253:
                raise ValueError("domain is too long")
            for part in domain.split("."):
                if not re.fullmatch("[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part):
                    raise ValueError("invalid DNS search domain")
                raw.append(len(part))
                raw.extend(part.encode("ascii"))
            raw.append(0)
    else:
        raise ValueError("expected 0x with hex bytes, or text in single quotes")
    if len(raw) > 1024 or code == 23 and len(raw) % 16:
        raise ValueError("invalid DHCPv6 option length")
    return {"code": code, "space": "dhcp6", "csv-format": False, "data": raw.hex()}


def _record(path, source):
    if not isinstance(source, dict) or not re.fullmatch(r"\*[1-9A-F][0-9A-F]{0,7}", str(source.get(".id", ""))):
        raise ValueError("invalid DHCPv6 object ID")
    fields = {field.lstrip("*#?~"): field for field in SCHEMAS[path][1].split() if not field.startswith("!")}
    if source.keys() - fields.keys() - {".id", *(("actual",) if path == POOL else ())}:
        raise ValueError("unsupported or read-only DHCPv6 field")
    row = {".id": source[".id"]}
    for key, spec in fields.items():
        value = source.get(key)
        if value is None or value == "":
            if "*" in spec:
                raise ValueError("missing DHCPv6 " + key)
            continue
        if "?" in spec:
            row[key] = value if type(value) is bool else yes(str(value).lower())
        elif "#" in spec:
            row[key] = number(value, *{"iaid": (0, 0xffffffff), "preference": (0, 255)}.get(key, (1, 65535)))
        elif "~" in spec:
            from openros_script_events import validate_lease_script
            row[key] = validate_lease_script(value)
        elif (isinstance(value, str) and value.isprintable()
              and len(value.encode()) <= (2050 if key == "value" else 512)):
            row[key] = value
        else:
            raise ValueError("invalid DHCPv6 " + key)
    if "name" in fields:
        label(row["name"])
        if row["name"] in ("all", "static-only", "none"):
            raise ValueError("reserved DHCPv6 name")
    if path == POOL and "from-pool" in row:
        if label(row["from-pool"]) == row["name"]:
            raise ValueError("pool must have different parent pool")
        if "prefix" in row:
            row["prefix"] = str(ip.IPv6Network(row["prefix"], strict=False))
        number(row["prefix-length"], 1, 128)
        if "actual" in source:
            row["actual"] = str(_prefix(source["actual"]))
    elif path == POOL:
        if "prefix" not in row:
            raise ValueError("prefix and/or parent pool name must be specified")
        net = _prefix(row["prefix"])
        row["prefix"] = str(net)
        number(row["prefix-length"], net.prefixlen, 128)
    elif path == SERVER:
        if name(row["interface"]) in ("lo", "all", "default"):
            raise ValueError("select a single LAN interface")
        row.setdefault("disabled", True)
        row.setdefault("rapid-commit", True)
        row.setdefault("prefix-pool", "static-only")
        row.setdefault("address-pool", "static-only")
        number(interval(row.setdefault("lease-time", "3d")), 60, 0x7fffffff)
        number(row.get("route-distance", 1), 1, 255)
        row.setdefault("preference", 255)
    elif path == BINDING:
        row.setdefault("disabled", False)
        row["duid"] = _duid(row["duid"])
        net = _prefix(row["address"]) if "/" in row["address"] else ip.IPv6Network(_unicast(row["address"]))
        kind = "prefix" if net.prefixlen < 128 else "address"
        if row.get("binding-type", kind).lower() != kind:
            raise ValueError("binding type must match the address or delegated prefix")
        row["binding-type"] = kind
        row["address"] = str(net) if kind == "prefix" else str(net.network_address)
        if "life-time" in row:
            number(interval(row["life-time"]), 60, 0x7fffffff)
        if "rate-limit" in row:
            shape(row["rate-limit"])
    elif path == OPTION:
        _option(row)
    for key in ("options", "dhcp-options"):
        if key in row:
            row[key] = ",".join(members(row[key], limit=32))
    if "address-lists" in row:
        row["address-lists"] = names(row["address-lists"])
    return row


def _options(tables, row):
    definitions = {o["name"]: o for o in tables.get(OPTION, [])}
    groups = {o["name"]: o for o in tables.get(SETS, [])}
    wanted = []
    for ref in members(row.get("dhcp-options", ""), limit=32):
        if ref in groups:
            wanted.extend(members(groups[ref]["options"], limit=32))
        else:
            wanted.append(ref)
    if "options" in row:
        wanted.extend(members(row["options"], limit=32))
    values = {}
    for key in wanted:
        if key not in definitions:
            raise ValueError("unknown or referenced DHCPv6 option: " + key)
        entry = _option(definitions[key])
        if entry["code"] in RESERVED:
            raise ValueError("the server sets this DHCPv6 option itself: " + key)
        if entry["code"] in values:
            raise ValueError("duplicate option code in DHCPv6 assignment")
        values[entry["code"]] = entry
    if sum(len(opt["data"]) // 2 + 4 for opt in values.values()) > 1024:
        raise ValueError("combined DHCPv6 options exceed 1024 bytes")
    return list(values.values())


def validate_settings(data):
    """Validate the complete persistent graph without accessing live interfaces."""
    if (not isinstance(data, dict) or data.keys() != {"next_id", "tables"}
            or type(data["next_id"]) is not int or not 1 <= data["next_id"] <= 0xfffffffe
            or not isinstance(data["tables"], dict) or data["tables"].keys() - LIMITS.keys()):
        raise ValueError("invalid DHCPv6 state")
    tables, seen = {}, set()
    for path, limit in LIMITS.items():
        values = data["tables"].get(path, [])
        if not isinstance(values, list) or len(values) > limit:
            raise ValueError("invalid DHCPv6 table size")
        rows = tables[path] = [_record(path, item) for item in values]
        for row in rows:
            rid = row[".id"]
            if rid in seen or int(rid[1:], 16) >= data["next_id"]:
                raise ValueError("invalid or duplicate DHCPv6 object ID")
            seen.add(rid)
    for rows, field in ((tables[POOL], "name"), (tables[SERVER], "name"), (tables[SERVER], "interface"),
                        (tables[OPTION] + tables[SETS], "name")):
        if len({r[field] for r in rows}) != len(rows):
            raise ValueError("duplicate DHCPv6 " + field)
    pools, blocks, shares = {row["name"]: row for row in tables[POOL]}, {}, []
    for row in tables[POOL]:
        if "from-pool" in row:
            if "actual" in row:
                blocks[row["name"]] = _prefix(row["actual"])
                shares.append((row["from-pool"], blocks[row["name"]]))
            continue
        net = _prefix(row["prefix"])
        if any(net.overlaps(old) for key, old in blocks.items() if "from-pool" not in pools[key]):
            raise ValueError("overlapping DHCPv6 pool prefixes")
        blocks[row["name"]] = net
    for group in tables[SETS]:
        _options(tables, group)
    servers, used = {}, set()
    for server in tables[SERVER]:
        servers[server["name"]] = server
        _options(tables, server)
        for key in ("address-pool", "prefix-pool"):
            ref = server[key]
            if ref == "static-only":
                continue
            if ref not in pools:
                continue  # such a server waits for its pool
            if ref in used:
                raise ValueError("a DHCPv6 pool may serve only one interface")
            used.add(ref)
            if (pools[ref]["prefix-length"] == 128) != (key == "address-pool"):
                raise ValueError("address pools require length 128, delegated prefixes require a shorter length")
    reserved, hosts, codes = [], set(), {}
    for binding in tables[BINDING]:
        server = servers.get(binding["server"])
        if not server and binding["server"] != "all":
            raise ValueError("unknown or referenced DHCPv6 server")
        kind = binding["binding-type"]
        key = (binding["server"], binding["duid"])
        if any(other[1:] == (binding["duid"], kind) and (other[0] == binding["server"] or "all" in (other[0], binding["server"])) for other in hosts):
            raise ValueError("one fixed address and one fixed prefix per DUID and server")
        hosts.add((*key, kind))
        opts = _options(tables, binding)
        if opts and key in codes and codes[key] != opts:
            raise ValueError("reservations for one DUID must share DHCP options")
        if opts:
            codes[key] = opts
        net = ip.IPv6Network(binding["address"])
        if any(net.overlaps(old) for old in reserved):
            raise ValueError("overlapping DHCPv6 reservations")
        reserved.append(net)
        for key, block in blocks.items():
            pool = pools[key]
            if any(parent == key and net.subnet_of(part) for parent, part in shares):
                continue  # this part belongs to another pool
            if net.overlaps(block) and (server and server[kind + "-pool"] != pool["name"]
                                        or net.prefixlen != pool["prefix-length"] or not net.subnet_of(block)):
                raise ValueError("reservation conflicts with a DHCPv6 pool")
    return {"next_id": data["next_id"], "tables": tables}


def _link(dev, required, block, ident):
    """The subnet a server answers for, and the addresses of the router on its interface. block: the pool of addresses."""
    if not (Path("/sys/class/net") / name(dev)).exists():
        raise Waits("The interface does not exist")
    devices = json.loads(command("ip", "-j", "-6", "address", "show", "dev", name(dev)))
    if len(devices) != 1 or devices[0].get("ifname") != dev:
        raise Waits("The interface has no IPv6 address yet")
    addresses = []
    for entry in devices[0].get("addr_info", []):
        if "local" not in entry or entry.get("tentative") or entry.get("dadfailed"):
            continue
        addresses.append(ip.IPv6Interface(f"{entry['local']}/{entry['prefixlen']}"))
    if not any(a.ip.is_link_local for a in addresses):
        raise Waits("The interface has no link-local address yet")
    choices = {a.network for a in addresses if not a.ip.is_link_local and not a.ip.is_loopback
               and all(prefix.subnet_of(a.network) for prefix in required)}
    if choices and (required or len(choices) == 1):
        chosen = max(choices, key=lambda net: net.prefixlen)
    elif not required:
        # Only prefixes or options are given out. Kea still wants a subnet with a prefix no other one has.
        chosen = ip.IPv6Network((int(ip.IPv6Address("100::")) | ident << 16, 112))
    elif block and all(net.subnet_of(block) for net in required):
        chosen = block
    else:
        raise Waits("No address of the interface is in the subnet of its bindings")
    return chosen, {a.ip for a in addresses}


def _ranges(block, exclude):
    """Keep interface addresses and subnet-router anycast out of IA_NA allocation."""
    start, end = int(block.network_address), int(block.broadcast_address)
    ranges = []
    for reserved in sorted({int(addr) for addr in exclude if addr in block} | {end + 1}):
        if start < reserved:
            ranges.append({"pool": f"{ip.IPv6Address(start)} - {ip.IPv6Address(reserved - 1)}"})
        start = reserved + 1
    if not ranges:
        raise ValueError("address pool contains no assignable IPv6 address")
    return ranges


def _every(tables):
    """The settings with the servers of the PPP sessions, which are not saved."""
    from openros_ppp_ipv6 import servers
    more = servers()
    return {**tables, SERVER: [*tables[SERVER], *more]} if more else tables


def _taken(tables, leases=True):
    """What the router itself and its clients have of each pool, by the name of the pool."""
    from openros_dhcp_edge import downstream
    from openros_ipv6_address import used
    rows = [(row["pool"], row["prefix"]) for row in [*used(), *downstream()]]
    if leases:
        rows += [(row["prefix-or-address-pool"], row["address"]) for row in _bindings(tables) if not row["disabled"]]
    taken = {}
    for pool, block in rows:
        taken.setdefault(pool, []).append(ip.IPv6Network(block))
    return taken


def _shares(tables, taken=None):
    """Give each pool that comes from another one its part of it. Return the network and the length of the parts of every
    pool that has one, by its name, and why the others have none."""
    from openros_dhcp_edge import delegated
    from openros_ipv6_address import free_block
    blocks = {**delegated(), **{row["name"]: (_prefix(row["prefix"]), row["prefix-length"]) for row in tables[POOL] if "from-pool" not in row}}
    waiting, why = [row for row in tables[POOL] if "from-pool" in row], {}
    if waiting and taken is None:
        taken = _taken(tables)

    def sized(row):
        """The network of the other pool, the length of the part, and the part that the settings name."""
        parent, length = blocks[row["from-pool"]]
        wanted = ip.IPv6Network(row["prefix"]) if "prefix" in row else None
        size = wanted.prefixlen if wanted else length
        return parent, size, wanted and ip.IPv6Network((int(parent.network_address) | int(wanted.network_address) & int(parent.hostmask), size), strict=False)

    def free(row, block):
        parent, size, wanted = sized(row)
        return (block.prefixlen == size and block.subnet_of(parent) and wanted in (None, block)
                and not any(block.overlaps(other) for other in taken.get(row["from-pool"], ())))

    while ready := [row for row in waiting if row["from-pool"] in blocks]:
        waiting = [row for row in waiting if row not in ready]
        # A part that is still good stays where it is.
        for row in sorted(ready, key=lambda row: not ("actual" in row and free(row, ip.IPv6Network(row["actual"])))):
            parent, size, wanted = sized(row)
            old, block = row.pop("actual", None), None
            if size < blocks[row["from-pool"]][1]:
                why[row[".id"]] = "preferred prefix length doesn't match parent prefix"
            elif row["prefix-length"] < size:
                why[row[".id"]] = "prefix length cannot be smaller than parent prefix"
            elif old and free(row, ip.IPv6Network(old)):
                block = ip.IPv6Network(old)
            elif wanted:
                block = wanted if free(row, wanted) else None
                if block is None:
                    why[row[".id"]] = "preferred subnet ID already taken"
            else:
                block = free_block(parent, size, taken.get(row["from-pool"], ()))
                if block is None:
                    why[row[".id"]] = "The other pool has no free part"
            if block:
                row["actual"] = str(block)
                blocks[row["name"]] = block, row["prefix-length"]
                taken.setdefault(row["from-pool"], []).append(block)
    for row in waiting:
        row.pop("actual", None)
    return blocks, why


def _parts(block, taken, length):
    """What a server can delegate of a pool: all but what the router itself uses."""
    left = [block]
    for used in taken:
        left = [piece for part in left for piece in (
            [part] if not part.overlaps(used) else [] if part.subnet_of(used) else part.address_exclude(used))]
    return sorted(part for part in left if part.prefixlen <= length)


def _configuration(tables):
    from openros_dhcp_edge import check_servers
    pools, _ = _shares(tables)
    tables = _every(tables)
    check_servers(6, [r["interface"] for r in tables[SERVER] if not r["disabled"]],
                  [row["name"] for row in tables[POOL]], [row["prefix"] for row in tables[POOL] if "from-pool" not in row])
    taken = _taken(tables, leases=False) if any(not r["disabled"] for r in tables[SERVER]) else {}
    for row in tables[POOL]:
        if "actual" in row:
            taken.setdefault(row["from-pool"], []).append(ip.IPv6Network(row["actual"]))
    devices, subnets, links, delegated, lives = [], [], {}, [], set()
    for server in tables[SERVER]:
        if server["disabled"]:
            continue
        dev = server["interface"]
        address = pools.get(server["address-pool"])
        pd = pools.get(server["prefix-pool"])
        fixed = [b for b in tables[BINDING] if b["server"] in (server["name"], "all") and not b["disabled"]]
        required = [ip.IPv6Network(b["address"]) for b in fixed if b["binding-type"] == "address" and b["server"] != "all"]
        if address:
            required.append(address[0])
        ident = int(server[".id"][1:], 16)
        try:
            if {server["address-pool"], server["prefix-pool"]} - pools.keys() - {"static-only"}:
                raise Waits("There is no such pool")
            if address and address[1] != 128 or pd and pd[1] == 128:
                raise Waits("The parts of the pool have the wrong length")
            link, local = _link(dev, required, address and address[0], ident)
        except Waits:
            continue
        if any(link.overlaps(other) for other in links.values()):
            raise ValueError("DHCPv6 interfaces must have distinct, non-overlapping subnets")
        links[server["name"]] = link
        devices.append(dev)
        lifetime = interval(server["lease-time"])
        # A new link can have the name of an old one. Its number then lets Kea open the new one.
        subnet = {"id": ident, "subnet": str(link), "interface": dev, **({"user-context": {"link": server["link"]}} if "link" in server else {}),
                  "rapid-commit": server["rapid-commit"], "valid-lifetime": lifetime,
                  "preferred-lifetime": lifetime * 3 // 4, "calculate-tee-times": True,
                  "option-data": [*_options(tables, server), {"code": 7, "space": "dhcp6", "csv-format": False, "always-send": True,
                                                              "data": f"{server['preference']:02x}"}]}
        if address:
            subnet["pools"] = _ranges(address[0], local | {link.network_address})
        if pd:
            parts = _parts(pd[0], taken.get(server["prefix-pool"], ()), pd[1])
            delegated.extend(parts)
            subnet["pd-pools"] = [{"prefix": str(part.network_address), "prefix-len": part.prefixlen, "delegated-len": pd[1]} for part in parts]
        reservations = {}
        for binding in fixed:
            if binding["server"] == "all" and binding["binding-type"] == "address" and ip.IPv6Address(binding["address"]) not in link:
                continue
            duid = binding["duid"]
            record = reservations.setdefault(duid, {"duid": duid})
            if binding["binding-type"] == "prefix":
                delegated.append(_prefix(binding["address"]))
                record["prefixes"] = [binding["address"]]
            else:
                if _unicast(binding["address"]) in local | {link.network_address}:
                    raise ValueError("DHCPv6 reservation uses a local or anycast address")
                record["ip-addresses"] = [binding["address"]]
            if binding.get("dhcp-options"):
                record["option-data"] = _options(tables, binding)
            if "life-time" in binding:
                lives.add(interval(binding["life-time"]))
                record["client-classes"] = [f"life-{interval(binding['life-time'])}"]
        if reservations:
            subnet["reservations"] = list(reservations.values())
        subnets.append(subnet)
    if not devices:
        return "", {}
    if any(delegation.overlaps(link) for delegation in delegated for link in links.values()):
        raise ValueError("a delegated prefix overlaps a DHCPv6 LAN")
    # Kea says who has which lease, for the routes of delegated prefixes.
    library = next(Path("/usr/lib").glob("*/kea/hooks/libdhcp_run_script.so"), None)
    config = {"Dhcp6": {
        **({"hooks-libraries": [{"library": str(library), "parameters": {"name": str(EVENT), "sync": False}}]} if library else {}),
        "interfaces-config": {"interfaces": devices, "service-sockets-require-all": True},
        "lease-database": {"type": "memfile", "persist": True, "name": str(LEASES), "lfc-interval": 1800},
        "host-reservation-identifiers": ["duid"], "reservations-in-subnet": True,
        # The router is the same server after a restart, and calls itself what its DHCPv6 clients do.
        "server-id": {"type": "LL", "htype": 1, "identifier": own_duid(devices[0])[8:], "persist": False},
        **({"client-classes": [{"name": f"life-{life}", "valid-lifetime": life, "preferred-lifetime": life * 3 // 4} for life in sorted(lives)]} if lives else {}),
        "subnet6": subnets,
    }}
    text = json.dumps(config, separators=(",", ":"))
    if len(text) > 4 << 20:
        raise ValueError("generated DHCPv6 configuration exceeds 4 MiB")
    return text, {server: str(net) for server, net in links.items()}


def own_duid(dev):
    """The hex digits of the router's DHCPv6 identity. It is made of the address of its first port, or of dev without one."""
    from openros_dhcp import mac
    from openros_dhcp6_client import _router_mac
    return "00030001" + mac(_router_mac(dev)).replace(":", "").lower()


def _env():
    return {"PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "KEA_PIDFILE_DIR": str(RUN), "KEA_LOCKFILE_DIR": str(RUN), "KEA_HOOK_SCRIPTS_PATH": str(RUN),
            # Kea 3 keeps leases in one folder only.
            "KEA_DHCP_DATA_DIR": str(RUN)}


def _owned(stop=False):
    """Refuse foreign PIDs. Signal by pidfd so process ID reuse is harmless."""
    try:
        pid = number(PID.read_text().strip(), 2, 1 << 24)
        handle = os.pidfd_open(pid)
    except (FileNotFoundError, ProcessLookupError):
        return False
    proc = Path("/proc") / str(pid)
    try:
        argv = (proc / "cmdline").read_bytes().split(b"\0")
        if Path(os.readlink(proc / "exe")).name != "kea-dhcp6" or argv[:3] != [
                os.fsencode(KEA), b"-c", os.fsencode(CONFIG)]:
            raise ValueError("refusing to manage an unrelated DHCPv6 process")
        if stop:
            signal.pidfd_send_signal(handle, signal.SIGTERM)
            import select
            if not select.select([handle], [], [], 5)[0]:
                raise ValueError("managed DHCPv6 server did not stop")
        return True
    except (FileNotFoundError, ProcessLookupError):
        return False
    finally:
        os.close(handle)


def _launch(content):
    if not content:
        CONFIG.unlink(missing_ok=True)
        return
    # Avoid opening even a wildcard multicast socket alongside an existing
    # server or relay. Service ownership is never inferred from the UDP port.
    for line in Path("/proc/net/udp6").read_text().splitlines()[1:]:
        fields = line.split()
        if len(fields) > 1 and fields[1].upper().endswith(":0223"):
            raise ValueError("another IPv6 service is using UDP port 547")
    atomic(CONFIG, content)
    PID.unlink(missing_ok=True)
    child = subprocess.Popen([KEA, "-c", str(CONFIG)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, env=_env(), close_fds=True, start_new_session=True)
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if child.poll() is not None:
                break
            if PID.is_file() and PID.read_text().strip() == str(child.pid) and _owned():
                # Kea writes the PID before opening all requested interfaces.
                sockets = set()
                for fd in (Path("/proc") / str(child.pid) / "fd").iterdir():
                    try:
                        link = os.readlink(fd)
                    except FileNotFoundError:
                        continue
                    if link.startswith("socket:["):
                        sockets.add(link[8:-1])
                for line in Path("/proc/net/udp6").read_text().splitlines()[1:]:
                    fields = line.split()
                    if len(fields) > 9 and fields[1].upper().endswith(":0223") and fields[9] in sockets:
                        return
            time.sleep(.05)
        raise ValueError("DHCPv6 failed to bind the requested interfaces")
    except Exception:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        raise


def _strays(tables):
    """What of the journal Kea would hold against the settings: the leases of servers that are gone, and ended ones of an
    address or prefix that a binding names."""
    servers, now = {str(int(row[".id"][1:], 16)) for row in _every(tables)[SERVER]}, int(time.time())
    fixed = {(row["address"].partition("/")[0], "2" if row["binding-type"] == "prefix" else "0") for row in tables[BINDING]}
    return {key for key, item in _journal().items() if item.get("subnet_id") not in servers
            or key in fixed and (item.get("state", "0") != "0" or not str(item.get("expire")).isdecimal() or int(item["expire"]) <= now)}


def _forget(strays):
    """Take leases out of the journal. Kea must not run."""
    for path in _files():
        if not path.is_file():
            continue
        head, *lines = path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True) or [""]
        names = head.strip().split(",")
        rows = [dict(zip(names, line.strip().split(","))) for line in lines]
        kept = [line for line, row in zip(lines, rows) if (row.get("address"), row.get("lease_type")) not in strays]
        if len(kept) != len(lines):
            atomic(path, head + "".join(kept))


def _activate(content, tables):
    """Let Kea run with these settings, or not at all without any."""
    old = CONFIG.read_text() if CONFIG.is_file() else ""
    active = _owned()
    strays = _strays(tables)
    if content == old and bool(content) == active and not strays:
        return
    if content:
        # Kea runs one program from one folder. This one passes the event on.
        atomic(EVENT, f'#!/bin/sh\nexec python3 -B {Path(__file__).with_name("openros_dhcp6_events.py")} "$@"\n')
        EVENT.chmod(0o700)
        pending = RUN / "pending.conf"
        try:
            atomic(pending, content)
            result = subprocess.run([KEA, "-t", str(pending)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=10, env=_env())
            if result.returncode:
                raise ValueError("Kea rejected the proposed DHCPv6 configuration")
        finally:
            pending.unlink(missing_ok=True)
    if active:
        _owned(stop=True)
    if strays:
        _forget(strays)
    try:
        _launch(content)
    except (ValueError, OSError, subprocess.SubprocessError):
        if active:
            _launch(old)
        elif old:
            atomic(CONFIG, old)
        else:
            CONFIG.unlink(missing_ok=True)
        raise


def _live(tables):
    return [row for row, _ in _held(tables)]


def _files():
    return Path(str(LEASES) + ".2"), Path(str(LEASES) + ".1"), LEASES


def _journal():
    """Read Kea's memfile journal in rollover order. A later row supersedes
    an earlier lease, including explicit release and expiration records.
    """
    journal = {}
    budget = 32 << 20
    for path in _files():
        try:
            size = path.stat().st_size
            budget -= size
            if budget < 0:
                raise ValueError("DHCPv6 lease journal exceeds the read limit")
            with path.open(encoding="utf-8", errors="replace", newline="") as stream:
                for entry in csv.DictReader(stream):
                    if not entry.get("address") or not entry.get("lease_type"):
                        continue
                    journal[(entry["address"], entry["lease_type"])] = entry
        except FileNotFoundError:
            continue
        except csv.Error:
            raise ValueError("invalid DHCPv6 lease journal") from None
    return journal


def _held(tables):
    """The leases that run, each with the seconds it has left."""
    subnets = {int(s[".id"][1:], 16): s for s in _every(tables)[SERVER]}
    now = int(time.time())
    active = []
    for item in _journal().values():
        if item.get("state", "0") != "0" or item.get("lease_type") not in ("0", "2"):
            continue
        try:
            expire = number(item["expire"], 0, 0x7fffffffffffffff)
            life = number(item["valid_lifetime"], 1, 0xffffffff)
            if expire <= now:
                continue
            server = subnets[int(item["subnet_id"])]
            address = str(_unicast(item["address"]))
            duid = _duid(item["duid"])
            iaid = number(item["iaid"], 0, 0xffffffff)
            kind = "prefix" if item["lease_type"] == "2" else "address"
            if kind == "prefix":
                address = str(_prefix(address + "/" + item["prefix_len"]))
        except (KeyError, ValueError, TypeError, AttributeError):
            continue
        key = "/".join((server[".id"], kind, address, duid, str(iaid)))
        active.append(({".id": "*D" + hashlib.sha256(key.encode()).hexdigest()[:7].upper(),
                       "server": server["name"], "active-server": server["name"], "address": address,
                       "binding-type": kind, "duid": duid, "iaid": iaid, "dynamic": True,
                       "status": "bound", "disabled": False, "life-time": elapsed(life),
                       "expire-time": elapsed(expire - now), "last-seen": elapsed(now - (expire - life)),
                       "prefix-or-address-pool": server[kind + "-pool"]}, expire - now))
    return active


def _bindings(tables):
    from openros_dhcp6_events import clients
    leases, known = _live(tables), clients()
    for lease in leases:
        peer = known.get(str(ip.IPv6Network(lease["address"])))
        if peer:
            lease["client-address"] = peer["client"]
    static = {}
    servers = {s["name"]: s for s in _every(tables)[SERVER]}
    for row in tables[BINDING]:
        server = servers.get(row["server"], {})
        static[(row["server"], row["duid"], row["address"])] = {
            "life-time": server.get("lease-time", "3d"), **row, "dynamic": False, "status": "waiting",
            "prefix-or-address-pool": server.get(row["binding-type"] + "-pool", "")}
    dynamic = []
    for lease in leases:
        key = lease["server"], lease["duid"], lease["address"]
        if key not in static and ("all", *key[1:]) in static:
            key = "all", *key[1:]
        if key in static:
            item = static[key]
            item.update({k: v for k, v in lease.items() if k not in (".id", "disabled", "dynamic", "server", "life-time")})
        else:
            dynamic.append(lease)
    return [*static.values(), *dynamic]


def _rows(tables, path):
    if path == POOL:
        why = _shares(tables)[1]
        rows = []
        for row in tables[POOL]:
            block = row.pop("actual", "") if "from-pool" in row else row["prefix"]
            rows.append({**row, "actual-prefix": block, **({"note": why[row[".id"]]} if row[".id"] in why else {})})
        return rows
    if path == USED:
        pools = _shares(tables)[0]
        rows = [{".id": row[".id"], "pool": row["from-pool"], "prefix": row["actual"], "owner": "Subpool", "info": row["name"]}
                for row in tables[POOL] if "actual" in row]
        for r in _bindings(tables):
            pool = r["prefix-or-address-pool"]
            network = ip.IPv6Network(r["address"])
            if r["disabled"] or pool not in pools or not network.subnet_of(pools[pool][0]):
                continue
            rows.append({".id": r[".id"], "pool": pool, "prefix": str(network), "owner": r["server"],
                         "info": "dynamic lease" if r["dynamic"] else "static reservation"})
        return rows
    if path == SERVER:
        live, tables = {}, _every(tables)
        if tables[SERVER] and _owned() and CONFIG.exists():
            live = {s["id"]: s["subnet"] for s in json.loads(CONFIG.read_text())["Dhcp6"]["subnet6"]}
        rows = []
        for row in tables[SERVER]:
            net = live.get(int(row[".id"][1:], 16), "")
            status = "disabled" if row["disabled"] else "running" if net else "stopped"
            rows.append({**{key: value for key, value in row.items() if key != "link"}, "subnet": net, "status": status})
        return rows
    if path == BINDING:
        return _bindings(tables)
    if path == OPTION:
        return [{**row, "raw-value": _option(row)["data"]} for row in tables[OPTION]]
    return tables[path]


def _load():
    data = json.loads(STATE.read_text()) if STATE.is_file() else {"next_id": 1, "tables": {}}
    return validate_settings(data)


@contextmanager
def _lock():
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (RUN / "settings.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def scripts():
    """The scripts of the servers that run, by the name of the server."""
    return {row["name"]: row["binding-script"] for row in _load()["tables"][SERVER]
            if row.get("binding-script") and not row["disabled"]} if STATE.is_file() else {}


def bound(names):
    """What the clients of these servers have, by server, DUID, kind and address: the end of the lease and the address that the
    client asked from."""
    from openros_dhcp6_events import clients
    now, askers = time.time(), clients()
    return {(row["server"], row["duid"], row["binding-type"], row["address"]): (
                now + left, askers.get(str(ip.IPv6Network(row["address"])), {}).get("client", ""))
            for row, left in _held(_load()["tables"]) if row["server"] in names}


def follow_name(fields, old, new):
    """A queue or a queue type has a new name."""
    if not STATE.is_file():
        return
    with _lock():
        data = _load()
        rows = [(row, key) for path in (SERVER, BINDING) for row in data["tables"][path] for key in fields if row.get(key) == old]
        for row, key in rows:
            row[key] = new
        if rows:
            atomic(STATE, json.dumps(data, separators=(",", ":")) + "\n")
    if rows:
        from openros_dhcp6_events import limit
        limit()


def settle():
    """Bring the routes of delegated prefixes, the address lists and the queues of the clients in line with the leases."""
    from openros_dhcp6_events import CLIENTS, lend, limit, settle as routes
    if CLIENTS.is_file():
        with _lock():
            routes(_load()["tables"])
    lend()
    limit()


def leased():
    """The part of the pools that clients of the server have or keep."""
    with _lock():
        return _rows(_load()["tables"], USED)


def read(path):
    if path not in SCHEMAS:
        raise ValueError("unknown DHCPv6 menu")
    if path == USED:
        from openros_ipv6_address import used
        return leased() + used()
    with _lock():
        return _rows(_load()["tables"], path)


def _select(rows, attrs):
    refs = [str(attrs.pop(k)) for k in ("numbers", ".id", "id") if k in attrs]
    if len(refs) != 1:
        raise ValueError("expected one DHCPv6 ID")
    matches = [row for row in rows if refs[0].upper() == row[".id"] or refs[0] == row.get("name")]
    if not matches and refs[0].isdecimal() and int(refs[0]) < len(rows):
        return rows[int(refs[0])]
    if len(matches) != 1:
        raise ValueError("unknown or ambiguous DHCPv6 ID")
    return matches[0]


def _rename(tables, path, old, new):
    if path == POOL:
        fields = ((SERVER, "address-pool"), (SERVER, "prefix-pool"))
    elif path == SERVER:
        fields = ((BINDING, "server"),)
    elif path in (OPTION, SETS):
        fields = [(SERVER, "dhcp-options"), (BINDING, "dhcp-options")]
        if path == OPTION:
            fields.append((SETS, "options"))
    else:
        return
    for menu, key in fields:
        for item in tables[menu]:
            if key in item:
                item[key] = ",".join(new if ref == old else ref for ref in item[key].split(","))


def change(path, verb, attrs):
    result = _change(path, verb, attrs)
    if path in (SERVER, BINDING):
        settle()
    if path == POOL:
        # The router's own addresses can come from this pool.
        from openros_ipv6_address import refresh
        refresh()
    return result


def _change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split() or not isinstance(attrs, dict):
        raise ValueError("unsupported DHCPv6 operation")
    if "actual" in attrs:
        raise ValueError("unsupported or read-only DHCPv6 field")
    attrs = attrs.copy()
    with _lock():
        data = _load()
        tables = data["tables"]
        rows = tables[path]
        if verb != "add":
            current = _select(_bindings(tables) if path == BINDING else rows, attrs)
            if current.get("dynamic"):
                if verb != "make-static" or attrs.keys() - {"comment", "dhcp-options"}:
                    raise ValueError("use make-static to reserve this dynamic binding")
                attrs.update({k: current[k] for k in ("server", "address", "duid", "binding-type", "iaid")})
                verb = "add"
            elif verb == "make-static":
                raise ValueError("this binding is already static")
            else:
                row = next(r for r in rows if r[".id"] == current[".id"])
                if verb != "set" and attrs:
                    raise ValueError("unexpected DHCPv6 fields")
                if verb == "remove":
                    if path == POOL and any(row["name"] in (server["address-pool"], server["prefix-pool"]) for server in tables[SERVER]):
                        raise ValueError("a DHCPv6 server uses this pool")
                    rows.remove(row)
                elif verb == "set":
                    if not attrs:
                        raise ValueError("missing DHCPv6 changes")
                    if "name" in attrs and "name" in row:
                        _rename(tables, path, row["name"], label(attrs["name"]))
                    row.update(attrs)
                else:
                    row["disabled"] = verb == "disable"
        if verb == "add":
            if attrs.keys() & {"numbers", ".id", "id"}:
                raise ValueError("cannot assign a DHCPv6 ID")
            row = {".id": f"*{data['next_id']:X}", **attrs}
            data["next_id"] += 1
            rows.append(row)
        data = validate_settings(data)
        tables = data["tables"]
        if path == BINDING and verb not in ("remove", "disable"):
            fixed = next(r for r in tables[BINDING] if r[".id"] == row[".id"])
            if not fixed["disabled"]:
                network = ip.IPv6Network(fixed["address"])
                for active in _live(tables):
                    if (network.overlaps(ip.IPv6Network(active["address"]))
                            and (active["duid"], active["address"], fixed["server"] in (active["server"], "all")) !=
                            (fixed["duid"], fixed["address"], True)):
                        raise ValueError("reservation conflicts with an active DHCPv6 lease")
        config, _ = _configuration(tables)
        encoded = json.dumps(data, separators=(",", ":"))
        if len(encoded) > 2 << 20:
            raise ValueError("DHCPv6 settings exceed 2 MiB")
        _activate(config, tables)
        try:
            atomic(STATE, encoded + "\n")
        except OSError:
            before = _load()["tables"]
            _activate(_configuration(before)[0], before)
            raise
        if verb == "remove":
            return {".id": row[".id"], "removed": True}
        return next(r for r in tables[path] if r[".id"] == row[".id"])


def wake():
    """Follow interfaces and addresses that came or went. A server runs as soon as its interface can be used."""
    if STATE.is_file():
        with _lock():
            data = _load()
            tables, before = data["tables"], json.dumps(data)
            _shares(tables)
            if json.dumps(data) != before:
                atomic(STATE, json.dumps(data, separators=(",", ":")) + "\n")
            _wake(tables)
    elif CONFIG.exists() or _every({SERVER: []})[SERVER]:
        with _lock():
            _wake(_load()["tables"])


def _wake(tables):
    # The last session of a PPP user can have been the last one with a server.
    if any(not row["disabled"] for row in _every(tables)[SERVER]) or CONFIG.exists():
        _activate(_configuration(tables)[0], tables)


boot = wake
