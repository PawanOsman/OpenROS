# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The IPv6 prefixes of PPP sessions.

A link gets a prefix that router advertisements carry to the user: a fixed one from the PPP secret, or a free part of the pool
of the profile. With a pool for DHCPv6 the link has a server that delegates parts of that pool. Nothing here outlives a restart."""
from __future__ import annotations

import ipaddress as ip
import json
from pathlib import Path
import zlib

STATE = Path("/run/openros-ppp-prefixes.json")
SYS = Path("/sys/class/net")
LEASE = "3d"
REMEMBERED = 4096


def _load():
    try:
        return json.loads(STATE.read_text())
    except (OSError, ValueError):
        return {"links": [], "servers": [], "former": {}}


def _there(rows):
    return [row for row in rows if (SYS / row["interface"]).exists()]


def _link(dev):
    """The number of a link. The next session can have the same name."""
    try:
        return int((SYS / dev / "ifindex").read_text())
    except OSError:
        return 0


def _number(*words):
    return f"*{0x90000000 | zlib.crc32('/'.join(words).encode()) & 0x0FFFFFFF:X}"


def announced():
    """The prefixes that router advertisements carry, each with its interface."""
    return [(row["interface"], ip.IPv6Network(row["prefix"])) for row in _there(_load()["links"])]


def used():
    """What the sessions take from the pools, as rows of the used prefixes."""
    return [{".id": _number(row["pool"], row["prefix"]), "pool": row["pool"], "prefix": row["prefix"], "owner": "PPP", "info": row["user"]}
            for row in _load()["links"] if row["pool"]]


def servers():
    """The DHCPv6 servers of the sessions, as the DHCPv6 service keeps its own."""
    return [{".id": _number(row["user"], row["interface"]), "name": f"<{row['user']}>", "interface": row["interface"],
             "link": row["link"],
             "prefix-pool": row["pool"], "address-pool": "static-only", "lease-time": row["lease-time"], "rapid-commit": True,
             "preference": 255, "disabled": False, "dynamic": True} for row in _there(_load()["servers"])]


def _listening(dev):
    """pppd names the other end with the link-local address of a link, and Kea would then listen on that one. A plain address
    of the same value serves both."""
    from openros_network import command
    for link in json.loads(command("ip", "-6", "-j", "address", "show", "dev", dev, "scope", "link")):
        for item in link.get("addr_info", []):
            if item.get("address") and item.get("local"):
                command("ip", "-6", "-batch", "-", stdin=f"address del {item['local']} peer {item['address']}/128 dev {dev}\n"
                                                         f"address add {item['local']}/64 dev {dev} nodad\n")


def _choose(wanted, before, blocks, taken):
    """A prefix for each link that wants one from a pool. A link keeps the one it has."""
    from openros_ipv6_address import free_block
    links, former = [], dict(before["former"])
    kept = {(row["interface"], row["user"]): row for row in before["links"]}
    for item in wanted:
        old = kept.get((item["interface"], item["user"]))
        if item.get("prefix"):
            links.append({key: item[key] for key in ("interface", "user", "prefix")} | {"pool": ""})
            continue
        block, length = blocks.get(item["pool"], (None, 0))
        if block is None:
            continue
        busy = taken.setdefault(item["pool"], [])
        choices = [old["prefix"]] if old and old["pool"] == item["pool"] else []
        if item.get("reuse"):
            choices += former.get(f"{item['user']} {item['pool']}", [])
        free = next((part for part in map(ip.IPv6Network, choices) if part.prefixlen == length and part.subnet_of(block)
                     and not any(part.overlaps(other) for other in busy)), None) or free_block(block, length, busy)
        if free is None:
            continue
        busy.append(free)
        links.append({"interface": item["interface"], "user": item["user"], "prefix": str(free), "pool": item["pool"]})
        if item.get("reuse"):
            name = f"{item['user']} {item['pool']}"
            former.pop(name, None)
            former[name] = [str(free)]
    return links, dict(list(former.items())[-REMEMBERED:])


def apply(prefixes, delegations):
    """Give the sessions these prefixes and servers, and no others. Returns the prefix of each interface.

    prefixes: {"interface", "user", and "prefix" or "pool", "reuse"}. delegations: {"interface", "user", "pool", "lease-time"}."""
    import openros_dhcp6 as dhcp6
    from openros_network import atomic
    if not prefixes and not delegations and not STATE.exists():
        return {}
    with dhcp6._lock():
        before = _load()
        blocks, taken = {}, {}
        if any(item.get("pool") for item in prefixes):
            tables = dhcp6._load()["tables"]
            blocks = dhcp6._shares(tables)[0]
            taken = dhcp6._taken(tables)
            mine = {(row["pool"], row["prefix"]) for row in before["links"]}
            taken = {pool: [block for block in found if (pool, str(block)) not in mine] for pool, found in taken.items()}
        links, former = _choose(prefixes, before, blocks, taken)
        links, delegations = ([{**row, "link": _link(row["interface"])} for row in rows] for rows in (links, delegations))
        after = {"links": links, "servers": delegations, "former": former}
        changed = after != before
        if changed:
            atomic(STATE, json.dumps(after))
    if changed and any(after[key] != before[key] for key in ("links", "servers")):
        for row in _there(delegations):
            _listening(row["interface"])
        from openros_ipv6_address import follow, refresh
        refresh()
        follow()
    return {row["interface"]: row["prefix"] for row in links}
