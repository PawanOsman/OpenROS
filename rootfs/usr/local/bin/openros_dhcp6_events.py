# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What the DHCPv6 server tells about its leases. A delegated prefix needs a route to the client that has it.

Kea calls this for every lease it gives out or ends. The variables come from the network, so each is checked."""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import ipaddress as ip
import json
import os
import subprocess
import sys

import openros_dhcp6 as server
from openros_network import atomic, command, name, number

CLIENTS = server.RUN / "clients.json"
METHOD = "dhcp"


@contextmanager
def _known():
    """The clients by the address or prefix they have. What is different afterwards is saved."""
    with (server.RUN / "clients.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            rows = json.loads(CLIENTS.read_text())
        except (OSError, ValueError):
            rows = {}
        before = json.dumps(rows)
        yield rows
        if json.dumps(rows) != before:
            atomic(CLIENTS, json.dumps(rows))


def clients():
    try:
        return json.loads(CLIENTS.read_text())
    except (OSError, ValueError):
        return {}


def _route(verb, block, row):
    if row["route"]:
        command("ip", "-6", "route", verb, block, "via", row["client"], "dev", row["interface"],
                "metric", str(row["distance"]), "proto", METHOD)


def _drop(rows, block):
    row = rows.pop(block, None)
    if row:
        try:
            _route("del", block, row)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass  # the interface went away and took the route with it


def _block(prefix, env):
    """One lease of a call: a prefix, or one address."""
    size = number(env[prefix + "PREFIX_LEN"], 1, 128) if env[prefix + "TYPE"] == "IA_PD" else 128
    return str(ip.IPv6Network(f"{ip.IPv6Address(env[prefix + 'ADDRESS'])}/{size}")), env[prefix + "TYPE"] == "IA_PD"


def committed(env):
    distances = {int(row[".id"][1:], 16): row.get("route-distance", 1) for row in server._load()["tables"][server.SERVER]}
    peer, dev = ip.IPv6Address(env["QUERY6_REMOTE_ADDR"]), name(env["QUERY6_IFACE_NAME"])
    with _known() as rows:
        for index in range(number(env.get("DELETED_LEASES6_SIZE") or 0, 0, 64)):
            _drop(rows, _block(f"DELETED_LEASES6_AT{index}_", env)[0])
        for index in range(number(env.get("LEASES6_SIZE") or 0, 0, 64)):
            start = f"LEASES6_AT{index}_"
            block, delegated = _block(start, env)
            if env.get(start + "VALID_LIFETIME") == "0":
                _drop(rows, block)
                continue
            row = {"client": str(peer), "interface": dev, "route": delegated and not peer.is_loopback,
                   "distance": distances.get(number(env[start + "SUBNET_ID"], 1, 0xFFFFFFFE), 1)}
            if rows.get(block) != row:
                _drop(rows, block)
                rows[block] = row
            _route("replace", block, row)


def ended(env):
    with _known() as rows:
        _drop(rows, _block("LEASE6_", env)[0])


def settle(tables):
    """Keep the routes of living leases, in the way the server has them now, and take the others away."""
    if not CLIENTS.is_file():
        return
    leases = {str(ip.IPv6Network(row["address"])): row for row in server._live(tables)}
    servers = {row["name"]: row for row in server._every(tables)[server.SERVER]}
    with _known() as rows:
        for block, row in list(rows.items()):
            owner = servers.get(leases[block]["server"]) if block in leases else None
            if owner is None or owner["disabled"] or owner["interface"] != row["interface"]:
                _drop(rows, block)
            elif row["distance"] != owner.get("route-distance", 1):
                _drop(rows, block)
                rows[block] = {**row, "distance": owner.get("route-distance", 1)}
        found = {(item["dst"], item.get("dev")) for item in json.loads(command("ip", "-6", "-j", "route", "show", "proto", METHOD))}
        for block, row in rows.items():
            if row["route"] and (block, row["interface"]) not in found:
                try:
                    _route("replace", block, row)
                except (OSError, ValueError, subprocess.SubprocessError):
                    pass  # the interface is down


def _lists():
    """The end of the lease by address list and network. The server and the binding of a client name the lists."""
    import openros_firewall as firewall
    tables, found = server._load()["tables"], {}
    if not any("address-lists" in row for path in (server.SERVER, server.BINDING) for row in tables[path]):
        return found
    owners = {row["name"]: row for row in tables[server.SERVER] if not row["disabled"]}
    for lease, left in server._held(tables):
        if lease["server"] not in owners:
            continue
        own = [row for row in tables[server.BINDING] if not row["disabled"] and row["server"] in (lease["server"], "all")
               and (row["duid"], row["binding-type"]) == (lease["duid"], lease["binding-type"])]
        for row in (owners[lease["server"]], *own):
            for label in filter(None, row.get("address-lists", "").split(",")):
                found[label, lease["address"]] = firewall.boot_time() + left
    return found


def lend():
    from openros_ipv6 import lend as keep
    keep("DHCPv6 lease", _lists)


def _queues():
    """A queue for every lease whose binding has a rate limit. With the same client over IPv4 it can be one for both."""
    from openros_dhcp import shape
    tables, found = server._load()["tables"], []
    limited = [row for row in tables[server.BINDING] if row.get("rate-limit") and not row["disabled"]]
    owners = {row["name"]: row for row in tables[server.SERVER] if not row["disabled"]}
    for lease in server._live(tables) if limited else ():
        owner = owners.get(lease["server"])
        row = next((row for row in limited if row["server"] in (lease["server"], "all")
                    and (row["duid"], row["binding-type"]) == (lease["duid"], lease["binding-type"])), None)
        if owner is None or row is None:
            continue
        hardware, kind = server.hardware(lease["duid"]), row.get("queue-type")
        both = bool(hardware) and row.get("allow-dual-stack-queue", owner.get("allow-dual-stack-queue", True))
        parent = row.get("parent-queue") or owner.get("parent-queue")
        found.append({"name": ("dhcp-ds<" if both else "dhcp<") + (hardware or lease["address"]) + ">",
                      "target": str(ip.IPv6Network(lease["address"])), **shape(row["rate-limit"]),
                      "parent": "" if parent == "none" else parent,
                      "before": row.get("insert-queue-before") or owner.get("insert-queue-before"),
                      **({"queue": f"{kind}/{kind}"} if kind else {}), **({"shared": "ds " + hardware} if both else {})})
    return found


def limit():
    """Limit the clients that are bound now. One look at a time, so that a late one does not bring back an old queue."""
    if not server.STATE.is_file():
        return
    import openros_qos as qos
    with (server.RUN / "queues.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        rows = _queues()
        if rows or qos._made()["owners"].get("dhcp6"):
            qos.dynamic("dhcp6", rows)


if __name__ == "__main__":
    try:
        os.environ["PATH"] = "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"  # Kea passes on the variables of the lease only
        what = sys.argv[1] if len(sys.argv) > 1 else ""
        if os.geteuid() == 0 and what in ("leases6_committed", "lease6_release", "lease6_expire", "lease6_decline"):
            (committed if what == "leases6_committed" else ended)(os.environ)
            lend()
            limit()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print("DHCPv6 lease event:", exc, file=sys.stderr)
        sys.exit(1)
