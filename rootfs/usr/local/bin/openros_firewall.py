#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""OpenROS filter and IPv4 NAT rules. Only the two named tables are managed.

The IPv4 mangle and raw rules are kept with the IPv6 firewall, but written here: a list that one table fills can
be matched by another only when both are in the same nftables table."""
from __future__ import annotations

from contextlib import contextmanager
import copy
import fcntl
from functools import lru_cache
from importlib import import_module
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time
import zlib

import openros_firewall_native as native
import openros_firewall_ports as ports
import openros_firewall_rules as rules
import openros_firewall_sniff as sniff


STATE = Path("/etc/openros/firewall.json")
FILTER = ("input", "forward", "output")
NAT = {"srcnat": ("postrouting", 100), "dstnat": ("prerouting", -100)}
# NAT chains that share their name with a filter chain, or are not built in, are marked with a "table" of their own.
KINDS = {"filter": rules.fields(4, "filter"), "nat": rules.fields(4, "nat")}
FIELDS = tuple(dict.fromkeys((*KINDS["filter"], *KINDS["nat"])))
TABLES = ("inet openros", "ip openros_nat")
MANGLE, RAW = "ip/firewall/mangle", "ip/firewall/raw"
# Entries that end by themselves, and the routes that marked packets take. Both are gone after a reboot.
TIMED = Path("/run/openros-address-list-timed.json")
# How long an entry without an end stays, in seconds. It goes with a restart, as what is in /run does.
ENDLESS = 10 ** 10
ROUTES = Path("/run/openros-firewall-routes.json")
GROUPS = Path("/run/openros-firewall-groups.json")
LIST_FIELDS = ("list", "address", "comment", "disabled")
# The addresses last found for the DNS names in the address lists. Gone after a reboot, looked up again.
NAMES = Path("/run/openros-address-list-names.json")
HOST = re.compile(r"(?=.{1,253}$)[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63})*\.?")
# The members that rules put in an address list.
FILLED = re.compile(r"(?:addr|v6)_[0-9a-f]+_d")
LOOKUP = ("import json, socket, sys\n"
          "family = socket.AF_INET if sys.argv[2] == '4' else socket.AF_INET6\n"
          "print(json.dumps(sorted({item[4][0] for item in socket.getaddrinfo(sys.argv[1], None, family)})))")


def _set_name(name):
    return rules.set_name(name)


def kind(rule):
    return "nat" if rule.get("table") == "nat" or rule.get("chain") in NAT else "filter"


def _validate_fields(row, allowed):
    unknown = row.keys() - set(allowed) - {".id"}
    if unknown:
        raise ValueError("unknown firewall option: " + ", ".join(sorted(unknown)))
    if type(row.get("disabled", False)) is not bool:
        raise ValueError("invalid saved firewall disabled flag")
    if any(not isinstance(v, str) or not v for k, v in row.items() if k not in rules.FLAGS):
        raise ValueError("expected nonempty firewall parameter values")
    comment = row.get("comment", "")
    if not comment.isprintable() or len(comment.encode()) > 255:
        raise ValueError("invalid firewall comment")


# Every change looks at the whole list again, and a list may have thousands of entries. So what an address means is kept.
@lru_cache(65536)
def _meaning(value):
    try:
        return (ipaddress.IPv4Network(value),)
    except ValueError:
        pass
    first, dash, last = value.partition("-")
    if dash:
        try:
            ends = sorted((ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)))
            return tuple(ipaddress.summarize_address_range(*ends))
        except ValueError:
            pass
    if not HOST.fullmatch(value):
        raise ValueError("expected an IPv4 address, network, range or DNS name")
    return value.lower().rstrip(".")


network = lru_cache(65536)(ipaddress.ip_network)
_listed = lru_cache(1024)(_set_name)


def _entry(row):
    """What an entry stands for: its networks, or the DNS name whose addresses it takes."""
    _validate_fields(row, LIST_FIELDS)
    _listed(row.get("list", ""))
    return _meaning(row.get("address", ""))


def _validate_entry(row, entries):
    entry = _entry(row)
    for other in entries:
        if other["list"] == row["list"] and other[".id"] != row.get(".id") and _entry(other) == entry:
            raise ValueError("address already in list")


def _names(state=None):
    """The DNS names of the enabled entries, or without a state what was last found for each name."""
    if state is not None:
        return sorted({entry for row in state["address-list"] if not row.get("disabled")
                       for entry in [_meaning(row["address"])] if isinstance(entry, str)})
    try:
        found = json.loads(NAMES.read_text())
        return {name: [str(ipaddress.IPv4Address(item)) for item in items] for name, items in found.items()}
    except (OSError, ValueError, AttributeError, TypeError):
        return {}


def _static(name, family=4):
    """The addresses the router's own DNS table gives a name."""
    try:
        from openros_network import load
        rows = list(load().get("dns-static", {}).values())
    except (OSError, ValueError, ImportError):
        return []
    return sorted({row["address"] for row in rows
                   if row.get("name") == name and row.get("type") == ("A" if family == 4 else "AAAA") and not row.get("disabled")})


def _lookup(name, family=4):
    found = _static(name, family)
    if found:
        return found
    # A lookup has no time limit of its own, so it runs apart and is given up on after a few seconds.
    try:
        answer = subprocess.run([sys.executable, "-I", "-c", LOOKUP, name, str(family)], capture_output=True, text=True,
                                timeout=5, stdin=subprocess.DEVNULL)
        kind_of = ipaddress.IPv4Address if family == 4 else ipaddress.IPv6Address
        return [str(kind_of(item)) for item in json.loads(answer.stdout)][:64]
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        return []


def _look_up_later():
    # A lookup may take seconds, so it runs after the command that added the name.
    try:
        subprocess.Popen([sys.executable, "-B", __file__, "names"], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError:
        pass


def refresh_names():
    """What the scheduler does every half minute: follow the DNS names of the address lists, and the interfaces."""
    import openros_flow as flow
    import openros_ipv6 as other
    import openros_ipv6_address as address
    import openros_mpls as mpls
    import openros_qos as qos
    try:
        return _refresh_names()
    finally:
        try:
            other.refresh_names()
        finally:
            try:
                qos.refresh()
            finally:
                try:
                    address.refresh()
                finally:
                    try:
                        flow.refresh()
                    finally:
                        mpls.refresh()


def _refresh_names():
    """Look up the DNS names in the address lists. Fill the sets again when an answer changed."""
    if not STATE.exists():
        return refresh_interfaces()
    refresh_interfaces()
    wanted = _names(_load())
    known = _names()
    if not wanted and not known:
        return False
    found = {name: _lookup(name) for name in wanted[:64]}
    if found == known:
        return False
    with STATE.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = _load()
        _write(NAMES, {name: found[name] for name in _names(state) if name in found})
        with applying():
            _apply(state)
    return True


def _ports(value, *, multiple=True):
    """Parse numeric ports, ranges and (for matches only) comma-separated lists."""
    if not multiple and "," in value:
        raise ValueError(f"invalid port or range: {value!r}")
    found = rules.port_set(rules.ports(value))
    if any(first < 1 for first, _ in rules.ports(value)):
        raise ValueError(f"invalid port or range: {value!r}")
    return found[0] if len(found) == 1 else "{ " + ", ".join(found) + " }"


def _expression(rule):
    """Validate both CLI and restored rules before generating any nft syntax."""
    part = kind(rule)
    _validate_fields({key: value for key, value in rule.items() if key != "idle"}, (*KINDS[part], "table"))
    _validate_fields(rule.get("idle", {}), rules.SPARE)
    return "".join(rules.compile_rule(rule, part, rules.Plan(wide=part == "filter", tables=_routing(rule)))[:1])


def _routing(rule):
    """The routing tables a rule may name. Read only for a rule that names one."""
    return rules.routing_tables() if rule.get("routing-mark") or rule.get("new-routing-mark") else {}


def _nft(*args, data=None):
    cp = subprocess.run(["nft", *args], input=data, capture_output=True, text=True)
    if cp.returncode:
        raise ValueError(cp.stderr.strip() or f"nft exited with status {cp.returncode}")
    return cp.stdout


@contextmanager
def applying():
    """One writer at a time for the IPv4 tables, whose rules come from two files. Hold it until the file is saved."""
    with STATE.with_suffix(".apply").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _others():
    """The saved mangle and raw rules."""
    import openros_ipv6 as other
    try:
        saved = other.saved()
    except (OSError, ValueError, KeyError, TypeError) as exc:
        # The filter must be loaded whatever the other file holds. Its own replay reports what is wrong with it.
        print("OpenROS left out the mangle and raw rules:", str(exc)[:120], file=sys.stderr)
        saved = {}
    return {part: saved.get(path, []) for part, path in (("mangle", MANGLE), ("raw", RAW))}


def _listing(table, only=None, brief=False):
    """What the kernel holds of one of our tables. Nothing when there is no such table. only: one of its sets.
    brief: without the members of its sets."""
    cp = subprocess.run(["nft", "-j", *["-t"] * brief, "list", "set" if only else "table", *table.split(), *[only] * bool(only)],
                        capture_output=True, text=True)
    try:
        return json.loads(cp.stdout)["nftables"] if not cp.returncode else []
    except (ValueError, KeyError, TypeError):
        return []


def live(items):
    """Packets and bytes of each rule by its tag, and the entries that rules put in each list."""
    stats, entries = {}, {}
    for item in items:
        if "rule" in item:
            for part in item["rule"].get("expr", ()):
                if isinstance(part.get("counter"), dict):
                    have = stats.get(item["rule"].get("comment"), (0, 0))
                    stats[item["rule"].get("comment")] = (have[0] + part["counter"]["packets"],
                                                          have[1] + part["counter"]["bytes"])
        elif "set" in item and FILLED.fullmatch(item["set"]["name"]):
            name = bytes.fromhex(item["set"]["name"].split("_")[1]).decode()
            found = entries.setdefault(name, {})
            for entry in item["set"].get("elem", ()):
                value = entry["elem"] if isinstance(entry, dict) and "elem" in entry else {"val": entry}
                found[str(value["val"])] = (value.get("timeout"), value.get("expires"))
    return stats, entries


def _live():
    return live([item for table in TABLES for item in contents(table)])


def contents(table):
    """The same as _listing(), without the members of the sets that only saved entries fill. Those may be many."""
    items = _listing(table, brief=True)
    for item in items:
        name = item.get("set", {}).get("name", "")
        if FILLED.fullmatch(name):
            item["set"]["elem"] = next((found["set"].get("elem", ()) for found in _listing(table, name) if "set" in found), ())
    return items


def entry_id(name, address):
    """The number of an entry the router keeps itself. Saved entries never get one this high."""
    return f"*{0x80000000 | zlib.crc32(f'{name} {address}'.encode()) & 0x7FFFFFFF:X}"


def passing(family, entries):
    """Rows for the entries that rules added and for those a user gave a time to live."""
    now, rows = boot_time(), []

    def row(name, address, left, age=None, **more):
        found = {".id": entry_id(name, address), "list": name, "address": address, "dynamic": True, **more}
        if left:
            found["timeout"] = rules.duration(math.ceil(left))
        if age is not None:
            found["creation-time"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - age))
        rows.append(found)
    for item in _timed():
        if item["family"] == family:
            row(item["list"], item["address"], ends(item["until"] - now), now - item["since"],
                **{name: item[key] for name, key in ((".id", "id"), ("comment", "comment")) if item.get(key)})
    for name, found in entries.items():
        for address, (timeout, expires) in found.items():
            # The kernel leaves out the part of a second that is still to come.
            row(name, address, min(expires + 1, timeout) if timeout and expires is not None else expires,
                timeout - expires if timeout and expires else None)
    return rows


def ends(left):
    """The seconds an entry has left, or None when it has no end."""
    return left if left < ENDLESS / 2 else None


def lasts(family, name, address, timeout, comment="", ident=None):
    """An entry that is not saved, as it is kept. It ends by itself after the timeout, or never when that is empty.
    ident: its number among the saved ones."""
    rules.set_name(name)
    if not comment.isprintable() or len(comment.encode()) > 255:
        raise ValueError("invalid firewall comment")
    try:
        net = str(ipaddress.IPv4Network(address) if family == 4 else ipaddress.IPv6Network(address))
    except ValueError:
        raise ValueError("an entry that is not saved holds one address or network") from None
    address = net.removesuffix("/32" if family == 4 else "/128")
    timeout = rules.seconds(timeout) if timeout else ENDLESS
    if timeout != ENDLESS and not 1 <= timeout <= 21474836:
        raise ValueError("expected a timeout from one second to 35 weeks")
    now = boot_time()
    return {"family": family, "list": name, "address": address, "since": now, "until": now + timeout, "comment": comment,
            **({"id": ident} if ident else {})}


def forget(family, ident, entries):
    """Remove one of those entries. True when the tables have to be written again."""
    saved = _timed()
    left = [row for row in saved if row["family"] != family or (row.get("id") or entry_id(row["list"], row["address"])) != ident]
    if len(left) < len(saved):
        _write(TIMED, left)
        return True
    for name, found in entries.items():
        for address in found:
            if entry_id(name, address) == ident:
                table, prefix = (TABLES[0], "addr_") if family == 4 else ("ip6 openros_ipv6", "v6_")
                for target in (table, *(TABLES[1:] if family == 4 else ())):
                    cp = subprocess.run(["nft", "delete", "element", *target.split(), rules.set_name(name, prefix) + "_d",
                                         "{", str(ipaddress.ip_address(address)), "}"], capture_output=True)
                    if not cp.returncode:
                        return False
    raise ValueError("no such address list entry")


def boot_time():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def _timed():
    """The entries a user gave a time to live: rows with the moment they end, in seconds since the router started."""
    try:
        found = json.loads(TIMED.read_text())
        return [row for row in found if row["until"] > boot_time() and row["family"] in (4, 6)
                and network(row["address"]) and _listed(row["list"])]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def elements(fixed, timed):
    """The members of a set of ranges. An entry that ends takes only the room no lasting entry has."""
    fixed = list(ipaddress.collapse_addresses(fixed))
    result = [str(net) for net in fixed]
    taken = list(fixed)
    for net, left in sorted(timed, key=lambda item: -item[1]):
        rest = [net]
        for other in taken:
            rest = [piece for part in rest for piece in (
                [] if part.subnet_of(other) else part.address_exclude(other) if other.subnet_of(part) else [part])]
        taken += rest
        result += [f"{piece} timeout {max(1, int(left))}s" if ends(left) else str(piece) for piece in rest]
    return result


def write_table(table, plan, groups, timed, entries, found):
    """The sets and helper chains the compiled rules of one table use."""
    family = "ipv4_addr" if plan.family == 4 else "ipv6_addr"
    lines = []
    for name in sorted(plan.lists | set(groups)):
        target = f"{table} {rules.set_name(name, plan.prefix)}"
        ending = [(network(row["address"]), row["until"] - boot_time()) for row in timed if row["list"] == name]
        lines.append(f"add set {target} {{ type {family}; flags interval{',timeout' if ending else ''}; }}")
        values = elements(groups.get(name, []), ending)
        if values:
            lines.append(f"add element {target} {{ {', '.join(values)} }}")
        if name in plan.filled:
            lines.append(f"add set {target}_d {{ type {family}; size 65535; flags dynamic,timeout; }}")
            kept = [address + (f" timeout {timeout}s expires {max(1, expires)}s" if timeout and expires else "")
                    for address, (timeout, expires) in entries.get(name, {}).items()]
            if kept:
                lines.append(f"add element {target}_d {{ {', '.join(kept)} }}")
    if plan.guests:
        # openros_hotspot fills these two again when a guest comes or goes.
        now = guests()
        lines += [f"add set {table} hs_auth {{ type ipv4_addr; flags timeout; }}", f"add set {table} hs_device {{ type ifname; }}"]
        lines += [f"add element {table} hs_auth {{ {address} timeout {left}s }}" for address, left in now["auth"]]
        lines += [f'add element {table} hs_device {{ "{name}" }}' for name in now["devices"]]
    for name in sorted(name for name in plan.groups if not name.startswith("ports:")):
        target = f"{table} {rules.group_name(name)}"
        lines.append(f"add set {target} {{ type ifname; }}")
        if found.get(name):
            lines.append(f"add element {target} {{ " + ", ".join(f'"{dev}"' for dev in sorted(found[name])) + " }")
    lines += [f"add set {table} {name} {text}" for name, text in plan.sets.items()]
    lines += [f"add limit {table} {name} {{ {text}; }}" for name, text in plan.limits.items()]
    lines += [f"add chain {table} {name}" for name in plan.chains]
    lines += [f"add rule {table} {name} {text}" for name, texts in plan.chains.items() for text in texts]
    if rules.LATE in plan.blanks:
        lines += [f"add chain {table} {rules.LATE} {{ type filter hook postrouting priority 130; }}",
                  *(f"add rule {table} {rules.LATE} {text}" for text in ("ip frag-off & 0x8000 == 0 accept", "ip frag-off set ip frag-off & 0x7fff"))]
    return lines


def guests():
    """The guests of the hotspot that have signed in, its interfaces and the ports of its sign-in page."""
    found = {"auth": [], "devices": [], "ports": [64872]}
    try:
        import openros_hotspot as hotspot
        now = hotspot.guests()
        found["auth"] = [(str(ipaddress.IPv4Address(address)), max(1, int(left))) for address, left in now["auth"]]
        found["devices"] = sorted({rules.interface(name) for name in now["devices"]})
        found["ports"] = [int(port) for port in now.get("ports", ())] or found["ports"]
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as failure:
        # The rules must be loaded whatever state the hotspot is in. Nobody counts as signed in then.
        print("OpenROS firewall without the guests of the hotspot:", str(failure)[:120], file=sys.stderr)
    return found


def portal():
    return guests()["ports"][0]


def complete(family, tables, load):
    """Give the kernel the rules of one address family. tables: {table: its plan}. load() is one transaction of the nft
    command, and the rules that command cannot write follow at once."""
    plans = list(tables.values())
    whole = rules.Plan(family)
    for plan in plans:
        whole.ports |= plan.ports
        whole.priority |= plan.priority
        whole.copies |= plan.copies
    ports.follow(family, whole)
    load()
    native.load([body for table, plan in tables.items() for body in native.rules(table, plan)])
    sniff.follow(family, whole.copies)


def own_chains(part, rows):
    """The chains a user made: those that hold rules and those that a rule jumps to."""
    names = {row["chain"] for row in rows} | {row["jump-target"] for row in rows if row.get("action") == "jump"}
    return sorted(names - rules.HOOKS[part].keys())


def dynamic(part):
    """The rules of a table that belong to other settings: the jumps to the filters of the signed-in hotspot guests and of the
    PPP users, and what IPsec needs. The saved rules load without them too."""
    found = []
    for table, first, module, rows in (("filter", "F", "openros_hotspot", "filter_rules"), ("filter", "E", "openros_ppp_follow", "filter_rules"),
                                       ("nat", "D", "openros_ipsec", "firewall_rules"), ("raw", "C", "openros_ipsec", "firewall_rules")):
        if table != part:
            continue
        try:
            source = getattr(import_module(module), rows)
            found += [{".id": f"*{first}{n:07X}", **row} for n, row in enumerate(source() if rows == "filter_rules" else source(table))]
        except Exception as failure:  # The firewall must come up whatever state these services are in.
            print("OpenROS firewall:", module, str(failure)[:120], file=sys.stderr)
    return found


# Where the reference counts what takes its fast track.
FAST = {"filter": ("forward",), "mangle": ("prerouting", "forward", "postrouting"), "raw": ("prerouting",)}


def shown_first(part):
    """Rows that stand above the saved rules and that nobody changes: the rules of the hotspot, which has a table of its own, and
    the counters of the fast track, while a rule asks for one."""
    rows = []
    if part in ("filter", "nat"):
        try:
            rows += import_module("openros_hotspot").firewall_rows(part)
        except Exception as failure:  # The list of the rules does not depend on the hotspot.
            print("OpenROS firewall: openros_hotspot", str(failure)[:120], file=sys.stderr)
    if part in FAST and any(row.get("action") == "fasttrack-connection" and not row.get("disabled")
                            for row in (*_load()["rules"], *_others()["mangle"])):
        rows += [{".id": f"*A{n:07X}", "chain": chain, "action": "passthrough", "packets": 0, "bytes": 0,
                  "comment": "counts the fast track, which Linux does not have"} for n, chain in enumerate(FAST[part], 1)]
    return [{**row, "disabled": False, "dynamic": True, "invalid": False} for row in rows]


def place(rows, destination):
    """The place among the saved rules in front of the one with this number. A rule that stands above them all is before the first."""
    at = next((n for n, row in enumerate(rows) if row[".id"] == destination), None)
    return at if at is not None else 0 if re.match(r"\*[ABD][0-9A-F]{7}$", str(destination)) else len(rows)


def _apply(state, other=None):
    # A table flush leaves named sets intact. Recreate only our tables in
    # one transaction so deletions/replay cannot leave stale set members.
    parts = {"filter": [], "nat": [], **(_others() if other is None else other)}
    for rule in state["rules"]:
        parts[kind(rule)].append(rule)
    parts = {part: [row for row in rows if not row.get("disabled")] for part, rows in parts.items()}
    parts["filter"] = parts["filter"] + dynamic("filter")
    # A tunnel chooses its traffic before the rule that hides a network behind the address of the router.
    parts["nat"] = dynamic("nat") + parts["nat"]
    if "raw" in parts:
        parts["raw"] = parts["raw"] + dynamic("raw")
    every = [rule for rows in parts.values() for rule in rows]
    groups, known, timed = {}, _names(), [row for row in _timed() if row["family"] == 4]
    for row in state["address-list"]:
        entry = _entry(row)
        members = groups.setdefault(row["list"], [])
        if not row.get("disabled"):
            # A name stands for the addresses last found for it. One not looked up yet adds none.
            members.extend(map(ipaddress.IPv4Network, known.get(entry, [])) if isinstance(entry, str) else entry)
    for row in timed:
        groups.setdefault(row["list"], [])
    filled = rules.filled_by(every)
    used = {rule[key].removeprefix("!") for rule in parts["nat"] for key in ("src-address-list", "dst-address-list", "address-list")
            if key in rule}
    # NAT has a table of its own. A list that rules fill is seen in one table only, so NAT rules that use such a list
    # move to where the others are.
    joined = bool(used & filled)
    tables = _routing_for(every)
    plan = rules.Plan(wide=True, filled=filled, tables=tables)
    apart = plan if joined else rules.Plan(filled=filled & used, tables=tables)
    plan.real = apart.real = True
    from openros_conntrack import mode
    stats, entries, tracking = *_live(), mode()
    written, chains = [], {table: [] for table in TABLES}
    for part, rows in parts.items():
        target = apart if part == "nat" else plan
        table = TABLES[1] if part == "nat" and not joined else TABLES[0]
        plain = part == "filter" or table == TABLES[1]
        if part == "nat" and joined:
            chains[table].append("ipsec")
        for chain, (hook_kind, hook, priority) in rules.HOOKS[part].items():
            # The chains of the filter and of NAT are always there, the others only while they hold rules.
            if (chain in (*FILTER, *NAT) and part in ("filter", "nat") and (part == "filter" or chain in NAT)
                    or any(row["chain"] == chain for row in rows)):
                chains[table].append(f"{rules.chain_name(part, chain, plain)} {{ type {hook_kind} hook {hook} "
                                     f"priority {priority}; policy accept; }}")
        chains[table] += [rules.chain_name(part, chain) for chain in own_chains(part, rows)]
        for row in rows:
            tag = ("r" if part in ("filter", "nat") else "m") + row[".id"][1:]
            for text in rules.compile_rule(row, part, target, tag=tag, stats=stats.get(tag, (0, 0))):
                written.append(f"add rule {table} {rules.chain_name(part, row['chain'], plain)} {text}")
    members = rules.members(plan.groups | apart.groups)
    lines = []
    for table, target in zip(TABLES, (plan, apart)):
        lines.extend([f"destroy table {table}", f"add table {table}"])
        lines += [f"add chain {table} {chain}" for chain in chains[table] if chain != "ipsec"]
        if table == TABLES[0] or not joined:
            lines += write_table(table, target, groups, timed, entries, members)
    if joined:
        lines += [f"add chain ip openros_nat {chain} {{ type nat hook {hook} priority {priority}; policy accept; }}"
                  for chain, (hook, priority) in NAT.items()]
    if tracking == "no":
        for hook in ("prerouting", "output"):
            lines += [f"add chain inet openros track_{hook} {{ type filter hook {hook} priority -310; policy accept; }}",
                      f"add rule inet openros track_{hook} notrack"]
    elif tracking == "yes" or every:
        lines += followed(TABLES[0] if tracking == "yes" else TABLES[1])
    lines.append("add rule ip openros_nat srcnat ipsec out reqid 805306368-1073741823 return")
    if joined:
        lines.append("add rule inet openros nat_srcnat ipsec out reqid 805306368-1073741823 return")
    _routes(4, plan)
    written = "\n".join(lines + written) + "\n"
    plans = {TABLES[0]: plan} if joined else {TABLES[0]: plan, TABLES[1]: apart}
    complete(4, plans, lambda: _nft("-f", "-", data=written))
    _remember(4, plans, members, every)


def followed(table):
    """The kernel tracks connections as soon as one rule looks at them. No packet goes through this chain."""
    return [f"add chain {table} track_connections", f"add rule {table} track_connections ct state new"]


def _routing_for(rows):
    return rules.routing_tables() if any(row.get("routing-mark") or row.get("new-routing-mark") for row in rows) else {}


def _read(path):
    try:
        found = json.loads(path.read_text())
        return found if isinstance(found, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(path, value):
    staged = path.with_suffix(".tmp")
    staged.write_text(json.dumps(value))
    staged.replace(path)


def _routes(family, plan):
    """Policy rules that send marked packets to their table. Marks up to 64 stand for a gateway, the others for a table."""
    key, saved = str(family), _read(ROUTES)
    wanted = {str(number): str(table) for number, table in sorted(plan.routes.items())} | {
        str(number): gateway for gateway, number in plan.gateways.items()}
    before = saved.get(key, {})
    if wanted == before and not plan.gateways:
        return
    ip = ["ip", f"-{family}"]
    for number, value in before.items():
        gateway = int(number) <= 64
        if number not in wanted or not gateway and wanted[number] != value:
            subprocess.run([*ip, "rule", "del", "pref", str(400 + int(number))], capture_output=True)
        if gateway and number not in wanted:
            subprocess.run([*ip, "route", "flush", "table", str(7000 + int(number))], capture_output=True)
    for number, value in wanted.items():
        gateway = int(number) <= 64
        table = str(7000 + int(number)) if gateway else value
        if number not in before or not gateway and before[number] != value:
            cp = subprocess.run([*ip, "rule", "add", "pref", str(400 + int(number)), "fwmark",
                                 f"{int(number) << 24:#x}/{rules.ROUTING_MARK:#x}", "lookup", table],
                                capture_output=True, text=True)
            if cp.returncode and "exists" not in cp.stderr:
                raise ValueError("could not add the policy rule of a routing mark")
        if gateway:
            # The gateway may not be reachable yet. The packets then follow the main table, as they would without a mark.
            subprocess.run([*ip, "route", "replace", "default", "via", value, "table", table], capture_output=True)
    _write(ROUTES, {**saved, key: wanted})


def _remember(family, plans, members, every):
    """What to compare with later: groups of interfaces and the offset of the local time. plans: {table: its plan}."""
    groups, gateways = set().union(*(plan.groups for plan in plans.values())), any(plan.gateways for plan in plans.values())
    if groups or rules.timed(every) or GROUPS.exists():
        _note(family, {"groups": {name: sorted(members.get(name, ())) for name in sorted(groups)},
                       "tables": {table: sorted(plan.groups) for table, plan in plans.items()},
                       "offset": rules.utc_offset() if rules.timed(every) else None, "gateways": gateways})


def _note(family, kept):
    """Save what is remembered for one address family. The rules of the other are written under another lock."""
    with GROUPS.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        _write(GROUPS, {**_read(GROUPS), str(family): kept})


def _fill(family):
    """Put other interfaces into the sets of the groups, and leave the rules as they are. A session that comes up then costs
    no more with a thousand rules than with one. False when the rules have to be written again."""
    import openros_ipv6
    with applying() if family == "4" else openros_ipv6._lock():
        kept = _read(GROUPS).get(family, {})
        found = {name: sorted(value) for name, value in rules.members(kept.get("groups", {})).items()}
        changed = {name for name, value in found.items() if value != kept["groups"][name]}
        if any(name.startswith("ports:") for name in changed) or "tables" not in kept:
            return False
        lines = []
        for table, names in kept["tables"].items():
            for name in changed & set(names):
                target = f"{table} {rules.group_name(name)}"
                lines.append("flush set " + target)
                if found[name]:
                    lines.append(f"add element {target} {{ " + ", ".join(f'"{dev}"' for dev in found[name]) + " }")
        try:
            if lines:
                _nft("-f", "-", data="\n".join(lines) + "\n")
        except ValueError:
            return False
        _note(family, {**kept, "groups": found})
    return True


def refresh_interfaces():
    """Follow interfaces that came or went, changed interface lists and a changed time zone. True when something moved."""
    import openros_ipv6
    import openros_policy
    openros_ipv6.refresh_bridges()
    openros_policy.refresh()
    ports.refresh()
    if sniff.needed():
        sniff.start()
    saved, moved = _read(GROUPS), False
    for family, kept in saved.items():
        found = rules.members(kept["groups"])
        if not kept.get("gateways") and kept["offset"] in (None, rules.utc_offset()):
            if {name: sorted(value) for name, value in found.items()} == kept["groups"]:
                continue
            if _fill(family):
                moved = True
                continue
        if family == "4":
            reload()
        else:
            openros_ipv6.refresh()
        moved = True
    return moved


def follow(path, old="", new=""):
    """Bring the rules in line with a changed interface list or routing table. They follow one that gets another name."""
    import openros_ipv6 as other
    keys = rules.REFERS[path]

    def renamed(rows):
        found = [(part, key) for row in rows for part in (row, row.get("idle", {})) for key in keys
                 if str(part.get(key, "")).removeprefix("!") == old]
        for part, key in found:
            part[key] = part[key].removesuffix(old) + new
        return bool(found)
    if old != new:
        with STATE.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            before = _load()
            state = copy.deepcopy(before)
            if renamed(state["rules"]):
                _commit(state, before)
        other.follow(renamed, old, new)
    if path == "interface/list":
        refresh_interfaces()
    elif any(key in row for rows in ({"": _load()["rules"]} | other.saved()).values() for row in rows for key in keys):
        reload()
        other.refresh()


def names_list(name):
    """The rules that name an interface list, in the words of the console. A list they name cannot be removed."""
    keys = rules.REFERS["interface/list"]
    found = [f"/ip firewall {kind(row)}" for row in _load()["rules"] if name in {row.get(k, "").removeprefix("!") for k in keys}]
    import openros_ipv6 as other
    return found + ["/" + path.replace("/", " ") for path, rows in other.saved().items() for row in rows
                    if name in {str(row.get(k, "")).removeprefix("!") for k in keys}]


def reset(tags):
    """Set the packet and byte counters of the rules with the given tags to zero."""
    for table in (*TABLES, "ip6 openros_ipv6"):
        chains = {}
        for item in _listing(table, brief=True):
            if "rule" in item and item["rule"].get("comment"):
                chains.setdefault(item["rule"]["chain"], []).append(item["rule"])
        for chain, found in chains.items():
            chosen = [rule for rule in found if rule["comment"] in tags]
            if chosen == found:
                _nft("reset", "rules", "chain", *table.split(), chain)
            else:
                # nft carries out only the last reset of a batch.
                for rule in chosen:
                    _nft("reset", "rule", *table.split(), chain, "handle", str(int(rule["handle"])))


# The text of the file whose contents were found in order. A list of thousands is read again with every change.
_sound = None


# The rules of this thread's together(), while it runs.
_open = threading.local()


@contextmanager
def _locked():
    """The lock of the saved rules. A change inside together() has it already."""
    if getattr(_open, "state", None) is not None:
        yield
        return
    with STATE.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


@contextmanager
def together():
    """Around several changes of rules. The kernel gets them with one load when the block ends, and refuses all of them or none.
    What was changed before an error in the block stays changed."""
    if getattr(_open, "state", None) is not None:
        yield
        return
    from openros_safemode import consistent
    with consistent(), _locked():
        before = _open.state = _load()
        try:
            yield
        finally:
            state, _open.state = _open.state, None
            if state != before:
                _commit(state, before)


def _load():
    global _sound
    if getattr(_open, "state", None) is not None:
        return _open.state
    if not STATE.exists():
        return {"next_id": 1, "rules": [], "address-list": []}
    text = STATE.read_text()
    state = json.loads(text)
    if text == _sound:
        return state
    if (not isinstance(state, dict) or not isinstance(state.get("rules"), list)
            or not isinstance(state.setdefault("address-list", []), list)
            or type(state.get("next_id")) is not int or state["next_id"] < 1):
        raise ValueError("invalid firewall state")
    seen = set()
    for rule in state["rules"] + state["address-list"]:
        if not isinstance(rule, dict) or not isinstance(rule.get(".id"), str):
            raise ValueError("invalid saved firewall rule")
        rid = rule[".id"]
        if not re.fullmatch(r"\*[1-9A-F][0-9A-F]*", rid) or rid in seen or int(rid[1:], 16) >= state["next_id"]:
            raise ValueError("invalid saved firewall ID")
        seen.add(rid)
    for rule in state["rules"]:
        _expression(rule)
    for row in state["address-list"]:
        _entry(row)
    # Whether a rule that names a routing table is in order depends on more than this file.
    _sound = None if any(rule.get("routing-mark") or rule.get("new-routing-mark") for rule in state["rules"]) else text
    return state


def _commit(state, before, joined=None):
    """Save a new state and bring the kernel in line with it. joined: puts new entries of the lists into the tables that
    are there, and tells whether that was enough. It comes with entries that were looked at already."""
    global _sound
    # A dump with an indent takes ten times as long.
    text = json.dumps(state)
    # Stage and sync first. Kernel errors must never replace the last good file.
    with tempfile.NamedTemporaryFile(dir=STATE.parent, mode="w", delete=False) as tmp:
        staged = Path(tmp.name)
        try:
            tmp.write(text)
            tmp.flush()
            os.fsync(tmp.fileno())
            with applying():
                try:
                    if not (joined and joined()):
                        _apply(state)
                except native.Unloaded:
                    _apply(before)
                    raise
                try:
                    staged.replace(STATE)
                except OSError:
                    _apply(before)
                    raise
        finally:
            staged.unlink(missing_ok=True)
    if set(_names(state)) - set(_names()):
        _look_up_later()
    _sound = text if joined and _sound is not None else None


def _normal(rule, menu=None):
    """A rule as it is saved: every property in the form the console shows, and the table marked where the chain does not tell."""
    rule = {key: value for key, value in rule.items() if key != "table"}
    chain = rule.get("chain")
    if menu is None and chain not in (*FILTER, *NAT):
        raise ValueError("chain must be input, forward, output, srcnat or dstnat")
    if menu == "filter" and chain in NAT:
        raise ValueError("expected a filter chain")
    if menu == "nat" and chain not in NAT:
        rule["table"] = "nat"
    # First, so that an action without a value cannot hide a wrong one.
    aside = rule.pop("idle", {})
    _validate_fields(rule, (*KINDS[kind(rule)], "table"))
    for row in (rule, aside):
        for key, value in row.items():
            if key not in (".id", "table", "disabled"):
                row[key] = rules.normal(key, value, 6 if key.endswith("-address") and ":" in value else 4)
    if aside:
        rule["idle"] = aside
    rules.settle(rule)
    _expression(rule)
    rules.check(rule)
    return rule


def _public(row, number):
    return {**{key: value for key, value in row.items() if key not in ("table", "idle")}, "numbers": str(number),
            "disabled": row.get("disabled", False)}


def _resolve(selected, ref):
    ref = str(ref).removeprefix(".id=")
    for index, row in enumerate(selected):
        if ref in (str(index), row[".id"]):
            return index
    raise ValueError(f"no such firewall rule: {ref}")


def _move(selected, index, destination):
    """Resolve both references against the same snapshot, then insert before target."""
    target = None if destination == "end" else selected[_resolve(selected, destination)]
    if target is selected[index]:
        return index
    item = selected.pop(index)
    position = len(selected) if target is None else selected.index(target)
    selected.insert(position, item)
    return position


def _disabled(value):
    value = str(value).lower()
    if value in ("yes", "true", "1"):
        return True
    if value in ("no", "false", "0"):
        return False
    raise ValueError("disabled must be yes or no")


def _command(a, state):
    verb = getattr(a, "_verb", None) or a.action
    words = list(a.action_kw or [])
    menu = verb if verb in ("filter", "nat", "address-list") else None
    if menu:
        verb = words.pop(0) if words else "print"
    opts = dict(a.kv or {})
    for key in FIELDS:
        flag = "action2" if key == "action" else key.replace("-", "_")
        value = getattr(a, flag, None)
        if value is not None:
            if key in opts:
                raise ValueError(f"duplicate {key}")
            opts[key] = value
    as_json = getattr(a, "json", False) or getattr(a, "as_value", False)
    lists = menu == "address-list"
    group = "address-list" if lists else "rules"
    before = state
    state = {**before, group: before[group].copy()}
    rows = state[group]
    slots = [n for n, r in enumerate(rows)
             if lists or not menu or kind(r) == menu]
    selected = [rows[n] for n in slots]
    if verb in ("add", "set") and "disabled" in opts:
        opts["disabled"] = _disabled(opts["disabled"])
    if verb == "add":
        if len(words) > 2 or ".id" in opts:
            raise ValueError("usage: add [chain action] [key=value ...]")
        for field, value in zip(("chain", "action"), words):
            if field in opts:
                raise ValueError(f"duplicate {field}")
            opts[field] = value
        if opts.get("disabled") is False:
            del opts["disabled"]
        if lists:
            _validate_entry(opts, rows)
        else:
            if menu != "nat":
                opts.setdefault("chain", "input")
            if menu or opts.get("chain") in FILTER:
                opts.setdefault("action", "accept")
            if "src-port" in opts or "dst-port" in opts:
                opts.setdefault("protocol", "tcp")
            opts = _normal(opts, menu)
        rule = {".id": f"*{state['next_id']:X}", **opts}
        state["next_id"] += 1
        rows.append(rule)
        result = _public(rule, len(selected))
        message = f"added firewall rule {rule['.id']}"
    elif verb in ("set", "enable", "disable", "move", "remove"):
        selectors = [opts.pop(k) for k in ("numbers", "id", ".id") if k in opts]
        if not selectors and words:
            selectors.append(words.pop(0))
        if len(selectors) != 1:
            raise ValueError(f"{verb} requires one rule number or *ID")
        index = _resolve(selected, selectors[0])
        item = selected[index]
        if verb == "move":
            if lists:
                raise ValueError("move applies to filter and NAT rules only")
            if len(words) + len(opts) != 1 or opts.keys() - {"destination"}:
                raise ValueError("usage: move <number|*ID> destination=<number|*ID|end>")
            destination = words[0] if words else opts["destination"]
            if str(destination).startswith(".id="):
                raise ValueError("use destination=*ID to specify the move target")
            index = _move(selected, index, destination)
            # Reorder only this menu's slots, leaving all other rules in place.
            for slot, row in zip(slots, selected):
                rows[slot] = row
            message = f"moved firewall rule {item['.id']} to {index}"
        elif words or (verb != "set" and opts):
            raise ValueError(f"unexpected {verb} arguments")
        elif verb == "remove":
            del rows[slots[index]]
            message = f"removed firewall rule {item['.id']}"
        else:
            if verb != "set":
                opts = {"disabled": verb == "disable"}
            elif not opts:
                raise ValueError("set requires at least one field to update")
            # Never mutate the rollback snapshot. Only comment can be cleared
            # with an empty value; accidentally blank matches must fail closed.
            updated = {**item, **opts}
            if updated.get("comment") == "":
                del updated["comment"]
            if updated.get("disabled") is False:
                del updated["disabled"]
            if lists:
                _validate_entry(updated, rows)
            else:
                updated = _normal(rules.settle(updated, opts), kind(item))
            rows[slots[index]] = item = updated
            message = f"updated firewall rule {item['.id']}"
        result = _public(item, index)
    elif verb in ("flush", "print"):
        if words or opts:
            raise ValueError(f"{verb} takes no additional parameters")
        if verb == "print":
            shown = [_public(r, n) for n, r in enumerate(selected)]
            live = _nft("list", "ruleset") if not menu else ""
            if as_json:
                print(json.dumps(shown if menu else {"rules": shown, "nftables": live.splitlines(),
                                                    "address-list": [_public(r, n) for n, r in
                                                                     enumerate(state["address-list"])]}))
            else:
                print("# ID  RULE")
                for row in shown:
                    fields = " ".join(f"{k}={row[k]}" for k in (LIST_FIELDS if lists else FIELDS)
                                      if k in row and k != "disabled")
                    if row["disabled"]:
                        fields += " disabled=yes"
                    print(row["numbers"], row[".id"], fields)
                if live:
                    print(live.rstrip())
            return
        state[group] = [r for r in rows if r not in selected]
        result = {"removed": len(selected)}
        message = f"removed {len(selected)} firewall rules"
    else:
        raise ValueError("usage: ip firewall [filter|nat|address-list] print|add|set|enable|disable|move|remove|flush")
    if state != before or verb == "flush":
        _commit(state, before)
    print(json.dumps(result) if as_json else message)


def dispatch(a):
    """CLI entry. Serialize read-modify-write across console, REST and API calls."""
    try:
        with STATE.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            _command(a, _load())
    except (ValueError, OSError) as exc:
        raise SystemExit(f"failure: {exc}") from None


def shown(menu):
    """The rows of filter, nat or address-list with all a client can see: counters, and entries the router keeps itself."""
    state, (stats, entries) = _load(), _live()
    if menu != "address-list":
        rows = []
        for row in state["rules"]:
            if kind(row) == menu:
                packets, size = stats.get("r" + row[".id"][1:], (0, 0))
                row = {**row, "disabled": row.get("disabled", False), "packets": packets, "bytes": size, "dynamic": False}
                rows.append({**{key: value for key, value in row.items() if key not in ("table", "idle")},
                             "invalid": rules.broken(row)})
        others = []
        for row in dynamic(menu):
            packets, size = stats.get("r" + row[".id"][1:], (0, 0))
            others.append({**row, "disabled": False, "packets": packets, "bytes": size, "dynamic": True, "invalid": False})
        return shown_first(menu) + (others + rows if menu == "nat" else rows + others)
    known, rows = _names(), []
    for row in state["address-list"]:
        rows.append({**row, "disabled": row.get("disabled", False), "dynamic": False})
        entry = _entry(row)
        if isinstance(entry, str) and not row.get("disabled"):
            # The addresses last found for a name are entries of their own below it.
            rows += [{".id": entry_id(row["list"], f"{row['.id']} {address}"), "list": row["list"], "address": address,
                      "dynamic": True, "parent": row[".id"], "comment": row["address"]} for address in known.get(entry, [])]
    return rows + passing(4, entries)


def change(menu, verb, attrs, ident=None):
    """Change filter, nat or address-list from a program. The same as a console command, without its words."""
    if menu == "address-list":
        from openros_address_lists import change
        return change(verb, attrs, ident)
    from openros_safemode import guard
    from openros_sections import remember_native
    path, attrs = ["ip", "firewall", menu, verb], {key: value for key, value in attrs.items() if key != ".id"}
    with guard(path), _locked():
        before = _load()
        rows = [dict(row) for row in before["rules"]]
        if verb in ("reset-counters", "reset-counters-all"):
            tags = {"r" + row[".id"][1:] for row in rows if kind(row) == menu and (verb.endswith("-all") or row[".id"] == ident)}
            if not tags and verb == "reset-counters":
                raise ValueError("no such firewall rule")
            reset(tags)
            remember_native(path)
            return {"reset": len(tags)}
        state = {**before, "rules": rows}
        at = next((n for n, row in enumerate(rows) if row[".id"] == ident), None)
        if verb == "add":
            result = _new(menu, state, rows, attrs)
        elif at is None:
            raise ValueError("no such firewall rule")
        elif verb == "remove":
            result = rows.pop(at)
        elif verb == "move":
            row = rows.pop(at)
            rows.insert(place(rows, attrs.get("destination")), row)
            result = row
        else:
            changes = {"disabled": verb == "disable"} if verb in ("enable", "disable") else attrs
            row = {**rows[at], **changes}
            row = {key: value for key, value in row.items() if value not in ("", None)}
            if _disabled(row.pop("disabled", False)):
                row["disabled"] = True
            rows[at] = result = _normal(rules.settle(row, changes), kind(rows[at]))
        if getattr(_open, "state", None) is not None:
            _open.state = state
        elif state != before:
            _commit(state, before)
        remember_native(path)
    return result


def lasting(attrs):
    """A time to live of nothing is none: such an entry stays."""
    return {**attrs, "timeout": ""} if attrs.get("timeout") and not rules.seconds(attrs["timeout"]) else attrs


def passes(attrs):
    """Whether an entry of an address list is not to be saved: it has a time to live, or was asked to be dynamic."""
    return bool(attrs.get("timeout")) or _disabled(attrs.get("dynamic") or False)


def _new(menu, state, rows, attrs):
    row = {key: value for key, value in attrs.items() if value not in ("", None)}
    if _disabled(row.pop("disabled", False)):
        row["disabled"] = True
    row = {".id": f"*{state['next_id']:X}", **_normal(row, menu)}
    state["next_id"] += 1
    rows.append(row)
    return row


def reload():
    """Write the saved rules again, with their counters."""
    with applying():
        _apply(_load())


def replay():
    """Restore the saved configuration during boot, if one exists."""
    if STATE.exists():
        with STATE.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with applying():
                _apply(_load())


if __name__ == "__main__":
    if sys.argv[1:] not in (["replay"], ["names"]):
        raise SystemExit("usage: openros_firewall.py replay|names")
    try:
        replay() if sys.argv[1] == "replay" else refresh_names()
    except (ValueError, OSError) as exc:
        raise SystemExit(f"failure: {exc}") from None
