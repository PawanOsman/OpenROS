# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Named routing tables and policy rules, kept in the section store and applied as Linux ip rules.

The rules are tried in the order of the list. A rule may instead carry a Linux priority of its own, as every rule
saved by an earlier release does. Rules made here carry a protocol number, so rules of others are never touched.

A rule belongs to a chain, the chain "user" unless it names another. The order of the chains says where its rules are
tried among those of the router itself. A chain outside the order is kept and not tried.
"""
import ipaddress as ip
import json
from pathlib import Path
import re

import openros_network as net

# The order of the chains is a table of one row in the same store, and no menu.
TABLE, RULE, ORDER = "routing/table", "routing/rule", "routing/rule/order"
PATHS = {TABLE, RULE, ORDER}
SCHEMAS = {
    TABLE: ("add set remove enable disable", "*name table ?fib !routes !?dynamic comment ?disabled"),
    RULE: ("add set remove enable disable move", "src-address dst-address routing-mark interface action table "
           "min-prefix priority chain realm ?vrf comment ?disabled"),
}
# Linux keeps 253 to 255 for itself. Its names cannot be given to a table.
RESERVED = {"main": 254, "local": 255, "default": 253}
CHAIN = r"[A-Za-z0-9_][\w.-]{0,31}"
ACTIONS = {"lookup": "lookup", "lookup-only-in-table": "lookup", "unreachable": "unreachable", "drop": "blackhole"}
# What ip shows with -N for the actions that are no lookup.
WORDS = {"6": "blackhole", "7": "unreachable"}
# The Linux protocol number of every rule made here, and the first priority a rule without one gets.
OWNER, FIRST = "207", 10000
# The chains of the router itself, in the order Linux needs, and the priorities for the rules of the chains before each.
BUILT_IN = {"mangle": (100, 399), "vrf-lookup": (700, 999), "vrf-unreach": (1001, 1999), "local": (2001, 8999),
            "user": (9001, 9999), "main": (31000, 32765)}
AFTER = (32768, 39999)
# A packet of a VRF that found no route there ends here. The kernel looks up the VRF itself at 1000.
UNREACH = 2000
# Where the router's own addresses are looked up when a chain comes first. Linux does it at 0.
OWN = 9000

# The kernel rules before the last change, for the caller that could not save it.
_undo = {}


def _chosen(row, key):
    """A number that can be left out. Earlier releases saved it as a number, this one saves what was typed."""
    value = str(row.get(key, ""))
    if value and not re.fullmatch("[0-9]{1,10}", value):
        raise ValueError("Expected a number for " + key)
    return int(value) if value else None


def number(row):
    """The Linux table of a named table: the chosen one, or one derived from the identifier, which never changes."""
    chosen = _chosen(row, "table")
    return 0x40000000 | int(row[".id"][1:], 16) & 0x3FFFFFFF if chosen is None else chosen


def _links():
    """Tables that belong to a VRF, by name."""
    return {name: int(link["table"]) for name, link in net.load().get("links", {}).items()
            if link.get("kind") == "vrf" and str(link.get("table", "")).isdigit()}


def targets(tables, links=None):
    """Linux table numbers by the names a rule can use. A disabled table or one outside the FIB is not among them."""
    found = {**(_links() if links is None else links), "main": 254, "local": 255}
    found.update((row["name"], number(row)) for row in tables.get(TABLE, [])
                 if not row.get("disabled") and row.get("fib", True))
    return found


def validate(tables):
    for key in ("name", "number"):
        seen = [number(row) if key == "number" else row["name"] for row in tables.get(TABLE, [])]
        if len(seen) != len(set(seen)):
            raise ValueError("Duplicate setting in " + TABLE)
    for row in tables.get(TABLE, []):
        if row["name"] in RESERVED or not re.fullmatch(r"[\w.-]{1,32}", row["name"]):
            raise ValueError("Expected non-reserved routing table name")
        if not (1 <= number(row) <= 252 or 256 <= number(row) <= 0xFFFFFFFE):
            raise ValueError("Expected a table number other than 0 and 253 to 255")
    chosen = priorities(tables.get(RULE, []))
    if len(chosen) != len(set(chosen)):
        raise ValueError("Duplicate setting in " + RULE)
    for row in tables.get(RULE, []):
        _selectors(row, {})
    arrangement(tables)


def arrangement(tables):
    """The chains in the order they are tried."""
    saved = tables.get(ORDER)
    if saved is None:
        return [*BUILT_IN]
    if not isinstance(saved, list) or len(saved) != 1 or not isinstance(saved[0], dict) or saved[0].keys() != {".id", "chains"}:
        raise ValueError("Invalid order of the policy rules")
    chosen = str(saved[0]["chains"])
    names = [name.strip() for name in chosen.split(",")]
    if len(names) > 64 or len(set(names)) != len(names) or not all(re.fullmatch(CHAIN, name) for name in names):
        raise ValueError("Give each chain of the policy rules once, by a name of letters, digits and _.-")
    own = [name for name in names if name in BUILT_IN]
    if own != [name for name in BUILT_IN if name in own or name not in ("vrf-unreach", "user")]:
        raise ValueError("Linux needs mangle, vrf-lookup, local and main, in this order with vrf-unreach before and user after local")
    return names


def priorities(rows):
    return [value for value in (_chosen(row, "priority") for row in rows) if value is not None]


def _selectors(row, marks):
    """(families, selector words) of a rule. Also checks everything of it that does not depend on another table."""
    versions, words = set(), []
    if row.get("action", "lookup") not in ACTIONS:
        raise ValueError("Expected the action " + ", ".join(ACTIONS))
    if _chosen(row, "priority") is not None:
        net.number(row["priority"], 1000, 29999)
        if row.get("chain", "user") != "user":
            raise ValueError("A priority of its own is for a rule of the chain user")
    if not re.fullmatch(CHAIN, row.get("chain") or "user"):
        raise ValueError("Invalid name of a chain")
    for key, word in (("src-address", "from"), ("dst-address", "to")):
        if row.get(key):
            prefix = ip.ip_network(row[key], strict=False)
            versions.add(prefix.version)
            words += [word, str(prefix)] if prefix.prefixlen else []
    if len(versions) > 1:
        raise ValueError("Mixed rule address families")
    if row.get("interface"):
        words += ["iif", net.name(row["interface"])]
    for key in ("table", "routing-mark"):
        if row.get(key) and not re.fullmatch(r"[\w.:-]{1,32}", row[key]):
            raise ValueError("Invalid routing table name")
    if row.get("routing-mark") and row["routing-mark"] in marks:
        from openros_firewall_rules import table_mark
        words += ["fwmark", table_mark(row["routing-mark"])]
    if _chosen(row, "min-prefix") is not None:
        net.number(row["min-prefix"], 0, 32 if versions == {4} else 128)
    if _chosen(row, "realm") is not None:
        net.number(row["realm"], 0, 4294967295)
        if versions == {6}:
            raise ValueError("Linux has realms for IPv4 only")
    return sorted(versions) or [4, 6], words


def _realm(row, family):
    """The realm that a rule gives to its packets. The upper half of the number is the realm of the source."""
    number = _chosen(row, "realm")
    return ["realms", str(number)] if number and family == 4 else []


def _domains(words, links):
    """The selector words of a rule for packets of a VRF, once for each VRF and direction."""
    return [[*words[:spot], way, name, *words[spot:]] for name in links for way in ("iif", "oif")
            for spot in [words.index("fwmark") if "fwmark" in words else len(words)]]


def problem(row, known):
    """Why an enabled rule is not in use, or an empty string."""
    if row.get("routing-mark") and row["routing-mark"] not in known:
        return "the table of the routing mark is not in use"
    if row.get("action", "lookup").startswith("lookup") and row.get("table") not in known:
        return "the table is not in use" if row.get("table") else "no table chosen"
    return ""


def order(rows):
    """Rules by the priority they get: their own, or the next free one after all rules before them in the list."""
    taken, result, last = set(priorities(rows)), [], FIRST - 1
    for row in rows:
        place = _chosen(row, "priority")
        if place is None:
            place = last + 1
            while place in taken:
                place += 1
        last = max(last, place)
        result.append((place, row))
    return sorted(result, key=lambda item: item[0])


def placed(tables):
    """(priority, rule) for the rules of all chains in the order."""
    rows, chains = tables.get(RULE, []), arrangement(tables)
    result, free = [], None
    for spot, chain in enumerate(chains):
        band = next((BUILT_IN[name] for name in chains[spot:] if name in BUILT_IN), AFTER)
        members = [row for row in rows if (row.get("chain") or "user") == chain]
        if chain == "user":
            result += order(members)
            continue
        if free is None or not band[0] <= free <= band[1]:
            free = band[0]
        # A rule in a chain of the router comes before what the router has there.
        for row in members:
            if free > band[1]:
                raise ValueError("Too many rules in the chains before " + chain)
            result.append((free, row))
            free += 1
    return result


def compiled(tables, links=None):
    """The rules the kernel should have: {family: {priority: [words of one ip rule]}}."""
    links = _links() if links is None else links
    known, result, chains = targets(tables, links), {4: {}, 6: {}}, arrangement(tables)
    early, first = {*chains[:chains.index("local") + 1]}, set()
    for priority, row in placed(tables):
        if row.get("disabled") or problem(row, known):
            continue
        families, words = _selectors(row, known)
        action = row.get("action", "lookup")
        found = [ACTIONS[action]]
        if found == ["lookup"]:
            found.append(str(known[row["table"]]))
            if _chosen(row, "min-prefix") is not None:
                found += ["suppress_prefixlength", str(row["min-prefix"])]
        for family in families:
            group = _domains(words, links) if row.get("vrf") else [words]
            lines = [[*each, *_realm(row, family), *found] for each in group]
            if action == "lookup-only-in-table":
                # Nothing found in the table ends the search instead of going on to the next rule.
                lines += [[*each, "unreachable"] for each in group]
            if lines:
                # A priority of an earlier release can be the same as one of a chain.
                result[family].setdefault(priority, []).extend(lines)
                if (row.get("chain") or "user") in early:
                    first.add(family)
    for family, group in result.items():
        if family in first:
            group.setdefault(OWN, []).append(["lookup", "255"])
        if links and "vrf-unreach" in chains:
            group.setdefault(UNREACH, []).append(["l3mdev", "unreachable"])
    return result


def _kernel(family):
    """(own rules by priority, priorities of rules made by others)."""
    if family == 6 and not Path("/proc/sys/net/ipv6").exists():
        return None, set()
    own, foreign, size = {}, set(), 32 if family == 4 else 128
    for rule in json.loads(net.command("ip", "-j", "-N", f"-{family}", "rule", "show") or "[]"):
        if str(rule.get("protocol", "")) != OWNER:
            foreign.add(rule["priority"])
            continue
        words = []
        for key, word in (("src", "from"), ("dst", "to")):
            if rule.get(key, "all") != "all":
                words += [word, f"{rule[key]}/{rule.get(key + 'len', size)}"]
        for key in ("iif", "oif"):
            if key in rule:
                words += [key, str(rule[key])]
        if "fwmark" in rule:
            words += ["fwmark", "/".join(f"{int(str(rule[key]), 0):#x}" for key in ("fwmark", "fwmask") if key in rule)]
        if "l3mdev" in rule:
            words.append("l3mdev")
        if "flow_to" in rule:
            words += ["realms", str(int(rule.get("flow_from", 0)) << 16 | int(rule["flow_to"]))]
        words += [WORDS.get(rule["action"], rule["action"])] if "action" in rule else ["lookup", str(rule["table"])]
        if "suppress_prefixlen" in rule:
            words += ["suppress_prefixlength", str(rule["suppress_prefixlen"])]
        own.setdefault(rule["priority"], []).append(words)
    return own, foreign


def _replace(family, now, goal):
    """Bring the own rules of one family to the goal. Rules of the same priority are replaced together."""
    lines = []
    for priority in sorted(now.keys() | goal.keys()):
        if now.get(priority) == goal.get(priority):
            continue
        for verb, group in (("del", now), ("add", goal)):
            lines += [" ".join(["rule", verb, "pref", str(priority), *words, "protocol", OWNER])
                      for words in group.get(priority, ())]
    if lines:
        net.command("ip", f"-{family}", "-batch", "-", stdin="\n".join(lines) + "\n")


def _settle(family, goal):
    """_replace() and the lookup of the router's own addresses, of which there is one at any time."""
    own, foreign = _kernel(family)
    moved, move = (["lookup", "255"] in rules.get(OWN, []) for rules in (own, goal))
    if moved and not move and 0 not in foreign:
        net.command("ip", f"-{family}", "-batch", "-", stdin="rule add pref 0 lookup 255 protocol 2\n")
    _replace(family, own, goal)
    if move and 0 in foreign:
        net.command("ip", f"-{family}", "-batch", "-", stdin="rule del pref 0 lookup 255\n")


def install(goal, chosen=()):
    """Apply compiled rules. chosen lists the priorities that must not belong to a rule of someone else."""
    before = {}
    for family in goal:
        own, foreign = _kernel(family)
        if own is None:
            continue
        if foreign & set(chosen) & goal[family].keys():
            raise ValueError("Priority already in use")
        before[family] = own
    try:
        for family in before:
            _settle(family, goal[family])
    except Exception:
        for family, own in before.items():
            _settle(family, own)
        raise
    _undo.clear()
    _undo.update(before)


def refresh():
    """Bring the kernel in line with the VRFs there are now."""
    from openros_sections import _exclusive, _load
    with _exclusive():
        install(compiled(_load()["tables"]))


def _saved(path, row):
    """True when a row is replayed from the store, as at boot, and not being added or changed now."""
    from openros_sections import STORE
    return STORE.exists() and row in json.loads(STORE.read_text())["tables"].get(path, [])


def apply(path, before, after, tables):
    """Bring the kernel to a changed row. tables already holds the change."""
    rows = tables.get(path, [])
    if (after not in rows) if after else (before in rows):
        # The change could not be saved, and the caller asks for the state before it.
        _rename(path, before, after, tables)
        return install(dict(_undo))
    if path == TABLE and before and (after is None or number(after) != number(before)) and net.table_routes(before["name"]):
        raise ValueError("Routes use this table. Move or remove them first")
    _rename(path, before, after, tables)
    fault = ""
    if path == TABLE and after:
        links = _links()
        if after["name"] in links or number(after) in links.values():
            fault = "A VRF already has a table with this name or number"
    if path == RULE and after:
        there = {"main", "local", *_links(), *(row["name"] for row in tables.get(TABLE, []))}
        gone = [after[key] for key in ("table", "routing-mark") if after.get(key) and after[key] not in there
                and after[key] != (before or {}).get(key)]
        if gone:
            fault = "There is no routing table " + gone[0]
    # A rule whose table went away or is not in use is kept. It starts to work with the table.
    if fault and not _saved(path, after):
        raise ValueError(fault)
    return install(compiled(tables), priorities(tables.get(RULE, [])))


def _rename(path, before, after, tables):
    """Rules and routes follow a table that gets another name."""
    if path != TABLE or not before or not after or before["name"] == after["name"]:
        return False
    for row in tables.get(RULE, []):
        for key in ("table", "routing-mark"):
            if row.get(key) == before["name"]:
                row[key] = after["name"]
    net.rename_table(before["name"], after["name"])
    return True


def table_rows(stored, routes):
    """Every table there is, with the number of routes in it."""
    def total(ident):
        return sum(str(route.get("table", 254)) in (("254", "main") if ident == 254 else (str(ident),)) for route in routes)
    rows = [{".id": "*0", "name": "main", "table": 254, "fib": True, "dynamic": True, "routes": total(254)}]
    rows += [{"fib": True, **row, "table": number(row), "routes": total(number(row))} for row in stored.get(TABLE, [])]
    names = {row["name"] for row in rows}
    rows += [{".id": "*%X" % (0x80000000 | ident & 0x7FFFFFFF), "name": name, "table": ident, "fib": True, "dynamic": True,
              "routes": total(ident)} for name, ident in sorted(_links().items()) if name not in names]
    return rows


def listing(rows):
    """The rules in the order of the list. Those with a priority of an earlier release stand where it puts them."""
    return [row for _, row in order(rows)] if priorities(rows) else rows


def rule_rows(stored):
    """The rules in the order of the list, with what keeps one from being used."""
    known = targets(stored)
    return [{"action": "lookup", **row, "inactive": bool(row.get("disabled") or problem(row, known)),
             "about": "" if row.get("disabled") else problem(row, known)} for row in listing(stored.get(RULE, []))]


def _save(state):
    """Bring the kernel and the store to other rules, or neither."""
    from openros_sections import STORE, validate_settings
    validate_settings(state)
    install(compiled(state["tables"]))
    try:
        net.atomic(STORE, json.dumps(state, sort_keys=True) + "\n")
    except OSError:
        install(dict(_undo))
        raise


def arrange(chains):
    """Set the order of the chains. Nothing stands for the usual one."""
    from openros_sections import _exclusive, _load
    with _exclusive():
        state = _load()
        tables = state["tables"]
        tables.pop(ORDER, None)
        if chains:
            tables[ORDER] = [{".id": "*1", "chains": ",".join(name.strip() for name in chains.split(","))}]
            known = {*BUILT_IN, *(row["chain"] for row in tables.get(RULE, []) if row.get("chain"))}
            missing = [name for name in arrangement(tables) if name not in known]
            if missing:
                raise ValueError("No policy rule names the chain " + missing[0])
            if arrangement(tables) == [*BUILT_IN]:
                del tables[ORDER]
        _save(state)


def move(attrs):
    """Put a rule before another one, or at the end. From then on the order of the list decides for every rule."""
    from openros_sections import _exclusive, _load
    if set(attrs) != {".id", "destination"}:
        raise ValueError("Select a rule and a destination or end")
    with _exclusive():
        state = _load()
        rows = [*listing(state["tables"].get(RULE, []))]
        chosen = next((row for row in rows if row[".id"] == attrs[".id"]), None)
        target = attrs["destination"]
        if chosen is None or target != "end" and target not in (row[".id"] for row in rows):
            raise ValueError("Entry missing")
        if target != chosen[".id"]:
            rows.remove(chosen)
            spot = len(rows) if target == "end" else [row[".id"] for row in rows].index(target)
            rows.insert(spot, chosen)
        for row in rows:
            row.pop("priority", None)
        state["tables"][RULE] = rows
        _save(state)
    return {".id": attrs[".id"]}
