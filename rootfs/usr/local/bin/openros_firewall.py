#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""OpenROS filter and IPv4 NAT rules. Only the two named tables are managed."""
from __future__ import annotations

import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


STATE = Path("/etc/openros/firewall.json")
FILTER = ("input", "forward", "output")
NAT = {"srcnat": ("postrouting", 100), "dstnat": ("prerouting", -100)}
FIELDS = (
    "chain", "action", "in-interface", "out-interface", "protocol",
    "src-address", "dst-address", "src-address-list", "dst-address-list",
    "src-port", "dst-port", "connection-state",
    "to-addresses", "to-ports", "comment", "disabled",
)
LIST_FIELDS = ("list", "address", "comment", "disabled")


def _set_name(name):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", name):
        raise ValueError("invalid address list name")
    # One-to-one encoding, so 'lan.a', 'lan-a' and 'lan_a' cannot collide.
    return "addr_" + name.encode("ascii").hex()


def _validate_fields(row, allowed):
    unknown = row.keys() - set(allowed) - {".id"}
    if unknown:
        raise ValueError("unknown firewall option: " + ", ".join(sorted(unknown)))
    if type(row.get("disabled", False)) is not bool:
        raise ValueError("invalid saved firewall disabled flag")
    if any(not isinstance(v, str) or not v for k, v in row.items() if k != "disabled"):
        raise ValueError("expected nonempty firewall parameter values")
    comment = row.get("comment", "")
    if not comment.isprintable() or '"' in comment or "\\" in comment or len(comment.encode()) > 127:
        raise ValueError("invalid firewall comment")


def _entry(row):
    _validate_fields(row, LIST_FIELDS)
    _set_name(row.get("list", ""))
    return ipaddress.IPv4Network(row.get("address", ""))


def _validate_entry(row, entries):
    network = _entry(row)
    for other in entries:
        if (other[".id"] != row.get(".id") and other["list"] == row["list"]
                and _entry(other) == network):
            raise ValueError("address already in list")


def _ports(value, *, multiple=True):
    """Parse numeric ports, ranges and (for matches only) comma-separated lists."""
    ports = value.split(",") if multiple else [value]
    for port in ports:
        if not re.fullmatch(r"[0-9]{1,5}(-[0-9]{1,5})?", port):
            raise ValueError(f"invalid port or range: {port!r}")
        bounds = list(map(int, port.split("-")))
        if not 1 <= bounds[0] <= bounds[-1] <= 65535:
            raise ValueError(f"invalid port or range: {port!r}")
    return value if len(ports) == 1 else "{ " + ", ".join(ports) + " }"


def _expression(rule):
    """Validate both CLI and restored rules before generating any nft syntax."""
    _validate_fields(rule, FIELDS)
    chain, action = rule.get("chain"), rule.get("action")
    if chain not in FILTER and chain not in NAT:
        raise ValueError("chain must be input, forward, output, srcnat or dstnat")
    parts = []
    for field, key in (("in-interface", "iifname"), ("out-interface", "oifname")):
        if field in rule:
            name = rule[field]
            if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,14}", name):
                raise ValueError(f"invalid {field}: {name!r}")
            if (key == "oifname" and chain in ("input", "dstnat")) or (key == "iifname" and chain == "output"):
                raise ValueError(f"{field} is unavailable in {chain}")
            parts.append(f'{key} "{name}"')

    proto = rule.get("protocol")
    if proto == "icmpv6":
        proto = "ipv6-icmp"
    family = 4 if chain in NAT or proto == "icmp" else None
    if proto == "ipv6-icmp":
        if chain in NAT:
            raise ValueError("NAT supports IPv4 only")
        family = 6
    for field, key in (("src-address", "saddr"), ("dst-address", "daddr")):
        if field in rule:
            address = ipaddress.ip_network(rule[field])
            if "%" in rule[field] or (family and family != address.version):
                raise ValueError(f"incompatible {field}: {rule[field]!r}")
            family = address.version
            parts.append(f"{'ip' if family == 4 else 'ip6'} {key} {address}")
        if field + "-list" in rule:
            if family == 6:
                raise ValueError("address lists support IPv4 only")
            family = 4
            parts.append(f"ip {key} @{_set_name(rule[field + '-list'])}")

    if "connection-state" in rule:
        states = rule["connection-state"].split(",")
        if set(states) - {"new", "established", "related", "invalid", "untracked"}:
            raise ValueError("invalid connection-state")
        parts.append("ct state " + ",".join(states))
    transport = ("tcp", "udp", "sctp", "dccp")
    if proto:
        if proto not in transport + ("icmp", "ipv6-icmp", "esp", "ah", "gre"):
            raise ValueError(f"unsupported protocol: {proto}")
        parts.append(f"meta l4proto {proto}")
    if any(field in rule for field in ("src-port", "dst-port", "to-ports")) and proto not in transport:
        raise ValueError("ports require a transport protocol")
    for field, key in (("src-port", "sport"), ("dst-port", "dport")):
        if field in rule:
            parts.append(f"{proto} {key} {_ports(rule[field])}")

    parts.append("counter")
    if "to-addresses" in rule and action not in ("src-nat", "dst-nat"):
        raise ValueError("to-addresses requires src-nat or dst-nat")
    if "to-ports" in rule and action not in ("src-nat", "dst-nat", "redirect", "masquerade"):
        raise ValueError("to-ports requires address translation")
    suffix = ":" + _ports(rule["to-ports"], multiple=False) if "to-ports" in rule else ""
    if action == "accept" or (chain in FILTER and action in ("drop", "reject")):
        parts.append(action)
    elif (chain, action) in (("srcnat", "masquerade"), ("dstnat", "redirect")):
        parts.append(action + (" to " + suffix if suffix else ""))
    elif (chain, action) in (("srcnat", "src-nat"), ("dstnat", "dst-nat")):
        if "to-addresses" not in rule:
            raise ValueError(f"{action} requires to-addresses")
        address = ipaddress.IPv4Address(rule["to-addresses"])
        parts.append(f"{'snat' if chain == 'srcnat' else 'dnat'} to {address}{suffix}")
    else:
        raise ValueError(f"invalid action {action!r} for chain {chain}")
    if "comment" in rule:
        parts.append(f'comment "{rule["comment"]}"')
    return " ".join(parts)


def _nft(*args, data=None):
    cp = subprocess.run(["nft", *args], input=data, capture_output=True, text=True)
    if cp.returncode:
        raise ValueError(cp.stderr.strip() or f"nft exited with status {cp.returncode}")
    return cp.stdout


def _apply(state):
    # A table flush leaves named sets intact. Recreate only our tables in
    # one transaction so deletions/replay cannot leave stale set members.
    lines = []
    groups = {}
    for row in state["address-list"]:
        network = _entry(row)
        members = groups.setdefault(row["list"], [])
        if not row.get("disabled"):
            members.append(network)
    for rule in state["rules"]:
        for key in ("src-address-list", "dst-address-list"):
            if key in rule:
                # Removing the last member leaves an empty set, never a
                # broader match with the address condition omitted.
                groups.setdefault(rule[key], [])
    for table in ("inet openros", "ip openros_nat"):
        lines.extend([f"destroy table {table}", f"add table {table}"])
        for name, entries in groups.items():
            target = f"{table} {_set_name(name)}"
            lines.append(f"add set {target} {{ type ipv4_addr; flags interval; }}")
            if entries:
                members = ", ".join(map(str, ipaddress.collapse_addresses(entries)))
                lines.append(f"add element {target} {{ {members} }}")
    for chain in FILTER:
        lines.append(f"add chain inet openros {chain} {{ type filter hook {chain} priority 0; policy accept; }}")
    for chain, (hook, priority) in NAT.items():
        lines.append(f"add chain ip openros_nat {chain} {{ type nat hook {hook} priority {priority}; policy accept; }}")
    lines.append("add rule ip openros_nat srcnat ipsec out reqid 805306368-1073741823 return")
    for rule in state["rules"]:
        expr = _expression(rule)
        if rule.get("disabled"):
            continue
        table = "ip openros_nat" if rule["chain"] in NAT else "inet openros"
        lines.append(f"add rule {table} {rule['chain']} {expr}")
    _nft("-f", "-", data="\n".join(lines) + "\n")


def _load():
    if not STATE.exists():
        return {"next_id": 1, "rules": [], "address-list": []}
    state = json.loads(STATE.read_text())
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
    return state


def _commit(state, before):
    # Stage and sync first. Kernel errors must never replace the last good file.
    with tempfile.NamedTemporaryFile(dir=STATE.parent, mode="w", delete=False) as tmp:
        staged = Path(tmp.name)
        try:
            json.dump(state, tmp, indent=2)
            tmp.flush()
            os.fsync(tmp.fileno())
            _apply(state)
            try:
                staged.replace(STATE)
            except OSError:
                _apply(before)
                raise
        finally:
            staged.unlink(missing_ok=True)


def _public(row, number):
    return dict(row, numbers=str(number), disabled=row.get("disabled", False))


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
    rules = state[group]
    slots = [n for n, r in enumerate(rules)
             if lists or not menu or (r["chain"] in NAT) == (menu == "nat")]
    selected = [rules[n] for n in slots]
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
            _validate_entry(opts, rules)
        else:
            if menu != "nat":
                opts.setdefault("chain", "input")
            if opts.get("chain") in FILTER:
                opts.setdefault("action", "accept")
            if menu and (opts.get("chain") in NAT) != (menu == "nat"):
                raise ValueError(f"expected a {menu} chain")
            if "src-port" in opts or "dst-port" in opts:
                opts.setdefault("protocol", "tcp")
            _expression(opts)
        rule = {".id": f"*{state['next_id']:X}", **opts}
        state["next_id"] += 1
        rules.append(rule)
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
                rules[slot] = row
            message = f"moved firewall rule {item['.id']} to {index}"
        elif words or (verb != "set" and opts):
            raise ValueError(f"unexpected {verb} arguments")
        elif verb == "remove":
            del rules[slots[index]]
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
                _validate_entry(updated, rules)
            else:
                _expression(updated)
                if (item["chain"] in NAT) != (updated["chain"] in NAT):
                    raise ValueError("cannot change between filter and NAT")
            rules[slots[index]] = item = updated
            message = f"updated firewall rule {item['.id']}"
        result = _public(item, index)
    elif verb in ("flush", "print"):
        if words or opts:
            raise ValueError(f"{verb} takes no additional parameters")
        if verb == "print":
            rows = [_public(r, n) for n, r in enumerate(selected)]
            live = _nft("list", "ruleset") if not menu else ""
            if as_json:
                print(json.dumps(rows if menu else {"rules": rows, "nftables": live.splitlines(),
                                                    "address-list": [_public(r, n) for n, r in
                                                                     enumerate(state["address-list"])]}))
            else:
                print("# ID  RULE")
                for row in rows:
                    fields = " ".join(f"{k}={row[k]}" for k in (LIST_FIELDS if lists else FIELDS)
                                      if k in row and k != "disabled")
                    if row["disabled"]:
                        fields += " disabled=yes"
                    print(row["numbers"], row[".id"], fields)
                if live:
                    print(live.rstrip())
            return
        state[group] = [r for r in rules if r not in selected]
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


def replay():
    """Restore the saved configuration during boot, if one exists."""
    if STATE.exists():
        with STATE.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            _apply(_load())


if __name__ == "__main__":
    if sys.argv[1:] != ["replay"]:
        raise SystemExit("usage: openros_firewall.py replay")
    try:
        replay()
    except (ValueError, OSError) as exc:
        raise SystemExit(f"failure: {exc}") from None
