# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Commands of the routing and MPLS menus besides the usual verbs, for the command engine.

Each takes the values that were given and the rows of the items that were named.
"""
import ipaddress
import os
from pathlib import Path
import re
import signal

from openros_engine import EngineError, unsupported
from openros_engine_menus import management
import openros_routing as routing
import openros_routing_filters as filters
import openros_routing_policy as policy
from openros_script import Rendered, ScriptError, safe_match
import openros_winbox_routing_data as windows

# What each program of FRR does.
PROGRAMS = {"zebra": "rib,fib", "bgpd": "bgp", "ospfd": "ospf", "ospf6d": "ospf-v3", "ripd": "rip", "ripngd": "ripng",
            "isisd": "isis", "bfdd": "bfd", "pimd": "pimsm", "pim6d": "pimsm-v6", "ldpd": "ldp", "staticd": "static",
            "mgmtd": "configuration", "watchfrr": "supervisor", "vrrpd": "vrrp"}


def needed(values, *names):
    for name in names:
        if not values.get(name):
            raise EngineError(f"{name} must be specified")


def answer(values, **result):
    """What a command found, as a row or as a line for a person."""
    return [result] if values.get("as-value") else Rendered(" " + " ".join(result.values()))


# ---- BGP sessions ----
def sessions(rows):
    """The sessions that a command names, as the windows know them."""
    found = {str(row[".id"]): row for row in windows.session_rows()}
    for row in rows or ():
        if row["_key"] not in found:
            raise EngineError("the session is gone")
        yield found[row["_key"]]


def again(way):
    """Ask a peer for its routes again, or send it ours."""
    def command(values, rows):
        family = values.get("afi", "ip")
        if family not in ("ip", "ipv6", "vpnv4"):
            raise unsupported("afi", family)
        for row in sessions(rows):
            windows._again(row, family, way)
    return command


def stop(values, rows):
    for row in sessions(rows):
        windows.stop(None, None, row)


def clear(values, rows):
    """End what keeps a session down."""
    reason = values.get("flag", "stopped")
    if reason not in ("stopped", "limit-exceeded"):
        raise unsupported("flag", reason, ": FRR keeps no such flag for a session")
    for row in sessions(rows):
        (windows.start if reason == "stopped" else windows.restart)(row)


def save_told(values, rows):
    needed(values, "save-to")
    for row in sessions(rows):
        windows.save_told(row, values["save-to"])


# ---- filters ----
def sync(values, rows):
    """Take the filter rules to the routes that are there already. FRR asks the peers again."""
    for row in windows.session_rows():
        if row.get("established"):
            for family in str(row.get("local-afi") or "").split(","):
                if family in windows.WORDS:
                    for way in ("in", "out"):
                        windows._again(row, family, way)


def number_sets():
    """{name: [(first, last)]} of the number sets of the filters."""
    found = {}
    for row in windows.configured()[filters.NUM]:
        if not row.get("disabled"):
            for part in str(row["range"]).split(","):
                first, _, last = part.partition("-")
                found.setdefault(row["set"], []).append((int(first), int(last or first)))
    return found


def path_matches(pattern, path, sets):
    """Whether the regular expression of an AS path fits. A number, a dot and a set in brackets stand for one AS each."""
    letters = {asn: chr(0x4E00 + at) for at, asn in enumerate(dict.fromkeys(path))}
    nothing = chr(0x4DFF)

    def one_of(ranges, inverted=False):
        fit = [letter for asn, letter in letters.items() if any(low <= asn <= high for low, high in ranges) != inverted]
        return f"[{''.join(fit)}]" if fit else nothing

    result, rest = "", pattern
    while rest:
        if part := re.match(r"\d+", rest):
            result += letters.get(int(part[0]), nothing)
        elif part := re.match(r"\[(\^?)((?:\[:[\w.-]+:\]|\d+(?:-\d+)?|[ ,])+)\]", rest):
            ranges = []
            for name, first, last in re.findall(r"\[:([\w.-]+):\]|(\d+)(?:-(\d+))?", part[2]):
                ranges += sets.get(name, []) if name else [(int(first), int(last or first))]
            result += one_of(ranges, bool(part[1]))
        elif part := re.match(r"[\^$.()|*+?]", rest):
            result += part[0]
        elif part := re.match(r"\s+", rest):
            pass
        else:
            raise EngineError("invalid regexp")
        rest = rest[part.end():]
    try:
        return safe_match("".join(letters[asn] for asn in path), result)
    except ScriptError:
        raise EngineError("invalid regexp") from None


def test_path(values, rows):
    needed(values, "as-path", "regexp")
    if not re.fullmatch(r"\d{1,10}(?:[ ,]\d{1,10}){0,63}", values["as-path"]) or len(values["regexp"]) > 256:
        raise EngineError("as-path must be specified")
    path = [int(asn) for asn in re.split("[ ,]", values["as-path"])]
    return answer(values, result="match" if path_matches(values["regexp"], path, number_sets()) else "no match")


# What the wizard asks for: {argument: (word of the rule, how it is written)}, in the order of a rule.
ASKED = {
    "afi": ("afi", "word"), "dst": ("dst", "equal"), "dst-len": ("dst-len", "equal"), "protocol": ("protocol", "word"),
    "gateway": ("gw", "equal"), "distance": ("distance", "equal"), "scope": ("scope", "equal"), "scope-target": ("scope-target", "in"),
    "match-chain": ("chain", "word"), "rpki": ("rpki", "word"), "ospf-type": ("ospf-type", "word"), "ospf-metric": ("ospf-metric", "equal"),
    "bgp-as-path": ("bgp-as-path", "text"), "bgp-atomic-aggregate": ("bgp-atomic-aggregate", "flag"), "bgp-local-origin": ("bgp-network", "flag"),
    "bgp-as-path-length": ("bgp-path-len", "equal"), "bgp-origin": ("bgp-origin", "word"), "bgp-weight": ("bgp-weight", "in"),
    "bgp-local-pref": ("bgp-local-pref", "in"), "bgp-med": ("bgp-med", "in"), "bgp-out-med": ("bgp-out-med", "in"),
    "routing-table": ("rtab", "word"), "blackhole": ("blackhole", "flag"), "use-te-nexthop": ("use-te-nexthop", "flag")}
KINDS = ("bgp-communities", "bgp-ext-communities", "bgp-large-communities")
WRITTEN = {**{"set-" + name: name for name in ("bgp-weight", "bgp-local-pref", "bgp-med", "bgp-out-med", "distance", "scope", "scope-target",
                                              "blackhole", "comment")},
           "set-gateway": "gw", "set-gw-check": "gw-check", "set-use-te-nexthop": "use-te-nexthop", **{"set-" + kind: kind for kind in KINDS}}
WIZARD = ("chain", "as-value", "action", "jump-target-chain", "rpki-verify", "set-bgp-communities-list", *ASKED, *WRITTEN,
          *(kind + end for kind in KINDS for end in ("", "-match", "-list-name")))


def asked(word, how, value):
    """One test of a rule. "!" in front of the value turns it round."""
    unlike, value = value.startswith("!"), value.removeprefix("!")
    if how == "flag":
        return ("not " if unlike != (value in ("no", "false")) else "") + word
    if how == "equal" and "-" not in value and "," not in value:
        return f"{word} {'!=' if unlike else '=='} {value}"
    value = f'"{value}"' if how == "text" else value
    return ("not " if unlike else "") + word + (" in " if how in ("equal", "in") else " ") + value


def wizard(values, rows):
    """Make a rule out of tests and actions."""
    needed(values, "chain")
    if any(re.search(r'["\\;{}\r\n]', value) for value in values.values()):
        raise EngineError("a value of the wizard has no quotes, semicolons or braces")
    tests = [asked(word, how, values[name]) for name, (word, how) in ASKED.items() if name in values]
    for kind in KINDS:
        match = values.get(kind + "-match", "any")
        tests += [asked(f"{kind} {match}{end}", "word", values[name]) for name, end in ((kind, ""), (kind + "-list-name", "-list"))
                  if name in values]
    does = [f'set {word} "{values[name]}"' if word == "comment" else f"set {word} {values[name]}" for name, word in WRITTEN.items()
            if name in values]
    if "set-bgp-communities-list" in values:
        does.append("set bgp-communities-list " + values["set-bgp-communities-list"])
    if "rpki-verify" in values:
        does.append("rpki-verify " + values["rpki-verify"])
    action = values.get("action")
    if action == "jump":
        needed(values, "jump-target-chain")
        action += " " + values["jump-target-chain"]
    does = "".join(f"{part}; " for part in (*does, action) if part).rstrip()
    text = f"if ({' && '.join(tests)}) {{ {does} }}" if tests else does
    windows.edited(policy.FILTER, "add", {"chain": values["chain"], "rule": text})
    return Rendered(f"Filter rule '{text}' added")


def discourse(values, rows):
    raise EngineError("OpenROS cannot show how a chain decides about one route. The rules with their matches are in /routing/filter/rule")


# ---- RPKI ----
def announced(values):
    """The origins that the caches of a group gave: (prefix, longest length, AS). None as long as no cache has answered."""
    needed(values, "group", "prefix")
    group = [row for row in routing.read(filters.SESSION) if row["group"] == values["group"] and row.get("state") == "connected"]
    if not group:
        return None
    vrf = group[0].get("vrf", "default")
    said = routing._show("bgpd", "show rpki prefix-table" + ("" if vrf == "default" else " vrf " + vrf) + " json")
    return [(ipaddress.ip_network(f"{row['prefix']}/{row['prefixLenMin']}", strict=False), int(row["prefixLenMax"]), int(row["asn"]))
            for row in (said.get("prefixes") or [] if isinstance(said, dict) else []) if "prefix" in row]


def covering(values, records):
    prefix = ipaddress.ip_network(values["prefix"], strict=False)
    return prefix, [row for row in records if row[0].version == prefix.version and prefix.subnet_of(row[0])]


def rpki_check(values, rows):
    """Whether an AS may announce a prefix (RFC 6811)."""
    records = announced(values)
    if records is None:
        return answer(values, result="rpki group not ready")
    needed(values, "origin-as")
    prefix, found = covering(values, records)
    good = any(prefix.prefixlen <= longest and asn == int(values["origin-as"]) for _, longest, asn in found)
    return answer(values, result="valid" if good else "invalid" if found else "unknown")


def rpki_query(values, rows):
    """The origins that cover a prefix, or with exact those of the prefix itself."""
    records = announced(values)
    if records is None:
        return answer(values, result="rpki group not ready")
    prefix, found = covering(values, records)
    found = [row for row in found if not values.get("exact") or row[0] == prefix]
    lines = [{"prefix": str(network), "max-length": str(longest), "origin-as": str(asn)} for network, longest, asn in found]
    if values.get("as-value"):
        return lines
    return Rendered("\n".join(" " + " ".join(f"{key}={value}" for key, value in line.items()) for line in lines) or " no records")


# ---- the rest ----
def dot(rows):
    """The ways out of the router as a graph for graphviz."""
    def quoted(value):
        return '"' + re.sub(r'["\\]', "", str(value)) + '"'
    lines = ["digraph nexthops {"]
    for row in rows:
        way = row.get("immediate-gw.address")
        lines.append(f"  {quoted(row['address'] or 'blackhole')}" + (f" -> {quoted(way)}" if way and way != row["address"] else "") + ";")
    return "\n".join([*dict.fromkeys(lines), "}"])


def kill(values, rows):
    """End a routing program. The supervisor of FRR starts it again."""
    for row in rows or ():
        pid = int(row["pid"])
        try:
            program = Path(os.readlink(f"/proc/{pid}/exe")).name
        except OSError:
            raise EngineError("the process is gone") from None
        if program not in PROGRAMS or program != row["id"]:
            raise EngineError("the process is gone")
        if program == "watchfrr":
            raise EngineError("the supervisor starts the other processes and cannot be ended here")
        os.kill(pid, signal.SIGTERM)


def reoptimize(values, rows):
    """Look for a better path for every tunnel that begins at this router."""
    menu = "mpls/traffic-eng/tunnel"
    for row in management().rows_for(menu):
        if row.get("role", "ingress") == "ingress" and not row.get("disabled"):
            management().change(menu, "reoptimize", {".id": row[".id"]})
