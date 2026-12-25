# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The label distribution menus and how they map to FRR's ldpd."""
import ipaddress as ip
import json
import re

from openros_routing_filters import Inconsistent

LDP, INTERFACE, NEIGHBOR = "mpls/ldp", "mpls/ldp/interface", "mpls/ldp/neighbor"
ACCEPT, ADVERTISE = "mpls/ldp/accept-filter", "mpls/ldp/advertise-filter"
# One FEC list per direction. Neither list limits discovery or the sessions themselves. Names are never caller supplied.
FILTERS = {
    ACCEPT: ("accept", "OR_LDP_RX4", "label remote accept for"),
    ADVERTISE: ("advertise", "OR_LDP_TX4", "label local advertise for"),
}
PEERS = {ACCEPT: " from ", ADVERTISE: " to "}
_FILTER = " ?exact-match neighbor comment !vrf !afi !unmatched"
SPECS = {
    LDP: "*lsr-id *transport-addresses afi preferred-afi ?use-explicit-null comment",
    INTERFACE: "*interface afi hello-interval hold-time !matched !?input !platform-labels comment",
    ACCEPT: "prefix #sequence ?accept" + _FILTER,
    ADVERTISE: "prefix #sequence ?advertise" + _FILTER,
    NEIGHBOR: ("*transport ?send-targeted comment !peer !local-transport !addresses !used-afi !?operational !?passive "
               "!?dynamic !session-state !uptime"),
}
_RULES = ("The first matching rule decides about a prefix, which includes more-specific routes unless exact-match is set. "
          "A prefix is IPv4 or IPv6, and a rule without one is about both. A neighbor is the address of the LSR. What no rule "
          "matches passes, so end with a rule for 0.0.0.0/0 or ::/0 to refuse the rest. FRR has one list of prefixes and one of "
          "neighbors for all sessions. A rule that would refuse a prefix for some neighbors only waits. "
          "A change counts at once. The label sessions start again when the first rule comes or the last one goes, and "
          "with every change of an IPv6 rule.")
HINTS = {
    LDP: "One label distribution instance with a local LSR ID and one transport address for each address family. "
         "Configure discovery interfaces separately. The label space of the kernel is switched on with it.",
    INTERFACE: "LDP discovery on an interface, or on every interface of a list: all, static, dynamic, none or one of yours. "
               "The first entry that fits an interface decides about it. These interfaces take packets with labels, unless "
               "an entry of /mpls interface says otherwise.",
    ACCEPT: "Label bindings to accept from the peers. " + _RULES,
    ADVERTISE: "Label bindings to send to the peers. " + _RULES,
    NEIGHBOR: "The live LDP peers. Add a transport address with send-targeted to look for a peer that is not on a "
              "connected network. The peer has to do the same.",
}
DEFAULTS = {
    ACCEPT: {"accept": True, "exact-match": False},
    ADVERTISE: {"advertise": True, "exact-match": False},
}
FAMILIES = {"ip": 4, "ipv6": 6}
EVERY = {"ip": "0.0.0.0/0", "ipv6": "::/0"}
# The place of the line that lets the rest pass. It never changes, so that no other change takes the line away for a moment.
LAST = 4294967295
APART = "FRR has one list of prefixes and one of neighbors for all sessions. It cannot refuse a prefix for some neighbors only"
# The interface lists that every router has. The matcher finds what is in them, so none ever reaches FRR as a name.
BUILT_IN = {"all", "none", "dynamic", "static"}
DEVICE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}")
# An interface, a list, or the number of a list that was removed, which stands for nothing.
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,62}|\*[0-9A-F]{1,8}")
HELLO, HOLD = 5, 15
SWITCHES = ("disabled", "accept", "advertise", "exact-match", "use-explicit-null", "send-targeted")


class Apart(ValueError):
    """The rules want something else from one neighbor than from another one that is heard as well."""


def _families(value):
    chosen = {"ip" if part.strip() == "ipv4" else part.strip() for part in value.split(",")}
    if chosen - FAMILIES.keys():
        raise ValueError("The LDP address families are ip and ipv6")
    return [name for name in FAMILIES if name in chosen]


def families(row, instance=None):
    """What a row takes part in. An instance uses IPv4, and an interface what its instance uses."""
    return _families(row["afi"]) if row.get("afi") else families(instance) if instance else ["ip"]


def devices(row):
    """The Linux interfaces of a row. The matcher fills them in for a list, and for an interface that an earlier row has."""
    found = row["matched"] if "matched" in row else row["interface"]
    return [name for name in found.split(",") if name not in BUILT_IN and DEVICE.fullmatch(name)]


def _host(value):
    addr = ip.ip_address(value)
    if "%" in value or addr.is_multicast or addr.is_unspecified or addr.is_loopback or addr.is_link_local \
            or value == "255.255.255.255":
        raise ValueError("Expected a unicast address")
    return str(addr)


def canonical(path, raw, address, network, number, duration, incomplete=False):
    """Check one row. The helpers are those of the other routing menus."""
    names = SPECS[path].split()
    allowed = {name.lstrip("*#?") for name in names if not name.startswith("!")} | {".id", "disabled"}
    if path == INTERFACE and "matched" in raw:
        # Kept by the matcher, never by change().
        if not isinstance(raw["matched"], str) or raw["matched"] and devices(raw) != raw["matched"].split(","):
            raise ValueError("Invalid interface match")
        allowed.add("matched")
    row = {**DEFAULTS.get(path, {}), **raw}
    required = {name.lstrip("*#?") for name in names if name.startswith("*")} | {".id", "disabled"}
    if row.keys() - allowed or required - row.keys() and not incomplete:
        raise ValueError("Unknown or missing routing field")
    for key, val in row.items():
        value = str(val)
        if key in SWITCHES:
            if value.lower() not in ("yes", "no", "true", "false", "1", "0"):
                raise ValueError("Expected yes or no for " + key)
            row[key] = value.lower() in ("yes", "true", "1")
        elif key == "lsr-id":
            row[key] = address(value)
        elif key == "transport-addresses":
            hosts = [_host(part.strip().removesuffix("/32")) for part in value.split(",")]
            row[key] = ",".join(sorted(hosts, key=lambda host: ":" in host))
        elif key in ("transport", "neighbor"):
            if key == "transport" and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,14}", value):
                if not incomplete:
                    raise Inconsistent("FRR knows a neighbor by its address, not by an interface")
                continue
            row[key] = _host(value.removesuffix("/32")) if key == "transport" else address(value)
        elif key == "prefix":
            row[key] = str(ip.IPv6Network(value)) if ":" in value and "%" not in value else network(value)
        elif key == "sequence":
            row[key] = number(key, val)
        elif key in ("hello-interval", "hold-time"):
            ms = duration(value)
            if ms % 1000 or not 1000 <= ms <= 65535000:
                raise ValueError(key + " takes whole seconds from 1 to 65535")
            row[key] = ms // 1000
        elif key == "afi":
            row[key] = ",".join(_families(value))
        elif key == "preferred-afi" and value not in FAMILIES:
            raise ValueError("Prefer ip or ipv6")
        elif key == "interface" and (not isinstance(val, str) or not NAME.fullmatch(value)):
            raise ValueError("Name one interface or one interface list")
        elif key == "comment" and (not isinstance(val, str) or len(val) > 256 or not val.isprintable()):
            raise ValueError("Invalid routing text")
    if incomplete:
        return row
    if path in FILTERS and "sequence" not in row:
        raise ValueError("Missing LDP filter sequence")
    if path == LDP:
        hosts = [4 if ":" not in host else 6 for host in row["transport-addresses"].split(",")]
        if hosts != [FAMILIES[name] for name in families(row)]:
            raise Inconsistent("Give one transport address for each address family of the instance")
    if path == INTERFACE and row.get("hold-time", HOLD) <= row.get("hello-interval", HELLO):
        raise Inconsistent("The hold time must be longer than the hello interval")
    if path == NEIGHBOR and not row["disabled"] and not row.get("send-targeted"):
        raise Inconsistent("Set send-targeted. Peers on a connected network are found without an entry")
    return row


def _outcomes(rules, decision, every):
    """{neighbor: what the rules say at each point}. None stands for all neighbors that no rule names.

    The points are the networks of the rules, and for each one what else is inside of it. No rule tells other networks apart."""
    if not any("neighbor" in rule for rule in rules):
        return {None: [rule[decision] for rule in rules]}
    whole = ip.ip_network(every)
    size, first = whole.max_prefixlen, {(0, 0): {}}
    for place, rule in enumerate(rules):
        net = ip.ip_network(rule.get("prefix", every))
        first.setdefault((int(net.network_address), net.prefixlen), {}).setdefault((rule.get("neighbor"), rule["exact-match"]), place)
    lengths = sorted({length for _, length in first})
    result = {peer: [] for peer in (*dict.fromkeys(rule["neighbor"] for rule in rules if "neighbor" in rule), None)}
    for (start, length), own in first.items():
        around = [first[key] for bits in lengths if bits <= length and (key := (start >> size - bits << size - bits, bits)) in first]
        for inside in (False, True) if length < size else (False,):
            found = {}
            for entry in around:
                for (peer, exact), place in entry.items():
                    if not exact or entry is own and not inside:
                        found[peer] = min(place, found.get(peer, place))
            for peer, answers in result.items():
                places = [found[name] for name in {peer, None} if name in found]
                answers.append(rules[min(places)][decision] if places else True)
    return result


def _divide(rules, decision, every):
    """The rules for prefixes and the lines for neighbors that together say what the rules say.

    FRR takes a label only when both of its lists permit it. What no rule matches passes."""
    outcomes = _outcomes(rules, decision, every)
    heard = [peer for peer, answers in outcomes.items() if any(answers)]
    if len({tuple(outcomes[peer]) for peer in heard}) > 1:
        raise Apart(APART)
    like = None if None in heard or not heard else heard[0]
    prefixes, known = [], set()
    for rule in () if all(outcomes[like]) else rules:
        what = rule.get("prefix", every), rule["exact-match"]
        if rule.get("neighbor", like) == like and what not in known:
            known.add(what)
            prefixes.append(rule)
            if what == (every, False):
                break
    if len(heard) in (0, len(outcomes)):
        return prefixes, []
    return prefixes, (["deny " + peer for peer in outcomes if peer not in heard] + ["permit any"] if None in heard else
                      ["permit " + peer for peer in heard])


def _about(rules, family):
    return [rule for rule in rules if "prefix" not in rule or (":" in rule["prefix"]) == (family == "ipv6")]


def settle(data):
    """Let the rules wait that FRR cannot tell apart from the ones before them, and start those that go together again."""
    instance = next((row for row in data[LDP] if "waiting" not in row and not row["disabled"]), None)
    if instance is None:
        return
    for path, (decision, *_) in FILTERS.items():
        rules = sorted((row for row in data[path] if not row["disabled"] and row.get("waiting", APART) == APART),
                       key=lambda row: row["sequence"])
        for row in rules:
            row.pop("waiting", None)
        kept = []

        def add(part):
            try:
                for family in families(instance):
                    _divide(_about(kept + part, family), decision, EVERY[family])
                kept.extend(part)
            except Apart:
                if len(part) == 1:
                    part[0]["waiting"] = APART
                else:
                    add(part[:len(part) // 2])
                    add(part[len(part) // 2:])
        add(rules)


def _older(rules, decision):
    """_divide() as it was while unmatched prefixes were refused, to recognize a file from that time."""
    named = [rule for rule in rules if "neighbor" in rule]
    if not named:
        return rules, []
    if len(named) == len(rules) and len({rule["neighbor"] for rule in named}) == 1:
        return rules, ["permit " + named[0]["neighbor"]]
    if all("prefix" not in rule for rule in named):
        others = [rule for rule in rules if "neighbor" not in rule]
        if rules[:len(named)] == named and others and not any(rule[decision] for rule in named):
            return others, ["deny " + rule["neighbor"] for rule in named] + ["permit any"]
        if not others:
            return [], [("permit " if rule[decision] else "deny ") + rule["neighbor"] for rule in named]
    raise ValueError("FRR cannot combine these rules. Name one neighbor in all of them, or put the rules that only "
                     "refuse a neighbor first")


def _filters(plan, instance):
    bindings, older = {family: [] for family in FAMILIES}, plan.legacy_labels
    active = families(instance) if instance else []
    for path, (decision, name, bind) in FILTERS.items():
        enabled, known = [], set()
        for row in sorted(plan.rows.get(path, []), key=lambda row: row["sequence"]):
            plan.daemon[path, row[".id"]] = "ldpd"
            plan.unique(path, "sequence", row["sequence"])
            family = "ipv6" if ":" in row.get("prefix", "") else "ip" if "prefix" in row or older else None
            if not row["disabled"] and (not instance or instance["disabled"] or family and family not in active):
                raise ValueError("An LDP filter requires an LDP instance with the address family of its prefix")
            what = row.get("prefix"), row["exact-match"], row.get("neighbor")
            if not row["disabled"] and what not in known:
                # The first rule about something decides. FRR does not take a second one.
                known.add(what)
                enabled.append(row)
        for family, word in (("ip", ""), ("ipv6", "ipv6 ")):
            fit, every = _about(enabled, family), EVERY[family]
            if not fit or family not in active or older and family == "ipv6" and not any("prefix" in row for row in fit):
                continue
            listed = name.replace("4", "6") if family == "ipv6" else name
            rules, peers = (_older if older else _divide)(fit, decision, *(() if older else (every,)))
            numbers = [row["sequence"] for row in rules]
            if not older and LAST in numbers:
                numbers = range(1, len(rules) + 1)
            for row, number in zip(rules, numbers):
                action = "permit" if row[decision] else "deny"
                # Use the FRR prefix ACL syntax, including 0.0.0.0/0 for
                # an all-prefix fallback. Never mix in Cisco wildcard masks.
                target = row.get("prefix", every) + (" exact-match" if row["exact-match"] else "")
                plan.add("ldpd", (), f"{word}access-list {listed} seq {number} {action} {target}")
            if rules and not older and ("prefix" in rules[-1] and rules[-1]["prefix"] != every or rules[-1]["exact-match"]):
                plan.add("ldpd", (), f"{word}access-list {listed} seq {LAST} permit any")
            for place, peer in enumerate(peers, 1):
                plan.add("ldpd", (), f"access-list {listed}-PEER seq {place * 5} " + (
                    peer if peer.endswith(" any") else peer + "/32"))
            if rules or peers:
                bindings[family].append((bind + " " + listed if rules else bind.removesuffix(" for")) + (
                    PEERS[path] + listed + "-PEER" if peers else ""))
    return bindings


def compile_service(plan):
    if len(plan.rows[LDP]) > 1:
        raise ValueError("Only one LDP instance is supported")
    instance = next(iter(plan.rows[LDP]), None)
    bindings = _filters(plan, instance)
    active = families(instance) if instance else []
    contexts = {name: ("mpls ldp", "address-family ipv" + str(FAMILIES[name])) for name in active}
    if instance:
        plan.daemon[LDP, instance[".id"]] = "ldpd"
    if instance and not instance["disabled"]:
        plan.add("ldpd", ("mpls ldp",), "router-id " + instance["lsr-id"])
        if len(active) == 2 and instance.get("preferred-afi") == "ip":
            plan.add("ldpd", ("mpls ldp",), "dual-stack transport-connection prefer ipv4")
    for name, host in zip(active, instance["transport-addresses"].split(",") if instance else ()):
        if not instance["disabled"]:
            plan.add("ldpd", contexts[name], "discovery transport-address " + host)
            if instance.get("use-explicit-null"):
                plan.add("ldpd", contexts[name], "label local advertise explicit-null")
            for command in bindings[name]:
                plan.add("ldpd", contexts[name], command)
            for row in plan.rows.get(NEIGHBOR, []):
                if not row["disabled"] and (":" in row["transport"]) == (name == "ipv6"):
                    plan.add("ldpd", contexts[name], f"neighbor {row['transport']} targeted")
        for row in plan.rows[INTERFACE]:
            if row["disabled"] or instance["disabled"] or name not in families(row, instance):
                continue
            for device in devices(row):
                scope = (*contexts[name], "interface " + device)
                plan.add("ldpd", scope, "")
                for key, text, default in (("hello-interval", "interval", HELLO), ("hold-time", "holdtime", HOLD)):
                    if row.get(key, default) != default:
                        plan.add("ldpd", scope, f"discovery hello {text} {row[key]}")
    for path, key in ((INTERFACE, "interface"), (NEIGHBOR, "transport")):
        for row in plan.rows.get(path, []):
            for value in [row[key]] if path == NEIGHBOR else [] if row["disabled"] else devices(row):
                plan.unique(path, key, value)
            plan.daemon[path, row[".id"]] = "ldpd"
            if not row["disabled"] and (instance is None or instance["disabled"]):
                raise ValueError("An LDP discovery interface requires a matching LDP instance" if path == INTERFACE else
                                 "An LDP neighbor requires an enabled LDP instance")
            if not row["disabled"] and not set(families(row) if row.get("afi") else active) & set(active):
                raise ValueError("The LDP instance does not use the address family of this interface")
            if path == NEIGHBOR and not row["disabled"] and ("ipv6" if ":" in row[key] else "ip") not in active:
                raise ValueError("The LDP instance does not use the address family of this neighbor")


def sessions(vty, item):
    """The peers that ldpd knows, one row for each."""
    try:
        found = json.loads(vty("ldpd", "show mpls ldp neighbor detail json") or "{}")
        sources = json.loads(vty("ldpd", "show mpls ldp discovery json") or "{}").get("adjacencies", [])
    except json.JSONDecodeError:
        return []
    rows = []
    for peer, info in found.items():
        transport, local = info.get("tcpRemoteAddress", ""), info.get("tcpLocalAddress", "")
        state = str(info.get("state", "")).lower()
        kinds = {entry.get("type") for entry in sources if entry.get("neighborId") == peer}
        rows.append(item((peer, transport), {
            "peer": peer, "transport": transport or peer, "local-transport": local, "session-state": state,
            "used-afi": "ipv6" if ":" in transport else "ip", "uptime": info.get("upTime", ""),
            "operational": state == "operational", "passive": info.get("tcpLocalPort") == 646,
            "send-targeted": "targeted" in kinds, "dynamic": True, "disabled": False, "state": "daemon running"}))
    return rows


def neighbors(saved, live):
    """The configured peers with what ldpd says about them, then the peers it found by itself."""
    rows = []
    for row in saved:
        found = next((peer for peer in live if row["transport"] in (peer["transport"], peer["peer"])), None)
        if found and not row["disabled"]:
            live = [peer for peer in live if peer is not found]
            row = {**found, **row, "dynamic": False}
        rows.append(row)
    return rows + live
