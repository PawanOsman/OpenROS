# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Compile named RouterOS-style route selection and RPKI records into FRR policy.

A selector restricts advertisements of eligible routes. It cannot cause FRR
to advertise a path which is not in its export candidate set. Prefix-only
chains retain the original renderer to keep saved configurations readable.
"""
from collections import defaultdict
from hashlib import sha256
import ipaddress as ip
import json
import re

import openros_routing_language as language

SELECT = "routing/filter/select-rule"
NUM = "routing/filter/num-set"
COMM = "routing/filter/community-list"
EXT = "routing/filter/community-ext-list"
LARGE = "routing/filter/community-large-list"
RPKI = "routing/rpki"
SESSION = RPKI + "/session"
COMMUNITIES = {COMM: ("bgp-communities", "community", "ORC_"),
               EXT: ("bgp-ext-communities", "extcommunity", "ORE_"),
               LARGE: ("bgp-large-communities", "large-community", "ORL_")}
SPECS = {
    SELECT: "*chain type *do-where comment",
    NUM: "*set *range comment",
    **{key: "*name type communities regexp comment" for key in COMMUNITIES},
    RPKI: ("*group *address #port *#preference refresh-interval retry-interval expire-interval vrf source-address comment "
           "!cache-state !?selected !active-source-address !active-refresh-interval !active-retry-interval "
           "!active-expire-interval !?timers-in-sync !vrf-ipv4-prefixes !vrf-ipv6-prefixes"),
}
SCHEMAS = {SESSION: ("", "!group !vrf !address !port !preference !state !mode !?selected !source-address "
                      "!refresh-interval !retry-interval !expire-interval !vrf-ipv4-prefixes !vrf-ipv6-prefixes")}
# What a peer may send, by the name of a list of communities.
TESTS = {f"input-{verb}-{kind}": path for verb in ("filter", "accept") for kind, path in (
    ("communities", COMM), ("ext-communities", EXT), ("large-communities", LARGE))}
HINTS = {
    SELECT: "Assign one do-where filter chain to each selection chain. Bind output-selection-policy and optionally output-filter to a BGP connection or template. Both must permit the FRR export candidate.",
    NUM: "Unsigned 32-bit numbers or inclusive ranges separated by commas. Match dst-len in NAME or bgp-as-path ^[[:NAME:]]$ in a filter rule.",
    COMM: "AS:value pairs or well-known names. Use any-list, equal-list, includes-list or subset-list. For any-list a separate type=regexp list may use e.g. ^65000:[0-9]+$.",
    EXT: "Comma-separated rt:AS:value or soo:AS:value labels. Use any-list, equal-list, includes-list or subset-list.",
    LARGE: "Comma-separated ASN:value:value labels. Use any-list, equal-list, includes-list or subset-list.",
    RPKI: "RTR over TCP to a trusted numeric unicast IPv4 or IPv6 cache. One group per VRF, with shared timers and distinct preferences. Optional source-address is for IPv4 transport. Set an input filter to enforce validation on default-VRF BGP peers.",
    SESSION: "Live cache endpoints and connection status reported by bgpd. Selected is the connected preference. "
             "Timers and prefix counts apply to the VRF. Expire interval is the configured lifetime.",
}
DEFAULTS = {
    SELECT: {"type": "do-where"},
    NUM: {},
    **{path: {"type": "communities"} for path in COMMUNITIES},
    RPKI: {"port": 323, "refresh-interval": 3600, "retry-interval": 600, "expire-interval": 7200},
}
NUMBERS = {"port": (1, 65535), "preference": (1, 255), "refresh-interval": (1, 86400),
           "retry-interval": (1, 7200), "expire-interval": (600, 172800)}
NAME = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}"
WELL_KNOWN = {f"65535:{n}": value for n, value in enumerate((
    "graceful-shutdown", "accept-own", "route-filter-translated-v4", "route-filter-v4",
    "route-filter-translated-v6", "route-filter-v6", "llgr-stale", "no-llgr", "accept-own-nexthop"))}
WELL_KNOWN.update({"65535:666": "blackhole", "65535:65281": "no-export", "65535:65282": "no-advertise",
                   "65535:65283": "local-AS", "65535:65284": "no-peer"})
ALIASES = {label.lower(): number for number, label in WELL_KNOWN.items()}
ALIASES["no-export-subconfed"] = "65535:65283"


def _ranges(value):
    parts = str(value).split(",")
    if len(parts) > 32:
        raise ValueError("Use at most 32 number ranges in one record")
    for field in parts:
        match = re.fullmatch(r"([0-9]{1,10})(?:\s*-\s*([0-9]{1,10}))?", field.strip())
        if not match or not int(match[1]) <= int(match[2] or match[1]) <= 4294967295:
            raise ValueError("Expected unsigned 32-bit numbers and ascending ranges")
        yield int(match[1]), int(match[2] or match[1]), bool(match[2])


def _pattern(path, value):
    """Accept only a fixed sequence of numeric fields. Never forward arbitrary regex."""
    if not isinstance(value, str) or len(value) > 96 or not value.startswith("^") or not value.endswith("$"):
        raise ValueError("Use an anchored numeric community pattern")
    parts = value[1:-1].split(":")
    if len(parts) != (2 if path == COMM else 3):
        raise ValueError("Incorrect number of fields in community pattern")
    if path == EXT and parts.pop(0) not in ("rt", "soo"):
        raise ValueError("An extended pattern starts with ^rt: or ^soo:")
    for field in parts:
        if field not in ("[0-9]+", ".*") and not re.fullmatch(r"0|[1-9][0-9]{0,9}", field):
            raise ValueError("A field can be one number, [0-9]+ or .*")
        if field.isdigit() and int(field) > (65535 if path == COMM else 4294967295):
            raise ValueError("Community pattern value out of range")
    matched = value[1:-1].replace(".*", "[0-9]+")
    if path == EXT:
        matched = matched.replace("rt:", "RT:").replace("soo:", "SoO:")
    # "_" is an end or a separator to FRR. vtysh would take "| " for a pipe and leave the whole list out.
    return "_" + matched + "_"


def older_patterns(text):
    """Rendered configuration as earlier releases saved it, with community patterns that vtysh did not take."""
    return re.sub(r"(?m)^(bgp [a-z-]+-list expanded \S+ permit )_(.*)_$", r"\1(^| )\2($| )", text)


class Inconsistent(ValueError):
    """Two values that are right by themselves do not go together. A row can wait until one of them changes."""


def canonical(path, row, target):
    if path == SELECT and row["type"] != "do-where":
        raise ValueError("Use type=do-where with a named filter chain")
    if path == RPKI and row["expire-interval"] <= max(row["refresh-interval"], row["retry-interval"]):
        raise Inconsistent("Cache expiry must exceed both refresh and retry intervals")
    if path == RPKI:
        if ":" in row["address"] and ip.ip_address(row["address"]).is_link_local:
            raise ValueError("Use a non-link-local RTR address")
        if "source-address" in row:
            source = ip.IPv4Address(row["source-address"])
            if (":" in row["address"] or source.is_loopback or source.is_multicast or source.is_unspecified
                    or source.is_link_local or int(source) == 0xffffffff):
                raise ValueError("Use a unicast IPv4 source with an IPv4 cache")
            row["source-address"] = str(source)
    if path == NUM:
        row["range"] = ",".join(f"{lo}-{hi}" if pair else str(lo) for lo, hi, pair in _ranges(row["range"]))
    if path in COMMUNITIES:
        text = row.get("regexp")
        if text is not None and (not isinstance(text, str) or not text or len(text) > 96 or not text.isascii() or not text.isprintable()):
            raise ValueError("Invalid community pattern")
        if row["type"] not in ("communities", "regexp") or (row["type"] == "regexp") != ("regexp" in row):
            raise ValueError("Use communities with literal values or regexp with a constrained numeric pattern")
        if row["type"] == "regexp" and "communities" not in row:
            try:
                _pattern(path, text)
            except ValueError as error:
                raise Inconsistent(str(error)) from None
            return
        values = []
        for token in str(row["communities"]).split(","):
            token = token.strip()
            if path == EXT:
                kind, _, rest = token.partition(":")
                if kind not in ("rt", "soo"):
                    raise ValueError("Expected rt:AS:value or soo:AS:value")
                token = kind + ":" + target(rest)
            else:
                if path == COMM:
                    token = ALIASES.get(token.lower(), token)
                fields = token.split(":")
                if (len(fields) != (2 if path == COMM else 3)
                        or not all(re.fullmatch("[0-9]{1,10}", f) and
                                   int(f) <= (65535 if path == COMM else 4294967295) for f in fields)):
                    raise ValueError("Invalid community number or component count")
                token = ":".join(str(int(f)) for f in fields)
            values.append(token)
        if not 1 <= len(values) <= 32 or len(set(values)) != len(values):
            raise ValueError("Specify 1 to 32 distinct communities")
        row["communities"] = ",".join(values)
        if "regexp" in row:
            raise Inconsistent("Choose communities or a pattern")


def advanced(text, target):
    """Return typed predicate operands and disposition. Never pass rule strings to FRR."""
    rule = text.strip().removesuffix(";").strip()
    m = re.fullmatch(r"if\s*\(\s*([^()]+?)\s*\)\s*\{\s*(accept|reject)\s*;?\s*\}", rule)
    if not m:
        return None
    cond, decision = m[1], "permit" if m[2] == "accept" else "deny"
    if cond == "active":
        return SELECT, "", decision, "active"
    length = re.fullmatch(r"dst-len\s+in\s+(" + NAME + r")", cond)
    if length:
        return NUM, length[1], decision, "length"
    aspath = re.fullmatch(r"bgp-as-path\s+(\^?)\[\[:(" + NAME + r"):\]\](\$?)", cond)
    if aspath:
        return NUM, aspath[2], decision, "as" + aspath[1] + aspath[3]
    state = re.fullmatch(r"rpki\s*==\s*(valid|invalid|unknown|notfound)", cond)
    if state:
        return RPKI, state[1], decision, "state"
    comm = re.fullmatch(r"(bgp-(?:large-|ext-)?communities)\s+(any|equal|includes|subset)(-list)?\s+(.+)", cond)
    if comm:
        path = next(p for p, (key, _, _) in COMMUNITIES.items() if key == comm[1])
        if comm[3]:
            if not re.fullmatch(NAME, comm[4]):
                raise ValueError("Expected the name of a community list")
            return path, comm[4], decision, comm[2] + "-list"
        inline = {"type": "communities", "communities": comm[4]}
        canonical(path, inline, target)
        return path, inline["communities"], decision, comm[2]
    return None


def actions(text, target):
    """Compile typed route mutations. A rule without 'accept' continues to the next rule."""
    rule = text.strip().removesuffix(";").strip()
    conditional = re.fullmatch(r"if\s*\(\s*([^(){}]+?)\s*\)\s*\{([^{}]+)\}", rule)
    block = conditional[2].strip() if conditional else rule
    if not re.match(r"^(?:set|unset|append)\s", block):
        return rule, (), None, False
    parts = [s.strip() for s in block.removesuffix(";").split(";")]
    terminal = parts[-1] == "accept"
    if terminal:
        parts.pop()
    if not 1 <= len(parts) <= 12:
        raise ValueError("Use at most 12 set, append or unset operations before accept")
    directions = set()
    commands = {}
    numeric = {"bgp-local-pref": "local-preference", "bgp-weight": "weight",
               "bgp-med": "metric", "bgp-out-med": "metric"}
    for part in parts:
        match = re.fullmatch(r"(set|unset|append)\s+([a-z-]+)(?:\s+(.+))?", part)
        if not match:
            raise ValueError("Use set, append or unset followed by an optional final accept")
        op, field, token = match.groups()
        if (op == "unset") != (token is None):
            raise ValueError("Only unset omits the assigned value")
        if field in numeric and op == "set":
            key = numeric[field]
            if (not re.fullmatch(r"[+-]?[0-9]{1,10}", token) or abs(int(token)) > 4294967295
                    or token[0] in "+-" and (key == "weight" or int(token) == 0)):
                raise ValueError("Expected a 32-bit value or nonzero metric or local preference adjustment")
            value = (token[0] if token[0] in "+-" else "") + str(abs(int(token)))
            if field in ("bgp-med", "bgp-weight"):
                directions.add("input-filter")
            elif field == "bgp-out-med":
                directions.add("output-filter")
        elif field == "bgp-origin" and op == "set" and token in ("igp", "egp", "incomplete"):
            key, value = "origin", token
        elif field in ("bgp-communities", "bgp-large-communities"):
            path = COMM if field == "bgp-communities" else LARGE
            key = COMMUNITIES[path][1]
            if op == "unset":
                value = "none"
            else:
                record = {"type": "communities", "communities": token}
                canonical(path, record, target)
                value = record["communities"].replace(",", " ") + (" additive" if op == "append" else "")
        elif field == "bgp-ext-communities" and op in ("unset", "append"):
            key = "extcommunity"
            if op == "unset":
                value = "none"
            else:
                record = {"type": "communities", "communities": token}
                canonical(EXT, record, target)
                components = [item.split(":", 1) for item in record["communities"].split(",")]
                if len({kind for kind, _ in components}) != 1:
                    raise ValueError("Append one extended community type per rule")
                value = components[0][0] + " " + " ".join(v for _, v in components)
        else:
            raise ValueError("Unsupported BGP attribute change or operation")
        if key in commands:
            raise ValueError("Set each BGP attribute once per rule")
        commands[key] = f"set {key} {value}"
    if len(directions) > 1:
        raise ValueError("Separate input and output BGP attribute changes")
    predicate = "if (" + conditional[1] + ") { accept }" if conditional else "accept"
    return predicate, tuple(commands.values()), next(iter(directions), None), not terminal


def plain(rule, prefix_rule, target):
    """Whether a rule has one of the simple forms, which keep the rendering they always had."""
    try:
        predicate = actions(rule, target)[0]
        if not advanced(predicate, target):
            prefix_rule(predicate)
    except ValueError:
        return False
    return True


class Every:
    """The chains that a single rule can name while it is checked."""
    __contains__ = staticmethod(lambda name: True)
    __getitem__ = staticmethod(lambda name: ())


class Names:
    """What the rules of a filter refer to. Without an owner everything is there, for the check of a single rule."""
    def __init__(self, target, owner=None):
        self.target, self.owner, self.made = target, owner, set()
        self.chains = owner.texts if owner else Every()

    def make(self, lead, parts, *lines):
        """A list with a name that follows from its content."""
        name = language.named(lead, *parts)
        if self.owner and name not in self.made:
            self.made.add(name)
            for line in lines:
                self.owner.plan.add("bgpd", (), line.replace("NAME", name, 1))
        return name

    def prefixes(self, version, lines):
        word = "ip" if version == 4 else "ipv6"
        return self.make("ORP", (version, *lines), *(f"{word} prefix-list NAME seq {place} permit {line}" for place, line in enumerate(lines, 1)))

    def path(self, regex):
        return self.make("ORA", (regex,), "bgp as-path access-list NAME permit " + regex)

    def path_regex(self, pattern):
        return language.path_regex(pattern, self.intervals, _as_tokens)

    def networks(self, name):
        if not language.NAME.fullmatch(name):
            raise ValueError("dst is compared with a network or the name of an address list")
        return self.owner.listed_networks.get(name, []) if self.owner else [ip.ip_network("0.0.0.0/0"), ip.ip_network("::/0")]

    def carried(self, source, version):
        """The networks of the routes from the kernel that BGP takes over from a source."""
        rows = [row for path in ("routing/bgp/connection", "routing/bgp/vpn") for row in self.owner.plan.rows.get(path, ())] if self.owner else []
        found = {net for row in rows for net in json.loads(row.get("carried", "{}")).get(source, ()) if (":" in net) == (version == 6)}
        return sorted(found, key=lambda net: (ip.ip_network(net), net))

    def there(self, path, name, what):
        if self.owner and False not in self.owner.sets.get((path, name), ()):
            raise ValueError(f"there is no active {what} {name}")

    def intervals(self, name):
        self.there(NUM, name, "number list")
        return self.owner.intervals[name] if self.owner else [(1, 1)]

    def validated(self):
        if self.owner and not self.owner.rpki:
            raise ValueError("Enable an RPKI cache before matching validation state")

    def own_as(self):
        if not self.owner:
            return 1
        found = {row["as"] for path in ("instance", "connection", "template") for row in self.owner.plan.rows.get("routing/bgp/" + path, [])
                 if row.get("as") and not row["disabled"]}
        if len(found) != 1:
            raise ValueError("bgp-path-prepend needs one AS number for all BGP connections")
        return found.pop()

    def tokens(self, path, value):
        record = {"type": "communities", "communities": value}
        canonical(path, record, self.target)
        return record["communities"].split(",")

    def community(self, name, how, value):
        path = next(path for path, (key, _, _) in COMMUNITIES.items() if key == name)
        _, command, _ = COMMUNITIES[path]
        compare, _, source = how.partition("-")
        if compare not in ("any", "equal", "includes", "subset") or source not in ("", "list", "regexp") or not value:
            raise ValueError(f"{name} is compared by any, equal, includes or subset")
        if source == "regexp":
            if compare not in ("any", "subset"):
                raise ValueError(f"FRR has a pattern of {name} for any and for subset only")
            regex = language.member_regex(value, path == EXT, compare == "subset")
            return f"match {command} " + self.make("ORX", (path, regex), f"bgp {command}-list expanded NAME permit {regex}")
        if source:
            if not language.NAME.fullmatch(value):
                raise ValueError("Expected the name of a community list")
            self.there(path, value, "community list")
        else:
            value = ",".join(self.tokens(path, value))
        ident = language.named("", path, how, value)[1:]
        if not self.owner or (path, ident) in self.made:
            return f"match {command} ORX_{ident}" + {"equal": " exact-match", "any": " any"}.get(compare, "")
        self.made.add((path, ident))
        return self.owner._community_match(path, value, how, ident)

    def change(self, name, verb, value="", pattern=""):
        """The commands that change the communities of a route. Each needs an entry of its own."""
        path = next(path for path, (key, _, _) in COMMUNITIES.items() if key == name)
        command = COMMUNITIES[path][1]
        if verb == "filter":
            raise ValueError(f"FRR cannot keep a part of {name}")
        if verb == "unset" or (verb, value) == ("delete", "all"):
            return [f"set {command} none"]
        if verb == "delete":
            word = {COMM: "comm-list", EXT: "extended-comm-list", LARGE: "large-comm-list"}[path]
            if value == "regexp" or path == EXT and value in ("rt", "soo"):
                regex = language.member_regex(pattern if value == "regexp" else value + ":.*", path == EXT)
                made = self.make("ORX", (path, regex), f"bgp {command}-list expanded NAME permit {regex}")
            elif value == "other":
                raise ValueError(f"FRR cannot delete the other values of {name}")
            else:
                tokens = [*WELL_KNOWN] if path == COMM and value == "wk" else self.tokens(path, value)
                made = self.make("ORX", (path, "delete", *tokens),
                                 *(f"bgp {command}-list standard NAME permit {_community_text(path, token)}" for token in tokens))
            return [f"set {word} {made} delete"]
        if path != EXT and ":" not in value and language.NAME.fullmatch(value) and value.lower() not in ALIASES:
            self.there(path, value, "community list")
            tokens = self.owner.values[path, value] if self.owner else ["1:1"]
            if not tokens:
                raise ValueError("a list of patterns cannot be added to a route")
        else:
            tokens = self.tokens(path, value)
        if path != EXT:
            return [f"set {command} " + " ".join(tokens) + (" additive" if verb == "append" else "")]
        # FRR adds to the extended communities a route has.
        kinds = {kind: [token.split(":", 1)[1] for token in tokens if token.startswith(kind + ":")] for kind in ("rt", "soo")}
        return (["set extcommunity none"] if verb == "set" else []) + [
            f"set extcommunity {kind} " + " ".join(found) for kind, found in kinds.items() if found]


def _rpki(plan):
    settings = {}
    for row in plan.rows.get(RPKI, []):
        vrf = row.get("vrf", "default")
        plan.unique(RPKI, "preference", (vrf, row["preference"]))
        plan.unique(RPKI, "endpoint", (vrf, row["address"], row["port"]))
        if row["disabled"]:
            continue
        context = ("rpki",) if vrf == "default" else ("vrf " + vrf, "rpki")
        observed = tuple(row[k] for k in ("group", "refresh-interval", "retry-interval", "expire-interval"))
        if vrf not in settings:
            settings[vrf] = observed
            for field, seconds in zip(("polling_period", "retry_interval", "expire_interval"), observed[1:]):
                plan.add("bgpd", context, f"rpki {field} {seconds}")
        if settings[vrf] != observed:
            raise ValueError("Enabled RPKI caches must share one group and timers within each VRF")
        legacy = (plan.legacy_cache and ":" not in row["address"]
                  and not {"source-address", "vrf", "comment"} & row.keys())
        mode = "" if legacy else "tcp "
        source = " source " + row["source-address"] if "source-address" in row else ""
        plan.add("bgpd", context, f"rpki cache {mode}{row['address']} {row['port']}{source} preference {row['preference']}")
    return settings.get("default")


def sessions(show, rows, item):
    known = defaultdict(dict)
    for row in rows:
        if not row["disabled"]:
            known[row.get("vrf", "default")][row["address"], str(row["port"]), row["preference"]] = row["group"]
    result = []
    for vrf, endpoints in known.items():
        suffix = " json" if vrf == "default" else " vrf " + vrf + " json"

        def read(command):
            data = show("bgpd", "show rpki " + command + suffix)
            return data if isinstance(data, dict) else {}

        def indexed(records):
            index = {}
            for record in records:
                if not isinstance(record, dict) or record.get("mode") != "tcp":
                    continue
                try:
                    key = str(ip.ip_address(record["host"])), str(int(record["port"])), int(record["preference"])
                except (KeyError, ValueError, TypeError):
                    continue
                if key in endpoints:
                    index[key] = record
            return index

        current = read("cache-connection")
        connections = indexed(current.get("connections", []))
        config = read("configuration")
        # FRR suppresses the entire connections array when there is no
        # synchronized group. Retain observed disconnected and standby caches.
        servers = indexed(read("cache-server").get("servers", []))
        stats = {}
        if any(row.get("state") == "connected" for row in connections.values()):
            try:
                stats = read("prefix-count")
            except ValueError:
                pass  # Establishing a cache precedes its initial prefix sync.
        for identity, group in endpoints.items():
            if identity not in connections and identity not in servers:
                continue
            host, port, preference = identity
            state = connections.get(identity, {}).get("state")
            if not state:
                state = "disabled" if config.get("enabled") is False else "unsynchronized"
            selected = state == "connected" and current.get("connectedGroup") == preference
            result.append(item(identity if vrf == "default" else (vrf, *identity),
                               {"group": group, "vrf": vrf, "address": host, "port": int(port),
                                "preference": preference, "state": state, "mode": "tcp", "selected": selected,
                                "source-address": servers.get(identity, {}).get("source"),
                                "refresh-interval": config.get("pollingPeriodSeconds"),
                                "retry-interval": config.get("retryIntervalSeconds"),
                                "expire-interval": config.get("expireIntervalSeconds"),
                                "vrf-ipv4-prefixes": stats.get("ipv4PrefixCount"),
                                "vrf-ipv6-prefixes": stats.get("ipv6PrefixCount")}))
    return result


def _digits(first, last):
    """Cover a same-width decimal interval by disjoint digit classes."""
    if first == last:
        yield first
        return
    if first[0] == last[0]:
        for suffix in _digits(first[1:], last[1:]):
            yield first[0] + suffix
        return
    lo, hi = int(first[0]), int(last[0])
    zeros, nines = "0" * (len(first) - 1), "9" * (len(first) - 1)
    if first[1:] != zeros:
        for suffix in _digits(first[1:], nines):
            yield first[0] + suffix
        lo += 1
    if last[1:] != nines:
        for suffix in _digits(zeros, last[1:]):
            yield last[0] + suffix
        hi -= 1
    if lo <= hi:
        yield (str(lo) if lo == hi else f"[{lo}-{hi}]") + "[0-9]" * len(zeros)


def _as_tokens(lo, hi):
    # Split by digit width to prevent partial ASN and leading-zero matches.
    for width in range(len(str(lo)), len(str(hi)) + 1):
        start = max(lo, 10 ** (width - 1) if width > 1 else 0)
        finish = min(hi, 10 ** width - 1)
        yield from _digits(str(start), str(finish))


def _community_text(path, token):
    return token.replace(":", " ", 1) if path == EXT else token


def _community_display(path, token):
    if path == COMM:
        return WELL_KNOWN.get(token, token)
    if path == EXT:
        return token.replace("rt:", "RT:").replace("soo:", "SoO:").replace(".", "[.]")
    return token


class Chains:
    def __init__(self, plan, key, prefix_rule, target):
        self.plan = plan
        self.filters = defaultdict(set)
        self.selectors = {}
        self.sets = defaultdict(set)
        self.values = defaultdict(list)
        self.patterns = set()
        self.intervals = defaultdict(list)
        self.active = set()
        self.as_lists = {}
        self.regex_count = 0
        self.combined = {}
        self.maps = set()
        self.unmet = set()  # chains that a row names and that have no rule
        self.family = {}
        self.prefixes = defaultdict(list)
        self.rip_lists = set()
        self.vpn_lists = set()
        self.changes = set()
        self.direction = {}
        rows = plan.rows
        self.texts = defaultdict(list)
        self.listed_networks = {}
        for row in sorted(rows[key], key=lambda row: row["sequence"]):
            if not row["disabled"]:
                self.texts[row["chain"]].append(row["rule"])
                for name, nets in json.loads(row.get("listed", "{}")).items():
                    self.listed_networks[name] = [ip.ip_network(net) for net in nets]
        self.general = {row["chain"] for row in rows[key] if not row["disabled"] and not plain(row["rule"], prefix_rule, target)}
        self.names, self.compiled = Names(target, self), {}
        for path in SPECS:
            for row in rows.get(path, []):
                plan.daemon[path, row[".id"]] = "bgpd"
        self.rpki = rpki = _rpki(plan)
        for path, (_, command, lead) in COMMUNITIES.items():
            for row in rows.get(path, []):
                name = row["name"]
                self.sets[path, name].add(row["disabled"])
                if row["disabled"]:
                    continue
                if row["type"] == "regexp":
                    if self.values[path, name]:
                        raise ValueError("Separate numeric patterns and literal communities into different lists")
                    pattern = _pattern(path, row["regexp"])
                    plan.unique(path, "community pattern", (name, pattern))
                    self.patterns.add((path, name))
                    plan.add("bgpd", (), f"bgp {command}-list expanded {lead}{name} permit {pattern}")
                    continue
                if (path, name) in self.patterns:
                    raise ValueError("Separate numeric patterns and literal communities into different lists")
                for token in row["communities"].split(","):
                    plan.unique(path, "community value", (name, token))
                    self.values[path, name].append(token)
                    token = _community_text(path, token)
                    plan.add("bgpd", (), f"bgp {command}-list standard {lead}{name} permit {token}")
        for row in rows.get(NUM, []):
            name = row["set"]
            self.sets[NUM, name].add(row["disabled"])
            if row["disabled"]:
                continue
            for lo, hi, _ in _ranges(row["range"]):
                self.intervals[name].append((lo, hi))
                if lo > 32:
                    continue
                hi = min(32, hi)
                match = "0.0.0.0/0" + (f" ge {lo}" if lo else "")
                if hi and (hi < 32 or not lo):
                    match += f" le {hi}"
                plan.add("bgpd", (), f"ip prefix-list ORN_{name} seq {lo+1} permit {match}")
        for intervals in self.intervals.values():
            intervals.sort()
            if any(b[0] <= a[1] for a, b in zip(intervals, intervals[1:])):
                raise ValueError("Overlapping ranges in one numeric set")
        predicates, mutations = {}, {}
        continuing = set()
        for row in rows[key]:
            name = row["chain"]
            plan.unique(key, "chain sequence", (name, row["sequence"]))
            self.filters[name].add(row["disabled"])
            if name in self.general:
                self.maps.add(name)
                if not row["disabled"] and re.search(r"(?:^|[;{}]\s*)(?:set|append|delete|unset)\s", row["rule"].strip()):
                    self.changes.add(name)
                continue
            if row["disabled"] and not plain(row["rule"], prefix_rule, target):
                continue
            predicate, writes, direction, follow = actions(row["rule"], target)
            mutations[row[".id"]] = (predicate, writes, follow)
            if writes and not row["disabled"]:
                self.maps.add(name)
                self.changes.add(name)
                if direction and self.direction.setdefault(name, direction) != direction:
                    raise ValueError("One filter chain cannot change both inbound and outbound attributes")
                if follow:
                    continuing.add(name)
            extra = advanced(predicate, target)
            predicates[row[".id"]] = extra
            if not extra and not row["disabled"]:
                text = prefix_rule(predicate)
                self.prefixes[name].append((row["sequence"], text))
                if not text.endswith(" any"):
                    family = 6 if ":" in text else 4
                    if self.family.setdefault(name, family) != family:
                        raise ValueError("Keep IPv4 and IPv6 prefixes in separate rule chains")
            if extra:
                path, value, _, operation = extra
                if path == SELECT:
                    if not row["disabled"]:
                        self.active.add(name)
                elif path == RPKI:
                    if not row["disabled"] and not rpki:
                        raise ValueError("Enable an RPKI cache before matching validation state")
                elif path == NUM or operation.endswith("-list"):
                    statuses = self.sets[path, value]
                    if not statuses or not row["disabled"] and False not in statuses:
                        raise ValueError("A referenced routing set is missing or disabled")
                    if not row["disabled"] and operation == "length" and self.intervals[value][-1][1] > 32:
                        raise ValueError("Use an IPv4 length set within 0..32 for dst-len")
                if not row["disabled"]:
                    self.maps.add(name)
        for row in rows.get(SELECT, []):
            self.require(row["do-where"], row["disabled"])
            if row["do-where"] in self.changes:
                raise ValueError("Keep attribute changes in the output filter, outside the selection chain")
            plan.unique(SELECT, "selection chain", row["chain"])
            self.selectors[row["chain"]] = row
        for row in rows[key]:
            if row["disabled"]:
                continue
            name, seq = row["chain"], row["sequence"]
            if name in self.general:
                continue
            if self.family.get(name) == 6 and name not in self.maps:
                plan.daemon[key, row[".id"]] = "ripngd"
                continue
            if name not in self.maps:
                plan.add("bgpd", (), f"ip prefix-list OR_{name} seq {seq} " + prefix_rule(row["rule"]))
                continue
            if seq > 65535 or seq == 65535 and name in continuing:
                raise ValueError("Route-map sequences end at 65535, reserved for default deny when continuing")
            predicate, writes, follow = mutations[row[".id"]]
            extra = predicates[row[".id"]]
            if extra:
                path, value, decision, operation = extra
                if path == SELECT:
                    match = ""  # FRR's ordinary outbound path is already the selected route.
                elif path == NUM and operation.startswith("as"):
                    match = self._as_match(value, operation)
                elif path == NUM:
                    if self.family.get(name) == 6:
                        raise ValueError("Match dst-len with a number set in IPv4 chains only")
                    match = "match ip address prefix-list ORN_" + value
                elif path == RPKI:
                    match = "match rpki " + ("notfound" if value == "unknown" else value)
                else:
                    match = self._community_match(path, value, operation, row[".id"][1:])
            else:
                decision, body = prefix_rule(predicate).split(" ", 1)
                match = ""
                if body != "any":
                    prefix, word = "ORP_" + row[".id"][1:], "ipv6" if ":" in body else "ip"
                    plan.add("bgpd", (), f"{word} prefix-list {prefix} seq 1 permit {body}")
                    match = f"match {word} address prefix-list " + prefix
            ctx = (f"route-map ORM_{name} {decision} {seq}",)
            plan.add("bgpd", ctx, match)
            for command in writes:
                plan.add("bgpd", ctx, command)
            if follow:
                plan.add("bgpd", ctx, "on-match next")
        for name in sorted(continuing):
            plan.add("bgpd", (f"route-map ORM_{name} deny 65535",), "")

    def map(self, chain, daemon="bgpd", version=None, source=None):
        """The route map of a chain for one daemon, which is written when it is first asked for."""
        name = "ORM_" + chain
        if daemon != "bgpd" and not self.plan.legacy_external:
            name = "ORS_" + "_".join(filter(None, (f"{daemon}{version}", source, chain)))
        elif chain not in self.general:
            return name
        if name not in self.compiled:
            program = language.Program(self.names, daemon, version, source)
            for entry, lines in [*program.lines(chain)]:
                for line in lines or [""]:
                    self.plan.add("bgpd", (f"route-map {name} {entry}",), line)
            self.compiled[name] = program.directions
        return name

    def _as_match(self, name, operation):
        key = name, operation
        if key not in self.as_lists:
            acl = "ORA_" + sha256((name + "/" + operation).encode()).hexdigest()[:20]
            self.as_lists[key] = acl
            left, right = "^" if "^" in operation else "_", "$" if "$" in operation else "_"
            for lo, hi in self.intervals[name]:
                for pattern in _as_tokens(lo, hi):
                    self.regex_count += 1
                    if self.regex_count > 4096:
                        raise ValueError("AS number sets require more than 4096 FRR expressions")
                    self.plan.add("bgpd", (), f"bgp as-path access-list {acl} permit {left}{pattern}{right}")
        return "match as-path " + self.as_lists[key]

    def _community_match(self, path, value, operation, ident):
        _, command, lead = COMMUNITIES[path]
        if operation == "any-list":
            return f"match {command} {lead}{value}"
        if operation.endswith("-list"):
            if (path, value) in self.patterns:
                raise ValueError("Pattern lists can only be used with any-list")
            tokens = self.values[path, value]
        else:
            tokens = value.split(",")
        # Separate per-rule lists preserve the original any-list membership semantics.
        generated = "ORX_" + ident
        compare = operation.removesuffix("-list")
        body = " ".join(_community_text(path, token) for token in tokens)
        if len(tokens) > 64 or len(body) > 1200:
            raise ValueError("An exact, subset or all-members predicate is too large")
        if compare == "subset":
            options = "(" + "|".join(_community_display(path, token) for token in tokens) + ")"
            expr = "^" + options + "( " + options + ")*$"
            if len(expr) > 1400:
                raise ValueError("Reduce the size of this subset list")
            self.plan.add("bgpd", (), f"bgp {command}-list expanded {generated} permit {expr}")
        else:
            self.plan.add("bgpd", (), f"bgp {command}-list standard {generated} permit {body}")
        suffix = {"equal": " exact-match", "any": " any"}.get(compare, "")
        return f"match {command} {generated}{suffix}"

    def _intersection(self, selector, output):
        pair = selector, output
        if pair not in self.combined:
            # A deny from a called map terminates evaluation. A permitted first
            # stage continues to the second. Prefix-list misses are final denies.
            name = "ORS_" + sha256((selector + "/" + output).encode()).hexdigest()[:20]
            self.combined[pair] = name
            for index, chain in enumerate(pair):
                ctx = (f"route-map {name} permit {10 + index * 20}",)
                if chain in self.maps:
                    self.plan.add("bgpd", ctx, "call " + self.map(chain))
                else:
                    self.plan.add("bgpd", ctx, "match ip address prefix-list OR_" + chain)
                if index == 0:
                    self.plan.add("bgpd", ctx, "on-match goto 30")
                    self.plan.add("bgpd", (f"route-map {name} deny 20",), "")
        return self.combined[pair]

    def require(self, name, disabled):
        """A chain without a rule that is on lets no route pass, as on the original. Its user runs all the same."""
        if not self.filters[name] or not disabled and False not in self.filters[name]:
            self.unmet.add(name)
            if not disabled:
                self.general.add(name)
                self.maps.add(name)

    def resolve(self, row, families=("ip",)):
        result = dict(row)
        for direction in ("input-filter", "output-filter"):
            if direction in result:
                self.require(result[direction], row["disabled"])
                if self.family.get(result[direction]) == 6 and "ipv6" not in families:
                    raise ValueError("Use IPv4 filter chains on this BGP address family")
                wrong = self.direction.get(result[direction], direction) != direction
                if result[direction] in self.general and not row["disabled"]:
                    wrong = self.compiled[self.map(result[direction])].keys() - {direction}
                if wrong:
                    raise ValueError("The filter changes attributes in the wrong direction")
                if result[direction] in self.active:
                    raise ValueError("The active predicate is limited to output selection chains")
        if "output-selection-policy" in row:
            selector = self.selected(row["output-selection-policy"], row["disabled"])
            if "ipv6" in families:
                raise ValueError("Output selection applies to IPv4 sessions only")
            if self.family.get(selector) == 6:
                raise ValueError("Output selection requires IPv4 rules")
            if "output-filter" in row and not row["disabled"]:
                result["output-filter"] = (self._intersection(selector, row["output-filter"]),)
            else:
                result["output-filter"] = selector
        return result

    def selected(self, name, disabled):
        """The chain that a selection rule picks routes with."""
        selector = self.selectors.get(name)
        if not selector or selector["disabled"] and not disabled:
            raise ValueError("Output selection policy is missing or disabled")
        return selector["do-where"]

    def numbers(self, name):
        """The ranges in a list of numbers."""
        if False not in self.sets.get((NUM, name), ()):
            raise ValueError("There is no active list of numbers " + name)
        return self.intervals[name]

    def outgoing(self, ident, selection, chain, version, daemon, source, tag=None):
        """What a protocol announces of the routes of one source, or of its default route when there is none: those that
        the selection picks and the chain accepts, with the tag. Nothing when all go out as they are."""
        chains = [self.selected(selection, False)] if selection else []
        maps = [self.route_map(name, False, version, daemon, source) for name in [*chains, chain] if name] if source else []
        if not tag and len(maps) < 2:
            return maps[0] if maps else ""
        name = "_".join(filter(None, ("ORT", ident, source or "default")))
        if len(maps) == 2:
            first = (f"route-map {name} permit 10",)
            self.plan.add("bgpd", first, "call " + maps[0])
            self.plan.add("bgpd", first, "on-match goto 30")
            self.plan.add("bgpd", (f"route-map {name} deny 20",), "")
        for text in filter(None, ("call " + maps[-1] if maps else "", f"set tag {tag}" if tag else "")):
            self.plan.add("bgpd", (f"route-map {name} permit 30",), text)
        return name

    def carried(self, found, version, through=lambda source: ""):
        """A route map for the routes of the kernel. It lets the networks of each source pass, by the map through() names.

        Its name tells what is in it. So a daemon gets another command, and looks at all routes again, when that changes."""
        clauses = []
        for source, nets in sorted(found.items()):
            fit = [net for net in nets if (":" in net) == (version == 6)]
            if fit:
                clauses.append((self.kernel_list(fit, version), through(source)))
        if not clauses:
            return ""
        name = f"ORK{version}_" + sha256(repr(clauses).encode()).hexdigest()[:12]
        if name not in self.vpn_lists:
            self.vpn_lists.add(name)
            for place, (listed, called) in enumerate(clauses, 1):
                ctx = (f"route-map {name} permit {place * 10}",)
                self.plan.add("bgpd", ctx, f"match {'ipv6' if version == 6 else 'ip'} address prefix-list {listed}")
                if called:
                    self.plan.add("bgpd", ctx, "call " + called)
        return name

    def kernel_list(self, nets, version):
        listed = "ORK_" + sha256(",".join(nets).encode()).hexdigest()[:12]
        if (listed, version) not in self.vpn_lists:
            self.vpn_lists.add((listed, version))
            for seq, net in enumerate(nets, 1):
                self.plan.add("bgpd", (), f"{'ipv6' if version == 6 else 'ip'} prefix-list {listed} seq {seq} permit {net}")
        return listed

    def incoming(self, ident, chain, version, protocol, tag):
        """What goes from a protocol into the routing table: nothing that carries the tag, and the rest through the chain."""
        found = self.route_map(chain, False, version, "zebra", protocol) if chain else ""
        if not tag:
            return found
        name = "ORU_" + ident
        self.plan.add("bgpd", (f"route-map {name} deny 10",), f"match tag {tag}")
        self.plan.add("bgpd", (f"route-map {name} permit 20",), "call " + found if found else "")
        return name

    def attachment(self, name, family="ip"):
        if isinstance(name, tuple):
            return "route-map " + name[0]
        return "route-map " + self.map(name) if name in self.maps else "prefix-list " + self.listed(name, 6 if family == "ipv6" else 4)

    def listed(self, name, version):
        """The prefix list of a chain for one address family. A rule for the other family matches nothing in it."""
        full = "OR_" + name
        if (version == 6 or self.family.get(name) == 6) and (full, version) not in self.vpn_lists:
            self.vpn_lists.add((full, version))
            fit = [(sequence, text) for sequence, text in self.prefixes[name]
                   if text.endswith(" any") or (":" in text) == (version == 6)]
            for sequence, text in fit or [(1, "deny any")]:
                self.plan.add("bgpd", (), f"{'ipv6' if version == 6 else 'ip'} prefix-list {full} seq {sequence} {text}")
        return full

    def outbound(self, ident, chain, asn, count, hidden, withheld, family, carried=()):
        """The output policy of one peer: its filter, prepending, and what only other peers asked for held back."""
        if not count and not hidden and not withheld:
            return chain
        version = 6 if family == "ipv6" else 4
        name = f"ORB_{ident}" + ("_6" if version == 6 else "")
        for place, source in enumerate(sorted(hidden), 1):
            words = {"rip": "ripng", "ospf": "ospf6"}.get(source, source) if version == 6 else source
            if source not in ("dhcp", "vpn"):
                self.plan.add("bgpd", (f"route-map {name} deny {place}",), "match source-protocol " + words)
            nets = [net for net in dict(carried).get(source, ()) if (":" in net) == (version == 6)]
            if nets:
                ctx = (f"route-map {name} deny {place + 20}",)
                self.plan.add("bgpd", ctx, "match source-protocol kernel")
                self.plan.add("bgpd", ctx, f"match {'ipv6' if version == 6 else 'ip'} address prefix-list {self.kernel_list(nets, version)}")
        if withheld:
            word = "ipv6" if version == 6 else "ip"
            for place, net in enumerate(withheld, 1):
                self.plan.add("bgpd", (), f"{word} prefix-list ORG_{ident} seq {place} permit {net}")
            self.plan.add("bgpd", (f"route-map {name} deny 50",), f"match {word} address prefix-list ORG_{ident}")
        ctx = (f"route-map {name} permit 100",)
        if isinstance(chain, tuple):
            self.plan.add("bgpd", ctx, "call " + chain[0])
        elif chain in self.maps:
            self.plan.add("bgpd", ctx, "call " + self.map(chain))
        elif chain:
            self.plan.add("bgpd", ctx, f"match {'ipv6' if version == 6 else 'ip'} address prefix-list " + self.listed(chain, version))
        else:
            self.plan.add("bgpd", ctx, "")
        if count:
            self.plan.add("bgpd", ctx, "set as-path prepend " + " ".join([str(asn)] * count))
        return (name,)

    def inbound(self, peer, chain, row, family):
        """The input policy of one peer: what a list of communities or networks keeps out or lets in, and then its
        filter. row: the settings of the peer with those of its templates."""
        tests = [(key, path, row[key]) for key, path in TESTS.items() if key in row]
        nets = [(key, peer.get(key.removeprefix("input-"), "")) for key in ("input-filter-nlri", "input-accept-nlri") if key in row]
        if not tests and not nets:
            return chain
        version, ident = 6 if family == "ipv6" else 4, peer[".id"][1:]
        name, place = f"ORD_{ident}" + ("_6" if version == 6 else ""), 10
        word = "ipv6" if version == 6 else "ip"
        for key, found in nets:
            listed, kept = f"{'ORNF' if 'filter' in key else 'ORNA'}_{ident}", key.endswith("accept-nlri")
            fit = [net for net in found.split(",") if net and (":" in net) == (version == 6)]
            for seq, net in enumerate(fit, 1):
                reach = "" if net.endswith("/128" if version == 6 else "/32") else " le " + ("128" if version == 6 else "32")
                self.plan.add("bgpd", (), f"{word} prefix-list {listed} seq {seq} permit {net}{reach}")
            if not fit:
                self.plan.add("bgpd", (), f"{word} prefix-list {listed} seq 1 deny any")
            ctx = (f"route-map {name} {'permit' if kept else 'deny'} {place}",)
            self.plan.add("bgpd", ctx, f"match {word} address prefix-list {listed}")
            if kept:
                self.plan.add("bgpd", ctx, f"on-match goto {place + 10}")
                self.plan.add("bgpd", (f"route-map {name} deny {place + 5}",), "")
            place += 10
        for key, path, value in tests:
            statuses = self.sets.get((path, value))
            if not statuses or False not in statuses:
                raise ValueError("There is no active community list " + value)
            _, command, lead = COMMUNITIES[path]
            match = f"match {command} {lead}{value}"
            if key.startswith("input-filter"):
                self.plan.add("bgpd", (f"route-map {name} deny {place}",), match)
            else:
                ctx = (f"route-map {name} permit {place}",)
                self.plan.add("bgpd", ctx, match)
                self.plan.add("bgpd", ctx, f"on-match goto {place + 10}")
                self.plan.add("bgpd", (f"route-map {name} deny {place + 5}",), "")
            place += 10
        ctx = (f"route-map {name} permit {place}",)
        if chain in self.maps:
            self.plan.add("bgpd", ctx, "call " + self.map(chain))
        elif chain:
            self.plan.add("bgpd", ctx, f"match {'ipv6' if version == 6 else 'ip'} address prefix-list " + self.listed(chain, version))
        else:
            self.plan.add("bgpd", ctx, "")
        return (name,)

    def route_map(self, chain, disabled, version, daemon="bgpd", source=None):
        """A chain as a route map, whichever form its rules have. source: the protocol whose routes it gets."""
        self.require(chain, disabled)
        if self.family.get(chain, version) != version:
            raise ValueError("Use a filter chain with prefixes of the same address family")
        if chain in self.maps or chain in self.unmet:
            return "" if disabled else self.map(chain, daemon, version, source)
        name = ("ORV_" if version == 4 else "ORV6_") + chain
        if name not in self.vpn_lists and not disabled:
            self.vpn_lists.add(name)
            self.plan.add("bgpd", (f"route-map {name} permit 10",),
                          f"match {'ipv6' if version == 6 else 'ip'} address prefix-list " + self.listed(chain, version))
        return name

    def vpn_map(self, chain):
        """VPN import and export accept a route-map even for prefix-only filters."""
        return chain[0] if isinstance(chain, tuple) else self.route_map(chain, False, 4)

    def rip_filter(self, chain, proto, disabled):
        family = 6 if proto == "ripng" else 4
        self.require(chain, disabled)
        if chain in self.maps and chain not in self.unmet or self.family.get(chain, family) != family:
            raise ValueError("RIP requires a prefix-only filter matching the instance address family")
        name = f"ORR{family}_{chain}"
        if not disabled and name not in self.rip_lists:
            keyword = "ipv6" if family == 6 else "ip"
            for sequence, text in self.prefixes[chain] or [(1, "deny any")]:
                self.plan.add(proto + "d", (), f"{keyword} prefix-list {name} seq {sequence} {text}")
            self.rip_lists.add(name)
        return name
