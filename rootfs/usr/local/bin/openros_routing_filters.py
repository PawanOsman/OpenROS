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
import re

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
    return "(^| )" + matched + "($| )"


def canonical(path, row, target):
    if path == SELECT and row["type"] != "do-where":
        raise ValueError("Use type=do-where with a named filter chain")
    if path == RPKI and row["expire-interval"] <= max(row["refresh-interval"], row["retry-interval"]):
        raise ValueError("Cache expiry must exceed both refresh and retry intervals")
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
        if row["type"] == "regexp" and "communities" not in row:
            _pattern(path, row.get("regexp"))
            return
        if row["type"] != "communities" or "communities" not in row or "regexp" in row:
            raise ValueError("Use communities with literal values or regexp with a constrained numeric pattern")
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
        self.family = {}
        self.prefixes = defaultdict(list)
        self.rip_lists = set()
        self.vpn_lists = set()
        self.changes = set()
        self.direction = {}
        rows = plan.rows
        for path in SPECS:
            for row in rows.get(path, []):
                plan.daemon[path, row[".id"]] = "bgpd"
        rpki = _rpki(plan)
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
            if self.family.get(row["do-where"]) == 6:
                raise ValueError("Output selection requires IPv4 rules")
            if row["do-where"] in self.changes:
                raise ValueError("Keep attribute changes in the output filter, outside the selection chain")
            plan.unique(SELECT, "selection chain", row["chain"])
            self.selectors[row["chain"]] = row
        for row in rows[key]:
            if row["disabled"]:
                continue
            name, seq = row["chain"], row["sequence"]
            if self.family.get(name) == 6:
                if name in self.maps:
                    raise ValueError("RIPng uses prefix-only chains")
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
                    match = "match ip address prefix-list ORN_" + value
                elif path == RPKI:
                    match = "match rpki " + ("notfound" if value == "unknown" else value)
                else:
                    match = self._community_match(path, value, operation, row[".id"][1:])
            else:
                decision, body = prefix_rule(predicate).split(" ", 1)
                match = ""
                if body != "any":
                    prefix = "ORP_" + row[".id"][1:]
                    plan.add("bgpd", (), f"ip prefix-list {prefix} seq 1 permit {body}")
                    match = "match ip address prefix-list " + prefix
            ctx = (f"route-map ORM_{name} {decision} {seq}",)
            plan.add("bgpd", ctx, match)
            for command in writes:
                plan.add("bgpd", ctx, command)
            if follow:
                plan.add("bgpd", ctx, "on-match next")
        for name in sorted(continuing):
            plan.add("bgpd", (f"route-map ORM_{name} deny 65535",), "")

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
                    self.plan.add("bgpd", ctx, "call ORM_" + chain)
                else:
                    self.plan.add("bgpd", ctx, "match ip address prefix-list OR_" + chain)
                if index == 0:
                    self.plan.add("bgpd", ctx, "on-match goto 30")
                    self.plan.add("bgpd", (f"route-map {name} deny 20",), "")
        return self.combined[pair]

    def require(self, name, disabled):
        if not self.filters[name] or not disabled and False not in self.filters[name]:
            raise ValueError("A referenced BGP filter chain is missing or empty")

    def resolve(self, row):
        result = dict(row)
        for direction in ("input-filter", "output-filter"):
            if direction in result:
                self.require(result[direction], row["disabled"])
                if self.family.get(result[direction]) == 6:
                    raise ValueError("Use IPv4 filter chains on this BGP address family")
                if self.direction.get(result[direction], direction) != direction:
                    raise ValueError("The filter changes attributes in the wrong direction")
                if result[direction] in self.active:
                    raise ValueError("The active predicate is limited to output selection chains")
        if "output-selection-policy" in row:
            selector = self.selectors.get(row["output-selection-policy"])
            if not selector or selector["disabled"] and not row["disabled"]:
                raise ValueError("Output selection policy is missing or disabled")
            if "output-filter" in row and not row["disabled"]:
                result["output-filter"] = (self._intersection(selector["do-where"], row["output-filter"]),)
            else:
                result["output-filter"] = selector["do-where"]
        return result

    def attachment(self, name):
        if isinstance(name, tuple):
            return "route-map " + name[0]
        return "route-map ORM_" + name if name in self.maps else "prefix-list OR_" + name

    def vpn_map(self, chain):
        """VPN import and export accept a route-map even for prefix-only filters."""
        if isinstance(chain, tuple):
            return chain[0]
        if chain in self.maps:
            return "ORM_" + chain
        name = "ORV_" + chain
        if name not in self.vpn_lists:
            self.plan.add("bgpd", (f"route-map {name} permit 10",), "match ip address prefix-list OR_" + chain)
            self.vpn_lists.add(name)
        return name

    def rip_filter(self, chain, proto, disabled):
        family = 6 if proto == "ripng" else 4
        self.require(chain, disabled)
        if chain in self.maps or self.family.get(chain, family) != family:
            raise ValueError("RIP requires a prefix-only filter matching the instance address family")
        name = f"ORR{family}_{chain}"
        if not disabled and name not in self.rip_lists:
            keyword = "ipv6" if family == 6 else "ip"
            for sequence, text in self.prefixes[chain]:
                self.plan.add(proto + "d", (), f"{keyword} prefix-list {name} seq {sequence} {text}")
            self.rip_lists.add(name)
        return name
