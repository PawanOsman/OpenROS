# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The language of routing filter rules, and its translation into route maps.

FRR has no expressions. An entry of a route map takes a route when all its tests do, and can go on at a later entry. So
a chain becomes a list of entries that jump forward, with the chains it jumps to written out in between.

A daemon leaves out a test that it does not know, and the entry then takes every route. So each daemon gets a map of
its own, and a rule that it cannot follow is refused.
"""
from hashlib import sha256
import ipaddress as ip
import itertools
import re

MOST = 4000
MANY = 64
ANY = 4294967295
SIGNS = ("==", "!=", "<", ">", "<=", ">=", "in")
TOKEN = re.compile(r'\s*(?:"((?:[^"\\]|\\.)*)"|(&&|\|\||[=!<>]=|[<>(){};])|([^\s(){};&|<>=!"]+))')
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}")
DEVICE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}")
PROTOCOLS = {"bgp": ("bgp",), "connected": ("connected",), "static": ("static",), "ospf": ("ospf", "ospf6"),
             "rip": ("rip", "ripng"), "isis": ("isis",), "dhcp": ("dhcp",), "vpn": ("vpn",)}
COMMUNITIES = ("bgp-communities", "bgp-ext-communities", "bgp-large-communities")
# What a filter of the original can ask or change, and FRR cannot.
UNTOLD = {"gw-check", "chain", "rtab", "vrf", "blackhole", "distance", "scope", "scope-target", "pref-src", "comment", "bgp-out-med",
          "bgp-weight", "bgp-as-path-slow-legacy", "bgp-network", "bgp-output-remote-as", "bgp-output-local-as",
          "bgp-input-remote-as", "bgp-input-local-as", "bgp-igp-metric", "ospf-ext-type", "ospf-ext-metric", "ospf-ext-fwd",
          "ospf-ext-dn", "ospf-type", "ospf-dn", "rip-ext-metric", "isis-ext-metric"}
UNSET = {"scope", "scope-target", "gw-check", "comment", "blackhole", "suppress-hw-offload", "use-te-nexthop", "bgp-igp-metric",
         "ospf-ext-fwd", "ospf-ext-dn"}
METRICS = {"bgp-med": "bgpd", "bgp-out-med": "bgpd", "ospf-ext-metric": "ospfd ospf6d", "rip-ext-metric": "ripd ripngd",
           "isis-ext-metric": "isisd"}
# The daemons that know a command, from the lists they give of a route map.
EVERY = "bgpd zebra ospfd ospf6d isisd ripd ripngd"
KNOWN = (
    ("match ip address", "bgpd zebra ospfd isisd ripd"),
    ("match ipv6 address", "bgpd zebra ospf6d isisd ripngd"),
    ("match ip next-hop", "bgpd zebra ospfd ripd"),
    ("match interface", "bgpd zebra ospfd ospf6d ripd ripngd"),
    ("match tag", EVERY),
    ("match source-protocol", "bgpd zebra"),
    ("match ", "bgpd"),
    ("set metric-type", "ospfd ospf6d"),
    ("set metric", "bgpd ospfd ospf6d isisd ripd ripngd"),
    ("set tag", "bgpd ospfd ospf6d ripd ripngd"),
    ("set src", "zebra"),
    ("set ", "bgpd"),
)
FAMILIES = {"ospfd": (4,), "ripd": (4,), "ospf6d": (6,), "ripngd": (6,)}


# ---- text to rules ----
def words_of(text):
    """The words of a rule as pairs of a kind and a text."""
    found, at = [], 0
    text = text.rstrip()
    while at < len(text):
        part = TOKEN.match(text, at)
        if not part or len(found) >= 1024:
            raise ValueError("the rule cannot be read from " + text[at:at + 20].strip())
        at = part.end()
        found.append(("text", part[1]) if part[1] is not None else ("sign", part[2]) if part[2] else ("word", part[3]))
    return found


class Reader:
    def __init__(self, text):
        self.words, self.at, self.depth = words_of(text), 0, 0

    def next(self):
        return self.words[self.at] if self.at < len(self.words) else ("end", "the end")

    def take(self, *texts, kind="sign"):
        found = self.next()
        if found[0] == kind and found[1] in texts:
            self.at += 1
            return found[1]
        return None

    def need(self, text):
        if not self.take(text):
            raise ValueError(f"expected {text} instead of {self.next()[1]}")

    def block(self, closed=False):
        """Statements up to the end, or to the bracket that closes them."""
        self.depth += 1
        if self.depth > 16:
            raise ValueError("the rule is nested too deep")
        found = []
        while self.next() != (("sign", "}") if closed else ("end", "the end")):
            if self.take("if", kind="word"):
                self.need("(")
                test = self.either()
                self.need(")")
                self.need("{")
                then, other = self.block(True), []
                if self.take("else", kind="word"):
                    self.need("{")
                    other = self.block(True)
                found.append(("if", test, then, other))
                continue
            said = []
            while self.next()[0] in ("word", "text"):
                said.append(self.next()[1])
                self.at += 1
            if not said:
                raise ValueError(f"expected if or an action instead of {self.next()[1]}")
            found.append(action(said))
            if not self.take(";") and self.next() != (("sign", "}") if closed else ("end", "the end")):
                raise ValueError(f"expected ; instead of {self.next()[1]}")
        if closed:
            self.need("}")
        self.depth -= 1
        return found

    def either(self):
        return self.joined("or", "||", self.both)

    def both(self):
        return self.joined("and", "&&", self.one)

    def joined(self, word, sign, part):
        found = [part()]
        while self.take(sign) or self.take(word, kind="word"):
            found.append(part())
        return found[0] if len(found) == 1 else (word, found)

    def one(self):
        if self.take("("):
            found = self.either()
            self.need(")")
            return found
        if self.take("not", kind="word"):
            return "not", self.asked()
        return self.asked()

    def asked(self):
        said = []
        while (word := self.next())[0] in ("word", "text") or word[0] == "sign" and word[1] in SIGNS:
            if word[0] == "word" and word[1] in ("and", "or"):
                break
            said.append(word[1])
            self.at += 1
        if not said:
            raise ValueError(f"expected a test instead of {self.next()[1]}")
        return question(said)


def question(said):
    """One test as its name, how it compares, and with what."""
    name, rest = said[0], said[1:]
    how = rest.pop(0) if len(rest) == 2 else "is" if rest else "holds"
    if len(rest) > 1 or rest[:1] and rest[0] in SIGNS:
        raise ValueError(f"the test {name} has a wrong form")
    if how == "!=":
        return "not", ("test", name, "==", rest[0])
    return "test", name, how, rest[0] if rest else ""


def action(said):
    verb, rest = said[0], said[1:]
    if verb in ("accept", "reject", "return"):
        if rest:
            raise ValueError(f"{verb} stands alone")
        return (verb,)
    if verb in ("jump", "rpki-verify"):
        if len(rest) != 1 or not NAME.fullmatch(rest[0]):
            raise ValueError(f"{verb} needs one name")
        return verb, rest[0]
    if verb == "unset" and len(rest) == 1:
        return verb, rest[0], ""
    if verb in ("set", "append", "delete", "filter") and len(rest) == 2 or verb in ("delete", "filter") and len(rest) == 3 and rest[1] == "regexp":
        return verb, rest[0], *rest[1:]
    raise ValueError("unknown action " + verb if verb not in ("set", "append", "delete", "filter", "unset") else f"{verb} has a wrong form")


def parse(text):
    return Reader(text).block()


def _walk(block):
    for part in block:
        yield part
        if part[0] == "if":
            yield from _tests(part[1])
            yield from _walk(part[2])
            yield from _walk(part[3])


def _jumps(row):
    """The chains that a rule jumps to."""
    try:
        return {part[1] for part in _walk(parse(row.get("rule") or "")) if part[0] == "jump"}
    except ValueError:
        return set()  # the short form of older releases, which has no jump


def idle(rows):
    """The rules that have no effect but to reject, with the chain that is to blame: it has no rule that is on, or one
    of its own rules is of this kind. rows: every rule, those that are off as well."""
    chains, jumps, found = {}, {}, {}
    for row in rows:
        # A rule may still lack its chain or its text.
        if not row["disabled"] and row.get("chain") and row.get("rule"):
            chains.setdefault(row["chain"], []).append(row[".id"])
            jumps[row[".id"]] = _jumps(row)
    again = True
    while again:
        again = False
        for ident, targets in jumps.items():
            wrong = [name for name in sorted(targets) if name not in chains or any(rule in found for rule in chains[name])]
            if wrong and ident not in found:
                found[ident], again = wrong[0], True
    return found


def circle(rows, new):
    """The chain that a new rule jumps to although that one leads back to it. None when there is none."""
    ways = {}
    for row in rows:
        if not row["disabled"] and row.get("chain"):
            ways.setdefault(row["chain"], set()).update(_jumps(row))
    for first in sorted(_jumps(new)):
        seen, left = set(), [first]
        while left:
            name = left.pop()
            if name == new["chain"]:
                return first
            if name not in seen:
                seen.add(name)
                left += ways.get(name, ())
    return None


def _tests(node):
    if node[0] == "test":
        yield node
    elif node[0] == "not":
        yield from _tests(node[1])
    else:
        for part in node[1]:
            yield from _tests(part)


def lists(text):
    """The address lists that a rule names."""
    try:
        return sorted({node[3] for node in _walk(parse(text)) if node[:3] == ("test", "dst", "in") and _net(node[3]) is None})
    except ValueError:
        return []


# ---- values ----
def _net(text):
    try:
        return ip.ip_network(text, strict=False)
    except ValueError:
        return None


def _number(text, most=ANY):
    if not re.fullmatch(r"[0-9]{1,10}", text) or int(text) > most:
        raise ValueError(f"expected a number up to {most}")
    return int(text)


def _span(how, text, most):
    """The numbers a comparison lets through, as one range."""
    if how == "in":
        low, _, high = text.partition("-")
        return max(0, _number(low)), min(most, _number(high or low))
    number = _number(text)
    return {"==": (number, number), "is": (number, number), "<": (0, number - 1), "<=": (0, number), ">": (number + 1, most),
            ">=": (number, most)}[how]


def named(prefix, *parts):
    """The name of a list that was made for rules. It follows from what is in the list."""
    return prefix + "_L" + sha256("/".join(map(str, parts)).encode()).hexdigest()[:18]


def path_regex(pattern, ranges, tokens):
    """The pattern of an AS path for FRR, where "_" is an end or what separates two numbers.

    ranges(name) gives the ranges of a number list, tokens(low, high) the digits of all numbers between two."""
    def numbers(spans):
        return "(" + "|".join(token for low, high in spans for token in tokens(low, high)) + ")_"

    result, rest = "_", pattern
    while rest:
        if part := re.match(r"[0-9]{1,10}", rest):
            result += f"({int(part[0])}_)"
        elif part := re.match(r"\[(\^?)((?:\[:[A-Za-z0-9_.-]+:\]|[0-9]+(?:-[0-9]+)?|[ ,])+)\]", rest):
            spans = []
            for name, first, last in re.findall(r"\[:([\w.-]+):\]|([0-9]+)(?:-([0-9]+))?", part[2]):
                spans += ranges(name) if name else [(int(first), int(last or first))]
            if part[1]:
                spans, held, start = [], sorted(spans), 0
                for low, high in held:
                    if low > start:
                        spans.append((start, low - 1))
                    start = max(start, high + 1)
                if start <= ANY:
                    spans.append((start, ANY))
            if not spans or any(low > high or high > ANY for low, high in spans):
                raise ValueError("a set in the pattern of the AS path is empty or out of range")
            result += "(" + numbers(spans) + ")"
        elif part := re.match(r"\.", rest):
            result += "([0-9]+_)"
        elif part := re.match(r"[\^$()|*+]", rest):
            result += part[0]
        elif part := re.match(r"\?", rest):
            result += "{0,1}"  # vtysh takes a question mark for a call for help.
        elif part := re.match(r"\s+", rest):
            pass
        else:
            raise ValueError("the pattern of the AS path cannot be read")
        rest = rest[part.end():]
    try:
        re.compile(result)
    except re.error:
        raise ValueError("the pattern of the AS path cannot be read") from None
    if len(result) > 1400:
        raise ValueError("the pattern of the AS path is too long for FRR")
    return result


def member_regex(pattern, ext=False, whole=False):
    """The pattern of one community for FRR, which looks at all of them as one text. whole: every one has to fit."""
    start, end = pattern.startswith("^"), pattern.endswith("$")
    body = pattern[start:len(pattern) - end]
    if len(pattern) > 96 or not re.fullmatch(r"(?:rt:|soo:)?(?:[0-9:.*+|()]|\[[0-9-]+\])*" if ext else r"(?:[0-9:.*+|()]|\[[0-9-]+\])*", body):
        raise ValueError("the pattern of a community has digits, colons and . * + | ( ) [0-9] only")
    parts = re.split(r"(\[[0-9-]+\])", body)
    body = "".join(part if at % 2 else part.replace(".", "[0-9:]") for at, part in enumerate(parts))
    body = body.replace("rt:", "RT:").replace("soo:", "SoO:")
    loose = "[A-Za-z0-9:]*" if ext else "[0-9:]*"
    try:
        re.compile(body)
    except re.error:
        raise ValueError("the pattern of a community cannot be read") from None
    one = ("" if start else loose) + f"({body})" + ("" if end else loose)
    return f"^({one}_)*$" if whole else f"_{one}_"


# ---- rules to entries ----
class Label:
    place = None


ACCEPT, REJECT = Label(), Label()
CHANGES = ("set", "append", "delete", "filter", "unset")


def negated(node):
    if isinstance(node, bool):
        return not node
    return node[1] if isinstance(node, tuple) and node[0] == "not" else ("not", node)


def _kind(line):
    """What an entry can ask about once: match ip address, match metric."""
    words = line.split()
    return tuple(words[:3 if words[1] in ("ip", "ipv6") else 2])


class Program:
    """The entries of one chain for one daemon.

    names gives what the rules refer to. source: the protocol whose routes come here, when it is always the same one."""

    def __init__(self, names, daemon, version=None, source=None):
        self.names, self.daemon, self.source = names, daemon, source
        self.versions = FAMILIES.get(daemon) or ((version,) if version else (4, 6))
        self.steps, self.stack, self.directions = [], [], {}
        # The metric a route has at this place, if it is the same for all. The original announces routes with 1.
        self.metric = 1 if daemon in ("ospfd", "ospf6d") else None
        self.returned = [set()]

    # Tests.
    def known(self, line):
        daemons = next(daemons for start, daemons in KNOWN if line.startswith(start))
        if self.daemon not in daemons.split():
            raise ValueError(f"{self.daemon} of FRR cannot follow a rule with {self.word}")
        return line

    def prefix(self, version, lines, what="address"):
        return self.known(f"match {'ip' if version == 4 else 'ipv6'} {what} prefix-list {self.names.prefixes(version, lines)}")

    def spread(self, name, span, line, zero="0"):
        """Every number of a range as a test of its own. FRR compares for equality only."""
        low, high = max(0, span[0]), min(ANY, span[1])
        if low > high:
            return False
        if high - low < MANY:
            inside, numbers = True, range(low, high + 1)
        elif low + ANY - high <= MANY:
            inside, numbers = False, [*range(low), *range(high + 1, ANY + 1)]
        else:
            raise ValueError(f"FRR compares {name} for equality only. A range of up to {MANY} numbers works")
        found = [(self.known(f"{line} {number or zero}"),) for number in numbers]
        return found if inside else ("not", found) if found else True

    def test(self, name, how, value):
        """The ways in which a test comes true, each a tuple of matches. Or True or False when it is plain."""
        self.word = name
        if name in COMMUNITIES:
            return [(self.known(self.names.community(name, how, value)),)]
        forms = {"active": ("holds",), "afi": ("is",), "protocol": ("is",), "gw-interface": ("is",), "bgp-origin": ("is",),
                 "bgp-as-path": ("is",), "rpki": ("is", "=="), "dst": ("==", "in"), "gw": ("==", "in")}
        if name in UNTOLD:
            raise ValueError(f"FRR cannot look at {name} in a filter")
        if name not in {*forms, "dst-len", "bgp-med", "bgp-local-pref", "bgp-path-len", "ospf-metric", "rip-metric", "isis-metric",
                        "ospf-ext-tag", "rip-tag", "rip-ext-tag"}:
            raise ValueError("unknown test " + name)
        if how not in forms.get(name, SIGNS):
            raise ValueError(f"the test {name} has a wrong form")
        return getattr(self, "_" + name.replace("-", "_"))(how, value)

    def _active(self, how, value):
        return True  # FRR hands on nothing but its active routes.

    def _dst(self, how, value):
        net, found = _net(value), []
        nets = self.names.networks(value) if net is None else [net]
        for version in self.versions:
            lines = [f"{net}" + ("" if how == "==" or net.prefixlen == net.max_prefixlen else f" le {net.max_prefixlen}")
                     for net in nets if net.version == version]
            if lines:
                found.append((self.prefix(version, lines),))
        return found or False

    def _dst_len(self, how, value):
        name = value.removeprefix("[[:").removesuffix(":]]")
        spans = [_span(how, value, 128)] if re.fullmatch(r"[0-9]+(?:-[0-9]+)?", value) else (
            self.names.intervals(name) if how == "in" and NAME.fullmatch(name) else _number(value))
        found = []
        for version in self.versions:
            longest, zero = (32, "0.0.0.0/0") if version == 4 else (128, "::/0")
            lines = [zero + (f" ge {low}" if low else "") + (f" le {min(high, longest)}" if high else "")
                     for low, high in spans if low <= min(high, longest)]
            if lines:
                found.append((self.prefix(version, lines),))
        return found or False

    def _afi(self, how, value):
        chosen = value.split(",")
        if not set(chosen) <= {"ipv4", "ipv6"}:
            raise ValueError("a filter tells ipv4 and ipv6 apart, and no other afi")
        wanted = [version for version in self.versions if f"ipv{version}" in chosen]
        if len(wanted) in (0, len(self.versions)):
            return bool(wanted)
        return [(self.prefix(version, ["0.0.0.0/0 le 32" if version == 4 else "::/0 le 128"]),) for version in wanted]

    def _protocol(self, how, value):
        found = []
        for name in value.split(","):
            if name not in PROTOCOLS:
                raise ValueError(f"FRR has no routes of the protocol {name}")
            found += PROTOCOLS[name]
        if self.source:
            return self.source in found
        tests = [(self.known("match source-protocol " + name),) for name in found if name not in ("dhcp", "vpn")]
        for name in ("static", "dhcp", "vpn"):
            for version in self.versions if name in found else ():
                nets = self.names.carried(name, version)
                if nets:
                    tests.append((self.known("match source-protocol kernel"), self.prefix(version, nets)))
        return tests or False

    def _gw(self, how, value):
        net = _net(value)
        if net is None or how == "==" and net.prefixlen != net.max_prefixlen:
            raise ValueError("gw is compared with an address, or with a network by in")
        if net.version not in self.versions:
            return False
        return [(self.prefix(net.version, [str(net) + ("" if net.prefixlen == net.max_prefixlen else f" le {net.max_prefixlen}")], "next-hop"),)]

    def _gw_interface(self, how, value):
        if not DEVICE.fullmatch(value):
            raise ValueError("gw-interface needs the name of an interface")
        return [(self.known("match interface " + value),)]

    def _bgp_origin(self, how, value):
        chosen = value.split(",")
        if not set(chosen) <= {"igp", "egp", "incomplete"}:
            raise ValueError("bgp-origin is igp, egp or incomplete")
        return [(self.known("match origin " + name),) for name in chosen]

    def _bgp_med(self, how, value):
        return self.spread("bgp-med", _span(how, value, ANY), "match metric")

    def _bgp_local_pref(self, how, value):
        return self.spread("bgp-local-pref", _span(how, value, ANY), "match local-preference")

    def _bgp_path_len(self, how, value):
        low, high = _span(how, value, ANY)
        if low > high:
            return False
        if low > 255 or high > 255 and high != ANY:
            raise ValueError("bgp-path-len is compared with numbers up to 255")
        bound = f"{{{low},}}" if high == ANY else f"{{{low},{high}}}"
        return [(self.known("match as-path " + self.names.path(f"^([0-9]+_){bound}$")),)]

    def _bgp_as_path(self, how, value):
        return [(self.known("match as-path " + self.names.path(self.names.path_regex(value))),)]

    def _rpki(self, how, value):
        if value not in ("valid", "invalid", "unknown", "notfound"):
            raise ValueError("rpki is valid, invalid or unknown")
        self.names.validated()
        return [(self.known("match rpki " + ("notfound" if value == "unknown" else value)),)]

    def _tag(self, how, value):
        return self.spread(self.word, _span(how, value, ANY), "match tag", "untagged")

    _ospf_ext_tag = _rip_tag = _rip_ext_tag = _tag

    def _metric(self, how, value):
        """The metric a route has in its own protocol."""
        kinds = self._protocol("is", self.word.partition("-")[0])
        found = self.spread(self.word, _span(how, value, ANY), "match metric")
        if isinstance(kinds, bool) or isinstance(found, bool):
            return kinds and found
        if not isinstance(found, list):
            raise ValueError(f"FRR compares {self.word} for equality only. A range of up to {MANY} numbers works")
        return [(*kind, *line) for kind in kinds for line in found]

    _ospf_metric = _rip_metric = _isis_metric = _metric

    # Changes. Each is a key, of which an entry can have one, and a command.
    def write(self, verb, name, *value):
        self.word = f"{verb} {name}"
        if name in COMMUNITIES:
            return [(name, self.known(line)) for line in self.names.change(name, verb, *value)]
        if verb not in ("set", "unset") or len(value) != 1:
            raise ValueError(f"{verb} is for communities")
        value = value[0]
        if name in UNSET or verb == "unset":
            raise ValueError(f"FRR cannot {verb} {name} in a filter")
        plain = re.fullmatch(r"([+-]?)([0-9]{1,10})", value)
        if name in METRICS or name in ("bgp-local-pref", "bgp-weight", "distance", "ospf-ext-tag", "rip-ext-tag", "bgp-path-prepend",
                                       "bgp-path-peer-prepend"):
            if not plain or int(plain[2]) > ANY:
                raise ValueError(f"{name} needs a number of 32 bits")
            if plain[1] and (name in ("bgp-weight", "distance") or "tag" in name or "prepend" in name):
                raise ValueError(f"FRR sets {name} to a number and cannot add to it")
            number = plain[1] + str(int(plain[2]))
        if name in METRICS:
            if self.daemon not in METRICS[name].split():
                raise ValueError(f"{self.daemon} of FRR has no {name}")
            if name.startswith("bgp-"):
                self.directions["output-filter" if name == "bgp-out-med" else "input-filter"] = name
            elif plain[1]:
                # Outside of BGP, FRR forgets what the filter did to the metric before.
                if self.metric is None:
                    raise ValueError(f"FRR cannot add to {name} here")
                number = str(max(0, self.metric + int(number)))
            self.metric = None if plain[1] and name.startswith("bgp-") else int(number)
            return [("metric", self.known("set metric " + number))]
        if name == "bgp-local-pref":
            return [(name, self.known("set local-preference " + number))]
        if name == "bgp-weight":
            self.directions["input-filter"] = name
            return [(name, self.known("set weight " + number))]
        if name == "distance":
            if not 1 <= int(number) <= 255:
                raise ValueError("distance is a number from 1 to 255")
            return [(name, self.known("set distance " + number))]
        if name in ("ospf-ext-tag", "rip-ext-tag"):
            return [("tag", self.known("set tag " + ("untagged" if number == "0" else number)))]
        if name == "ospf-ext-type" and value in ("type1", "type2"):
            return [(name, self.known("set metric-type type-" + value[-1]))]
        if name == "bgp-origin" and value in ("igp", "egp", "incomplete"):
            return [(name, self.known("set origin " + value))]
        if name in ("bgp-path-prepend", "bgp-path-peer-prepend"):
            count = int(number)
            if count > (10 if "peer" in name else 64):
                raise ValueError(f"{name} is a number up to {10 if 'peer' in name else 64}")
            if not count:
                return []
            what = f"last-as {count}" if "peer" in name else " ".join([str(self.names.own_as())] * count)
            return [("prepend", self.known("set as-path prepend " + what))]
        if name in ("gw", "pref-src"):
            try:
                address = ip.ip_address(value)
            except ValueError:
                raise ValueError(f"FRR sets {name} to an address only") from None
            if address.version not in self.versions:
                raise ValueError(f"{name} is an address of the other family")
            line = f"set src {address}" if name == "pref-src" else (
                f"set ip next-hop {address}" if address.version == 4 else f"set ipv6 next-hop global {address}")
            return [(name, self.known(line))]
        raise ValueError(f"{name} cannot be set to this value")

    # Entries.
    def put(self, matches=(), sets=(), target=None):
        """One entry. Without a target it goes on with the next one."""
        if target is REJECT:
            sets = ()
        groups, keys = [[]], set()
        for key, line in sets:
            if key in keys:
                # The entries of a map have one change of a kind each.
                groups.append([])
                keys = set()
            keys.add(key)
            groups[-1].append(line)
        if len(groups) > 1 and matches:
            inside, outside = Label(), Label()
            self.put(matches, (), inside)
            self.put((), (), outside)
            self.mark(inside)
            self.put((), sets, target)
            return self.mark(outside)
        for group in groups[:-1]:
            self.steps.append((True, (), group, None))
        self.steps.append((target is not REJECT, tuple(matches), groups[-1], target))
        if len(self.steps) > MOST:
            raise ValueError("the rules of the chain are too many for one route map")

    def mark(self, label):
        label.place = len(self.steps)

    def resolved(self, node):
        """A condition with its tests looked up, as far as it does not hold always or never."""
        if node[0] == "test":
            return self.test(*node[1:])
        if node[0] == "not":
            return negated(self.resolved(node[1]))
        parts, plain = [self.resolved(part) for part in node[1]], node[0] == "or"
        if any(part is plain for part in parts):
            return plain
        parts = [part for part in parts if not isinstance(part, bool)]
        return not plain if not parts else parts[0] if len(parts) == 1 else (node[0], parts)

    def go(self, node, target, sets=()):
        """Entries that go to the target when the condition holds, and else fall through."""
        if node is True:
            return self.put((), sets, target)
        if node is False:
            return None
        if isinstance(node, list):
            for matches in node:
                self.put(matches, sets, target)
            return None
        kind, inner = node
        if kind == "or":
            for part in inner:
                self.go(part, target, sets)
            return None
        aside = Label()
        if kind == "not":
            self.go(inner, aside)
            self.put((), sets, target)
            return self.mark(aside)
        if all(isinstance(part, list) for part in inner):
            # Tests of different kinds fit into one entry.
            ways = [tuple(itertools.chain(*way)) for way in itertools.islice(itertools.product(*inner), 9)]
            if len(ways) <= 8 and all(len({*map(_kind, way)}) == len(way) for way in ways):
                return self.go(ways, target, sets)
        for part in inner[:-1]:
            self.go(negated(part), aside)
        self.go(inner[-1], target, sets)
        return self.mark(aside)

    def block(self, parts, back):
        """Entries of statements. True when no route comes to their end. back: where a return goes."""
        held = []
        for part in parts:
            verb = part[0]
            if verb in ("accept", "reject", "return"):
                if verb == "return":
                    self.returned[-1].add(self.metric)
                self.put((), held, {"accept": ACCEPT, "reject": REJECT, "return": back}[verb])
                return True
            if verb == "rpki-verify":
                self.names.validated()  # FRR looks at every route as soon as it has a cache.
            elif verb == "jump":
                if held:
                    self.put((), held)
                held, after = [], Label()
                if part[1] not in self.names.chains:
                    self.put((), (), REJECT)
                    return True
                self.returned.append(set())
                if not self.chain(part[1], after):
                    self.returned[-1].add(self.metric)
                self.mark(after)
                found = self.returned.pop()
                self.metric = found.pop() if len(found) == 1 else None
            elif verb == "if":
                if held:
                    self.put((), held)
                held = []
                if self.fork(part, back):
                    return True
            else:
                held += self.write(*part)
        if held:
            self.put((), held)
        return False

    def fork(self, part, back):
        _, test, then, other = part
        test, end = self.resolved(test), Label()
        ends = {"accept": ACCEPT, "reject": REJECT, "return": back}
        if not other and all(step[0] in CHANGES or step[0] in ends and step is then[-1] for step in then):
            before = self.metric
            sets = [line for step in then if step[0] not in ends for line in self.write(*step)]
            if then and then[-1] == ("return",):
                self.returned[-1].add(self.metric)
            self.metric = before if self.metric == before or then and then[-1][0] in ends else None
            self.go(test, ends[then[-1][0]] if then and then[-1][0] in ends else end, sets)
            self.mark(end)
            return test is True and bool(then) and then[-1][0] in ends
        aside = Label()
        self.go(negated(test), aside)
        before = self.metric
        done = self.block(then, back)
        after, self.metric = before if done else self.metric, before
        if not done and other:
            self.put((), (), end)
        self.mark(aside)
        finished = bool(other) and self.block(other, back)
        self.mark(end)
        if finished or self.metric != after and not done:
            self.metric = after if finished else None
        return done and finished

    def chain(self, name, back):
        if name in self.stack:
            raise ValueError("the chains of the filter jump in a circle")
        self.stack.append(name)
        rules = self.names.chains[name] if name in self.names.chains else ()
        done = any(self.block(parse(rule), back) for rule in rules)
        self.stack.pop()
        return done

    def lines(self, name):
        """The route map of a chain as pairs of the entry and its lines. What reaches the end is rejected."""
        self.chain(name, REJECT)
        self.steps.append((False, (), (), REJECT))
        for place, (permit, matches, sets, target) in enumerate(self.steps):
            found = [*matches, *sets]
            if permit and target is not ACCEPT:
                after = place + 1 if target is None else target.place
                found.append("on-match next" if after == place + 1 else f"on-match goto {after + 1}")
            yield f"{'permit' if permit else 'deny'} {place + 1}", found


def check(text, names):
    """Refuse a rule that has a wrong form, or that no daemon of FRR can follow. names takes everything as there."""
    parts, reason = parse(text), None
    for daemon in EVERY.split():
        try:
            Program(names, daemon).block(parts, REJECT)
            return
        except ValueError as error:
            reason = reason or error
    raise reason
