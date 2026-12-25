# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Firewall rules as nftables expressions: one writer for filter, NAT, mangle and raw, IPv4 and IPv6.

A rule is a dict of console properties. compile_rule() validates every value it uses, so nothing of a rule
reaches nft that was not parsed here first. A Plan collects what the rules of one nftables table need beside
their own chains: sets with a memory, interface groups and helper chains.
"""
from __future__ import annotations

import fcntl
import ipaddress
import itertools
import json
from pathlib import Path
import re
import time
import zlib

HOOKS = {
    "filter": {x: ("filter", x, 0) for x in ("input", "forward", "output")},
    "nat": {"srcnat": ("nat", "postrouting", 100), "dstnat": ("nat", "prerouting", -100),
            "input": ("nat", "input", 100), "output": ("nat", "output", -100)},
    "mangle": {x: ("route" if x == "output" else "filter", x, -150)
               for x in ("prerouting", "input", "forward", "output", "postrouting")},
    "raw": {x: ("filter", x, -300) for x in ("prerouting", "output")},
}
PROTOCOLS = {
    "icmp": 1, "igmp": 2, "ggp": 3, "ip-encap": 4, "st": 5, "tcp": 6, "egp": 8, "pup": 12, "udp": 17, "hmp": 20,
    "xns-idp": 22, "rdp": 27, "iso-tp4": 29, "dccp": 33, "xtp": 36, "ddp": 37, "idpr-cmtp": 38, "ipv6-encap": 41,
    "rsvp": 46, "gre": 47, "ipsec-esp": 50, "ipsec-ah": 51, "rspf": 73, "vmtp": 81, "ospf": 89, "ipip": 94,
    "etherip": 97, "encap": 98, "pim": 103, "vrrp": 112, "l2tp": 115, "sctp": 132, "udp-lite": 136}
PROTOCOLS6 = {
    **{name: number for name, number in PROTOCOLS.items() if name not in ("icmp", "ip-encap", "ipv6-encap", "etherip", "l2tp")},
    "ipencap": 4, "ipv6-tunn": 41, "ipv6-route": 43, "ipv6-frag": 44, "icmpv6": 58, "ipv6-nonxt": 59, "ipv6-opts": 60}
# Other names of the same protocols, as Linux tools and earlier releases write them.
PROTOCOL_NAMES = {"esp": 50, "ah": 51, "udplite": 136, "ipv6-icmp": 58, "icmp6": 58, "icmpv6": 58, "ipencap": 4}
SPOKEN = {1: "icmp", 6: "tcp", 17: "udp", 58: "ipv6-icmp", 132: "sctp", 33: "dccp"}
WITH_PORTS = {6: "tcp", 17: "udp", 33: "dccp", 132: "sctp", 136: "udplite"}

STATES = {"invalid": 0, "established": 1, "related": 2, "new": 3, "untracked": 8}
NAT_STATES = {"srcnat": 6, "dstnat": 7, "ein-snat": 9, "ein-dnat": 10}
HELPERS = {"ftp": ["ftp"], "pptp": ["pptp"], "h323": ["RAS", "Q.931", "H.245"], "sip": ["sip"], "irc": ["irc"],
           "tftp": ["tftp"], "quake3": None}
CLASSIFIERS = {"src-address": 1, "dst-address": 2, "both-addresses": 3, "src-port": 4, "src-address-and-port": 5,
               "dst-port": 8, "dst-address-and-port": 10, "both-ports": 12, "both-addresses-and-ports": 15}
TCP_FLAGS = {name: bit for bit, name in enumerate(("fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr"))}
OPTIONS = {"strict-source-routing": 1, "loose-source-routing": 2, "no-source-routing": 4, "record-route": 8,
           "no-record-route": 16, "timestamp": 32, "no-timestamp": 64, "router-alert": 128, "no-router-alert": 256,
           "any": 512, "none": 1024}
OPTION_TERMS = {"strict-source-routing": ["ip option ssrr exists"], "loose-source-routing": ["ip option lsrr exists"],
                "no-source-routing": ["ip option ssrr missing", "ip option lsrr missing"],
                "record-route": ["ip option rr exists"], "no-record-route": ["ip option rr missing"],
                "router-alert": ["ip option ra exists"], "no-router-alert": ["ip option ra missing"],
                "any": ["ip hdrlength > 5"], "none": ["ip hdrlength 5"]}
ADDRESS_TYPES = {"unicast": 1, "local": 2, "broadcast": 3, "anycast": 4, "multicast": 5, "blackhole": 6, "unreachable": 7}
COMPARE = {"equal": "", "not-equal": "!= ", "less-than": "< ", "greater-than": "> "}
LIMIT_BY = {"dst-address": 1, "dst-address-and-port": 3, "src-address": 4, "src-and-dst-addresses": 5,
            "addresses-and-dst-port": 7}
DAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")
HEADERS = ("proto", "none", "esp", "ah", "frag", "route", "dst", "hop")
HEADER_TERMS = {"hop": "exthdr hbh exists", "dst": "exthdr dst exists", "route": "exthdr rt exists",
                "frag": "exthdr frag exists", "ah": "meta l4proto 51", "esp": "meta l4proto 50", "none": "meta l4proto 59",
                "proto": "meta l4proto != { 50, 51, 59 }"}
REJECT = {"icmp-network-unreachable": ("icmp", "net-unreachable"), "icmp-host-unreachable": ("icmp", "host-unreachable"),
          "icmp-protocol-unreachable": ("icmp", "prot-unreachable"), "icmp-port-unreachable": ("icmp", "port-unreachable"),
          "icmp-net-prohibited": ("icmp", "net-prohibited"), "icmp-host-prohibited": ("icmp", "host-prohibited"),
          "icmp-admin-prohibited": ("icmp", "admin-prohibited"), "tcp-reset": ("tcp", "reset")}
REJECT6 = {"icmp-no-route": ("icmpv6", "no-route"), "icmp-admin-prohibited": ("icmpv6", "admin-prohibited"),
           "icmp-address-unreachable": ("icmpv6", "addr-unreachable"), "icmp-port-unreachable": ("icmpv6", "port-unreachable"),
           "tcp-reset": ("tcp", "reset")}
# What the matcher hotspot can say of a packet, in the order it is shown.
GUESTS = ("from-client", "auth", "local-dst", "to-client", "http")
# Numbers that a rule only keeps or passes on, with their range.
PLAIN = {"sniff-id": (0, 0xFFFFFFFF), "sniff-target-port": (0, 65535), "socks5-port": (1, 65535)}
# What can follow the server name in the first packet of a TLS client: the kind of the next field.
TLS_ENDS = (b"\0", b"\xff\x01", b"\xfe\x0d", b"\x44\x69\0", b"\x44\xcd\0", b"\x33\x74\0", b"\x75\x50\0",
            *(bytes([n << 4 | 10] * 2) + b"\0" for n in range(16)))
# The chain that takes the options from packets that leave.
LATE = "strip_late"
# Groups of interfaces by their kind, and the interface lists every router has.
KINDS = ("all-ethernet", "all-wireless", "all-vlan", "all-ppp")
BUILT_IN_LISTS = ("all", "none", "dynamic", "static")

# A packet carries its packet mark and its routing mark in one 32-bit number.
PACKET_MARK, ROUTING_MARK = 0x00FFFFFF, 0xFF000000
NUMBERS = Path("/run/openros-routing-marks.json")

MATCHERS = (
    "protocol", "src-address", "dst-address", "src-address-list", "dst-address-list", "src-port", "dst-port", "port",
    "in-interface", "out-interface", "in-interface-list", "out-interface-list", "packet-mark", "connection-mark",
    "routing-mark", "connection-type", "connection-state", "connection-nat-state", "connection-bytes", "connection-rate",
    "per-connection-classifier", "src-mac-address", "ipsec-policy", "priority", "dscp", "tcp-mss", "packet-size",
    "random", "tcp-flags", "icmp-options", "nth", "connection-limit", "src-address-type", "dst-address-type", "limit",
    "dst-limit", "time", "tos", "in-bridge-port", "out-bridge-port", "in-bridge-port-list", "out-bridge-port-list",
    "ingress-priority", "content", "tls-host")
MATCHERS4 = ("ipv4-options", "ttl", "fragment", "psd", "realm", "hotspot")
MATCHERS6 = ("headers", "hop-limit")
# What a rule of a raw table cannot look at: connections are not tracked yet and no routing mark is set.
UNTRACKED = {"connection-mark", "routing-mark", "connection-type", "connection-state", "connection-nat-state",
             "connection-bytes", "connection-rate", "connection-limit", "realm"}
COMMON = ("chain", "action", "log", "log-prefix", "jump-target", "address-list", "address-list-timeout", "comment", "disabled")
RESULTS = {"filter": ("reject-with", "hw-offload"),
           "nat": ("to-addresses", "to-ports", "same-not-by-dst"),
           "mangle": ("new-packet-mark", "new-connection-mark", "new-routing-mark", "new-mss", "new-dscp", "new-priority",
                      "passthrough", "sniff-id", "sniff-target", "sniff-target-port"),
           "raw": ()}
FLAGS = {"log", "passthrough", "same-not-by-dst", "hw-offload", "fragment", "disabled"}
# The properties an action takes besides the ones any rule can have.
TAKES = {"jump": {"jump-target"}, "reject": {"reject-with"}, "fasttrack-connection": {"hw-offload"},
         "add-src-to-address-list": {"address-list", "address-list-timeout"},
         "add-dst-to-address-list": {"address-list", "address-list-timeout"},
         "src-nat": {"to-addresses", "to-ports"}, "dst-nat": {"to-addresses", "to-ports"},
         "masquerade": {"to-ports"}, "redirect": {"to-ports"}, "socksify": {"socksify-service"}, "netmap": {"to-addresses", "to-ports"},
         "same": {"to-addresses", "to-ports", "same-not-by-dst"},
         "mark-packet": {"new-packet-mark", "passthrough"}, "mark-connection": {"new-connection-mark", "passthrough"},
         "mark-routing": {"new-routing-mark", "passthrough"}, "change-mss": {"new-mss", "passthrough"},
         "change-dscp": {"new-dscp", "passthrough"}, "change-ttl": {"new-ttl", "passthrough"},
         "change-hop-limit": {"new-hop-limit", "passthrough"}, "set-priority": {"new-priority", "passthrough"},
         "clear-df": {"passthrough"}, "strip-ipv4-options": {"passthrough"}, "route": {"route-dst", "passthrough"},
         "sniff-tzsp": {"sniff-id", "sniff-target", "sniff-target-port"}, "sniff-pc": {"sniff-id", "sniff-target", "sniff-target-port"},
         "snpt": {"src-prefix", "dst-prefix"}, "dnpt": {"src-prefix", "dst-prefix"}}
# What a rule shows only with an action that takes it. Under another action the rule keeps it aside in "idle".
SPARE = {key for taken in TAKES.values() for key in taken} - {"to-addresses", "to-ports", "src-prefix", "dst-prefix",
                                                                   "socksify-service"}
# What an action cannot do without. A rule can be made before it has it, and does nothing until then.
NEEDS = {**{action: next(key for key in taken if key.startswith("new-")) for action, taken in TAKES.items()
            if any(key.startswith("new-") for key in taken)},
         "add-src-to-address-list": "address-list", "add-dst-to-address-list": "address-list", "route": "route-dst",
         "socksify": "socksify-service", "sniff-tzsp": "sniff-target", "sniff-pc": "sniff-target"}
ANY = ("accept", "jump", "return", "log", "passthrough", "add-src-to-address-list", "add-dst-to-address-list")
ACTIONS = {
    (4, "filter"): (*ANY, "drop", "reject", "fasttrack-connection"),
    (4, "nat"): (*ANY, "src-nat", "masquerade", "dst-nat", "redirect", "same", "netmap", "socksify"),
    (4, "mangle"): (*ANY, "drop", "mark-packet", "mark-connection", "mark-routing", "change-mss", "change-dscp", "change-ttl",
                    "set-priority", "clear-df", "strip-ipv4-options", "route", "fasttrack-connection", "sniff-tzsp", "sniff-pc"),
    (4, "raw"): (*ANY, "drop", "notrack"),
    (6, "filter"): (*ANY, "drop", "reject", "fasttrack-connection"),
    (6, "nat"): (*ANY, "src-nat", "masquerade", "dst-nat", "redirect", "netmap"),
    (6, "mangle"): (*ANY, "drop", "mark-packet", "mark-connection", "mark-routing", "change-mss", "change-dscp",
                    "change-hop-limit", "set-priority", "snpt", "dnpt", "fasttrack-connection", "sniff-tzsp", "sniff-pc"),
    (6, "raw"): (*ANY, "drop", "notrack"),
}
# Known on the original and not possible with this kernel, with the reason.
MISSING = {"tarpit": "Linux has no such target", "endpoint-independent-nat": "Linux has no full cone NAT"}


def fields(family, kind):
    """The properties a rule of one table can have."""
    more = (*(key for key in MATCHERS4 if kind != "raw" or key not in UNTRACKED), *{"mangle": ("new-ttl", "route-dst"),
            "nat": ("socksify-service", "socks5-server", "socks5-port")}.get(kind, ())) if family == 4 else (
        *MATCHERS6, *(("new-hop-limit", "src-prefix", "dst-prefix") if kind == "mangle" else ()))
    matchers = [key for key in MATCHERS if (kind != "raw" or key not in UNTRACKED) and (kind != "nat" or key != "tls-host")]
    return tuple(dict.fromkeys((*COMMON[:2], *matchers, *more, *RESULTS[kind], *COMMON[2:])))


def schema(family, kind):
    """The properties of a rule menu as the registry of the sections writes them."""
    names = [("*" if key == "chain" else "?" if key in FLAGS else "") + key for key in fields(family, kind)]
    # The address of an IPv6 translation goes by another name than that of an IPv4 one.
    text = " ".join(names) + " !?dynamic !?invalid !packets !bytes"
    return text if family == 4 else text.replace("to-addresses", "to-address")


# ---- values ----
UNITS = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
SCALE = {"": 1, "k": 1000, "m": 10 ** 6, "g": 10 ** 9}


def seconds(value):
    """1w2d, 1h30m, 00:05:00 or a plain number of seconds."""
    value = str(value).strip().lower()
    clock = re.fullmatch(r"((?:\d+w)?(?:\d+d)?)(\d+):([0-5]\d)(?::([0-5]\d))?", value)
    total = 0
    if clock:
        value = clock[1]
        total = int(clock[2]) * 3600 + int(clock[3]) * 60 + int(clock[4] or 0)
        if not value:
            return total
    if value.isdecimal() and len(value) <= 10:
        return int(value)
    if not re.fullmatch(r"(?:\d{1,8}[wdhms])+", value):
        raise ValueError("invalid time value")
    return total + sum(int(n) * UNITS[unit] for n, unit in re.findall(r"(\d+)([wdhms])", value))


def duration(value):
    value, result = int(value), ""
    for unit in "wdhms":
        count, value = divmod(value, UNITS[unit])
        result += f"{count}{unit}" if count else ""
    return result or "0s"


def count(value, low=0, high=0xFFFFFFFF, what="number"):
    """A whole number with an optional k, M or G."""
    match = re.fullmatch(r"(\d{1,12})([kmg]?)", str(value).strip().lower())
    if not match or not low <= int(match[1]) * SCALE[match[2]] <= high:
        raise ValueError(f"expected a {what} from {low} to {high}")
    return int(match[1]) * SCALE[match[2]]


def scaled(number, units="kMG"):
    """A number the way a limit is shown: 10k for 10000, and 1500k for 1500000."""
    unit = ""
    for letter in units:
        if not number or number % 1000:
            break
        number, unit = number // 1000, letter
    return f"{number}{unit}"


def span(value, high=65535, low=0, what="number"):
    first, dash, last = value.partition("-")
    first = count(first, low, high, what)
    last = count(last, low, high, what) if dash else first
    if last < first:
        raise ValueError(f"the range of a {what} ends before it starts")
    return first, last


def spanned(first, last):
    return str(first) if first == last else f"{first}-{last}"


def invert(value):
    return (True, value[1:]) if value.startswith("!") else (False, value)


def words(value, table, what):
    names = value.split(",")
    unknown = [name for name in names if name not in table]
    if unknown or len(set(names)) != len(names):
        raise ValueError(f"invalid {what}: {unknown[0] if unknown else value}")
    return names


def ports(value):
    """Port numbers and ranges, as numbers. Overlaps are joined, since a set takes none."""
    found = []
    for part in value.split(","):
        if not re.fullmatch(r"[0-9]{1,5}(-[0-9]{1,5})?", part):
            raise ValueError(f"invalid port or range: {part!r}")
        found.append(span(part, what="port"))
    if len(found) > 64:
        raise ValueError("too many ports in one rule")
    return found


def port_set(found):
    joined = []
    for first, last in sorted(found):
        if joined and first <= joined[-1][1] + 1:
            joined[-1][1] = max(joined[-1][1], last)
        else:
            joined.append([first, last])
    return [spanned(*edges) for edges in joined]


def protocol(value, family=4):
    """The number of a protocol given by name or number."""
    if value.isdecimal():
        return count(value, 0, 255, "protocol number")
    names = PROTOCOLS if family == 4 else PROTOCOLS6
    number = names.get(value, PROTOCOL_NAMES.get(value))
    if number is None:
        raise ValueError(f"unsupported protocol: {value}")
    return number


def protocol_name(number, family=4):
    names = PROTOCOLS if family == 4 else PROTOCOLS6
    return next((name for name, value in names.items() if value == number), "icmpv6" if number == 58 else str(number))


def address4(value, *, strict=False):
    """One IPv4 address, a network or a range, as its first and last address."""
    first, dash, last = value.partition("-")
    try:
        if dash:
            first, last = ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)
            if last < first:
                first, last = last, first
            return first, last
        net = ipaddress.IPv4Network(value, strict=strict)
    except ValueError:
        raise ValueError(f"invalid IPv4 address: {value!r}") from None
    return net[0], net[-1]


def between(first, last):
    if first == last:
        return str(first)
    nets = list(ipaddress.summarize_address_range(first, last))
    return str(nets[0]) if len(nets) == 1 else f"{first}-{last}"


def network6(value, *, strict=False):
    if "%" in value:
        raise ValueError("scoped firewall addresses are unsupported")
    try:
        return ipaddress.IPv6Network(value, strict=strict)
    except ValueError:
        raise ValueError(f"invalid IPv6 address: {value!r}") from None


def set_name(label, prefix="addr_"):
    """One-to-one encoding, so 'lan.a', 'lan-a' and 'lan_a' cannot collide."""
    # nftables has room for 255 letters, and each one here takes two.
    if not label or not label.isprintable() or label.startswith("!") or len(label.encode()) > 120:
        raise ValueError("invalid address list name")
    return prefix + label.encode().hex()


def label(value, what, limit=64):
    if not value or not value.isprintable() or len(value.encode()) > limit or value.startswith("!"):
        raise ValueError(f"invalid {what}")
    return value


def chain_name(kind, chain, plain=False):
    """The nftables name of a chain: built-in chains by name, others encoded, so that any name is safe."""
    if chain in HOOKS[kind]:
        return chain if plain else f"{kind}_{chain}"
    return f"{kind}_u_" + label(chain, "chain name").encode().hex()


def mark(value):
    """The number a mark stands for. A number up to 0x7fffff stands for itself, a name for a number above."""
    if value == "no-mark":
        return 0
    if value.isdecimal() and int(value) <= 0x7FFFFF:
        return int(value)
    return 0x800000 | zlib.crc32(label(value, "mark").encode()) & 0x7FFFFF


def interface(value):
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,14}", value):
        raise ValueError(f"invalid interface: {value!r}")
    return value


def rate(value):
    """5,3:packet or 10M/10s,3:bit as (inverted, rate, seconds, burst, mode)."""
    inverted, rest = invert(value)
    match = re.fullmatch(r"(\d+[kMGkmg]?)(?:/([\dwdhms:]+))?(?:,(\d+[kMGkmg]?))?(?::(packet|bit))?", rest)
    if not match:
        raise ValueError("expected limit=rate/time,burst:mode")
    every = seconds(match[2] if not (match[2] or "1").isalpha() else "1" + match[2]) if match[2] else 1
    if not 1 <= every <= 604800:
        raise ValueError("the time of a limit goes from one second to one week")
    return (inverted, count(match[1], 1, 32 * 10 ** 9, "rate"), every, count(match[3] or 5, 0, 2 * 10 ** 9, "burst"),
            match[4] or "packet")


def limiter(amount, every, burst, mode="packet", over=False):
    """An nft limit. Its periods are fixed, so another period is scaled to the closest one that keeps the rate whole."""
    word = "over " if over else ""
    if mode == "bit":
        per = max(1, round(amount / 8 / every))
        return f"limit rate {word}{per} bytes/second burst {max(1, burst // 8)} bytes"
    for unit, size in (("second", 1), ("minute", 60), ("hour", 3600), ("day", 86400), ("week", 604800)):
        if amount * size % every == 0 or unit == "week":
            return f"limit rate {word}{max(1, round(amount * size / every))}/{unit} burst {max(1, burst)} packets"
    raise AssertionError


def dst_limit(value):
    match = re.fullmatch(r"(\d+[kMkm]?)(?:/([\dwdhms:]+))?,(\d+),([a-z-]+)(?:/([\dwdhms:]+))?", value)
    if not match or match[4] not in LIMIT_BY:
        raise ValueError("expected dst-limit=rate/time,burst,mode/expire")
    every, expire = seconds(match[2]) if match[2] else 1, seconds(match[5]) if match[5] else 100
    if not 1 <= every <= 604800 or not 1 <= expire <= 604800:
        raise ValueError("invalid time in dst-limit")
    return count(match[1], 1, 10 ** 7, "rate"), every, count(match[3], 0, 10 ** 7, "burst"), match[4], expire


def timing(value):
    """8h-17h,mon,tue as (start, end, [day numbers])."""
    hours, _, days = value.partition(",")
    start, dash, end = hours.partition("-")
    start, end = seconds(start), seconds(end) if dash else 86400
    if not dash or start > 86399 or not 0 < end <= 86400:
        raise ValueError("expected time=start-end,days")
    found = words(days, DAYS, "day") if days else DAYS
    return start, end, sorted(DAYS.index(day) for day in found)


def _rest(day, taken):
    """What is left of a day."""
    left = 0
    for first, last in sorted(taken):
        if left < first:
            yield day, left, first
        left = max(left, last)
    if left < 86400:
        yield day, left, 86400


def moments(value):
    """The matches for a time. The kernel knows UTC only, so local times are moved there, split where they cross midnight."""
    inverted, value = invert(value)
    start, end, days = timing(value)
    shift = utc_offset()
    if start < end:
        pieces = [(day, start, end) for day in days]
    else:
        pieces = [piece for day in days for piece in ((day, start, 86400), (day, 0, end))]
    if inverted:
        pieces = [piece for day in range(7) for piece in _rest(day, [(first, last) for on, first, last in pieces if on == day])]
        if not pieces:
            raise ValueError("time=! takes every minute of the week away, so the rule never matches")
    moved = {}
    for day, first, last in pieces:
        first, last = day * 86400 + first - shift, day * 86400 + last - shift
        while first < last:
            edge = min(last, (first // 86400 + 1) * 86400)
            moved.setdefault((first % 86400, edge - 1 - first // 86400 * 86400), set()).add(first // 86400 % 7)
            first = edge
    parts = []
    for (first, last), on in sorted(moved.items()):
        terms = [] if len(on) == 7 else ["meta day { " + ", ".join(str(day) for day in sorted(on)) + " }"]
        parts.append(terms + ([] if (first, last) == (0, 86399) else [f"meta hour {first}-{last}"]))
    return parts


def scan(value):
    """21,3s,3,1 as (threshold, delay, weight of a low port, weight of a high port)."""
    parts = value.split(",")
    if len(parts) != 4:
        raise ValueError("expected psd=threshold,delay,low-port-weight,high-port-weight")
    result = (count(parts[0], 1, 1000, "threshold"), seconds(parts[1]), count(parts[2], 0, 32, "weight"),
              count(parts[3], 0, 32, "weight"))
    if not 1 <= result[1] <= 3600 or not result[2] + result[3]:
        raise ValueError("invalid port scan detection settings")
    return result


def icmp(value):
    kind, colon, code = value.partition(":")
    return span(kind, 255, what="type"), span(code, 255, what="code") if colon else None


def tos(value):
    found = re.fullmatch(r"(0x[0-9a-f]{1,2}|\d{1,3})(?:/(0x[0-9a-f]{1,2}|\d{1,3}))?", value.lower())
    parts = [int(part, 0) for part in found.groups("255")] if found else [256]
    if max(parts) > 255:
        raise ValueError("expected tos=value/mask")
    return tuple(parts)


def compared(value):
    """less-than:5 as (operator, number). A number alone means equal."""
    word, colon, number = value.partition(":")
    if not colon:
        word, number = "equal", word
    if word not in COMPARE:
        raise ValueError("expected equal, not-equal, less-than or greater-than")
    return word, count(number, 0, 255, "number")


def change(value):
    """set:64, increment:1 or decrement:1. A number alone means set."""
    word, colon, number = str(value).partition(":")
    if not colon:
        word, number = "set", word
    if word not in ("set", "increment", "decrement"):
        raise ValueError("expected set, increment or decrement")
    return word, count(number, 0, 255, "number")


def classifier(value):
    found = re.fullmatch(r"([a-z-]+):(\d{1,9})/(\d{1,9})", value)
    if not found or found[1] not in CLASSIFIERS or not int(found[3]) < int(found[2]):
        raise ValueError("expected per-connection-classifier=values:divider/remainder")
    return found[1], int(found[2]), int(found[3])


def nth(value):
    every, _, packet = value.partition(",")
    every = count(every, 1, 10 ** 6, "number")
    return every, count(packet or 0, 0, every, "number")


def headers(value):
    names, _, how = value.partition(":")
    if how not in ("", "exact", "contains"):
        raise ValueError("expected exact or contains")
    return sorted(words(names, HEADERS, "header"), key=HEADERS.index, reverse=True), how or "exact"


def yes(value):
    if type(value) is bool:
        return value
    if str(value).lower() not in ("yes", "no", "true", "false"):
        raise ValueError("expected yes or no")
    return str(value).lower() in ("yes", "true")


def _mac(value):
    from openros_engine import hardware
    return hardware(value)


def _written_rate(value, full=False):
    inverted, amount, every, burst, mode = rate(value)
    return ("!" if inverted else "") + f"{scaled(amount)}{'' if every == 1 else '/' + duration(every)},{scaled(burst)}" + (
        ":" + mode if full or ":" in value else "")


def _written_dst_limit(value, full=False):
    amount, every, burst, by, expire = dst_limit(value)
    return f"{amount}{'' if every == 1 else '/' + duration(every)},{burst},{by}" + (
        "/" + duration(expire) if full or "/" in value.rpartition(",")[2] else "")


def _written_headers(value, full=False):
    names, how = headers(value)
    return ",".join(names) + (":" + how if full or ":" in value else "")


def _written_time(value):
    start, end, days = timing(value)
    return f"{duration(start)}-{duration(end)}," + ",".join(DAYS[day] for day in days)


def _written_tos(value):
    number, mask = tos(value)
    return (hex(number) if number else "0") + ("" if mask == 255 else "/0x%X" % mask)


def _written_timeout(value):
    if value in ("none-static", "none-dynamic"):
        return value
    return duration(seconds(value)) if seconds(value) else "none-dynamic"


def guest(value):
    """What a packet has to do with a guest of the hotspot, as {word: whether it has to be so}. The first word on a thing counts."""
    found = {}
    for part in value.split(","):
        inverted, word = invert(part)
        if word not in GUESTS:
            raise ValueError(f"invalid hotspot: {word}")
        found.setdefault(word, not inverted)
    return {word: found[word] for word in GUESTS if word in found}


def content(value):
    """The bytes to look for."""
    if not 1 <= len(value.encode()) <= 128:
        raise ValueError("invalid content length (1..128)")
    return value.encode()


def tls_host(value):
    """A name where * stands for any letters: how it begins, what it holds and how it ends. A name without * has no end."""
    first, *rest = value.encode().split(b"*")
    if not re.fullmatch(r"[A-Za-z0-9_.*-]*[A-Za-z0-9_.-][A-Za-z0-9_.*-]*", value) or len(value) > 253:
        raise ValueError("tls-host is a name, where * stands for any letters. Linux cannot look for other patterns")
    if any(len(text) > 119 for text in (first, *rest)):
        raise ValueError("tls-host is too long")
    # The packet holds these as well, whatever the name is.
    if any(text and text.lower() in word for text in rest for word in (b"http/1.1", b"h2", b"h3")):
        raise ValueError("Linux looks for the parts of tls-host in the whole packet, and one of these parts is in every packet")
    return (first, [text for text in rest[:-1] if text], rest[-1]) if rest else (first, [], None)


def _written_icmp(value):
    kind, code = icmp(value)
    return spanned(*kind) + ("" if code is None else ":" + spanned(*code))


def _written_limit(value, family):
    number, _, size = value.partition(",")
    return f"{count(number, 0, 65535, 'number')},{count(size or (32 if family == 4 else 128), 0, 32 if family == 4 else 128, 'prefix')}"


def _in_order(table):
    return lambda value: ",".join(sorted(words(value, table, "value"), key=table.get))


def full(key, value):
    """The form of a property that also names the parts nobody gave, such as the mode of a limit."""
    inverted, plain = invert(value)
    if key == "tos" and re.match(r"0(/|$)", plain):
        return ("!" if inverted else "") + "0x0" + plain[1:]
    write = {"limit": _written_rate, "dst-limit": _written_dst_limit, "headers": _written_headers}.get(key)
    return ("!" if inverted else "") + write(plain, True) if write else value


def normal(key, value, family=4):
    """The form in which a property is kept and shown."""
    if key in FLAGS:
        return yes(value)
    value = str(value)
    inverted, plain = invert(value)
    sign = "!" if inverted else ""
    if key == "protocol":
        return sign + protocol_name(protocol(plain, family), family)
    if key in ("src-address", "dst-address"):
        return sign + (str(network6(plain)) if family == 6 else between(*address4(plain)))
    if key == "to-addresses" and family == 4:
        return between(*address4(value))
    if key in ("to-addresses", "src-prefix", "dst-prefix"):
        return str(network6(value))
    if key in ("src-port", "dst-port", "port"):
        return sign + ",".join(spanned(*edges) for edges in ports(plain))
    if key in ("connection-state", "connection-nat-state"):
        return sign + _in_order(STATES if key == "connection-state" else NAT_STATES)(plain)
    if key in ("src-address-type", "dst-address-type"):
        return sign + _in_order(ADDRESS_TYPES)(plain)
    if key in ("connection-bytes", "connection-rate"):
        first, dash, last = plain.partition("-")
        if key == "connection-bytes" and not dash:
            return sign + str(count(first, 0, 1 << 32, "number"))
        ends = [count(end, 0, 1 << 32, "number") for end in (first, last or first)]
        return sign + "-".join(map(scaled if key == "connection-rate" else str, ends))
    if key in ("ttl", "hop-limit"):
        return "%s:%d" % compared(value)
    if key in ("new-ttl", "new-hop-limit"):
        return "%s:%d" % change(value)
    if key == "psd":
        threshold, delay, low, high = scan(value)
        return f"{threshold},{duration(delay)},{low},{high}"
    if key == "tcp-flags":
        flags = [flag.replace("ecn", "ece") for flag in value.split(",")]
        words(",".join(flag.removeprefix("!") for flag in flags), TCP_FLAGS, "TCP flag")
        return ",".join(sorted(flags, key=lambda flag: TCP_FLAGS[flag.removeprefix("!")]))
    if key == "headers":
        return sign + _written_headers(plain)
    written = {"limit": lambda v: _written_rate(sign + v), "dst-limit": _written_dst_limit, "time": lambda v: sign + _written_time(v),
               "address-list-timeout": _written_timeout}
    if key in written:
        if sign and key not in ("limit", "time"):
            raise ValueError(f"invalid value for argument {key}: it takes no !")
        return written[key](plain)
    signed = {"tos": _written_tos, "icmp-options": _written_icmp, "src-mac-address": _mac,
              "connection-limit": lambda v: _written_limit(v, family), "nth": lambda v: "%d,%d" % nth(v),
              "per-connection-classifier": lambda v: "%s:%d/%d" % classifier(v),
              "ingress-priority": lambda v: str(count(v, 0, 63, "priority")), "content": lambda v: content(v).decode(),
              "tls-host": lambda v: tls_host(v) and v}
    if key == "hotspot":
        return ",".join(("" if wanted else "!") + word for word, wanted in guest(value).items())
    if key in ("sniff-target", "socks5-server"):
        return str(ipaddress.IPv4Address(value))
    if key in PLAIN:
        return str(count(value, *PLAIN[key], key))
    return sign + signed[key](plain) if key in signed else value


# ---- rules ----
class Plan:
    """What the rules of one nftables table need. wide is set for an inet table, where a rule can meet both families."""

    def __init__(self, family=4, *, wide=False, prefix="addr_", filled=(), tables=None):
        self.family, self.wide, self.prefix = family, wide, prefix
        # Lists that rules add to. Their entries live in a second set, since a set of ranges takes none from a rule.
        self.filled = set(filled)
        self.tables = {"main": (0, 254), **(tables or {})}
        self.lists, self.groups, self.sets, self.chains, self.limits = set(), set(), {}, {}, {}
        # The tables and gateways that marked packets go to, by the number in the routing mark.
        self.routes, self.gateways = {}, {}
        # What openros_firewall_native adds: {chain: (texts, the chain to go on with after one of them, and after none)}, and
        # the chains that blank options.
        self.texts, self.blanks = {}, set()
        # What openros_firewall_ports tells about a packet, whether the guests of the hotspot matter, and whether copies go out.
        self.ports, self.priority, self.guests, self.copies = set(), False, False, False
        # Whether the rules go to the kernel. A plan that only checks a rule gives no numbers away.
        self.real = False

    def group(self, name):
        self.groups.add(name)
        return "@" + group_name(name)

    def memory(self, name, kind, *, size=65535, timed=True):
        """A set the rules fill themselves."""
        # A connection number has no type of its own, only that of the expression it comes from.
        self.sets[name] = f"{{ {'typeof' if kind == 'ct id' else 'type'} {kind}; size {size}; flags dynamic{',timeout' if timed else ''}; }}"
        return "@" + name

    def port(self, name):
        """The number that stands for a port of a bridge."""
        self.ports.add(name)
        return port_numbers([name])[name] if self.real else 1

    def table(self, name):
        # A saved rule can outlive its table. It then names a number no table has, so it matches and routes nothing.
        return self.tables.get(name, (255, 0))[0]


def group_name(name):
    return "if_" + name.encode().hex()


def filled_by(rules):
    """The address lists that rules add to."""
    return {rule["address-list"] for rule in rules if rule.get("address-list")
            and rule.get("action") in ("add-src-to-address-list", "add-dst-to-address-list") and not rule.get("disabled")}


def compile_rule(rule, kind, plan, *, tag="", stats=(0, 0)):
    """The nftables rules that do what a rule says. All of them carry the rule's tag, and only one of them can match a packet
    and count it. Rules that prepare the match come first and count nothing."""
    writer = _Writer(rule, kind, plan, tag)
    if lacking(rule) or gone(rule) or unserved(rule):
        return []
    comment = f' comment "{tag}"' if tag else ""
    counter = "counter" if stats == (0, 0) else f"counter packets {int(stats[0])} bytes {int(stats[1])}"
    results, ending = [], writer.act()
    choices = list(itertools.islice(itertools.product(*writer.either), 129))
    if len(choices) > 128:
        raise ValueError("the rule combines too many alternatives")
    budget = [writer.budget] if writer.budget else []
    if budget and len(choices) > 1:
        # The rules made of one share its limit.
        plan.limits["limit_" + writer.tag] = writer.budget.removeprefix("limit ")
        budget = [f'limit name "limit_{writer.tag}"']
    if writer.texts:
        # The search is a rule of a chain of its own, which the kernel gets after the others. What comes after a match that
        # keeps count follows it, in a second chain.
        if rule.get("action") == "return":
            raise ValueError("content and tls-host do not go with action=return on Linux")
        found = goal = "found_" + writer.tag
        plan.chains[found] = [" ".join(terms) + comment for terms in (
            *writer.before, [*writer.after, *([writer.budget] if writer.budget else []), counter, *ending])]
        for number, (parts, inverted) in enumerate(reversed(writer.texts)):
            step = None if inverted else goal
            for part, texts in enumerate(reversed(parts)):
                name = f"look{number}_{part}_{writer.tag}"
                plan.chains[name] = []
                plan.texts[name] = texts, step, goal if inverted else None
                step = name
            goal = step
        return [" ".join([*writer.match, *itertools.chain.from_iterable(either), "jump " + goal]) for either in choices]
    for index, either in enumerate(choices):
        match = [*writer.match, *itertools.chain.from_iterable(either)]
        results += [" ".join([*match, *extra[1:]]) + comment for extra in writer.before if extra[0] in match]
        results.append(" ".join([*match, *writer.after, *budget, counter if not index else "counter", *ending]) + comment)
    return results


class _Writer:
    def __init__(self, rule, kind, plan, tag):
        self.rule, self.kind, self.plan, self.tag = rule, kind, plan, tag or "new"
        self.match, self.either, self.before, self.after, self.budget, self.texts = [], [], [], [], "", []
        chain, self.action = rule.get("chain"), rule.get("action", "accept")
        action = self.action
        label(chain or "", "chain name")
        self.hook = HOOKS[kind].get(chain, (None, None, None))[1]
        if action in MISSING:
            raise ValueError(f"action {action} is not available: {MISSING[action]}")
        if action not in ACTIONS[plan.family, kind]:
            raise ValueError(f"invalid action {action!r} for chain {chain}")
        stray = SPARE & rule.keys() - TAKES.get(action, set()) - {"passthrough"}
        if stray:
            raise ValueError(f"{sorted(stray)[0]} does not go with action {action}")
        self.proto_not, proto = invert(rule.get("protocol", ""))
        # In an inet table a protocol can also name the family, as earlier releases allowed.
        self.proto = protocol(proto, plan.family) if proto else None
        self.family = plan.family if not plan.wide or kind != "filter" else None
        if self.family is None and not self.proto_not:
            self.family = {1: 4, 58: 6}.get(self.proto)
        elif self.proto == 58 and plan.family == 4:
            raise ValueError("NAT supports IPv4 only" if kind == "nat" else "unsupported protocol for this address family")
        for key in ("src-address", "dst-address"):
            if key in rule and ":" in rule[key]:
                if self.family == 4:
                    raise ValueError(f"incompatible {key}: {rule[key]!r}")
                self.family = 6
            elif key in rule and self.family == 6 and plan.family == 4:
                raise ValueError(f"incompatible {key}: {rule[key]!r}")
        if plan.wide and kind != "filter":
            self.match.append("meta nfproto ipv4")
        for key in ("in-interface", "out-interface", "in-interface-list", "out-interface-list"):
            if key in rule:
                self.interface(key, rule[key])
        for key in ("in-bridge-port", "out-bridge-port", "in-bridge-port-list", "out-bridge-port-list"):
            if key in rule:
                self.bridge_port(key, rule[key])
        for key in fields(plan.family, kind):
            if key in rule and hasattr(self, "_" + key.replace("-", "_")):
                getattr(self, "_" + key.replace("-", "_"))(rule[key])
        if any(key in rule for key in ("src-port", "dst-port", "port", "to-ports")) and (
                self.proto_not or self.proto not in WITH_PORTS):
            raise ValueError("to-ports valid only for tcp/udp/sctp/dccp" if "to-ports" in rule else "ports require a transport protocol")
        if action == "socksify":
            # Also said when the rule does nothing yet.
            self.word("dnat")

    @property
    def ip(self):
        """The header the rule looks at. A rule of the shared table that names no address family gets the plan's."""
        return "ip6" if (self.family or self.plan.family) == 6 else "ip"

    def raw4(self):
        if self.plan.wide and self.kind == "filter":
            self.match.append("meta nfproto ipv4")

    # Interfaces
    def interface(self, key, value):
        inward = key.startswith("in-")
        self.passes(inward)
        inverted, name = invert(value)
        word, sign = "iifname" if inward else "oifname", "!= " if inverted else ""
        if key.endswith("-list"):
            label(name, "interface list")
            # Every interface is in "all" and none is in "none", so one of the two answers is known.
            if name == "all" and not inverted or name == "none" and inverted:
                return
            name = "none" if name == "all" else name
            self.match.append(f"{word} {'' if name == 'none' else sign}{self.plan.group(name)}")
        elif name == "all-ppp":
            self.match.append(f"meta {word[:3]}type {sign}ppp")
        elif name in KINDS:
            self.match.append(f"{word} {sign}{self.plan.group(name)}")
        else:
            self.match.append(f'{word} {sign}"{interface(name)}"')

    def passes(self, inward):
        """Whether a packet has an interface to look at in this chain."""
        if inward and self.hook == "output":
            raise ValueError("incoming interface matching not possible in output chain")
        if not inward and self.hook in ("input", "prerouting"):
            raise ValueError("outgoing interface matching not possible in input and prerouting chains")

    def bridge_port(self, key, value):
        from openros_firewall_ports import came, goes
        inward, (inverted, name) = key.startswith("in-"), invert(value)
        self.passes(inward)
        if key.endswith("-list"):
            label(name, "interface list")
        names = {name if name in KINDS else interface(name)} if not key.endswith("-list") else {name}
        if name in KINDS or key.endswith("-list"):
            # Which of its members are ports of a bridge is looked up again with those of the other groups.
            group = "ports:" + name
            self.plan.groups.add(group)
            names = members([group])[group] if self.plan.real else {"port"}
        parts = (came if inward else goes)(self.plan, names, inverted)
        if len(parts) == 1:
            self.match += parts[0]
        else:
            self.either.append(parts)

    def _ingress_priority(self, value):
        from openros_firewall_ports import priority
        inverted, plain = invert(str(value))
        parts = priority(self.plan, count(plain, 0, 63, "priority"), inverted, self.hook)
        if len(parts) == 1:
            self.match += parts[0]
        else:
            self.either.append(parts)

    def _hotspot(self, value):
        """A guest comes from an interface of the hotspot. hs_auth holds the addresses that have signed in."""
        self.plan.guests = True
        self.raw4()
        wanted = guest(value)
        source, target = "iifname {}@hs_device", "oifname {}@hs_device"
        for word, term in (("from-client", source), ("to-client", target)):
            if word in wanted:
                self.match.append(term.format("" if wanted[word] else "!= "))
        if "local-dst" in wanted:
            self.match.append(f"fib daddr type {'' if wanted['local-dst'] else '!= '}local")
        if "auth" in wanted:
            known = [["iifname @hs_device", "ip saddr @hs_auth"], ["iifname != @hs_device", "oifname @hs_device", "ip daddr @hs_auth"]]
            other = [["iifname @hs_device", "ip saddr != @hs_auth"], ["iifname != @hs_device", "oifname != @hs_device"],
                     ["iifname != @hs_device", "oifname @hs_device", "ip daddr != @hs_auth"]]
            self.either.append(known if wanted["auth"] else other)
        if "http" in wanted:
            # Requests to the sign-in page: those sent to the router, and those the hotspot led there.
            from openros_firewall import portal
            asks = f"tcp dport {{ 80, {portal()} }}"
            self.either.append([["iifname @hs_device", "fib daddr type local", asks]] if wanted["http"] else [
                ["iifname != @hs_device"], ["iifname @hs_device", "fib daddr type != local"],
                ["iifname @hs_device", "fib daddr type local", "meta l4proto != tcp"],
                ["iifname @hs_device", "fib daddr type local", asks.replace("dport", "dport !=")]])

    # Texts
    def _content(self, value):
        inverted, plain = invert(value)
        self.texts.append(([[(content(plain), 0)]], inverted))

    def _tls_host(self, value):
        """The name is in the first packet a client sends, after its length and the kind of the field that holds it."""
        inverted, plain = invert(value)
        first, middle, last = tls_host(plain)
        if self.proto_not or self.proto != 6:
            raise ValueError("tls host matcher valid only for tcp")
        self.match += ["@ih,0,16 0x1603", "@ih,40,8 0x01"]
        if last is None:
            size = len(first)
            parts = [[b"\0\0" + (size + 5).to_bytes(2, "big") + (size + 3).to_bytes(2, "big") + b"\0" + size.to_bytes(2, "big") + first]]
        else:
            # The length of the name is right before it, and any length will do.
            parts = [[b"\0" + size.to_bytes(2, "big") + first for size in range(len(first), 254)]] if first else []
            parts += [[text] for text in middle] + ([[last + end for end in TLS_ENDS]] if last else [])
        # 2 is for letters of any case.
        self.texts.append(([[(text, 2) for text in texts] for texts in parts], inverted))

    # Addresses
    def _address(self, word, value):
        inverted, plain = invert(value)
        if ":" in plain:
            target, family = str(network6(plain)), "ip6"
        else:
            target, family = between(*address4(plain)), "ip"
            self.family = self.family or 4
            if "/" not in target and "-" not in target:
                target += "/32"
        self.match.append(f"{family} {word} {'!= ' if inverted else ''}{target}")

    def _src_address(self, value):
        self._address("saddr", value)

    def _dst_address(self, value):
        self._address("daddr", value)

    def _list(self, word, value):
        inverted, name = invert(value)
        if self.family == 6 and self.plan.family == 4:
            raise ValueError("address lists support IPv4 only")
        self.family = self.plan.family
        self.plan.lists.add(name)
        term, fixed = f"{self.ip} {word} ", "@" + set_name(name, self.plan.prefix)
        if name not in self.plan.filled:
            self.match.append(term + ("!= " if inverted else "") + fixed)
        elif inverted:
            self.match += [term + "!= " + fixed, term + "!= " + fixed + "_d"]
        else:
            self.either.append([[term + fixed], [term + "!= " + fixed, term + fixed + "_d"]])

    def _src_address_list(self, value):
        self._list("saddr", value)

    def _dst_address_list(self, value):
        self._list("daddr", value)

    def _type(self, word, value):
        inverted, plain = invert(value)
        names = words(plain, ADDRESS_TYPES, "address type")
        self.match.append(f"fib {word} type {'!= ' if inverted else ''}{{ {', '.join(names)} }}")

    def _src_address_type(self, value):
        self._type("saddr", value)

    def _dst_address_type(self, value):
        self._type("daddr", value)

    def _src_mac_address(self, value):
        inverted, plain = invert(value)
        if self.hook in ("output", "postrouting"):
            raise ValueError(f"src-mac-address is unavailable in {self.rule['chain']}")
        self.match.append(f"ether saddr {'!= ' if inverted else ''}{_mac(plain).lower()}")

    # Protocols
    def _protocol(self, value):
        self.match.append(f"meta l4proto {'!= ' if self.proto_not else ''}{SPOKEN.get(self.proto, self.proto)}")

    def _port(self, value, word=None):
        inverted, plain = invert(value)
        found = port_set(ports(plain))
        head = "th" if self.proto == 136 else WITH_PORTS.get(self.proto, "th")
        target = found[0] if len(found) == 1 else "{ " + ", ".join(found) + " }"
        if word:
            self.match.append(f"{head} {word} {'!= ' if inverted else ''}{target}")
        elif inverted:
            self.match += [f"{head} sport != {target}", f"{head} dport != {target}"]
        else:
            self.either.append([[f"{head} sport {target}"], [f"{head} sport != {target}", f"{head} dport {target}"]])

    def _src_port(self, value):
        self._port(value, "sport")

    def _dst_port(self, value):
        self._port(value, "dport")

    def only(self, number, what):
        if self.proto_not or self.proto != number:
            raise ValueError(f"{what} requires protocol {protocol_name(number, self.plan.family)}")

    def _tcp_mss(self, value):
        self.only(6, "tcp-mss")
        inverted, plain = invert(value)
        self.match.append(f"tcp option maxseg size {'!= ' if inverted else ''}{spanned(*span(plain, what='size'))}")

    def _tcp_flags(self, value):
        self.only(6, "tcp-flags")
        flags = [flag.replace("ecn", "ece") for flag in value.split(",")]
        mask = words(",".join(flag.removeprefix("!") for flag in flags), TCP_FLAGS, "TCP flag")
        wanted = " | ".join(flag.replace("ece", "ecn") for flag in flags if not flag.startswith("!")) or "0"
        self.match.append(f"tcp flags & ({' | '.join(mask).replace('ece', 'ecn')}) == ({wanted})")

    def _icmp_options(self, value):
        six = (self.family or self.plan.family) == 6
        if self.proto_not or self.proto != (58 if six else 1):
            raise ValueError("ICMP options require the matching ICMP protocol")
        word = "icmpv6" if six else "icmp"
        inverted, plain = invert(value)
        kind, code = icmp(plain)
        kind, code = spanned(*kind), None if code in (None, (0, 255)) else spanned(*code)
        if not inverted:
            self.match += [f"{word} type {kind}"] + ([f"{word} code {code}"] if code else [])
        elif code:
            self.either.append([[f"{word} type != {kind}"], [f"{word} type {kind}", f"{word} code != {code}"]])
        else:
            self.match.append(f"{word} type != {kind}")

    # The packet
    def _dscp(self, value):
        inverted, plain = invert(str(value))
        self.match.append(f"{self.ip} dscp {'!= ' if inverted else ''}{count(plain, 0, 63, 'DSCP')}")

    def _tos(self, value):
        inverted, plain = invert(value)
        number, mask = tos(plain)
        if self.ip != "ip6":
            self.raw4()
        # The traffic class of IPv6 begins in the middle of the first byte. nft masks such a field in the wrong place,
        # so the rule looks at both bytes around it.
        field, shift = ("@nh,0,16", 4) if self.ip == "ip6" else ("@nh,8,8", 0)
        self.match.append(f"{field} & {mask << shift:#x} {'!=' if inverted else '=='} {(number & mask) << shift:#x}")

    def _packet_size(self, value):
        inverted, plain = invert(value)
        self.match.append(f"meta length {'!= ' if inverted else ''}{spanned(*span(plain, what='size'))}")

    def _ipv4_options(self, value):
        if value not in OPTIONS:
            raise ValueError("invalid ipv4-options")
        if value not in OPTION_TERMS:
            raise ValueError(f"ipv4-options={value} is not available on OpenROS")
        self.match += OPTION_TERMS[value]

    def _ttl(self, value):
        word, number = compared(str(value))
        self.match.append(f"ip ttl {COMPARE[word]}{number}")

    def _hop_limit(self, value):
        word, number = compared(str(value))
        self.match.append(f"ip6 hoplimit {COMPARE[word]}{number}")

    def _fragment(self, value):
        # The first fragment still holds the ports, so it counts as a whole packet.
        self.match.append(f"ip frag-off & 0x1fff {'!=' if yes(value) else '=='} 0")

    def _headers(self, value):
        inverted, plain = invert(value)
        names, how = headers(plain)
        terms = [HEADER_TERMS[name] for name in names]
        if how == "exact":
            terms += [HEADER_TERMS[name].replace("exists", "missing") if "exists" in HEADER_TERMS[name]
                      else HEADER_TERMS[name].replace("l4proto ", "l4proto != ")
                      for name in reversed(HEADERS) if name not in names and name != "proto"]
        if not inverted:
            self.match += terms
            return
        # Not all of them: the first one that fails can be any, so each gets a rule of its own.
        self.either.append([[*terms[:at], self.opposite(term)] for at, term in enumerate(terms)])

    @staticmethod
    def opposite(term):
        if term.endswith("exists"):
            return term[:-6] + "missing"
        if term.endswith("missing"):
            return term[:-7] + "exists"
        return term.replace("!= ", "", 1) if "!= " in term else term.replace("l4proto ", "l4proto != ", 1)

    def _priority(self, value):
        inverted, plain = invert(str(value))
        self.match.append(f"meta priority {'!= ' if inverted else ''}0:{count(plain, 0, 65535, 'priority'):x}")

    def _ipsec_policy(self, value):
        found = re.fullmatch(r"(in|out)[,:](none|ipsec)", value)
        if not found:
            raise ValueError("expected ipsec-policy=in or out, none or ipsec")
        if found[1] == "in" and self.hook in ("output", "postrouting") or found[1] == "out" and self.hook in ("input", "prerouting"):
            raise ValueError(f"ipsec-policy={value} is unavailable in {self.rule['chain']}")
        there = "exists" if found[2] == "ipsec" else "missing"
        self.match.append(f"{'meta secpath' if found[1] == 'in' else 'rt ipsec'} {there}")

    def _realm(self, value):
        if self.hook in ("prerouting", "input"):
            # The realm is that of the route a packet takes. It has none before it is routed, or when it stays here.
            raise ValueError(f"realm is unavailable in {self.rule['chain']}")
        inverted, plain = invert(str(value))
        self.raw4()
        self.match.append(f"rt classid {'!= ' if inverted else ''}{count(plain, 0, 0xFFFFFFFF, 'realm')}")

    # Marks
    def _packet_mark(self, value):
        inverted, plain = invert(str(value))
        self.match.append(f"meta mark & {PACKET_MARK:#010x} {'!=' if inverted else '=='} {mark(plain):#x}")

    def _connection_mark(self, value):
        inverted, plain = invert(str(value))
        self.match.append(f"ct mark {'!= ' if inverted else ''}{mark(plain):#x}")

    def _routing_mark(self, value):
        inverted, plain = invert(value)
        number = self.plan.table(plain) << 24
        self.match.append(f"meta mark & {ROUTING_MARK:#x} {'!=' if inverted else '=='} {number:#x}")

    # Connections
    def _connection_state(self, value):
        inverted, plain = invert(value)
        self.match.append(f"ct state {'! ' if inverted else ''}{','.join(words(plain, STATES, 'connection-state'))}")

    def _connection_nat_state(self, value):
        inverted, plain = invert(value)
        names = words(plain, NAT_STATES, "connection-nat-state")
        if set(names) - {"srcnat", "dstnat"}:
            raise ValueError("endpoint-independent NAT is not available on OpenROS")
        found = ",".join({"srcnat": "snat", "dstnat": "dnat"}[name] for name in names)
        self.match.append(f"ct status {'! ' if inverted else ''}{found}")

    def _connection_type(self, value):
        inverted, plain = invert(value)
        if plain not in HELPERS:
            raise ValueError(f"invalid connection-type: {plain}")
        if HELPERS[plain] is None:
            raise ValueError(f"connection-type={plain} is not available on OpenROS")
        names = ", ".join(f'"{name}"' for name in HELPERS[plain])
        names = names if len(HELPERS[plain]) == 1 else f"{{ {names} }}"
        # Only a connection that a helper announced has a type, such as the data connection of FTP.
        if inverted:
            self.either.append([["ct status & expected == 0"], ["ct status expected", f"ct helper != {names}"]])
        else:
            self.match.append("ct helper " + names)

    def _connection_bytes(self, value):
        first, _, last = value.partition("-")
        first, last = count(first, 0, 1 << 32, "number"), count(last or first, 0, 1 << 32, "number")
        self.match.append(f"ct bytes >= {first}" if last < max(first, 1) else f"ct bytes {spanned(first, last)}")

    def _connection_rate(self, value):
        """The speed of a connection, told by two budgets of its own: above the first and not above the second."""
        inverted, plain = invert(value)
        first, _, last = plain.partition("-")
        edges = count(first, 0, 1 << 32, "rate"), count(last or first, 0, 1 << 32, "rate")
        if edges[1] and edges[1] < edges[0]:
            raise ValueError("connection-rate ends before it starts")

        def term(at, over):
            name = self.plan.memory(f"rate{at}_{self.tag}", "ct id")
            return f"update {name} {{ ct id timeout 1m {limiter(edges[at], 1, edges[at], 'bit', over)} }}"
        slow, fast = bool(edges[0]), bool(edges[1])
        if not inverted:
            self.after += ([term(0, True)] if slow else []) + ([term(1, False)] if fast else [])
        else:
            parts = ([[term(0, False)]] if slow else []) + ([[term(1, True)]] if fast else [])
            # Every speed is in a range without edges, so nothing is outside of it.
            self.either.append(parts or [["iifname " + self.plan.group("none")]])

    def _per_connection_classifier(self, value):
        inverted, plain = invert(value)
        what, divider, rest = classifier(plain)
        keys = [term for bit, term in ((1, f"{self.ip} saddr"), (4, "th sport"), (2, f"{self.ip} daddr"), (8, "th dport"))
                if CLASSIFIERS[what] & bit]
        self.match.append(f"jhash {' . '.join(keys)} mod {divider} seed 0x1 {'!=' if inverted else '=='} {rest}")

    def _connection_limit(self, value):
        inverted, plain = invert(value)
        number, _, size = plain.partition(",")
        width = 32 if self.plan.family == 4 else 128
        size = count(size or width, 0, width, "prefix length")
        name = self.plan.memory("conns_" + self.tag, "ipv4_addr" if width == 32 else "ipv6_addr", timed=False)
        net = ipaddress.ip_network(("0.0.0.0" if width == 32 else "::") + f"/{size}")
        care = "" if size == width else f" & {net.netmask}"
        head = "ip" if width == 32 else "ip6"
        self.after.append(f"add {name} {{ {head} saddr{care} ct count {'' if inverted else 'over '}"
                          f"{count(number, 0, 65535, 'number')} }}")

    # Rates and chance
    def _random(self, value):
        self.after.append(f"numgen random mod 100 < {count(value, 1, 99, 'percentage')}")

    def _nth(self, value):
        inverted, plain = invert(value)
        every, packet = nth(plain)
        self.after.append(f"numgen inc mod {every} {'!=' if inverted else '=='} {(packet - 1) % every}")

    def _limit(self, value):
        inverted, amount, every, burst, mode = rate(value)
        self.budget = limiter(amount, every, burst, mode, inverted)

    def _dst_limit(self, value):
        amount, every, burst, by, expire = dst_limit(value)
        kind = "ipv4_addr" if self.plan.family == 4 else "ipv6_addr"
        head = "ip" if self.plan.family == 4 else "ip6"
        parts = [(kind, f"{head} saddr")] if LIMIT_BY[by] & 4 else []
        parts += [(kind, f"{head} daddr")] if LIMIT_BY[by] & 1 else []
        parts += [("inet_service", "th dport")] if LIMIT_BY[by] & 2 else []
        name = self.plan.memory("dst_" + self.tag, " . ".join(part[0] for part in parts))
        self.after.append(f"update {name} {{ {' . '.join(part[1] for part in parts)} timeout {expire}s "
                          f"{limiter(amount, every, burst)} }}")

    def _time(self, value):
        parts = moments(value)
        if parts != [[]]:
            self.either.append(parts)

    def _psd(self, value):
        """New ports a host tries within the delay use up a budget, a low port more of it than a high one."""
        threshold, delay, low, high = scan(value)
        if self.proto_not or self.proto not in (None, 6, 17):
            raise ValueError("psd requires protocol tcp or udp")
        if self.proto is None:
            self.match.append("meta l4proto { 6, 17 }")
        seen = self.plan.memory("ports_" + self.tag, "ipv4_addr . inet_service")
        score = self.plan.memory("scan_" + self.tag, "ipv4_addr")
        fresh = f"ip saddr . th dport != {seen}"
        spend = f"update {score} {{ ip saddr timeout {delay}s limit rate over 1/week burst {threshold - 1 or 1} packets }}"
        parts = []
        for weight, ports_ in ((low, "th dport < 1024"), (high, "th dport >= 1024")):
            if weight:
                self.before += [[ports_, fresh, spend]] * (weight - 1)
                parts.append([ports_])
        if len(parts) == 1:
            self.match += parts[0]
        else:
            self.either.append(parts)
        self.after += [fresh, f"add {seen} {{ ip saddr . th dport timeout {delay}s }}", spend]

    # What a match does
    def act(self):
        rule, action, terms = self.rule, self.action, []
        if yes(rule.get("log", False)) or action == "log":
            terms.append(self.log())
        elif "log-prefix" in rule:
            log_prefix(rule["log-prefix"])
        doing = getattr(self, "do_" + action.replace("-", "_"), None)
        if doing:
            terms += doing()
        elif action in ("accept", "drop", "return", "notrack"):
            terms.append(action)
        if "passthrough" in TAKES.get(action, ()) and not yes(rule.get("passthrough", True)):
            if any(term.startswith("jump ") for term in terms):
                # Nothing can follow a jump in one rule, so the helper chain ends the matter itself.
                self.plan.chains[terms[-1].removeprefix("jump ")].append("accept")
            else:
                terms.append("accept")
        return terms

    def log(self):
        prefix = log_prefix(self.rule["log-prefix"]) + " " if self.rule.get("log-prefix") else ""
        chain = re.sub(r'["\\$]', "_", self.rule["chain"])
        return f'log prefix "{prefix}{chain}: " level info'

    def needs(self, key):
        if key not in self.rule:
            raise ValueError(f"{self.action} requires {key}")
        return self.rule[key]

    def do_jump(self):
        target = self.needs("jump-target")
        if target in HOOKS[self.kind]:
            raise ValueError("jump-target must be a chain of your own")
        return ["jump " + chain_name(self.kind, target)]

    def do_reject(self):
        how = self.rule.get("reject-with")
        if how is None:
            return ["reject with icmpx type no-route" if self.plan.wide and self.family is None else
                    "reject with icmpv6 type no-route" if self.ip == "ip6" else "reject with icmp type net-unreachable"]
        table = REJECT if self.plan.family == 4 else REJECT6
        if how not in table:
            raise ValueError(f"reject-with={how} is not available on OpenROS")
        word, kind = table[how]
        if word == "tcp":
            self.only(6, "reject-with=tcp-reset")
            return ["reject with tcp reset"]
        return [f"reject with {word} type {kind}"]

    def add_to(self, word):
        name = self.needs("address-list")
        self.plan.lists.add(name)
        self.plan.filled.add(name)
        timeout = self.rule.get("address-list-timeout", "none-dynamic")
        timed = "" if timeout in ("none-dynamic", "none-static", "0s") else f" timeout {seconds(timeout)}s"
        if timed == " timeout 0s":
            timed = ""
        # update starts the time of an entry again, add leaves one that is there alone.
        return [f"{'update' if timed else 'add'} @{set_name(name, self.plan.prefix)}_d "
                f"{{ {'ip6' if self.plan.family == 6 else 'ip'} {word}{timed} }}"]

    def do_add_src_to_address_list(self):
        return self.add_to("saddr")

    def do_add_dst_to_address_list(self):
        return self.add_to("daddr")

    # NAT
    def target(self, needed=True):
        """The address part and the port part of a translation."""
        port = ":" + spanned(*ports(self.rule["to-ports"])[0]) if "to-ports" in self.rule else ""
        if "," in self.rule.get("to-ports", ""):
            raise ValueError("to-ports takes one port or range")
        if "to-addresses" not in self.rule:
            if needed and not port:
                raise ValueError("to-addresses or to-ports must be specified")
            return "", port
        value = self.rule["to-addresses"]
        if self.plan.family == 4:
            first, last = address4(value)
            return str(first) if first == last else f"{first}-{last}", port
        net = network6(value)
        if net.network_address.is_multicast or net.network_address.is_loopback or net.network_address.ipv4_mapped:
            raise ValueError("expected a unicast IPv6 address")
        first, last = str(net[0]), str(net[-1])
        if port:
            first, last = f"[{first}]", f"[{last}]"
        return first if net.prefixlen == 128 else f"{first}-{last}", port

    def word(self, wanted=None):
        """snat or dnat, by the chain. A chain of one's own is told by its action."""
        source = self.hook in ("postrouting", "input") if self.hook else wanted != "dnat"
        word = "snat" if source else "dnat"
        if wanted and wanted != word:
            raise ValueError("dstnat/redirect/socksify action must be in dstnat/output chains" if wanted == "dnat"
                             else f"{self.action} action must be in srcnat chain")
        return word + (" ip" if self.plan.wide else "")

    def translate(self, word, options=""):
        address, port = self.target()
        if not address and self.plan.wide:
            raise ValueError("to-addresses is needed here")
        return [f"{word} to {address}{port}{options}"]

    def do_src_nat(self):
        return self.translate(self.word("snat"))

    def do_dst_nat(self):
        return self.translate(self.word("dnat"))

    def do_same(self):
        self.needs("to-addresses")
        return self.translate(self.word(), " persistent" if yes(self.rule.get("same-not-by-dst", False)) else "")

    def do_netmap(self):
        value = self.needs("to-addresses")
        if "to-ports" in self.rule:
            raise ValueError("netmap keeps the ports")
        if self.plan.family == 4:
            first, last = address4(value)
            nets = list(ipaddress.summarize_address_range(first, last))
            if len(nets) != 1:
                raise ValueError("netmap needs a network in to-addresses")
            target = f"{'' if self.plan.wide else ' ip'} prefix to {nets[0]}"
        else:
            target = f" ip6 prefix to {network6(value)}"
        return [self.word() + target]

    def do_masquerade(self):
        self.word("snat")
        port = self.target(False)[1]
        return ["masquerade" + (f" to {port}" if port else "")]

    def do_redirect(self):
        self.word("dnat")
        port = self.target(False)[1]
        return ["redirect" + (f" to {port}" if port else "")]

    def do_socksify(self):
        port, server, idle = socksified().get(self.needs("socksify-service"), (0, "", "changed just now"))
        if idle:
            raise ValueError(f"the Socksify item of the rule {idle}")
        if self.proto_not or self.proto is None:
            self.match.append("meta l4proto tcp")
        # Connections to the server itself go there directly, or none would ever reach it.
        self.match.append(f"{self.ip} daddr . tcp dport != {{ {server} }}")
        return [f"redirect to :{port}"]

    # Mangle
    def do_mark_packet(self):
        number = mark(str(self.needs("new-packet-mark")))
        return [f"meta mark set meta mark & {ROUTING_MARK:#x} | {number:#x}"]

    def do_mark_connection(self):
        return [f"ct mark set {mark(str(self.needs('new-connection-mark'))):#x}"]

    def route_mark(self, number):
        return [f"meta mark set meta mark & {PACKET_MARK:#010x} | {number << 24:#x}"]

    def do_mark_routing(self):
        name = self.needs("new-routing-mark")
        if self.hook not in (None, "prerouting", "output"):
            raise ValueError("routing-mark allowed only in output and prerouting chains")
        number = self.plan.table(name)
        if number:
            self.plan.routes[number] = self.plan.tables.get(name, (255, 0))[1]
        return self.route_mark(number)

    def do_route(self):
        gateway = self.needs("route-dst")
        if self.hook not in (None, "prerouting"):
            raise ValueError("route action allowed only in prerouting chains")
        gateway = str(ipaddress.IPv4Address(gateway))
        number = self.plan.gateways.setdefault(gateway, len(self.plan.gateways) + 1)
        if number > 64:
            raise ValueError("too many different route-dst addresses")
        return self.route_mark(number)

    def do_change_mss(self):
        if self.proto_not or self.proto != 6:
            raise ValueError("tcp mss change works only on tcp syn packets")
        value = self.needs("new-mss")
        size = "rt mtu" if value == "clamp-to-pmtu" else str(count(value, 1, 65534, "size"))
        return [f"tcp option maxseg size set {size}"]

    def pick(self, what, table):
        """A field that depends on another one: a helper chain looks up the value and a shared chain writes it."""
        name = f"pick_{self.tag}"
        entries = []
        for key, number in table.items():
            shared = f"put_{what.split()[1]}_{number}"
            self.plan.chains[shared] = [f"{what} set {number}"]
            entries.append(f"{key} : jump {shared}")
        source = "meta priority" if what.endswith("dscp") else what
        self.plan.chains[name] = [f"{source} vmap {{ {', '.join(entries)} }}"]
        return ["jump " + name]

    def do_change_dscp(self):
        value = str(self.needs("new-dscp"))
        what = f"{self.ip} dscp"
        if value == "from-priority":
            return self.pick(what, {f"0:{n:x}": n for n in range(64)})
        if value == "from-priority-to-high-3-bits":
            return self.pick(what, {f"0:{n:x}": n * 8 for n in range(8)})
        return [f"{what} set {count(value, 0, 63, 'DSCP')}"]

    def do_change_ttl(self, what="ip ttl", key="new-ttl"):
        how, number = change(self.needs(key))
        if how == "set":
            return [f"{what} set {number}"]
        step = number if how == "increment" else -number
        return self.pick(what, {n: min(255, max(0, n + step)) for n in range(256)})

    def do_change_hop_limit(self):
        return self.do_change_ttl("ip6 hoplimit", "new-hop-limit")

    def do_set_priority(self):
        value = str(self.needs("new-priority"))
        if self.hook == "prerouting" and self.ip != "ip6":
            raise ValueError("a forwarded IPv4 packet loses its priority after prerouting. Set it in forward or postrouting")
        if value == "from-ingress":
            from openros_firewall_ports import priority
            self.plan.chains[f"pick_{self.tag}"] = [
                " ".join([*part, f"meta priority set 0:{n:x}", "return"]) for n in range(8)
                for part in priority(self.plan, n, False, self.hook)]
            return ["jump pick_" + self.tag]
        if value in ("from-dscp", "from-dscp-high-3-bits"):
            shift = 3 if value.endswith("bits") else 0
            if self.ip == "ip6":
                # nft compares the keys of a map from this field in the wrong byte order. Single values are right.
                self.plan.chains[f"pick_{self.tag}"] = [f"ip6 dscp {n} meta priority set 0:{n >> shift:x}" for n in range(64)]
                return ["jump pick_" + self.tag]
            table = ", ".join(f"{n} : 0:{n >> shift:x}" for n in range(64))
            return [f"meta priority set {self.ip} dscp map {{ {table} }}"]
        return [f"meta priority set 0:{count(value, 0, 63, 'priority'):x}"]

    def do_clear_df(self):
        return ["ip frag-off set ip frag-off & 0xbfff"]

    def do_strip_ipv4_options(self):
        # The kernel still writes into the options of a packet it forwards, at places it noted before. Such a packet gets
        # the unused bit of its header, and loses the options when it leaves.
        name = "strip_" + self.tag
        self.plan.chains[name] = ["ip hdrlength 5 return", "meta iif != 0 meta oif != 0 ip frag-off set ip frag-off | 0x8000 return"]
        self.plan.blanks |= {name, LATE}
        return ["jump " + name]

    def sniff(self):
        """A copy of the packet goes to openros_firewall_sniff. What that sends itself is not copied again."""
        from openros_firewall_sniff import OWN, PORTS, statement
        port = self.rule.get("sniff-target-port") or PORTS.get(self.action.removeprefix("sniff-"), 0)
        self.plan.copies = True
        if self.hook in (None, "output", "postrouting"):
            self.match.append(f"meta priority != {OWN:#x}")
        return [statement(self.action, self.needs("sniff-target"), port, self.rule.get("sniff-id", 0))]

    do_sniff_tzsp = do_sniff_pc = sniff

    def prefix(self, word, old, new):
        old, new = network6(self.needs(old)), network6(self.needs(new))
        if old.prefixlen != new.prefixlen or not 1 <= old.prefixlen <= 64:
            raise ValueError("src-prefix and dst-prefix must have the same length, up to 64")
        self.match.append(f"ip6 {word} {old}")
        return [f"ip6 {word} set ip6 {word} & {new.hostmask} | {new.network_address}"]

    def do_snpt(self):
        return self.prefix("saddr", "src-prefix", "dst-prefix")

    def do_dnpt(self):
        return self.prefix("daddr", "src-prefix", "dst-prefix")


def log_prefix(value):
    if not value.isprintable() or re.search(r'["\\$]', value) or len(value.encode()) > 48:
        raise ValueError("invalid log prefix")
    return value


def utc_offset():
    return time.localtime().tm_gmtoff or 0


def timed(rules):
    """Whether a rule depends on the local time, so that a change of the time zone or summer time matters."""
    return any("time" in rule and not rule.get("disabled") for rule in rules)


# ---- interface groups ----
def including(rows):
    """Interface lists with the lists they include and exclude. Before these were kept with the list, the console kept them."""
    import json
    if all("include" in row for row in rows):
        return rows
    try:
        older = json.loads(Path("/etc/openros/engine.json").read_text())["interface/list"]["extra"]
    except (OSError, ValueError, KeyError, TypeError):
        return rows
    return [row if "include" in row else {**{key: older.get(row.get(".id"), {}).get(key, "") for key in ("include", "exclude")}, **row}
            for row in rows]


def members(names):
    """The interfaces that are in each group now. Built-in lists and kinds are told from the kernel."""
    import json
    result = {name: set() for name in names}
    if not result:
        return result
    apart = {name for name in result if name.startswith("ports:")}
    if apart:
        # The same groups, of the ports of bridges only.
        whole = members({name.removeprefix("ports:") for name in apart} | names - apart if isinstance(names, (set, frozenset))
                        else {name.removeprefix("ports:") for name in names})
        bridged = {path.parent.name for path in Path("/sys/class/net").glob("*/brport")}
        return {name: whole[name.removeprefix("ports:")] & bridged if name in apart else whole[name] for name in result}
    links = {}
    for folder in Path("/sys/class/net").glob("*"):
        try:
            info = dict(line.split("=", 1) for line in (folder / "uevent").read_text().splitlines() if "=" in line)
            links[folder.name] = info.get("DEVTYPE", ""), int((folder / "type").read_text()), (folder / "device").exists()
        except (OSError, ValueError):
            continue
    ppp = {name for name, (_, kind, _) in links.items() if kind == 512}
    from openros_ppp_follow import dialed
    # The user made the clients and the entries for the users of a server. Only the other sessions are dynamic.
    dynamic = ppp - dialed() if ppp else ppp
    fixed = {"all-vlan": {n for n, (kind, _, _) in links.items() if kind == "vlan"},
             "all-wireless": {n for n, (kind, _, _) in links.items() if kind == "wlan"},
             "all-ethernet": {n for n, (kind, number, real) in links.items() if number == 1 and real and kind != "wlan"},
             "all-ppp": ppp, "dynamic": dynamic, "static": links.keys() - dynamic, "all": set(links), "none": set()}
    lists = [name for name in result if name not in fixed]
    if lists:
        try:
            from openros_routing_detect import members as rows
            from openros_sections import _load
            tables = _load()["tables"]
            found, about = rows(tables), {row["name"]: row for row in including(tables.get("interface/list", []))}
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            found, about = [], {}
        own = {}
        for row in found:
            if row.get("interface") and not yes(row.get("disabled") or False):
                own.setdefault(row.get("list"), set()).add(row["interface"])

        def whole(name, above=()):
            """What a list includes, without what it excludes, and with its own members in any case."""
            if name in fixed or name in above:
                return set(fixed.get(name, ()))
            part = {key: set().union(*(whole(other, (*above, name)) for other in about.get(name, {}).get(key, "").split(",") if other))
                    for key in ("include", "exclude")}
            return part["include"] - part["exclude"] | own.get(name, set())
        for name in lists:
            result[name] = whole(name)
    for name in result:
        if name in fixed:
            result[name] = set(fixed[name])
        result[name] = {item for item in result[name] if re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,14}", item)}
    return result


def settle(rule, changes=()):
    """Put aside what the action of a rule does not take, and bring back what it takes. changes: what was just given."""
    aside = {key: value for key, value in (rule.pop("idle", None) or {}).items() if key not in changes}
    takes = TAKES.get(rule.get("action"), ())
    for key in SPARE & rule.keys() - set(takes):
        aside[key] = rule.pop(key)
    for key in aside.keys() & set(takes):
        rule.setdefault(key, aside.pop(key))
    aside = {key: aside[key] for key in sorted(aside) if aside[key] not in ("", None)}
    if aside:
        rule["idle"] = aside
    return rule


# What else a rule can name, by the menu that has it. The number of a list or table takes the place of its name when it goes.
REFERS = {"interface/list": ("in-interface-list", "out-interface-list", "in-bridge-list", "out-bridge-list", "in-bridge-port-list",
                             "out-bridge-port-list"),
          "routing/table": ("routing-mark", "new-routing-mark"), "ip/socksify": ("socksify-service",)}
GONE = re.compile(r"!?\*[0-9A-F]{1,8}")


def gone(rule):
    """Whether a rule names an interface list, a routing table or an item of Socksify that was removed."""
    return any(GONE.fullmatch(str(rule.get(key, ""))) for keys in REFERS.values() for key in keys
               if key != "socksify-service" or rule.get("action") == "socksify")


def socksified():
    """{name: (its port, its server and the port there, why it takes no connections)} of the items of Socksify."""
    from openros_socks import items
    try:
        return items()
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def unserved(rule):
    """Why a rule does nothing, or None. The listing says it above the rule."""
    if rule.get("action") in ("sniff-tzsp", "sniff-pc"):
        missing = lacking(rule)
        return missing and f"The rule does nothing until {missing} is set. No copies are sent"
    if rule.get("action") != "socksify":
        return None
    name, (inverted, proto) = rule.get("socksify-service"), invert(rule.get("protocol", ""))
    passes = ". Its connections do not go through a SOCKS5 server"
    if not name:
        return "The rule does nothing until socksify-service is set" + passes
    idle = socksified().get(name, (0, "", "was removed"))[2]
    if idle:
        return f"The rule does nothing, because its Socksify item {idle}" + passes
    if proto and (proto == "tcp") == inverted:
        return "The rule does nothing, because Socksify carries TCP only"
    return None


def loose(rule):
    """The interface a rule names as a port of a bridge although it is none now, or None."""
    for key in ("in-bridge-port", "out-bridge-port"):
        name = str(rule.get(key) or "").removeprefix("!")
        port = Path("/sys/class/net") / name / "brport"
        if name and name not in KINDS and not port.exists() and port.parent.exists():
            return name
    return None


def deaf(rule):
    """Whether a rule asks for the port that a frame leaves a bridge by, while bridged frames do not pass the IP firewall."""
    from openros_firewall_ports import CALLED, _on
    return bool(rule.get("out-bridge-port") or rule.get("out-bridge-port-list")) and not _on(CALLED)


def asleep(rule):
    """Whether the time of a rule leaves out this moment."""
    if not rule.get("time"):
        return False
    inverted, value = invert(rule["time"])
    start, end, days = timing(value)
    now = int(time.time()) + utc_offset()
    # The first of January 1970 was a Thursday.
    day, second = (now // 86400 + 4) % 7, now % 86400
    return (day in days and (start <= second < end if start < end else second >= start or second < end)) == inverted


def remark(rule):
    """What the listing says above a rule, or None."""
    if name := loose(rule):
        return f"in/out-bridge-port matcher not possible when interface ({name}) is not slave"
    if why := unserved(rule):
        return why
    if deaf(rule):
        return "out-bridge-port finds nothing while use-ip-firewall of the bridge settings is off"
    if asleep(rule):
        return "The time of the rule is not now"
    if rule.get("socks5-server") or rule.get("socks5-port"):
        return "Nothing uses socks5-server and socks5-port of the rule. The item that socksify-service names has the server"
    return None


def lacking(rule):
    """What the action of a rule still needs before it can do anything, or None."""
    if rule.get("action") in ("snpt", "dnpt"):
        return next((key for key in ("src-prefix", "dst-prefix") if key not in rule), None)
    if rule.get("action") == "sniff-pc" and rule.get("sniff-target") and rule.get("sniff-target-port") in ("", None, "0", 0):
        return "sniff-target-port"
    key = NEEDS.get(rule.get("action"))
    return key if key and rule.get(key) in ("", None) else None


def check(rule):
    """Refuse a rule that names an interface list, a routing table or an item of Socksify which is not there."""
    from openros_sections import _load
    rule = {key: value for key, value in {**rule.get("idle", {}), **rule}.items() if not GONE.fullmatch(str(value))}
    lists = {str(rule[key]).removeprefix("!") for key in ("in-interface-list", "out-interface-list", "in-bridge-port-list",
                                                          "out-bridge-port-list") if rule.get(key)}
    tables = {str(rule[key]).removeprefix("!") for key in ("routing-mark", "new-routing-mark") if rule.get(key)}
    if rule.get("socksify-service"):
        from openros_socks import items
        if rule["socksify-service"] not in items():
            raise ValueError("input does not match any value of socksify-service")
    if lists - set(BUILT_IN_LISTS):
        known = {row["name"] for row in _load()["tables"].get("interface/list", [])}
        for name in sorted(lists - known - set(BUILT_IN_LISTS)):
            raise ValueError(f"no such interface list: {name}")
    for name in sorted(tables - routing_tables().keys() - {"main"}):
        raise ValueError(f"no such routing table: {name}")


def broken(rule):
    """Whether a rule that is on cannot work: it names an interface that is not there now, or it lacks a value.
    The console shows such a rule as invalid."""
    if rule.get("disabled"):
        return False
    if lacking(rule) or gone(rule) or loose(rule) or deaf(rule) or asleep(rule) or (
            rule.get("action") == "socksify" and socksified().get(rule["socksify-service"], (0, "", "gone"))[2]):
        return True
    for key in ("in-interface", "out-interface", "in-bridge-port", "out-bridge-port"):
        name = str(rule.get(key, "")).removeprefix("!")
        if name and name not in KINDS and not (Path("/sys/class/net") / name).exists():
            return True
    return False


def marks(tables, what):
    """The packet or connection marks that rules set or look for. tables holds rules by menu."""
    found = set()
    for rows in tables.values():
        for row in rows:
            for key in ("new-" + what + "-mark", what + "-mark"):
                name = str(row.get(key, "")).removeprefix("!")
                if name and name != "no-mark":
                    found.add(name)
    return sorted(found)


def routing_tables():
    """The routing tables a mark can name: {name: (number in the mark, Linux table)}."""
    from openros_routing_rules import targets
    from openros_sections import _load
    try:
        known = targets(_load()["tables"])
    except (OSError, ValueError, KeyError):
        known = {}
    known = {name: number for name, number in known.items() if name not in ("main", "local")}
    numbers = _numbers(sorted(known))
    return {"main": (0, 254), **{name: (numbers[name], known[name]) for name in numbers}}


def port_numbers(names):
    """The number each port of a bridge has in openros_firewall_ports."""
    return _numbers(names, NUMBERS.with_name("openros-port-numbers.json"), 1) if names else {}


def _numbers(names, file=None, low=65):
    """A mark has room for 8 bits, the number of a table can be much longer. Each name keeps the number it got first."""
    file = file or NUMBERS
    with open(file.with_suffix(".lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            known = json.loads(file.read_text())
        except (OSError, ValueError):
            known = {}
        before = dict(known)
        for name in names:
            if name in known:
                continue
            free = sorted(set(range(low, 255)) - set(known.values()))
            if not free:
                # Only now are the numbers of those that are gone given away.
                known = {old: number for old, number in known.items() if old in names}
                free = sorted(set(range(low, 255)) - set(known.values()))
            if not free:
                raise ValueError("too many routing tables" if file == NUMBERS else "too many ports of bridges in rules")
            known[name] = free[0]
        if known != before:
            staged = file.with_suffix(".tmp")
            staged.write_text(json.dumps(known))
            staged.replace(file)
    return {name: known[name] for name in names}


def table_mark(name):
    """The mark and mask of packets with a routing mark, as "ip rule" takes them."""
    number = _numbers([name])[name] if name != "main" else 0
    return f"{number << 24:#x}/{ROUTING_MARK:#x}"
