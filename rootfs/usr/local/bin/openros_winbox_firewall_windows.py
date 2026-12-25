# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox windows of the firewalls, the queues and the IPv6 menu.

The rule tabs of both address families share their matchers. matchers() and the functions below it take what differs."""
import openros_firewall_rules as rules
import openros_qos as qos
import openros_winbox_firewall_data as data
from openros_winbox_forms import (ABOUT, AUTOMATIC, BROKEN, ENABLE, INTERFACES, LINE, REMARK, F, T, W, default, dynamic, negated,
                                  optional, pair, static, tab, text)

RESET, RESET_ALL = 2, 1
PACKET_MARKS, CONNECTION_MARKS, INTERFACE_LISTS, LAYER7 = (dynamic(20, n) for n in (13, 14, 90, 45))
ROUTING_MARKS = dynamic(44, 20, pred={"type": "slot", "slot": "usage",
                                      "pred": {"type": "not", "pred": {"type": "number", "value": [2]}}})
PORTS = pair(INTERFACES, static(n16777216="all ethernet", n16777217="all wireless", n16777218="all vlan", n16777219="all ppp"))
COMPARE = static("equal", "not equal", "less than", "greater than")
TCP_STATES = static("", "syn sent", "syn received", "established", "fin wait", "close wait", "last ack", "time wait", "close", "listen")
ICMP = static("echo reply", "", "", "destination unreachable", "source quench", "redirect", "", "", "echo request",
              "router advertisement", "router solicitation", "time exceeded", "parameter problem", "timestamp request",
              "timestamp reply", "information request", "information reply", "address mask request", "address mask reply")
ICMP6 = static(n1="destination unreachable", n2="packet too big", n3="limit exceeded", n4="bad header", n128="echo request",
               n129="echo reply")
PROTOCOLS = {family: static(**{f"n{number}": name for name, number in sorted(table.items(), key=lambda item: item[1])})
             for family, table in ((4, rules.PROTOCOLS), (6, rules.PROTOCOLS6))}
LIMIT_BY = static(n1="dst. address", n3="dst. address and port", n4="src. address", n5="src. and dst. addresses",
                  n7="addresses and dst. port")
LIMIT_WORDS = dict(zip(("dst-address", "dst-address-and-port", "src-address", "src-and-dst-addresses", "addresses-and-dst-port"),
                       LIMIT_BY["map"].values()))
WEEK = static(**{f"n{n}": day for n, day in enumerate(rules.DAYS)})
PERIOD = static(n1="sec", n60="min", n3600="hour")
ICONS = {str(action): icon for icon, actions in {
    85: (0, 32, 33, 34, 35, 37), 88: (1,), 89: (2,), 87: (3, 4), 95: (5,), 96: (6,), 86: (10, 11), 109: (12,), 91: (20, 22, 24, 25),
    90: (21, 23), 118: (27,), 92: (30,), 93: (31,), 94: (36,), 110: (40, 45), 117: (42,)}.items() for action in actions}


# ---- pieces of a rule tab ----
def when(name, field, value, **attrs):
    """A condition that shows fields: field has one of the values."""
    kind = {"type": "bool", "value": value} if isinstance(value, int) else {"type": "number", "value": value}
    return {"name": name, "type": "cond", **attrs, "c": [{"on": field, "pred": kind}]}


def protocol_is(name, *numbers):
    return {"name": name, "type": "cond", "c": [{"on": "Protocol", "pred": {"type": "bool", "value": 1}},
                                                {"on": "Protocol-Not", "pred": {"type": "bool", "value": 0}},
                                                {"on": "Protocol-Num", "pred": {"type": "number", "value": list(numbers)}}]}


TCP, WITH_PORTS, PING = protocol_is("tcp", 6), protocol_is("tcpudp", 6, 17, 33, 132, 136), protocol_is("icmp", 1, 58)
DYN, NONDYN = when("dyn", "dynamic", 1), when("nondyn", "dynamic", 0)


def match(name, flag, turned, child, key=None, **attrs):
    """A matcher that can be left out and turned around. Without a key OpenROS cannot match it, and says so when it is used."""
    return optional(name, flag, negated(turned, child), key, **attrs)


def swapped(old, new, key):
    """Read and write for a property whose parts the client separates in another way than the console."""
    return {"read": lambda row: text(row[key]).replace(old, new, 1) if row.get(key) else None,
            "write": lambda value, attrs: attrs.__setitem__(key, value.replace(new, old, 1))}


def grouped(name, flag, key, *fields, **attrs):
    """A property shown as a box of fields that is on or off as a whole."""
    return F(name, "group", flag, None, fields, read=lambda row: "true" if row.get(key) else None,
             write=lambda value, found: found.__setitem__(key, "" if value != "true" else "true"), **attrs)


def piece(name, kind, id, key, part, c=None, **attrs):
    """One field of such a property. See the data module for the parts."""
    def read(row):
        return data.split(key, row.get(key)).get(part) or None
    def write(value, found):
        found[f"{key}/{part}"] = data.numbered(value, ICMP6) if (key, part) == ("icmp-options", "type") else value
    return F(name, kind, id, None, c, read=read, write=write, **attrs)


def tuple_of(sep, *fields, **attrs):
    return F("", "tuple", None, None, fields, **({"sep": sep} if sep else {}), separate=1, **attrs)


def per(kind, amount, period, **attrs):
    """An amount per second, minute, hour or number of seconds."""
    least = {"min": 1} if kind == "bigunit" else {}
    return [F("", kind, amount, **{"def": 1}, **attrs), F("", "enm", period, None, [F("", "number", **least)], values=PERIOD, **{"def": 1})]


def protocol(family):
    def read(row):
        # A rule of the shared table can name a protocol of the other family, which this list has no word for.
        value = text(row.get("protocol"))
        plain = value.removeprefix("!")
        return value.replace(plain, "58") if family == 4 and plain == "icmpv6" else value or None
    number = F("Protocol-Num", "number", "ub", values=PROTOCOLS[family], max=255, **{"def": 6})
    return F("Protocol", "opt", "b194", "protocol", [F("Protocol-Not", "not", "b16", None, [number])], read=read, width=40)


def address(name, family, flag, turned, id, mask, key):
    field = (F("", "network", "u" + id, maskid="u" + mask, range=1) if family == 4
             else F("", "network6", "a" + id, maskid="u" + mask, deflen=0))
    return match(name, flag, turned, field, key, width=70)


def interface(name, flag, turned, id, key=None, **attrs):
    return match(name, flag, turned, F("", "enm", id, values=PORTS), key, **attrs)


def general(family, kind, home):
    """The first page: where a rule is, and the matchers people use most."""
    lists = dynamic(20, 34) if family == 4 else dynamic(20, 47)
    listed = {"width": 50} if family == 4 else {"hide": 1}
    first = {"filter": "forward", "nat": "srcnat"}.get(kind, "prerouting")
    fields = [
        F("Action", "columnalias", width=50),
        tab("General"),
        F("Chain", "string", "s27", "chain", values=home, sorted=1, width=65, **{"def": first}),
        address("Src. Address", family, "b1a2", "bc8", "32", "33", "src-address"),
        address("Dst. Address", family, "b1a3", "bca", "34", "35", "dst-address"),
        match("Src. Address List", "b1b3", "bd5", F("", "string", "s59", values=lists, sorted=1), "src-address-list", **listed),
        match("Dst. Address List", "b1b4", "bd6", F("", "string", "s5a", values=lists, sorted=1), "dst-address-list", **listed),
        LINE,
        protocol(family),
        *(match(name, flag, turned, F("", "numberrangelist", id, max=65535), key, on="tcpudp", width=60) for name, flag, turned, id, key in (
            ("Src. Port", "b1b7", "bd7", "U62", "src-port"), ("Dst. Port", "b1b8", "bd8", "U63", "dst-port"),
            ("Any. Port", "b1b9", "bd9", "U64", "port"))),
        interface("In. Interface", "b190", "b19", "u1", "in-interface", width=50),
        interface("Out. Interface", "b191", "b1a", "u2", "out-interface", width=50),
        LINE,
        match("In. Interface List", "bbba", "b7d2", F("", "enm", "u44e", values=INTERFACE_LISTS), "in-interface-list", width=50),
        match("Out. Interface List", "bbbb", "b7d3", F("", "enm", "u44f", values=INTERFACE_LISTS), "out-interface-list", width=50)]
    if kind != "raw":
        fields += [
            LINE,
            match("Packet Mark", "b19a", "b1d", F("", "string", "s1e", values=PACKET_MARKS, sorted=1), "packet-mark", hide=1),
            match("Connection Mark", "b19b", "b1f", F("", "string", "s21", values=CONNECTION_MARKS, sorted=1), "connection-mark", hide=1),
            match("Routing Mark", "b1b2", "bd4", F("", "enm", "u58", values=ROUTING_MARKS, sorted=1), "routing-mark", hide=1),
            LINE,
            match("Connection Type", "b1ad", "bcf", F("", "string", "s4d", sorted=1, values=static(
                "ftp", "pptp", "h323", "sip", "irc", "quake3", "tftp")), "connection-type", hide=1)]
    if kind in ("filter", "mangle"):
        fields += [
            match("Connection State", "b1a1", "be2", F("", "set", "u81", compact=1, values=static(
                n0="invalid", n1="established", n2="related", n3="new", n8="untracked")), "connection-state", hide=1),
            match("Connection NAT State", "b1c4", "be3", F("", "set", "u82", compact=1, values=static(
                n6="srcnat", n7="dstnat", n9="ein-snat", n10="ein-dnat")), "connection-nat-state", hide=1)]
    return fields + [ENABLE, REMARK, AUTOMATIC, BROKEN, ABOUT,
                     F("Reset Counters", "doit", cmd=RESET, icon=100), F("Reset All Counters", "doit", cmd=RESET_ALL, icon=100, **{"global": 1})]


def advanced(family, kind):
    """The second page: what is in the packet and how it came."""
    connected = kind != "raw"
    fields = [tab("Advanced")]
    if family == 4:
        fields += [match("Layer7 Protocol", "b1bb", "bdb", F("", "enm", "u71", values=LAYER7), hide=1,
                         **data.refused("Layer7 Protocol", "Linux has no matcher for regular expressions. Use Content"))] if connected else []
        fields += [LINE]
    fields += [match("Content", "b19c", "b20", F("", "string", "s22"), "content", hide=1)]
    if connected:
        fields += [
            optional("Connection Bytes", "b1ae", F("", "numberrange", "u4e", highid="u4f", max=0, unit=1), "connection-bytes", hide=1),
            match("Connection Rate", "b1c1", "bdf", F("", "numberrange", "u7c", highid="u7d", unit=1), "connection-rate", hide=1)]
    fields += [
        match("Per Connection Classifier", "b1bf", "bde", tuple_of(
            ":", F("", "enm", "u77", values=static(
                n1="src address", n2="dst address", n3="both addresses", n4="src port", n5="src address and port", n8="dst port",
                n10="dst address and port", n12="both ports", n15="both addresses and ports")),
            tuple_of("/", F("", "number", "u78", min=1), F("", "number", "u79"))), "per-connection-classifier"),
        match("Src. MAC Address", "b199", "b1c", F("", "macaddr", "rf"), "src-mac-address", hide=1),
        LINE]
    if connected:
        fields += [
            interface("Out. Bridge Port", "b1b1", "bd2", "u55", "out-bridge-port", hide=1),
            interface("In. Bridge Port", "b1b0", "bd1", "u54", "in-bridge-port", hide=1),
            LINE,
            match("In. Bridge Port List", "bbb8", "b7d0", F("", "enm", "u44c", values=INTERFACE_LISTS), "in-bridge-port-list"),
            match("Out. Bridge Port List", "bbb9", "b7d1", F("", "enm", "u44d", values=INTERFACE_LISTS), "out-bridge-port-list"),
            LINE]
    fields += [F("IPsec Policy", "opt", "b1c5", None, [tuple_of(
        ":", F("", "enm", "u84", values=static("in", "out")), F("", "enm", "u85", values=static("none", "ipsec")))],
        **swapped(",", ":", "ipsec-policy"))]
    if kind != "nat":
        fields += [match("TLS Host", "bbbc", "b7d4", F("", "string", "s450"), "tls-host")]
    fields += [
        LINE,
        match("Ingress Priority", "b1bc", "bdc", F("", "number", "u72", max=63), "ingress-priority"),
        match("Priority", "b1c3", "be1", F("", "number", "u7f", max=65535), "priority"),
        match("DSCP", "b1ba", "bda", F("", "number", "u69", max=63), "dscp", hide=1),
        match("TCP MSS", "b1ac", "bce", F("", "numberrange", "u4b", highid="u4c", deflow=1460, defhigh=65535, max=65535), "tcp-mss",
              on="tcp", hide=1),
        grouped("TOS", "b1c7", "tos",
                piece("Tos Value", "not", "b1c8", "tos", "value", [F("", "number", "u1c9", max=255, radix=16, postfix="hex")]),
                piece("Tos Mask", "number", "u1ca", "tos", "mask", max=255, radix=16, postfix="hex", opt=1, **{"def": 255})),
        match("Packet Size", "b1af", "bd0", F("", "numberrange", "u50", highid="u51", deflow=0, defhigh=65535, max=65535), "packet-size",
              hide=1),
        optional("Random", "b1a6", F("", "number", "u40", min=1, max=99, **{"def": 50}), "random", hide=1, postfix="%")]
    if kind != "nat":
        fields += [match("TCP Flags", "b197", "bd3", F("TCP Flags", "multitristate", "u56", None, [
            F("", "tristate", values=static(*rules.TCP_FLAGS))], maskid="u57", max=8), "tcp-flags", on="tcp")]
    if family == 6:
        return fields + [grouped(
            "ICMP Options", "b198", "icmp-options",
            piece("ICMP Type", "not", "b1b", "icmp-options", "type", [F("", "number", "uc", values=ICMP6)], on="icmp"),
            piece("ICMP Code", "numberrange", "ud", "icmp-options", "code", highid="u60", max=255, on="icmp", opt=1))]
    return fields + [
        match("ICMP Options", "b198", "b1b", tuple_of(
            ":", F("", "number", "uc", values=ICMP), F("", "numberrange", "ud", highid="u60", max=255, opt=1)), None, on="icmp",
              read=lambda row: row.get("icmp-options"),
              write=lambda value, attrs: attrs.__setitem__("icmp-options", data.numbered(value, ICMP))),
        optional("IPv4 Options", "b1a9", F("", "enm", "u48", values=static(
            n1="strict source routing", n2="loose source routing", n4="no source routing", n8="record route", n16="no record route",
            n32="timestamp", n64="no timestamp", n128="router alert", n256="no router alert", n512="any", n1024="none")),
            "ipv4-options", hide=1),
        optional("TTL", "b1c0", tuple_of(":", F("", "enm", "u7a", values=COMPARE), F("", "number", "u7b", max=255)), "ttl")]


def extra(family, kind, home):
    """The third page: matchers that count or keep state."""
    limits = {4: [piece("Limit", "not", "b2a", "connection-limit", "both", [tuple_of(
        "/", F("", "number", "u2b", **{"def": 100}), F("Netmask", "netmask", "u2c", **{"def": 4294967295}))])],
        6: [piece("Limit", "not", "b2a", "connection-limit", "count", [F("", "number", "u2b", **{"def": 100})]),
            piece("Prefix Length", "number", "u83", "connection-limit", "size", max=128, **{"def": 64})]}
    kinds = {4: static(n1="unicast", n2="local", n3="broadcast", n5="multicast", n6="blackhole"),
             6: static(n1="unicast", n2="local", n4="anycast", n5="multicast", n7="unreachable")}[family]
    fields = [
        tab("Extra"),
        match("Nth", "b1a8", "bcb", F("", "tuple", None, None, [F("", "number", "u45", **{"def": 2}), F("", "number", "u47")]), "nth")]
    if kind != "raw":
        fields += [grouped("Connection Limit", "b19f", "connection-limit", *limits[family])]
    fields += [match(name, flag, turned, F("Address Type", "multibits", id, None, [F("", "enm", values=kinds)], min=1, max=7 if family == 4 else 5), key)
               for name, flag, turned, id, key in (("Src. Address Type", "b1aa", "bcc", "u49", "src-address-type"),
                                                   ("Dst. Address Type", "b1ab", "bcd", "u4a", "dst-address-type"))]
    if family == 4:
        fields += [
            F("Hotspot", "multitristate", "u5e", "hotspot", [F("", "tristate", values=static("from client", "auth", "local dst", "to client", "http"))],
              maskid="u5f", max=3, optid="b1b5"),
            optional("IP Fragment", "b1b6", F("", "bool", "b61"), "fragment")]
    fields += [
        grouped("Limit", "b1a0", "limit",
                piece("Rate", "not", "be4", "limit", "rate", [tuple_of("", *per("bigunit", "q87", "u11", min=1, max=32000000000))]),
                piece("Burst", "unit", "u12", "limit", "burst", max=2000000000, **{"def": 5}),
                piece("Mode", "enm", "u86", "limit", "mode", values=static("packet", "bit"), compact=1, radio=1)),
        grouped("Dst. Limit", "b1a4", "dst-limit",
                piece("Rate", "tuple", None, "dst-limit", "rate", per("unit", "u36", "u39"), separate=1),
                piece("Burst", "unit", "u37", "dst-limit", "burst", **{"def": 5}),
                piece("Limit By", "enm", "u38", "dst-limit", "by", values=LIMIT_BY, alias=LIMIT_WORDS, **{"def": 1}),
                piece("Expire", "fixedpoint", "u3b", "dst-limit", "expire", scale=100, postfix="s", **{"def": 10000})),
        grouped("Time", "b1a5", "time",
                piece("Time", "tuple", None, "time", "span", [F("", "interval", "u3e", max=86399),
                                                              F("", "interval", "u3f", max=86400, **{"def": 86400})], sep="-", separate=1),
                piece("Days", "set", "u88", "time", "days", values=WEEK, small=1, **{"def": 127}))]
    if family == 4:
        fields += [grouped("PSD", "b1a7", "psd",
                           piece("Weight Threshold", "number", "u41", "psd", "threshold", min=1, on="tcpudp", **{"def": 21}),
                           piece("Delay Threshold", "interval", "u42", "psd", "delay", min=1, scale=100, on="tcpudp", **{"def": 300}),
                           piece("Low Port Weight", "number", "u43", "psd", "low", on="tcpudp", **{"def": 3}),
                           piece("High Port Weight", "number", "u44", "psd", "high", on="tcpudp", **{"def": 1}))]
    else:
        fields += [grouped("Headers", "b1be", "headers",
                           piece("Match", "enm", "u76", "headers", "how", values=static("exact", "contains")),
                           piece("Invert", "bool", "bdd", "headers", "not"),
                           piece("Headers", "set", "u75", "headers", "names", values=static(*rules.HEADERS), columns=4)),
                   LINE,
                   F("Hop Limit", "opt", "b1bd", None, [F("", "tuple", None, None, [
                       F("", "enm", "u74", values=COMPARE), F("", "number", "u73", max=255)], compact=1, separate=1)],
                       **swapped(":", ",", "hop-limit"))]
    return fields + [{"type": "filter", "filteron": "Chain", "values": home,
                      "conds": [{"name": "static", "on": "nondyn"}, {"name": "dynamic", "on": "dyn"}]}]


# ---- actions ----
WORDS = {"change-dscp": "change DSCP (TOS)", "notrack": "no track"}
SHARED = {"n0": "accept", "n1": "jump", "n2": "return", "n3": "log", "n4": "passthrough", "n5": "add src to address list",
          "n6": "add dst to address list"}
CHOICES = {
    (4, "filter"): {"n10": "drop", "n11": "reject", "n12": "tarpit", "n40": "fasttrack connection"},
    (4, "nat"): {"n20": "src-nat", "n21": "masquerade", "n22": "dst-nat", "n23": "redirect", "n24": "same", "n25": "netmap",
                 "n26": "endpoint-independent-nat", "n27": "socksify"},
    (4, "mangle"): {"n7": "sniff TZSP", "n8": "sniff PC", "n10": "drop", "n30": "mark packet", "n31": "mark connection",
                    "n32": "change MSS", "n33": "change DSCP (TOS)", "n34": "strip IPv4 options", "n35": "change TTL",
                    "n36": "mark routing", "n37": "set priority", "n39": "clear DF", "n40": "fasttrack connection", "n41": "route"},
    (4, "raw"): {"n10": "drop", "n42": "no track"},
    (6, "filter"): {"n10": "drop", "n11": "reject", "n45": "fasttrack connection"},
    (6, "nat"): {"n20": "src nat", "n21": "masquerade", "n22": "dst nat", "n23": "redirect", "n25": "netmap"},
    (6, "mangle"): {"n7": "sniff TZSP", "n8": "sniff PC", "n10": "drop", "n30": "mark packet", "n31": "mark connection",
                    "n32": "change MSS", "n33": "change DSCP (TOS)", "n36": "mark routing", "n37": "set priority",
                    "n38": "change hop limit", "n43": "snpt", "n44": "dnpt", "n45": "fasttrack connection"},
    (6, "raw"): {"n10": "drop", "n42": "no track"}}
REJECT = {
    4: F("Reject With", "enm", "u3f2", "reject-with", values=static(
        n0="icmp network unreachable", n1="icmp host unreachable", n2="icmp protocol unreachable", n3="icmp port unreachable",
        n5="icmp net prohibited", n6="icmp host prohibited", n7="tcp reset", n8="icmp admin prohibited")),
    6: F("Reject With", "enm", "u3f2", "reject-with", values=static(
        n0="icmp no route", n1="icmp admin prohibited", n2="icmp not neighbour", n3="icmp address unreachable",
        n4="icmp port unreachable", n6="tcp reset", n7="error in source routing header", n8="headers too long"),
         alias={"icmp-err-src-routing-header": "error in source routing header", "icmp-headers-too-long": "headers too long"})}
PASS, SAME = F("Passthrough", "bool", "b3f1", "passthrough", **{"def": 1}), F("Passthrough", "alias")
FOREVER = static(n0="none dynamic", n4294967295="none static")


def pane(*actions, c):
    return {"vals": list(actions), "c": list(c)}


def marking(family):
    """What the actions of a mangle rule change."""
    ordered = {"sorted": 1} if family == 4 else {}
    clamp = F("New TCP MSS", "enm", "u3eb", "new-mss", [F("", "number", max=65535)], values=static(n65535="clamp to pmtu"))
    priority = F("New Priority", "enm", "u3f2", "new-priority", [F("", "number")], values=static(
        n65536="from dscp", n65537="from ingress", n65538="from dscp high 3 bits"))
    sniff = pane(7, 8, c=[F("Sniff Target", "ipaddr", "u6e", **data.chosen("sniff-target")),
                          F("Sniff Target Port", "number", "u6f", "sniff-target-port", max=65535),
                          F("Sniff ID", "number", "u70", "sniff-id", on="snifpc")])
    first = [pane(30, c=[F("New Packet Mark", "string", "s3e9", "new-packet-mark", values=PACKET_MARKS, **ordered), PASS]),
             pane(31, c=[F("New Connection Mark", "string", "s3ec", "new-connection-mark", values=CONNECTION_MARKS, **ordered), SAME]),
             pane(36, c=[F("New Routing Mark", "enm", "u3f0", "new-routing-mark", values=ROUTING_MARKS, **ordered), SAME]),
             pane(32, c=[clamp, SAME])]
    if family == 4:
        how = static("change", "increment", "decrement")
        return [], [
            *first,
            pane(33, c=[F("New DSCP (TOS)", "enm", "u3f3", "new-dscp", [F("", "number", max=63)], values=static(
                n254="from priority to high 3 bits", n255="from priority")), SAME]),
            pane(35, c=[piece("TTL Action", "enm", "u3ee", "new-ttl", "how", values=how, radio=1),
                        piece("New TTL", "number", "u3ef", "new-ttl", "by", max=255), SAME]),
            pane(37, c=[priority, SAME]), pane(34, c=[SAME]), pane(39, c=[SAME]),
            pane(41, c=[F("Route Dst.", "ipaddr", "u3f4", "route-dst", zeroinvalid=1), SAME]), sniff]
    return [
        *first,
        pane(33, c=[F("New DSCP (TOS)", "number", "u3f3", "new-dscp", max=63), SAME]),
        pane(38, c=[F("New Hop Limit", "tuple", None, None, [
            F("", "enm", "u3ee", values=static("set", "increment", "decrement")), F("", "number", "u3ef", max=255)],
            compact=1, separate=1, **swapped(":", ",", "new-hop-limit")), SAME]),
        pane(37, c=[priority, SAME])], [
        sniff,
        pane(43, 44, c=[F("Src. Prefix", "network6", "a3f5", "src-prefix", maskid="u3f6", deflen=0),
                        F("Dst. Prefix", "network6", "a3f7", "dst-prefix", maskid="u3f8", deflen=0)])]


def translation(family):
    ports = optional("To Ports", "b3ef", F("", "numberrange", "u3ea", highid="u3eb", deflow=0, defhigh=65535, max=65535), "to-ports")
    if family == 6:
        return [pane(21, 22, 20, 23, 25, c=[optional("To Address", "b3ee", F("", "network6", "a3f0", maskid="u3f1", deflen=0),
                                                     "to-address", on="nredir"), ports])]
    return [pane(20, 22, 25, 24, 23, 21, 26, c=[
        optional("To Addresses", "b3ee", F("", "network", "u3e8", maskid="u3e9", range=1), "to-addresses", on="nredir"), ports,
        F("Not by Dst.", "bool", "b3ed", "same-not-by-dst", on="same"), F("Randomise Ports", "bool", "b3f2", on="ein", **data.refused("Randomise Ports", "Linux has no full cone NAT"))]),
        pane(27, c=[F("Socksify Service", "enm", "u3f3", "socksify-service", values=dynamic(164, 0)), F("SOCKS5 Server", "ipaddr", "u3f4", **data.chosen("socks5-server")),
                    F("SOCKS5 Port", "number", "u3f5", min=1, max=65535, **data.chosen("socks5-port"))])]


def outcome(family, kind, home):
    """The page with the action, and the counters."""
    ordered = {"sorted": 1} if family == 4 else {}
    lasting = {"values": FOREVER, "max": 21474836} if family == 4 or kind == "filter" else {"opt": 1}
    adding = pane(5, 6, c=[F("Address List", "string", "s5b", "address-list", values=dynamic(20, 34) if family == 4 else dynamic(20, 47), **ordered),
                           F("Timeout", "interval", "u5d", "address-list-timeout", **lasting)])
    before, after = marking(family) if kind == "mangle" else ([], [])
    panes = [pane(1, c=[F("Jump Target", "string", "s29", "jump-target", values=home, **ordered)]), *before, adding, *after]
    if kind != "mangle" and (family, kind) != (6, "nat"):
        panes.insert(0, pane(11, c=[REJECT[family]]))
    if kind == "nat":
        panes += translation(family)
    if (family, kind) == (4, "filter"):
        panes += [pane(40, c=[F("Hw. Offload", "bool", "b1c6", "hw-offload", on="prestera", **{"def": 1})])]
    words = {"src-nat": "src nat", "dst-nat": "dst nat"} if (family, kind) == (6, "nat") else {}
    return [
        tab("Action"),
        F("Action", "enm", "u28", "action", values=static(**SHARED, **CHOICES[family, kind]), alias={**WORDS, **words}, width=4294967295),
        LINE,
        F("Log", "bool", "b80", "log"), F("Log Prefix", "string", "s2d", "log-prefix", opt=1, **({"max": 31} if family == 4 else {})),
        *([LINE] if family == 4 else []),
        {"type": "deck", "selon": "Action", "panes": panes},
        tab("Statistics"),
        F("Bytes", "bigbytes", "q2710", "bytes", ro=1, width=60), F("Packets", "bigdecimal", "q2711", "packets", ro=1, width=60),
        LINE,
        F("Rate", "bigbitchangerate", value="Bytes"), F("Packet Rate", "bigchangerate", value="Packets", postfix="p/s"),
        LINE,
        {"type": "graphbox", "graphs": [
            {"name": name + " Graph", "type": "graph", "curves": [{"name": name, "value": name, "ll": 1}]} for name in ("Rate", "Packet Rate")]},
        *([TCP, WITH_PORTS, PING]), DYN, NONDYN]


CONDITIONS = {
    (4, "filter"): [{"name": "prestera", "type": "cond", "hide": 1, "c": [{"pred": {"type": "syscap", "value": 53}}]}],
    (4, "nat"): [when("same", "Action", [24], hidedynamicly=1),
                 {"name": "nredir", "type": "cond", "hidedynamicly": 1,
                  "c": [{"on": "Action", "pred": {"type": "not", "pred": {"type": "number", "value": [23, 21]}}}]},
                 when("ein", "Action", [26], hidedynamicly=1)],
    (4, "mangle"): [when("snifpc", "Action", [8], hidedynamicly=1)]}
CONDITIONS[6, "nat"], CONDITIONS[6, "mangle"] = CONDITIONS[4, "nat"][1:2], CONDITIONS[4, "mangle"]


def rule_tab(name, title, path, names, menu):
    """A table of rules, and the hidden table with the names of its chains."""
    family, kind = 6 if menu.startswith("ipv6/") else 4, menu.rpartition("/")[2]
    home = dynamic(*names)
    ends = {"type": "concat", "sep": ":", "first": "Src. Address", "second": "Src. Port"}, {
        "type": "concat", "sep": ":", "first": "Dst. Address", "second": "Dst. Port"}
    page = T(title, "map", path, menu, name=name, rows=lambda: data.listed(menu), autorefresh=2000, refreshfilter=2, ordered=1,
             nameval={"type": "concat", "sep": "->", "first": ends[0], "second": ends[1]}, iconon="Action", icons=ICONS,
             c=[*general(family, kind, home), *advanced(family, kind), *extra(family, kind, home), *outcome(family, kind, home),
                *CONDITIONS.get((family, kind), ())],
             change=data.changer(menu, lambda: page),
             run={RESET: "reset-counters", RESET_ALL: data.command(menu, "reset-counters-all")})
    return page


def names_tab(path, rows, name="", **attrs):
    page = T("", "map", path, nameval="Name", rows=rows, name=name, **attrs, c=[F("Name", "string", "sfe0010", "name")])
    del page["title"]
    return page


# ---- the other IPv4 tabs ----
SERVICES = "ip/firewall/service-port"


def service_rows():
    rows = []
    for row in data.printed(SERVICES):
        off = text(row.get("disabled")) == "true"
        # The helpers for H.323 and PPTP have fixed ports, as on the original.
        row = {**row, "invalid": not off and text(row.get("running")) != "true"}
        if row["name"] == "sip":
            # What the kernel does unless the administrator says otherwise.
            row = {"sip-direct-media": "true", "sip-timeout": "1h", **row}
        rows.append(row)
    return rows


SERVICE_PORTS = T("Service Ports", "map", (20, 33), SERVICES, name="Firewalling Service", nameval="Name", nonaddable=1,
                  icons={"0": 81}, rows=service_rows, change=data.plain_change(SERVICES), c=[
    F("Name", "string", "s1", "name", ro=1, width=80),
    F("Ports", "multinumber", "U2", "ports", [F("", "number", min=1, max=65535)], max=8, width=230),
    F("SIP Direct Media", "bool", "b3", "sip-direct-media", on="sip", width=100),
    F("SIP Timeout", "interval", "u4", "sip-timeout", on="sip", width=100),
    ENABLE, BROKEN,
    {"name": "sip", "type": "cond", "hidedynamicly": 1, "c": [{"on": "Name", "pred": {"type": "string", "value": "sip"}}]}])


def two(name, kind, first, second, one, other, **attrs):
    """A value for both directions of a connection."""
    return F(name, "tuple", None, None, [F("", kind, first, one), F("", kind, second, other)], **attrs)


def connections(family, path, menu):
    kind, ids = ("ipaddr", ("u7", "u8", "ub", "uc")) if family == 4 else ("ip6addr", ("a1a", "a1b", "a1c", "a1d"))
    wide = 80 if family == 4 else 135
    port = {"min": 1, "max": 65535} if family == 4 else {}
    flags = [F("expected", "flag", "b2", "expected", hint="E"), F("seen reply", "flag", "b3", "seen-reply", hint="S"),
             F("assured", "flag", "b4", "assured", hint="A"), F("confirmed", "flag", "b5", "confirmed", hint="C"),
             F("dying", "flag", "b6", "dying", hint="D"), F("fasttrack", "flag", "b1e", "fasttrack", hint="F"),
             F("srcnat", "flag", "b27", "srcnat", hint="s"), F("dstnat", "flag", "b28", "dstnat", hint="d"),
             F("Hw. Offload", "flag", "b1f", "hw-offload", hint="H"), F("helper used", "flag", "b2b", "uses-helper", hint="h")]
    if family == 6:
        flags[1], flags[2] = flags[2], flags[1]
    more = {"maxobjs": 10000, "maxobjsmsg": "Only the first connections are shown."} if family == 4 else {}
    return T("Connections", "map", path, menu, name="Connection" if family == 4 else "IPv6 Connection", autorefresh=5000, ro=1,
             removable=1, nameval={"type": "concat", "sep": "->", "first": "Src. Address", "second": "Dst. Address"}, **more, c=[
        tab("General"),
        F("Src. Address", kind, ids[0], "src-address", width=wide), F("Src. Port", "number", "u9", "src-port", **port, width=50),
        F("Dst. Address", kind, ids[1], "dst-address", width=wide), F("Dst. Port", "number", "ua", "dst-port", **port, width=50),
        F("Reply Src. Address", kind, ids[2], "reply-src-address", width=wide), F("Reply Src. Port", "number", "ud", "reply-src-port", **port),
        F("Reply Dst. Address", kind, ids[3], "reply-dst-address", width=wide), F("Reply Dst. Port", "number", "ue", "reply-dst-port", **port),
        F("Protocol", "number", "u1", "protocol", values=PROTOCOLS[family], width=40),
        LINE,
        F("Connection Type", "string", "s16", "connection-type", width=60),
        F("Connection Mark", "string", "s18", "connection-mark", width=60),
        F("Timeout", "interval", "u17", "timeout", width=60),
        LINE,
        {"type": "deck", "selon": "Protocol", "panes": [
            pane(6, c=[F("TCP State", "enm", "uf", "tcp-state", values=TCP_STATES, opt=1, width=60)]),
            pane(1, c=[F("ICMP Type", "enm", "u10", "icmp-type", values=ICMP if family == 4 else ICMP6, read=data.numbered_type(family)),
                       F("ICMP Code", "number", "u11", "icmp-code"), F("ICMP Id", "number", "u12", "icmp-id")])]},
        tab("Statistics"),
        two("Orig./Repl. Rate", "bigbitrate", "q29", "q2a", "orig-rate", "repl-rate", width=120),
        LINE,
        two("Orig./Repl. Bytes", "bigbytes", "q20", "q24", "orig-bytes", "repl-bytes", width=100),
        two("Orig./Repl. Packets", "bigdecimal", "q1f", "q23", "orig-packets", "repl-packets"),
        LINE,
        F("Orig./Repl. Fasttrack Bytes", "tuple", None, None, [F("", "bigbytes", "q22"), F("", "bigbytes", "q26")]),
        F("Orig./Repl. Fasttrack Packets", "tuple", None, None, [F("", "bigdecimal", "q21"), F("", "bigdecimal", "q25")]),
        *flags,
        {"type": "statusbar", "path": [20, 17], "c": [{"name": "Max Entries", "type": "number", "id": "ue"}]}])


def lasting(name, id, key):
    return F(name, "interval", id, key, scale=100)


TRACK = "ip/firewall/connection/tracking"
TRACKING = T("Tracking", "item", (20, 17), TRACK, name="Connection Tracking", change=data.track, c=[
    F("Enabled", "enm", "u11", "enabled", values=static("auto", "yes", "no")),
    F("Loose TCP Tracking", "bool", "b5c", "loose-tcp-tracking"), F("Liberal TCP Tracking", "bool", "b190", "liberal-tcp-tracking"),
    LINE,
    lasting("TCP Syn Sent Timeout", "u2", "tcp-syn-sent-timeout"), lasting("TCP Syn Received Timeout", "u3", "tcp-syn-received-timeout"),
    lasting("TCP Established Timeout", "u4", "tcp-established-timeout"), lasting("TCP Fin Wait Timeout", "u5", "tcp-fin-wait-timeout"),
    lasting("TCP Close Wait Timeout", "u6", "tcp-close-wait-timeout"), lasting("TCP Last Ack Timeout", "u7", "tcp-last-ack-timeout"),
    lasting("TCP Time Wait", "u8", "tcp-time-wait-timeout"), lasting("TCP Close", "u9", "tcp-close-timeout"),
    lasting("TCP Max Retransmit Timeout", "u5a", "tcp-max-retrans-timeout"), lasting("TCP Unacked Timeout", "u5b", "tcp-unacked-timeout"),
    LINE,
    lasting("UDP Timeout", "ua", "udp-timeout"), lasting("UDP Stream Timeout", "ub", "udp-stream-timeout"),
    LINE,
    lasting("ICMP Timeout", "uc", "icmp-timeout"), lasting("Generic Timeout", "ud", "generic-timeout"),
    LINE,
    F("Max Entries", "number", "ue", "max-entries", ro=1), F("Total Entries", "number", "uf", "total-entries", ro=1),
    F("Total IPv4 Entries", "number", "uce", "total-ip4-entries", ro=1),
    F("Total IPv6 Entries", "number", "ucf", "total-ip6-entries", ro=1)])


def address_lists(family, path, names, menu):
    known = dynamic(*names)
    kind = (F("", "network", "u3", maskid="u4", range=1) if family == 4 else F("", "network6", "a6", maskid="u7", deflen=0))
    ordered, longest = ({"sorted": 1}, {"max": 21474836}) if family == 4 else ({}, {})
    return T("Address Lists", "map", path, menu, name="Firewall Address List" if family == 4 else "Firewall IPv6 Address List",
             autorefresh=1000, nameval="List", icons={"0": 81}, treeon="Parent", rows=lambda: data.list_rows(menu),
             change=data.list_change(menu), c=[
        F("List", "string", "sfe0010", "list", values=known, **ordered, width=80),
        F("Parent", "number", "u9", None, read=lambda row: row.get("parent"), nonpublic=1, **{"def": 4294967295}),
        F("Address", "union", None, "address", [kind, F("", "string", "s8")], single=1, width=120),
        F("Timeout", "opt", None, "timeout", [F("", "interval", "u5", **longest)], width=100),
        F("Creation Time", "dateandtime", "ua", "creation-time", ro=1, opt=1, width=100),
        ENABLE, REMARK, AUTOMATIC,
        {"type": "filter", "filteron": "List", "values": known}])


PATTERNS = "ip/firewall/layer7-protocol"
LAYER7_TAB = T("Layer7 Protocols", "map", (20, 45), PATTERNS, name="Firewall L7 Protocol", nameval="Name", icons={"0": 81}, c=[
    F("Name", "string", "sfe0010", "name", width=80), F("Regexp", "script", "s1", "regexp", width=360), REMARK])

FIREWALL = W("Firewall", [
    rule_tab("Firewall Rule", "Filter Rules", (20, 3), (20, 2), data.FILTER), names_tab((20, 2), data.chains(data.FILTER)),
    rule_tab("NAT Rule", "NAT", (20, 5), (20, 4), data.NAT), names_tab((20, 4), data.chains(data.NAT)),
    rule_tab("Mangle Rule", "Mangle", (20, 7), (20, 6), data.MANGLE), names_tab((20, 6), data.chains(data.MANGLE)),
    rule_tab("Raw Rule", "Raw", (20, 87), (20, 86), data.RAW), names_tab((20, 86), data.chains(data.RAW)),
    SERVICE_PORTS, connections(4, (20, 32), "ip/firewall/connection"), TRACKING,
    address_lists(4, (20, 35), (20, 34), data.LIST), names_tab((20, 34), data.lists(data.LIST)), LAYER7_TAB], group="IP")

FILTER6, NAT6, MANGLE6, RAW6, LIST6 = ("ipv6/firewall/" + part for part in ("filter", "nat", "mangle", "raw", "address-list"))
FIREWALL6 = W("Firewall", [
    rule_tab("Firewall Rule", "Filter Rules", (20, 42), (20, 41), FILTER6), names_tab((20, 41), data.chains(FILTER6)),
    rule_tab("NAT Rule", "NAT", (20, 111), (20, 112), NAT6), names_tab((20, 112), data.chains(NAT6)),
    rule_tab("Mangle Rule", "Mangle", (20, 44), (20, 43), MANGLE6),
    rule_tab("Raw Rule", "Raw", (20, 89), (20, 88), RAW6), names_tab((20, 88), data.chains(RAW6)),
    connections(6, (20, 59), "ipv6/firewall/connection"),
    address_lists(6, (20, 48), (20, 47), LIST6), names_tab((20, 47), data.lists(LIST6)),
    names_tab((20, 43), data.chains(MANGLE6))], group="IPv6", title="IPv6 Firewall")

# ---- queues ----
QUEUES, QUEUE_TYPES, QUEUE_TREE = dynamic(20, 9), dynamic(20, 10), dynamic(20, 12)
DIRECTIONS = {"type": "tuple", "sep": " ", "separate": 1, "c": [{"name": "Target Upload", "type": "label"}, {"name": "Target Download", "type": "label"}]}
SMALL = {"def": 4294967294, "values": QUEUE_TYPES}
# The bar shows what command 3 replies. Its numbers mean something else in a row.
BAR = {"read": lambda row: None, "write": lambda value, attrs: None}
QUEUED = {"type": "statusbar", "path": [20, 12], "autorefresh": 2000, "cmd": 3, "c": [
    F("", "bytes", "u2", postfix=" queued", **BAR), F("", "decimal", "u1", postfix=" packets queued", **BAR)]}
CURVE = {"type": "graph"}


def up_down(name, kind, up, down, key, *, labels=None, plain=text, wide=None, frame=None, **attrs):
    """Upload and download side by side. labels names the two fields where they are not "Upload" and "Download" + name."""
    first, second = labels or (f"Upload {name}", f"Download {name}")
    if kind == "decimal":
        plain = tenth
    each = {**attrs, **({"width": wide} if wide else {})}
    return F(name, "tuple", None, None, [F(first, kind, up, **each, **data.half(key, 0, plain)), F(second, kind, down, **each, **data.half(key, 1, plain))],
             **{"sep": " ", "separate": 1, **(frame or {})})


def chosen(key):
    """Read for a list that the client has to hear about when it is empty too, as it would show a default otherwise."""
    return lambda row: text(row.get(key)) or ","


def tenth(value):
    """A plain count. The engine takes a "decimal" for a number with one digit after the point."""
    return f"{int(value) / 10:g}"


def tally(name, id, key, **attrs):
    return F(name, "decimal", id, read=lambda row: tenth(row[key]) if key in row else None, ro=1, **attrs)


def queue_seen(total="", ids=("ucc", "ucd", "ucf", "uce", "qc8", "uc9", "uca", "ud5"), widths=()):
    """What a queue counted, on one page."""
    wide, name, key = dict(widths), f"{total} " if total else "", "total-" if total else ""
    size = lambda label: {"width": wide[label]} if label in wide else {}
    return [
        F(name + "Avg. Rate", "bitrate", ids[0], key + "rate", ro=1, **size("rate")), tally(name + "Avg. Packet Rate", ids[1], key + "packet-rate"),
        LINE,
        F(name + "Queued Bytes", "bytes", ids[2], key + "queued-bytes", ro=1, **size("queued")), tally(name + "Queued Packets", ids[3], key + "queued-packets"),
        LINE,
        F(name + "Bytes", "bigbytes", ids[4], key + "bytes", ro=1, **size("bytes")), tally(name + "Packets", ids[5], key + "packets", **size("packets")),
        LINE,
        tally(name + "Dropped", ids[6], key + "dropped"), tally(name + "PCQ Queues", ids[7], key + "pcq-queues", opt=1)]


def resets(menu):
    return [F("Reset Counters", "doit", cmd=RESET, icon=100), F("Reset All Counters", "doit", cmd=RESET_ALL, icon=100, **{"global": 1})]


def pull(menu):
    def run(request, reply, row):
        qos.change(menu, "reset-counters-all", {})
    return {RESET: "reset-counters", RESET_ALL: run}


LOAD = F("Load", "number", "ube", "load", nonpublic=1)
QUEUE_LOOK = {"autorefresh": 2000, "refreshfilter": 2, "iconon": "Load", "icons": {"0": 97, "1": 98, "2": 99}, "nameval": "Name",
              "prefix": "queue", "treeon": "Parent"}
BITS = {"postfix": "bits/s"}
SIMPLE_QUEUES = T("Simple Queues", "map", (20, 9), qos.SIMPLE, name="Simple Queue", ordered=1, **QUEUE_LOOK, change=data.queued(qos.SIMPLE),
                  rows=lambda: qos.read(qos.SIMPLE), run=pull(qos.SIMPLE), c=[
    tab("General"),
    F("Name", "string", "s2", "name", width=70),
    F("Target", "multi", "M72", "target", [F("", "union", None, None, [
        F("", "network", "u1", maskid="u2"), F("", "network6", "a3", maskid="u4", deflen=0), F("", "enm", "u5", values=INTERFACES)], single=1)],
      max=128, min=1, optid="b75", width=65),
    optional("Dst.", "b73", F("", "union", None, None, [
        F("", "network", "u65", maskid="u67"), F("", "network6", "a70", maskid="u71", deflen=0), F("", "enm", "u74", values=INTERFACES)], single=1), "dst"),
    LINE,
    {**DIRECTIONS, "postfix": " "},
    up_down("Max Limit", "bigunit", "qd8", "q13c", "max-limit", wide=100, frame=BITS),
    F("Burst", "group", None, None, [
        up_down("Burst Limit", "bigunit", "qd9", "q13d", "burst-limit", wide=70, frame=BITS),
        up_down("Burst Threshold", "bigunit", "qda", "q13e", "burst-threshold", wide=70, frame=BITS),
        up_down("Burst Time", "number", "u43", "u4a", "burst-time", plain=data.spent, wide=70, frame={"postfix": "s"})],
      keys=["Burst Limit", "Burst Threshold", "Burst Time"]),
    F("Time", "group", "b6d", None, [
        piece("Time", "tuple", None, "time", "span", [F("Time From", "interval", "u6b", max=86399),
                                                      F("Time To", "interval", "u6c", max=86400, **{"def": 86400})], sep="-", separate=1, postfix=" "),
        piece("Days", "set", "u6a", "time", "days", values=WEEK, small=1, **{"def": 127})],
      read=lambda row: text(bool(row.get("time"))), write=lambda value, found: found.__setitem__("time", "" if value != "true" else "true")),
    tab("Advanced"),
    F("Packet Marks", "multistring", "Sc", "packet-marks", [F("", "string", min=1, values=PACKET_MARKS)], max=256, width=100, read=chosen("packet-marks")),
    LINE,
    {**DIRECTIONS, "postfix": " "},
    up_down("Limit At", "bigunit", "qd7", "q13b", "limit-at", frame=BITS),
    up_down("Priority", "number", "u36", "u4c", "priority", frame={"postfix": " "}, max=8, min=1, **{"def": 8}),
    up_down("Bucket Size", "fixedpoint", "u37", "u4d", "bucket-size", frame={"postfix": "ratio "}, high=10000, low=0, scale=1000, **{"def": 100}),
    up_down("Queue Type", "enm", "ua", "u4b", "queue", frame={"postfix": " "}, **SMALL),
    LINE,
    F("Parent", "enm", "u1", "parent", values=default(0, "none", QUEUES)),
    tab("Statistics"),
    DIRECTIONS,
    up_down("Avg. Rate", "bitrate", "ucc", "u130", "rate", opt=1, ro=1), up_down("Avg. Packet Rate", "decimal", "ucd", "u131", "packet-rate", opt=1, ro=1),
    LINE,
    up_down("Queued Bytes", "bytes", "ucf", "u133", "queued-bytes", opt=1, ro=1),
    up_down("Queued Packets", "decimal", "uce", "u132", "queued-packets", opt=1, ro=1),
    LINE,
    up_down("Bytes", "bigbytes", "qc8", "q12c", "bytes", labels=("Total Uploaded Bytes", "Total Downloaded Bytes"), ro=1),
    up_down("Packets", "decimal", "uc9", "u12d", "packets", labels=("Total Uploaded Packets", "Total Downloaded Packets"), ro=1),
    LINE,
    up_down("Dropped", "decimal", "uca", "u12e", "dropped", opt=1, ro=1),
    up_down("PCQ Queues", "decimal", "ud5", "u139", "pcq-queues", opt=1, ro=1),
    tab("Traffic"),
    DIRECTIONS,
    F("Rate", "tuple", c=[F("Upload", "bigbitchangerate", value="Total Uploaded Bytes"), F("Download", "bigbitchangerate", value="Total Downloaded Bytes")],
      sep=" ", separate=1),
    F("Packet Rate", "tuple", c=[F("Upload Packets", "changerate", value="Total Uploaded Packets", postfix="p/s"),
                                 F("Download Packets", "changerate", value="Total Downloaded Packets", postfix="p/s")], sep=" ", separate=1),
    {"type": "graphbox", "graphs": [
        {"name": "Byte Graph", **CURVE, "curves": [{"name": name, "value": name, "ll": 1} for name in ("Upload", "Download")]},
        {"name": "Packet Graph", **CURVE, "curves": [{"name": name, "value": name} for name in ("Upload Packets", "Download Packets")]}]},
    tab("Total"),
    F("Total Limit At", "bigunit", "q19f", opt=1, **BITS, **data.stays("Total Limit At", "0")),
    F("Total Max Limit", "bigunit", "q1a0", opt=1, **BITS, width=100, read=lambda row: row.get("total-max-limit", "0"),
      write=lambda value, attrs: attrs.__setitem__("total-max-limit", value if value != "0" else "")),
    F("Total Priority", "number", "u56", opt=1, max=8, min=1, **{"def": 8}, **data.stays("Total Priority", "8")),
    F("Total Burst Limit", "bigunit", "q1a1", opt=1, **BITS, read=lambda row: row.get("total-burst-limit", "0"),
      write=lambda value, attrs: attrs.__setitem__("total-burst-limit", value if value != "0" else "")),
    F("Total Burst Threshold", "bigunit", "q1a2", opt=1, **BITS, read=lambda row: row.get("total-burst-threshold", "0"),
      write=lambda value, attrs: attrs.__setitem__("total-burst-threshold", value if value != "0" else "")),
    F("Total Burst Time", "number", "u54", opt=1, postfix="s", read=lambda row: data.spent(row.get("total-burst-time")),
      write=lambda value, attrs: attrs.__setitem__("total-burst-time", value + "s" if value != "0" else "")),
    F("Total Queue Type", "enm", "u55", **SMALL, read=lambda row: row.get("total-queue", "default-small"),
      write=lambda value, attrs: attrs.__setitem__("total-queue", value if value != "default-small" else "")),
    tab("Total Statistics"),
    *queue_seen("Total", ("u194", "u195", "u197", "u196", "q190", "u191", "u192", "u19d")),
    ENABLE, BROKEN, AUTOMATIC, REMARK, *resets(qos.SIMPLE), QUEUED,
    {"name": "Torch", "type": "contextmenu", "autostart": 1, "group": "Tools", "open": "Torch", "tab": "Torch", "link": [
        {"src": "Target", "dst": "Src. Address", "conv": "multi_network", "aid": "M72", "id": "u1", "mid": "u2"},
        {"src": "Dst.", "dst": "Dst. Address", "conv": "any_network", "id": "u65", "mid": "u67"},
        {"dst": "MAC Protocol ", "conv": "put", "bool": 1, "val": 0}]},
    LOAD, ABOUT])

NO_QUEUE = default(0, "no-queue", QUEUE_TYPES)
LINE_QUEUE = F("Queue Type", "enm", "u1000c", "queue", values=NO_QUEUE, width=150)
INTERFACE_QUEUES = T("Interface Queues", "map", (20, 0), None, name="Interface Queue", nameval="Interface", nonaddable=1, ident="interface",
                     rows=data.interface_queues, run=data.Beside(LINE_QUEUE), _type=(0x10001, 4294967295), c=[
    F("Interface", "enm", "ufe0001", ro=1, values=INTERFACES, width=100),
    LINE_QUEUE,
    F("Active Queue Type", "enm", "u1003a", "active-queue", ro=1, values=default(4294967289, "queue-tree", NO_QUEUE), width=150),
    F("Default Queue Type", "enm", "u1002f", "default-queue", ro=1, values=NO_QUEUE)])

TREE_QUEUES = T("Queue Tree", "map", (20, 12), qos.TREE, name="Queue", refetchonchange=1, **QUEUE_LOOK, change=data.queued(qos.TREE),
                rows=lambda: qos.read(qos.TREE), run={**pull(qos.TREE), 3: data.waiting}, c=[
    tab("General"),
    F("Name", "string", "s2", "name", min=1, width=80),
    F("Parent", "enm", "u1", "parent", width=80, values=pair(pair(static(n16777204="global"), INTERFACES), dynamic(
        20, 12, pred={"type": "slot", "slot": "dynamic", "pred": {"type": "bool", "value": 0}}))),
    F("Packet Marks", "multistring", "Sc", "packet-mark", [F("", "string", min=1, values=PACKET_MARKS)], max=256, width=50, read=chosen("packet-mark")),
    LINE,
    F("Queue Type", "enm", "ua", "queue", **SMALL),
    F("Priority", "number", "u36", "priority", max=8, min=1, **{"def": 8}),
    F("Bucket Size", "fixedpoint", "u37", "bucket-size", high=10000, low=0, scale=1000, **{"def": 100}),
    LINE,
    F("Limit At", "bigunit", "qd7", "limit-at", opt=1, width=60, **BITS), F("Max Limit", "bigunit", "qd8", "max-limit", opt=1, width=60, **BITS),
    F("Burst Limit", "bigunit", "qd9", "burst-limit", opt=1, **BITS), F("Burst Threshold", "bigunit", "qda", "burst-threshold", opt=1, **BITS),
    F("Burst Time", "number", "u43", "burst-time", opt=1, postfix="s", read=lambda row: data.spent(row["burst-time"])),
    tab("Statistics"),
    *queue_seen(widths=(("rate", 50), ("queued", 80), ("bytes", 50), ("packets", 50))),
    ENABLE, AUTOMATIC, BROKEN, REMARK, *resets(qos.TREE), QUEUED, LOAD, ABOUT])


def kind_pane(number, *fields):
    return {"vals": [number], "c": list(fields)}


def setting(name, id, key, preset, unit=None, kind="number", **attrs):
    return F(name, kind, id, key, **{"def": preset}, **({"postfix": unit} if unit else {}), **attrs)


def delay(name, id, key, preset):
    return F(name, "fixedpoint", id, scale=1000, trimzeros=1, postfix="ms", **{"def": preset}, **data.in_milliseconds(key))


def late(id, key):
    return F("CE Threshold", "number", id, opt=1, postfix="us", **{"def": 4294967295}, **data.in_microseconds(key))


KINDS = ("", "bfifo", "pfifo", "red", "sfq", "pcq", "mq pfifo", "none", "codel", "fq codel", "cake")
QUEUE_KINDS = T("Queue Types", "map", (20, 10), qos.TYPE, name="Queue Type", nameval="Type Name", prefix="queue", autostart=1,
                rows=data.type_rows, change=data.type_change, c=[
    F("Type Name", "string", "s16", "name", min=1, width=150),
    F("Kind", "enm", "u15", "kind", values=static(*KINDS), width=80, **{"def": 2}),
    LINE,
    {"type": "deck", "selon": "Kind", "panes": [
        kind_pane(1, setting("BFIFO Queue Size", "u65", "bfifo-limit", 15000, "bytes", title="Queue Size")),
        kind_pane(2, setting("PFIFO Queue Size", "uc9", "pfifo-limit", 10, "packets", title="Queue Size")),
        kind_pane(6, setting("MQ Queue Size", "u259", "mq-pfifo-limit", 50, "packets", title="Queue Size", min=1)),
        kind_pane(3, setting("RED Queue Size", "u12d", "red-limit", 60, "packets", title="Queue Size"),
                  setting("Min Threshold", "u12f", "red-min-threshold", 10, "packets"),
                  setting("Max Threshold", "u12e", "red-max-threshold", 50, "packets"),
                  setting("Burst", "u130", "red-burst", 20, "packets"), setting("Avg. Packet Size", "u131", "red-avg-packet", 1000, "bytes")),
        kind_pane(4, setting("Perturb", "u191", "sfq-perturb", 5, "s"), setting("Allot", "u192", "sfq-allot", 1514, "bytes", max=32767)),
        kind_pane(5, F("Rate", "unit", "u1f5", "pcq-rate", **BITS), setting("Queue Size", "u1f6", "pcq-limit", 50, "KiB", "unit", min=1),
                  setting("Total Queue Size", "u1f8", "pcq-total-limit", 2000, "KiB", min=1),
                  LINE,
                  F("Burst Rate", "unit", "u1f9", "pcq-burst-rate", opt=1, **BITS), F("Burst Threshold", "unit", "u1fa", "pcq-burst-threshold", opt=1),
                  setting("Burst Time", "u1fb", "pcq-burst-time", 10, kind="interval", min=1),
                  setting("Classifier", "u1f7", "pcq-classifier", 2, kind="set", values=static("Src. Address", "Dst. Address", "Src. Port", "Dst. Port"), read=chosen("pcq-classifier"),
                          alias={"src-address": "Src. Address", "dst-address": "Dst. Address", "src-port": "Src. Port", "dst-port": "Dst. Port"}),
                  LINE,
                  F("Src. Address Mask", "netmask", "u1fc", **{"def": 4294967295}, **data.as_mask("pcq-src-address-mask")),
                  F("Dst. Address Mask", "netmask", "u1fd", **{"def": 4294967295}, **data.as_mask("pcq-dst-address-mask")),
                  setting("Src. Address6 Mask", "u1fe", "pcq-src-address6-mask", 64, max=128),
                  setting("Dst. Address6 Mask", "u1ff", "pcq-dst-address6-mask", 64, max=128)),
        kind_pane(8, setting("Limit", "u2bd", "codel-limit", 1000, "packets"), delay("Interval", "u2be", "codel-interval", 100000),
                  delay("Target", "u2bf", "codel-target", 5000), LINE, F("ECN", "bool", "b2c0", "codel-ecn"), late("u2c1", "codel-ce-threshold")),
        kind_pane(9, setting("Limit", "u321", "fq-codel-limit", 10240, "packets"), delay("Interval", "u322", "fq-codel-interval", 100000),
                  delay("Target", "u323", "fq-codel-target", 5000), LINE, setting("ECN", "b324", "fq-codel-ecn", 1, kind="bool"),
                  late("u325", "fq-codel-ce-threshold"), LINE, setting("Flows", "u326", "fq-codel-flows", 1024),
                  setting("Memory Limit", "u327", "fq-codel-memlimit", 33554432, "bytes"), setting("Quantum", "u328", "fq-codel-quantum", 1514)),
        kind_pane(10, F("Bandwidth Limit", "bigunit", "q385", "cake-bandwidth", opt=1), F("Autorate Ingress", "bool", "b386", "cake-autorate-ingress"),
                  LINE,
                  F("Overhead", "integer", "u387", "cake-overhead", max=256, min=4294967232),
                  F("MPU", "number", "u388", None, opt=1, max=256, read=lambda row: row["cake-mpu"] or "0",
                    write=lambda value, attrs: attrs.__setitem__("cake-mpu", "" if value == "0" else value)),
                  F("ATM", "enm", "u389", "cake-atm", values=static("none", "atm", "ptm")),
                  F("Overhead Scheme", "multinumber", "U38a", "cake-overhead-scheme", read=chosen("cake-overhead-scheme"), c=[F("", "enm", values=static(
                      "", "raw", "convervative", *(name.replace("-", " ") for name in tuple(qos.SCHEMES)[2:])), alias={"conservative": "convervative"}, **{"def": 1})]),
                  delay("RTT", "u38b", "cake-rtt", 100000),
                  F("RTT Scheme", "enm", "u38c", "cake-rtt-scheme", values=static(*qos.CAKE["cake-rtt-scheme"])),
                  F("Diffserv", "enm", "u38d", "cake-diffserv", values=static(*qos.CAKE["cake-diffserv"])),
                  F("Flow Mode", "enm", "u38e", "cake-flowmode", values=static(*(mode.replace("-", " ") for mode in qos.CAKE["cake-flowmode"])), **{"def": 7}),
                  F("Ack Filter", "enm", "u392", "cake-ack-filter", values=static(*qos.CAKE["cake-ack-filter"])),
                  F("NAT", "bool", "b38f", "cake-nat"), F("Wash", "bool", "b390", "cake-wash"),
                  LINE,
                  F("Memory Limit", "number", "u393", None, postfix="bytes", **{"def": 33554432}, read=lambda row: row["cake-memlimit"] or "0",
                    write=lambda value, attrs: attrs.__setitem__("cake-memlimit", "" if value == "0" else value)))]},
    {"type": "preset"}])

QUEUE_WINDOW = W("Queues", [SIMPLE_QUEUES, INTERFACE_QUEUES, TREE_QUEUES, QUEUE_KINDS])

# The menu does not show the marks. Other windows offer their names.
MARKS = W("Marks", [names_tab((20, 13), data.marks("packet"), "Flow Mark", autostart=1),
                    names_tab((20, 14), data.marks("connection"), "Conn Mark", autostart=1)], _unnamed=1)


# ---- the IPv6 menu ----
VRFS, POOLS, FOREVER = dynamic(20, 101), dynamic(30, 1), static(n4294967295="forever")
INFINITY = static(n4294967295="infinity")


def flagged(name, id, key, hint):
    return F(name, "flag", id, key, hint=hint)


def told(name, kind, id, value, **attrs):
    """What always holds here. The client shows it, and another value is refused."""
    return F(name, kind, id, **attrs, **data.stays(name, value))


def entry(name, group, window, page, *links):
    """An item of the context menu that opens a window with values of the row."""
    return F(name, "contextmenu", autostart=1, group=group, open=window, tab=page,
             link=[dict(link) if isinstance(link, dict) else {"dst": link[0], "src": link[1]} for link in links])


def telnet_as(number):
    return {"conv": "put", "dst": "Type", "val": number}


ADDRESSES6 = W("Addresses", [T("Address", "map", (20, 37), "ipv6/address", name="IPv6 Address", nameval="Address", icons={"0": 72},
                               rows=data.addresses, change=data.address_change, c=[
    F("Address", "network6", "a1", "address", maskid="u2", deflen=64, hostnonzero=1, width=150),
    F("From Pool", "string", "s8", "from-pool", opt=1, values=POOLS, width=80),
    F("From Pool Policy", "enm", "u13", "from-pool-policy", values=static("Recommended", "Strict", "Without Acquire"), width=100),
    F("Interface", "enm", "u3", "interface", values=INTERFACES, width=90),
    F("VRF", "enm", "u11", "vrf", values=VRFS, ro=1, width=90),
    LINE,
    F("EUI64", "bool", "b4", "eui-64"), F("Advertise", "bool", "b6", "advertise", width=60, **{"def": 1}),
    F("No DAD", "bool", "b9", "no-dad"), F("Auto Link-Local", "bool", "b10", "auto-link-local"),
    LINE,
    F("Valid", "age", "uc", "valid", values=FOREVER, ro=1, width=80), F("Preferred", "age", "ud", "preferred", values=FOREVER, ro=1, width=80),
    {"type": "numflag", "id": "u5", "c": {"0": ["Global", "G"], "1": ["Link Local", "L"], "2": ["Multicast", "M"]}},
    F("scope", "number", "u5", "scope", ro=1, nonpublic=1),
    ENABLE, AUTOMATIC, BROKEN, REMARK, ABOUT, flagged("slave", "be", "slave", "S"), flagged("deprecated", "bf", "deprecated", "d")])],
    group="IPv6", groupIcon=7, prio=110)


def lasting(name, id, usual, left, key):
    return F(name, "union", None, key, [F("", "interval", id, values=INFINITY, **{"def": usual}), F("", "age", left, ro=1)], single=1)


def ignored(value, attrs):
    attrs["ra-ignored-options"] = value or "none"


DISCOVERY = W("ND", [
    T("Interfaces", "map", (31, 1), "ipv6/nd", name="ND", nameval="Interface", change=data.nd_change("ipv6/nd"),
      rows=lambda: [{"dns-servers": "", "pref64": "", **row} for row in data.printed("ipv6/nd")], c=[
        F("Interface", "enm", "u1", "interface", values=default(0, "all", INTERFACES), width=90),
        F("RA Interval", "numberrange", "u3", "ra-interval", highid="u4", deflow=200, defhigh=600, min=3, max=1800, postfix="s", width=60),
        F("RA Delay", "number", "u5", "ra-delay", postfix="s", width=55, **{"def": 3}),
        F("RA Preference", "enm", "u10", "ra-preference", values=static(n0="medium", n1="high", n3="low")),
        F("MTU", "number", "u6", opt=1, width=45, **data.unset_is_0("mtu")),
        F("Reachable Time", "number", "u7", opt=1, postfix="s", width=60, **data.unset_is_0("reachable-time")),
        F("Retransmit Interval", "number", "u8", opt=1, postfix="s", width=60, **data.unset_is_0("retransmit-interval")),
        F("RA Lifetime", "number", "ua", "ra-lifetime", opt=1, optval=0, postfix="s", width=60, **{"def": 1800}),
        F("Hop Limit", "number", "u9", "hop-limit", opt=1, optval=0, width=55, **{"def": 64}),
        optional("DNS Servers", "b13", F("DNS Servers", "multi", "Mf", c=[{"type": "addr", "allow": "6", "req": 1}]), "dns-servers", width=55),
        optional("PREF64 Prefixes", "b14", F("PREF64 Prefixes", "multi", "M11", c=[F("", "network6", "afeff21", maskid="ufeff25", deflen=0)]),
                 "pref64", width=55),
        F("Advertise MAC Address", "bool", "bb", "advertise-mac-address", width=55, **{"def": 1}),
        F("Advertise DNS", "enm", "u12", "advertise-dns", values=static("no", "yes", "self")),
        F("Managed Address Configuration", "bool", "bd", "managed-address-configuration"),
        F("Other Configuration", "bool", "be", "other-configuration"),
        ENABLE, BROKEN, ABOUT, F("", "preset", c=[F("", "bool", "bfe000d", "default", ro=1)])]),
    T("Settings", "item", (31, 4), "ipv6/nd/settings", name="IPv6 ND Settings", rows=data.nd_settings, change=data.nd_settings_change, c=[
        F("RA Route Distance", "number", "u1", "distance", min=1, max=255),
        F("RA Ignored Options", "opt", None, None, [F("", "set", "u2", compact=1, values=static("DNS", "MTU"))], write=ignored,
          read=lambda row: "," if row.get("ra-ignored-options") in (None, "", "none") else text(row["ra-ignored-options"]))]),
    T("Prefixes", "map", (31, 2), "ipv6/nd/prefix", name="IPv6 ND Prefix", nameval="Prefix", autorefresh=60000,
      change=data.nd_change("ipv6/nd/prefix"), c=[
        F("Prefix", "union", None, "prefix", [F("", "network6", "a1", maskid="u2", deflen=0, opt=1), F("", "enm", "u2", values=static("none"))],
          on="no6to4", single=1, width=150),
        F("6to4 Interface", "enm", "u8", "6to4-interface", opt=1, values=INTERFACES, width=100, **{"def": 4294967295}),
        F("Interface", "enm", "u3", "interface", values=INTERFACES, width=100),
        LINE,
        F("On Link", "bool", "b4", "on-link", **{"def": 1}), F("Autonomous", "bool", "b5", "autonomous", **{"def": 1}),
        told("DHCPv6 PD Preferred", "bool", "b9", "false"),
        LINE,
        lasting("Valid Lifetime", "u6", 2592000, "ua", "valid-lifetime"), lasting("Preferred Lifetime", "u7", 604800, "ub", "preferred-lifetime"),
        ENABLE, BROKEN, AUTOMATIC, when("no6to4", "6to4 Interface", [4294967295])]),
    T("Default", "item", (31, 3), "ipv6/nd/prefix/default", name="IPv6 ND Prefix Defaults", c=[
        F("Autonomous", "bool", "b5", "autonomous", **{"def": 1}), told("DHCPv6 PD Preferred", "bool", "b9", "false"),
        LINE,
        F("Valid Lifetime", "interval", "u6", "valid-lifetime", values=INFINITY),
        F("Preferred Lifetime", "interval", "u7", "preferred-lifetime", values=INFINITY)]),
    T("Proxy", "map", (20, 129), "ipv6/nd/proxy", name="IPv6 ND Proxy", c=[
        F("Address", "ip6addr", "a1", "address", width=150), F("Interface", "enm", "u2", "interface", values=INTERFACES, width=100),
        ENABLE, REMARK])], group="IPv6", title="Neighbor Discovery")

NEIGHBORS = W("Neighbors", [T("Neighbor List", "map", (20, 38), "ipv6/neighbor", name="IPv6 Neighbor", nameval="Address", icons={"0": 76},
                              autorefresh=3000, refetchonchange=1, rows=data.neighbors, change=data.neighbor_change, c=[
    F("Address", "ip6addr", "a1", "address", width=130), F("Interface", "enm", "u2", "interface", values=INTERFACES, width=90),
    F("VRF", "enm", "u6", "vrf", values=VRFS, ro=1, width=90), F("MAC Address", "macaddr", "r3", "mac-address", width=90),
    F("Status", "string", "s5", "status", ro=1, width=55),
    F("Bridge Port", "lookup", path=[16, 3], dst="MAC Address", src="MAC Address", val="Interface", ro=1, width=80),
    F("Host Name", "lookup", path=[23, 1], dst="Active MAC Address", src="MAC Address", val="Active Host Name", ro=1, width=120),
    F("Router", "flag", "u4", "router", hint="R", val=1),
    entry("Make Static", "IPv6", "Neighbors", "Neighbor List", ("Address", "Address"), ("MAC Address", "MAC Address"), ("Interface", "Interface")),
    entry("Ping", "Tools", "Ping", "Ping", ("Ping To", "Address")), entry("MAC Ping", "Tools", "Ping", "Ping", ("Ping To", "MAC Address")),
    entry("Telnet", "Tools", "Telnet", "Telnet", telnet_as(1), ("Address", "Address")),
    entry("MAC Telnet", "Tools", "Telnet", "Telnet", telnet_as(3), ("MAC Address", "MAC Address")),
    entry("Torch", "Tools", "Torch", "Torch", ("Interface", "Interface"), ("Src. Address6 ", "Address"),
          {"bool": 1, "conv": "put", "dst": "MAC Protocol ", "val": 0}),
    REMARK, ENABLE, AUTOMATIC])], group="IPv6")

POOL6 = W("Pool", [
    T("Pools", "map", (30, 1), "ipv6/pool", name="IPv6 Pool", nameval="Name", prefix="pool", rows=data.pools, change=data.pool_change, c=[
        F("Name", "string", "sfe0010", "name", min=1, width=100),
        F("Prefix", "network6", "a1", "prefix", maskid="u2", deflen=0, opt=1, width=150),
        F("From Pool", "string", "sb", "from-pool", opt=1, values=POOLS),
        F("Prefix Length", "number", "u7", "prefix-length", min=1, max=128, width=100),
        LINE,
        F("Actual Prefix", "network6", "ad", "actual-prefix", maskid="ue", deflen=0, opt=1, ro=1, width=150),
        F("Valid Lifetime", "age", "u8", "valid", opt=1, ro=1, width=85), F("Preferred Lifetime", "age", "ua", opt=1, ro=1, width=85),
        AUTOMATIC, BROKEN, ABOUT]),
    T("Used Prefixes", "map", (30, 2), "ipv6/pool/used", name="IPv6 Pool Prefix", nameval="Prefix", ro=1, c=[
        F("Pool", "enm", "u6", "pool", values=POOLS, width=100), F("Prefix", "network6", "a1", "prefix", maskid="u2", deflen=0, width=150),
        F("Owner", "string", "s4", "owner", width=100), F("Info", "string", "s5", "info", width=150)])], group="IPv6", title="IPv6 Pool")

WHEN = ("no", "yes if forwarding disabled", "yes")
SETTINGS6 = W("Settings", [T("IPv6 Settings", "item", (20, 17), "ipv6/settings", rows=data.settings6, change=data.settings6_change,
                             autorefresh=1000, c=[
    F("Disable IPv6", "bool", "b2a", "disable-ipv6"), F("IPv6 Forward", "bool", "b1e", "forward"),
    told("Allow Fast Path", "bool", "b47", "false"),
    LINE,
    F("Accept Redirects", "enm", "b1f", values=static(*WHEN[:2]), read=lambda row: text(row["accept-redirects"]),
      write=lambda value, attrs: attrs.__setitem__("accept-redirects", "no" if value in ("no", "false") else "yes-if-forwarding-disabled")),
    F("Accept Router Advertisements", "enm", "u20", "accept-router-advertisements", values=static(*WHEN)),
    F("Accept Router Advertisements On", "enm", "ud0", "accept-router-advertisements-on", values=INTERFACE_LISTS),
    F("Disable Link-Local Address", "bool", "bcd", "disable-link-local-address"),
    LINE,
    F("Stale Neighbor Detect Interval", "number", "uc9", "stale-neighbor-detect-interval"),
    F("Stale Neighbor Timeout", "number", "uca", "stale-neighbor-timeout"),
    F("Min Neighbor Entries", "number", "ucb", "min-neighbor-entries"),
    F("Soft-Max Neighbor Entries", "number", "ucc", "soft-max-neighbor-entries"),
    F("Max Neighbor Entries", "number", "u21", "max-neighbor-entries", max=0x7FFFFFFF),
    LINE,
    F("Multipath Hash Policy", "enm", "u2c", "multipath-hash-policy", values=static("l3", "l4", "l3-inner")),
    LINE,
    F("IPv6 Fast Path Active", "bool", "b4a", ro=1, read=lambda row: "false"),
    F("IPv6 Fast Path Packets", "bigdecimal", "q48", ro=1, read=lambda row: "0"), F("IPv6 Fast Path Bytes", "bigbytes", "q49", ro=1, read=lambda row: "0"),
    LINE,
    F("IPv6 Fasttrack Active", "bool", "b4b", ro=1, read=lambda row: "false"),
    F("IPv6 Fasttrack Packets", "bigdecimal", "q4c", ro=1, read=lambda row: "0"), F("IPv6 Fasttrack Bytes", "bigbytes", "q4d", ro=1, read=lambda row: "0"),
    ABOUT])], group="IPv6")



# ---- DHCP for IPv6 ----
CLIENT_OPTIONS, SERVER_OPTIONS, OPTION_SETS, SERVERS6, RELAYS6 = (dynamic(*path) for path in ((43, 6), (23, 11), (23, 12), (23, 8), (23, 10)))
OPTIONS6, LISTS6, QUEUE_PLACE = pair(SERVER_OPTIONS, OPTION_SETS), dynamic(20, 47), static(n0="first", n4294967295="bottom")
ADDON = {"type": "addon", "value": "ipv6"}
ABOVE = {"def": 1}


def asked(name, mask):
    return {"name": name, "type": "cond", "c": [{"on": "Request", "pred": {"type": "bitmap", "mask": mask, "value": mask}}]}


def option_tab(title, path, menu, name, *more, preset=False):
    return T(title, "map", path, menu, name=name, nameval="Name", prefix="option", refetchonchange=1, c=[
        F("Name", "string", "sfe0010", "name", min=1, width=80), F("Code", "number", "u1", "code", min=1, max=65535, width=60, **ABOVE),
        F("Value", "string", "s2", "value", width=200), *more, F("Raw Value", "string", "s3", "raw-value", cols=10, ro=1),
        *([F("", "preset", c=[F("", "bool", "bfe000d", "default", ro=1)])] if preset else []), REMARK])


def options_of(id, values, key="dhcp-options"):
    return F("DHCP Options", "multinumber", id, key, [F("", "enm", values=values)], read=chosen(key))


def list_of(id, key, name="Address List", **attrs):
    return F(name, "multistring", id, key, c=[F("", "string", sorted=1, values=dynamic(20, 34))], read=chosen(key), **attrs)


CLIENTS6 = W("DHCPv6 Client", [
    T("DHCP Client", "map", (43, 4), "ipv6/dhcp-client", name="DHCPv6 Client", nameval="Interface", rows=data.clients6, change=data.client6_change,
      run={1: "renew", 2: "release"}, c=[
        tab("DHCP"),
        F("Interface", "enm", "u2", "interface", values=INTERFACES, width=90),
        F("Request", "set", "u6", "request", compact=1, values=static(n0="info", n1="address", n3="prefix"), width=60, **{"def": 2}),
        F("Pool Name", "string", "s7c", "pool-name", min=1, on="prefix", width=80),
        optional("Pool Prefix Length", "b9b", F("", "number", "u7e", min=32, max=128, **{"def": 64}), "pool-prefix-length", on="prefix", width=50),
        F("Prefix Hint", "network6", "a83", "prefix-hint", maskid="u84", deflen=0, on="prefix", opt=1),
        F("Accept Prefix Without Address", "bool", "b94", "accept-prefix-without-address", on="both"),
        list_of("S8c", "prefix-address-lists", on="prefix"),
        LINE,
        F("Use Peer DNS", "bool", "b82", "use-peer-dns", width=45, **ABOVE), F("Custom Client DUID", "raw", "r8d", "custom-client-duid", opt=1),
        F("Use Interface DUID", "bool", "b88", "use-interface-duid"),
        optional("Custom IAPD ID", "b98", F("", "number", "u96"), "custom-iapd-id", on="prefix"),
        optional("Custom IANA ID", "b97", F("", "number", "u95"), "custom-iana-id", on="address"),
        F("Rapid Commit", "bool", "b87", "rapid-commit", **ABOVE), F("Add Default Route", "bool", "b81", "add-default-route", width=45, **ABOVE),
        told("Allow Reconfigure Messages", "bool", "b89", "false", width=45),
        tab("Advanced"),
        F("Validate Server DUID", "bool", "b8e", "validate-server-duid", **ABOVE, read=lambda row: text(row.get("validate-server-duid", True))),
        F("Default Route Distance", "number", "u86", min=1, max=255, on="route", read=lambda row: text(row.get("default-route-distance") or 1),
          write=lambda value, attrs: attrs.__setitem__("default-route-distance", value or "1")),
        told("Routing Tables", "multi", "M8f", "default", on="route", c=[F("", "tuple", None, None, [
            F("", "union", None, None, [F("", "enm", "u90", values=dynamic(44, 20), width=80), F("", "enm", "u91", values=static(n4294967295="default"))]),
            F("", "opt", None, None, [F("", "number", "u86")])], sep="dist.", separate=1)]),
        told("Check Gateway", "enm", "u93", "none", on="route", values=static(n0="none", n1="arp", n2="ping", n3="bfd")),
        options_of("U85", CLIENT_OPTIONS), F("Script", "script", "se", "script"),
        tab("Status"),
        F("Prefix", "network6", "a7a", "prefix", maskid="u7b", deflen=0, opt=1, ro=1, width=120),
        F("Prefix Expires After", "age", "u1f6", "prefix-expires-after", opt=1, ro=1, width=70),
        F("Address", "ip6addr", "a5", "address", opt=1, ro=1, width=120),
        F("Address Expires After", "age", "u1f7", "address-expires-after", opt=1, ro=1, width=70),
        F("DUID", "string", "s1", "identity", ro=1, width=100), F("Server", "ip6addr", "a1f4", opt=1, ro=1, read=lambda row: row.get("server") or "::"),
        F("Reconfigure Key", "string", "s1f8", ro=1), F("Last Received Counter", "string", "s1f9", ro=1),
        {"type": "statusbar", "c": [F("Status", "enm", "u1f5", "step", width=70, values=static(
            "stopped", "searching...", "requesting...", "bound", "renewing...", "rebinding...", "stopping...", "declining...", "error", "idle",
            "requesting info...", "confirming..."))]},
        ENABLE, BROKEN, REMARK, F("Release", "doit", cmd=2), F("Renew", "doit", cmd=1),
        asked("prefix", 8), asked("address", 2), asked("both", 10), when("route", "Add Default Route", 1)]),
    option_tab("Client Options", (43, 6), "ipv6/dhcp-client/option", "DHCPv6 Client Option", preset=True)], group="IPv6", pred=ADDON)


def pool_or_static(name, fixed, id, key):
    return F(name, "union", None, key, [F("", "enm", fixed, values=static(n4294967295="static-only")), F("", "string", id, values=POOLS)],
             single=1, width=80, **ABOVE)


SERVERS = W("DHCPv6 Server", [
    T("DHCP", "map", (23, 8), "ipv6/dhcp-server", name="DHCPv6 Server", nameval="Name", prefix="server", rows=data.servers6, c=[
        tab("General"),
        F("Name", "string", "s9", "name", min=1, width=100), F("Interface", "enm", "u7", "interface", values=INTERFACES, width=100),
        pool_or_static("Prefix Pool", "u17", "s14", "prefix-pool"), pool_or_static("Address Pool", "u21", "s20", "address-pool"),
        F("Lease Time", "interval", "u5", "lease-time", width=100, **{"def": 259200}),
        options_of("U18", OPTIONS6), list_of("S1f", "address-lists"),
        told("Use RADIUS", "enm", "u23", "no", values=static(n0="no", n1="yes", n2="accounting")),
        F("Rapid Commit", "bool", "b16", "rapid-commit", **ABOVE),
        told("Use Reconfigure", "bool", "b1e", "false"), told("Ignore IA-NA Bindings", "bool", "b22", "false"),
        F("Route Distance", "number", "u1d", min=1, max=255, read=lambda row: text(row.get("route-distance") or 1),
          write=lambda value, attrs: attrs.__setitem__("route-distance", value or "1")),
        tab("Queues"),
        F("Insert Queue Before", "enm", "u1b", "insert-queue-before", values=pair(QUEUES, QUEUE_PLACE), **{"def": 0}),
        F("Parent Queue", "enm", "u1c", "parent-queue", opt=1, values=QUEUES),
        F("Allow Dual Stack Queue", "bool", "b1a", "allow-dual-stack-queue", **ABOVE),
        tab("Script"),
        F("Binding Script", "script", "s15", "binding-script"),
        ENABLE, BROKEN, AUTOMATIC, REMARK]),
    T("Bindings", "map", (23, 7), "ipv6/dhcp-server/binding", name="DHCPv6 Binding", nameval="Address", rows=data.bindings6, change=data.binding6_change,
      run={1: "make-static", 2: data.no_reconfigure}, c=[
        F("Address", "network6", "a5", "address", maskid="u6", deflen=0, width=150), F("DUID", "string", "sc", "duid", min=1, width=100),
        F("IAID", "number", "ub", "iaid", width=60), F("Binding Type", "enm", "u23", "binding-type", values=static(n1="Address", n2="Prefix")),
        F("Server", "enm", "u8", "server", opt=1, values=default(0, "all", SERVERS6), width=80),
        F("Active Server", "enm", "u10", opt=1, ro=1, values=default(0, "", SERVERS6), width=80, read=lambda row: row.get("active-server")),
        F("Life Time", "interval", "ua", "life-time", opt=1, **{"def": 259200}),
        F("Prefix or Address Pool", "string", "s17", "prefix-or-address-pool", opt=1, values=POOLS, width=80),
        options_of("U11", OPTIONS6), list_of("S15", "address-lists"), F("Rate Limit", "string", "s12", "rate-limit", opt=1),
        LINE,
        optional("Allow Dual Stack Queue", "b1c", F("", "bool", "b13", **ABOVE), "allow-dual-stack-queue"),
        optional("Insert Queue Before", "b1f", F("", "enm", "u16", values=pair(QUEUES, QUEUE_PLACE), **{"def": 0}), "insert-queue-before"),
        optional("Parent Queue", "b1e", F("", "enm", "u1d", values=pair(QUEUES, static(n0="none")), **{"def": 0}), "parent-queue"),
        optional("Queue Type", "b1b", F("", "enm", "u1a", values=QUEUE_TYPES), "queue-type"),
        LINE,
        F("Expire Time", "age", "u65", "expire-time", opt=1, ro=1, width=85),
        F("Last Seen", "age", "u66", "last-seen", opt=1, ro=1, _past=1, values=static(n4294967294="sometime", n4294967295="never")),
        F("Client Address", "string", "s68", "client-address", opt=1, ro=1, width=150), F("Relay Chain", "string", "s6c", opt=1, ro=1, width=150),
        F("Reconfigure Key", "string", "s69", opt=1, ro=1), F("Last Sent Counter", "string", "s6a", opt=1, ro=1),
        F("Reconfigure Status", "string", "s6b", opt=1, ro=1),
        {"type": "statusbar", "withouttitle": 1, "c": [F("Status", "enm", "u64", "status", opt=1, values=static("", "waiting", "offered", "bound"), width=90)]},
        F("Make Static", "doit", cmd=1, on="dyn"), F("Send Reconfigure", "doit", cmd=2),
        BROKEN, AUTOMATIC, REMARK, ABOUT, ENABLE, F("RADIUS", "flag", "b67", hint="R", read=lambda row: "false"), when("dyn", "dynamic", 1, hide=1)]),
    option_tab("Options", (23, 11), "ipv6/dhcp-server/option", "DHCPv6 Option"),
    T("Option Sets", "map", (23, 12), "ipv6/dhcp-server/option/sets", name="DHCPv6 Option Set", nameval="Name", prefix="set", c=[
        F("Name", "string", "sfe0010", "name", min=1, width=80),
        F("Options", "multinumber", "U1", "options", [F("", "enm", values=SERVER_OPTIONS)], width=200), REMARK])], group="IPv6", pred=ADDON)

RELAYS = W("DHCPv6 Relay", [
    T("DHCP Relay", "map", (23, 10), "ipv6/dhcp-relay", name="DHCP Relay", nameval="Name", prefix="relay", rows=data.relays6, change=data.relay6_change,
      run={1: data.count_anew}, c=[
        tab("General"),
        F("Name", "string", "sfe0010", "name", min=1, width=100),
        F("Interface", "enm", "u2", "interface", width=100, values=dynamic(20, 0, pred={
            "type": "slot", "slot": "caps", "pred": {"type": "bitmap", "mask": 2, "value": 2}})),
        F("DHCP Server", "multi", "M5", "servers", [F("", "tuple", None, None, [
            F("", "ip6addr", "a4"), F("", "enm", "u3", opt=1, values=INTERFACES)], sep="%", separate=1)], min=1, max=10, width=100),
        F("Link Address", "ip6addr", "a6", "link-address", opt=1), F("Store Relayed Bindings", "bool", "b7", "store-relayed-bindings"),
        options_of("U8", dynamic(23, 15)),
        LINE,
        F("Delay Threshold", "interval", "u1", opt=1, read=lambda row: text(row.get("delay-threshold") or "0s"),
          write=lambda value, attrs: attrs.__setitem__("delay-threshold", "" if value in ("", "0", "0s") else value)),
        tab("Status"),
        {"type": "status", "c": [F("Requests", "number", "u1", ro=1), F("Responses", "number", "u2", ro=1)]},
        ENABLE, REMARK, ABOUT, F("Reset Counters", "doit", cmd=1, **{"global": 1})]),
    T("Relayed Bindings", "map", (23, 14), "ipv6/dhcp-relay/binding", name="Binding", nameval="Prefix", prefix="binding", nonaddable=1, removable=1, ro=1,
      change=data.relayed, c=[
        F("Relay", "enm", "u1", "relay", values=default(0, "", RELAYS6), width=70), F("Prefix", "network6", "a2", "prefix", maskid="u3", deflen=0, width=100),
        F("Peer Address", "ip6addr", "a6", "peer-address", width=100), F("Life Time", "interval", "u4", "life-time", width=100),
        F("Last Seen", "age", "u5", "last-seen", _past=1, width=100)]),
    option_tab("Options", (23, 15), "ipv6/dhcp-relay/option", "DHCPv6 Option",
               F("Only If Client MAC Available", "bool", "b4", "only-if-client-mac-available"), preset=True)], group="IPv6", pred=ADDON)

WINDOWS = [FIREWALL, QUEUE_WINDOW, FIREWALL6, ADDRESSES6, DISCOVERY, NEIGHBORS, POOL6, CLIENTS6, SERVERS, RELAYS, SETTINGS6, MARKS]
