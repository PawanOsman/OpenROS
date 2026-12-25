# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Typed routing records and a pure compiler for the managed FRR configuration."""
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
import ipaddress as ip
import json
import re

import openros_ldp as ldp
import openros_mpls_vpls as vpls
import openros_routing_filters as filters
import openros_routing_isis as isis
import openros_routing_language as language
import openros_routing_multicast as multicast
import openros_routing_identity as identity


BGP = "routing/bgp/connection"
INSTANCE = "routing/bgp/instance"
TEMPLATE = "routing/bgp/template"
FILTER = "routing/filter/rule"
OSPF = "routing/ospf/interface-template"
ROUTER = "routing/ospf/instance"
AREA = "routing/ospf/area"
RANGE = "routing/ospf/area/range"
RIP = "routing/rip/interface-template"
RIP_INSTANCE = "routing/rip/instance"
NEIGHBOR = "routing/rip/static-neighbor"
BFD = "routing/bfd/configuration"
LDP, LDP_INTERFACE, LDP_NEIGHBOR, LDP_FILTERS = ldp.LDP, ldp.INTERFACE, ldp.NEIGHBOR, ldp.FILTERS
VPN = "routing/bgp/vpn"
EVPN = "routing/bgp/evpn"
VPLS = vpls.PATH
ID = "routing/id"
STATIC = "routing/ospf/static-neighbor"
CHAIN = "routing/rip/key-chain"
KEY = "routing/rip/key"
SETTINGS = "routing/settings"
HOP = "routing/nexthop"
Inconsistent = filters.Inconsistent
NETWORKS = {"broadcast": "broadcast", "nbma": "non-broadcast", "ptp": "point-to-point",
            "ptmp": "point-to-multipoint"}
EDIT = "add set remove enable disable"
TIMERS = ("#keepalive-time #hold-time ?use-bfd #multihop input-filter output-filter output-selection-policy "
          "templates nexthop-choice ?as-override #allow-as-in ?remove-private-as default-originate comment "
          "afi redistribute #default-prepend ?no-client-to-client-reflection ?ignore-as-path cluster-id output-network "
          "input-add-path output-add-path #input-limit-ipv4 #input-limit-ipv6 input-accept-nlri input-filter-nlri "
          "input-filter-unknown ?output-blackhole " + " ".join(filters.TESTS))
FAMILIES = {"ip": "address-family ipv4 unicast", "ipv6": "address-family ipv6 unicast", "vpnv4": "address-family ipv4 vpn",
            "evpn": "address-family l2vpn evpn"}
PATHS = ("ip", "ipv6", "vpnv4")  # the families in which a peer can send several paths
SOURCES = {"connected", "static", "rip", "ospf", "bgp", "isis", "dhcp", "vpn"}
# Routes that other programs put into the kernel. FRR takes them all for routes of the kernel.
CARRIED = ("static", "dhcp", "vpn")
AUTHENTICATION = ("simple", "md5", "sha1", "sha256", "sha384", "sha512")
# The path attributes that FRR lets no filter have: what a route cannot be without, the metric and the extended communities.
KNOWN = {1, 2, 3, 4, 14, 15, 16}
ROLES = {"ebgp-provider": "provider", "ebgp-customer": "customer", "ebgp-peer": "peer",
         "ebgp-rs": "rs-server", "ebgp-rs-client": "rs-client"}
SPECS = {
    INSTANCE: "*name *#as router-id output-network cluster-id ?ignore-as-path #multipath vrf ?ebgp-requires-policy !peers",
    TEMPLATE: "*name #as " + TIMERS,
    FILTER: "*chain *rule #sequence !listed comment",
    BGP: ("*name instance template #as *remote-address #remote-as local-address #remote-port local-role "
          "interface #remote-ttl ?connect tcp-md5-key !?tcp-md5-configured !?session-stopped ?vpnv4 ?vpnv4-only !announced !link allowed-as "
          + TIMERS),
    VPN: ("name *instance *vrf *route-distinguisher import-route-targets export-route-targets redistribute "
          "import-filter export-select export-filter !label-allocation-policy"),
    EVPN: "*name *instance *vni vrf route-distinguisher import-route-targets export-route-targets comment",
    ROUTER: ("*name #version router-id ?mpls-te mpls-te-address mpls-te-area originate-default redistribute in-filter out-filter "
             "out-select #domain-tag vrf comment"),
    AREA: "*name *instance *area-id type ?no-summaries #default-cost nssa-translator comment",
    RANGE: "*area *prefix #cost ?advertise comment",
    OSPF: "*area networks interfaces #cost ?passive #te-metric te-max-bps te-reservable-bps #te-admin-group "
          "network-type #instance-id ?use-bfd #priority #hello-interval #dead-interval #transmit-delay #retransmit-interval "
          "auth auth-key #auth-id prefix-list comment !matched !prefixes !measured",
    RIP_INSTANCE: ("*name afi #update-interval #route-timeout #route-gc-timeout originate-default redistribute "
                   "input-filter output-filter out-select vrf"),
    RIP: "name instance networks interfaces key-chain password #cost ?split-horizon ?poison-reverse mode ?use-bfd !matched",
    NEIGHBOR: "*instance *address",
    BFD: "addresses address-list interfaces #min-tx #min-rx #multiplier ?forbid-bfd vrf comment !matched !nets",
    **ldp.SPECS,
    VPLS: vpls.SPEC,
    ID: "*name id select-dynamic-id select-from-vrf !dynamic-id !current-candidate !eligible-addresses !election-status comment",
    STATIC: "*area *address interface #instance-id poll-interval #priority #cost comment !adjacency-state !router-id !uptime",
    CHAIN: "*name #accept-grace !keys !valid-keys !send-key-id !accept-key-ids !next-transition !interfaces comment",
    KEY: "*chain *#key-id *key valid-from valid-till !?valid-now !?accept-now !accept-from !accept-till comment",
    SETTINGS: ("check-gateway-ping-interval check-gateway-ping-timeout #check-gateway-ping-count !?single-process "
               "!policy-rules !~policy-rule-detail !routing-processes !process-count"),
    **filters.SPECS,
    **multicast.SPECS,
    **isis.SPECS,
}
# An optional number can be cleared with an empty value, which the console takes for text fields only. canonical()
# checks every number itself.
SCHEMAS = {path: (EDIT, " ".join(field.lstrip("#") for field in spec.split()) + " ?disabled !state !waiting")
           for path, spec in SPECS.items()}
SCHEMAS[SETTINGS] = ("set", SPECS[SETTINGS])
SCHEMAS[ID] = (EDIT + " refresh", SPECS[ID] + " ?disabled !state !waiting")
# Tables whose order means something, or whose rows an administrator can arrange.
ORDERED = {FILTER, OSPF, RIP, BFD, multicast.TEMPLATE, isis.TEMPLATE, LDP_INTERFACE, *LDP_FILTERS, filters.SELECT, filters.NUM, *filters.COMMUNITIES}
SCHEMAS.update({path: (EDIT + " move", SCHEMAS[path][1]) for path in ORDERED})
# Tables whose rows can name interface lists, or networks that stand for the interfaces in them.
# What the matcher keeps with a BGP connection: the networks in the address list that a setting names.
LISTED = {"announced": "output-network", "accept-nlri": "input-accept-nlri", "filter-nlri": "input-filter-nlri"}
HELD = {BGP: LISTED, OSPF: {"prefixes": "prefix-list"}, BFD: {"nets": "address-list"}}
# The settings that name a list of the routing filter.
LISTS = {**filters.TESTS, "input-filter-unknown": filters.NUM, "allowed-as": filters.NUM}
GONE = re.compile(r"\*[0-9A-F]{1,8}")
MATCHED = {OSPF, RIP, BFD, multicast.TEMPLATE, multicast.GMP, isis.TEMPLATE, LDP_INTERFACE}
TAKERS = (BGP, VPN, ROUTER, RIP_INSTANCE, isis.INSTANCE)
# Fields that name a row of another table.
REFERENCES = {
    (BGP, "instance"): INSTANCE, (VPN, "instance"): INSTANCE, (EVPN, "instance"): INSTANCE, (BGP, "template"): TEMPLATE, (BGP, "templates"): TEMPLATE,
    (TEMPLATE, "templates"): TEMPLATE, (INSTANCE, "router-id"): ID, (ROUTER, "router-id"): ID,
    (AREA, "instance"): ROUTER, (RANGE, "area"): AREA, (OSPF, "area"): AREA, (STATIC, "area"): AREA,
    (RIP, "instance"): RIP_INSTANCE, (NEIGHBOR, "instance"): RIP_INSTANCE, (RIP, "key-chain"): CHAIN, (KEY, "chain"): CHAIN,
    (isis.TEMPLATE, "instance"): isis.INSTANCE,
    **{(path, "instance"): multicast.INSTANCE for path in (multicast.TEMPLATE, multicast.STATIC, multicast.BSR, multicast.RP)},
}
HINTS = {
    **filters.HINTS,
    **multicast.HINTS,
    **isis.HINTS,
    ID: "Supply a fixed IPv4 ID or omit id to elect one. Combine only-active, only-loopback, only-static, only-vrf and lowest. Default is highest in main. An address that changes later does not change the ID: use refresh to elect again. A start of FRR does so too. Reference a name from BGP and OSPF. The main ID also sets Zebra's global IPv4 ID.",
    STATIC: "Use an IPv4 address for OSPFv2 NBMA. An optional interface verifies connected neighbor selection. For OSPFv3 specify a named area, point-to-point or point-to-multipoint interface and IPv6 link-local neighbor. Poll interval is in seconds.",
    CHAIN: "RIPv2 key chains. Accept-grace extends receive windows by 0–86400 seconds on both sides of each scheduled key. The first valid key by ascending key ID signs updates.",
    KEY: "RIPv2 keyed MD5 compatibility. Use a 16-character secret. Set a start, end or both in local YYYY-MM-DDTHH:MM:SS, until 2035. Stored in protected FRR configuration.",
    SETTINGS: "Explicit Nexthops check-gateway duration in seconds or milliseconds, e.g. 500ms. They also time the check-gateway of static routes. Current process model and kernel rule order are read-only.",
    HOP: "Select one current on-link gateway and use check-gateway. Results are volatile. The routing table is never modified by a check.",
    VPLS: vpls.HINT,
    INSTANCE: "One BGP instance for each VRF. A second one for the same VRF waits. An optional output-network must also exist in the RIB. "
              "Multipath sets the eBGP and iBGP limit (1–128). Cluster ID is a dotted IPv4 value.",
    TEMPLATE: "List inherited templates in order. Later templates override earlier values, then local fields win. "
              "A hold timer alone derives a keepalive of one third. Multihop is the eBGP TTL, from 2 to 255.",
    FILTER: "The rules of a chain in order, such as "
            "if (dst in 192.0.2.0/24 && bgp-path-len < 4) { set bgp-local-pref 200; accept } else { jump rest }. "
            "Tests are joined with && and ||, turned round with not, and put in brackets. A rule that neither accepts nor rejects goes on "
            "with the next one. What no rule decides is rejected. A rule that FRR cannot run is refused with the reason.",
    BGP: "Use ibgp-rr for reflector clients or choose an RFC 9234 eBGP role. "
         "connect=no waits for the peer. Passwords are stored in protected FRR configuration. "
         "Set tcp-md5-key to an empty string to clear it. A change reaches the running sessions at once, and what FRR cannot "
         "change while it runs makes it start again.",
    ROUTER: "One instance each of OSPFv2 and OSPFv3 in a VRF, or in main without vrf. On v2, mpls-te advertises "
            "the router ID as a stable TE address and enables opaque LSAs. Originate-default accepts never, if-installed or always. "
            "Redistribute takes connected, static, dhcp, vpn, rip, bgp and isis, separated by commas.",
    AREA: "Reference an OSPF instance. Types are default, stub and nssa. Area zero uses default. "
          "Add an interface template to attach the area.",
    RANGE: "Advertise or suppress an IPv4 or IPv6 aggregate for the corresponding named OSPF area. Cost is optional for advertised summaries.",
    OSPF: "Name interfaces, interface lists or networks, separated by commas. The router looks them up again when an address, "
          "an interface or a list changes. Use a named area for OSPFv3. A numeric or dotted area denotes OSPFv2. For OSPFv2 TE, "
          "specify an active interface, optional metric, decimal administrative group mask and both "
          "maximum and reservable bits per second. All eight priorities use the configured reservation budget.",
    RIP_INSTANCE: "One instance per address family. Use ipv4 for RIPv2 or ipv6 for RIPng. "
                  "Input and output filters take only chains that accept or reject prefixes of the matching family.",
    RIP: "Name interfaces, interface lists or IPv4 networks, separated by commas. RIPng and inbound metric cost (1–16) require interfaces.",
    NEIGHBOR: "Static unicast IPv4 RIP neighbor on an existing RIPv2 instance.",
    BFD: "One address makes a session of its own, with an optional interface. Networks, an address list or interfaces give the timers "
         "to the sessions that a routing protocol asks for, and forbid-bfd keeps them away. Timers are in milliseconds.",
    **ldp.HINTS,
    EVPN: "Announce the VXLAN interfaces with these VNIs to connections with afi=evpn. Without a route distinguisher and "
          "route targets FRR makes its own from the router ID, the AS and the VNI. It takes routes for every VXLAN of the router.",
    VPN: "One IPv4 VPN per managed Linux VRF. Use AS:number or IPv4:number route targets, separated by commas. "
         "Redistribute takes connected, static, dhcp, vpn, rip, ospf and isis, separated by commas, and nothing by "
         "default. Enable vpnv4 on selected core BGP connections.",
}
DEFAULTS = {
    **filters.DEFAULTS,
    **multicast.DEFAULTS,
    STATIC: {"priority": 0, "poll-interval": 60},
    SETTINGS: {"check-gateway-ping-interval": 10, "check-gateway-ping-timeout": 1, "check-gateway-ping-count": 2},
    ROUTER: {"version": 2},
    AREA: {"type": "default", "no-summaries": False},
    RANGE: {"advertise": True},
    RIP_INSTANCE: {"afi": "ipv4", "update-interval": 30, "route-timeout": 180, "route-gc-timeout": 120},
    BFD: {"min-tx": 200, "min-rx": 200, "multiplier": 5},
    **ldp.DEFAULTS,
}
NUMBERS = {
    **filters.NUMBERS,
    **multicast.NUMBERS,
    "priority": (0, 255), "instance-id": (0, 255), "poll-interval": (1, 65535), "key-id": (0, 255),
    "accept-grace": (0, 86400),
    "hello-interval": (1, 65535), "dead-interval": (1, 65535),
    "transmit-delay": (1, 65535), "retransmit-interval": (1, 65535),
    "check-gateway-ping-interval": (1, 600), "check-gateway-ping-timeout": (1, 5),
    "check-gateway-ping-count": (1, 65535),
    "te-metric": (1, 4294967295), "te-admin-group": (0, 4294967295),
    "te-max-bps": (8, 10**13), "te-reservable-bps": (0, 10**13),
    "as": (1, 4294967294), "remote-as": (1, 4294967294), "version": (2, 3), "cost": (1, 65535),
    "keepalive-time": (0, 65535), "hold-time": (0, 65535), "multihop": (2, 255),
    "remote-port": (1, 65535), "allow-as-in": (0, 10), "multipath": (1, 128),
    "update-interval": (1, 65535), "route-timeout": (1, 65535), "route-gc-timeout": (1, 65535),
    "domain-tag": (0, 4294967295), "default-prepend": (0, 255), "remote-ttl": (1, 255), "default-cost": (0, 16777214), "auth-id": (0, 255),
    "input-limit-ipv4": (1, 4294967295), "input-limit-ipv6": (1, 4294967295),
    "min-tx": (10, 60000), "min-rx": (10, 60000), "multiplier": (2, 255), "sequence": (1, 4294967295),
}


def _number(key, raw):
    if not re.fullmatch("[0-9]{1,14}", str(raw)):
        raise ValueError("Expected an unsigned integer for " + key)
    lo, hi = NUMBERS[key]
    if not lo <= int(raw) <= hi:
        raise ValueError(f"{key} must be between {lo} and {hi}")
    return int(raw)


def _area(value):
    return str(ip.IPv4Address(int(value) if re.fullmatch(r"\d{1,10}", value) else value))


def _duration(value):
    """Accept clock or unit notation. Return exact milliseconds without floats."""
    units = {"ms": 1, "s": 1000, "m": 60000, "h": 3600000, "d": 86400000, "w": 604800000}
    if re.fullmatch(r"[0-9]{1,9}|(?:[0-9]{1,9}(?:ms|[smhdw])){1,6}", value):
        return sum(int(number) * units[unit or "s"] for number, unit in re.findall(r"([0-9]+)(ms|[smhdw])?", value))
    clock = re.fullmatch(r"([0-9]{1,4}):([0-5][0-9]):([0-5][0-9])(?:\.([0-9]{1,3}))?", value)
    if not clock:
        raise ValueError("Use seconds, units such as 1m30s or HH:MM:SS")
    return ((int(clock[1]) * 60 + int(clock[2])) * 60 + int(clock[3])) * 1000 + int((clock[4] or "").ljust(3, "0"))


def _key_date(value):
    value = value.strip().lower()
    old = re.fullmatch(r"([a-z]{3})/([0-9]{1,2})/([0-9]{4})(?:[ t]([0-9:]+))?", value)
    if old:
        months = "jan feb mar apr may jun jul aug sep oct nov dec".split()
        if old[1] not in months:
            raise ValueError("Invalid month in RIP key lifetime")
        value = f"{old[3]}-{months.index(old[1])+1:02}-{int(old[2]):02}t{old[4] or '00:00:00'}"
    if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        value += "t00:00:00"
    value = value.replace(" ", "T").replace("t", "T")
    _date(value)
    return value


def _target(value):
    origin, _, ident = value.partition(":")
    if not re.fullmatch(r"[0-9]{1,10}", ident):
        raise ValueError("Expected AS:number or IPv4:number")
    limit = 65535
    if re.fullmatch(r"[0-9]{1,10}", origin):
        origin = _number("as", origin)
        if origin < 65536:
            limit = 4294967295
    else:
        origin = str(ip.IPv4Address(origin))
    if int(ident) > limit:
        raise ValueError("VPN route target or distinguisher is out of range")
    return f"{origin}:{int(ident)}"


def _vnis(value):
    """Numbers and ranges of VXLAN networks, in order."""
    found = []
    for part in value.split(","):
        first, _, last = (text.strip() for text in part.partition("-"))
        if not all(re.fullmatch("[0-9]{1,8}", text) for text in (first, last or first)) or not (
                0 < int(first) <= int(last or first) < 1 << 24):
            raise ValueError("Give VNIs from 1 to 16777215, such as 700,800-810")
        found.append((int(first), int(last or first)))
    found.sort()
    if any(right[0] <= left[1] for left, right in zip(found, found[1:])):
        raise ValueError("Give each VNI once")
    return ",".join(str(first) if first == last else f"{first}-{last}" for first, last in found)


def _network(value):
    if "/" not in value:
        raise ValueError("Expected an IPv4 network in CIDR notation")
    return str(ip.IPv4Network(value))


def _date(value):
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}", value):
        raise ValueError("Expected YYYY-MM-DDTHH:MM:SS for the key lifetime")
    parsed = datetime.fromisoformat(value)
    if parsed.year > 2035:
        raise ValueError("FRR key lifetimes end in 2035")
    if parsed.year < 1993:
        parsed = datetime(1993, 1, 1)  # The calendar of FRR starts here.
    months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
    return f"{parsed:%H:%M:%S} {parsed.day} {months[parsed.month-1]} {parsed.year}"


def rip_lifetimes(row, grace):
    """Derive distinct inclusive send and accept intervals for key rollover."""
    since = datetime.fromisoformat(row["valid-from"]) if "valid-from" in row else None
    until = datetime.fromisoformat(row["valid-till"]) if "valid-till" in row else None
    delta = timedelta(seconds=grace)
    return {"send": (since, until), "accept": (since - delta if since else None, until + delta if until else None)}


def _address(value, ipv6=False):
    if "%" in value:
        raise ValueError("Use a separate interface for a link-local address")
    addr = ip.ip_address(value) if ipv6 else ip.IPv4Address(value.removesuffix("/32"))
    if addr.is_multicast or addr.is_unspecified or addr.is_loopback or int(addr) == 0xffffffff:
        raise ValueError("Expected a unicast address")
    return str(addr)


def _filter(rule):
    """Translate a small explicit grammar. User rule strings never reach vtysh."""
    rule = rule.strip().removesuffix(";").strip()
    if rule in ("accept", "reject"):
        return ("permit" if rule == "accept" else "deny") + " any"
    m = re.fullmatch(
        r"if\s*\(\s*dst\s*(==|in)\s*([0-9A-Fa-f:.]+/[0-9]{1,3})"
        r"(?:\s*&&\s*dst-len\s+in\s+([0-9]{1,3})-([0-9]{1,3}))?\s*\)"
        r"\s*\{\s*(accept|reject)\s*;?\s*\}", rule)
    if not m:
        raise ValueError("Use accept, reject, or if (dst in PREFIX) { accept } with optional && dst-len in MIN-MAX")
    network = ip.ip_network(m[2])
    start, end = network.prefixlen, network.max_prefixlen if m[1] == "in" else network.prefixlen
    if m[3]:
        start, end = int(m[3]), int(m[4])
        if m[1] != "in" or not network.prefixlen <= start <= end <= network.max_prefixlen:
            raise ValueError("Invalid destination prefix length bounds")
    result = ("permit " if m[5] == "accept" else "deny ") + str(network)
    if start > network.prefixlen:
        result += f" ge {start}"
    if end > network.prefixlen and (start == network.prefixlen or end < network.max_prefixlen):
        result += f" le {end}"
    return result


# Settings of an OSPF template that FRR keeps with each interface. A network statement cannot hold them.
OSPF_TUNING = {"priority", "network-type", "dead-interval", "hello-interval", "retransmit-interval", "transmit-delay",
               "use-bfd", "instance-id", "cost", "passive", "auth", "auth-key", "auth-id"}


TE = ("te-max-bps", "te-metric", "te-admin-group")


def sources(row):
    return [source for source in row.get("redistribute", "").split(",") if source]


def afi_list(row):
    """The address families of a BGP session. Without a choice it carries the family of the peer's address."""
    if "afi" in row:
        return row["afi"].split(",")
    found = [] if row.get("vpnv4-only") else ["ipv6" if ":" in row.get("remote-address", "") else "ip"]
    return found + (["vpnv4"] if row.get("vpnv4") else [])


def explicit_peer(row):
    """A BFD row with one host address is a session of its own. Any other row holds settings for sessions that a
    routing protocol asks for."""
    address = row.get("addresses", "")
    return (bool(address) and "," not in address and "/" not in address and not row.get("forbid-bfd")
            and "matched" not in row and "address-list" not in row)


def _names(value, what, limit=32, gone=False):
    """gone: take the number of a list that was removed as well. It stands for nothing."""
    names = [name.strip() for name in str(value).split(",")]
    if not 1 <= len(names) <= limit or len(set(names)) != len(names) or any(
            not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,62}", name) and not (gone and GONE.fullmatch(name)) for name in names):
        raise ValueError(f"Use up to {limit} distinct {what} separated by commas")
    return ",".join(names)


def _networks(value, families=(4, 6)):
    nets = [ip.ip_network(part.strip(), strict=False) for part in str(value).split(",")]
    if not 1 <= len(nets) <= 32 or any(net.version not in families for net in nets):
        raise ValueError("Use up to 32 networks separated by commas")
    return ",".join(map(str, nets))


def lacking(path, row):
    """What a row needs before it can run, or None."""
    fields = [field.lstrip("*#?") for field in SPECS[path].split() if field.startswith("*")]
    if path == ID:
        fields += [] if "select-dynamic-id" in row else ["id"]
    if path in filters.COMMUNITIES:
        fields += [] if "regexp" in row else ["communities"]
    if path == BGP:
        fields += [] if "local-role" in row else ["remote-as"]
    return next((field + " is not set" for field in fields if field not in row), None)


def active(data):
    """The rows that FRR gets. Another row waits for a value, or for a row that it names."""
    return {path: [row for row in rows if "waiting" not in row] for path, rows in data.items()}


def canonical(path, raw):
    if not isinstance(raw, dict) or not re.fullmatch(r"\*[0-9A-F]{1,8}", str(raw.get(".id", ""))):
        raise ValueError("Invalid routing object")
    if path == VPLS:
        return vpls.canonical(raw)
    if "carried" in raw:
        # The networks of the routes that a protocol takes over from the kernel. Kept by the matcher, never by change().
        found = json.loads(raw["carried"])
        if path not in TAKERS or not found or found.keys() - set(CARRIED) or raw["carried"] != json.dumps(
                {key: [str(ip.ip_network(net)) for net in nets] for key, nets in found.items() if nets}, sort_keys=True):
            raise ValueError("Invalid list of networks")
        return {**canonical(path, {key: value for key, value in raw.items() if key != "carried"}), "carried": raw["carried"]}
    if "waiting" not in raw:
        return _agree(path, _canonical(path, raw))
    reason = raw["waiting"]
    if not isinstance(reason, str) or not reason or len(reason) > 256 or not reason.isprintable():
        raise ValueError("Invalid reason to wait")
    row = _canonical(path, {key: value for key, value in raw.items() if key != "waiting"}, True)
    if not lacking(path, row):
        try:
            _agree(path, row)
        except Inconsistent:
            pass
    return {**row, "waiting": reason}


def _canonical(path, raw, incomplete=False):
    if path in ldp.SPECS:
        return ldp.canonical(path, raw, _address, _network, _number, _duration, incomplete)
    if path in isis.SPECS:
        return isis.canonical(path, raw, _names, incomplete)
    spec = SPECS[path].split()
    required = {s.lstrip("*#?") for s in spec if s.startswith("*")} | {".id", "disabled"}
    allowed = {s.lstrip("*#?") for s in spec if not s.startswith("!")} | {".id", "disabled"}
    if path == ID:
        allowed.add("dynamic-id")  # internal election result, never writable through change()
    if "matched" in raw:
        # The interfaces that names, lists and networks stand for. Kept by the matcher, never by change().
        if path not in MATCHED or not isinstance(raw["matched"], str) or raw["matched"] and _names(
                raw["matched"], "interfaces", 512) != raw["matched"]:
            raise ValueError("Invalid interface match")
        allowed.add("matched")
    for kept in HELD.get(path, {}).keys() & raw.keys():
        # The networks an address list stands for, kept the same way.
        if not isinstance(raw[kept], str) or raw[kept] != ",".join(
                str(ip.ip_network(net)) for net in raw[kept].split(",") if net):
            raise ValueError("Invalid list of networks")
        allowed.add(kept)
    if path == OSPF and "measured" in raw:
        # What /mpls/traffic-eng/interface says about the links of the row: bandwidth, metric and class.
        links = json.loads(raw["measured"])
        if (not isinstance(links, dict) or raw["measured"] != json.dumps(links, sort_keys=True) or links and _names(
                ",".join(sorted(links)), "interfaces", 512) != ",".join(sorted(links)) or any(
                    not isinstance(found, list) or [_number(key, value) for key, value in zip(TE, found, strict=True)] != found
                    for found in links.values())):
            raise ValueError("Invalid measures of a link")
        allowed.add("measured")
    if path == FILTER and "listed" in raw:
        # The networks of the address lists that a rule names.
        named = json.loads(raw["listed"])
        if raw["listed"] != json.dumps({str(name): [str(ip.ip_network(net)) for net in nets] for name, nets in named.items()}):
            raise ValueError("Invalid list of networks")
        allowed.add("listed")
    if path == BGP and "link" in raw:
        # The interface to a peer on a connected network, for the BFD settings of that interface.
        if not isinstance(raw["link"], str) or _names(raw["link"], "interfaces", 1) != raw["link"]:
            raise ValueError("Invalid interface of a BGP peer")
        allowed.add("link")
    if path == BGP:
        allowed.add("session-stopped")  # owned by /routing/bgp/session stop and clear
        if "session-stopped" in raw and raw["session-stopped"] is not True:
            raise ValueError("Invalid BGP session stop marker")
    row = {**DEFAULTS.get(path, {}), **raw}
    if row.keys() - allowed or required - row.keys() and not incomplete:
        raise ValueError("Unknown or missing routing field")
    for key, val in row.items():
        value = str(val)
        if key == "priority" and path == multicast.TEMPLATE:
            if not re.fullmatch("[0-9]{1,10}", value) or int(value) > 4294967295:
                raise ValueError("Invalid PIM priority")
            row[key] = int(value)
        elif path == RANGE and key == "cost":
            if not re.fullmatch("[0-9]{1,8}", value) or int(value) > 16777214:
                raise ValueError("Expected an OSPF summary metric from 0 to 16777214")
            row[key] = int(value)
        elif path == SETTINGS and key in ("check-gateway-ping-interval", "check-gateway-ping-timeout"):
            ms = _duration(value)
            minimum, maximum = (100, 600000) if key.endswith("-interval") else (1, 5000)
            if not minimum <= ms <= maximum:
                raise ValueError(f"{key} must be within {minimum}..{maximum}ms")
            row[key] = f"{ms}ms" if ms % 1000 else ms // 1000
        elif key == "hold-time" and value == "infinity":
            row[key] = 0
        elif key in ("poll-interval", "refresh-interval", "retry-interval", "expire-interval",
                     "hello-period", "join-prune-period", "interval", "keepalive-time", "hold-time",
                     "hello-interval", "dead-interval", "transmit-delay", "retransmit-interval",
                     "update-interval", "route-timeout", "route-gc-timeout"):
            ms = _duration(value)
            if ms % 1000:
                raise ValueError("FRR requires whole seconds for " + key)
            row[key] = _number(key, ms // 1000)
        elif key in NUMBERS:
            row[key] = _number(key, val)
        elif key == "templates":
            names = [s.strip() for s in value.split(",")]
            if (len(names) > 16 or len(set(names)) != len(names)
                    or any(not re.fullmatch(filters.NAME, s) for s in names)):
                raise ValueError("Use up to 16 distinct BGP template names separated by commas")
            row[key] = ",".join(names)
        elif key == "tcp-md5-key":
            if not isinstance(val, str) or not re.fullmatch(r"[A-Za-z0-9_+=.@/-]{1,80}", val):
                raise ValueError("Use a 1–80 character TCP MD5 key with letters, digits or _+=.@/-")
        elif key == "local-role":
            if value not in ROLES and value not in ("ibgp", "ibgp-rr", "ebgp"):
                raise ValueError("Select ibgp, ibgp-rr, ebgp, ebgp-provider, ebgp-customer, ebgp-peer, ebgp-rs or ebgp-rs-client")
        elif key == "nexthop-choice":
            if value not in ("default", "force-self", "propagate"):
                raise ValueError("Use default, force-self or propagate")
        elif key == "default-originate":
            if value not in ("never", "always"):
                raise ValueError("Use never or always for BGP default origination")
        elif key in ("disabled", "passive", "no-summaries", "advertise", "accept", "exact-match",
                     "use-bfd", "vpnv4", "vpnv4-only", "mpls-te", "exclude", "igmp", "mld",
                     "split-horizon", "poison-reverse", "ignore-as-path", "as-override", "no-client-to-client-reflection",
                     "ebgp-requires-policy", "forbid-bfd", "connect", "remove-private-as", "output-blackhole"):
            if value.lower() not in ("yes", "no", "true", "false", "1", "0"):
                raise ValueError("Expected yes or no for " + key)
            row[key] = value.lower() in ("yes", "true", "1")
        elif (key in ("name", "instance", "template", "chain", "input-filter", "output-filter", "set",
                      "output-selection-policy", "do-where", "key-chain", "import-filter", "export-select",
                      "export-filter", "in-filter", "out-filter", "out-select", "input-filter-unknown", "allowed-as") or key == "group" and path == filters.RPKI
              or key in filters.TESTS):
            if not isinstance(val, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", value):
                raise ValueError("Invalid routing object name")
        elif key == "route-distinguisher" and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,62}", value):
            pass  # The compiler keeps such a row waiting.
        elif key in ("output-network", "input-accept-nlri", "input-filter-nlri", "prefix-list", "address-list") and path != INSTANCE:
            # The name of an address list of the firewall. FRR never sees it.
            if not isinstance(val, str) or not re.fullmatch(r"[A-Za-z0-9_][\w./:@+-]{0,62}", value, re.ASCII):
                raise ValueError("Invalid name of an address list")
        elif key == "router-id" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,62}", value):
            row[key] = value
        elif path in (multicast.BSR, multicast.RP) and key == "address" and "%" in value:
            address, _, device = value.partition("%")
            row[key] = _address(address, True) + "%" + _names(device, "interface", 1)
        elif path in (multicast.BSR, multicast.RP) and key == "address" and re.match("[A-Za-z_]", value) and ":" not in value:
            row[key] = _names(value, "interface", 1)
        elif (path in (STATIC, filters.RPKI) or path in multicast.SPECS) and key == "address" and ":" in value:
            row[key] = _address(value, True)
        elif key == "dynamic-id":
            row[key] = _address(value)
        elif path == RANGE and key == "prefix" and ":" in value:
            if "%" in value or "/" not in value:
                raise ValueError("Use an IPv6 prefix with its length")
            row[key] = str(ip.IPv6Network(value))
        elif key == "addresses":
            parts = [part.strip() for part in value.split(",")]
            hosts = [_address(part.split("/")[0], True) if "/" not in part or part.endswith(("/32", "/128"))
                     else _networks(part) for part in parts]
            row[key] = ",".join(hosts)
        elif key in ("local-address", "remote-address", "router-id", "address", "lsr-id",
                     "transport-addresses", "id", "cluster-id", "mpls-te-address"):
            row[key] = _address(value, path == BGP)
        elif key == "networks":
            row[key] = _networks(value, (4, 6) if path == OSPF else (4,))
        elif key in ("prefix", "output-network"):
            row[key] = _network(value)
        elif key == "vrf" and path != VPN and value in ("default", "main"):
            row[key] = "default"
        elif key == "interfaces" and path in MATCHED:
            row[key] = _names(value, "interfaces", gone=True)
        elif key in ("interfaces", "interface", "vrf"):
            if (not isinstance(val, str) or value.lower() in ("all", "default", "any")
                    or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}", value)):
                raise ValueError("Specify exactly one Linux interface name")
            if key == "vrf" and value.lower() in ("main", "lo"):
                raise ValueError("Select a non-default routing VRF")
        elif key == "route-distinguisher":
            row[key] = _target(value)
        elif key in ("import-route-targets", "export-route-targets"):
            targets = [_target(token.strip()) for token in value.split(",")]
            if len(targets) > 16 or len(set(targets)) != len(targets):
                raise ValueError("Specify at most 16 distinct route targets")
            row[key] = ",".join(targets)
        elif key == "redistribute":
            allowed_sources = SOURCES - {VPN: {"bgp"}, BGP: {"bgp"}, TEMPLATE: {"bgp"}, ROUTER: {"ospf"}, RIP_INSTANCE: {"rip"}}[path]
            chosen = value.split(",") if value else []
            if len(set(chosen)) != len(chosen) or set(chosen) - allowed_sources:
                raise ValueError("Redistribution takes " + ", ".join(sorted(allowed_sources)) + " here")
            row[key] = ",".join(chosen)
        elif key == "originate-default":
            if value not in ("never", "always") and not (path == ROUTER and value == "if-installed"):
                raise ValueError("Use never or always. OSPF additionally supports if-installed")
        elif key in ("area-id", "mpls-te-area"):
            row[key] = _area(value)
        elif key == "area":
            if re.fullmatch(r"[0-9.]+", value):
                row[key] = _area(value)
            elif not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,62}", value):
                raise ValueError("Invalid OSPF area reference")
        elif key == "type" and path == AREA and value not in ("default", "stub", "nssa"):
            raise ValueError("Supported OSPF area types are default, stub and nssa")
        elif key in ("input-add-path", "output-add-path"):
            chosen = value.split(",")
            if not value or len(set(chosen)) != len(chosen) or set(chosen) - set(PATHS):
                raise ValueError("Several paths are possible for ip, ipv6 and vpnv4")
            row[key] = ",".join(name for name in FAMILIES if name in chosen)
        elif key == "vni":
            row[key] = _vnis(value)
        elif key == "afi" and path in (BGP, TEMPLATE):
            chosen = value.split(",")
            if not value or len(set(chosen)) != len(chosen) or set(chosen) - FAMILIES.keys():
                raise ValueError("BGP carries the address families ip, ipv6, vpnv4 and evpn here")
            row[key] = ",".join(name for name in FAMILIES if name in chosen)
        elif key == "auth" and value not in AUTHENTICATION:
            raise ValueError("Use " + ", ".join(AUTHENTICATION))
        elif key == "nssa-translator" and value not in ("yes", "no", "candidate"):
            raise ValueError("Use yes, no or candidate for the NSSA translator")
        elif key in ("auth-key", "password") and (not isinstance(val, str) or not re.fullmatch(
                r"[!-~]{1,%d}" % (16 if key == "password" else 63), val)):
            raise ValueError("Use a key of printable characters without spaces")
        elif key == "afi" and value not in ("ipv4", "ipv6"):
            raise ValueError("Supported RIP address families are ipv4 and ipv6")
        elif key in ("comment", "rule") and (not isinstance(val, str) or len(val) > (256 if key == "comment" else 2000) or not val.isprintable()):
            raise ValueError("Invalid routing text")
        elif key in ("valid-from", "valid-till"):
            row[key] = _key_date(value)
        elif key == "key" and (not isinstance(val, str) or not re.fullmatch("[A-Za-z0-9_+=.@/-]{1,16}", value)):
            raise ValueError("Use a RIP secret of up to 16 letters, digits or _+=.@/-")
        elif key == "network-type" and value not in NETWORKS:
            raise ValueError("Supported network types are broadcast, nbma, ptp and ptmp")
        elif key == "mode" and value not in ("active", "passive"):
            raise ValueError("Use active or passive RIP mode")
    return row


def _agree(path, row):
    """Check what concerns more than one value of a complete row. Raises Inconsistent for two that do not go together."""
    if path in filters.SPECS:
        filters.canonical(path, row, _target)
    if path in multicast.SPECS:
        multicast.canonical(path, row, _address)
    if path in isis.SPECS:
        isis.agree(path, row)
    if path == ID and not re.match("[A-Za-z_]", row["name"]):
        raise ValueError("Router ID names must start with a letter or underscore")
    if path == ID:
        identity.criteria(row)
    if path == KEY and "valid-till" in row and row.get("valid-from", "") >= row["valid-till"]:
        raise Inconsistent("Set valid-from before valid-till")
    if path == SETTINGS and row["disabled"]:
        raise ValueError("The routing settings cannot be disabled")
    if path == FILTER:
        if "sequence" not in row:
            raise ValueError("Missing filter sequence")
        if not filters.plain(row["rule"], _filter, _target):
            language.check(row["rule"], filters.Names(_target))
    if path == AREA and not re.match("[A-Za-z_]", row["name"]):
        raise ValueError("Area names must start with a letter or underscore")
    if path == RIP and "networks" in row and "interfaces" in row:
        raise Inconsistent("Specify a network or an interface")
    if path == OSPF and "dead-interval" in row and row["dead-interval"] <= row.get("hello-interval", 10):
        raise Inconsistent("Dead interval must exceed hello interval")
    if path == RIP and row.get("poison-reverse") and not row.get("split-horizon", True):
        raise Inconsistent("Poison reverse requires split horizon")
    if path == RIP and "cost" in row:
        if row["cost"] > 16:
            raise ValueError("The cost of RIP is a number from 1 to 16")
        if "networks" in row:
            raise Inconsistent("RIP cost requires an interface")
    if path == ROUTER and "mpls-te-address" in row and not row.get("mpls-te"):
        raise Inconsistent("Enable MPLS TE on the OSPFv2 instance before assigning a TE address")
    if path == BGP and "template" in row and "templates" in row:
        raise Inconsistent("Choose template or templates")
    if path == BGP and not {"remote-as", "local-role"} & row.keys():
        raise Inconsistent("Set the AS of the peer, or the role towards it")
    if path in (TEMPLATE, BGP) and row.get("hold-time") in (1, 2):
        raise ValueError("BGP hold-time must be infinity or at least three seconds")
    if path == RIP_INSTANCE and row["update-interval"] >= row["route-timeout"]:
        raise Inconsistent("The update interval must be shorter than the route timeout")
    if path == BFD and explicit_peer(row):
        if ip.ip_address(row["addresses"]).is_link_local and "interfaces" not in row:
            raise Inconsistent("A link-local BFD peer requires an interface")
        if "," in row.get("interfaces", ""):
            raise Inconsistent("A single BFD peer is reached through one interface")
    if path == BGP and row.get("vpnv4-only") and not row.get("vpnv4"):
        raise Inconsistent("vpnv4-only requires vpnv4")
    if path == BGP and "afi" in row and (row.get("vpnv4") or row.get("vpnv4-only")):
        raise ValueError("Choose the address families with afi alone")
    if path == BGP and ":" in row["remote-address"] and ip.ip_address(row["remote-address"]).is_link_local != ("interface" in row):
        raise Inconsistent("A link-local BGP peer, and only that, requires an interface")
    return row


@dataclass(frozen=True)
class Command:
    daemon: str
    context: tuple
    text: str
    # Commands with no known narrowly scoped inverse require an offline edit.
    inverse: str = ""
    subject: str = ""


def render(commands):
    """Share nested FRR contexts, closing each one before entering a sibling."""
    result, stack = [], []
    for cmd in [*commands, Command("", (), "")]:
        common = 0
        for a, b in zip(stack, cmd.context):
            if a != b:
                break
            common += 1
        while len(stack) > common:
            name = stack.pop()
            leave = ("exit-address-family" if name.startswith("address-family ") else
                     "exit-link-params" if name == "link-params" else
                     "exit-vrf" if name.startswith("vrf ") else "exit-vni" if name.startswith("vni ") else "exit")
            result.append(" " * len(stack) + leave)
        for name in cmd.context[common:]:
            result.append(" " * len(stack) + name)
            stack.append(name)
        if cmd.text:
            result.append(" " * len(stack) + cmd.text)
    return result


class Plan:
    def __init__(self, data, *, legacy_protocols=False, legacy_cache=False, legacy_external=False, legacy_labels=False,
                 legacy_links=False, legacy_wires=False):
        self.legacy_protocols = legacy_protocols
        self.legacy_cache = legacy_cache or legacy_protocols
        # Up to 0.4 external OSPF routes went out with the metric of FRR, and all daemons had one map for a chain.
        self.legacy_external = legacy_external or self.legacy_cache
        # A filter of LDP refused what none of its rules matched.
        self.legacy_labels = legacy_labels or self.legacy_external
        # OSPFv2 and RIP were told the settings of BFD and not to use it, and IS-IS had the wide metrics only.
        self.legacy_links = legacy_links or self.legacy_labels
        # A wire of LDP told the other end nothing about its state.
        self.legacy_wires = legacy_wires or self.legacy_links
        self.saved = data
        self.commands = []
        self.index = {}
        self.bgp_effective = {}
        self.templates = {}
        self.daemon = {}
        self.seen = defaultdict(set)
        for path, items in data.items():
            if path not in SPECS or not isinstance(items, list) or len(items) > 512:
                raise ValueError("Invalid routing table or entry limit reached")
            self.index[path] = {}
            for row in items:
                if canonical(path, row) != row:
                    raise ValueError("Noncanonical routing entry")
                self.unique(path, ".id", row[".id"])
                if "waiting" in row:
                    continue
                if "name" in row and path not in filters.COMMUNITIES:
                    self.unique(path, "name", row["name"])
                    self.index[path][row["name"]] = row
        self.rows = data = active(data)
        # A chain that lacks a rule would let routes pass that the rule is there to stop.
        broken = {row["chain"] for row in self.saved.get(FILTER, []) if "waiting" in row and "rule" in row}
        data[FILTER] = [row for row in data.get(FILTER, []) if row["chain"] not in broken]
        if len(data.get(SETTINGS, [])) > 1:
            raise ValueError("There can be only one routing settings record")
        for row in data.get(SETTINGS, []):
            self.daemon[SETTINGS, row[".id"]] = "zebra"
        for row in data.get(ID, []):
            self.daemon[ID, row[".id"]] = "zebra"
            if not row["disabled"] and not (row.get("id") or row.get("dynamic-id")):
                raise ValueError("An enabled router ID must have an elected address or a static ID")
            if row["name"] == "main" and not row["disabled"]:
                self.add("zebra", (), "ip router-id " + (row.get("id") or row["dynamic-id"]))
        for path in (INSTANCE, ROUTER):
            for row in data[path]:
                self.router_id(row)
        self.bgp()
        self.vpn()
        self.ospf()
        self.rip()
        self.bfd()
        ldp.compile_service(self)
        multicast.compile_service(self)
        isis.compile_service(self)
        vpls.compile_service(self, data.get(VPLS, []), data[LDP], data[LDP_INTERFACE])

    def router_id(self, row):
        """The chosen address, or None to leave the choice to FRR as the built-in ID "main" does."""
        key = row.get("router-id", "main")
        if not re.match("[A-Za-z_]", key):
            return key
        if key == "main" and key not in self.index[ID]:
            return None
        target = self.ref(ID, key, row)
        return target.get("id") or target.get("dynamic-id")

    def unique(self, path, key, value):
        seen = self.seen[path, key]
        if value in seen:
            raise ValueError("Duplicate " + key + " in " + path)
        seen.add(value)

    def ref(self, path, name, row):
        target = self.index[path].get(name)
        if not target or (not row["disabled"] and target["disabled"]):
            raise ValueError("Missing or disabled reference in " + path + ": " + name)
        return target

    def add(self, daemon, ctx, text, inverse="", subject=""):
        self.commands.append(Command(daemon, tuple(ctx), text, inverse, subject))

    def instance_scope(self, row, vrf=None):
        """The block of a BGP instance. Its number is unique to the routing instance it runs in."""
        vrf = row.get("vrf", "default") if vrf is None else vrf
        return (f"router bgp {row['as']}" + ("" if vrf == "default" else " vrf " + vrf),)

    def bgp(self):
        for path in (BGP, INSTANCE, TEMPLATE, FILTER):
            for row in self.rows[path]:
                self.daemon[path, row[".id"]] = "bgpd"
        self.chains = chains = filters.Chains(self, FILTER, _filter, _target)
        for row in self.rows[INSTANCE]:
            self.unique(INSTANCE, "VRF", row.get("vrf", "default"))
        default = next((row for row in self.rows[INSTANCE] if row.get("vrf", "default") == "default"), None)
        local = {row.get("vrf", "default"): row["as"] for row in self.rows[INSTANCE]}
        for row in self.rows[INSTANCE]:
            if row["disabled"]:
                continue
            ctx = self.instance_scope(row)
            if self.router_id(row):
                self.add("bgpd", ctx, "bgp router-id " + self.router_id(row))
            if row.get("ebgp-requires-policy") is False:
                self.add("bgpd", ctx, "no bgp ebgp-requires-policy")
            if "cluster-id" in row:
                self.add("bgpd", ctx, "bgp cluster-id " + row["cluster-id"])
            if row.get("ignore-as-path"):
                self.add("bgpd", ctx, "bgp bestpath as-path ignore")
            if "multipath" in row:
                family = (*ctx, "address-family ipv4 unicast")
                for kind in ("", "ibgp "):
                    self.add("bgpd", family, f"maximum-paths {kind}{row['multipath']}")
            if "output-network" in row:
                self.add("bgpd", (*ctx, "address-family ipv4 unicast"), "network " + row["output-network"])
        self.evpn()
        active = []
        for path in (TEMPLATE, BGP):
            for row in self.rows[path]:
                base = self.inherited(row)
                families = afi_list({**base, **row})
                combined = chains.resolve({**base, **row}, families)
                hold = combined.get("hold-time")
                keep = combined.get("keepalive-time")
                if hold is not None and keep is None:
                    keep = hold // 3
                if keep is not None and hold is None and "keepalive-time" in combined and "hold-time" not in combined:
                    hold = 180
                if keep is not None and (hold, keep) != (0, 0) and not 0 < keep < hold:
                    raise ValueError("Use keepalive below hold-time, or hold-time=infinity with zero keepalive")
                if path == TEMPLATE:
                    continue
                instance = self.ref(INSTANCE, row["instance"], row) if "instance" in row else default
                vrf = (instance or {}).get("vrf", "default")
                self.unique(BGP, "remote-address", (vrf, row["remote-address"]))
                asn = combined.get("as") or (instance or {}).get("as")
                if not asn or vrf in local and asn != local[vrf] or base.get("as", asn) != asn:
                    raise ValueError("Supply a consistent local AS for the BGP instance")
                local[vrf] = asn
                role = row.get("local-role") or ("ibgp" if asn == row["remote-as"] else "ebgp")
                internal = role.startswith("ibgp")
                if internal != (asn == row["remote-as"] if "remote-as" in row else internal):
                    raise ValueError("The BGP role must match the local and remote AS relationship")
                if internal and any(combined.get(k) for k in ("as-override", "remove-private-as", "allow-as-in")):
                    raise ValueError("AS override, private AS removal and allow-as-in require eBGP")
                if combined.get("default-originate") == "always" and not {"ip", "ipv6"} & set(families):
                    raise ValueError("Default origination requires a unicast address family")
                if row["disabled"]:
                    continue
                if instance and instance["disabled"]:
                    raise ValueError("Enable the BGP instance before its connections")
                self.bgp_effective[vrf, row["remote-address"]] = {
                    **{k: v for k, v in {**base, **row}.items() if k in (
                        "name", "input-filter", "output-filter", "output-selection-policy", "use-bfd",
                        "default-originate", "multihop", "remote-as", "session-stopped", "interface", "output-network",
                        "cluster-id", "default-prepend", "no-client-to-client-reflection")},
                    "as": asn, "local-role": role, "instance": (instance or {}).get("name", "default"),
                }
                ctx = self.instance_scope({"as": asn}, vrf)
                active.append((ctx, row, combined, families, role, asn, hold, keep, self.other_end(row, asn, internal), vrf))
        self.shared_options(active)
        for ctx, row, combined, families, role, asn, hold, keep, other, vrf in active:
            peer, internal = "neighbor " + row["remote-address"], role.startswith("ibgp")
            self.add("bgpd", ctx, peer + f" remote-as {other}")
            if "interface" in row:
                self.add("bgpd", ctx, peer + " interface " + row["interface"])
            if row.get("session-stopped") or "allowed-as" in row and not any(
                    lo <= other <= hi for lo, hi in chains.numbers(row["allowed-as"])):
                self.add("bgpd", ctx, peer + " shutdown")
            if "local-address" in row:
                self.add("bgpd", ctx, peer + " update-source " + row["local-address"])
            if keep is not None:
                self.add("bgpd", ctx, peer + f" timers {keep} {hold}")
            if "remote-port" in row:
                self.add("bgpd", ctx, peer + f" port {row['remote-port']}")
            if not row.get("connect", True):
                self.add("bgpd", ctx, peer + " passive")
            if "tcp-md5-key" in row:
                self.add("bgpd", ctx, peer + " password " + row["tcp-md5-key"])
            if role in ROLES:
                self.add("bgpd", ctx, peer + " local-role " + ROLES[role])
            if "multihop" in combined:
                # An internal session always spans several hops.
                if not internal:
                    self.add("bgpd", ctx, peer + f" ebgp-multihop {combined['multihop']}")
                elif combined["multihop"] != 255:
                    raise ValueError("FRR sends to an internal peer with the full TTL")
            if "remote-ttl" in row:
                if "multihop" in combined:
                    raise ValueError("Choose a minimum received TTL or multihop, not both")
                self.add("bgpd", ctx, peer + f" ttl-security hops {256 - row['remote-ttl']}")
            if combined.get("use-bfd"):
                self.bfd_option("bgpd", ctx, peer + " bfd", row["remote-address"], row.get("interface", row.get("link")), vrf)
            if "input-filter-unknown" in combined:
                if internal:
                    raise ValueError("FRR looks at the attributes of updates from external peers only")
                codes = [str(code) for lo, hi in chains.numbers(combined["input-filter-unknown"])
                         for code in range(max(lo, 1), min(hi, 255) + 1) if code not in KNOWN]
                if codes:
                    self.add("bgpd", ctx, peer + " path-attribute treat-as-withdraw " + " ".join(codes))
            if "ip" not in families:
                self.add("bgpd", (*ctx, "address-family ipv4 unicast"), "no " + peer + " activate")
            if "evpn" in families:
                if any(key in combined for key in ("input-filter", "output-filter", "as-override", "remove-private-as")):
                    raise ValueError("Filters, as-override and remove-private-as do not work with afi=evpn. Use a connection of its own")
                self.add("bgpd", (*ctx, FAMILIES["evpn"]), peer + " activate")
                if ctx in self.extended:
                    self.add("bgpd", (*ctx, FAMILIES["evpn"]), peer + " route-map OREVPN out")
            for name in ("vpnv4", "ipv6"):
                if name in families:
                    family = (*ctx, FAMILIES[name])
                    self.add("bgpd", family, peer + " activate")
                    if name == "vpnv4":
                        self.add("bgpd", family, peer + " send-community both")
            for name in FAMILIES:
                if name not in families:
                    continue
                family = (*ctx, FAMILIES[name])
                if role == "ibgp-rr":
                    self.add("bgpd", family, peer + " route-reflector-client")
                choice = combined.get("nexthop-choice")
                if choice == "force-self":
                    self.add("bgpd", family, peer + " next-hop-self force")
                elif choice == "propagate":
                    self.add("bgpd", family, peer + " attribute-unchanged next-hop")
                if combined.get("remove-private-as"):
                    self.add("bgpd", family, peer + " remove-private-AS")
                if combined.get("as-override"):
                    self.add("bgpd", family, peer + " as-override")
                if combined.get("allow-as-in"):
                    self.add("bgpd", family, peer + f" allowas-in {combined['allow-as-in']}")
                if name in combined.get("output-add-path", "").split(","):
                    self.add("bgpd", family, peer + " addpath-tx-all-paths")
                if name in PATHS and "input-add-path" in combined and name not in combined["input-add-path"].split(","):
                    # FRR takes several paths from a peer unless it is told not to.
                    self.add("bgpd", family, peer + " disable-addpath-rx")
                limit = combined.get({"ip": "input-limit-ipv4", "ipv6": "input-limit-ipv6"}.get(name))
                if limit:
                    self.add("bgpd", family, peer + f" maximum-prefix {limit}")
            for name in ("ip", "ipv6"):
                if name not in families:
                    continue
                family = (*ctx, FAMILIES[name])
                if combined.get("default-originate") == "always":
                    self.add("bgpd", family, peer + " default-originate")
                for direction, suffix in (("input", "in"), ("output", "out")):
                    policy = combined.get(direction + "-filter")
                    if suffix == "out":
                        hidden = self.redistributed[ctx] - set(sources(combined))
                        withheld = [net for net in self.announced[ctx] if net not in row.get("announced", "").split(",")
                                    and (":" in net) == (name == "ipv6")]
                        policy = chains.outbound(row[".id"][1:], policy, asn, combined.get("default-prepend", 0),
                                                 hidden, withheld, name, self.carried[ctx])
                    else:
                        policy = chains.inbound(row, policy, combined, name)
                    if policy:
                        self.add("bgpd", family, peer + " " + chains.attachment(policy, name) + " " + suffix)
            if "vpnv4" in families and not self.legacy_external:
                for direction, suffix in (("input", "in"), ("output", "out")):
                    if combined.get(direction + "-filter"):
                        self.add("bgpd", (*ctx, FAMILIES["vpnv4"]), peer + " " + chains.attachment(
                            combined[direction + "-filter"], "ip") + " " + suffix)

    def other_end(self, row, asn, internal):
        """The AS of a peer, or which kind of AS it has to be. FRR takes the number from the peer then."""
        if "remote-as" in row:
            return row["remote-as"]
        if "allowed-as" not in row:
            return "internal" if internal else "external"
        if internal:
            return asn
        ranges = self.chains.numbers(row["allowed-as"])
        if len(ranges) != 1 or ranges[0][0] != ranges[0][1]:
            raise ValueError("FRR compares the AS of a peer with one number. Set remote-as too, or allow one AS")
        return ranges[0][0]

    def evpn(self):
        """The VXLAN networks that this router announces. FRR would announce every one it has, so a map holds the others back."""
        self.extended, listed = set(), {}
        for row in self.rows.get(EVPN, []):
            self.daemon[EVPN, row[".id"]] = "bgpd"
            instance = self.ref(INSTANCE, row["instance"], row)
            if "vrf" in row or instance.get("vrf", "default") != "default":
                raise ValueError("FRR announces the VXLAN interfaces of the main VRF only")
            if "route-distinguisher" in row and not re.match("[0-9]", row["route-distinguisher"]):
                raise ValueError("The route distinguisher is a word. FRR needs AS:number or IPv4:number")
            if "route-distinguisher" in row and not row["vni"].isdecimal():
                raise ValueError("Several VNIs under one route distinguisher replace each other's routes. Leave rd out, or give one VNI")
            if row["disabled"]:
                continue
            family = (*self.instance_scope(instance), FAMILIES["evpn"])
            if not self.extended:
                self.add("bgpd", family, "advertise-all-vni")
            self.extended.add(family[:-1])
            for part in row["vni"].split(","):
                first, _, last = part.partition("-")
                for vni in range(int(first), int(last or first) + 1):
                    if vni in listed or len(listed) >= 512:
                        raise ValueError(f"VNI {vni} is in another entry" if vni in listed else "FRR takes up to 512 VNIs here")
                    listed[vni] = row
                    if "route-distinguisher" in row:
                        self.add("bgpd", (*family, f"vni {vni}"), "rd " + row["route-distinguisher"])
                    for way in ("import", "export"):
                        for target in filter(None, row.get(way + "-route-targets", "").split(",")):
                            self.add("bgpd", (*family, f"vni {vni}"), f"route-target {way} {target}")
        for place, vni in enumerate(sorted(listed), 1):
            self.add("bgpd", (f"route-map OREVPN permit {place}",), f"match evpn vni {vni}")
        if listed:
            self.add("bgpd", ("route-map OREVPN deny 1000",), "match peer local")
            self.add("bgpd", ("route-map OREVPN permit 1001",), "")

    def shared_options(self, active):
        """Settings that a connection carries and FRR keeps once for the whole instance."""
        self.redistributed, self.announced, dropped = defaultdict(set), defaultdict(list), set()
        self.carried, taken = defaultdict(dict), {}
        for ctx, row, combined, families, *_, vrf in active:
            for net in filter(None, row.get("announced", "").split(",")):
                name = "ipv6" if ":" in net else "ip"
                if name in families and combined.get("output-blackhole") and (vrf, net) not in dropped:
                    # Any other route to the network is better than this one.
                    dropped.add((vrf, net))
                    self.add("zebra", () if vrf == "default" else ("vrf " + vrf,), f"{name} route {net} blackhole 254")
                if name in families and net not in self.announced[ctx]:
                    self.announced[ctx].append(net)
                    self.add("bgpd", (*ctx, FAMILIES[name]), "network " + net)
            self.carried[ctx].update(json.loads(row.get("carried", "{}")))
            taken.update(dict.fromkeys(((ctx, name) for name in ("ip", "ipv6") if name in families)))
            for source in sources(combined):
                self.redistributed[ctx].add(source)
                if source in CARRIED[1:]:
                    continue
                for name, words in (("ip", source), ("ipv6", {"rip": "ripng", "ospf": "ospf6"}.get(source, source))):
                    if name in families:
                        line = Command("bgpd", (*ctx, FAMILIES[name]), "redistribute " + words)
                        if line not in self.commands:
                            self.commands.append(line)
        for ctx, name in taken:
            chain = self.chains.carried(self.carried[ctx], 6 if name == "ipv6" else 4)
            if chain:
                self.add("bgpd", (*ctx, FAMILIES[name]), "redistribute kernel route-map " + chain)
        for key, text, concerned in (
                ("no-client-to-client-reflection", "no bgp client-to-client reflection", lambda role: role == "ibgp-rr"),
                ("ignore-as-path", "bgp bestpath as-path ignore", lambda role: True)):
            values = defaultdict(set)
            for ctx, row, combined, families, role, *_ in active:
                if concerned(role):
                    values[ctx].add(bool(combined.get(key)))
            self.agreed(key, values, text)
        clusters = defaultdict(set)
        for ctx, row, combined, *_ in active:
            if "cluster-id" in combined:
                clusters[ctx].add(combined["cluster-id"])
        for ctx, found in clusters.items():
            self.agreed("cluster-id", {ctx: found}, "bgp cluster-id " + next(iter(found)))

    def agreed(self, key, values, text):
        for ctx, found in values.items():
            line = Command("bgpd", ctx, text)
            others = [cmd for cmd in self.commands if key == "cluster-id" and cmd.context == ctx and cmd != line
                      and cmd.text.startswith("bgp cluster-id ")]
            if len(found) > 1 or others:
                raise ValueError("Set " + key + " to the same value on every connection of the instance")
            if found != {False} and line not in self.commands:
                self.commands.append(line)

    def inherited(self, row, trail=()):
        """What the templates of a connection or template set. Later templates override earlier ones."""
        base = {}
        names = row.get("templates") or row.get("template")
        for name in names.split(",") if names else ():
            if name == "default" and name not in self.index[TEMPLATE]:
                continue
            record = self.ref(TEMPLATE, name, row)
            if name in trail or len(trail) >= 32:
                raise ValueError("Circular or overly deep BGP template dependency")
            if name not in self.templates:
                values = {**self.inherited(record, (*trail, name)), **record}
                self.templates[name] = {k: v for k, v in values.items()
                                        if k not in (".id", "name", "disabled", "templates", "comment")}
            if "as" in base and base["as"] != self.templates[name].get("as", base["as"]):
                raise ValueError("Inherited BGP templates disagree on local AS")
            base.update(self.templates[name])
        if "as" in base and base["as"] != row.get("as", base["as"]):
            raise ValueError("A template cannot override the BGP instance AS")
        return base

    def bfd_option(self, daemon, ctx, text, address, interface, vrf="default"):
        """Ask for BFD on a session with the settings of the first BFD configuration that fits it."""
        for row in self.rows[BFD]:
            if row["disabled"] or explicit_peer(row) or row.get("vrf", "default") != vrf:
                continue
            nets = [net for key in ("addresses", "nets") for net in row.get(key, "").split(",") if net]
            if (nets or "address-list" in row) and not (address and any(ip.ip_address(address) in ip.ip_network(net, strict=False) for net in nets
                                             if ip.ip_network(net, strict=False).version == ip.ip_address(address).version)):
                continue
            devices = self.devices(row) if "interfaces" in row or "matched" in row else None
            if devices is not None and interface not in devices:
                continue
            if row.get("forbid-bfd"):
                return
            if daemon in ("ospfd", "ripd") and not self.legacy_links:
                self.add(daemon, ctx, text)  # They look at a profile only after this.
            self.add(daemon, ctx, f"{text} profile ORB_{row['.id'][1:]}")
            return
        self.add(daemon, ctx, text)

    @staticmethod
    def devices(row):
        """The Linux interfaces of a row that names interfaces, interface lists or networks."""
        found = row["matched"] if "matched" in row else row.get("interfaces", "")
        return found.split(",") if found else []

    def vpn(self):
        for row in self.rows.get(VPN, []):
            instance = self.ref(INSTANCE, row["instance"], row)
            self.daemon[VPN, row[".id"]] = "bgpd"
            if row["vrf"] == "main":
                raise ValueError("The main VRF cannot be exported to a VPN")
            if not re.fullmatch(r"[0-9.]+:[0-9]+", row["route-distinguisher"]):
                raise ValueError("The route distinguisher is a word. FRR needs AS:number or IPv4:number")
            self.unique(VPN, "VRF", row["vrf"])
            self.unique(VPN, "route distinguisher", row["route-distinguisher"])
            binding = {target: row[source] for source, target in (("import-filter", "input-filter"),
                       ("export-filter", "output-filter"), ("export-select", "output-selection-policy")) if source in row}
            resolved = self.chains.resolve({"disabled": row["disabled"], **binding})
            if row["disabled"]:
                continue
            own = next((other for other in self.rows[INSTANCE] if other.get("vrf") == row["vrf"] and not other["disabled"]), None)
            ctx = self.instance_scope(own or {"as": instance["as"]}, row["vrf"])
            if not own and self.router_id(instance):
                self.add("bgpd", ctx, "bgp router-id " + self.router_id(instance))
            family = (*ctx, "address-family ipv4 unicast")
            self.add("bgpd", family, "rd vpn export " + row["route-distinguisher"])
            self.add("bgpd", family, "label vpn export auto")
            for field, direction in (("input-filter", "import"), ("output-filter", "export")):
                if field in resolved:
                    name = self.chains.vpn_map(resolved[field])
                    self.add("bgpd", family, f"route-map vpn {direction} {name}")
            for direction in ("import", "export"):
                # Without a route target there is nothing to import by, and nothing to export under.
                if row.get(direction + "-route-targets"):
                    self.add("bgpd", family, f"rt vpn {direction} " + row[direction + "-route-targets"].replace(",", " "))
            for source in sources(row):
                if source not in CARRIED[1:]:
                    self.add("bgpd", family, "redistribute " + source)
            chain = self.chains.carried(json.loads(row.get("carried", "{}")), 4)
            if chain:
                self.add("bgpd", family, "redistribute kernel route-map " + chain)
            for direction in ("import", "export"):
                if row.get(direction + "-route-targets"):
                    self.add("bgpd", family, direction + " vpn")

    def ospf(self):
        def scope(proto, instance):
            vrf = instance.get("vrf", "default")
            return ("router " + proto + ("" if vrf == "default" else " vrf " + vrf),)

        for row in self.rows[ROUTER]:
            version = row["version"]
            if row.get("mpls-te") and version != 2:
                raise ValueError("MPLS traffic engineering requires OSPFv2")
            self.unique(ROUTER, "version", (version, row.get("vrf", "default")))
            proto = "ospf" if version == 2 else "ospf6"
            self.daemon[ROUTER, row[".id"]] = proto + "d"
            family = 6 if version == 3 else 4
            for key in ("in-filter", "out-filter"):
                if key in row:
                    self.chains.route_map(row[key], True, family)
            if "out-select" in row:
                self.chains.selected(row["out-select"], True)
            if "mpls-te-area" in row and version != 2:
                raise ValueError("MPLS traffic engineering requires OSPFv2")
            if not row["disabled"]:
                ctx, tag = scope(proto, row), row.get("domain-tag")
                router_id = self.router_id(row)
                self.add(proto + "d", ctx, proto + " router-id " + router_id if router_id else "")
                self.origination(row, proto, ctx, lambda source: self.chains.outgoing(
                    row[".id"][1:], row.get("out-select"), row.get("out-filter"), family, proto + "d", source, tag))
                if row.get("mpls-te") or "mpls-te-area" in row:
                    address = row.get("mpls-te-address") or router_id
                    if not address:
                        raise ValueError("Set a router ID or an MPLS TE address")
                    for text in ("capability opaque", "mpls-te on", "mpls-te router-address " + address):
                        self.add("ospfd", ctx, text)
                if "in-filter" in row or tag:
                    # Zebra applies it on the way into the routing table, where the original applies it too.
                    zone = () if row.get("vrf", "default") == "default" else ("vrf " + row["vrf"],)
                    name = self.chains.incoming(row[".id"][1:], row.get("in-filter"), family, proto, tag)
                    self.add("zebra", zone, f"{'ip' if version == 2 else 'ipv6'} protocol {proto} route-map {name}")
        for row in self.rows[AREA]:
            instance = self.ref(ROUTER, row["instance"], row)
            version, area = instance["version"], row["area-id"]
            self.daemon[AREA, row[".id"]] = "ospfd" if version == 2 else "ospf6d"
            self.unique(AREA, "area-id", (row["instance"], area))
            if row["type"] == "default":
                if row["no-summaries"]:
                    raise ValueError("No-summaries requires a stub or NSSA area")
                if "default-cost" in row:
                    raise ValueError("A default cost requires a stub or NSSA area")
            elif area == "0.0.0.0":
                raise ValueError("Use default area type for area zero")
            if "nssa-translator" in row and row["type"] == "nssa" and version != 2:
                raise ValueError("The translator role requires OSPFv2")
            if row["type"] != "default" and not row["disabled"]:
                proto = "ospf6" if version == 3 else "ospf"
                role = {"yes": " translate-always", "no": " translate-never",
                        "candidate": " translate-candidate"}.get(row.get("nssa-translator"), "") if row["type"] == "nssa" else ""
                self.add(proto + "d", scope(proto, instance), f"area {area} {row['type']}" + role +
                         (" no-summary" if row["no-summaries"] else ""))
                if "default-cost" in row:
                    if version == 3:
                        raise ValueError("FRR sets the default cost of an area for OSPFv2 only")
                    self.add("ospfd", scope(proto, instance), f"area {area} default-cost {row['default-cost']}")
        for row in self.rows[RANGE]:
            area = self.ref(AREA, row["area"], row)
            instance = self.index[ROUTER][area["instance"]]
            v3 = instance["version"] == 3
            proto = "ospf6" if v3 else "ospf"
            if v3 != (ip.ip_network(row["prefix"]).version == 6):
                raise ValueError("Match the summary prefix family to the selected OSPF instance")
            if not row["advertise"] and "cost" in row:
                raise ValueError("A suppressed range cannot have a summary cost")
            self.daemon[RANGE, row[".id"]] = proto + "d"
            self.unique(RANGE, "area range", (row["area"], row["prefix"]))
            if not row["disabled"]:
                suffix = f" cost {row['cost']}" if "cost" in row else ""
                self.add(proto + "d", scope(proto, instance), f"area {area['area-id']} range {row['prefix']}" +
                         (suffix if row["advertise"] else " not-advertise"))
        kinds, nbma = defaultdict(set), defaultdict(set)
        v3_interfaces = {}
        for row in self.rows[OSPF]:
            area = row["area"]
            if re.match("[A-Za-z_]", area):
                entry = self.ref(AREA, area, row)
                area, instance = entry["area-id"], self.index[ROUTER][entry["instance"]]
            else:
                instance = next((r for r in self.rows[ROUTER] if r["version"] == 2), {})
                if not row["disabled"] and any(r["area-id"] == area and r["instance"] == instance.get("name")
                                               and r["disabled"] for r in self.rows[AREA]):
                    raise ValueError("An enabled template cannot use a disabled OSPFv2 area")
            version = instance.get("version", 2)
            daemon = "ospfd" if version == 2 else "ospf6d"
            self.daemon[OSPF, row[".id"]] = daemon
            te = any(k.startswith("te-") for k in row)
            if te:
                if version != 2 or "interfaces" not in row or row.get("passive"):
                    raise ValueError("Traffic engineering requires a non-passive OSPFv2 interface")
                if not row["disabled"] and not instance.get("mpls-te") and "mpls-te-area" not in instance:
                    raise ValueError("Enable mpls-te on the OSPFv2 instance first")
                if instance.get("mpls-te-area", area) != area:
                    raise ValueError("The instance has its traffic engineering in the area " + instance["mpls-te-area"])
                if (("te-max-bps" in row) != ("te-reservable-bps" in row)
                        or row.get("te-reservable-bps", 0) > row.get("te-max-bps", 0)):
                    raise ValueError("Set both TE rates, with reservable no higher than maximum")
            if version == 3:
                if row.get("network-type") == "nbma" or row.get("transmit-delay", 1) > 3600:
                    raise ValueError("OSPFv3 supports broadcast, ptp or ptmp and transmit delay up to 3600s")
            elif row.get("instance-id"):
                raise ValueError("The per-link instance ID requires OSPFv3")
            elif "prefix-list" in row:
                raise ValueError("A list of the prefixes to announce requires OSPFv3")
            if row["disabled"]:
                continue
            if instance.get("disabled"):
                raise ValueError("Enable the OSPF instance before adding interfaces")
            router = scope("ospf" if version == 2 else "ospf6", instance)
            if "prefix-list" in row:
                for place, net in enumerate(self.announced_prefixes(row), 1):
                    self.add(daemon, (), f"ipv6 prefix-list {self.prefix_name(row)} seq {place} " + (
                        f"permit {net}" + ("" if net.endswith("/128") else " le 128") if net else "deny any"))
            if "matched" not in row and "networks" in row:
                if "," in row["networks"] or "interfaces" in row or OSPF_TUNING & row.keys():
                    raise ValueError("The interfaces of this OSPF template are not known yet")
                self.unique(OSPF, "interface or network", (version, row["networks"]))
                kinds[router].add("networks")
                self.add(daemon, router, f"network {row['networks']} area {area}")
            elif version == 2:
                kinds[router].add("interfaces")
            if len(kinds[router]) > 1:
                raise ValueError("FRR requires a single OSPFv2 selection method, interfaces or networks")
            if version == 3 and "matched" not in row and "interfaces" not in row:
                raise ValueError("OSPFv3 requires an interface")
            loops = "lo", instance.get("vrf", "lo")  # The interface of a VRF is one for FRR, too.
            for interface in self.devices(row):
                self.unique(OSPF, "interface or network", (version, interface))
                if version == 3:
                    v3_interfaces[interface] = row
                measures = json.loads(row.get("measured", "{}")).get(interface)
                settings = row
                if version == 2 and interface in loops:
                    # ospfd announces the addresses of a loopback interface and takes no network type for it.
                    settings = {key: value for key, value in row.items() if key != "network-type"}
                self.ospf_interface(settings, daemon, version, router, interface, area, row if te else measures and {
                    **dict(zip(TE, measures)), "te-reservable-bps": measures[0]})
                if settings.get("network-type") == "nbma" and not row.get("passive"):
                    nbma[area].add(interface)
        self.ospf_neighbors(nbma, v3_interfaces, scope)

    @staticmethod
    def announced_prefixes(row):
        return [net for net in row.get("prefixes", "").split(",") if ":" in net] or [""]

    def prefix_name(self, row):
        """ospf6d looks at a list when an interface gets it, and not when the list changes. So other contents have another name."""
        return f"ORO_{row['.id'][1:]}_" + sha256(",".join(self.announced_prefixes(row)).encode()).hexdigest()[:8]

    def ospf_interface(self, row, daemon, version, router, interface, area, te):
        """One interface of a template."""
        ctx = ("interface " + interface,)
        proto = "ip ospf" if version == 2 else "ipv6 ospf6"
        if version == 3 and self.legacy_protocols:
            self.add(daemon, ("router ospf6",), f"interface {interface} area {area}")
        else:
            self.add(daemon, ctx, proto + " area " + area)
        if "network-type" in row:
            self.add(daemon, ctx, proto + " network " + NETWORKS[row["network-type"]])
        for option in ("priority", "hello-interval", "dead-interval", "transmit-delay", "retransmit-interval", "instance-id"):
            if option in row and (version == 3 or option != "instance-id"):
                self.add(daemon, ctx, f"{proto} {option} {row[option]}")
        if row.get("use-bfd") and not row.get("passive"):
            self.bfd_option(daemon, ctx, proto + " bfd", None, interface)
        if "cost" in row:
            self.add(daemon, ctx, proto + f" cost {row['cost']}")
        if "auth" in row:
            self.ospf_authentication(row, daemon, version, ctx, proto)
        if "prefix-list" in row:
            self.add(daemon, ctx, f"{proto} advertise prefix-list {self.prefix_name(row)}")
        if te:
            link = (*ctx, "link-params")
            self.add("zebra", link, "enable")
            if "te-metric" in te:
                self.add("zebra", link, f"metric {te['te-metric']}")
            if "te-admin-group" in te:
                self.add("zebra", link, f"admin-grp 0x{te['te-admin-group']:08x}")
            if "te-max-bps" in te:
                # Zebra compares max-bw with its initial per-priority
                # defaults. Clear these before reducing the maximum.
                for rate in (0, te["te-reservable-bps"]):
                    value = f"{rate / 8:.3f}"
                    self.add("zebra", link, "max-rsv-bw " + value)
                    for priority in range(8):
                        self.add("zebra", link, f"unrsv-bw {priority} {value}")
                    if not rate:
                        self.add("zebra", link, f"max-bw {te['te-max-bps'] / 8:.3f}")
                        if not te["te-reservable-bps"]:
                            break
        if row.get("passive"):
            if version == 2:
                self.add(daemon, router, "passive-interface " + interface)
            else:
                self.add(daemon, ctx, "ipv6 ospf6 passive")

    def ospf_authentication(self, row, daemon, version, ctx, proto):
        kind, key, ident = row["auth"], row.get("auth-key"), row.get("auth-id")
        if not key:
            raise ValueError("Set the authentication key")
        if kind != "simple" and not ident:
            raise ValueError("Set an authentication ID from 1 to 255")
        algorithm = "md5" if kind == "md5" else "hmac-sha-" + kind.removeprefix("sha")
        if version == 3:
            if kind == "simple":
                raise ValueError("OSPFv3 has no simple authentication")
            self.add(daemon, ctx, f"{proto} authentication key-id {ident} hash-algo {algorithm} key {key}")
        elif kind == "simple":
            if len(key) > 8:
                raise ValueError("A simple OSPF key has at most 8 characters")
            self.add(daemon, ctx, proto + " authentication")
            self.add(daemon, ctx, proto + " authentication-key " + key)
        elif kind == "md5":
            if len(key) > 16:
                raise ValueError("An MD5 key has at most 16 characters")
            self.add(daemon, ctx, proto + " authentication message-digest")
            self.add(daemon, ctx, f"{proto} message-digest-key {ident} md5 {key}")
        else:
            name = "ORO_" + row[".id"][1:]
            chain = ("key chain " + name, f"key {ident}")
            for text in ("key-string " + key, "cryptographic-algorithm " + algorithm):
                line = Command(daemon, chain, text)
                if line not in self.commands:
                    self.commands.append(line)
            self.add(daemon, ctx, proto + " authentication key-chain " + name)

    def ospf_neighbors(self, nbma, v3_interfaces, scope):
        for row in self.rows.get(STATIC, []):
            self.daemon[STATIC, row[".id"]] = "ospfd"
            area, instance = row["area"], {}
            if re.match("[A-Za-z_]", area):
                record = self.ref(AREA, area, row)
                instance = self.index[ROUTER][record["instance"]]
                if instance["version"] == 3:
                    dev = row.get("interface")
                    template = v3_interfaces.get(dev)
                    addr = ip.ip_address(row["address"])
                    if (not template or template["area"] != area or template.get("network-type") not in ("ptp", "ptmp")
                            or template.get("passive")):
                        raise ValueError("Select a point-to-point or point-to-multipoint OSPFv3 template on this area")
                    if (addr.version != 6 or not addr.is_link_local or row["priority"]
                            or row.get("instance-id", template.get("instance-id", 0)) != template.get("instance-id", 0)):
                        raise ValueError("Use a link-local IPv6 address, matching instance ID and zero priority")
                    self.daemon[STATIC, row[".id"]] = "ospf6d"
                    self.unique(STATIC, "neighbor", (dev, str(addr)))
                    if not row["disabled"]:
                        ctx = ("interface " + dev,)
                        cmd = "ipv6 ospf6 neighbor " + str(addr)
                        self.add("ospf6d", ctx, cmd)
                        for option in ("poll-interval", "cost"):
                            if option in row:
                                self.add("ospf6d", ctx, f"{cmd} {option} {row[option]}")
                    continue
                area = record["area-id"]
            if ":" in row["address"] or row.get("instance-id") or "cost" in row:
                raise ValueError("Use an IPv4 NBMA neighbor without an OSPFv3 cost or instance ID")
            self.unique(STATIC, "neighbor", row["address"])
            if not row["disabled"]:
                if area not in nbma or row.get("interface") and row["interface"] not in nbma[area]:
                    raise ValueError("Configure a non-passive NBMA interface on the selected area first")
                self.add("ospfd", scope("ospf", instance), f"neighbor {row['address']} priority {row['priority']} "
                         f"poll-interval {row['poll-interval']}")

    def origination(self, row, proto, ctx, filtered=lambda source: ""):
        known = {}

        def named(source):
            if source not in known:
                known[source] = filtered(source)
            return known[source]

        def through(source):
            name = named(source)
            return " route-map " + name if name else ""
        policy = row.get("originate-default", "never")
        # What the original announces external routes with. FRR would take 20 and type 2.
        usual = " metric 1 metric-type 1" if proto.startswith("ospf") and not self.legacy_external else ""
        if policy != "never":
            force = " always" if policy == "always" and proto.startswith("ospf") else ""
            self.add(proto + "d", ctx, "default-information originate" + force + usual + through(None))
        for source in sources(row):
            words = {"rip": "ripng", "ospf": "ospf6"}.get(source, source) if proto in ("ospf6", "ripng") else source
            if words != proto and source not in CARRIED[1:]:
                self.add(proto + "d", ctx, "redistribute " + words + usual + through(words))
        chain = self.chains.carried(json.loads(row.get("carried", "{}")), 6 if proto in ("ospf6", "ripng") else 4, named)
        if chain:
            self.add(proto + "d", ctx, "redistribute kernel" + usual + " route-map " + chain)

    def rip(self):
        chains, known = set(), {row["name"]: row for row in self.rows.get(CHAIN, [])}
        for row in self.rows.get(CHAIN, []):
            self.daemon[CHAIN, row[".id"]] = "ripd"
            if not row["disabled"]:
                self.add("ripd", ("key chain ORK_" + row["name"],), "")
        for row in self.rows.get(KEY, []):
            self.daemon[KEY, row[".id"]] = "ripd"
            chain = row["chain"]
            # A chain needs no entry of its own. It is there as soon as it has a key.
            chain_config = self.ref(CHAIN, chain, row) if chain in known else {}
            self.unique(KEY, "key number", (chain, row["key-id"]))
            if not row["disabled"]:
                chains.add(chain)
                ctx = ("key chain ORK_" + chain, f"key {row['key-id']}")
                self.add("ripd", ctx, "key-string " + row["key"])
                for mode, (start, end) in rip_lifetimes(row, chain_config.get("accept-grace", 0)).items():
                    if start or end:
                        since = _date((start or datetime(1993, 1, 1)).isoformat())
                        until = _date(end.isoformat()) if end else "infinite"
                        self.add("ripd", ctx, mode + "-lifetime " + since + " " + until)
        scopes = {}
        for row in self.rows[RIP_INSTANCE]:
            vrf = row.get("vrf", "default")
            self.unique(RIP_INSTANCE, "afi", (row["afi"], vrf))
            proto = "rip" if row["afi"] == "ipv4" else "ripng"
            self.daemon[RIP_INSTANCE, row[".id"]] = proto + "d"
            ctx = scopes[row["name"]] = ("router " + proto + ("" if vrf == "default" else " vrf " + vrf),)
            filters = {"in": row.get("input-filter"), "out": row.get("output-filter")}
            if "out-select" in row:
                if filters["out"]:
                    raise ValueError("FRR takes one filter for what RIP sends. Leave the chain or the selection out")
                filters["out"] = self.chains.selected(row["out-select"], row["disabled"])
            bindings = {direction: self.chains.rip_filter(name, proto, row["disabled"]) for direction, name in filters.items() if name}
            if row["disabled"]:
                continue
            if proto == "rip":
                self.add("ripd", ctx, "version 2")
            keyword = "ipv6 " if proto == "ripng" else ""
            for direction, name in bindings.items():
                self.add(proto + "d", ctx, f"{keyword}distribute-list prefix {name} {direction}")
            self.origination(row, proto, ctx)
            self.add(proto + "d", ctx, f"timers basic {row['update-interval']} {row['route-timeout']} "
                     f"{row['route-gc-timeout']}")
        cost_acls = set()
        for path in (RIP, NEIGHBOR):
            for row in self.rows[path]:
                instance = (self.ref(RIP_INSTANCE, row["instance"], row) if "instance" in row else
                            next((r for r in self.rows[RIP_INSTANCE] if r["afi"] == "ipv4"), {}))
                proto = "rip" if instance.get("afi", "ipv4") == "ipv4" else "ripng"
                self.daemon[path, row[".id"]] = proto + "d"
                named = path == RIP and "networks" not in row
                if proto == "ripng" and not named:
                    raise ValueError("RIPng requires an interface")
                if {"mode", "key-chain", "password", "split-horizon", "poison-reverse", "use-bfd"} & row.keys():
                    if not named or proto == "ripng" and (
                            "key-chain" in row or "password" in row or row.get("use-bfd")):
                        raise ValueError("Select an interface. Key chains, passwords and BFD require RIPv2")
                if "key-chain" in row:
                    if "password" in row:
                        raise ValueError("Choose a key chain or a password")
                    if row["key-chain"] in known:
                        self.ref(CHAIN, row["key-chain"], row)
                    if not row["disabled"] and row["key-chain"] not in chains:
                        raise ValueError("Enable a key before using its chain")
                if row["disabled"]:
                    continue
                if instance.get("disabled"):
                    raise ValueError("Enable the RIP instance before its interfaces")
                router = scopes.get(instance.get("name"), ("router " + proto,))
                values = (self.devices(row) if named else row["networks"].split(",") if path == RIP else [row["address"]])
                for value in values:
                    self.unique(path, "RIP target", (proto, value))
                    self.add(proto + "d", router, ("network " if path == RIP else "neighbor ") + value)
                    self.rip_interface(row, proto, router, value, cost_acls)

    def rip_interface(self, row, proto, router, value, cost_acls):
        if "cost" in row:
            # FRR applies a matching inbound offset instead of the normal
            # interface increment. Both families cap the result at 16.
            if proto not in cost_acls:
                keyword = "ipv6 " if proto == "ripng" else ""
                self.add(proto + "d", (), keyword + "access-list ORRIP_COST permit any")
                cost_acls.add(proto)
            self.add(proto + "d", router, f"offset-list ORRIP_COST in {row['cost']} {value}")
        if "mode" in row:
            no = "no " if row["mode"] == "active" else ""
            self.add(proto + "d", router, no + "passive-interface " + value)
        ctx = ("interface " + value,)
        if row.get("use-bfd") and row.get("mode") != "passive":
            self.bfd_option("ripd", ctx, "ip rip bfd", None, value)
        if "key-chain" in row:
            self.add("ripd", ctx, "ip rip authentication mode md5")
            self.add("ripd", ctx, "ip rip authentication key-chain ORK_" + row["key-chain"])
        if "password" in row:
            self.add("ripd", ctx, "ip rip authentication mode text")
            self.add("ripd", ctx, "ip rip authentication string " + row["password"])
        if "split-horizon" in row or "poison-reverse" in row:
            no = "" if row.get("split-horizon", True) else "no "
            suffix = " poisoned-reverse" if row.get("poison-reverse") else ""
            prefix = "ipv6 ripng" if proto == "ripng" else "ip rip"
            self.add(proto + "d", ctx, no + prefix + " split-horizon" + suffix)

    def bfd(self):
        for row in self.rows[BFD]:
            self.daemon[BFD, row[".id"]] = "bfdd"
            if row["disabled"]:
                if explicit_peer(row):
                    self.unique(BFD, "BFD address", row["addresses"])
                continue
            if explicit_peer(row):
                self.unique(BFD, "BFD address", row["addresses"])
                block = "peer " + row["addresses"]
                if "interfaces" in row:
                    block += " interface " + row["interfaces"]
                if "vrf" in row:
                    block += " vrf " + row["vrf"]
            elif row.get("forbid-bfd"):
                continue
            else:
                block = "profile ORB_" + row[".id"][1:]
            for key, option in (("min-tx", "transmit-interval"), ("min-rx", "receive-interval"),
                                ("multiplier", "detect-multiplier")):
                self.add("bfdd", ("bfd", block), f"{option} {row[key]}")
