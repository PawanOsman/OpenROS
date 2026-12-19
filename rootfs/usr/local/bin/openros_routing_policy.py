# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Typed routing records and a pure compiler for the managed FRR configuration."""
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
import ipaddress as ip
import re

import openros_mpls_vpls as vpls
import openros_routing_filters as filters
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
LDP = "mpls/ldp"
LDP_INTERFACE = "mpls/ldp/interface"
LDP_ACCEPT = "mpls/ldp/accept-filter"
LDP_ADVERTISE = "mpls/ldp/advertise-filter"
# A single FEC list per address family and direction. Neither list limits
# discovery or the TCP sessions themselves. Names are never caller supplied.
LDP_FILTERS = {
    LDP_ACCEPT: ("accept", "OR_LDP_RX4", "label remote accept for"),
    LDP_ADVERTISE: ("advertise", "OR_LDP_TX4", "label local advertise for"),
}
VPN = "routing/bgp/vpn"
VPLS = vpls.PATH
ID = "routing/id"
STATIC = "routing/ospf/static-neighbor"
CHAIN = "routing/rip/key-chain"
KEY = "routing/rip/key"
SETTINGS = "routing/settings"
HOP = "routing/nexthop"
NETWORKS = {"broadcast": "broadcast", "nbma": "non-broadcast", "ptp": "point-to-point",
            "ptmp": "point-to-multipoint"}
EDIT = "add set remove enable disable"
TIMERS = ("#keepalive-time #hold-time ?use-bfd #multihop input-filter output-filter output-selection-policy "
          "templates nexthop-choice ?as-override #allow-as-in ?remove-private-as default-originate comment")
ROLES = {"ebgp-provider": "provider", "ebgp-customer": "customer", "ebgp-peer": "peer",
         "ebgp-rs": "rs-server", "ebgp-rs-client": "rs-client"}
SPECS = {
    INSTANCE: "*name *#as *router-id output-network cluster-id ?ignore-as-path #multipath !vrf !peers",
    TEMPLATE: "*name #as " + TIMERS,
    FILTER: "*chain *rule #sequence comment",
    BGP: ("*name instance template #as *remote-address *#remote-as local-address #remote-port local-role "
          "?connect tcp-md5-key !?tcp-md5-configured !?session-stopped ?vpnv4 ?vpnv4-only " + TIMERS),
    VPN: ("*instance *vrf *route-distinguisher *import-route-targets *export-route-targets redistribute "
          "import-filter export-select export-filter !label-allocation-policy"),
    ROUTER: "*name #version *router-id ?mpls-te mpls-te-address originate-default redistribute comment !vrf",
    AREA: "*name *instance *area-id type ?no-summaries comment",
    RANGE: "*area *prefix #cost ?advertise comment",
    OSPF: "*area networks interfaces #cost ?passive #te-metric te-max-bps te-reservable-bps #te-admin-group "
          "network-type #instance-id ?use-bfd #priority #hello-interval #dead-interval #transmit-delay #retransmit-interval comment",
    RIP_INSTANCE: ("*name afi #update-interval #route-timeout #route-gc-timeout originate-default redistribute "
                   "input-filter output-filter !vrf"),
    RIP: "name instance networks interfaces key-chain #cost ?split-horizon ?poison-reverse mode ?use-bfd",
    NEIGHBOR: "*instance *address",
    BFD: "*addresses interfaces #min-tx #min-rx #multiplier comment",
    LDP: "*lsr-id *transport-addresses !afi comment",
    LDP_INTERFACE: "*interface !afi !?input !platform-labels comment",
    LDP_ACCEPT: "*prefix #sequence ?accept ?exact-match comment !vrf !afi !unmatched",
    LDP_ADVERTISE: "*prefix #sequence ?advertise ?exact-match comment !vrf !afi !unmatched",
    VPLS: vpls.SPEC,
    ID: "*name id select-dynamic-id select-from-vrf !dynamic-id !current-candidate !eligible-addresses !election-status comment",
    STATIC: "*area *address interface #instance-id poll-interval #priority #cost comment !adjacency-state !router-id !uptime",
    CHAIN: "*name #accept-grace !keys !valid-keys !send-key-id !accept-key-ids !next-transition !interfaces comment",
    KEY: "*chain *#key-id *key valid-from valid-till !?valid-now !?accept-now !accept-from !accept-till comment",
    SETTINGS: ("check-gateway-ping-interval check-gateway-ping-timeout #check-gateway-ping-count !?single-process "
               "!policy-rules !~policy-rule-detail !routing-processes !process-count"),
    **filters.SPECS,
    **multicast.SPECS,
}
SCHEMAS = {path: (EDIT, spec + " ?disabled !state") for path, spec in SPECS.items()}
SCHEMAS[SETTINGS] = ("set", SPECS[SETTINGS])
SCHEMAS[ID] = (EDIT + " refresh", SPECS[ID] + " ?disabled !state")
HINTS = {
    **filters.HINTS,
    **multicast.HINTS,
    ID: "Supply a fixed IPv4 ID or omit id to elect one. Combine only-active, only-loopback, only-static, only-vrf and lowest. Default is highest in main. Use refresh while FRR is stopped, or start FRR to re-elect. Reference a name from BGP and OSPF. The main ID also sets Zebra's global IPv4 ID.",
    STATIC: "Use an IPv4 address for OSPFv2 NBMA. An optional interface verifies connected neighbor selection. For OSPFv3 specify a named area, point-to-point or point-to-multipoint interface and IPv6 link-local neighbor. Poll interval is in seconds.",
    CHAIN: "RIPv2 key chains. Accept-grace extends receive windows by 0–86400 seconds on both sides of each scheduled key. The first valid key by ascending key ID signs updates.",
    KEY: "RIPv2 keyed MD5 compatibility. Use a 16-character secret. Set a start, end or both in local YYYY-MM-DDTHH:MM:SS, years 1993 to 2035. Stored in protected FRR configuration.",
    SETTINGS: "Explicit Nexthops check-gateway duration in seconds or milliseconds, e.g. 500ms. Limit 12 seconds per check. Current process model and kernel rule order are read-only. No automatic route withdrawal.",
    HOP: "Select one current on-link gateway and use check-gateway. Results are volatile. The routing table is never modified by a check.",
    VPLS: vpls.HINT,
    INSTANCE: "One BGP instance in the default VRF. An optional IPv4 output-network must also exist in the RIB. "
              "Multipath sets the eBGP and iBGP limit (1–128). Cluster ID is a dotted IPv4 value.",
    TEMPLATE: "List inherited templates in order. Later templates override earlier values, then local fields win. "
              "A hold timer alone derives a keepalive of one third. Multihop is the eBGP TTL, from 2 to 255.",
    FILTER: "Ordered IPv4 BGP and RIP filters or IPv6 RIPng prefix filters. For BGP try "
            "if (dst in 192.0.2.0/24) { set bgp-local-pref 200; append bgp-communities 65000:10; accept }. "
            "An attribute change without accept continues evaluation. Unmatched routes are denied.",
    BGP: "IPv4 in the default VRF. Use ibgp-rr for reflector clients or choose an RFC 9234 eBGP role. "
         "connect=no waits for the peer. Passwords are stored in protected FRR configuration. "
         "Set tcp-md5-key to an empty string to clear it. Stop FRR before changing live policies.",
    ROUTER: "One instance each of OSPFv2 and OSPFv3 in the default VRF. On v2, mpls-te advertises "
            "the router ID as a stable TE address and enables opaque LSAs. Originate-default accepts never, if-installed or always. Redistribute accepts connected and static.",
    AREA: "Reference an OSPF instance. Types are default, stub and nssa. Area zero uses default. "
          "Add an interface template to attach the area.",
    RANGE: "Advertise or suppress an IPv4 or IPv6 aggregate for the corresponding named OSPF area. Cost is optional for advertised summaries.",
    OSPF: "Use one IPv4 network or one interface per entry. Use a named area for OSPFv3 and specify an interface. "
          "A numeric or dotted area denotes OSPFv2. Cost and passive require an interface. For OSPFv2 TE, "
          "specify an active interface, optional metric, decimal administrative group mask and both "
          "maximum and reservable bits per second. All eight priorities use the configured reservation budget.",
    RIP_INSTANCE: "One instance per address family. Use ipv4 for RIPv2 or ipv6 for RIPng. "
                  "Input and output filters use prefix-only rule chains of the matching family.",
    RIP: "Specify one IPv4 network or one interface. RIPng and inbound metric cost (1–16) require an interface.",
    NEIGHBOR: "Static unicast IPv4 RIP neighbor on an existing RIPv2 instance.",
    BFD: "One directly connected peer address and an optional interface. Timers are in milliseconds.",
    LDP: "One IPv4 label distribution instance with a local LSR ID and transport address. "
         "Configure discovery interfaces separately. Forwarding requires kernel label space and MPLS input.",
    LDP_INTERFACE: "IPv4 LDP discovery on one interface. The kernel input flag and label space are reported "
                   "separately. Configuring LDP does not change either setting.",
    LDP_ACCEPT: "Stop FRR before editing. The first matching IPv4 prefix decides which received label bindings "
                "are accepted from all peers. Unmatched prefixes are denied while any rule is enabled.",
    LDP_ADVERTISE: "Stop FRR before editing. Ordered IPv4 prefix rules select local label bindings sent to "
                   "all peers. Prefixes include more-specific routes unless exact-match is set. Unmatched prefixes "
                   "are denied while any rule is enabled.",
    VPN: "One IPv4 VPN per managed Linux VRF. Use AS:number or IPv4:number route targets, separated by commas. "
         "Redistribution is opt-in for connected and static routes. Enable vpnv4 on selected core BGP connections.",
}
DEFAULTS = {
    **filters.DEFAULTS,
    **multicast.DEFAULTS,
    STATIC: {"priority": 0, "poll-interval": 60},
    SETTINGS: {"check-gateway-ping-interval": 2, "check-gateway-ping-timeout": 1, "check-gateway-ping-count": 2},
    ROUTER: {"version": 2},
    AREA: {"type": "default", "no-summaries": False},
    RANGE: {"advertise": True},
    RIP_INSTANCE: {"afi": "ipv4", "update-interval": 30, "route-timeout": 180, "route-gc-timeout": 120},
    BFD: {"min-tx": 300, "min-rx": 300, "multiplier": 3},
    LDP_ACCEPT: {"accept": True, "exact-match": False},
    LDP_ADVERTISE: {"advertise": True, "exact-match": False},
}
NUMBERS = {
    **filters.NUMBERS,
    **multicast.NUMBERS,
    "priority": (0, 255), "instance-id": (0, 255), "poll-interval": (1, 65535), "key-id": (0, 255),
    "accept-grace": (0, 86400),
    "hello-interval": (1, 65535), "dead-interval": (1, 65535),
    "transmit-delay": (1, 65535), "retransmit-interval": (1, 65535),
    "check-gateway-ping-interval": (1, 10), "check-gateway-ping-timeout": (1, 5),
    "check-gateway-ping-count": (1, 12),
    "te-metric": (1, 4294967295), "te-admin-group": (0, 4294967295),
    "te-max-bps": (8, 10**13), "te-reservable-bps": (0, 10**13),
    "as": (1, 4294967294), "remote-as": (1, 4294967294), "version": (2, 3), "cost": (1, 65535),
    "keepalive-time": (0, 65535), "hold-time": (0, 65535), "multihop": (2, 255),
    "remote-port": (1, 65535), "allow-as-in": (0, 10), "multipath": (1, 128),
    "update-interval": (1, 65535), "route-timeout": (1, 65535), "route-gc-timeout": (1, 65535),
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
    unit = re.fullmatch(r"([0-9]{1,9})(ms|s|m|h|d)?", value)
    if unit:
        return int(unit[1]) * {"ms": 1, "s": 1000, "m": 60000, "h": 3600000,
                               "d": 86400000}[unit[2] or "s"]
    clock = re.fullmatch(r"([0-9]{1,4}):([0-5][0-9]):([0-5][0-9])(?:\.([0-9]{1,3}))?", value)
    if not clock:
        raise ValueError("Use seconds, a single unit (ms,s,m,h,d) or HH:MM:SS")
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


def _network(value):
    if "/" not in value:
        raise ValueError("Expected an IPv4 network in CIDR notation")
    return str(ip.IPv4Network(value))


def _date(value):
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}", value):
        raise ValueError("Expected YYYY-MM-DDTHH:MM:SS for the key lifetime")
    parsed = datetime.fromisoformat(value)
    if not 1993 <= parsed.year <= 2035:
        raise ValueError("FRR key lifetimes must be between 1993 and 2035")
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


def canonical(path, raw):
    if not isinstance(raw, dict) or not re.fullmatch(r"\*[0-9A-F]{1,8}", str(raw.get(".id", ""))):
        raise ValueError("Invalid routing object")
    if path == VPLS:
        return vpls.canonical(raw)
    spec = SPECS[path].split()
    required = {s.lstrip("*#?") for s in spec if s.startswith("*")} | {".id", "disabled"}
    allowed = {s.lstrip("*#?") for s in spec if not s.startswith("!")} | {".id", "disabled"}
    if path == ID:
        allowed.add("dynamic-id")  # internal election result, never writable through change()
    if path == BGP:
        allowed.add("session-stopped")  # owned by /routing/bgp/session stop and clear
        if "session-stopped" in raw and raw["session-stopped"] is not True:
            raise ValueError("Invalid BGP session stop marker")
    row = {**DEFAULTS.get(path, {}), **raw}
    if row.keys() - allowed or required - row.keys():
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
            minimum, maximum = (100, 60000) if key.endswith("-interval") else (1, 5000)
            if not minimum <= ms <= maximum:
                raise ValueError(f"{key} must be within {minimum}..{maximum}ms")
            row[key] = f"{ms}ms" if ms % 1000 else ms // 1000
        elif key == "hold-time" and value == "infinity":
            row[key] = 0
        elif key in ("poll-interval", "refresh-interval", "retry-interval", "expire-interval",
                     "hello-period", "join-prune-period", "interval", "keepalive-time", "hold-time",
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
                     "split-horizon", "poison-reverse", "ignore-as-path", "as-override",
                     "connect", "remove-private-as"):
            if value.lower() not in ("yes", "no", "true", "false", "1", "0"):
                raise ValueError("Expected yes or no for " + key)
            row[key] = value.lower() in ("yes", "true", "1")
        elif (key in ("name", "instance", "template", "chain", "input-filter", "output-filter", "set",
                      "output-selection-policy", "do-where", "key-chain", "import-filter", "export-select",
                      "export-filter") or key == "group" and path == filters.RPKI):
            if not isinstance(val, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", value):
                raise ValueError("Invalid routing object name")
        elif key == "router-id" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,62}", value):
            row[key] = value
        elif (path in (STATIC, filters.RPKI) or path in multicast.SPECS) and key == "address" and ":" in value:
            row[key] = _address(value, True)
        elif key == "dynamic-id":
            row[key] = _address(value)
        elif path == RANGE and key == "prefix" and ":" in value:
            if "%" in value or "/" not in value:
                raise ValueError("Use an IPv6 prefix with its length")
            row[key] = str(ip.IPv6Network(value))
        elif key in ("local-address", "remote-address", "router-id", "address", "addresses", "lsr-id",
                     "transport-addresses", "id", "cluster-id", "mpls-te-address"):
            row[key] = _address(value, key == "addresses")
        elif key in ("prefix", "networks", "output-network"):
            row[key] = _network(value)
        elif path in multicast.SPECS and key == "interfaces":
            row[key] = multicast.interfaces(value)
        elif key == "vrf" and path in (filters.RPKI, multicast.INSTANCE, multicast.GMP) and value in ("default", "main"):
            row[key] = "default"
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
            sources = value.split(",") if value else []
            if len(set(sources)) != len(sources) or set(sources) - {"connected", "static"}:
                raise ValueError("Supported redistribution sources are connected and static")
            row[key] = ",".join(sources)
        elif key == "originate-default":
            if value not in ("never", "always") and not (path == ROUTER and value == "if-installed"):
                raise ValueError("Use never or always. OSPF additionally supports if-installed")
        elif key == "area-id":
            row[key] = _area(value)
        elif key == "area":
            if re.fullmatch(r"[0-9.]+", value):
                row[key] = _area(value)
            elif not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,62}", value):
                raise ValueError("Invalid OSPF area reference")
        elif key == "type" and path == AREA and value not in ("default", "stub", "nssa"):
            raise ValueError("Supported OSPF area types are default, stub and nssa")
        elif key == "afi" and value not in ("ipv4", "ipv6"):
            raise ValueError("Supported RIP address families are ipv4 and ipv6")
        elif key in ("comment", "rule") and (not isinstance(val, str) or len(val) > 256 or not val.isprintable()):
            raise ValueError("Invalid routing text")
        elif key in ("valid-from", "valid-till"):
            row[key] = _key_date(value)
        elif key == "key" and (not isinstance(val, str) or not re.fullmatch("[A-Za-z0-9_+=.@/-]{16}", value)):
            raise ValueError("Use a 16-character RIP secret made of letters, digits or _+=.@/-")
        elif key == "network-type" and value not in NETWORKS:
            raise ValueError("Supported network types are broadcast, nbma, ptp and ptmp")
        elif key == "mode" and value not in ("active", "passive"):
            raise ValueError("Use active or passive RIP mode")
    if path in filters.SPECS:
        filters.canonical(path, row, _target)
    if path in multicast.SPECS:
        multicast.canonical(path, row, _address)
    if path == ID and not re.match("[A-Za-z_]", row["name"]):
        raise ValueError("Router ID names must start with a letter or underscore")
    if path == ID:
        identity.criteria(row)
    if path == KEY and "valid-till" in row and row.get("valid-from", "") >= row["valid-till"]:
        raise ValueError("Set valid-from before valid-till")
    if path == SETTINGS and (row["disabled"] or
            (row["check-gateway-ping-count"] - 1) * _duration(str(row["check-gateway-ping-interval"])) +
            _duration(str(row["check-gateway-ping-timeout"])) > 12000):
        raise ValueError("The gateway check must finish within 12 seconds")
    if path == FILTER:
        if "sequence" not in row:
            raise ValueError("Missing filter sequence")
        predicate, _, _, _ = filters.actions(row["rule"], _target)
        if not filters.advanced(predicate, _target):
            _filter(predicate)
    if path in LDP_FILTERS and "sequence" not in row:
        raise ValueError("Missing LDP filter sequence")
    if path == AREA and not re.match("[A-Za-z_]", row["name"]):
        raise ValueError("Area names must start with a letter or underscore")
    if path in (OSPF, RIP) and ("networks" in row) == ("interfaces" in row):
        raise ValueError("Specify a network or an interface")
    if path == OSPF:
        tuning = {"priority", "network-type", "dead-interval", "hello-interval", "retransmit-interval",
                  "transmit-delay", "use-bfd", "instance-id"}
        if row.get("passive") and row.get("use-bfd"):
            raise ValueError("BFD requires a non-passive adjacency")
        if "networks" in row and (tuning | {"cost", "passive"}) & row.keys():
            raise ValueError("An interface is required for OSPF tuning")
        if "dead-interval" in row and row["dead-interval"] <= row.get("hello-interval", 10):
            raise ValueError("Dead interval must exceed hello interval")
    if path == RIP and row.get("poison-reverse") and not row.get("split-horizon", True):
        raise ValueError("Poison reverse requires split horizon")
    if path == RIP and "cost" in row and ("interfaces" not in row or row["cost"] > 16):
        raise ValueError("RIP cost requires an interface and a value within 1..16")
    if path == ROUTER and "mpls-te-address" in row and not row.get("mpls-te"):
        raise ValueError("Enable MPLS TE on the OSPFv2 instance before assigning a TE address")
    if path == BGP and "template" in row and "templates" in row:
        raise ValueError("Choose template or templates")
    if path in (TEMPLATE, BGP) and row.get("hold-time") in (1, 2):
        raise ValueError("BGP hold-time must be infinity or at least three seconds")
    if path == RIP_INSTANCE and row["update-interval"] >= row["route-timeout"]:
        raise ValueError("The update interval must be shorter than the route timeout")
    if path == BFD and ip.ip_address(row["addresses"]).is_link_local and "interfaces" not in row:
        raise ValueError("A link-local BFD peer requires an interface")
    if path == BGP and row.get("vpnv4-only") and not row.get("vpnv4"):
        raise ValueError("vpnv4-only requires vpnv4")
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
                     "exit-vrf" if name.startswith("vrf ") else "exit")
            result.append(" " * len(stack) + leave)
        for name in cmd.context[common:]:
            result.append(" " * len(stack) + name)
            stack.append(name)
        if cmd.text:
            result.append(" " * len(stack) + cmd.text)
    return result


class Plan:
    def __init__(self, data, *, legacy_protocols=False, legacy_cache=False):
        self.legacy_protocols = legacy_protocols
        self.legacy_cache = legacy_cache or legacy_protocols
        self.rows = data
        self.commands = []
        self.index = {}
        self.bgp_effective = {}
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
                if "name" in row and path not in filters.COMMUNITIES:
                    self.unique(path, "name", row["name"])
                    self.index[path][row["name"]] = row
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
        self.ldp()
        multicast.compile_service(self)
        vpls.compile_service(self, data.get(VPLS, []), data[LDP], data[LDP_INTERFACE])

    def router_id(self, row):
        key = row["router-id"]
        if not re.match("[A-Za-z_]", key):
            return key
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

    def bgp(self):
        for path in (BGP, INSTANCE, TEMPLATE, FILTER):
            for row in self.rows[path]:
                self.daemon[path, row[".id"]] = "bgpd"
        self.chains = chains = filters.Chains(self, FILTER, _filter, _target)
        if len(self.rows[INSTANCE]) > 1:
            raise ValueError("Only one default-VRF BGP instance is supported")
        default = next(iter(self.rows[INSTANCE]), None)
        local = default["as"] if default else None
        if default and not default["disabled"]:
            ctx = (f"router bgp {local}",)
            self.add("bgpd", ctx, "bgp router-id " + self.router_id(default))
            if "cluster-id" in default:
                self.add("bgpd", ctx, "bgp cluster-id " + default["cluster-id"])
            if default.get("ignore-as-path"):
                self.add("bgpd", ctx, "bgp bestpath as-path ignore")
            if "multipath" in default:
                family = (*ctx, "address-family ipv4 unicast")
                for kind in ("", "ibgp "):
                    self.add("bgpd", family, f"maximum-paths {kind}{default['multipath']}")
            if "output-network" in default:
                self.add("bgpd", (*ctx, "address-family ipv4 unicast"), "network " + default["output-network"])
        inherited = {}

        def parents(row, trail=()):
            base = {}
            names = row.get("templates") or row.get("template")
            for name in names.split(",") if names else ():
                record = self.ref(TEMPLATE, name, row)
                if name in trail or len(trail) >= 32:
                    raise ValueError("Circular or overly deep BGP template dependency")
                if name not in inherited:
                    values = {**parents(record, (*trail, name)), **record}
                    inherited[name] = {k: v for k, v in values.items()
                                       if k not in (".id", "name", "disabled", "templates", "comment")}
                if "as" in base and base["as"] != inherited[name].get("as", base["as"]):
                    raise ValueError("Inherited BGP templates disagree on local AS")
                base.update(inherited[name])
            if "as" in base and base["as"] != row.get("as", base["as"]):
                raise ValueError("A template cannot override the BGP instance AS")
            return base

        for path in (TEMPLATE, BGP):
            for row in self.rows[path]:
                base = parents(row)
                combined = chains.resolve({**base, **row})
                hold = combined.get("hold-time")
                keep = combined.get("keepalive-time")
                if hold is not None and keep is None:
                    keep = hold // 3
                if (keep is not None and (hold is None or (hold, keep) != (0, 0) and not 0 < keep < hold)):
                    raise ValueError("Use keepalive below hold-time, or hold-time=infinity with zero keepalive")
                if path == TEMPLATE:
                    continue
                self.unique(BGP, "remote-address", row["remote-address"])
                if "instance" in row:
                    self.ref(INSTANCE, row["instance"], row)
                asn = combined.get("as") or (default or {}).get("as")
                if not asn or local and asn != local or base.get("as", asn) != asn:
                    raise ValueError("Supply a consistent local AS for the default BGP instance")
                local = asn
                internal = asn == row["remote-as"]
                role = row.get("local-role", "ibgp" if internal else "ebgp")
                if internal != role.startswith("ibgp"):
                    raise ValueError("The BGP role must match the local and remote AS relationship")
                if internal and any(combined.get(k) for k in ("as-override", "remove-private-as", "allow-as-in")):
                    raise ValueError("AS override, private AS removal and allow-as-in require eBGP")
                if row.get("vpnv4-only") and combined.get("default-originate") == "always":
                    raise ValueError("IPv4 default origination requires the unicast address family")
                if row["disabled"]:
                    continue
                if default and default["disabled"]:
                    raise ValueError("Enable the BGP instance before its connections")
                self.bgp_effective[row["remote-address"]] = {
                    **{k: v for k, v in {**base, **row}.items() if k in (
                        "name", "input-filter", "output-filter", "output-selection-policy", "use-bfd",
                        "default-originate", "multihop", "remote-as", "session-stopped")},
                    "as": asn, "local-role": role, "instance": (default or {}).get("name", "default"),
                }
                ctx = (f"router bgp {asn}",)
                peer = "neighbor " + row["remote-address"]
                self.add("bgpd", ctx, peer + f" remote-as {row['remote-as']}", "no " + peer, peer)
                if row.get("session-stopped"):
                    shutdown = peer + " shutdown"
                    self.add("bgpd", ctx, shutdown, "no " + shutdown, shutdown)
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
                    if asn == row["remote-as"]:
                        raise ValueError("Multihop requires an external BGP peer")
                    self.add("bgpd", ctx, peer + f" ebgp-multihop {combined['multihop']}")
                if combined.get("use-bfd"):
                    self.add("bgpd", ctx, peer + " bfd")
                if row.get("vpnv4"):
                    if row.get("vpnv4-only"):
                        self.add("bgpd", (*ctx, "address-family ipv4 unicast"), "no " + peer + " activate")
                    family = (*ctx, "address-family ipv4 vpn")
                    self.add("bgpd", family, peer + " activate")
                    self.add("bgpd", family, peer + " send-community both")
                families = [] if row.get("vpnv4-only") else ["ipv4 unicast"]
                if row.get("vpnv4"):
                    families.append("ipv4 vpn")
                for name in families:
                    family = (*ctx, "address-family " + name)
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
                if combined.get("default-originate") == "always":
                    self.add("bgpd", (*ctx, "address-family ipv4 unicast"), peer + " default-originate")
                for direction, suffix in (("input", "in"), ("output", "out")):
                    policy = combined.get(direction + "-filter")
                    if policy:
                        self.add("bgpd", (*ctx, "address-family ipv4 unicast"), peer + " " + chains.attachment(policy) + " " + suffix)

    def vpn(self):
        for row in self.rows.get(VPN, []):
            instance = self.ref(INSTANCE, row["instance"], row)
            self.daemon[VPN, row[".id"]] = "bgpd"
            self.unique(VPN, "VRF", row["vrf"])
            self.unique(VPN, "route distinguisher", row["route-distinguisher"])
            binding = {target: row[source] for source, target in (("import-filter", "input-filter"),
                       ("export-filter", "output-filter"), ("export-select", "output-selection-policy")) if source in row}
            resolved = self.chains.resolve({"disabled": row["disabled"], **binding})
            if row["disabled"]:
                continue
            ctx = (f"router bgp {instance['as']} vrf {row['vrf']}",)
            self.add("bgpd", ctx, "bgp router-id " + self.router_id(instance))
            family = (*ctx, "address-family ipv4 unicast")
            self.add("bgpd", family, "rd vpn export " + row["route-distinguisher"])
            self.add("bgpd", family, "label vpn export auto")
            for field, direction in (("input-filter", "import"), ("output-filter", "export")):
                if field in resolved:
                    name = self.chains.vpn_map(resolved[field])
                    self.add("bgpd", family, f"route-map vpn {direction} {name}")
            for direction in ("import", "export"):
                targets = row[direction + "-route-targets"].replace(",", " ")
                self.add("bgpd", family, f"rt vpn {direction} " + targets)
            for source in filter(None, row.get("redistribute", "").split(",")):
                self.add("bgpd", family, "redistribute " + source)
            self.add("bgpd", family, "import vpn")
            self.add("bgpd", family, "export vpn")

    def ospf(self):
        for row in self.rows[ROUTER]:
            version = row["version"]
            if row.get("mpls-te") and version != 2:
                raise ValueError("MPLS traffic engineering requires OSPFv2")
            self.unique(ROUTER, "version", version)
            proto = "ospf" if version == 2 else "ospf6"
            self.daemon[ROUTER, row[".id"]] = proto + "d"
            if not row["disabled"]:
                self.add(proto + "d", ("router " + proto,), proto + " router-id " + self.router_id(row))
                self.origination(row, proto)
                if row.get("mpls-te"):
                    address = row.get("mpls-te-address") or self.router_id(row)
                    for text in ("capability opaque", "mpls-te on", "mpls-te router-address " + address):
                        self.add("ospfd", ("router ospf",), text)
        for row in self.rows[AREA]:
            instance = self.ref(ROUTER, row["instance"], row)
            version, area = instance["version"], row["area-id"]
            self.daemon[AREA, row[".id"]] = "ospfd" if version == 2 else "ospf6d"
            self.unique(AREA, "area-id", (version, area))
            if row["type"] == "default":
                if row["no-summaries"]:
                    raise ValueError("No-summaries requires a stub or NSSA area")
            elif area == "0.0.0.0":
                raise ValueError("Use default area type for area zero")
            elif not row["disabled"]:
                proto = "ospf6" if version == 3 else "ospf"
                self.add(proto + "d", ("router " + proto,), f"area {area} {row['type']}" +
                         (" no-summary" if row["no-summaries"] else ""))
        for row in self.rows[RANGE]:
            area = self.ref(AREA, row["area"], row)
            v3 = self.index[ROUTER][area["instance"]]["version"] == 3
            proto = "ospf6" if v3 else "ospf"
            if v3 != (ip.ip_network(row["prefix"]).version == 6):
                raise ValueError("Match the summary prefix family to the selected OSPF instance")
            if not row["advertise"] and "cost" in row:
                raise ValueError("A suppressed range cannot have a summary cost")
            self.daemon[RANGE, row[".id"]] = proto + "d"
            self.unique(RANGE, "area range", (row["area"], row["prefix"]))
            if not row["disabled"]:
                suffix = f" cost {row['cost']}" if "cost" in row else ""
                self.add(proto + "d", ("router " + proto,), f"area {area['area-id']} range {row['prefix']}" +
                         (suffix if row["advertise"] else " not-advertise"))
        kinds, nbma = set(), defaultdict(set)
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
            interface = row.get("interfaces")
            te = any(k.startswith("te-") for k in row)
            if te:
                if version != 2 or not interface or row.get("passive"):
                    raise ValueError("Traffic engineering requires a non-passive OSPFv2 interface")
                if not row["disabled"] and not instance.get("mpls-te"):
                    raise ValueError("Enable mpls-te on the OSPFv2 instance first")
                if (("te-max-bps" in row) != ("te-reservable-bps" in row)
                        or row.get("te-reservable-bps", 0) > row.get("te-max-bps", 0)):
                    raise ValueError("Set both TE rates, with reservable no higher than maximum")
            if version == 3 and not interface:
                raise ValueError("OSPFv3 requires an interface")
            tuning = ("priority", "hello-interval", "dead-interval", "transmit-delay", "retransmit-interval")
            if version == 3:
                if row.get("network-type") == "nbma" or row.get("transmit-delay", 1) > 3600:
                    raise ValueError("OSPFv3 supports broadcast, ptp or ptmp and transmit delay up to 3600s")
                v3_interfaces[interface] = row
            elif "instance-id" in row:
                raise ValueError("The per-link instance ID requires OSPFv3")
            self.unique(OSPF, "interface or network", (version, interface or row["networks"]))
            if row["disabled"]:
                continue
            if instance.get("disabled"):
                raise ValueError("Enable the OSPF instance before adding interfaces")
            if version == 2:
                kinds.add(bool(interface))
                if len(kinds) > 1:
                    raise ValueError("FRR requires a single OSPFv2 selection method, interfaces or networks")
            if not interface:
                line = f"network {row['networks']} area {area}"
                self.add(daemon, ("router ospf",), line, "no " + line, "network " + row["networks"])
                continue
            ctx = ("interface " + interface,)
            proto = "ip ospf" if version == 2 else "ipv6 ospf6"
            if version == 3 and self.legacy_protocols:
                self.add(daemon, ("router ospf6",), f"interface {interface} area {area}")
            else:
                self.add(daemon, ctx, proto + " area " + area)
            if "network-type" in row:
                self.add(daemon, ctx, proto + " network " + NETWORKS[row["network-type"]])
                if row["network-type"] == "nbma" and not row.get("passive"):
                    nbma[area].add(interface)
            for option in (*tuning, "instance-id"):
                if option in row:
                    self.add(daemon, ctx, f"{proto} {option} {row[option]}")
            if row.get("use-bfd"):
                self.add(daemon, ctx, proto + " bfd")
            if "cost" in row:
                self.add(daemon, ctx, proto + f" cost {row['cost']}")
            if te:
                link = (*ctx, "link-params")
                self.add("zebra", link, "enable")
                if "te-metric" in row:
                    self.add("zebra", link, f"metric {row['te-metric']}")
                if "te-admin-group" in row:
                    self.add("zebra", link, f"admin-grp 0x{row['te-admin-group']:08x}")
                if "te-max-bps" in row:
                    # Zebra compares max-bw with its initial per-priority
                    # defaults. Clear these before reducing the maximum.
                    for rate in (0, row["te-reservable-bps"]):
                        value = f"{rate / 8:.3f}"
                        self.add("zebra", link, "max-rsv-bw " + value)
                        for priority in range(8):
                            self.add("zebra", link, f"unrsv-bw {priority} {value}")
                        if not rate:
                            self.add("zebra", link, f"max-bw {row['te-max-bps'] / 8:.3f}")
                            if not row["te-reservable-bps"]:
                                break
            if row.get("passive"):
                if version == 2:
                    self.add(daemon, ("router ospf",), "passive-interface " + interface)
                else:
                    self.add(daemon, ctx, "ipv6 ospf6 passive")
        for row in self.rows.get(STATIC, []):
            self.daemon[STATIC, row[".id"]] = "ospfd"
            area = row["area"]
            if re.match("[A-Za-z_]", area):
                record = self.ref(AREA, area, row)
                if self.index[ROUTER][record["instance"]]["version"] == 3:
                    dev = row.get("interface")
                    template = v3_interfaces.get(dev)
                    addr = ip.ip_address(row["address"])
                    if (not template or template["area"] != area or template.get("network-type") not in ("ptp", "ptmp")
                            or template.get("passive") or (template["disabled"] and not row["disabled"])):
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
            if ":" in row["address"] or {"instance-id", "cost"} & row.keys():
                raise ValueError("Use an IPv4 NBMA neighbor without an OSPFv3 cost or instance ID")
            self.unique(STATIC, "neighbor", row["address"])
            if not row["disabled"]:
                if area not in nbma or row.get("interface") and row["interface"] not in nbma[area]:
                    raise ValueError("Configure a non-passive NBMA interface on the selected area first")
                self.add("ospfd", ("router ospf",), f"neighbor {row['address']} priority {row['priority']} "
                         f"poll-interval {row['poll-interval']}")

    def origination(self, row, proto):
        ctx = ("router " + proto,)
        policy = row.get("originate-default", "never")
        if policy != "never":
            force = " always" if policy == "always" and proto.startswith("ospf") else ""
            self.add(proto + "d", ctx, "default-information originate" + force)
        for source in filter(None, row.get("redistribute", "").split(",")):
            self.add(proto + "d", ctx, "redistribute " + source)

    def rip(self):
        chains = set()
        for row in self.rows.get(CHAIN, []):
            self.daemon[CHAIN, row[".id"]] = "ripd"
            if not row["disabled"]:
                self.add("ripd", ("key chain ORK_" + row["name"],), "")
        for row in self.rows.get(KEY, []):
            self.daemon[KEY, row[".id"]] = "ripd"
            chain = row["chain"]
            chain_config = self.ref(CHAIN, chain, row)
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
        for row in self.rows[RIP_INSTANCE]:
            self.unique(RIP_INSTANCE, "afi", row["afi"])
            proto = "rip" if row["afi"] == "ipv4" else "ripng"
            self.daemon[RIP_INSTANCE, row[".id"]] = proto + "d"
            bindings = {direction: self.chains.rip_filter(row[field], proto, row["disabled"])
                        for field, direction in (("input-filter", "in"), ("output-filter", "out")) if field in row}
            if row["disabled"]:
                continue
            ctx = ("router " + proto,)
            if proto == "rip":
                self.add("ripd", ctx, "version 2")
            keyword = "ipv6 " if proto == "ripng" else ""
            for direction, name in bindings.items():
                self.add(proto + "d", ctx, f"{keyword}distribute-list prefix {name} {direction}")
            self.origination(row, proto)
            self.add(proto + "d", ctx, f"timers basic {row['update-interval']} {row['route-timeout']} "
                     f"{row['route-gc-timeout']}")
        cost_acls = set()
        for path in (RIP, NEIGHBOR):
            for row in self.rows[path]:
                instance = (self.ref(RIP_INSTANCE, row["instance"], row) if "instance" in row else
                            next((r for r in self.rows[RIP_INSTANCE] if r["afi"] == "ipv4"), {}))
                proto = "rip" if instance.get("afi", "ipv4") == "ipv4" else "ripng"
                self.daemon[path, row[".id"]] = proto + "d"
                if proto == "ripng" and "interfaces" not in row:
                    raise ValueError("RIPng requires an interface")
                if {"mode", "key-chain", "split-horizon", "poison-reverse", "use-bfd"} & row.keys():
                    if "interfaces" not in row or proto == "ripng" and ("key-chain" in row or row.get("use-bfd")):
                        raise ValueError("Select an interface. Key chains and BFD require RIPv2")
                    if row.get("use-bfd") and row.get("mode") == "passive":
                        raise ValueError("RIPv2 BFD requires an active interface")
                if "key-chain" in row:
                    self.ref(CHAIN, row["key-chain"], row)
                    if not row["disabled"] and row["key-chain"] not in chains:
                        raise ValueError("Enable a key before using its chain")
                value = row.get("interfaces") or row.get("networks") or row.get("address")
                self.unique(path, "RIP target", (proto, value))
                if not row["disabled"]:
                    if instance.get("disabled"):
                        raise ValueError("Enable the RIP instance before its interfaces")
                    line = ("network " if path == RIP else "neighbor ") + value
                    self.add(proto + "d", ("router " + proto,), line, "no " + line, line)
                    if "cost" in row:
                        # FRR applies a matching inbound offset instead of the normal
                        # interface increment. Both families cap the result at 16.
                        if proto not in cost_acls:
                            keyword = "ipv6 " if proto == "ripng" else ""
                            self.add(proto + "d", (), keyword + "access-list ORRIP_COST permit any")
                            cost_acls.add(proto)
                        self.add(proto + "d", ("router " + proto,), f"offset-list ORRIP_COST in {row['cost']} {value}")
                    if "mode" in row:
                        no = "no " if row["mode"] == "active" else ""
                        self.add(proto + "d", ("router " + proto,), no + "passive-interface " + value)
                    ctx = ("interface " + value,)
                    if row.get("use-bfd"):
                        self.add("ripd", ctx, "ip rip bfd")
                    if "key-chain" in row:
                        self.add("ripd", ctx, "ip rip authentication mode md5")
                        self.add("ripd", ctx, "ip rip authentication key-chain ORK_" + row["key-chain"])
                    if "split-horizon" in row or "poison-reverse" in row:
                        no = "" if row.get("split-horizon", True) else "no "
                        suffix = " poisoned-reverse" if row.get("poison-reverse") else ""
                        prefix = "ipv6 ripng" if proto == "ripng" else "ip rip"
                        self.add(proto + "d", ctx, no + prefix + " split-horizon" + suffix)

    def bfd(self):
        for row in self.rows[BFD]:
            self.daemon[BFD, row[".id"]] = "bfdd"
            self.unique(BFD, "BFD address", row["addresses"])
            if row["disabled"]:
                continue
            peer = "peer " + row["addresses"]
            if "interfaces" in row:
                peer += " interface " + row["interfaces"]
            for key, option in (("min-tx", "transmit-interval"), ("min-rx", "receive-interval"),
                                ("multiplier", "detect-multiplier")):
                self.add("bfdd", ("bfd", peer), f"{option} {row[key]}")

    def ldp(self):
        if len(self.rows[LDP]) > 1:
            raise ValueError("Only one IPv4 LDP instance is supported")
        instance = next(iter(self.rows[LDP]), None)
        context = ("mpls ldp", "address-family ipv4")
        bindings = []
        for path, (decision, name, bind) in LDP_FILTERS.items():
            enabled = []
            for row in self.rows.get(path, []):
                self.daemon[path, row[".id"]] = "ldpd"
                self.unique(path, "sequence", row["sequence"])
                if not instance or (not row["disabled"] and instance["disabled"]):
                    raise ValueError("An LDP filter requires a corresponding IPv4 LDP instance")
                if not row["disabled"]:
                    self.unique(path, "active prefix and match mode", (row["prefix"], row["exact-match"]))
                    enabled.append(row)
            if not enabled:
                continue
            for row in sorted(enabled, key=lambda r: r["sequence"]):
                action = "permit" if row[decision] else "deny"
                # Use the FRR prefix ACL syntax, including 0.0.0.0/0 for
                # an all-prefix fallback. Never mix in Cisco wildcard masks.
                target = row["prefix"] + (" exact-match" if row["exact-match"] else "")
                self.add("ldpd", (), f"access-list {name} seq {row['sequence']} {action} {target}")
            bindings.append(bind + " " + name)
        if instance:
            self.daemon[LDP, instance[".id"]] = "ldpd"
            if not instance["disabled"]:
                self.add("ldpd", ("mpls ldp",), "router-id " + instance["lsr-id"])
                self.add("ldpd", context, "discovery transport-address " + instance["transport-addresses"])
                for command in bindings:
                    self.add("ldpd", context, command)
        for row in self.rows[LDP_INTERFACE]:
            self.unique(LDP_INTERFACE, "interface", row["interface"])
            self.daemon[LDP_INTERFACE, row[".id"]] = "ldpd"
            if instance is None or (not row["disabled"] and instance["disabled"]):
                raise ValueError("An LDP discovery interface requires a matching LDP instance")
            if not row["disabled"]:
                self.add("ldpd", (*context, "interface " + row["interface"]), "")
