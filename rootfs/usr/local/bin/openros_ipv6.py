# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""IPv6 firewall and ND, IPv4 mangle/raw and bridge-level policies."""
from __future__ import annotations

from contextlib import contextmanager
import copy
import fcntl
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import time

from openros_network import atomic, command, name, number, yes
from openros_firewall import _ports

STATE = Path("/etc/openros/ipv6.json")
RUN = Path("/run/openros-ipv6")
NFT_TABLES = {"ip6": ("openros_ipv6", "openros_ipv6_owner_v1", "openros-v6-"),
              "bridge": ("openros_bridge", "openros_bridge_owner_v1", "openros-l2-"),
              "ip": ("openros_mangle4", "openros_ipv4_mangle_owner_v1", "openros-v4-")}
FILTER, NAT, MANGLE, RAW, LIST = ("ipv6/firewall/" + part for part in
                                  ("filter", "nat", "mangle", "raw", "address-list"))
ND = "ipv6/nd"
PREFIX, DEFAULT, PROXY = ND + "/prefix", ND + "/prefix/default", ND + "/proxy"
ND_SETTINGS = ND + "/settings"
SINGLE = {DEFAULT, ND_SETTINGS}
FIREWALL = (FILTER, NAT, MANGLE, RAW, LIST)
MANGLE4, RAW4 = "ip/firewall/mangle", "ip/firewall/raw"
IPV4 = (MANGLE4, RAW4)
BR_FILTER, BR_NAT = "interface/bridge/filter", "interface/bridge/nat"
BRIDGE = (BR_FILTER, BR_NAT)
FAMILIES = {"ip": IPV4, "ip6": FIREWALL, "bridge": BRIDGE}
RA = (ND, PREFIX, DEFAULT)
VERBS = "add set remove enable disable"
L2 = ("*chain *action in-interface out-interface src-mac-address dst-mac-address "
      "mac-protocol #vlan-id ?disabled comment !packets !bytes")
MATCH = ("*chain *action protocol src-address dst-address src-address-list dst-address-list "
         "src-port dst-port in-interface out-interface icmp-options tcp-flags #dscp #hop-limit "
         "packet-size ?log log-prefix ?disabled comment !packets !bytes")
STATEFUL = " connection-state #packet-mark #connection-mark"
MATCH4 = MATCH.replace("src-address-list dst-address-list ", "").replace("hop-limit", "ttl")
MODIFY = " #new-dscp #new-packet-mark #new-connection-mark new-hop-limit ?passthrough"
LIFETIMES = "?autonomous ?on-link valid-lifetime preferred-lifetime"
SCHEMAS = {
    BR_FILTER: (VERBS, L2),
    BR_NAT: (VERBS, L2 + " to-src-mac-address to-dst-mac-address"),
    FILTER: (VERBS, MATCH + STATEFUL),
    NAT: (VERBS, MATCH + STATEFUL + " to-addresses to-ports"),
    MANGLE: (VERBS, MATCH + STATEFUL + MODIFY),
    RAW: (VERBS, MATCH),
    MANGLE4: (VERBS, MATCH4 + STATEFUL + MODIFY.replace("hop-limit", "ttl")),
    RAW4: (VERBS, MATCH4),
    LIST: (VERBS, "*list *address ?disabled comment"),
    ND: (VERBS, "*interface ra-interval #ra-delay ra-preference #mtu #reachable-time #retransmit-interval "
         "#ra-lifetime #hop-limit dns-servers ?advertise-mac-address advertise-dns "
         "?managed-address-configuration ?other-configuration ?disabled comment !running"),
    PREFIX: (VERBS, "*interface *prefix " + LIFETIMES + " ?disabled comment"),
    DEFAULT: ("set", LIFETIMES),
    ND_SETTINGS: ("set", "#ra-route-distance ra-ignored-options ra-dns-interfaces ?ra-use-search !dynamic-dns-servers !dynamic-search-list "
                  "!ra-dns-status !default-metric !?default-accept-mtu !overrides"),
    PROXY: (VERBS, "*interface *address ?disabled comment !running"),
}
HINTS = {
    BR_FILTER: "Input, forward or output. Match bridge ports, exact MACs, VLAN ID and frame protocol. Actions accept, drop or passthrough.",
    BR_NAT: "Use srcnat with src-nat and to-src-mac-address, or dstnat with dst-nat and to-dst-mac-address. Rules rewrite individual Ethernet frames.",
    MANGLE4: "IPv4 only. Change DSCP or TTL and set numeric packet or connection marks. Use a CIDR for address matching.",
    RAW4: "IPv4 prerouting and output hooks. Actions accept, drop, notrack, log or passthrough. Use a CIDR for address matching.",
    FILTER: "Chains input, forward, output. Actions accept, drop, reject, log, passthrough. Rules run in creation order.",
    NAT: "Use srcnat with masquerade or src-nat, or dstnat with dst-nat or redirect. Specify a single IPv6 translation address.",
    RAW: "Chains prerouting and output. Actions accept, drop, notrack, log and passthrough.",
    MANGLE: "Use numeric packet and connection marks. Supported changes include DSCP and hop limit.",
    LIST: "IPv6 hosts and routed prefixes. Removing the last member leaves an empty match set.",
    ND: "Advertise on one named interface. RA interval uses min-max seconds. Advertise DNS with explicit IPv6 servers or self.",
    PREFIX: "Create the ND interface first. Autonomous prefixes must be /64. Durations accept seconds, 1w2d or infinity.",
    DEFAULT: "Lifetime and flag defaults apply to prefixes that omit those settings.",
    ND_SETTINGS: "Select trusted RA-enabled upstream interfaces. Active advertised servers override the default resolver until expiry. Named forwarding rules have priority. RA Use Search explicitly enables advertised suffixes for unqualified script lookups.",
    PROXY: "Proxy a single IPv6 host on one interface. Existing unmanaged Linux proxy entries are preserved.",
}
HOOKS = {
    BR_FILTER: {key: ("filter", key, -200) for key in ("input", "forward", "output")},
    BR_NAT: {"dstnat": ("filter", "prerouting", -300), "srcnat": ("filter", "postrouting", 300)},
    FILTER: {x: ("filter", x, 0) for x in ("input", "forward", "output")},
    RAW: {x: ("filter", x, -300) for x in ("prerouting", "output")},
    MANGLE: {x: ("filter", x, -150) for x in ("prerouting", "input", "forward", "output", "postrouting")},
    NAT: {"srcnat": ("nat", "postrouting", 100), "dstnat": ("nat", "prerouting", -100)},
}
HOOKS[MANGLE4] = HOOKS[MANGLE]
HOOKS[RAW4] = HOOKS[RAW]
for _path in HOOKS:
    SCHEMAS[_path] = (VERBS + " move", SCHEMAS[_path][1])
PROTOCOLS = {"tcp", "udp", "sctp", "dccp", "ipv6-icmp", "esp", "ah", "gre"}
ND_DEFAULTS = {"ra-interval": "200-600", "ra-delay": 3, "ra-preference": "medium",
               "ra-lifetime": 1800, "hop-limit": 64, "advertise-mac-address": True,
               "advertise-dns": "no", "managed-address-configuration": False, "other-configuration": False}
PREFIX_DEFAULTS = {"valid-lifetime": "30d", "preferred-lifetime": "7d", "autonomous": True, "on-link": True}


def _host(text):
    if "%" in text:
        raise ValueError("expected an unscoped IPv6 address")
    addr = ip.IPv6Address(text)
    if addr.is_multicast or addr.is_unspecified or addr.is_loopback or addr.ipv4_mapped:
        raise ValueError("expected a unicast IPv6 address")
    return str(addr)


def _network(text):
    if "%" in text:
        raise ValueError("scoped firewall addresses are unsupported")
    return ip.IPv6Network(text)


def _set(label):
    if not re.fullmatch("[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", label):
        raise ValueError("invalid IPv6 address list")
    return "v6_" + label.encode("ascii").hex()


def _bounds(value, maximum):
    if not re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", value):
        raise ValueError("expected an integer or range")
    parts = [number(n, 0, maximum) for n in value.split("-")]
    if parts[-1] < parts[0]:
        raise ValueError("range end precedes start")
    return "-".join(map(str, parts))


def _mac(raw, unicast=False):
    if not re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", raw):
        raise ValueError("Expected a six-byte MAC address")
    if unicast and (int(raw[:2], 16) & 1 or raw == "00:00:00:00:00:00"):
        raise ValueError("Expected a unicast source MAC address")
    return raw.lower()


def _bridge_rule(path, row, stats):
    chain, action = row["chain"], row["action"]
    if chain not in HOOKS[path]:
        raise ValueError("Invalid bridge chain")
    parts = []
    for key, token, blocked in (("in-interface", "iifname", ("output", "srcnat")),
                                ("out-interface", "oifname", ("input", "dstnat"))):
        if key in row:
            if chain in blocked:
                raise ValueError("Port selector unavailable at this hook")
            parts.append(f'{token} "{name(row[key])}"')
    for direction, field in (("src", "saddr"), ("dst", "daddr")):
        key = direction + "-mac-address"
        if key in row:
            parts.append("ether " + field + " " + _mac(row[key]))
    protocols = {"ip": "0x0800", "ipv6": "0x86dd", "arp": "0x0806", "vlan": "0x8100",
                 "pppoe-discovery": "0x8863", "pppoe": "0x8864", "mpls-unicast": "0x8847"}
    if "mac-protocol" in row:
        if row["mac-protocol"] not in protocols:
            raise ValueError("Unsupported Ethernet protocol")
        parts.append("ether type " + protocols[row["mac-protocol"]])
    if "vlan-id" in row:
        if row.get("mac-protocol", "vlan") != "vlan":
            raise ValueError("VLAN ID requires a VLAN frame")
        parts.append("vlan id " + str(number(row["vlan-id"], 1, 4094)))
    parts.append(f"counter packets {stats[0]} bytes {stats[1]}")
    if path == BR_FILTER:
        if action not in ("accept", "drop", "passthrough"):
            raise ValueError("Unsupported bridge filter action")
        if action != "passthrough":
            parts.append(action)
    else:
        source = chain == "srcnat"
        direction, field = ("src", "saddr") if source else ("dst", "daddr")
        target = "to-" + direction + "-mac-address"
        if action != direction + "-nat" or row.keys() & {"to-src-mac-address", "to-dst-mac-address"} != {target}:
            raise ValueError("Specify one matching MAC translation action and target")
        parts.append("ether " + field + " set " + _mac(row[target], source))
        parts.append("accept")
    parts.append('comment "' + NFT_TABLES["bridge"][2] + row[".id"][1:] + '"')
    return " ".join(parts)


def _rule(path, row, stats=(0, 0)):
    if path in BRIDGE:
        return _bridge_rule(path, row, stats)
    ipv4 = path in IPV4
    family = "ip" if ipv4 else "ip6"
    ttl = "ttl" if ipv4 else "hop-limit"
    ttl_expr = "ip ttl" if ipv4 else "ip6 hoplimit"
    chain, action = row["chain"], row["action"]
    if chain not in HOOKS[path]:
        raise ValueError("unsupported firewall chain")
    hook = HOOKS[path][chain][1]
    expr = []
    for field, keyword in (("in-interface", "iifname"), ("out-interface", "oifname")):
        if field not in row:
            continue
        if ((field == "out-interface" and hook in ("input", "prerouting")) or
                (field == "in-interface" and hook in ("output", "postrouting"))):
            raise ValueError("interface direction is unavailable on this hook")
        value = row[field]
        negate = "!= " if value.startswith("!") else ""
        expr.append(f'{keyword} {negate}"{name(value.removeprefix("!"))}"')
    for field, keyword in (("src-address", "saddr"), ("dst-address", "daddr")):
        for key in ((field,) if ipv4 else (field, field + "-list")):
            if key not in row:
                continue
            raw = row[key]
            value = raw.removeprefix("!")
            if ipv4:
                target = str(ip.IPv4Network(value))
            else:
                target = str(_network(value)) if key == field else "@" + _set(value)
            expr.append(f"{family} {keyword} " + ("!= " if raw.startswith("!") else "") + target)
    if "connection-state" in row:
        states = row["connection-state"].split(",")
        if set(states) - {"new", "established", "related", "invalid", "untracked"}:
            raise ValueError("invalid connection state")
        expr.append("ct state " + ",".join(states))
    for key, term, limit in (("packet-mark", "meta mark", 0xffffffff), ("connection-mark", "ct mark", 0xffffffff),
                             ("dscp", family + " dscp", 63), (ttl, ttl_expr, 255)):
        if key in row:
            expr.append(f"{term} {number(row[key], 0, limit)}")
    if "packet-size" in row:
        expr.append("meta length " + _bounds(row["packet-size"], 65535))
    proto = row.get("protocol")
    if proto:
        supported = (PROTOCOLS - {"ipv6-icmp"}) | {"icmp"} if ipv4 else PROTOCOLS
        if proto not in supported:
            raise ValueError("unsupported protocol for this address family")
        expr.append("meta l4proto " + proto)
    if any(key in row for key in ("src-port", "dst-port", "to-ports")) and proto not in ("tcp", "udp", "sctp", "dccp"):
        raise ValueError("ports require a transport protocol")
    for field, keyword in (("src-port", "sport"), ("dst-port", "dport")):
        if field in row:
            expr.append(f"{proto} {keyword} {_ports(row[field])}")
    if "icmp-options" in row:
        if proto != ("icmp" if ipv4 else "ipv6-icmp"):
            raise ValueError("ICMP options require the matching ICMP protocol")
        keyword = "icmp" if ipv4 else "icmpv6"
        typ, sep, code = row["icmp-options"].partition(":")
        expr.append(keyword + " type " + _bounds(typ, 255))
        if sep:
            expr.append(keyword + " code " + _bounds(code, 255))
    if "tcp-flags" in row:
        flags = row["tcp-flags"].split(",")
        mask = [flag.removeprefix("!") for flag in flags]
        if (proto != "tcp" or set(mask) - {"fin", "syn", "rst", "psh", "ack", "urg", "ecn", "cwr"}
                or len(mask) != len(set(mask))):
            raise ValueError("expected unique TCP flags")
        yes_flags = " | ".join(f for f in flags if not f.startswith("!")) or "0"
        expr.append("tcp flags & (" + " | ".join(mask) + ") == (" + yes_flags + ")")
    packets, size = stats
    expr.append(f"counter packets {packets} bytes {size}")
    if row.get("log") or action == "log":
        prefix = row.get("log-prefix", "openros-ipv4" if ipv4 else "openros-ipv6")
        if not re.fullmatch("[A-Za-z0-9 ._:/-]{1,48}", prefix):
            raise ValueError("invalid log prefix")
        expr.append(f'log prefix "{prefix} "')
    elif "log-prefix" in row:
        raise ValueError("log-prefix requires logging")

    changes = {"change-dscp": ("new-dscp", family + " dscp", 63),
               "mark-packet": ("new-packet-mark", "meta mark", 0xffffffff),
               "mark-connection": ("new-connection-mark", "ct mark", 0xffffffff),
               "change-" + ttl: ("new-" + ttl, ttl_expr, 255)}
    extras = {key for key in row if key.startswith("new-")}
    if path in (MANGLE, MANGLE4) and action in changes:
        key, term, limit = changes[action]
        if extras != {key}:
            raise ValueError(f"{action} requires only {key}")
        expr.append(f"{term} set {number(str(row[key]).removeprefix('set:'), 0, limit)}")
        if not row.get("passthrough", True):
            expr.append("return")
    elif extras:
        raise ValueError("unexpected mangle setting")
    elif action in ("log", "passthrough"):
        pass
    elif action == "accept" or action == "drop" and path != NAT:
        expr.append(action)
    elif path in (RAW, RAW4) and action == "notrack":
        expr.append("notrack")
    elif path == FILTER and action == "reject":
        expr.append("reject")
    elif path == NAT:
        port = ":" + _ports(row["to-ports"], multiple=False) if "to-ports" in row else ""
        if (chain, action) in (("srcnat", "masquerade"), ("dstnat", "redirect")):
            expr.append(action + (" to " + port if port else ""))
        elif (chain, action) in (("srcnat", "src-nat"), ("dstnat", "dst-nat")):
            addr = _host(row.get("to-addresses", ""))
            expr.append(("snat" if chain == "srcnat" else "dnat") + " to " +
                        (f"[{addr}]{port}" if port else addr))
        else:
            raise ValueError("invalid IPv6 NAT action for this chain")
    else:
        raise ValueError("unsupported firewall action")
    if "to-addresses" in row and action not in ("src-nat", "dst-nat"):
        raise ValueError("unexpected to-addresses")
    if "to-ports" in row and action not in ("src-nat", "dst-nat", "masquerade", "redirect"):
        raise ValueError("unexpected to-ports")
    expr.append('comment "' + NFT_TABLES[family][2] + row[".id"][1:] + '"')
    return " ".join(expr)


def _chain(path, chain):
    return path.rsplit("/", 1)[1] + "_" + chain


def _nft_snapshot(family):
    table, marker, prefix = NFT_TABLES[family]
    paths = FAMILIES[family]
    tables = json.loads(command("nft", "-j", "list", "tables", family))["nftables"]
    if not any(item.get("table", {}).get("name") == table for item in tables):
        return None, {}
    listing = json.loads(command("nft", "-j", "list", "table", family, table))["nftables"]
    chains = {_chain(path, hook) for path in paths if path in HOOKS for hook in HOOKS[path]}
    owned, handle, counters = False, None, {}
    for item in listing:
        if "metainfo" in item:
            continue
        if "table" in item:
            if item["table"]["name"] != table or item["table"]["family"] != family:
                raise ValueError("unexpected nftables table")
            handle = number(item["table"].get("handle"), 1, (1 << 64) - 1)
        elif "chain" in item and item["chain"]["name"] == marker and not item["chain"].get("hook"):
            owned = True
        elif "chain" in item and item["chain"]["name"] in chains:
            continue
        elif family == "ip6" and "set" in item and re.fullmatch("v6_[a-f0-9]+", item["set"]["name"]):
            continue
        elif "rule" in item:
            rule = item["rule"]
            match = re.fullmatch(prefix + r"([0-9A-F]{1,8})", rule.get("comment", ""))
            if not match or rule["chain"] not in chains:
                raise ValueError("unmanaged rule in the reserved firewall table")
            for part in rule["expr"]:
                counter = part.get("counter")
                if isinstance(counter, dict):
                    counters["*" + match[1]] = tuple(number(counter[k], 0, (1 << 64) - 1)
                                                      for k in ("packets", "bytes"))
        else:
            raise ValueError("unmanaged object in the reserved firewall table")
    if not owned or not handle:
        raise ValueError("firewall table is not owned by OpenROS")
    return handle, counters


def _apply_firewall(tables, family="ip6"):
    table, marker, _ = NFT_TABLES[family]
    paths = FAMILIES[family]
    current, counters = _nft_snapshot(family)
    lines = []
    # Delete by the inspected kernel handle. A replacement table under the
    # same name must cause the transaction to fail, never be overwritten.
    if current:
        lines.append(f"delete table {family} handle {current}")
    groups, rules, used = {}, [], set()
    for entry in (tables.get(LIST, []) if family == "ip6" else []):
        if not entry["disabled"]:
            groups.setdefault(entry["list"], []).append(_network(entry["address"]))
    for path in HOOKS:
        if path not in paths:
            continue
        for rule in tables.get(path, []):
            if rule["disabled"]:
                continue
            for field in ("src-address-list", "dst-address-list"):
                if field in rule:
                    groups.setdefault(rule[field].removeprefix("!"), [])
            used.add((path, rule["chain"]))
            rules.append((path, rule))
    if groups or rules:
        lines.extend([f"create table {family} {table}", f"add chain {family} {table} {marker}"])
        for label, addresses in groups.items():
            target = f"ip6 {table} {_set(label)}"
            lines.append(f"add set {target} {{ type ipv6_addr; flags interval; }}")
            if addresses:
                values = ", ".join(map(str, ip.collapse_addresses(addresses)))
                lines.append(f"add element {target} {{ {values} }}")
        for path, chain in sorted(used):
            kind, hook, priority = HOOKS[path][chain]
            lines.append(f"add chain {family} {table} {_chain(path, chain)} {{ type {kind} hook {hook} "
                         f"priority {priority}; policy accept; }}")
            if path == NAT and chain == "srcnat":
                lines.append(f"add rule {family} {table} {_chain(path, chain)} "
                             f'ipsec out reqid 805306368-1073741823 return comment "{NFT_TABLES[family][2]}0"')
        for path, row in rules:
            expr = _rule(path, row, counters.get(row[".id"], (0, 0)))
            lines.append(f"add rule {family} {table} {_chain(path, row['chain'])} {expr}")
    if lines:
        command("nft", "-f", "-", stdin="\n".join(lines) + "\n")


def _apply_ipv4(tables):
    _apply_firewall(tables, "ip")


def _apply_bridge(tables):
    _apply_firewall(tables, "bridge")


def _seconds(s):
    if str(s).isdecimal():
        return number(s, 0, 0xffffffff)
    if s in ("infinity", "infinite"):
        return 0xffffffff
    if re.fullmatch(r"\d{1,7}:[0-5]\d:[0-5]\d", s):
        h, m, seconds = map(int, s.split(":"))
        value = h * 3600 + m * 60 + seconds
    else:
        match = re.fullmatch(r"(?:(\d+)w)?(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?", s)
        if not match or not s:
            raise ValueError("invalid ND lifetime")
        value = sum(int(n or 0) * scale for n, scale in zip(match.groups(), (604800, 86400, 3600, 60, 1)))
    return number(value, 0, 0xffffffff)


def _interval(text):
    parts = text.split("-")
    if len(parts) != 2:
        raise ValueError("RA interval must specify minimum and maximum")
    low, high = map(_seconds, parts)
    if not (4 <= high <= 1800 and 3 <= low <= high * .75):
        raise ValueError("expected RA maximum 4..1800s and minimum 3s to 75% of maximum")
    return low, high


def _validate_nd(item):
    low, high = _interval(item["ra-interval"])
    number(item["ra-delay"], 1, low)
    if item["ra-preference"] not in ("low", "medium", "high"):
        raise ValueError("invalid RA preference")
    number(item["hop-limit"], 0, 255)
    number(item.get("reachable-time", 0), 0, 3600)
    number(item.get("retransmit-interval", 0), 0, 4294967)
    if item["ra-lifetime"]:
        number(item["ra-lifetime"], high, 9000)
    if item.get("mtu"):
        number(item["mtu"], 1280, 65535)
    mode = item["advertise-dns"]
    if mode not in ("yes", "no", "self"):
        raise ValueError("advertise-dns must be yes, no or self")
    if "dns-servers" in item:
        nameservers = [_host(a.strip()) for a in item["dns-servers"].split(",")]
        if len(nameservers) > 3 or len(nameservers) != len(set(nameservers)):
            raise ValueError("provide one to three distinct IPv6 DNS servers")
        item["dns-servers"] = ",".join(nameservers)
    elif mode == "yes":
        raise ValueError("advertise-dns=yes requires explicit IPv6 DNS servers")


def _prefix_settings(row):
    valid = _seconds(row["valid-lifetime"])
    preferred = _seconds(row["preferred-lifetime"])
    if preferred > valid or not valid:
        raise ValueError("preferred lifetime cannot exceed a positive valid lifetime")
    if "prefix" in row:
        prefix = _network(row["prefix"])
        if (not prefix.prefixlen or prefix.network_address.is_multicast or prefix.network_address.is_link_local
                or prefix.network_address.is_unspecified):
            raise ValueError("expected an IPv6 unicast prefix")
        if row["autonomous"] and prefix.prefixlen != 64:
            raise ValueError("SLAAC requires a /64 prefix")
    return tuple("infinity" if n == 0xffffffff else str(n) for n in (valid, preferred))


def _device(dev):
    name(dev)
    if dev in ("lo", "all", "default"):
        raise ValueError("specify one non-loopback network interface")
    return dev


def _local_dns(dev):
    devices = json.loads(command("ip", "-j", "-6", "address", "show", "dev", _device(dev)))
    valid = [addr for link in devices for addr in link.get("addr_info", [])
             if not addr.get("tentative") and not addr.get("dadfailed") and "local" in addr]
    if not valid:
        raise ValueError("no IPv6 address available for advertise-dns=self")
    return _host(min(valid, key=lambda row: row.get("scope") != "global")["local"])


def _ra_config(tables):
    lines = []
    default = tables.get(DEFAULT, [PREFIX_DEFAULTS])[0]
    flag = lambda value: "on" if value else "off"
    for item in tables.get(ND, []):
        if item["disabled"]:
            continue
        dev = _device(item["interface"])
        if not (Path("/sys/class/net") / dev).exists():
            raise ValueError("no such IPv6 interface: " + dev)
        low, high = _interval(item["ra-interval"])
        options = {
            "AdvSendAdvert": "on", "IgnoreIfMissing": "off", "MinRtrAdvInterval": low,
            "MaxRtrAdvInterval": high, "MinDelayBetweenRAs": item["ra-delay"],
            "AdvDefaultPreference": item["ra-preference"], "AdvDefaultLifetime": item["ra-lifetime"],
            "AdvCurHopLimit": item["hop-limit"], "AdvSourceLLAddress": flag(item["advertise-mac-address"]),
            "AdvManagedFlag": flag(item["managed-address-configuration"]),
            "AdvOtherConfigFlag": flag(item["other-configuration"]),
            "AdvReachableTime": item.get("reachable-time", 0) * 1000,
            "AdvRetransTimer": item.get("retransmit-interval", 0) * 1000,
        }
        if item.get("mtu"):
            if item["mtu"] > int((Path("/sys/class/net") / dev / "mtu").read_text()):
                raise ValueError("advertised MTU exceeds interface MTU")
            options["AdvLinkMTU"] = item["mtu"]
        lines.append(f"interface {dev} {{")
        lines.extend(f"    {key} {value};" for key, value in options.items())
        for prefix in tables.get(PREFIX, []):
            if prefix["interface"] != dev or prefix["disabled"]:
                continue
            row = {**default, **prefix}
            valid, preferred = _prefix_settings(row)
            lines.extend([f"    prefix {row['prefix']} {{",
                          "        AdvOnLink " + flag(row["on-link"]) + ";",
                          "        AdvAutonomous " + flag(row["autonomous"]) + ";",
                          f"        AdvValidLifetime {valid};", f"        AdvPreferredLifetime {preferred};",
                          "    };"])
        if item["advertise-dns"] != "no":
            dns = (_local_dns(dev) if item["advertise-dns"] == "self"
                   else " ".join(item["dns-servers"].split(",")))
            lines.append(f"    RDNSS {dns} {{ AdvRDNSSLifetime {3 * high}; }};")
        lines.append("};")
    return "\n".join(lines) + "\n" if lines else ""


def _radvd(signal_number=None):
    """A pidfile alone cannot establish ownership after process ID reuse."""
    pidfile, config = RUN / "radvd.pid", RUN / "radvd.conf"
    try:
        pid = number(pidfile.read_text().strip(), 2, 1 << 24)
        fd = os.pidfd_open(pid)
    except (FileNotFoundError, ProcessLookupError):
        return False
    try:
        proc = Path("/proc") / str(pid)
        cmdline = (proc / "cmdline").read_bytes().split(b"\0")
        if (Path(os.readlink(proc / "exe")).name != "radvd"
                or os.fsencode(config) not in cmdline or os.fsencode(pidfile) not in cmdline):
            raise ValueError("refusing to signal an unrelated process")
        if signal_number is not None:
            signal.pidfd_send_signal(fd, signal_number)
        return True
    except (FileNotFoundError, ProcessLookupError):
        return False
    finally:
        os.close(fd)


def _apply_ra(tables):
    content = _ra_config(tables)
    config, pidfile = RUN / "radvd.conf", RUN / "radvd.pid"
    active = _radvd()
    if not content:
        if active:
            _radvd(signal.SIGTERM)
            for _ in range(80):
                if not _radvd():
                    break
                time.sleep(.025)
            else:
                raise ValueError("router advertisement daemon did not stop")
        config.unlink(missing_ok=True)
        return
    if not active and Path("/run/radvd.pid").exists():
        raise ValueError("another radvd instance is configured")
    staged = RUN / "radvd.pending"
    try:
        atomic(staged, content)
        command("radvd", "-c", "-C", staged)
        staged.replace(config)
    finally:
        staged.unlink(missing_ok=True)
    if active and _radvd(signal.SIGHUP):
        return
    pidfile.unlink(missing_ok=True)
    command("radvd", "-m", "syslog", "-C", config, "-p", pidfile)
    for _ in range(40):
        if _radvd():
            return
        time.sleep(.025)
    raise ValueError("router advertisement daemon did not start")


def _proxies():
    entries = set()
    for line in command("ip", "-6", "neigh", "show", "proxy").splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[1] != "dev":
            raise ValueError("unexpected NDP proxy listing")
        entries.add((fields[2], str(ip.IPv6Address(fields[0]))))
    return entries


def _apply_proxy(tables):
    """Own exact proxy entries by interface index. Never replace a kernel entry."""
    target = RUN / "proxy.json"
    previous = json.loads(target.read_text()) if target.exists() else {}
    wanted = {}
    for row in tables.get(PROXY, []):
        if not row["disabled"]:
            wanted.setdefault(row["interface"], set()).add(row["address"])
    if not wanted and not previous:
        return
    live = _proxies()
    ledger, actions, undo = {}, [], []
    for dev in sorted(wanted.keys() | previous.keys()):
        _device(dev)
        desired = wanted.get(dev, set())
        try:
            index = socket.if_nametoindex(dev)
        except OSError:
            if not desired:
                continue
            raise ValueError("NDP proxy interface does not exist") from None
        old = previous.get(dev, {})
        if old.get("index") != index:
            old = {}
        current = {addr for nic, addr in live if nic == dev}
        ours = current & {_host(addr) for addr in old.get("addresses", [])}
        foreign = current - ours
        if foreign & desired:
            raise ValueError("an unmanaged NDP proxy already exists for this address")
        switch = Path("/proc/sys/net/ipv6/conf") / dev / "proxy_ndp"
        enabled = switch.read_text().strip() == "1"
        if desired and not enabled and foreign:
            raise ValueError("enabling proxy NDP would also activate unmanaged entries")
        for addr in sorted(ours - desired):
            actions.append(("del", dev, addr))
        for addr in sorted(desired - ours):
            actions.append(("add", dev, addr))
        if desired:
            if not enabled:
                actions.append(("sysctl", switch, "1"))
            ledger[dev] = {"index": index, "addresses": sorted(desired),
                           "restore": old.get("restore", False) or not enabled}
        elif old.get("restore") and enabled and not foreign:
            actions.append(("sysctl", switch, "0"))

    def perform(action, dev, value):
        if action == "sysctl":
            dev.write_text(value + "\n")
            return "sysctl", dev, "0" if value == "1" else "1"
        command("ip", "-6", "neigh", action, "proxy", value, "dev", dev)
        return "del" if action == "add" else "add", dev, value

    try:
        for task in actions:
            undo.append(perform(*task))
        atomic(target, json.dumps(ledger))
    except (OSError, ValueError, subprocess.SubprocessError):
        failed = False
        for task in reversed(undo):
            try:
                perform(*task)
            except (OSError, ValueError, subprocess.SubprocessError):
                failed = True
        if failed:
            raise ValueError("NDP proxy rollback incomplete, inspect the affected interface") from None
        raise


RA_SYSCTLS = Path("/proc/sys/net/ipv6/conf")


def _ra_inputs(row):
    from openros_rdnss import links
    links(row)
    result = {}
    if "ra-route-distance" in row:
        result["ra_defrtr_metric"] = str(number(row["ra-route-distance"], 1, 255))
    if "ra-ignored-options" in row:
        if row["ra-ignored-options"] not in ("dns", "mtu", "mtu,dns", "dns,mtu", "none"):
            raise ValueError("Choose dns, mtu, dns,mtu or none")
        result["accept_ra_mtu"] = "0" if "mtu" in row["ra-ignored-options"].split(",") else "1"
    return result


def _ra_targets():
    # Linux consults the per-link value, with default copied on link creation.
    yield RA_SYSCTLS / "default"
    for dev in sorted(RA_SYSCTLS.iterdir()):
        if dev.name not in ("all", "default", "lo") and dev.is_dir():
            yield dev


def _restore_ra_inputs(changed):
    failed = False
    for path, previous in reversed(changed):
        try:
            path.write_text(previous + "\n")
        except FileNotFoundError:
            if path.parent.exists():
                failed = True
        except OSError:
            failed = True
    if failed:
        raise ValueError("Check IPv6 per-interface RA settings after incomplete rollback")


def _apply_ra_inputs(tables):
    from openros_rdnss import publish
    values = _ra_inputs(tables[ND_SETTINGS][0])
    changed = []
    try:
        for directory in _ra_targets():
            for knob, value in values.items():
                path = directory / knob
                previous = path.read_text().strip()
                if previous == value:
                    continue
                path.write_text(value + "\n")
                changed.append((path, previous))
                if path.read_text().strip() != value:
                    raise ValueError("Kernel declined the requested IPv6 RA policy")
        publish(tables[ND_SETTINGS][0])
    except (ValueError, OSError):
        _restore_ra_inputs(changed)
        raise
    return changed


def _incoming_view(rows):
    import openros_rdnss as rdnss
    from openros_dns_proxy import control
    row = dict(rows[0]) if rows else {}
    row.setdefault("ra-dns-interfaces", "none")
    row["ra-dns-status"] = "disabled"
    if rdnss.links(row):
        try:
            learned = control("ra")
            row["dynamic-dns-servers"] = ",".join(learned["servers"])
            row["dynamic-search-list"] = ",".join(learned.get("domains",()))
            row["ra-dns-status"] = ("unavailable" if not learned["available"] else
                                    "active" if learned["servers"] or learned.get("domains") else "waiting")
        except (ValueError, OSError):
            row["ra-dns-status"] = "unavailable"
    metric = (RA_SYSCTLS / "default/ra_defrtr_metric").read_text().strip()
    mtu = (RA_SYSCTLS / "default/accept_ra_mtu").read_text().strip()
    overrides = []
    for directory in _ra_targets():
        try:
            if ((directory / "ra_defrtr_metric").read_text().strip() != metric
                    or (directory / "accept_ra_mtu").read_text().strip() != mtu):
                overrides.append(directory.name)
        except FileNotFoundError:
            continue
    return [{**row, "default-metric": int(metric), "default-accept-mtu": mtu == "1",
             "overrides": ",".join(overrides)}]


def _row(path, item):
    if not isinstance(item, dict) or not re.fullmatch(r"\*[0-9A-F]{1,8}", str(item.get(".id", ""))):
        raise ValueError("invalid IPv6 record ID")
    row = {".id": item[".id"]}
    schema = {field.lstrip("*?!#"): field for field in SCHEMAS[path][1].split() if not field.startswith("!")}
    if item.keys() - schema.keys() - {".id"}:
        raise ValueError("unsupported or read-only IPv6 property")
    for key, field in schema.items():
        raw = item.get(key)
        if raw is None or raw == "":
            if "*" in field:
                raise ValueError("missing " + key)
            continue
        if "?" in field:
            row[key] = raw if type(raw) is bool else yes(str(raw).lower())
        elif "#" in field:
            if path == ND and key in ("ra-delay", "ra-lifetime", "reachable-time", "retransmit-interval"):
                raw = _seconds(str(raw))
            row[key] = number(raw, 0, 0xffffffff)
        else:
            if not isinstance(raw, str) or not raw.isprintable() or len(raw.encode()) > 512:
                raise ValueError("invalid IPv6 property " + key)
            row[key] = raw
    if path not in SINGLE:
        row.setdefault("disabled", False)
    if path in HOOKS:
        if path in IPV4 and row.get("protocol") == "1":
            row["protocol"] = "icmp"
        elif row.get("protocol") in ("icmpv6", "icmp6", "58"):
            row["protocol"] = "ipv6-icmp"
        _rule(path, row)
    elif path == LIST:
        _set(row["list"])
        block = _network(row["address"])
        row["address"] = str(block.network_address) if block.prefixlen == 128 else str(block)
    elif path == DEFAULT:
        row = {**PREFIX_DEFAULTS, **row}
        _prefix_settings(row)
    elif path == ND_SETTINGS:
        if not _ra_inputs(row) and "ra-dns-interfaces" not in row:
            raise ValueError("Specify a route distance or ignored option")
    else:
        _device(row["interface"])
        if path == ND:
            row = {**ND_DEFAULTS, **row}
            _validate_nd(row)
        elif path == PREFIX:
            row["prefix"] = str(_network(row["prefix"]))
        elif path == PROXY:
            row["address"] = _host(row["address"])
    return row


def validate_settings(data):
    """Pure schema and dependency validation for disk replay and backup import."""
    if (not isinstance(data, dict) or data.keys() != {"next_id", "tables"} or
            type(data["next_id"]) is not int or not 1 <= data["next_id"] <= 0xffffffff or
            not isinstance(data["tables"], dict) or data["tables"].keys() - SCHEMAS.keys()):
        raise ValueError("invalid IPv6 configuration")
    tables, ids = {}, set()
    for path, items in data["tables"].items():
        if not isinstance(items, list) or len(items) > 4096 or path in SINGLE and len(items) != 1:
            raise ValueError("invalid IPv6 table size")
        rows = []
        for raw in items:
            row = _row(path, raw)
            rid = row[".id"]
            if (rid in ids or int(rid[1:], 16) >= data["next_id"] or
                    (rid == "*0") != (path == DEFAULT) or rid != f"*{int(rid[1:], 16):X}"):
                raise ValueError("invalid or duplicate IPv6 record ID")
            ids.add(rid)
            rows.append(row)
        tables[path] = rows
    if len(ids) > 8192:
        raise ValueError("too many IPv6 entries")
    tables.setdefault(DEFAULT, [{".id": "*0", **PREFIX_DEFAULTS}])
    for path, keys in ((ND, ("interface",)), (PREFIX, ("interface", "prefix")),
                       (PROXY, ("interface", "address")), (LIST, ("list", "address"))):
        values = [tuple(row[key] for key in keys) for row in tables.get(path, [])]
        if len(set(values)) != len(values):
            raise ValueError("duplicate IPv6 entry")
    devices = {row["interface"] for row in tables.get(ND, [])}
    for row in tables.get(PREFIX, []):
        if row["interface"] not in devices:
            raise ValueError("each prefix requires a configured ND interface")
        _prefix_settings({**tables[DEFAULT][0], **row})
    return {"next_id": data["next_id"], "tables": tables}


def _load():
    raw = json.loads(STATE.read_text()) if STATE.is_file() else {"next_id": 1, "tables": {}}
    return validate_settings(raw)


@contextmanager
def _lock():
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (RUN / "configuration.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def read(path):
    if path not in SCHEMAS:
        raise ValueError("unsupported IPv6 path")
    with _lock():
        tables = _load()["tables"]
        rows = tables.get(path, [])
        if path in HOOKS:
            family = next(family for family, members in FAMILIES.items() if path in members)
            stats = _nft_snapshot(family)[1] if any(not r["disabled"] for r in rows) else {}
            for row in rows:
                if row["disabled"] or row[".id"] in stats:
                    row["packets"], row["bytes"] = stats.get(row[".id"], (0, 0))
        elif path == ND:
            active = bool(rows) and _radvd()
            for row in rows:
                row["running"] = active and not row["disabled"] and (Path("/sys/class/net") / row["interface"]).exists()
        elif path == ND_SETTINGS:
            return _incoming_view(rows)
        elif path == PREFIX:
            rows = [{**tables[DEFAULT][0], **r} for r in rows]
        elif path == PROXY:
            active = _proxies() if rows else set()
            for row in rows:
                row["running"] = not row["disabled"] and (row["interface"], row["address"]) in active
        return rows


def _selected(path, rows, attrs):
    selectors = [str(attrs.pop(key)) for key in (".id", "id", "numbers") if key in attrs]
    if path in SINGLE and not selectors:
        return rows[0]
    if len(selectors) != 1:
        raise ValueError("expected one IPv6 record ID")
    ref = selectors[0]
    for i, row in enumerate(rows):
        if ref.upper() == row[".id"] or ref == str(i):
            return row
    raise ValueError("no such IPv6 entry")


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split() or not isinstance(attrs, dict):
        raise ValueError("unsupported IPv6 operation")
    attrs = attrs.copy()
    with _lock():
        before = _load()
        data = copy.deepcopy(before)
        rows = data["tables"].setdefault(path, [])
        if path == ND_SETTINGS:
            if any(v in ("", None) for v in attrs.values()):
                raise ValueError("Use ra-ignored-options=none to accept advertised MTU")
            if not rows:
                rows.append({".id": f"*{data['next_id']:X}"})
                data["next_id"] += 1
        if verb == "add":
            if attrs.keys() & {".id", "id", "numbers"}:
                raise ValueError("cannot select an ID when adding an IPv6 entry")
            row = {".id": f"*{data['next_id']:X}", **attrs}
            data["next_id"] += 1
            rows.append(row)
        else:
            row = _selected(path, rows, attrs)
            if verb == "move":
                if set(attrs) != {"destination"}:
                    raise ValueError("Supply a destination rule or end")
                dest = attrs["destination"]
                target = None if dest == "end" else _selected(path, rows, {".id": dest})
                if target is row:
                    return row
                rows.remove(row)
                rows.insert(len(rows) if target is None else rows.index(target), row)
            elif verb != "set" and attrs:
                raise ValueError("unexpected IPv6 parameters")
            elif verb == "set":
                if not attrs:
                    raise ValueError("expected at least one property")
                row.update(attrs)
            elif verb == "remove":
                rows.remove(row)
            else:
                row["disabled"] = verb == "disable"
        data = validate_settings(data)
        encoded = json.dumps(data, separators=(",", ":"))
        if len(encoded.encode()) > 2 << 20:
            raise ValueError("IPv6 settings exceed 2 MiB")
        if path == ND_SETTINGS:
            from openros_rdnss import publish
            old = (before["tables"].get(ND_SETTINGS) or [{}])[0]
            changes = []
            try:
                changes = _apply_ra_inputs(data["tables"])
                atomic(STATE, encoded + "\n")
            except (OSError, ValueError):
                if _load() != data:
                    publish(old)
                    _restore_ra_inputs(changes)
                raise
            return data["tables"][path][0]
        if path in FIREWALL:
            apply = _apply_firewall
        elif path in IPV4:
            apply = _apply_ipv4
        elif path in BRIDGE:
            apply = _apply_bridge
        else:
            apply = _apply_ra if path in RA else _apply_proxy
        try:
            apply(data["tables"])
        except (OSError, ValueError, subprocess.SubprocessError):
            # nft transactions are atomic and proxy edits unwind individually.
            # radvd may already have taken the new configuration on a failure.
            if path in RA and (RUN / "radvd.conf").is_file():
                _apply_ra(before["tables"])
            raise
        try:
            atomic(STATE, encoded + "\n")
        except OSError:
            apply(_load()["tables"])
            raise
        if verb == "remove":
            return {".id": row[".id"], "removed": True}
        return next(r for r in data["tables"][path] if r[".id"] == row[".id"])


def boot_bridge():
    """Install frame policy before any managed port joins a bridge."""
    if STATE.is_file():
        with _lock():
            tables = _load()["tables"]
            if any(tables.get(path) for path in BRIDGE):
                _apply_bridge(tables)


def boot(*, include_bridge=True):
    """No default rules, advertisements or proxy entries on an unconfigured router."""
    if not STATE.is_file():
        return
    with _lock():
        tables = _load()["tables"]
        errors = []
        for apply, paths in ((_apply_firewall, FIREWALL), (_apply_ipv4, IPV4), (_apply_bridge, BRIDGE),
                             (_apply_ra_inputs, (ND_SETTINGS,)), (_apply_ra, (ND, PREFIX)), (_apply_proxy, (PROXY,))):
            if paths == BRIDGE and not include_bridge:
                continue
            if not any(tables.get(path) for path in paths):
                continue
            try:
                apply(tables)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                errors.append(str(exc))
        if errors:
            raise ValueError("IPv6 replay: " + ", ".join(errors))
