# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""IPv6 firewall and ND, IPv4 mangle/raw and bridge-level policies."""
from __future__ import annotations

from contextlib import contextmanager, nullcontext
import copy
import fcntl
from functools import lru_cache
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import threading
import time

import openros_bridge_rules as frames
import openros_conntrack as conntrack
import openros_firewall as firewall
import openros_firewall_rules as rules
import openros_ipv6_address as address
from openros_network import atomic, command, name, number, yes

STATE = Path("/etc/openros/ipv6.json")
RUN = Path("/run/openros-ipv6")
# The addresses last found for the DNS names in the address lists.
NAMES = Path("/run/openros-address-list-names6.json")
TABLE6, MARKER6 = "openros_ipv6", "openros_ipv6_owner_v1"
FILTER, NAT, MANGLE, RAW, LIST = ("ipv6/firewall/" + part for part in
                                  ("filter", "nat", "mangle", "raw", "address-list"))
ND = "ipv6/nd"
PREFIX, DEFAULT, PROXY = ND + "/prefix", ND + "/prefix/default", ND + "/proxy"
ND_SETTINGS = ND + "/settings"
SINGLE = {DEFAULT, ND_SETTINGS, conntrack.TRACKING}
# Menus whose numbers and switches can be unset.
CLEARS = {ND, PREFIX}
FIREWALL = (FILTER, NAT, MANGLE, RAW, LIST)
MANGLE4, RAW4 = "ip/firewall/mangle", "ip/firewall/raw"
IPV4 = (MANGLE4, RAW4)
BRIDGE = frames.PATHS
RA = (ND, PREFIX, DEFAULT)
VERBS = "add set remove enable disable"
RULES = {FILTER: (6, "filter"), NAT: (6, "nat"), MANGLE: (6, "mangle"), RAW: (6, "raw"),
         MANGLE4: (4, "mangle"), RAW4: (4, "raw")}


LIFETIMES = "?autonomous ?on-link valid-lifetime preferred-lifetime"
SCHEMAS = {
    **{path: (VERBS, fields) for path, fields in frames.SCHEMAS.items()},
    **{path: (VERBS, rules.schema(*what)) for path, what in RULES.items()},
    LIST: (VERBS, "*list *address timeout ?disabled comment ?dynamic !creation-time"),
    ND: (VERBS, "*interface ra-interval #ra-delay ra-preference #mtu #reachable-time #retransmit-interval "
         "#ra-lifetime #hop-limit dns-servers pref64 ?advertise-mac-address advertise-dns "
         "?managed-address-configuration ?other-configuration ?disabled comment !running !?default"),
    PREFIX: (VERBS, "*interface prefix 6to4-interface " + LIFETIMES + " ?disabled comment !?dynamic !running"),
    DEFAULT: ("set", LIFETIMES),
    ND_SETTINGS: ("set", "#ra-route-distance ra-ignored-options ra-dns-interfaces ?ra-use-search !dynamic-dns-servers !dynamic-search-list "
                  "!ra-dns-status !default-metric !?default-accept-mtu !overrides"),
    PROXY: (VERBS, "*interface *address ?disabled comment !running"),
}
# The tables of the kernel's connections are served here too, but nothing of them is saved with the rules.
OWN = tuple(SCHEMAS)
# The entries that the address lists may have in all.
MOST = 1 << 16
SCHEMAS.update(conntrack.SCHEMAS)
HINTS = {
    **frames.HINTS,
    MANGLE4: "IPv4 only. Marks packets, connections and routes, and changes DSCP, TTL, MSS and priority. Marks have names.",
    RAW4: "IPv4 only. Chains prerouting and output, before connections are tracked. Any other name makes a chain of your own.",
    FILTER: "Chains input, forward and output. Any other name makes a chain that jump leads to. Rules run in their order.",
    NAT: "Use srcnat with masquerade or src-nat, or dstnat with dst-nat or redirect. netmap keeps the host part of an address.",
    RAW: "Chains prerouting and output, before connections are tracked.",
    MANGLE: "Marks packets, connections and routes, and changes DSCP, hop limit, MSS and priority. Marks have names.",
    LIST: "IPv6 hosts and routed prefixes. An entry with a timeout ends by itself. It is not saved, and neither is a dynamic one.",
    ND: "Advertise on one interface, or with interface=all on those that have a prefix to advertise. RA interval uses min-max seconds. Advertise DNS sends the given servers, those of the router, or the router itself.",
    PREFIX: "A prefix is advertised where an ND entry for its interface or for all is on. Autonomous prefixes must be /64. Durations accept seconds, 1w2d or infinity. "
            "With a 6to4 interface the prefix starts with 2002 and the IPv4 address of that interface.",
    DEFAULT: "Lifetime and flag defaults apply to prefixes that omit those settings.",
    ND_SETTINGS: "Select trusted RA-enabled upstream interfaces. Active advertised servers override the default resolver until expiry. Named forwarding rules have priority. RA Use Search explicitly enables advertised suffixes for unqualified script lookups.",
    PROXY: "Proxy a single IPv6 host on one interface. Existing unmanaged Linux proxy entries are preserved.",
    **conntrack.HINTS,
}
HOOKS = {
    **frames.HOOKS,
    **{path: rules.HOOKS[kind] for path, (_, kind) in RULES.items()},
}
RESETS = ("reset-counters", "reset-counters-all")
for _path in HOOKS:
    SCHEMAS[_path] = (" ".join((VERBS, "move", *RESETS)), SCHEMAS[_path][1])
ND_DEFAULTS = {"ra-interval": "200-600", "ra-delay": 3, "ra-preference": "medium",
               "ra-lifetime": 1800, "hop-limit": 0, "advertise-mac-address": True,
               "advertise-dns": "no", "managed-address-configuration": False, "other-configuration": False}
# Until somebody changes it, one entry covers every interface that has a prefix to advertise.
EVERY = {".id": "*FFFFFFFD", "interface": "all", **ND_DEFAULTS, "disabled": False}
# What a prefix is while none is given. It is saved, and nothing of it is advertised.
BLANK = "::/64"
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


@lru_cache(65536)
def _entry(text):
    """What an entry of an address list stands for: a network, or the DNS name whose addresses it takes."""
    try:
        return _network(text)
    except ValueError:
        if not firewall.HOST.fullmatch(text) or not re.search("[A-Za-z]", text):
            raise ValueError("expected an IPv6 address, network or DNS name") from None
    return text.lower().rstrip(".")


def names(tables=None):
    """The DNS names of the enabled entries, or without tables what was last found for each name."""
    if tables is not None:
        return sorted({entry for row in tables.get(LIST, []) if not row["disabled"] for entry in [_entry(row["address"])]
                       if isinstance(entry, str)})
    try:
        return {name: [str(ip.IPv6Address(item)) for item in items] for name, items in json.loads(NAMES.read_text()).items()}
    except (OSError, ValueError, AttributeError, TypeError):
        return {}


def refresh_names():
    """Look up the DNS names in the address lists. Fill the sets again when an answer changed."""
    if not STATE.is_file():
        return False
    wanted, known = names(saved()), names()
    found = {name: firewall._lookup(name, 6) for name in wanted[:64]}
    if found == known:
        return False
    with _lock():
        tables = _load()["tables"]
        atomic(NAMES, json.dumps({name: found[name] for name in names(tables) if name in found}))
        _apply_firewall(tables)
    return True


def _compile(path, row, plan, *, tag="", stats=(0, 0)):
    """The nftables rules of one firewall rule. The writer knows one name for the address of a translation."""
    if "to-address" in row:
        row = {**{key: value for key, value in row.items() if key != "to-address"}, "to-addresses": row["to-address"]}
    return rules.compile_rule(row, RULES[path][1], plan, tag=tag, stats=stats)


def _snapshot6():
    """The handle of our IPv6 table, the counters of its rules and the entries rules put in its lists."""
    items = firewall.contents("ip6 " + TABLE6)
    if not items:
        return None, {}, {}
    if not any(item.get("chain", {}).get("name") == MARKER6 for item in items):
        raise ValueError("firewall table is not owned by OpenROS")
    handle = next(item["table"]["handle"] for item in items if "table" in item)
    return (number(handle, 1, (1 << 64) - 1), *firewall.live(items))


def _apply_firewall(tables):
    current, stats, entries = _snapshot6()
    parts = {path: [row for row in tables.get(path, []) if not row["disabled"]] for path in (FILTER, NAT, MANGLE, RAW)}
    every = [row for rows in parts.values() for row in rows]
    groups, known, timed = {}, names(), [row for row in firewall._timed() if row["family"] == 6]
    for entry in tables.get(LIST, []):
        members = groups.setdefault(entry["list"], [])
        if not entry["disabled"]:
            # A name stands for the addresses last found for it. One not looked up yet adds none.
            what = _entry(entry["address"])
            members.extend(map(_network, known.get(what, [])) if isinstance(what, str) else [what])
    # Delete by the inspected kernel handle. A replacement table under the
    # same name must cause the transaction to fail, never be overwritten.
    lines = [f"delete table ip6 handle {current}"] if current else []
    plan = rules.Plan(6, prefix="v6_", filled=rules.filled_by(every), tables=firewall._routing_for(every))
    plan.real = True
    members = {}
    if groups or timed or every:
        for row in timed:
            groups.setdefault(row["list"], [])
        chains, written = [], []
        for path, rows in parts.items():
            kind = RULES[path][1]
            for chain, (hook_kind, hook, priority) in rules.HOOKS[kind].items():
                if any(row["chain"] == chain for row in rows):
                    chains.append(f"{rules.chain_name(kind, chain)} {{ type {hook_kind} hook {hook} "
                                  f"priority {priority}; policy accept; }}")
                    if chain == "srcnat":
                        written.append(f"nat_srcnat ipsec out reqid 805306368-1073741823 return")
            chains += [rules.chain_name(kind, chain) for chain in firewall.own_chains(kind, rows)]
            for row in rows:
                tag = "v" + row[".id"][1:]
                written += [f"{rules.chain_name(kind, row['chain'])} {text}"
                            for text in _compile(path, row, plan, tag=tag, stats=stats.get(tag, (0, 0)))]
        members = rules.members(plan.groups)
        table = "ip6 " + TABLE6
        lines += [f"create table {table}", f"add chain {table} {MARKER6}", *(f"add chain {table} {chain}" for chain in chains),
                  *firewall.write_table(table, plan, groups, timed, entries, members),
                  *(f"add rule {table} {text}" for text in written)]
        if every and conntrack.mode() == "auto":
            lines += firewall.followed(table)
    firewall._routes(6, plan)
    firewall.complete(6, {"ip6 " + TABLE6: plan}, lambda: lines and command("nft", "-f", "-", stdin="\n".join(lines) + "\n"))
    firewall._remember(6, {"ip6 " + TABLE6: plan}, members, every)


def _apply_ipv4(tables):
    firewall._apply(firewall._load(), {"mangle": tables.get(MANGLE4, []), "raw": tables.get(RAW4, [])})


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
        if len(nameservers) > 16 or len(nameservers) != len(set(nameservers)):
            raise ValueError("provide at most 16 distinct IPv6 DNS servers")
        item["dns-servers"] = ",".join(nameservers)
    if "pref64" in item:
        blocks = [_network(a.strip()) for a in item["pref64"].split(",")]
        if len(blocks) > 8 or any(block.prefixlen not in (32, 40, 48, 56, 64, 96) or block.network_address.is_unspecified for block in blocks):
            raise ValueError("a NAT64 prefix has 32, 40, 48, 56, 64 or 96 bits")
        item["pref64"] = ",".join(map(str, dict.fromkeys(blocks)))


def _prefix_settings(row):
    valid = _seconds(row["valid-lifetime"])
    preferred = _seconds(row["preferred-lifetime"])
    if preferred > valid or not valid:
        raise ValueError("preferred lifetime cannot exceed a positive valid lifetime")
    if "6to4-interface" in row:
        _device(row["6to4-interface"])
        prefix = _network(row["prefix"])
        if int(prefix.network_address) >> 80 or prefix.prefixlen < 48:
            raise ValueError("The 6to4 interface gives the first 48 bits of the prefix. Leave them zero")
    if "prefix" in row and row["prefix"] != BLANK and "6to4-interface" not in row:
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


def _up(dev):
    try:
        return (Path("/sys/class/net") / dev / "carrier").read_text().strip() == "1"
    except OSError:
        return False  # there is no such link, or it is off


def _local_dns(dev):
    devices = json.loads(command("ip", "-j", "-6", "address", "show", "dev", _device(dev)))
    valid = [addr for link in devices for addr in link.get("addr_info", [])
             if not addr.get("tentative") and not addr.get("dadfailed") and "local" in addr]
    if not valid:
        raise ValueError("no IPv6 address available for advertise-dns=self")
    return _host(min(valid, key=lambda row: row.get("scope") != "global")["local"])


def _resolvers():
    """The IPv6 resolvers the router asks itself."""
    from openros_network import load
    return [server for server in load()["dns"].get("servers", []) if ":" in server and "%" not in server
            and not ip.IPv6Address(server).is_loopback]


def _announced(tables):
    """The prefixes of the addresses that ask for it, by interface, without those that have an entry of their own."""
    own = {(row["interface"], row["prefix"]) for row in tables.get(PREFIX, [])}
    default = tables.get(DEFAULT, [PREFIX_DEFAULTS])[0]
    return [{**{key: value for key, value in default.items() if key != ".id"}, "interface": dev, "prefix": str(block), "disabled": False,
             "autonomous": default["autonomous"] and block.prefixlen == 64}
            for dev, block in address.advertised(tables) if (dev, str(block)) not in own]


def _prefixes(tables):
    """The prefixes to advertise: those of the entries that are on and have one, then those of the addresses."""
    return [row for row in [*tables.get(PREFIX, []), *_announced(tables)]
            if not row["disabled"] and (row["prefix"] != BLANK or "6to4-interface" in row)]


def _senders(tables, strict):
    """The interfaces that send advertisements, each with its settings. An entry of an interface wins over the one for all."""
    rows = tables.get(ND, [EVERY])
    named = {row["interface"] for row in rows}
    for row in rows:
        if row["disabled"] or row["interface"] == "all":
            continue
        if (Path("/sys/class/net") / _device(row["interface"])).exists():
            yield row
        elif strict:
            raise ValueError("no such IPv6 interface: " + row["interface"])
    every = next((row for row in rows if row["interface"] == "all" and not row["disabled"]), None)
    if every:
        for dev in dict.fromkeys(row["interface"] for row in _prefixes(tables)):
            if dev not in named and (Path("/sys/class/net") / _device(dev)).exists():
                yield {**every, "interface": dev}


def _ra_config(tables, strict=True):
    lines = []
    default = tables.get(DEFAULT, [PREFIX_DEFAULTS])[0]
    flag = lambda value: "on" if value else "off"
    prefixes = _prefixes(tables)
    for item in _senders(tables, strict):
        dev = item["interface"]
        low, high = _interval(item["ra-interval"])
        options = {
            "AdvSendAdvert": "on", "IgnoreIfMissing": "on", "MinRtrAdvInterval": low,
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
        for prefix in prefixes:
            if prefix["interface"] != dev:
                continue
            row = {**default, **prefix}
            valid, preferred = _prefix_settings(row)
            lines.extend([f"    prefix {row['prefix']} {{",
                          "        AdvOnLink " + flag(row["on-link"]) + ";",
                          "        AdvAutonomous " + flag(row["autonomous"]) + ";",
                          f"        AdvValidLifetime {valid};", f"        AdvPreferredLifetime {preferred};",
                          *([f"        Base6to4Interface {row['6to4-interface']};"] if "6to4-interface" in row else []),
                          "    };"])
        if item["advertise-dns"] != "no":
            dns = ([_local_dns(dev)] if item["advertise-dns"] == "self"
                   else item["dns-servers"].split(",") if "dns-servers" in item else _resolvers())
            if dns:
                lines.append(f"    RDNSS {' '.join(dns)} {{ AdvRDNSSLifetime {3 * high}; }};")
        for block in item.get("pref64", "").split(",") if item.get("pref64") else ():
            lines.append(f"    nat64prefix {block} {{ AdvValidLifetime {min(3 * high, 65528)}; }};")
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


def advertise(tables):
    """Bring the advertisements in line with the addresses. An address must not fail because of them."""
    try:
        _apply_ra(tables, strict=False)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print("IPv6 router advertisements:", exc, file=sys.stderr)


def _apply_ra(tables, strict=True):
    content = _ra_config(tables, strict)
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


def _usual():
    """What the listings call the usual values, where the kernel has others: a default route from an advertisement counts
    as much as a static one, and the neighbor table is larger. Saved settings are applied after this."""
    for directory in _ra_targets():
        try:
            (directory / "ra_defrtr_metric").write_text("1\n")
        except FileNotFoundError:
            pass  # the link went away
    for knob, count in (("gc_thresh3", 8192), ("gc_thresh2", 4096), ("gc_thresh1", 2048)):
        (address.NEIGH / "default" / knob).write_text(f"{count}\n")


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
    if path in RULES:
        return _rule_row(path, item)
    if path in address.TABLES:
        return address.clean(path, item)
    if path in BRIDGE:
        return frames.clean(path, item)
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
    if path == LIST:
        rules.set_name(row["list"])
        if row.keys() & {"timeout"}:
            raise ValueError("an entry with a timeout is not saved")
        block = _entry(row["address"])
        if not isinstance(block, str):
            row["address"] = str(block.network_address) if block.prefixlen == 128 else str(block)
    elif path == DEFAULT:
        row = {**PREFIX_DEFAULTS, **row}
        _prefix_settings(row)
    elif path == ND_SETTINGS:
        if not _ra_inputs(row) and "ra-dns-interfaces" not in row:
            raise ValueError("Specify a route distance or ignored option")
    else:
        if path != ND or row["interface"] != "all":
            _device(row["interface"])
        if path == ND:
            row = {**ND_DEFAULTS, **row}
            _validate_nd(row)
        elif path == PREFIX:
            row["prefix"] = str(_network(row.get("prefix", BLANK)))
        elif path == PROXY:
            row["address"] = _host(row["address"])
    return row


def _rule_row(path, item):
    """A firewall rule as it is saved, with every property in the form the console shows."""
    family, kind = RULES[path]
    row, known = {".id": item[".id"]}, {"disabled": False, **item}
    if kind == "nat" and "to-addresses" in known:
        known["to-address"] = known.pop("to-addresses")
    aside = known.pop("idle", {})
    schema = {field.lstrip("*?!#") for field in SCHEMAS[path][1].split() if not field.startswith("!")}
    if known.keys() - schema - {".id"} or not isinstance(aside, dict) or aside.keys() - rules.SPARE:
        raise ValueError("unsupported or read-only IPv6 property")
    kept = {}
    for target, given in ((row, known), (kept, aside)):
        for key, value in given.items():
            if key == ".id" or value is None or value == "":
                continue
            if not isinstance(value, bool) and (not str(value).isprintable() or len(str(value).encode()) > 512):
                raise ValueError("invalid IPv6 property " + key)
            target[key] = rules.normal("to-addresses" if key == "to-address" else key, value, family)
    if kept:
        row["idle"] = kept
    rules.settle(row)
    if "chain" not in row:
        raise ValueError("missing chain")
    if "passthrough" in rules.TAKES.get(row.get("action"), ()):
        row.setdefault("passthrough", True)
    _compile(path, row, rules.Plan(family, wide=family == 4, prefix="addr_" if family == 4 else "v6_"))
    return row


def validate_settings(data):
    """Pure schema and dependency validation for disk replay and backup import."""
    if (not isinstance(data, dict) or data.keys() != {"next_id", "tables"} or
            type(data["next_id"]) is not int or not 1 <= data["next_id"] <= 0xffffffff or
            not isinstance(data["tables"], dict) or data["tables"].keys() - {*OWN, *address.TABLES}):
        raise ValueError("invalid IPv6 configuration")
    tables, ids = {}, set()
    for path, items in data["tables"].items():
        if not isinstance(items, list) or len(items) > (MOST if path == LIST else 4096) or path in (*SINGLE, address.SETTINGS) and len(items) != 1:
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
    if len(ids) - len(tables.get(LIST, [])) > 8192:
        raise ValueError("too many IPv6 entries")
    tables.setdefault(DEFAULT, [{".id": "*0", **PREFIX_DEFAULTS}])
    for path, keys in ((ND, ("interface",)), (PREFIX, ("interface", "prefix")),
                       (PROXY, ("interface", "address")), (LIST, ("list", "address"))):
        values = [tuple(row[key] for key in keys) for row in tables.get(path, [])]
        if len(set(values)) != len(values):
            raise ValueError("duplicate IPv6 entry")
    address.check(tables)
    for row in tables.get(PREFIX, []):
        _prefix_settings({**tables[DEFAULT][0], **row})
    return {"next_id": data["next_id"], "tables": tables}


# The text of the file whose contents were found in order. A list of thousands is read again with every change.
_sound = None


# The settings of this thread's together(), while it runs.
_open = threading.local()


def _load():
    global _sound
    if getattr(_open, "data", None) is not None:
        return _open.data
    if not STATE.is_file():
        return validate_settings({"next_id": 1, "tables": {}})
    text = STATE.read_text()
    raw = json.loads(text)
    if text == _sound:
        return raw
    data = validate_settings(raw)
    if data == raw:
        _sound = text
    return data


def store(before, data, joined=None, apply=None):
    """Save changed address lists or rules that were looked at, and bring the kernel in line with them. apply: for rules in
    other tables than those of IPv6. joined: puts new entries into the table that is there, and tells whether that was enough."""
    global _sound
    apply = apply or _apply_firewall
    if len(data["tables"].get(LIST, ())) > MOST:
        raise ValueError("too many IPv6 entries")
    try:
        if not (joined and joined()):
            apply(data["tables"])
    except firewall.native.Unloaded:
        apply(before["tables"])
        raise
    text = json.dumps(data, separators=(",", ":")) + "\n"
    try:
        atomic(STATE, text)
    except OSError:
        apply(before["tables"])
        raise
    _sound = text if _sound is not None else None


@contextmanager
def _lock():
    if getattr(_open, "data", None) is not None:
        yield  # together() has it.
        return
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (RUN / "configuration.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


@contextmanager
def together(path):
    """Around several changes of the rules of one menu. The kernel gets them with one load when the block ends, and refuses all
    of them or none. What was changed before an error in the block stays changed."""
    if getattr(_open, "data", None) is not None:
        yield
        return
    from openros_safemode import consistent
    ipv4 = path in IPV4
    with consistent(), _lock():
        before = _open.data = _load()
        try:
            yield
        finally:
            data, _open.data = _open.data, None
            if data != before:
                data = validate_settings(data)
                with firewall.applying() if ipv4 else nullcontext():
                    store(before, data, apply=_apply_ipv4 if ipv4 else None)


def saved():
    """The saved tables, read without the lock of this module. The IPv4 tables are written with it from elsewhere."""
    return _load()["tables"]


def follow(renamed, old, new):
    """Give an interface list or a routing table its new name in the rules kept here."""
    with _lock():
        data = _load()
        tables = data["tables"]
        moved = [path for path in (*RULES, *BRIDGE) if renamed(tables.get(path, []))]
        for row in tables.get(address.SETTINGS, []):
            if row.get("accept-router-advertisements-on") == old:
                row["accept-router-advertisements-on"] = new
                moved.append(address.SETTINGS)
        if not moved:
            return
        data = validate_settings(data)
        with firewall.applying():
            if set(moved) & set(IPV4):
                _apply_ipv4(data["tables"])
            if set(moved) & set(FIREWALL):
                _apply_firewall(data["tables"])
            if set(moved) & set(BRIDGE):
                frames.apply(data["tables"])
            atomic(STATE, json.dumps(data, separators=(",", ":")) + "\n")


def refresh():
    with _lock():
        _apply_firewall(_load()["tables"])


def lend(mark, find):
    """Keep the networks of DHCPv6 leases in the address lists for as long as the leases run. mark names who asks for it, and
    find() tells the end of each entry by its list and network, as seconds since the router started."""
    def lent(row):
        return row["family"] == 6 and row.get("comment") == mark
    if not find() and not any(map(lent, firewall._timed())):
        return
    from openros_dns_static import _locked
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    held = _locked([firewall.STATE.with_suffix(".lock"), RUN / "configuration.lock"], 10)
    try:
        saved, wanted = firewall._timed(), find()
        # An entry the administrator made stays as it is.
        kept = [row for row in saved if not lent(row)]
        for row in kept:
            if row["family"] == 6:
                wanted.pop((row["list"], row["address"]), None)
        there = {(row["list"], row["address"]): row for row in saved if lent(row)}
        for (label, network), until in wanted.items():
            row = there.get((label, network))
            if row is None:
                row = {"family": 6, "list": label, "address": network, "since": firewall.boot_time(), "until": until, "comment": mark}
            elif abs(row["until"] - until) > 5:
                row = {**row, "until": until}
            kept.append(row)
        if sorted(map(str, kept)) != sorted(map(str, saved)):
            firewall._write(firewall.TIMED, kept)
            _apply_firewall(_load()["tables"])
    finally:
        for lock in held:
            lock.close()


def refresh_bridges():
    """Bring the rules of the bridges in line with the interface lists they name."""
    if frames.GROUPS.exists():
        with _lock():
            tables = _load()["tables"]
            if frames.moved(tables):
                frames.apply(tables)


def read(path):
    if path not in SCHEMAS:
        raise ValueError("unsupported IPv6 path")
    if path in conntrack.SCHEMAS:
        return conntrack.read(path)
    with _lock():
        tables = _load()["tables"]
        rows = tables.get(path, [])
        if path in RULES:
            others = [{**row, "disabled": False} for row in firewall.dynamic("raw")] if path == RAW4 else []
            active = others or any(not r["disabled"] for r in rows)
            stats = ((firewall._live() if path in IPV4 else _snapshot6()[1:])[0]) if active else {}
            for row in rows:
                row["packets"], row["bytes"] = stats.get(("m" if path in IPV4 else "v") + row[".id"][1:], (0, 0))
                row.update({"dynamic": False, "invalid": rules.broken(row)})
                row.pop("idle", None)
            for row in others:
                row["packets"], row["bytes"] = stats.get("m" + row[".id"][1:], (0, 0))
                rows.append({**row, "dynamic": True, "invalid": False})
            if path in IPV4:
                rows = firewall.shown_first(RULES[path][1]) + rows
        elif path in BRIDGE:
            stats = frames.snapshot()[1] if any(not r["disabled"] for r in rows) else {}
            for row in rows:
                broken = frames.broken(row)
                if row["disabled"] or broken or row[".id"] in stats:
                    row["packets"], row["bytes"] = stats.get(row[".id"], (0, 0))
                row.update({"dynamic": False, "invalid": broken})
                row.pop("idle", None)
        elif path == LIST:
            known, own = names(), rows
            rows = [*own, *firewall.passing(6, _snapshot6()[2])]
            # The addresses last found for a name are entries of their own.
            rows += [{".id": firewall.entry_id(row["list"], f"{row['.id']} {found}"), "list": row["list"], "address": found, "dynamic": True,
                      "parent": row[".id"], "comment": row["address"]} for row in own if not row["disabled"]
                     for found in known.get(row["address"].lower().rstrip("."), [])]
        elif path == ND:
            rows = tables.get(path, [dict(EVERY)])
            senders = [row["interface"] for row in _senders(tables, False)] if _radvd() else []
            named = {row["interface"] for row in rows}
            for row in rows:
                row["running"] = bool(set(senders) - named) if row["interface"] == "all" else row["interface"] in senders
                row["default"] = row["interface"] == "all"
        elif path == ND_SETTINGS:
            return _incoming_view(rows)
        elif path == PREFIX:
            rows = [{**tables[DEFAULT][0], **r, "dynamic": False} for r in rows]
            rows += [{**row, ".id": f"*{0x80000000 | n:X}", "dynamic": True} for n, row in enumerate(_announced(tables), 1)]
            # The entry of an interface counts before the one for all.
            entries = {row["interface"]: not row["disabled"] for row in tables.get(ND, [EVERY])}
            up = {dev: _up(dev) and entries.get(dev, entries.get("all", False)) for dev in {row["interface"] for row in rows}}
            for row in rows:
                row["running"] = not row["disabled"] and up[row["interface"]]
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
    if path in conntrack.SCHEMAS:
        return conntrack.change(path, verb, attrs)
    attrs = attrs.copy()
    if verb in RESETS:
        return _reset(path, verb, attrs)
    if path == LIST:
        return _change_list(verb, attrs)
    with _lock():
        before = _load()
        group = getattr(_open, "data", None) is not None
        # Inside together() only this row is looked at. The whole follows at the end.
        data = {**before, "tables": {**before["tables"], path: [dict(item) for item in before["tables"].get(path, [])]}} if group else copy.deepcopy(before)
        rows = data["tables"].setdefault(path, [])
        if path == ND and path not in before["tables"]:
            # The entry for all interfaces is saved with the first change, and then it can be removed too.
            rows.append({**EVERY, ".id": f"*{data['next_id']:X}"})
            data["next_id"] += 1
            if str(attrs.get(".id", "")).upper() == EVERY[".id"]:
                attrs[".id"] = rows[0][".id"]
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
                if dest == row[".id"]:
                    return row
                if dest != "end" and firewall.place(rows, dest):
                    _selected(path, rows, {".id": dest})
                rows.remove(row)
                rows.insert(firewall.place(rows, dest), row)
            elif verb != "set" and attrs:
                raise ValueError("unexpected IPv6 parameters")
            elif verb == "set":
                if not attrs:
                    raise ValueError("expected at least one property")
                row.update(attrs)
                if path in RULES:
                    rules.settle(row, attrs)
                elif path in BRIDGE:
                    frames.settle(row, attrs)
            elif verb == "remove":
                rows.remove(row)
            else:
                row["disabled"] = verb == "disable"
        if not group:
            data = validate_settings(data)
        elif verb != "remove":
            at = next(at for at, item in enumerate(rows) if item is row)
            row = rows[at] = _row(path, row)
        if path in RULES and verb in ("add", "set"):
            rules.check(row)
        elif path in BRIDGE and verb in ("add", "set"):
            frames.check(row)
        if group:
            _open.data = data
            return {".id": row[".id"], "removed": True} if verb == "remove" else next(
                item for item in data["tables"][path] if item[".id"] == row[".id"])
        encoded = json.dumps(data, separators=(",", ":"))
        if len(encoded.encode()) > 8 << 20:
            raise ValueError("IPv6 settings exceed 8 MiB")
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
            apply = frames.apply
        else:
            apply = (lambda tables: _apply_ra(tables, strict=False)) if path in RA else _apply_proxy
        with firewall.applying() if path in IPV4 else nullcontext():
            try:
                kept = next((item for item in data["tables"][path] if item[".id"] == row[".id"]), row)
                if path == ND and verb in ("add", "set", "enable") and not kept["disabled"] and kept["interface"] != "all" \
                        and not (Path("/sys/class/net") / kept["interface"]).exists():
                    raise ValueError("no such IPv6 interface: " + kept["interface"])
                apply(data["tables"])
            except (OSError, ValueError, subprocess.SubprocessError) as failure:
                # nft transactions are atomic and proxy edits unwind individually.
                if isinstance(failure, firewall.native.Unloaded):
                    apply(before["tables"])
                # radvd may already have taken the new configuration on a failure.
                if path in RA and (RUN / "radvd.conf").is_file():
                    _apply_ra(before["tables"], strict=False)
                raise
            try:
                atomic(STATE, encoded + "\n")
            except OSError:
                apply(_load()["tables"])
                raise
        if verb == "remove":
            return {".id": row[".id"], "removed": True}
        return next(r for r in data["tables"][path] if r[".id"] == row[".id"])


def _change_list(verb, attrs):
    """Change an entry of an address list. One with a time to live is not saved."""
    from openros_address_lists import together
    selectors = [str(attrs.pop(key)) for key in (".id", "id", "numbers") if key in attrs]
    if verb == "add" and selectors:
        raise ValueError("cannot select an ID when adding an IPv6 entry")
    if verb != "add" and len(selectors) != 1:
        raise ValueError("expected one IPv6 record ID")
    if verb == "set" and not attrs:
        raise ValueError("expected at least one property")
    if verb not in ("add", "set") and attrs:
        raise ValueError("unexpected IPv6 parameters")
    with together(verb, 6) as lists:
        ident = selectors[0].upper() if selectors else None
        if ident and ident.isdecimal():
            ident = next((key for at, key in enumerate(lists.rows) if at == int(ident)), ident)
        return lists.change(verb, attrs, ident)


def _reset(path, verb, attrs):
    rows = saved().get(path, [])
    if verb == "reset-counters":
        rows = [_selected(path, rows, attrs)]
    if attrs:
        raise ValueError("unexpected IPv6 parameters")
    if path in BRIDGE:
        with _lock():
            frames.apply(saved(), {row[".id"] for row in rows})
        return {"reset": len(rows)}
    firewall.reset({("m" if path in IPV4 else "v") + row[".id"][1:] for row in rows})
    return {"reset": len(rows)}


def boot_bridge():
    """Install frame policy before any managed port joins a bridge."""
    if STATE.is_file():
        with _lock():
            tables = _load()["tables"]
            if any(tables.get(path) for path in BRIDGE):
                frames.apply(tables)


def boot(*, include_bridge=True):
    """No default rules, advertisements or proxy entries on an unconfigured router."""
    conntrack.boot()
    _usual()
    if not STATE.is_file():
        return
    with _lock():
        tables = _load()["tables"]
        errors = []
        for apply, paths in ((_apply_firewall, FIREWALL), (_apply_ipv4, IPV4), (frames.apply, BRIDGE),
                             (_apply_ra_inputs, (ND_SETTINGS,)), (address.apply, address.TABLES),
                             (lambda tables: _apply_ra(tables, strict=False), (ND, PREFIX, address.ADDRESS)), (_apply_proxy, (PROXY,))):
            if paths == BRIDGE and not include_bridge:
                continue
            if not any(tables.get(path) for path in paths):
                continue
            try:
                with firewall.applying() if paths == IPV4 else nullcontext():
                    apply(tables)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                errors.append(str(exc))
        if not include_bridge and frames.moved(tables):
            # The bridges had their rules before the interfaces were there.
            frames.apply(tables)
        if errors:
            raise ValueError("IPv6 replay: " + ", ".join(errors))
