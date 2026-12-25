# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Explicit forwarding policy. Replace only OpenROS-owned nftables tables."""
import ipaddress as ip
import json
import re
import subprocess
import time
import zlib
from datetime import datetime, timezone
from pathlib import Path

import openros_provider as provider
import openros_network as net
import openros_storage as storage
import openros_routing_views as route_views
from openros_dhcp import elapsed
from openros_firewall import _nft
from openros_firewall_rules import moments, utc_offset

CHILD = "ip/kid-control"
DEVICE = CHILD + "/device"
HELPER = "ip/firewall/service-port"
MAPPING = "ip/port-mapping"
ROUTES = "ip/route/routes"
DAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")
SAMPLES = Path("/run/openros-family-counters.json")
OFFSET = Path("/run/openros-family-offset")  # How far the local time of the rules was from UTC.
SIP_PARAMS = Path("/sys/module/nf_conntrack_sip/parameters")
SIP_OWNER = Path("/run/openros-sip-settings.json")
TUR = " ".join("unlimited-rate-" + day for day in DAYS)
HELPERS = {"ftp": ("tcp", 21), "tftp": ("udp", 69), "irc": ("tcp", 6667),
           "sip": ("udp", 5060), "h323": ("tcp", 1720)}
SCHEMAS = {
    CHILD: (provider.EDIT + " pause resume", "*name sun mon tue wed thu fri sat ?disabled ?paused comment "
            "rate-limit pause-duration !pause-till " + TUR),
    DEVICE: (provider.EDIT + " reset-counters", "*name *mac-address user ?disabled !dynamic !ip-address !bytes !packets "
             "!bytes-up !bytes-down !rate-up-down !activity !idle-time"),
    HELPER: ("set enable disable", "+name ports interface ?disabled !protocol ?sip-direct-media sip-timeout "
             "!effective-timeout !effective-direct-media !running !packets !bytes"),
    MAPPING: (provider.EDIT + " reset-counters", "*protocol *#port *to-address *#to-port *interface dst-address "
              "src-address ?disabled description !connections !bytes !running"),
    ROUTES: ("add set remove enable disable", net.ROUTE_SCHEMA + route_views.ROUTE_ATTRIBUTES),
}
HINTS = {
    CHILD: "Hours with access, 08:00-12:00,13h-18h or none. The hours of unlimited rate lift the rate limit within them. Shared upload/download rates in bits/s, e.g. 2M/10M or 3M for both. Set pause duration (e.g. 30m) then Pause. Empty duration pauses until Resume.",
    DEVICE: "Every device the router talks to on its networks, once there is a profile. Give one a name and a user to put it under the hours of a profile. Counts what comes from the Ethernet address of the device and what goes to its IP addresses, denied traffic included. Rate in bit/s since the last look.",
    MAPPING: "IPv4 port forwarding on one ingress interface for local addresses. Starts disabled. Review firewall forward rules separately.",
    HELPER: "Connection tracking helpers. interface takes ingress interfaces, comma separated; empty means all of them. SIP uses UDP and TCP. Its timeout and direct media restriction apply kernel-wide while enabled. Counters cover packets in new connections since rule installation.",
    ROUTES: "Manage IPv4 static routes in main or a named VRF using a gateway, device or blackhole. Static distance and metric share Linux priority. FRR candidates are read-only and show protocol distance, cost and available path attributes.",
}
DEFAULTS = {
    CHILD: {"disabled": False, "paused": False, **dict.fromkeys(DAYS, "00:00-24:00")},
    DEVICE: {"disabled": False}, HELPER: {"disabled": True, "interface": ""},
    MAPPING: {"disabled": True},
}


def _seconds(value, maximum):
    match = re.fullmatch(r"([0-9]{1,3}):([0-5][0-9])(?::([0-5][0-9]))?", value)
    if match:
        h, m, s = match.groups("0")
        total = int(h)*3600 + int(m)*60 + int(s)
    else:
        parts = re.fullmatch(r"(?:(\d{1,2})d)?(?:(\d{1,3})h)?(?:(\d{1,5})m)?(?:(\d{1,6})s)?", value)
        if not parts or not value:
            raise ValueError("Use HH:MM[:SS] or a duration like 2h30m")
        total = sum(int(n) * factor for n, factor in zip(parts.groups("0"), (86400, 3600, 60, 1)))
    if total > maximum:
        raise ValueError("Time exceeds permitted range")
    return total


def _duration(row):
    return _seconds(row.get("pause-duration") or "0s", 7 * 86400)


def _rates(row):
    value = row.get("rate-limit") or "0"
    parts = value.split("/")
    if len(parts) > 2:
        raise ValueError("Expected a single rate or upload/download")
    rates = []
    for item in (parts * 2)[:2]:
        m = re.fullmatch(r"([0-9]{1,12})([kmg]?)(?:bit|bps)?", item.strip().lower())
        if not m:
            raise ValueError("Expected bits/s with optional k, M or G suffix")
        bps = int(m[1]) * 1000 ** ("kmg".find(m[2]) + 1 if m[2] else 0)
        if bps and not 8 <= bps <= 100_000_000_000:
            raise ValueError("Supported rates are 8 bits/s to 100 Gbit/s, or 0 for unlimited")
        rates.append((bps + 7) // 8)
    return rates


def _intervals(text):
    if text in ("", "none"):
        return []
    result = []
    for pair in text.split(","):
        left, _, right = pair.strip().partition("-")
        start, end = _seconds(left, 86400), _seconds(right, 86400)
        if len(result) >= 8 or end <= start or result and result[-1][1] > start:
            raise ValueError("Use up to eight sorted, non-overlapping windows per day")
        result.append((start, end))
    return result


def _portset(value):
    parts = value.split(",")
    if not 1 <= len(parts) <= 16:
        raise ValueError("Use up to sixteen ports")
    return [net.number(p.strip(), 1, 65535) for p in parts]


def _protocols(row):
    return ("udp", "tcp") if row["name"] == "sip" else (HELPERS[row["name"]][0],)


def _sip_options(row):
    if row["name"] != "sip" and {"sip-direct-media", "sip-timeout"} & row.keys():
        raise ValueError("SIP controls apply only to the SIP helper")
    options = {}
    if "sip-direct-media" in row:
        options["sip_direct_media"] = "1" if row["sip-direct-media"] else "0"
    if row.get("sip-timeout"):
        s = row["sip-timeout"]
        seconds = int(s) if s.isdigit() and len(s) <= 5 else _seconds(s, 86400)
        options["sip_timeout"] = str(net.number(seconds, 1, 86400))
    return options


def _interface(dev):
    if net.name(dev) in ("lo", "default", "all"):
        raise ValueError("Choose a specific ingress interface")
    return dev


def _ingress(row):
    if "ports" in row and not row["interface"]:
        return []  # a service helper without an interface follows the connections of all
    names = [_interface(s.strip()) for s in row["interface"].split(",")]
    if len(names)>16 or len(names)!=len(set(names)):
        raise ValueError("Select up to sixteen distinct interfaces")
    return names


def _host(address):
    addr = ip.IPv4Address(address)
    if int(addr) < 1 << 24 or addr.is_reserved or addr.is_loopback or addr.is_multicast or addr.is_link_local:
        raise ValueError("Expected a unicast IPv4 address")
    return addr


def _validate(tables):
    if len(tables[CHILD]) > 128 or len(tables[DEVICE]) > 512 or len(tables[MAPPING]) > 256:
        raise ValueError("Forwarding policy size limit exceeded")
    users = {row["name"] for row in tables[CHILD]}
    for row in tables[CHILD]:
        _rates(row)
        _duration(row)
        if row.get("pause-until") and not row["paused"]:
            raise ValueError("Only a paused profile may have a deadline")
        for key in DAYS:
            _intervals(row[key])
            _intervals(row.get("unlimited-rate-" + key, ""))
    macs = set()
    for row in tables[DEVICE]:
        mac = row["mac-address"].lower()
        if (not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac) or int(mac[:2], 16) & 1
                or mac == "00:00:00:00:00:00" or mac in macs or row.get("user") and row["user"] not in users):
            raise ValueError("Choose a unique unicast MAC and existing child profile")
        macs.add(mac)
    if {r.get("name") for r in tables[HELPER]} != HELPERS.keys():
        raise ValueError("The set of service helpers is fixed")
    used = {}
    for row in tables[HELPER]:
        _sip_options(row)
        devices = set(_ingress(row))
        for port in _portset(row.get("ports", "")):
            if row["disabled"]:
                continue
            for proto in _protocols(row):
                taken = used.setdefault((proto, port), [])
                if any(not devices or not other or devices & other for other in taken):
                    raise ValueError(f"Duplicate helper port {port}")
                taken.append(devices)
    mappings = {}
    for row in tables[MAPPING]:
        if row["protocol"] not in ("tcp", "udp"):
            raise ValueError("Use tcp or udp")
        dev = _interface(row["interface"])
        _host(row["to-address"])
        net.number(row["to-port"], 1, 65535)
        key = dev, row["protocol"], net.number(row["port"], 1, 65535)
        dst = _host(row["dst-address"]) if row.get("dst-address") else None
        src = ip.IPv4Network(row.get("src-address") or "0.0.0.0/0", strict=False)
        if not row["disabled"]:
            for target, origin in mappings.setdefault(key, []):
                if (not target or not dst or target == dst) and src.overlaps(origin):
                    raise ValueError("Overlapping active port mappings")
            mappings[key].append((dst, src))


INTERNAL = {**SCHEMAS, CHILD: (SCHEMAS[CHILD][0], SCHEMAS[CHILD][1] + " #pause-until")}
DB = provider.Database("policy", INTERNAL, DEFAULTS, set(), _validate, initial={
    HELPER: [{"name": k, "ports": "5060,5061" if k == "sip" else str(port)} for k, (_, port) in HELPERS.items()]
})
def _unlimited(user, day):
    """The hours without a rate limit. They open nothing: outside of the hours of the day there is no access."""
    return [(max(a, c), min(b, d)) for a, b in _intervals(user.get("unlimited-rate-" + day, "")) for c, d in _intervals(user.get(day, ""))
            if max(a, c) < min(b, d)]


def state(user, now=None):
    """Whether a user has no access now, and whether the rate limit applies now."""
    now = now or datetime.now()
    day, second = DAYS[(now.weekday() + 1) % 7], now.hour * 3600 + now.minute * 60 + now.second
    paused = user.get("paused") and (not user.get("pause-until") or user["pause-until"] > time.time())
    blocked = bool(paused) or not any(start <= second < end for start, end in _intervals(user.get(day, "")))
    return blocked, not blocked and any(_rates(user)) and not any(start <= second < end for start, end in _unlimited(user, day))


validate_settings = DB.validate_settings


def _tracking(tables):
    if not tables:
        return {}, []
    profiles = {r["name"]: r for r in tables[CHILD] if not r["disabled"]}
    clients = [r for r in tables[DEVICE] if not r["disabled"] and r.get("user") in profiles]
    return profiles,clients


# Counts for every device next to the router, whether or not somebody gave it a name.
SEEN = "inet openros_devices"
SEEN_RULES = [f"add table {SEEN}",
              *(f"add set {SEEN} {name} {{ type {kind}; flags dynamic,timeout; timeout 1d; size 4096; }}"
                for name, kind in (("up", "ether_addr"), ("down4", "ipv4_addr"), ("down6", "ipv6_addr"))),
              f"add chain {SEEN} from {{ type filter hook prerouting priority -310; policy accept; }}",
              f"add chain {SEEN} to {{ type filter hook postrouting priority 90; policy accept; }}",
              f"flush chain {SEEN} from", f"flush chain {SEEN} to",
              f"add rule {SEEN} from update @up {{ ether saddr counter }}",
              # The next hop of a packet for a neighbor is the neighbor, and that of any other is a gateway.
              f"add rule {SEEN} to meta nfproto ipv4 ip daddr != 224.0.0.0/3 update @down4 {{ rt ip nexthop counter }}",
              f"add rule {SEEN} to meta nfproto ipv6 ip6 daddr != ff00::/8 update @down6 {{ rt ip6 nexthop counter }}"]


def _watched(tables):
    return bool(tables[DEVICE]) or any(not row["disabled"] for row in tables[CHILD])


def _seen():
    """{Ethernet or IP address: (bytes, packets)}, or None while nobody counts."""
    try:
        entries = json.loads(_nft("-j", "list", "table", *SEEN.split()))["nftables"]
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return {elem["val"]: (elem["counter"]["bytes"], elem["counter"]["packets"]) for entry in entries
            for item in entry.get("set", {}).get("elem", ()) if "counter" in (elem := item.get("elem", {}))}


def _parental(tables, previous=None):
    table = "inet openros_family"
    profiles,clients = _tracking(tables)
    prior, old_clients = _tracking(previous)
    if not clients:
        return ["destroy table " + table]
    keep = set()
    if old_clients:
        # One nft transaction. Remove references before replacing verdict
        # chains. Keep both the counters and timeout sets for each retained
        # client so an established return path cannot escape a new pause.
        lines = [f"flush chain {table} forward"]
        for user in prior.values():
            for direction,rate in zip(("up","down"),_rates(user)):
                key = direction+"_"+user[".id"][1:]
                lines += [f"flush chain {table} client_{key}", f"delete chain {table} client_{key}"]
                if rate and (not user["paused"] or user.get("pause-until")):
                    lines += [f"flush chain {table} cap_{key}", f"delete chain {table} cap_{key}"]
        identities = {row[".id"]:row["mac-address"].lower() for row in clients}
        for old in old_clients:
            ref = old[".id"][1:]
            if identities.get(old[".id"])==old["mac-address"].lower():
                keep.add(ref)
                continue
            lines += [f"delete counter {table} {prefix}_{ref}" for prefix in ("mac","down")]
            lines += [f"delete set {table} {prefix}_seen_{ref}" for prefix in ("ip","ip6")]
    else:
        lines = ["destroy table " + table,"add table " + table,
                 f"add chain {table} forward {{ type filter hook forward priority -5; policy accept; }}"]
    for user in profiles.values():
        for direction, rate in zip(("up", "down"), _rates(user)):
            key = direction + "_" + user[".id"][1:]
            chain = "client_" + key
            lines.append(f"add chain {table} {chain}")
            rule = f"add rule {table} {chain} "
            if user["paused"]:
                until = user.get("pause-until")
                if not until:
                    lines.append(rule + "drop")
                    continue
                # The kernel stops blocking at the stored deadline, without a userspace timer.
                when = datetime.fromtimestamp(until).strftime("%Y-%m-%d %H:%M:%S")
                lines.append(rule + f'meta time < "{when}" drop')
            if rate:
                burst = max(65536, min(rate // 20, 16 << 20))
                lines.append(f"add chain {table} cap_{key}")
                lines.append(f"add rule {table} cap_{key} limit rate over {rate} bytes/second burst {burst} bytes drop")
            for day in DAYS:
                for free in (True, False):
                    verdict = "return" if free or not rate else "goto cap_" + key
                    for start, end in _unlimited(user, day) if free else _intervals(user.get(day, "")):
                        # The hours are local ones. The kernel knows only UTC, where they may be on another day.
                        lines += [rule + " ".join([*part, verdict]) for part in moments(f"{start}s-{end}s,{day}")]
            lines.append(rule + "drop")
    forward = f"add rule {table} forward "
    for row in clients:
        ref = row[".id"][1:]
        profile = profiles[row["user"]][".id"][1:]
        match = "ether saddr " + row["mac-address"]
        if ref not in keep:
            lines += [f"add counter {table} mac_{ref}", f"add counter {table} down_{ref}"]
        # Scope learned addresses by interface as well as IP. Never use a client MAC
        # as a destination match at the forward hook, before neighbor resolution.
        for family, expr in (("ipv4", "ip"), ("ipv6", "ip6")):
            name = f"{expr}_seen_{ref}"
            if ref not in keep:
                lines.append(f"add set {table} {name} {{ type ifname . {family}_addr; "
                             "flags dynamic,timeout; timeout 5m; size 32; }")
            lines.append(forward + f"{match} meta nfproto {family} ct direction original "
                         f"update @{name} {{ iifname . {expr} saddr timeout 5m }}")
            lines.append(forward + f"ct direction reply oifname . {expr} daddr @{name} "
                         f'counter name "down_{ref}" jump client_down_{profile}')
        lines.append(forward + f'{match} counter name "mac_{ref}" jump client_up_{profile}')
    return lines


def _inbound(tables, previous=None):
    table = "ip openros_ingress"
    lines = ["destroy table " + table]
    helpers = [r for r in tables[HELPER] if not r["disabled"]]
    mappings = [r for r in tables[MAPPING] if not r["disabled"]]
    old = [r for r in previous[MAPPING] if not r["disabled"]] if previous else []
    retain = set()
    update = old and mappings and previous[HELPER]==tables[HELPER]
    if update:
        lines = [f"flush chain {table} map_in"]
        def target(row):
            return {k:v for k,v in row.items() if k!="description"}
        active = {row[".id"]:target(row) for row in mappings}
        for row in old:
            if active.get(row[".id"])==target(row):
                retain.add(row[".id"])
            else:
                lines.append(f"delete counter {table} map_"+row[".id"][1:])
    if not helpers and not mappings:
        return lines
    if not update:
        lines.append("add table " + table)
    if helpers and not update:
        lines.append(f"add chain {table} track {{ type filter hook prerouting priority -150; policy accept; }}")
        for row in helpers:
            name = row["name"]
            # The Linux H.323 TCP helper registers under its signaling protocol.
            kind = "Q.931" if name == "h323" else name
            lines.append(f"add counter {table} track_{name}")
            interfaces = ", ".join(f'"{dev}"' for dev in _ingress(row))
            match = f"iifname {{ {interfaces} }} " if interfaces else ""
            ports = ", ".join(str(n) for n in _portset(row["ports"]))
            for proto in _protocols(row):
                helper = f"svc_{name}_{proto}"
                lines.append(f'add ct helper {table} {helper} {{ type "{kind}" protocol {proto}; }}')
                lines.append(f'add rule {table} track {match}{proto} dport {{ {ports} }} '
                             f'ct state new counter name track_{name} ct helper set "{helper}"')
    if mappings:
        if not update:
            lines.append(f"add chain {table} map_in {{ type nat hook prerouting priority -99; policy accept; }}")
        for row in mappings:
            match = f'iifname "{row["interface"]}" fib daddr type local'
            if row.get("src-address"):
                match += " ip saddr " + str(ip.IPv4Network(row["src-address"], strict=False))
            if row.get("dst-address"):
                match += " ip daddr " + row["dst-address"]
            counter = "map_" + row[".id"][1:]
            if row[".id"] not in retain:
                lines.append(f"add counter {table} {counter}")
            lines.append(f'add rule {table} map_in {match} {row["protocol"]} dport {row["port"]} '
                         f'counter name "{counter}" dnat to {row["to-address"]}:{row["to-port"]}')
    return lines


def _install_policy(tables, lines):
    sip = next(row for row in tables[HELPER] if row["name"] == "sip")
    desired = {} if sip["disabled"] else _sip_options(sip)
    if desired and not SIP_PARAMS.is_dir():
        try:
            net.command("modprobe", "nf_conntrack_sip")
        except (subprocess.SubprocessError, OSError, ValueError) as exc:
            raise ValueError("This kernel lacks the SIP connection tracker") from exc
    try:
        old = json.loads(storage._read(SIP_OWNER, 2048))
    except FileNotFoundError:
        old = {}
    undo, owned = [], {}
    try:
        for key in ("sip_timeout", "sip_direct_media"):
            if key not in desired and key not in old:
                continue
            knob = SIP_PARAMS / key
            current = knob.read_text().strip()
            original, expected = old.get(key, (current, current))
            if current != expected:
                if key in desired:
                    raise ValueError("SIP parameters changed outside OpenROS. Disable the helper first")
                continue
            target = desired.get(key, original)
            if current != target:
                knob.write_text(target + "\n")
                undo.append((knob, current))
                if knob.read_text().strip() != target:
                    raise ValueError("The SIP module rejected its settings")
            if key in desired:
                owned[key] = [original, target]
        if owned != old:
            storage._write(SIP_OWNER, json.dumps(owned).encode())
        _nft("-f", "-", data="\n".join(lines) + "\n")
    except Exception:
        for knob, prior in reversed(undo):
            knob.write_text(prior + "\n")
        if owned != old:
            storage._write(SIP_OWNER, json.dumps(old).encode())
        raise


def _apply(tables, previous):
    lines = []
    if previous is None or any(previous[k] != tables[k] for k in (CHILD, DEVICE)):
        lines += _parental(tables,previous)
        if _watched(tables) and (previous is None or not _watched(previous)):
            lines += SEEN_RULES
        elif not _watched(tables):
            lines.append("destroy table " + SEEN)
    if previous is None or any(previous[k] != tables[k] for k in (HELPER, MAPPING)):
        lines += _inbound(tables,previous)
    if lines:
        if previous is None or tables[HELPER] != previous[HELPER]:
            _install_policy(tables, lines)
        else:
            _nft("-f", "-", data="\n".join(lines) + "\n")
        _note(tables)
        if previous is None:
            _forget_sample()
        elif previous[DEVICE]!=tables[DEVICE] or previous[CHILD]!=tables[CHILD]:
            current = {r[".id"]:r["mac-address"].lower() for r in _tracking(tables)[1]}
            for r in _tracking(previous)[1]:
                if current.get(r[".id"])!=r["mac-address"].lower():
                    _forget_sample(r[".id"][1:])


def _forget_device(mac):
    """Start the counters of a device at zero."""
    seen, addresses = _seen() or {}, _neighbors().get(mac, ())
    lines = [f"delete element {SEEN} {name} {{ {value} }}" for value in (mac, *addresses) if value in seen
             for name in ("up" if value == mac else "down6" if ":" in value else "down4",)]
    if lines:
        _nft("-f", "-", data="\n".join(lines) + "\n")
    try:
        saved = json.loads(storage._read(SAMPLES))
        ref = f"{0xD0000000 | zlib.crc32(mac.encode()) & 0xFFFFFFF:X}"
        storage._write(SAMPLES, json.dumps({key: value for key, value in saved.items() if key != ref}).encode())
    except (OSError, ValueError):
        pass


def _forget_sample(ref=None):
    try:
        if ref is None:
            SAMPLES.unlink(missing_ok=True)
        else:
            saved = json.loads(storage._read(SAMPLES))
            saved.pop(ref, None)
            storage._write(SAMPLES, json.dumps(saved).encode())
    except (OSError, ValueError):
        pass


def boot():
    if DB.path.exists():
        with provider.locked(DB.name):
            _apply(DB.load(), None)


def refresh():
    """Write the hours again when the time zone changed or summer time began or ended."""
    try:
        if int(OFFSET.read_text()) == utc_offset():
            return
    except (OSError, ValueError):
        return  # There are no rules with hours.
    with provider.locked(DB.name):
        tables = DB.load()
        _nft("-f", "-", data="\n".join(_parental(tables, tables)) + "\n")
        _note(tables)


def _note(tables):
    if _tracking(tables)[1]:
        storage._write(OFFSET, str(utc_offset()).encode())
    else:
        OFFSET.unlink(missing_ok=True)


def check_detach(devices):
    if DB.path.exists():
        tables = DB.load()
        if any(not r["disabled"] and set(_ingress(r)) & set(devices) for path in (HELPER, MAPPING) for r in tables[path]):
            raise ValueError("Disable active service helpers and port mappings before detaching this interface")


def _routes():
    from openros_routing import _show, _item
    yield from route_views.route_table(net.route_rows(4), _show, _item)


def _profile(row):
    row = dict(row)
    row["blocked"], row["rate-limited"] = state(row) if not row["disabled"] else (False, False)
    if any(_unlimited(row, day) != _intervals(row.get("unlimited-rate-" + day, "")) for day in DAYS):
        row["about"] = "The hours of unlimited rate lift the rate limit and open nothing outside of the hours of the day"
    deadline = row.pop("pause-until", 0)
    if deadline:
        row["paused"] = deadline > time.time()
        if row["paused"]:
            row["pause-till"] = datetime.fromtimestamp(deadline, timezone.utc).isoformat()
    return row


def _neighbors():
    """{Ethernet address: its IP addresses}"""
    found = {}
    for family in ("-6", "-4"):
        for n in json.loads(net.command("ip", "-j", family, "neigh", "show") or "[]"):
            mac = n.get("lladdr", "").lower()
            if re.fullmatch("(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac) and not int(mac[:2], 16) & 1 and mac != "00:00:00:00:00:00" and n.get("dst"):
                found.setdefault(mac, []).append(n["dst"])
    return {mac: list(dict.fromkeys(addresses)) for mac, addresses in found.items()}


def _found(rows, neighbors):
    """The devices nobody gave a name yet."""
    known = {row["mac-address"].lower() for row in rows}
    return [{".id": f"*{0xD0000000 | zlib.crc32(mac.encode()) & 0xFFFFFFF:X}", "name": "", "mac-address": mac.upper(), "user": "",
             "disabled": False, "dynamic": True} for mac in neighbors if mac not in known]


def _devices(rows, neighbors):
    seen = _seen()
    counters = _counters("inet", "openros_family") if seen is None else {}
    try:
        prior = json.loads(storage._read(SAMPLES))
    except (OSError, ValueError):
        prior = {}
    now, current = time.monotonic(), {}
    for r in rows:
        ref = r[".id"][1:]
        mac = r["mac-address"].lower()
        if seen is None:
            up, down = (counters.get(prefix + ref, {}) for prefix in ("mac_", "down_"))
        else:
            # An address that another device had before counts for the one that has it now.
            up, down = ({"bytes": sum(pair[0] for pair in pairs), "packets": sum(pair[1] for pair in pairs)}
                        for pairs in ([seen.get(mac, (0, 0))], [seen.get(address, (0, 0)) for address in neighbors.get(mac, ())]))
        counts = [item.get("bytes", 0) for item in (up, down)]
        speeds = [0, 0]
        old = prior.get(ref)
        if old and now > old[0] and all(n >= p for n, p in zip(counts, old[1:3])):
            speeds = [round((n-p)*8 / (now-old[0])) for n, p in zip(counts, old[1:3])]
        # The time of the last packet, as far as somebody looked.
        heard = None if not any(counts) else old[3] if old and len(old) > 3 and counts == old[1:3] else now
        if heard is not None:
            r["idle-time"] = elapsed(max(0, int(now - heard)))
        current[ref] = [*(old[:3] if old and 0 <= now-old[0] < .5 else (now, *counts)), heard]
        r.update({"ip-address": ",".join(neighbors.get(mac, ())), "dynamic": r.get("dynamic", False),
                  "activity": "active" if any(speeds) else "tracked" if up else "inactive",
                  "bytes-up": counts[0], "bytes-down": counts[1], "bytes": sum(counts),
                  "rate-up-down": "/".join(map(str, speeds)),
                  "packets": up.get("packets", 0) + down.get("packets", 0)})
    if current != prior:
        try:
            storage._write(SAMPLES, json.dumps(current).encode())
        except OSError:
            pass
    return rows


def _counters(family, table):
    entries = json.loads(_nft("-j", "list", "counters"))["nftables"]
    return {c["name"]: c for item in entries if (c := item.get("counter"))
            and c.get("family") == family and c.get("table") == table}


def read(path):
    if path == ROUTES:
        return list(_routes())
    if path == DEVICE:
        with provider.locked(DB.name):
            tables = DB.load()
        users = {row["name"]: state(row) for row in tables[CHILD] if not row["disabled"]}
        if not _watched(tables):
            return []
        neighbors = _neighbors()
        # Nobody looks for devices while no profile is on.
        rows = _devices(tables[path] + (_found(tables[path], neighbors) if users else []), neighbors)
        for row in rows:
            row["blocked"], row["limited"] = users.get(row.get("user"), (False, False)) if not row["disabled"] else (False, False)
        return rows
    rows = DB.read(path)
    if path == CHILD:
        return [_profile(row) for row in rows]
    if path == HELPER:
        counters = _counters("ip","openros_ingress") if any(not r["disabled"] for r in rows) else {}
        for row in rows:
            counter = counters.get("track_"+row["name"],{})
            row.update(running=bool(counter),packets=counter.get("packets",0),bytes=counter.get("bytes",0))
            row["protocol"] = ",".join(_protocols(row))
            if row["name"] == "sip":
                try:
                    row["effective-timeout"] = (SIP_PARAMS / "sip_timeout").read_text().strip() + "s"
                    row["effective-direct-media"] = (SIP_PARAMS / "sip_direct_media").read_text().strip() == "1"
                except OSError:
                    pass
    if path == MAPPING and any(not r["disabled"] for r in rows):
        counters = _counters("ip", "openros_ingress")
        for r in rows:
            counter = counters.get("map_" + r[".id"][1:], {})
            r.update({"connections": counter.get("packets", 0), "bytes": counter.get("bytes", 0),
                      "running": bool(counter)})
    return rows


def change(path, verb, attrs):
    if path == ROUTES:
        from openros_management import change as native
        return native("ip/route", verb, dict(attrs))
    if path == HELPER and "name" in attrs:
        raise ValueError("Select a fixed service by ID")
    if path == MAPPING and verb == "reset-counters":
        with provider.locked(DB.name):
            if set(attrs) != {".id"} or not any(r[".id"] == attrs[".id"] and not r["disabled"] for r in DB.load()[MAPPING]):
                raise ValueError("Select an enabled port mapping")
            _nft("reset", "counter", "ip", "openros_ingress", "map_" + attrs[".id"][1:])
            return dict(attrs)
    if path == CHILD and verb in ("pause", "resume"):
        if set(attrs) != {".id"}:
            raise ValueError("Select one child profile")
        attrs = {**attrs, "paused": verb == "pause"}
        verb = "set"
    if path == CHILD:
        if "pause-until" in attrs:
            raise ValueError("Use pause-duration and Pause to set a deadline")

        def prepare(_, updates):
            if "paused" in updates:
                old = next((r for r in DB.load()[CHILD] if r[".id"] == attrs.get(".id")), {})
                seconds = _duration({**old, **updates})
                updates["pause-until"] = int(time.time()) + seconds if updates["paused"] and seconds else 0

        def rename(updated,previous,child):
            if verb!="remove" and (verb!="set" or "name" not in attrs):
                return
            old = next(r["name"] for r in previous[CHILD] if r[".id"]==child[".id"])
            for device in updated[DEVICE]:
                if device.get("user")==old:
                    device["user"] = "" if verb=="remove" else child["name"]

        with provider.locked("network"):
            done = DB.change(path, verb, attrs, prepare=prepare, apply=_apply, linked=rename)
        return done if verb == "remove" else _profile(done)
    if path == DEVICE and verb != "add" and str(attrs.get(".id", "")).startswith("*D") and len(attrs[".id"]) == 9:
        row = next((r for r in _found(DB.load()[DEVICE], _neighbors()) if r[".id"] == attrs[".id"]), None)
        if row and verb == "remove":
            # Its counters start again when it shows up again.
            _forget_device(row["mac-address"].lower())
            for family in ("-4", "-6"):
                for n in json.loads(net.command("ip", "-j", family, "neigh", "show") or "[]"):
                    if n.get("lladdr", "").upper() == row["mac-address"]:
                        net.command("ip", family, "neigh", "del", n["dst"], "dev", n["dev"])
            return {".id": row[".id"]}
        if row and verb != "reset-counters":
            if not attrs.get("name"):
                raise ValueError("name is required")
            with provider.locked("network"):
                return DB.change(path, "add", {"mac-address": row["mac-address"], **{k: v for k, v in attrs.items() if k != ".id"}}, apply=_apply)
    if path == DEVICE and verb == "reset-counters":
        with provider.locked(DB.name):
            known = DB.load()[path]
            row = next((r for r in known + _found(known, _neighbors()) if r[".id"] == attrs.get(".id")), None)
            if set(attrs) != {".id"} or row is None:
                raise ValueError("Select one tracked device")
            _forget_device(row["mac-address"].lower())
            ref = attrs[".id"][1:]
            if ref not in {r[".id"][1:] for r in _tracking(DB.load())[1]}:
                return dict(attrs)
            _nft("-f", "-", data="".join("reset counter inet openros_family " + key + ref + "\n"
                                         for key in ("mac_", "down_")))
            _forget_sample(ref)
            return dict(attrs)
    with provider.locked("network"):
        return DB.change(path, verb, attrs, apply=_apply)
