# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""OpenROS DHCPv4 server tables, dnsmasq renderer and passive server alerts.

Configuration is part of network.json and shares the network transaction lock.
Runtime leases and alerts are observations, never configuration records.
"""
from __future__ import annotations

import fcntl
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import subprocess
import sys
import syslog
import time

from openros_network import atomic, ips, name, number, valid_range, yes

LEASES = Path("/run/dnsmasq.leases")
WATCH = Path("/run/openros-dhcp/alerts.json")
OBSERVED = WATCH.with_name("observed.json")
ALERT_LOCK = WATCH.with_name("monitor.lock")
TABLES = {
    "server": ("servers", "interface", 128),
    "network": ("networks", "address", 512),
    "lease": ("leases", "mac-address", 4096),
    "option": ("dhcp-options", "name", 512),
    "sets": ("dhcp-option-sets", "name", 256),
    "matcher": ("dhcp-matchers", "name", 128),
    "alert": ("dhcp-alerts", "interface", 32),
}
FIELDS = {
    "server": "interface name address-pool lease-time gateway dns always-broadcast authoritative "
              "conflict-detection dhcp-option dhcp-option-set lease-script disabled",
    "network": "address gateway dns domain netmask no-dns no-ntp wins-server ntp-server caps-manager "
               "next-server boot-file-name dhcp-option dhcp-option-set",
    "lease": "address mac-address server lease-time client-id block-access always-broadcast "
             "agent-circuit-id agent-remote-id dhcp-option dhcp-option-set disabled",
    "option": "name code value force",
    "sets": "name options",
    "matcher": "name server code matching-type value option-set address-pool disabled",
    "alert": "interface valid-server alert-timeout on-alert disabled",
}
BOOLEANS = {"disabled", "block-access", "always-broadcast", "conflict-detection", "force", "no-dns", "no-ntp"}
ALIASES = {"dns-server": "dns", "dns-servers": "dns", "pool": "address-pool",
           "valid-servers": "valid-server", "caps-managers": "caps-manager"}


def label(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}", value):
        raise ValueError("expected a simple DHCP object name")
    return value


def mac(value):
    value = value.lower()
    if (not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", value)
            or int(value[:2], 16) & 1 or value == "00:00:00:00:00:00"):
        raise ValueError("expected a unicast MAC address")
    return value


def client_id(value):
    if not re.fullmatch(r"[0-9A-Fa-f]{1,2}(?::[0-9A-Fa-f]{1,2}){0,254}", value):
        raise ValueError("expected a colon-separated hexadecimal client ID")
    return ":".join(o.lower().zfill(2) for o in value.split(":"))


def interval(value, alert=False):
    if value in ("infinite", "forever") or alert and value in ("none", "never"):
        return 0
    token = re.fullmatch(r"(?:(\d{1,6})w)?(?:(\d{1,7})d)?(?:(\d{1,8})h)?(?:(\d{1,9})m)?(?:(\d{1,10})s?)?", value)
    if token and value:
        n = sum(int(v or 0) * scale for v, scale in zip(token.groups(), (604800, 86400, 3600, 60, 1)))
    elif re.fullmatch(r"\d{1,7}:[0-5]\d:[0-5]\d", value):
        h, m, s = map(int, value.split(":"))
        n = h * 3600 + m * 60 + s
    else:
        raise ValueError("invalid DHCP duration")
    return number(n, 0 if alert else 1, 4294967294)


def lease_time(value):
    seconds = interval(value)
    return str(seconds) if seconds else "infinite"


def elapsed(seconds):
    d, seconds = divmod(max(0, seconds), 86400)
    h, seconds = divmod(seconds, 3600)
    m, s = divmod(seconds, 60)
    return (f"{d}d" if d else "") + f"{h:02}:{m:02}:{s:02}"


def members(value, parser=label, limit=64):
    parts = [parser(item.strip()) for item in value.split(",")] if value else []
    if len(parts) != len(set(parts)) or len(parts) > limit:
        raise ValueError("duplicate or excessive DHCP list members")
    return parts


def option_data(value, gateway=None):
    """Convert concatenated hex, quoted strings, octets and IPs to wire bytes."""
    if not isinstance(value, str) or len(value) > 1024 or not all(ch.isprintable() for ch in value):
        raise ValueError("invalid DHCP option value")
    result = bytearray()
    pos = 0
    while pos < len(value):
        if value.startswith("0x", pos):
            token = re.match(r"0x([0-9a-fA-F]+)", value[pos:])
            if not token or len(token[1]) % 2:
                raise ValueError("option hex data requires pairs of digits")
            result.extend(bytes.fromhex(token[1]))
            pos += len(token[0])
        elif value.startswith("$(HOSTNAME)", pos):
            result.extend(socket.gethostname().encode())
            pos += len("$(HOSTNAME)")
        elif value.startswith("$(NETWORK_GATEWAY)", pos):
            result.extend(ip.IPv4Address(gateway or "0.0.0.0").packed)
            pos += len("$(NETWORK_GATEWAY)")
        elif value.startswith("$(", pos):
            raise ValueError("unsupported DHCP option variable")
        else:
            string_only = value.startswith(("s'", 's"'), pos)
            pos += int(string_only)
            if value[pos] in "'\"":
                end = value.find(value[pos], pos + 1)
                if end == -1:
                    raise ValueError("unterminated DHCP option string")
                part = value[pos + 1:end]
                pos = end + 1
            elif pos == 0:
                part, pos = value, len(value)
            else:
                raise ValueError("expected a quoted or hex DHCP option component")
            if not string_only and re.fullmatch(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}", part):
                result.extend(ip.IPv4Address(part).packed)
            elif not string_only and re.fullmatch(r"[0-9]{1,3}", part) and int(part) <= 255:
                result.append(int(part))
            else:
                result.extend(part.encode())
        if len(result) > 255:
            raise ValueError("DHCP option exceeds 255 bytes")
    return bytes(result)


def encoded(data):
    # A bare single hex pair in dnsmasq is ambiguous with text or decimal.
    return f"{data[0]}b" if len(data) == 1 else data.hex(":")


def span(c, dev, pool):
    nets = [ip.IPv4Interface(v) for nic, v in c["addresses"] if nic == dev and ":" not in v]
    if pool == "static-only":
        subnets = {addr.network for addr in nets}
        if len(subnets) != 1:
            raise ValueError("static-only needs one configured IPv4 subnet")
        subnet = subnets.pop()
        return subnet.network_address, subnet.broadcast_address, subnet
    first, last = map(ip.IPv4Address, valid_range(c["pools"].get(pool, pool)).split(","))
    candidates = [addr.network for addr in nets if first in addr.network and last in addr.network]
    if nets and not candidates:
        raise ValueError("DHCP range outside the configured interface subnet")
    subnet = max(candidates, key=lambda n: n.prefixlen, default=None)
    if subnet and (first == subnet.network_address or last == subnet.broadcast_address):
        raise ValueError("DHCP range contains the network or broadcast address")
    return first, last, subnet


def origin(c, addr, target="all", live=False):
    matches = []
    for dev, server in c["servers"].items():
        if target not in ("all", server["name"]):
            continue
        first, last, subnet = span(c, dev, server["address-pool"])
        if ((subnet and addr in subnet and addr not in (subnet.network_address, subnet.broadcast_address))
                or live and not subnet and first <= addr <= last):
            matches.append(server["name"])
    return matches[0] if len(matches) == 1 else None


def reservation(c, kv, replacing=None):
    hardware = mac(kv.get("mac-address", ""))
    addr = ip.IPv4Address(kv.get("address", ""))
    server = origin(c, addr, kv.get("server", "all"))
    if not server:
        raise ValueError("reservation needs one matching DHCP server and subnet")
    if any(ip.IPv4Interface(cidr).ip == addr for _, cidr in c["addresses"] if ":" not in cidr):
        raise ValueError("address belongs to the router")
    if any(m not in (hardware, replacing) and entry["address"] == str(addr) for m, entry in c["leases"].items()):
        raise ValueError("address already reserved")
    return {**kv, "mac-address": hardware, "address": str(addr), "server": server}


def normalize(c, menu, data, replacing=None):
    allowed = set(FIELDS[menu].split()) | {"comment"}
    if data.keys() - allowed:
        raise ValueError("unsupported DHCP property: " + sorted(data.keys() - allowed)[0])
    row = {k: v for k, v in data.items() if v != "" or k in ("value", "comment")}
    for key in row.keys() & BOOLEANS:
        if type(row[key]) is not bool:
            row[key] = yes(row[key])
    if "disabled" in allowed:
        row.setdefault("disabled", False)
    comment = row.get("comment", "")
    if len(comment) > 512 or not comment.isprintable() and comment:
        raise ValueError("expected a one-line comment up to 512 characters")
    if "interface" in allowed:
        dev = name(row.get("interface"))
        if dev == "lo":
            raise ValueError("reserved DHCP interface")
    if menu == "server":
        row.setdefault("name", dev)
        row.setdefault("address-pool", "static-only")
        row.setdefault("lease-time", "30m")
        if "lease-script" in row:
            from openros_script_events import validate_lease_script
            row["lease-script"] = validate_lease_script(row["lease-script"])
        if row["name"] == "all" or any(k != dev and {dev, row["name"]} & {k, r["name"]}
                                        for k, r in c["servers"].items()):
            raise ValueError("duplicate or ambiguous DHCP server name")
        if row.get("authoritative", "no") not in ("yes", "no"):
            raise ValueError("expected authoritative=yes or no")
        span(c, dev, row["address-pool"])
    if menu in ("server", "network"):
        for key in ("gateway", "dns", "wins-server", "ntp-server", "caps-manager"):
            if key in row:
                row[key] = ips(row[key])
                if len(row[key].split(",")) > (2 if key == "gateway" else 63):
                    raise ValueError("too many addresses for " + key)
    if menu == "network":
        row["address"] = str(ip.IPv4Network(row.get("address", "")))
        if "netmask" in row:
            row["netmask"] = ip.IPv4Network("0.0.0.0/" + str(row["netmask"])).prefixlen
        if "next-server" in row:
            row["next-server"] = str(ip.IPv4Address(row["next-server"]))
        if "boot-file-name" in row and not re.fullmatch(r"[a-zA-Z0-9_/.:+-]{1,127}", row["boot-file-name"]):
            raise ValueError("invalid DHCP boot file")
        if "domain" in row and (len(row["domain"]) > 253 or any(
                not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", p)
                for p in row["domain"].split("."))):
            raise ValueError("invalid DHCP domain")
    if menu == "lease":
        row = reservation(c, row, replacing)
        if "client-id" in row:
            row["client-id"] = client_id(row["client-id"])
        for key in ("agent-circuit-id", "agent-remote-id"):
            if key in row:
                row[key] = client_id(row[key])
                if ":" not in row[key]:
                    raise ValueError("Relay identifiers require at least two colon-separated hex bytes")
    if "name" in allowed:
        label(row.get("name"))
    if "lease-time" in row:
        interval(row["lease-time"])
    if menu in ("option", "matcher"):
        code = row.get("code")
        row["code"] = 43 if code == "vendor-specific" else number(code, 1, 254)
        option_data(row.setdefault("value", ""))
    if menu == "option":
        row.setdefault("force", False)
    if menu == "matcher":
        row.setdefault("server", "all")
        row.setdefault("matching-type", "exact")
        if row["matching-type"] not in ("exact", "substring"):
            raise ValueError("expected matching-type=exact or substring")
        if not row.get("option-set") and not row.get("address-pool"):
            raise ValueError("a matcher needs an address-pool or option-set")
        match_spec(row, "preview")
    if menu == "alert":
        row["valid-server"] = ",".join(members(row.get("valid-server", ""), mac))
        interval(row.setdefault("alert-timeout", "1h"), alert=True)
        if "on-alert" in row and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,62}", row["on-alert"]):
            raise ValueError("on-alert must name a stored read-only script")
    for key in ("options", "dhcp-option"):
        if key in row:
            row[key] = ",".join(members(row[key]))
    return row


def match_spec(rule, tag):
    """Constrain dnsmasq's prefix matcher to a whole option for exact matches."""
    code = number(rule["code"], 1, 254)
    raw = option_data(rule["value"])
    spec = f"dhcp-match=set:{tag},{code}"
    if not raw:
        return [spec], [f"tag:{tag}"]
    if rule["matching-type"] == "substring":
        text = raw.decode("ascii")
        if (not re.fullmatch(r"[a-zA-Z0-9._/:+ -]{1,255}", text)
                or not re.search("[a-zA-Z]", text) or text.strip() != text
                or re.fullmatch(r"[a-fA-F0-9:]+", text) and ":" in text):
            raise ValueError("substring requires a printable DHCP text identifier")
        return [spec + "," + text], [f"tag:{tag}"]
    lines = [spec + "," + encoded(raw)]
    conditions = [f"tag:{tag}"]
    if len(raw) < 255:
        # The additional wildcard consumes one extra byte. A client with
        # that prefix and trailing data must not select this address pool.
        lines.append(f"dhcp-match=set:{tag}more,{code},{raw.hex(':')}:*")
        conditions.append(f"tag:!{tag}more")
    return lines, conditions


def bindings(c, row, gateway=None):
    selected = {}
    set_name = row.get("dhcp-option-set") or row.get("option-set")
    keys = []
    if set_name:
        group = c.get("dhcp-option-sets", {}).get(set_name)
        if group is None:
            raise ValueError("unknown or referenced DHCP option set: " + set_name)
        keys.append(group.get("options", ""))
    keys.append(row.get("dhcp-option", row.get("options", "")))
    for listing in keys:
        codes = set()
        for ref in members(listing):
            option = c.get("dhcp-options", {}).get(ref)
            if option is None:
                raise ValueError("unknown or referenced DHCP option: " + ref)
            code = number(option["code"], 1, 254)
            if code in codes:
                raise ValueError("duplicate DHCP option code in one binding")
            codes.add(code)
            data = option_data(option["value"], gateway)
            selected[code] = (encoded(data), option.get("force", False))
    return selected


def network_options(c, server, network):
    params = {**server, **network}
    gateway = params.get("gateway", "").partition(",")[0]
    result = {}
    for key, code in (("gateway", 3), ("dns", 6), ("ntp-server", 42),
                      ("wins-server", 44), ("caps-manager", 138)):
        if params.get(key):
            result[code] = (ips(params[key]), False)
    if network.get("no-dns"):
        result[6] = ("", False)
    elif 6 not in result and not c["dns"].get("allow-remote-requests"):
        result[6] = (ips(",".join(c["dns"].get("servers", ["1.1.1.1", "9.9.9.9"]))), False)
    if network.get("no-ntp"):
        result.pop(42, None)
    if network.get("domain"):
        result[15] = (encoded(network["domain"].encode()), False)
    if "netmask" in network:
        result[1] = (str(ip.IPv4Network("0.0.0.0/" + str(network["netmask"])).netmask), False)
    result.update(bindings(c, network, gateway))
    result.update(bindings(c, server, gateway))
    return result, gateway


def emit_options(lines, tag, options, excluded=()):
    for code, (value, force) in options.items():
        directive = "dhcp-option-force" if force else "dhcp-option"
        skip = "".join(f",tag:!{prefix}{code}" for prefix in excluded)
        suffix = "," + value if value else ""
        lines.append(f"{directive}=tag:{tag}{skip},{code}{suffix}")


class ConfigLines(list):
    """Bound expansion when large option sets are assigned to many leases."""
    def __init__(self):
        super().__init__()
        self.size = 0

    def append(self, line):
        self.size += len(line) + 1
        if len(self) >= 40000 or self.size > 4 << 20:
            raise ValueError("too many DHCP option assignments")
        if len(line) > 4000 or not line.isascii() or not line.isprintable():
            raise ValueError("invalid or oversized DHCP directive")
        super().append(line)

    def extend(self, lines):
        for line in lines:
            self.append(line)


def server_config(c, server, index, networks, rules, leases):
    dev = name(server["interface"])
    prefix = f"_openros_dhcp_v4_{index}_"
    lines = ConfigLines()
    lines.append(f"interface={dev}")
    base = server["address-pool"]
    first, last, subnet = span(c, dev, base)
    network = next((row for net, row in networks if first in net and last in net), {})
    defaults, gateway = network_options(c, server, network)
    pools = {base: []}
    lease_prefix, match_prefix = prefix + "hostopt", prefix + "matchopt"
    for n, entry in enumerate(leases):
        if entry.get("disabled") or entry["server"] != server["name"]:
            continue
        tag = prefix + "host" + str(n)
        fixed = [f"tag:{dev}"]
        for field, option in (("agent-circuit-id", "circuitid"), ("agent-remote-id", "remoteid")):
            if entry.get(field):
                selector = tag + option
                lines.append(f"dhcp-{option}=set:{selector},{entry[field]}")
                fixed.append("tag:" + selector)
        fixed.append(mac(entry["mac-address"]))
        if entry.get("client-id"):
            fixed.append("id:" + client_id(entry["client-id"]))
        if entry.get("block-access"):
            fixed.append("ignore")
        else:
            options = bindings(c, entry, gateway)
            fixed.append("set:" + tag)
            fixed.extend("set:" + lease_prefix + str(code) for code in options)
            fixed.append(str(ip.IPv4Address(entry["address"])))
            if entry.get("lease-time"):
                fixed.append(lease_time(entry["lease-time"]))
            if entry.get("always-broadcast"):
                lines.append("dhcp-broadcast=tag:" + tag)
            emit_options(lines, tag, options)
        lines.append("dhcp-host=" + ",".join(fixed))
    if server.get("always-broadcast"):
        lines.append("dhcp-broadcast=tag:" + dev)

    # Matchers are considered in insertion order. Assign just one pool and
    # just one option set, even for overlapping vendor-class substrings.
    for n, rule in enumerate(rules):
        if rule.get("disabled") or rule["server"] not in ("all", server["name"]):
            continue
        tag = prefix + "match" + str(n)
        match, tests = match_spec(rule, tag + "raw")
        lines.extend(match)
        lines.append(f"tag-if=set:{tag},tag:{dev},tag:!{prefix}matched," + ",".join(tests))
        lines.append(f"tag-if=set:{prefix}matched,tag:{tag}")
        options = bindings(c, rule, gateway)
        for code in options:
            lines.append(f"tag-if=set:{match_prefix}{code},tag:{tag}")
        emit_options(lines, tag, options, [lease_prefix])
        pool = rule.get("address-pool", base)
        if pool != base:
            pools.setdefault(pool, []).append(tag)
    ranges = []
    for n, (pool, tags) in enumerate(pools.items()):
        a, b, network_id = span(c, dev, pool)
        if network_id != subnet:
            raise ValueError("matcher pool must be on the server subnet")
        selector = f"tag:{dev}"
        if tags:
            pool_tag = f"{prefix}pool{n}"
            for tag in tags:
                lines.append(f"tag-if=set:{pool_tag},set:{prefix}alternate,tag:{tag}")
            selector += ",tag:" + pool_tag
        elif len(pools) > 1:
            selector += f",tag:!{prefix}alternate"
        if pool == "static-only":
            spec = f"{a},static,{network_id.netmask}"
        else:
            if any(a <= end and b >= start for start, end in ranges):
                raise ValueError("overlapping DHCP matcher address pools")
            ranges.append((a, b))
            spec = f"{a},{b}"
        lines.append(f"dhcp-range={selector},set:{prefix}lan,{spec},{lease_time(server['lease-time'])}")
    emit_options(lines, prefix + "lan", defaults, [lease_prefix, match_prefix])
    if network.get("boot-file-name") or network.get("next-server"):
        filename = network.get("boot-file-name", "")
        address = network.get("next-server")
        lines.append(f"dhcp-boot=tag:{dev},{filename}" + (f",,{ip.IPv4Address(address)}" if address else ""))
    return lines


def configuration(c):
    """Validate references even in disabled records before changing a service."""
    for item in c.get("dhcp-option-sets", {}).values():
        bindings(c, item)
    networks = []
    for item in c["networks"].values():
        checked = normalize(c, "network", item)
        bindings(c, checked)
        networks.append((ip.IPv4Network(checked["address"]), checked))
    networks.sort(key=lambda p: p[0].prefixlen, reverse=True)
    servers = [normalize(c, "server", item) for item in c["servers"].values()]
    names = {item["name"] for item in servers}
    rules = []
    for item in c.get("dhcp-matchers", {}).values():
        checked = normalize(c, "matcher", item)
        if checked["server"] != "all" and checked["server"] not in names:
            raise ValueError("unknown or referenced DHCP server")
        pool = checked.get("address-pool")
        if pool and pool != "static-only" and pool not in c["pools"]:
            raise ValueError("unknown DHCP matcher pool")
        bindings(c, checked)
        rules.append(checked)
    leases = []
    for item in c["leases"].values():
        checked = normalize(c, "lease", item)
        bindings(c, checked)
        leases.append(checked)
    lines = ConfigLines()
    lines.extend(["port=0", "bind-dynamic", "dhcp-leasefile=" + str(LEASES)])
    active = [r for r in servers if not r["disabled"]]
    if active:
        lines.append("script-on-renewal")
        lines.append("dhcp-script=/usr/local/bin/openros-lease-event")
    if active:
        from openros_dhcp_edge import check_servers
        from openros_pppoe import guard_interface
        for server in active:
            guard_interface(server["interface"])
        check_servers(4, [r["interface"] for r in active])
    for key, default, yes_value, option in (("authoritative", "no", "yes", "dhcp-authoritative"),
                                            ("conflict-detection", True, False, "no-ping")):
        values = {r.get(key, default) for r in active}
        if len(values) > 1:
            raise ValueError("all active DHCP servers must agree on " + key)
        if yes_value in values:
            lines.append(option)
    for i, server in enumerate(servers):
        bindings(c, server)
        if server["disabled"]:
            continue
        lines.extend(server_config(c, server, i, networks, rules, leases))
    return lines if active else []


def ident(menu, key):
    return "*" + hashlib.sha256((menu + "/" + key).encode()).hexdigest()[:12].upper()


def lease_rows(c):
    rows = {}
    for hardware, entry in c["leases"].items():
        rows[hardware] = {**entry, "dynamic": False, "status": "waiting",
                          "disabled": bool(entry.get("disabled")), "blocked": bool(entry.get("block-access"))}
    try:
        with LEASES.open(encoding="ascii", errors="replace") as stream:
            data = stream.read(2 << 20)
    except FileNotFoundError:
        return rows
    now = int(time.time())
    for line in data.splitlines():
        try:
            expires, hardware, address, host, client = line.split()
            expires = number(expires, 0, 1 << 63)
            if expires and expires <= now:
                continue
            hardware = mac(hardware)
            addr = ip.IPv4Address(address)
            server = origin(c, addr, live=True)
        except ValueError:
            continue
        if not server:
            continue
        host = "" if host == "*" else "".join(ch for ch in host if ch.isprintable())[:255]
        client = "" if client == "*" else client[:765]
        item = rows.setdefault(hardware, {"mac-address": hardware, "address": address,
                                         "dynamic": True, "server": server, "disabled": False})
        item.setdefault("client-id", client)
        item.update({"expires": str(expires), "active-address": address, "active-mac-address": hardware,
                     "active-client-id": client, "active-host-name": host, "host-name": host,
                     "active-server": server, "expires-after": elapsed(expires - now) if expires else "infinite",
                     "expires-after-seconds": expires - now if expires else 0,
                     "status": "bound" if item["address"] == address else "conflict"})
        bucket = hashlib.sha256(hardware.encode()).hexdigest()[:3]
        try:
            observed = json.loads((Path("/run/openros-lease-state") / bucket).read_text())[hardware]
            if observed["address"] == address:
                tick = int(time.monotonic())
                item.update({"last-seen": elapsed(max(0, tick - observed["last"])),
                             "age": elapsed(max(0, tick - observed["first"]))})
                for key in ("active-agent-circuit-id", "active-agent-remote-id", "active-class-id"):
                    if observed.get(key):
                        item[key] = observed[key]
        except (OSError, ValueError, TypeError, KeyError):
            pass
    return rows


def public(c, menu):
    table = c.get(TABLES[menu][0], {})
    if menu == "lease":
        table = lease_rows(c)
    if menu == "alert":
        observed, watch = runtime(OBSERVED), runtime(WATCH)
    if menu == "server":
        try:
            pid = number(Path("/run/openros-dhcp.pid").read_text().strip(), 2, 1 << 24)
            running = Path(f"/proc/{pid}/comm").read_text().strip() == "dnsmasq"
        except (ValueError, OSError):
            running = False
    rows = {}
    for key, original in table.items():
        row = {**original, ".id": ident(menu, key)}
        if "disabled" in FIELDS[menu]:
            row.setdefault("disabled", False)
        if menu == "server":
            row["running"] = running and not row["disabled"] and (Path("/sys/class/net") / name(key)).exists()
            row["status"] = "disabled" if row["disabled"] else "running" if row["running"] else "stopped"
        if menu in ("server", "network") and "dns" in row:
            row["dns-server"] = row["dns"]
        if menu == "option":
            row["raw-value"] = option_data(row["value"]).hex()
        if menu == "alert":
            row.update(alert_status(key, row, observed, watch))
        rows[key] = row
    return rows


def select_key(rows, ref, menu):
    if not ref:
        raise ValueError("missing DHCP item selector")
    if menu == "lease":
        ref = ref.lower() if ":" in ref else ref
    matches = [key for key, row in rows.items() if ref == key or row[".id"] == ref.upper()
               or menu in ("server", "dns-static") and row["name"] == ref
               or menu == "lease" and row["address"] == ref]
    if not matches and re.fullmatch("[0-9]{1,6}", ref):
        i = int(ref)
        matches = list(rows)[i:i + 1]
    if len(matches) != 1:
        raise ValueError("unknown or ambiguous item selector")
    return matches[0]


def selector(args, kv, primary, menu):
    refs = [kv.pop(k) for k in ("numbers", ".id", "id") if k in kv]
    if args:
        refs.append(args.pop(0))
    if len(refs) > 1:
        raise ValueError("duplicate item selector")
    if refs:
        return refs[0]
    if primary in kv:
        return kv.pop(primary)
    if menu == "server":
        return kv.pop("name", None)
    if menu == "lease":
        return kv.pop("address", None)
    return None


def read(rows, menu, action, args, kv):
    args = [word for word in args if word not in ("where", "detail", "as-value", "without-paging")]
    if action in ("get", "check-status"):
        ref = selector(args, kv, TABLES[menu][1] if menu in TABLES else "name", menu)
        row = rows[select_key(rows, ref, menu)]
        field = kv.pop("value-name", None) or (args.pop(0) if args else None)
        if kv or args or field and field not in row:
            raise ValueError("unknown property or unexpected arguments")
        return row[field] if field else row
    count = "count-only" in args
    args = [a for a in args if a != "count-only"]
    if len(args) > 1:
        raise ValueError("expected a single selector")
    if args:
        key = select_key(rows, args[0], menu)
        rows = {key: rows[key]}

    def matches(row):
        for key, value in kv.items():
            current = row.get(key)
            if isinstance(current, bool):
                if current != yes(value):
                    return False
            elif current is None or str(current) != value:
                return False
        return True

    result = [row for row in rows.values() if matches(row)]
    if count:
        return len(result)
    return [r[".id"] for r in result] if action == "find" else result


def rename(c, menu, previous, new):
    # References are names in persisted state. Keep all bindings intact on a
    # rename, then validate the complete graph before handing it to dnsmasq.
    if menu == "server":
        groups = (("leases", "server"), ("dhcp-matchers", "server"))
    elif menu in ("option", "sets"):
        key = "dhcp-option" if menu == "option" else "dhcp-option-set"
        groups = [(t, key) for t in ("servers", "networks", "leases")]
        groups.append(("dhcp-option-sets", "options") if menu == "option" else ("dhcp-matchers", "option-set"))
    else:
        return
    for table, field in groups:
        for item in c.get(table, {}).values():
            if field in item:
                item[field] = ",".join(new if x == previous else x for x in item[field].split(","))


def _setup(c, args, kv):
    """Create one pool, network and server within the network write transaction."""
    if args in (["print"], ["print", "detail"]) and not kv:
        return [{**row, "ranges": c["pools"].get(row["address-pool"], "").replace(",", "-")}
                for row in public(c, "server").values()], False
    if args not in ([], ["add"]) or kv.keys() - {"interface", "name", "address-pool", "ranges", "gateway",
                                               "lease-time", "dns", "dns-server", "disabled", "comment"}:
        raise ValueError("Specify a local interface, address range and optional lease settings")
    dev = name(kv.get("interface"))
    server = label(kv.get("name", "dhcp-" + dev))
    pool = label(kv.get("address-pool", "pool-" + dev))
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+", pool) or pool in c["pools"] or pool == "static-only":
        raise ValueError("Choose an unused pool name")
    scope = valid_range(kv.get("ranges", ""))
    first, last = map(ip.IPv4Address, scope.split(","))
    local = [(nic, ip.IPv4Interface(addr)) for nic, addr in c["addresses"] if ":" not in addr]
    candidates = [a for nic, a in local if nic == dev and first in a.network and last in a.network
                  and (not kv.get("gateway") or str(a.ip) == kv["gateway"])]
    if len(candidates) != 1:
        raise ValueError("Choose one configured gateway on the LAN containing this range")
    if any(first <= a.ip <= last for _, a in local):
        raise ValueError("Exclude the router's own addresses from the pool")
    for ranges in c["pools"].values():
        start, end = map(ip.IPv4Address, valid_range(ranges).split(","))
        if not (end < first or start > last):
            raise ValueError("Pool overlaps an existing range")
    gateway = candidates[0]
    network = {"address": str(gateway.network), "gateway": str(gateway.ip)}
    if kv.get("dns") or kv.get("dns-server"):
        network["dns"] = kv.get("dns") or kv["dns-server"]
    c["pools"][pool] = scope
    edit(c, "network", ["add"], network)
    opts = {k: kv[k] for k in ("lease-time", "comment", "disabled") if k in kv}
    opts.update({"interface": dev, "name": server, "address-pool": pool})
    opts.setdefault("disabled", True)
    return edit(c, "add", [], opts)


def edit(c, action, args, kv):
    args, kv = list(args), dict(kv)
    if action == "setup":
        return _setup(c, args, kv)
    if action == "config":
        from openros_leases import settings
        return settings(c, args, kv)
    menu = "server"
    if action in TABLES or action == "option-set":
        menu = "sets" if action == "option-set" else action
        if menu == "option" and args[:1] in (["sets"], ["matcher"]):
            menu = args.pop(0)
        action = args.pop(0) if args else "print"
    table, primary, limit = TABLES[menu]
    for alias, target in ALIASES.items():
        if alias in kv:
            if target in kv:
                raise ValueError("duplicate DHCP property")
            kv[target] = kv.pop(alias)
    if action in ("print", "get", "find") or menu == "lease" and action == "check-status":
        return read(public(c, menu), menu, action, args, kv), False
    items = c.setdefault(table, {})
    old, key = {}, None
    if action == "add":
        if args and primary not in kv:
            kv[primary] = args.pop(0)
    else:
        rows = public(c, menu)
        ref = selector(args, kv, primary, menu)
        key = select_key(rows, ref, menu)
        if args:
            raise ValueError("unexpected DHCP arguments")
        if menu == "lease" and rows[key].get("dynamic"):
            if action != "make-static":
                raise ValueError("use make-static before editing a dynamic lease")
            old = {k: rows[key][k] for k in ("server", "mac-address", "address")}
            if kv.keys() - {"comment", "lease-time", "dhcp-option", "dhcp-option-set"}:
                raise ValueError("make-static preserves the current address, server and MAC")
            action, key = "add", None
        else:
            old = items[key]
    if args:
        raise ValueError("unexpected DHCP arguments")
    if action in ("disable", "enable", "remove", "reset-alert") and kv:
        raise ValueError("unexpected DHCP parameters")
    if action == "remove":
        if menu == "server" and any(x["server"] == old["name"] for x in c["leases"].values()):
            raise ValueError("remove static leases for this server first")
        del items[key]
        return {**old, ".id": ident(menu, key)}, True
    if menu == "alert" and action == "reset-alert":
        configure_alerts(c, reset=key)
        return public(c, menu)[key], False
    if action in ("enable", "disable") and "disabled" in FIELDS[menu]:
        kv["disabled"] = action == "disable"
    elif action not in ("set", "add"):
        raise ValueError("unsupported DHCP operation")
    row = normalize(c, menu, {**old, **kv}, key)
    new = row[primary]
    if key is None and len(items) >= limit:
        raise ValueError("DHCP table full")
    if new != key and new in items:
        raise ValueError("duplicate DHCP entry, use set to change it")
    if menu in ("server", "alert") and action in ("add", "set", "enable"):
        if not (Path("/sys/class/net") / new).exists():
            raise ValueError("no such interface: " + new)
        if key and key != new:
            raise ValueError("changing the interface requires a new entry")
    if menu == "server":
        if not row["disabled"] and (c.get("dhcp", {}).get(new) or Path(f"/run/udhcpc.{new}.pid").exists()):
            raise ValueError("disable the DHCP client before serving this interface")
        if old and old["name"] != row["name"]:
            rename(c, menu, old["name"], row["name"])
    if menu == "lease":
        for other, active in lease_rows(c).items():
            if other not in (key, new) and active.get("active-address") == row["address"]:
                raise ValueError("address already leased to another client")
    if key and new != key:
        if menu == "option" or menu == "sets":
            rename(c, menu, key, new)
        # Replacing an existing matcher retains its position.
        c[table] = {new if k == key else k: row if k == key else v for k, v in items.items()}
    else:
        items[new] = row
    return {**row, ".id": ident(menu, new)}, True


def runtime(path):
    try:
        value = json.loads(path.read_text())
    except FileNotFoundError:
        return {}
    if not isinstance(value, dict):
        raise ValueError("invalid DHCP runtime state")
    return value


def configure_alerts(c, reset=None):
    """Only opt-in monitors create a worker. Never pass the network state or keys."""
    previous = runtime(WATCH)
    wanted = {}
    for dev, raw in c.get("dhcp-alerts", {}).items():
        row = normalize(c, "alert", raw)
        if row["disabled"]:
            continue
        if name(dev) != row["interface"]:
            raise ValueError("invalid DHCP alert interface")
        spec = {"valid": members(row["valid-server"], mac),
                "timeout": interval(row["alert-timeout"], alert=True), "event": row.get("on-alert", "")}
        old = previous.get(dev, {})
        if dev != reset and all(old.get(k) == v for k, v in spec.items()):
            spec["generation"] = old["generation"]
        else:
            spec["generation"] = secrets.token_hex(8)
        wanted[dev] = spec
    if wanted != previous:
        atomic(WATCH, json.dumps(wanted))
    if not wanted:
        return
    if time.monotonic() - runtime(OBSERVED).get("heartbeat", -100) < 6 and wanted == previous:
        return
    try:
        subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--watch-alerts"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         close_fds=True, start_new_session=True,
                         env={"PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"})
    except OSError:
        atomic(WATCH, json.dumps(previous))
        raise


def alert_status(dev, row, observed, watch):
    session = watch.get(dev, {})
    state = observed.get("interfaces", {}).get(dev, {})
    fresh = (state.get("generation") and state["generation"] == session.get("generation")
             and time.monotonic() - observed.get("heartbeat", -100) <= 8)
    unknown = state.get("servers", {}) if fresh else {}
    status = "disabled" if row["disabled"] else "inactive"
    if fresh and not row["disabled"]:
        status = "unavailable" if not state.get("listening") else "alert" if unknown else "monitoring"
    return {"status": status, "unknown-server": ",".join(sorted(unknown)),
            "unknown-servers": sorted(unknown), "last-alert": max(unknown.values(), default=0)}


def server_reply(data, source):
    """Recognize inbound server replies only. No client IDs or payloads are retained."""
    if source[2] == socket.PACKET_OUTGOING or len(source[4]) != 6:
        return None
    if len(data) < 268 or data[0] >> 4 != 4 or data[9] != 17 or data[6] & 0x3F or data[7]:
        return None
    offset = (data[0] & 0xF) * 4
    if offset < 20 or data[offset:offset + 4] != b"\x00\x43\x00\x44":
        return None
    length = int.from_bytes(data[offset + 4:offset + 6], "big")
    packet = data[offset + 8:offset + length]
    if packet[:1] != b"\x02" or packet[236:240] != b"\x63\x82\x53\x63":
        return None
    n = 240
    while n + 1 < len(packet):
        option = packet[n]
        if option == 255:
            break
        if not option:
            n += 1
            continue
        size = packet[n + 1]
        if n + 2 + size > len(packet):
            break
        if option == 53 and size == 1 and packet[n + 2] in (2, 5, 6):
            try:
                return mac(source[4].hex(":"))
            except ValueError:
                return None
        n += 2 + size
    return None


def alert_worker():
    """Monitor configured interfaces passively. No discovery probes or promiscuous mode."""
    with ALERT_LOCK.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        records = runtime(OBSERVED).get("interfaces", {})
        sockets, jobs, callbacks = {}, {}, {}
        while True:
            wanted = runtime(WATCH)
            if not wanted:
                OBSERVED.unlink(missing_ok=True)
                return
            for dev in records.keys() - wanted.keys():
                records.pop(dev)
            for dev in sockets.keys() - wanted.keys():
                sockets.pop(dev).close()
            now = int(time.time())
            for dev, config in wanted.items():
                if records.get(dev, {}).get("generation") != config["generation"]:
                    records[dev] = {"generation": config["generation"], "servers": {}}
                entry = records[dev]
                timeout = config["timeout"]
                if timeout:
                    entry["servers"] = {address: seen for address, seen in entry["servers"].items()
                                        if seen + timeout > now}
                if dev not in sockets:
                    sock = None
                    try:
                        sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
                        sock.bind((name(dev), 0x0800))
                        sock.setblocking(False)
                        sockets[dev] = sock
                    except OSError:
                        if sock is not None:
                            sock.close()
                entry["listening"] = dev in sockets
            atomic(OBSERVED, json.dumps({"heartbeat": time.monotonic(), "interfaces": records}))
            for dev, child in list(jobs.items()):
                if child.poll() is not None:
                    jobs.pop(dev)
            by_socket = {sock: dev for dev, sock in sockets.items()}
            end = time.monotonic() + 1
            while time.monotonic() < end:
                ready, _, _ = select.select(list(by_socket), [], [], max(0, end - time.monotonic()))
                for sock in ready:
                    dev = by_socket[sock]
                    try:
                        data, source = sock.recvfrom(640)
                    except BlockingIOError:
                        continue
                    except OSError:
                        sockets.pop(dev).close()
                        by_socket.pop(sock)
                        continue
                    if source[0] != dev:
                        continue
                    hardware = server_reply(data, source)
                    config = wanted[dev]
                    if not hardware or hardware in config["valid"]:
                        continue
                    seen = records[dev]["servers"]
                    if hardware in seen or len(seen) >= 64:
                        continue
                    seen[hardware] = int(time.time())
                    syslog.syslog(syslog.LOG_WARNING, f"DHCP alert on {dev}: unrecognized server {hardware}")
                    if not config["event"] or dev in jobs or callbacks.get(dev, 0) > time.monotonic():
                        continue
                    # Only a preconfigured stored script name is passed to the
                    # CLI. No network-provided input is interpreted as source.
                    callbacks[dev] = time.monotonic() + 60
                    try:
                        jobs[dev] = subprocess.Popen(
                            ["/usr/local/bin/openros", "system", "script", "run", label(config["event"])],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            env=dict(os.environ, OPENROS_SCHEDULER_JOB="1", OPENROS_SCHEDULER_POLICY="read"))
                    except OSError:
                        syslog.syslog(syslog.LOG_ERR, f"DHCP alert handler unavailable on {dev}")


if __name__ == "__main__" and sys.argv[1:] == ["--watch-alerts"]:
    alert_worker()
