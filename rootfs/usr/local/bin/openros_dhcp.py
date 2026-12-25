# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""OpenROS DHCPv4 server tables, dnsmasq renderer and passive server alerts.

Configuration is part of network.json and shares the network transaction lock.
Runtime leases and alerts are observations, never configuration records.
"""
from __future__ import annotations

from contextlib import suppress
import fcntl
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import subprocess
import sys
import syslog
import time

from openros_network import atomic, ips, name, number, pool_chain, pool_ranges, pool_text, valid_pool, yes

LEASES = Path("/run/dnsmasq.leases")
WATCH = Path("/run/openros-dhcp/alerts.json")
OBSERVED = WATCH.with_name("observed.json")
ALERT_LOCK = WATCH.with_name("monitor.lock")
# What the leases changed on the rest of the router, whether a new lease changes more, and the names they gave.
BOUND = WATCH.with_name("bound.json")
FOLLOWED = WATCH.with_name("followed")
HOSTS = Path("/run/openros-dhcp-names")
TABLE = "openros_dhcp"
MARK = "DHCP lease"
# An entry of an address list ends by itself when nobody renews it. nft takes no more than some hundred days, and a lease
# can last longer or have no end.
LIFE, RENEW = 30 * 86400, 86400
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
              "conflict-detection dhcp-option dhcp-option-set lease-script disabled "
              "relay bootp-support dynamic-lease-identifiers add-arp add-dns-entries add-dns-entries-suffix "
              "address-lists server-address delay-threshold bootp-lease-time insert-queue-before parent-queue allow-dual-stack-queue",
    "network": "address gateway dns domain netmask no-dns no-ntp wins-server ntp-server caps-manager "
               "next-server boot-file-name dhcp-option dhcp-option-set",
    "lease": "address mac-address server lease-time client-id block-access always-broadcast "
             "agent-circuit-id agent-remote-id dhcp-option dhcp-option-set address-lists rate-limit queue-type insert-queue-before "
             "parent-queue allow-dual-stack-queue routes disabled",
    "option": "name code value force",
    "sets": "name options",
    "matcher": "name server code matching-type value option-set address-pool disabled",
    "alert": "interface valid-server alert-timeout on-alert disabled",
}
BOOLEANS = {"disabled", "block-access", "always-broadcast", "conflict-detection", "force", "no-dns", "no-ntp",
            "add-arp", "add-dns-entries", "allow-dual-stack-queue"}
# How long a client waits for the address of another server before this one says that it cannot have it.
AUTHORITATIVE = {"yes": 0, "after-2sec-delay": 2, "after-10sec-delay": 10, "no": None}
IDENTIFIERS = "client-mac,client-id"
ALIASES = {"dns-server": "dns", "dns-servers": "dns", "pool": "address-pool",
           "valid-servers": "valid-server", "caps-managers": "caps-manager"}


class Unready(ValueError):
    """The interface cannot serve now. The setup is kept, listed as invalid and left out of what runs."""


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


def client_id(value, text=False):
    if text and re.fullmatch(r"[A-Za-z0-9_.@-]{3,64}", value):
        # A client may also call itself by a name.
        return value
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


# The options whose contents the server program knows. It takes a value for them in that form only: addresses, or text. Hex
# digits it refuses for the first and sends to the client as text for the others.
ADDRESSES = {1, 3, 6, 7, 9, 16, 21, 28, 32, 33, 41, 42, 44, 45, 48, 49, 50, 54, 65, 68, 69, 70, 71, 74, 92, 150}
TEXTS = {12, 15, 17, 18, 40, 64, 66, 67, 100, 101, 114}
LAST_SEEN, SEARCH = 91, 119


class Unmatched(ValueError):
    """The server program cannot compare this option."""


def encoded(data, code):
    """The bytes of an option in the spelling of the server program."""
    if not data:
        return ""
    if code in ADDRESSES:
        if len(data) % 4:
            raise ValueError(f"DHCP option {code} takes IPv4 addresses, of four bytes each")
        return ",".join(str(ip.IPv4Address(data[at:at + 4])) for at in range(0, len(data), 4))
    if code in TEXTS:
        # The program ends the text with a zero by itself for a client that wants one.
        text = data.removesuffix(b"\0")
        if not text or not all(32 <= byte < 127 for byte in text):
            raise ValueError(f"DHCP option {code} takes printable ASCII text")
        return '"' + text.decode().replace("\\", "\\\\").replace('"', '\\"') + '"'
    if code == SEARCH:
        return ",".join(_domains(data))
    if code == LAST_SEEN:
        if len(data) != 4:
            raise ValueError(f"DHCP option {code} takes a number of four bytes")
        return str(int.from_bytes(data, "big"))
    # A bare single hex pair in dnsmasq is ambiguous with text or decimal.
    return f"{data[0]}b" if len(data) == 1 else data.hex(":")


def _domains(data):
    """The names in a list of search domains, as DNS writes them. A name can end in a part of an earlier one."""
    names, start = [], 0
    try:
        while start < len(data):
            labels, at, after = [], start, None
            while size := data[at]:
                if size >= 192:
                    after, at = after or at + 2, (size & 63) << 8 | data[at + 1]
                    if at >= start:
                        raise ValueError
                    continue
                part = data[at + 1:at + 1 + size].decode("ascii")
                if size > 63 or not re.fullmatch(r"[a-zA-Z0-9_-]{%d}" % size, part) or len(labels) > 126:
                    raise ValueError
                labels.append(part)
                at += 1 + size
            if not labels:
                raise ValueError
            names.append(".".join(labels))
            start = after or at + 1
    except (IndexError, ValueError):
        raise ValueError(f"DHCP option {SEARCH} takes domain names in the format of DNS, such as 0x036C616200 for lab") from None
    return names


def spans(c, pool):
    """The ranges a pool hands out, lowest first, with overlapping ones joined. The ranges of its next pool follow."""
    found = []
    for name_ in pool_chain(c, pool) or [pool]:
        parts = _joined(c, name_)
        for start, end in found:
            # An address that an earlier pool has is not handed out twice.
            parts = [part for low, high in parts for part in ((low, min(high, start - 1)), (max(low, end + 1), high))
                     if part[0] <= part[1]] if any(low <= end and high >= start for low, high in parts) else parts
        found += parts
    return found


def without(ranges, addresses):
    """The ranges without these addresses."""
    for low, high in ranges:
        for address in sorted(address for address in addresses if low <= address <= high):
            if low < address:
                yield low, address - 1
            low = address + 1
        if low <= high:
            yield low, high


def _joined(c, pool):
    joined = []
    for first, last in sorted(pool_ranges(c["pools"].get(pool, pool))):
        if joined and first <= joined[-1][1]:
            joined[-1] = (joined[-1][0], max(joined[-1][1], last))
        else:
            joined.append((first, last))
    return joined


def span(c, dev, pool, relay=None):
    """The lowest and highest address of a pool and the subnet that holds them."""
    if relay:
        # Clients behind a relay are not on the interface. Their DHCP network tells the subnet.
        nets = [ip.IPv4Interface(v["address"]) for v in c["networks"].values()
                if ip.IPv4Address(relay) in ip.IPv4Network(v["address"])]
        if not nets:
            raise Unready("Add the DHCP network of this relay address first")
    else:
        nets = [ip.IPv4Interface(v) for nic, v in c["addresses"] if nic == dev and ":" not in v]
    if pool == "static-only":
        subnets = {addr.network for addr in nets}
        if len(subnets) != 1:
            raise Unready("static-only needs one configured IPv4 subnet")
        subnet = subnets.pop()
        return subnet.network_address, subnet.broadcast_address, subnet
    ranges = spans(c, pool)
    first, last = min(low for low, _ in ranges), max(high for _, high in ranges)
    candidates = [addr.network for addr in nets if first in addr.network and last in addr.network]
    if nets and not candidates:
        raise Unready("DHCP range outside the configured interface subnet")
    subnet = max(candidates, key=lambda n: n.prefixlen, default=None)
    if subnet and (first == subnet.network_address or last == subnet.broadcast_address):
        raise Unready("DHCP range contains the network or broadcast address")
    return first, last, subnet


def unready(c, server):
    """Why a server cannot run now, in words. Nothing when it can. A wrong value is refused in every case."""
    try:
        span(c, server["interface"], server["address-pool"], server.get("relay"))
    except Unready as exc:
        return str(exc)
    return ""


def origin(c, addr, target="all", live=False):
    matches = []
    for dev, server in c["servers"].items():
        if target not in ("all", server["name"]):
            continue
        try:
            first, last, subnet = span(c, dev, server["address-pool"], server.get("relay"))
        except Unready:
            continue
        if ((subnet and addr in subnet and addr not in (subnet.network_address, subnet.broadcast_address))
                or live and not subnet and first <= addr <= last):
            matches.append(server["name"])
    return matches[0] if len(matches) == 1 else None


def reservation(c, kv, replacing=None):
    row = {**kv, "mac-address": mac(kv.get("mac-address", ""))}
    if row.get("server", "all") == "all":
        # The server with the subnet of the address. An entry no server has a subnet for waits for one.
        row.pop("server", None)
    elif not any(item["name"] == row["server"] for item in c["servers"].values()):
        raise ValueError("There is no DHCP server " + row["server"])
    if row.get("address") in (None, "", "0.0.0.0"):
        # The client keeps the address it gets from the pool. The other settings of the entry count.
        row.pop("address", None)
        return row
    addr = str(ip.IPv4Address(row["address"]))
    if any(cidr.partition("/")[0] == addr for _, cidr in c["addresses"]):
        raise ValueError("address belongs to the router")
    if any(entry.get("address") == addr and m not in (row["mac-address"], replacing) for m, entry in c["leases"].items()):
        raise ValueError("address already reserved")
    return {**row, "address": addr}


def served(c, entry):
    """The name of the server that gives out a reserved address, or nothing while none does."""
    if "address" not in entry:
        return entry.get("server", "")
    return origin(c, ip.IPv4Address(entry["address"]), entry.get("server", "all")) or ""


def names(value):
    """The address lists an item fills."""
    from openros_firewall_rules import set_name
    lists = members(value, str)
    for item in lists:
        set_name(item)
    return ",".join(lists)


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
        if row.get("authoritative", "no") not in AUTHORITATIVE:
            raise ValueError("expected authoritative=yes, no, after-2sec-delay or after-10sec-delay")
        if "relay" in row:
            row["relay"] = str(ip.IPv4Address(row["relay"]))
        if row.get("bootp-support", "static") not in ("none", "static", "dynamic"):
            raise ValueError("expected bootp-support=none, static or dynamic")
        if row.get("bootp-lease-time", "forever") != "forever":
            raise ValueError("A BOOTP client keeps its address for ever here. Use bootp-lease-time=forever")
        if "server-address" in row:
            row["server-address"] = str(ip.IPv4Address(row["server-address"]))
        if row.get("delay-threshold") == "none":
            del row["delay-threshold"]
        if "delay-threshold" in row:
            row["delay-threshold"] = f"{number(interval(row['delay-threshold']), 1, 65535)}s"
        if "add-dns-entries-suffix" in row:
            domain(row["add-dns-entries-suffix"])
        if "dynamic-lease-identifiers" in row:
            row["dynamic-lease-identifiers"] = ",".join(sorted(row["dynamic-lease-identifiers"].split(","), reverse=True))
            if row["dynamic-lease-identifiers"] not in (IDENTIFIERS, "client-mac"):
                raise ValueError("Dynamic leases need the client MAC address, alone or with the client ID")
        unready(c, row)
    if menu in ("server", "lease") and "address-lists" in row:
        row["address-lists"] = names(row["address-lists"])
    for key in ("queue-type", "insert-queue-before", "parent-queue"):
        if key in row and (len(row[key]) > 128 or not row[key].isprintable()):
            raise ValueError("invalid name of a queue")
    if menu in ("server", "network"):
        for key in ("gateway", "dns", "wins-server", "ntp-server", "caps-manager"):
            if key in row:
                row[key] = ips(row[key])
                if len(row[key].split(",")) > (2 if key == "gateway" else 63):
                    raise ValueError("too many addresses for " + key)
    if menu == "network":
        row["address"] = str(ip.IPv4Network(row.get("address", "0.0.0.0/0"), strict=False))
        if "netmask" in row:
            row["netmask"] = ip.IPv4Network("0.0.0.0/" + str(row["netmask"])).prefixlen
        if "next-server" in row:
            row["next-server"] = str(ip.IPv4Address(row["next-server"]))
        if "boot-file-name" in row and not re.fullmatch(r"[a-zA-Z0-9_/.:+-]{1,127}", row["boot-file-name"]):
            raise ValueError("invalid DHCP boot file")
        if "domain" in row:
            domain(row["domain"])
    if menu == "lease":
        row = reservation(c, row, replacing)
        if "client-id" in row:
            row["client-id"] = client_id(row["client-id"], text=True)
        if "rate-limit" in row:
            shape(row["rate-limit"])
        if "routes" in row:
            row["routes"] = ",".join(" ".join(map(str, item)) for item in networks_behind(row["routes"]))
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
        raw = option_data(row.setdefault("value", ""))
    if menu == "option":
        row.setdefault("force", False)
        encoded(raw, row["code"])
    if menu == "matcher":
        row.setdefault("server", "all")
        row.setdefault("matching-type", "exact")
        if row["matching-type"] not in ("exact", "substring"):
            raise ValueError("expected matching-type=exact or substring")
        match_spec(row, "preview")
    if menu == "alert":
        row["valid-server"] = ",".join(members(row.get("valid-server", ""), mac))
        interval(row.setdefault("alert-timeout", "1h"), alert=True)
        if "on-alert" in row:
            from openros_script_events import validate_lease_script
            validate_lease_script(row["on-alert"])
    for key in ("options", "dhcp-option"):
        if key in row:
            row[key] = ",".join(members(row[key]))
    return row


def domain(value):
    if len(value) > 253 or any(not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part)
                               for part in value.split(".")):
        raise ValueError("invalid DHCP domain")
    return value


def match_spec(rule, tag):
    """Constrain dnsmasq's prefix matcher to a whole option for exact matches."""
    code = number(rule["code"], 1, 254)
    raw = option_data(rule["value"])
    spec = f"dhcp-match=set:{tag},{code}"
    if not raw:
        return [spec], [f"tag:{tag}"]
    if code in ADDRESSES or code == LAST_SEEN:
        raise Unmatched(f"The DHCP server cannot compare the value of option {code}. Without a value the matcher finds the clients that send it")
    if (code in TEXTS or code == SEARCH) and rule["matching-type"] != "substring":
        raise Unmatched(f"The DHCP server compares option {code} as text only. Use matching-type=substring")
    if rule["matching-type"] == "substring":
        text = raw.decode("ascii")
        if (not re.fullmatch(r"[a-zA-Z0-9._/:+ -]{1,255}", text)
                or not re.search("[a-zA-Z]", text) or text.strip() != text
                or re.fullmatch(r"[a-fA-F0-9:]+", text) and ":" in text):
            raise ValueError("substring requires a printable DHCP text identifier")
        return [spec + "," + text], [f"tag:{tag}"]
    lines = [spec + "," + encoded(raw, code)]
    conditions = [f"tag:{tag}"]
    if len(raw) < 255:
        # The additional wildcard consumes one extra byte. A client with
        # that prefix and trailing data must not select this address pool.
        lines.append(f"dhcp-match=set:{tag}more,{code},{raw.hex(':')}:*")
        conditions.append(f"tag:!{tag}more")
    return lines, conditions


def bindings(c, row, gateway=None):
    """The options of a row as the server program takes them: {code: (value, forced)}."""
    found = {}
    for code, (data, force) in bound(c, row, gateway).items():
        # One from before the check of each value is left out. The client got its hex digits as text.
        with suppress(ValueError):
            found[code] = encoded(data, code), force
    return found


def bound(c, row, gateway=None):
    """The options of a row: {code: (bytes, forced)}."""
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
            selected[code] = option_data(option["value"], gateway), option.get("force", False)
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
    elif 6 not in result:
        # A router whose server list was emptied has none to hand out, so it sends no DNS option.
        # One that answers its clients itself names its own address first, which is written as zeros here.
        servers = [server for server in c["dns"].get("servers", []) if ":" not in server]
        own = c["dns"].get("allow-remote-requests")
        result[6] = (",".join((*(["0.0.0.0"] if own else ()), *(ips(",".join(servers)).split(",") if servers else ()))), False)
    if network.get("no-ntp"):
        result.pop(42, None)
    if network.get("domain"):
        # dnsmasq knows this option holds a name, so it takes the text and would send hex digits as they are.
        result[15] = (network["domain"], False)
    if "netmask" in network:
        result[1] = (str(ip.IPv4Network("0.0.0.0/" + str(network["netmask"])).netmask), False)
    result.update(bindings(c, network, gateway))
    result.update(bindings(c, server, gateway))
    return result, gateway


def sent(c, server_name, address):
    """The options that a server gives the client with this address, for its script: {code: a text with one character for
    each byte}."""
    dev, server = next((dev, normalize(c, "server", row)) for dev, row in c["servers"].items() if row["name"] == server_name)
    addr = ip.IPv4Address(address)
    networks = sorted((ip.IPv4Network(row["address"]), n, row) for n, row in enumerate(c["networks"].values()) if addr in ip.IPv4Network(row["address"]))
    network = normalize(c, "network", networks[-1][2]) if networks else {}
    entry = next((normalize(c, "lease", row) for row in c["leases"].values() if row.get("address") == address), {})
    own = next((found for nic, value in c["addresses"] if nic == dev and ":" not in value and addr in (found := ip.IPv4Interface(value)).network), None)
    options, gateway = network_options(c, server, network)
    custom = {}
    for row in (network, server, entry):
        custom.update(bound(c, row, gateway))
    result = {}
    for code, (value, _) in {**options, **custom}.items():
        if code in custom:
            result[code] = value
        elif code == 15:
            result[code] = value.encode()
        else:
            result[code] = b"".join((own.ip if own and item == "0.0.0.0" else ip.IPv4Address(item)).packed for item in value.split(",") if item)
    if own or networks:
        result.setdefault(1, (own.network if own else networks[-1][0]).netmask.packed)
    if own:
        result.setdefault(54, own.ip.packed)
    result.setdefault(51, (interval(entry.get("lease-time") or server["lease-time"]) or 0xffffffff).to_bytes(4, "big"))
    result.setdefault(53, bytes([5]))
    return {code: result[int(code)].decode("latin-1") for code in sorted(map(str, result)) if result[int(code)]}


def leased():
    """The clients that the server process holds a lease for, whatever the settings say now: {(MAC, address)}."""
    try:
        lines = LEASES.read_text(encoding="ascii", errors="replace").splitlines()
    except FileNotFoundError:
        return set()
    now = time.time()
    return {(row[1].upper(), row[2]) for line in lines if len(row := line.split()) == 5 and row[0].isdecimal()
            and (row[0] == "0" or int(row[0]) > now)}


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
    from openros_access import taken
    dev = name(server["interface"])
    prefix = f"_openros_dhcp_v4_{index}_"
    lines = ConfigLines()
    lines.append(f"interface={dev}")
    base = server["address-pool"]
    relay = server.get("relay")
    first, last, subnet = span(c, dev, base, relay)
    network = next((row for net, row in networks if first in net and last in net), {})
    defaults, gateway = network_options(c, server, network)
    pools = {base: []}
    lease_prefix, match_prefix = prefix + "hostopt", prefix + "matchopt"
    for n, entry in enumerate(leases):
        if entry.get("disabled") or (entry.get("server", server["name"]) if "address" not in entry
                                     else served(c, entry)) != server["name"]:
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
            fixed.append("id:" + client_id(entry["client-id"], text=True))
        if entry.get("block-access"):
            fixed.append("ignore")
        else:
            options = bindings(c, entry, gateway)
            fixed.append("set:" + tag)
            fixed.extend("set:" + lease_prefix + str(code) for code in options)
            if "address" in entry:
                fixed.append(str(ip.IPv4Address(entry["address"])))
            if entry.get("lease-time"):
                fixed.append(lease_time(entry["lease-time"]))
            if entry.get("always-broadcast"):
                lines.append("dhcp-broadcast=tag:" + tag)
            emit_options(lines, tag, options)
        lines.append("dhcp-host=" + ",".join(fixed))
    if server.get("always-broadcast"):
        lines.append("dhcp-broadcast=tag:" + dev)
    if server.get("bootp-support") == "none":
        lines.append(f"dhcp-ignore=tag:{dev},tag:bootp")
    elif server.get("bootp-support") == "dynamic":
        lines.append("bootp-dynamic=tag:" + dev)

    # Matchers are considered in insertion order. Assign just one pool and
    # just one option set, even for overlapping vendor-class substrings.
    for n, rule in enumerate(rules):
        if rule.get("disabled") or rule["server"] not in ("all", server["name"]):
            continue
        pool = rule.get("address-pool", base)
        try:
            if span(c, dev, pool, relay)[2] != subnet:
                raise Unready("matcher pool must be on the server subnet")
        except Unready:
            if rule["server"] == server["name"]:
                raise
            # A matcher for every server says nothing about one whose clients are on another network.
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
        if pool != base:
            pools.setdefault(pool, []).append(tag)
    ranges, held = [], taken(c)
    for n, (pool, tags) in enumerate(pools.items()):
        a, b, network_id = span(c, dev, pool, relay)
        selector = f"tag:{dev}"
        if tags:
            pool_tag = f"{prefix}pool{n}"
            for tag in tags:
                lines.append(f"tag-if=set:{pool_tag},set:{prefix}alternate,tag:{tag}")
            selector += ",tag:" + pool_tag
        elif len(pools) > 1:
            selector += f",tag:!{prefix}alternate"
        if pool == "static-only":
            specs = [f"{a},static,{network_id.netmask}"]
        else:
            specs = []
            for low, high in without(spans(c, pool), held):
                if any(low <= end and high >= start for start, end in ranges):
                    raise ValueError("overlapping DHCP matcher address pools")
                ranges.append((low, high))
                specs.append(f"{low},{high}" + (f",{network_id.netmask}" if relay else ""))
        for spec in specs:
            lines.append(f"dhcp-range={selector},set:{prefix}lan,{spec},{lease_time(server['lease-time'])}")
    emit_options(lines, prefix + "lan", defaults, [lease_prefix, match_prefix])
    address = network.get("next-server") or server.get("server-address")
    if network.get("boot-file-name") or address:
        filename = network.get("boot-file-name", "")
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
        try:
            checked = normalize(c, "matcher", item)
        except Unmatched:
            # One from before this was checked. It never found a client.
            continue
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
    active = [r for r in servers if not r["disabled"] and not unready(c, r)]
    if active:
        lines.append("script-on-renewal")
        lines.append("dhcp-script=/usr/local/bin/openros-lease-event")
    if active:
        from openros_dhcp_edge import check_servers
        from openros_pppoe import guard_interface
        for server in active:
            guard_interface(server["interface"])
        check_servers(4, [r["interface"] for r in active])
    if any(r.get("authoritative", "no") != "no" for r in active):
        # Where a server is to be silent instead, the packet rules of answers() keep these requests from the one process.
        lines.append("dhcp-authoritative")
    for key, default, yes_value, option in (("conflict-detection", True, False, "no-ping"),
                                            ("dynamic-lease-identifiers", IDENTIFIERS, "client-mac", "dhcp-ignore-clid")):
        # One process serves them all. A server that does not say goes with the ones that do.
        values = {r[key] for r in active if key in r} or {default}
        if len(values) > 1:
            raise ValueError("all active DHCP servers must agree on " + key)
        if yes_value in values:
            lines.append(option)
    for i, server in enumerate(servers):
        bindings(c, server)
        if server not in active:
            continue
        lines.extend(server_config(c, server, i, networks, rules, leases))
    return lines if active else []


def rate(value):
    """The bits a second a client may send and receive, from "2M/10M" or one number for both."""
    match = re.fullmatch(r"(\d{1,12})([kMG]?)(?:/(\d{1,12})([kMG]?))?", value)
    if not match:
        raise ValueError("Write the rate limit as 2M/10M, which is upload and download in bits a second")
    scale = {"": 1, "k": 1000, "M": 10**6, "G": 10**9}
    upload = int(match[1]) * scale[match[2]]
    download = int(match[3]) * scale[match[4]] if match[3] else upload
    if max(upload, download) > 10**12:
        raise ValueError("A rate limit goes up to 1000G")
    return upload, download


def shape(value):
    """The settings of a queue from a rate limit such as "2M/10M 4M/20M 1M/5M 10s 8 1M/1M": the rates, those of a burst, the
    average it lasts up to, the time this is measured over, the priority and the rates that are sure. Upload goes first."""
    words = value.split()
    if not 1 <= len(words) <= 6:
        raise ValueError("Write a rate limit as 2M/10M, which is upload and download in bits a second")
    both = ["/".join(map(str, rate(word))) for word in (*words[:3], *words[5:])]
    found = {"max-limit": both[0]}
    if len(words) > 1 and both[1] != "0/0":
        times = (words[3] if len(words) > 3 else "1s").split("/")
        if len(times) > 2:
            raise ValueError("Write the time of a burst as 10s or 10s/20s")
        found.update({"burst-limit": both[1], "burst-threshold": both[2] if len(words) > 2 else both[0],
                      "burst-time": "/".join(f"{interval(part + 's' * part.isdecimal())}s" for part in (times[0], times[-1]))})
    if len(words) > 4:
        found["priority"] = "/".join([str(number(words[4], 1, 8))] * 2)
    if len(words) > 5:
        found["limit-at"] = both[-1]
        if any(int(sure) > int(most) > 0 for sure, most in zip(both[-1].split("/"), both[0].split("/"))):
            raise ValueError("The sure rate is above the limit")
    return found


def networks_behind(value):
    """Networks a client leads to, from "10.1.0.0/24 10.0.0.9 1". Without a gateway it is the client itself."""
    found = []
    for item in filter(None, map(str.strip, value.split(","))):
        words = item.split()
        if len(words) > 3 or len(found) == 64:
            raise ValueError("Write a route of a lease as network, gateway and distance")
        found.append((str(ip.IPv4Network(words[0])), *(str(ip.IPv4Address(word)) for word in words[1:2]),
                      *(number(word, 1, 255) for word in words[2:])))
    return found


def carried(c):
    """True when a lease changes more of the router than the lease table."""
    return any(not row.get("disabled") and any(row.get(key) for key in (
        "add-arp", "add-dns-entries", "address-lists", "delay-threshold", "rate-limit", "routes"))
        for table in ("servers", "leases") for row in c[table].values()) or bool(silences(c))


def silences(c):
    """{interface: seconds} of the servers that do not answer the request for an address they did not give out, or not at
    once. None stands for never. Without a server that does answer, the process needs no help."""
    rows = {name(row["interface"]): AUTHORITATIVE[row.get("authoritative", "no")] for row in c["servers"].values()
            if not row.get("disabled")}
    return {dev: seconds for dev, seconds in rows.items() if seconds != 0} if any(value is not None for value in rows.values()) else {}


def answers(c, before):
    """Keep back what these servers do not answer: the request of a client that has no lease here and did not ask what there
    is. The message type is the first option in the packet of every usual client. Returns what is set up now."""
    from openros_network import command
    devices = silences(c)
    known = sorted({mac(row["active-mac-address"]) for row in lease_rows(c).values() if row.get("active-mac-address")}
                   | {mac(row["mac-address"]) for row in c["leases"].values() if not row.get("disabled")}) if devices else []
    now = {"devices": devices, "known": known}
    if now == before:
        return now
    table = f"inet {TABLE}_quiet"
    lines = []
    if devices != before.get("devices", {}):
        lines = [f"add table {table}", f"delete table {table}"]
        if devices:
            request = 'udp dport 67 @th,1984,16 0x3501 @th,2000,8'
            lines += [f"add table {table}", f"add set {table} known {{ type ether_addr; }}",
                      f"add set {table} asked {{ type ether_addr; flags dynamic,timeout; timeout 1m; size 4096; }}",
                      f"add chain {table} input {{ type filter hook input priority -11; policy accept; }}"]
            for dev, seconds in devices.items():
                early = "" if seconds is None else f"@th,128,16 < {seconds} "
                lines += [f'add rule {table} input iifname "{dev}" {request} 1 update @asked {{ ether saddr }}',
                          f'add rule {table} input iifname "{dev}" {request} 3 ether saddr != @known ether saddr != @asked {early}drop']
    elif devices:
        lines = [f"flush set {table} known"]
    if known:
        lines.append(f"add element {table} known {{ {', '.join(known)} }}")
    if lines:
        command("nft", "-f", "-", stdin="\n".join(lines) + "\n")
    return now


def queue(row, server):
    """The queue of a client with a rate limit. With the same client over IPv6 it is one for both."""
    def said(key, usual=""):
        return row.get(key) or server.get(key) or usual
    both, kind, hardware = row.get("allow-dual-stack-queue", server.get("allow-dual-stack-queue", True)), row.get("queue-type"), mac(row["mac-address"]).upper()
    return {"name": ("dhcp-ds<" if both else "dhcp<") + hardware + ">", "target": str(ip.IPv4Address(row["active-address"])),
            **shape(row["rate-limit"]), "parent": said("parent-queue").replace("none", ""), "before": said("insert-queue-before"),
            **({"queue": f"{kind}/{kind}"} if kind else {}), **({"shared": "ds " + hardware} if both else {})}


def carry_later(c):
    """The lease file and the configuration are complete only after this command, so another process follows them."""
    if carried(c):
        FOLLOWED.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        FOLLOWED.touch(mode=0o600)
    elif FOLLOWED.exists():
        FOLLOWED.unlink()
    elif not BOUND.exists():
        return
    subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--carry"], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True,
                     env={"PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"})


def wanted(c):
    """What the leases ask of the rest of the router now: ARP entries, names, address lists, packet rules, routes and queues."""
    servers = {row["name"]: row for row in c["servers"].values() if not row.get("disabled")}
    arp, hosts, lists, rules, routes, queues = {}, [], {}, [], [], []
    for server in servers.values():
        if server.get("delay-threshold"):
            # A client counts the seconds it has waited in every request.
            rules.append(f'input iifname "{name(server["interface"])}" udp dport 67 @th,128,16 < '
                         f'{interval(server["delay-threshold"])} drop')
    for row in lease_rows(c).values():
        server = servers.get(row.get("active-server"))
        if server is None or row.get("disabled") or row.get("status") != "bound":
            continue
        address, host = str(ip.IPv4Address(row["active-address"])), row.get("active-host-name", "")
        if server.get("add-arp") and not server.get("relay"):
            arp[address] = [name(server["interface"]), mac(row["active-mac-address"])]
        if server.get("add-dns-entries") and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", host):
            hosts.append(f"{address} {host.lower()}.{server.get('add-dns-entries-suffix', 'lan').lower()}")
        for item in filter(None, ",".join((server.get("address-lists", ""), row.get("address-lists", ""))).split(",")):
            lists[item, address] = min(row.get("expires-after-seconds") or LIFE, LIFE)
        for target, gateway, distance in ((*item, *(address, 1)[len(item) - 1:]) for item in networks_behind(row.get("routes", ""))):
            routes.append([target, gateway, distance])
        if row.get("rate-limit"):
            queues.append(queue(row, server))
    return arp, hosts, lists, rules, routes, queues


def carry():
    """Follow the leases: ARP entries, names, address lists and rate limits of the clients that are bound now."""
    from openros_network import command, load
    BOUND.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with BOUND.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with Path("/run/openros-network.lock").open("a") as held:
            # The command that started this saves its change when it ends.
            fcntl.flock(held, fcntl.LOCK_SH)
            c = load()
        arp, hosts, lists, rules, routes, queues = wanted(c)
        before = runtime(BOUND)
        quiet = answers(c, before.get("quiet", {}))
        if queues or before.get("queues"):
            from openros_qos import dynamic
            dynamic("dhcp", queues)
        for target, gateway, distance in before.get("routes", []):
            if [target, gateway, distance] not in routes:
                subprocess.run(["ip", "route", "del", target, "via", gateway, "proto", "16", "metric", str(distance)],
                               capture_output=True, timeout=10)
        for target, gateway, distance in list(routes):
            if [target, gateway, distance] not in before.get("routes", []) and subprocess.run(
                    ["ip", "route", "add", target, "via", gateway, "proto", "16", "metric", str(distance)],
                    capture_output=True, timeout=10).returncode:
                # There is such a route already, or the gateway is not on a network of the router.
                routes.remove([target, gateway, distance])
        for address, (dev, hardware) in before.get("arp", {}).items():
            if arp.get(address) != [dev, hardware]:
                subprocess.run(["ip", "neigh", "del", address, "dev", dev], capture_output=True, timeout=10)
        for address, (dev, hardware) in arp.items():
            if idle(dev) != "There is no interface " + dev:
                command("ip", "neigh", "replace", address, "lladdr", hardware, "dev", dev, "nud", "permanent")
        data = "".join(line + "\n" for line in hosts)
        if (HOSTS.read_text() if HOSTS.exists() else "") != data:
            atomic(HOSTS, data)
            HOSTS.chmod(0o644)
            for service in ("dns", "dns-vrf"):
                try:
                    pid = number(Path(f"/run/openros-{service}.pid").read_text().strip(), 2, 1 << 24)
                    if Path(f"/proc/{pid}/comm").read_text().strip() == "dnsmasq":
                        os.kill(pid, signal.SIGHUP)
                except (OSError, ValueError):
                    pass
        if rules != before.get("rules", []):
            chains = "".join(f"add rule inet {TABLE} {rule}\n" for rule in rules)
            command("nft", "-f", "-", stdin=f"add table inet {TABLE}\ndelete table inet {TABLE}\n" + (
                f"add table inet {TABLE}\n" + "".join(
                    f"add chain inet {TABLE} {hook} {{ type filter hook {hook} priority -10; policy accept; }}\n"
                    for hook in ("input", "forward")) + chains if rules else ""))
        listed = _lists(lists, bool(before.get("lists")))
        if arp or hosts or rules or listed or routes or queues or quiet["devices"]:
            atomic(BOUND, json.dumps({"arp": arp, "rules": rules, "lists": listed, "routes": routes, "queues": len(queues), "quiet": quiet}))
        else:
            BOUND.unlink(missing_ok=True)
    if LIFE in lists.values():
        from openros_provider import worker
        worker(__file__, "dhcp-lists")
        return True
    return False


def keep_listed():
    """Renew the entries of long leases every day, until there is none."""
    while True:
        time.sleep(RENEW)
        try:
            if not carry():
                return
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            syslog.syslog(syslog.LOG_ERR, "DHCP leases were not followed: " + str(error)[:200])


def _lists(items, before, mark=MARK):
    """Keep the clients in their address lists for as long as they hold the address."""
    if not items and not before:
        return 0
    import openros_firewall as firewall
    from openros_dns_static import _locked
    held = _locked([firewall.STATE.with_suffix(".lock")], 10)
    try:
        now, saved, kept, known = firewall.boot_time(), firewall._timed(), [], set()
        for row in saved:
            key = row["list"], row["address"]
            if row.get("comment") != mark:
                # An entry the administrator made stays as it is.
                kept.append(row)
                known.add(key)
            elif key in items and row["family"] == 4 and key not in known:
                kept.append({**row, "until": now + items[key]})
                known.add(key)
        kept += [{"family": 4, "list": item, "address": address, "since": now, "until": now + seconds, "comment": mark}
                 for (item, address), seconds in items.items() if (item, address) not in known]
        if kept != saved:
            firewall._write(firewall.TIMED, kept)
            with firewall.applying():
                firewall._apply(firewall._load())
    finally:
        for lock in held:
            lock.close()
    return len(items)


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
                                         "dynamic": True, "server": server, "disabled": False, "blocked": False})
        item.setdefault("client-id", client)
        item.update({"expires": str(expires), "active-address": address, "active-mac-address": hardware,
                     "active-client-id": client, "active-host-name": host, "host-name": host,
                     "active-server": server, "expires-after": elapsed(expires - now) if expires else "infinite",
                     "expires-after-seconds": expires - now if expires else 0,
                     "status": "bound" if item.get("address", address) == address else "conflict"})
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
            why = "" if row["disabled"] else idle(key) or unready(c, row)
            row["running"] = running and not row["disabled"] and not why
            row["status"] = "disabled" if row["disabled"] else "running" if row["running"] else "stopped"
            row["invalid"] = bool(why)
            if why:
                row["about"] = why
        if menu in ("server", "network") and "dns" in row:
            row["dns-server"] = row["dns"]
        if menu == "option":
            row["raw-value"] = option_data(row["value"]).hex()
        if menu == "alert":
            row.update(alert_status(key, row, observed, watch), invalid=bool(idle(key)))
        rows[key] = row
    return rows


def idle(dev):
    """Why no packet can come from an interface now, in words. Nothing when one can."""
    path = Path("/sys/class/net") / name(dev)
    try:
        if not int((path / "flags").read_text(), 16) & 1:
            return "The interface is off"
        return "" if (path / "carrier").read_text().strip() == "1" else "The interface has no link"
    except FileNotFoundError:
        return "There is no interface " + dev
    except (OSError, ValueError):
        return "The interface is off"


def select_key(rows, ref, menu):
    if not ref:
        raise ValueError("missing DHCP item selector")
    if menu == "lease":
        ref = ref.lower() if ":" in ref else ref
    matches = [key for key, row in rows.items() if ref == key or row[".id"] == ref.upper()
               or menu in ("server", "dns-static") and row["name"] == ref
               or menu == "lease" and row.get("address") == ref]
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
        return [{**row, "ranges": pool_text(c["pools"].get(row["address-pool"], ""))}
                for row in public(c, "server").values()], False
    if args not in ([], ["add"]) or kv.keys() - {"interface", "name", "address-pool", "ranges", "gateway", "network",
                                               "relay", "no-dns", "lease-time", "dns", "dns-server", "disabled", "comment",
                                               "authoritative", "conflict-detection", "dynamic-lease-identifiers"}:
        raise ValueError("Specify a local interface, address range and optional lease settings")
    dev = name(kv.get("interface"))
    server = label(kv.get("name", "dhcp-" + dev))
    pool = label(kv.get("address-pool", "pool-" + dev))
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+", pool) or pool in c["pools"] or pool == "static-only":
        raise ValueError("Choose an unused pool name")
    scope = valid_pool(kv.get("ranges", ""))
    ranges = pool_ranges(scope)
    first, last = min(start for start, _ in ranges), max(end for _, end in ranges)
    local = [(nic, ip.IPv4Interface(addr)) for nic, addr in c["addresses"] if ":" not in addr]
    if "network" in kv:
        # The gateway can be another router, and behind a relay the network is not on the interface.
        subnet = ip.IPv4Network(kv["network"])
        gateway = ip.IPv4Address(kv["gateway"]) if kv.get("gateway") else None
        if first not in subnet or last not in subnet or gateway and gateway not in subnet:
            raise ValueError("The gateway and the pool must be inside the DHCP network")
        if not kv.get("relay") and not any(nic == dev and a.network == subnet for nic, a in local):
            raise ValueError("Give the interface an address in this network, or set the relay address")
    else:
        candidates = [a for nic, a in local if nic == dev and first in a.network and last in a.network
                      and (not kv.get("gateway") or str(a.ip) == kv["gateway"])]
        if len(candidates) != 1:
            raise ValueError("Choose one configured gateway on the LAN containing this range")
        subnet, gateway = candidates[0].network, candidates[0].ip
    if any(start <= a.ip <= end for _, a in local for start, end in ranges):
        raise ValueError("Exclude the router's own addresses from the pool")
    for kept in c["pools"].values():
        if any(not (end < low or start > high) for start, end in pool_ranges(kept) for low, high in ranges):
            raise ValueError("Pool overlaps an existing range")
    network = {"address": str(subnet), **({"gateway": str(gateway)} if gateway else {})}
    if yes(kv.get("no-dns", "no")):
        network["no-dns"] = True
    elif kv.get("dns") or kv.get("dns-server"):
        network["dns"] = kv.get("dns") or kv["dns-server"]
    c["pools"][pool] = scope
    edit(c, "network", ["add"], network)
    opts = {k: kv[k] for k in ("lease-time", "comment", "disabled", "relay", "authoritative",
                                 "conflict-detection", "dynamic-lease-identifiers") if k in kv}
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
        if menu == "server":
            for entry in c["leases"].values():
                if entry.get("server") == old["name"]:
                    # The entry stays, for the server that takes over the subnet of its address.
                    del entry["server"]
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
    if menu == "server":
        if not row["disabled"] and (c.get("dhcp", {}).get(new) or Path(f"/run/udhcpc.{new}.pid").exists()):
            raise ValueError("disable the DHCP client before serving this interface")
        if old and old["name"] != row["name"]:
            rename(c, menu, old["name"], row["name"])
    if menu == "lease":
        for other, active in lease_rows(c).items():
            if other not in (key, new) and active.get("active-address", "") == row.get("address"):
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
    """The Ethernet and the IP address of the server whose reply this is, or None. No client IDs or payloads are retained."""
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
                return mac(source[4].hex(":")), str(ip.IPv4Address(data[12:16]))
            except ValueError:
                return None
        n += 2 + size
    return None


def alert_worker():
    """Monitor configured interfaces passively. No discovery probes or promiscuous mode."""
    from openros_script_hooks import tell
    with ALERT_LOCK.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        records = runtime(OBSERVED).get("interfaces", {})
        sockets = {}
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
                    hardware, address = server_reply(data, source) or ("", "")
                    config = wanted[dev]
                    if not hardware or hardware in config["valid"]:
                        continue
                    seen = records[dev]["servers"]
                    if hardware in seen or len(seen) >= 64:
                        continue
                    seen[hardware] = int(time.time())
                    syslog.syslog(syslog.LOG_WARNING, f"DHCP alert on {dev}: unrecognized server {hardware}")
                    try:
                        tell("alert", dev, config["event"], {"interface": dev, "address": address, "mac-address": hardware.upper()})
                    except OSError:
                        syslog.syslog(syslog.LOG_ERR, f"The script of the DHCP alert on {dev} was not started")


if __name__ == "__main__" and sys.argv[1:] == ["--watch-alerts"]:
    alert_worker()
elif __name__ == "__main__" and sys.argv[1:] == ["--carry"]:
    try:
        carry()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        syslog.syslog(syslog.LOG_ERR, "DHCP leases were not followed: " + str(error)[:200])
elif __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    import openros_workers
    openros_workers.begin()
    keep_listed()
