# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""VRRP: what keepalived is told for each virtual router, and in which state each of them is.

A virtual router without address= has an interface of its own. keepalived makes it, with the MAC address that belongs to
the number of the router. The addresses of /ip address and /ipv6 address on that interface are the virtual ones: they are
there while this router is the master, and gone while another one is. A virtual router with address= has no interface. Its
one address appears on the interface it runs on."""
from __future__ import annotations

import ipaddress as ip
import json
import re

import openros_network as net

NAME = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}"
# The settings that files of an earlier OpenROS do not have.
LATER = {"address": "", "authentication": "none", "password": "", "v3-protocol": "ipv4", "v3-checksum-as-v2": False,
         "group-authority": "", "on-master": "", "on-backup": "", "on-fail": "", "arp": "enabled", "arp-timeout": "auto",
         "remote-address": "", "connection-tracking-port": 8275, "connection-tracking-mode": "passive-active"}
CHOICES = {"authentication": ("none", "simple", "ah"), "v3-protocol": ("ipv4", "ipv6"),
           "connection-tracking-mode": ("passive-active", "active-active"),
           "arp": ("enabled", "disabled", "proxy-arp", "local-proxy-arp")}
SCRIPTS = ("on-master", "on-backup", "on-fail")
# As many addresses as an advertisement of keepalived has room for. The others come and go with them.
TOLD = 20


def seconds(text):
    return float(text.removesuffix("s"))


def clean(key, value):
    """One of the settings above, or the interval, in the form it is kept in."""
    if key == "interval":
        from openros_interfaces import seconds as told
        hundredths = round(told(value) * 100)
        if not 1 <= hundredths <= 25500:
            raise ValueError("Expected an interval of 10ms to 255s")
        return f"{hundredths / 100:g}s"
    if key in CHOICES:
        if value not in CHOICES[key]:
            raise ValueError(f"Expected {key} to be one of {', '.join(CHOICES[key])}")
        return value
    if key == "password":
        # Eight letters are what the protocol has room for. keepalived would leave out the others.
        if not isinstance(value, str) or len(value) > 8 or not value.isascii() or not value.isprintable() or set(value) & {'"', "\\"}:
            raise ValueError("The password of VRRP has at most 8 characters, without quotes and backslashes")
        return value
    if key == "group-authority":
        if value not in ("", "none") and not re.fullmatch(NAME, str(value)):
            raise ValueError("Expected self or the name of a VRRP interface")
        return "" if value == "none" else value
    if key == "remote-address":
        address = ip.ip_address(str(value)) if value else ""
        return "" if not value or address.is_unspecified else str(address)
    if key == "connection-tracking-port":
        return net.number(value, 1, 65535)
    if key == "arp-timeout":
        from openros_interfaces import seconds as told, span
        return "auto" if value in ("", "auto") else span(net.number(int(told(str(value))), 1, 604800))
    if key in SCRIPTS:
        if not isinstance(value, str) or len(value.encode()) > 32768 or any(ord(c) < 32 and c not in "\r\n\t" for c in value):
            raise ValueError("Invalid script")
        return value
    raise KeyError(key)


def upgraded(tables, menu):
    """The rows of a file, with the settings that came later."""
    for row in tables[menu]:
        for key, value in LATER.items():
            row.setdefault(key, value)
    return tables


def check(row):
    """What the settings of one virtual router mean together."""
    interval = seconds(row["interval"])
    if row["version"] == 3:
        if row["authentication"] != "none":
            raise ValueError("Version 3 of VRRP has no authentication. Set version=2 for it")
        if interval > 40:
            raise ValueError("VRRP v3 interval must be at most 40 seconds")
    elif interval != int(interval):
        raise ValueError("Version 2 of VRRP counts in whole seconds")
    if row["group-authority"] == row["name"]:
        raise ValueError("Write self for a VRRP interface that leads its group")
    if row["address"] and (row["arp"], row["arp-timeout"]) != ("enabled", "auto"):
        raise ValueError("A virtual router with address= has no interface of its own that could have arp")
    if row["address"] and family(row) == 6:
        raise ValueError("address= takes an IPv4 address. Leave it out for IPv6 and use /ipv6 address")


def own(row):
    return not row["address"]


def family(row):
    # Version 2 of the protocol is for IPv4 only, whatever is set for version 3.
    return 6 if row["version"] == 3 and row["v3-protocol"] == "ipv6" else 4


def mac(row):
    return f"00:00:5E:00:{2 if family(row) == 6 else 1:02X}:{row['vrid']:02X}"


def rows():
    """The virtual routers as they are saved."""
    import openros_redundancy as redundancy
    return redundancy._load()["tables"][redundancy.VRRP] if redundancy.STATE.exists() else []


def virtual(dev):
    """True for an interface that keepalived makes, and gives its addresses."""
    try:
        return any(own(row) and row["name"] == dev for row in rows())
    except (OSError, ValueError):
        return False


def addresses(row, config):
    """The virtual addresses of an interface, first those of the family that the protocol runs in: (told, others)."""
    found = [ip.ip_interface(cidr) for dev, cidr in config["addresses"] if dev == row["name"]]
    mine = [entry for entry in found if entry.version == family(row)]
    if family(row) == 6:
        # A router is known by its link-local address, so this one comes first.
        if not any(entry.ip.is_link_local for entry in mine):
            mine.insert(0, ip.IPv6Interface(f"fe80::200:5eff:fe00:2{row['vrid']:02x}/64"))
        mine.sort(key=lambda entry: not entry.ip.is_link_local)
    return mine[:TOLD], mine[TOLD:] + [entry for entry in found if entry.version != family(row)]


def obstacle(row, routers, links, config):
    """Why a virtual router with an interface of its own cannot run now, or None."""
    link = links.get(row["interface"], {})
    if row["disabled"]:
        return "disabled"
    if link.get("link_type") != "ether" or link.get("master") or "MULTICAST" not in link.get("flags", ()) or any(
            own(other) and other["name"] == row["interface"] for other in routers):
        return "unavailable"
    if not addresses(row, config)[0]:
        return "no-address"
    if row["authentication"] != "none" and not row["password"]:
        return "no-password"
    leader = row["group-authority"]
    if leader not in ("", "self"):
        first = next((other for other in routers if own(other) and other["name"] == leader), None)
        if not first or first["group-authority"] not in ("", "self") or obstacle(first, routers, links, config):
            return "no-group"
    return None


def instance(row, places, more=(), *lines):
    """The settings of keepalived for one virtual router."""
    text = [f"vrrp_instance OR_{row['.id'][1:]} {{", "    state BACKUP", f"    interface {row['interface']}",
            f"    virtual_router_id {row['vrid']}", f"    priority {row['priority']}", f"    version {row['version']}",
            f"    advert_int {row['interval'][:-1]}", *lines]
    if row["v3-checksum-as-v2"] and row["version"] == 3 and family(row) == 4:
        text.append("    v3_checksum_as_v2")
    if row["authentication"] != "none":
        text += ["    authentication {", f"        auth_type {'AH' if row['authentication'] == 'ah' else 'PASS'}",
                 f"        auth_pass \"{row['password']}\"", "    }"]
    if not row["preemption-mode"]:
        text.append("    nopreempt")
    for word, found in ("virtual_ipaddress", places), ("virtual_ipaddress_excluded", more):
        if found:
            text += [f"    {word} {{", *(f"        {place}" for place in found), "    }"]
    return [*text, "}", ""]


def instances(routers, links, config):
    """The settings of keepalived for the virtual routers that have an interface of their own and can run."""
    text, groups = [], {}
    for row in routers:
        if not own(row) or obstacle(row, routers, links, config):
            continue
        told, others = addresses(row, config)
        # Other routers speak from the address of the virtual router, and Linux gives those frames to this interface only.
        # So the program listens and speaks there. On the interface below it would miss them, and two routers would be master.
        text += instance(row, told, others, f"    use_vmac {row['name']}")
        leader = row["name"] if row["group-authority"] == "self" else row["group-authority"]
        groups.setdefault(leader or row["name"], []).append(row)
    for number, (leader, members) in enumerate(sorted(groups.items())):
        if len(members) > 1:
            # When one of them changes its state, the others do too.
            text += [f"vrrp_sync_group OG_{number} {{", "    group {", *(f"        OR_{row['.id'][1:]}" for row in members), "    }", "}", ""]
    return text


def present(dev=None):
    """{interface: its addresses}, of both families."""
    listed = json.loads(net.command("ip", "-j", "address", "show", *(("dev", dev) if dev else ())) or "[]")
    return {entry.get("ifname"): {f"{found['local']}/{found['prefixlen']}" for found in entry.get("addr_info", []) if found.get("local")}
            for entry in listed}


def state(row, routers, running, links, config, found):
    """In which state a virtual router with an interface of its own is."""
    why = obstacle(row, routers, links, config)
    if why:
        return why
    if "LOWER_UP" not in links[row["interface"]].get("flags", ()):
        return "link-down"
    if not running or row["name"] not in found:
        return "unavailable"
    return "address-active" if {str(place) for place in addresses(row, config)[0]} & found[row["name"]] else "waiting"


def finish(routers, links, config):
    """Set on the interfaces of keepalived what keepalived has no word for."""
    import time
    import openros_interfaces as interfaces
    until = time.monotonic() + 2
    for row in routers:
        if own(row) and not obstacle(row, routers, links, config):
            there = interfaces.SYS / row["name"]
            while not there.exists() and time.monotonic() < until:
                time.sleep(.05)
            if there.exists():
                interfaces.set_arp(row["name"], {"arp": row["arp"], "arp-timeout": row["arp-timeout"]})
