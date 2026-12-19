# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Typed DHCP client and local PPP profile events for the script scheduler.

Each observation is data. The callback source always comes from the current
administrative configuration and is re-selected before dispatch.
"""
from __future__ import annotations

import hashlib
import ipaddress as ip
import json
import re
import socket
import subprocess
import time

import openros_network as net
import openros_script as language

PPP = {"ppp-up": "on-up", "ppp-down": "on-down"}
KINDS = {"client4", "client6", *PPP}


def _generation(kind, name, source):
    return hashlib.sha256(json.dumps([kind, name, source]).encode()).hexdigest()


def _v4_hooks(config):
    return {net.name(dev): row["script"] for dev, row in config.get("dhcp-clients", {}).items()
            if config.get("dhcp", {}).get(dev) and row.get("script")}


def _v6_rows():
    import openros_dhcp_edge as edge
    if not edge.STATE.exists():
        return {}
    return {net.name(row["interface"]): row for row in edge.read(edge.CLIENT)
            if row.get("script") and not row["disabled"]}


def _profiles():
    import openros_access as access
    if not access.STATE.exists():
        return {}
    return {row["name"]: row for row in access.read("ppp/profile")
            if row.get("on-up") or row.get("on-down")}


def lookup(kind, name, generation):
    if kind == "client4":
        source = _v4_hooks(net.load()).get(name)
    elif kind == "client6":
        source = _v6_rows().get(name, {}).get("script")
    elif kind in PPP:
        source = _profiles().get(name, {}).get(PPP[kind])
    else:
        raise ValueError("unknown script event")
    if source and _generation(kind, name, source) == generation:
        return source
    return None


def _addresses(values, version):
    if isinstance(values, str):
        values = values.replace(",", " ").split()
    if not isinstance(values, list) or len(values) > 16:
        raise ValueError("invalid DHCP address list")
    address = ip.IPv4Address if version == 4 else ip.IPv6Address
    return [language.Address(str(address(item))) for item in values]


def _option(addresses):
    data = b"".join(ip.ip_address(value).packed for value in addresses)
    return language.Octets(data.decode("latin-1"))


def _lease4(dev):
    from openros_dhcp_client import _state
    state = _state(dev)
    if not state.get("address") or state.get("expires", 0) <= time.time():
        return None
    try:
        if state.get("ifindex") != socket.if_nametoindex(dev):
            return None
    except OSError:
        return None
    addr = ip.IPv4Interface(state["address"])
    gateway = _addresses([state["gateway"]] if state.get("gateway") else [], 4)
    server = _addresses([state["server"]] if state.get("server") else [], 4)
    dns = _addresses(state.get("dns", []), 4)
    ntp = _addresses(state.get("ntp", []), 4)
    # Expose only the option values retained by our local client. Never pass
    # through an unrestricted DHCP environment or the process command line.
    options = {code: _option(values) for code, values in (
        ("3", gateway), ("6", dns), ("42", ntp), ("54", server)) if values}
    vendor = state.get("vendor-specific-hex", "")
    if isinstance(vendor, str) and re.fullmatch(r"(?:[0-9a-fA-F]{2}){1,255}", vendor):
        options["43"] = language.Octets(bytes.fromhex(vendor).decode("latin-1"))
    return {"interface": dev, "bound": 1, "lease-address": language.Address(str(addr.ip)),
            "lease-prefix": language.Address(str(addr)), "gateway-address": gateway[0] if gateway else "",
            "server-address": server[0] if server else "", "dns-servers": dns,
            "vendor-specific": options.get("43", ""), "lease-options": options}


def _lease6(dev, row):
    prefix = language.Address(str(ip.IPv6Network(row["prefix"]))) if row.get("prefix") else None
    addr = language.Address(str(ip.IPv6Interface(row["address"]).ip)) if row.get("address") else None
    if not prefix and not addr and row.get("status") != "bound":
        return None
    dns = _addresses(row.get("dns-servers", []), 6)
    return {"interface": dev, "pd-valid": int(bool(prefix)), "pd-prefix": prefix,
            "na-valid": int(bool(addr)), "na-address": addr, "dns-servers": dns,
            "options": {"23": _option(dns)} if dns else {}}


def _active(profiles, previous):
    from openros_runtime import read
    rows = read("ppp/active", {})
    current, unresolved, identifiers = {}, set(), None
    for row in rows:
        dev = row.get("interface", "")
        if not re.fullmatch(r"ppp[0-9]{1,8}", dev):
            continue
        if not row.get("profile"):
            # A transiently unresolved link is not evidence of a disconnect.
            unresolved.add(dev)
            continue
        profile = row["profile"]
        if profile not in profiles or not row.get("name") or not row.get("address"):
            continue
        index = socket.if_nametoindex(dev)
        address = language.Address(str(ip.IPv4Address(row["address"])))
        key = dev, index, profile, row["name"], address
        if key in previous:
            current[key] = previous[key]
            continue
        if identifiers is None:
            from openros_management import rows_for
            identifiers = {r["name"]: r[".id"] for r in rows_for("interface")}
        if dev not in identifiers:
            raise ValueError("PPP interface changed during observation")
        local = language.Address(str(ip.IPv4Address(row["local-address"]))) if row.get("local-address") else None
        current[key] = {"user": row["name"], "remote-address": address, "local-address": local,
                        "interface": language.ItemId(identifiers[dev]), "interface-name": dev,
                        "caller-id": row.get("caller-id", ""), "called-id": row.get("called-id", ""),
                        "profile": profile, "service": row.get("service", "ppp")}
    for key, fields in previous.items():
        if key[0] in unresolved:
            current[key] = fields
    return current


class Bindings:
    def __init__(self):
        self.clients = {"client4": {}, "client6": {}}
        self.profiles = {}
        self.sessions = {}

    def _clients(self, kind, config):
        if kind == "client4":
            actions = _v4_hooks(config)
        else:
            rows = _v6_rows()
            actions = {dev: row["script"] for dev, row in rows.items()}
        old, current, events = self.clients[kind], {}, []
        for dev, source in actions.items():
            generation = _generation(kind, dev, source)
            lease = _lease4(dev) if kind == "client4" else _lease6(dev, rows[dev])
            current[dev] = generation, lease
            previous_generation, previous = old.get(dev, (None, None))
            if previous_generation != generation or lease == previous:
                continue
            if lease is None:
                fields = dict(previous)
                if kind == "client4":
                    fields["bound"] = 0
                else:
                    fields.update({"pd-valid": 0, "na-valid": 0, "options": {}, "dns-servers": []})
            else:
                fields = lease
            events.append((kind, dev, generation, fields))
        self.clients[kind] = current
        return events

    def _ppp(self):
        profiles = _profiles()
        active = _active(profiles, self.sessions) if profiles else {}
        events = []
        for kind, previous, other in (("ppp-down", self.sessions, active), ("ppp-up", active, self.sessions)):
            for key in previous.keys() - other.keys():
                profile = key[2]
                row = profiles.get(profile)
                if not row or self.profiles.get(profile) != row or not row.get(PPP[kind]):
                    continue
                generation = _generation(kind, profile, row[PPP[kind]])
                events.append((kind, profile, generation, previous[key]))
        self.profiles, self.sessions = profiles, active
        return events

    def poll(self):
        """Isolate providers so a temporarily unavailable one does not reset the others."""
        started = time.monotonic()
        events, failed = [], False
        for sample in (lambda: self._clients("client4", net.load()),
                       lambda: self._clients("client6", None), self._ppp):
            try:
                events.extend(sample())
            except (ValueError, TypeError, KeyError, IndexError, OSError, subprocess.SubprocessError):
                failed = True
        return started, events, failed
