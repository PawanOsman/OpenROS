# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Locally generated OpenROS WinBox menu definitions. No filesystem paths from clients."""
from functools import lru_cache
import gzip
import hashlib
import json
import zlib


def field(label, kind, key, **options):
    return dict(name=label, type=kind, id=key, **options)


def page(label, path, fields, *, group=None, kind="map", title=None, **options):
    child = {"name": title or label, "title": title or label, "type": kind, "path": path,
             "c": fields, **options}
    result = {"name": label, "title": label, "c": [child]}
    if group:
        result["group"] = group
    return result


def menus():
    # WinBox binds status bar slots by caption as well as the wire field ID.
    iface = {"type": "dynamic", "path": [20, 0]}
    def enum(values):
        return {"type": "static", "map": values}

    def optional(label, flag, kind, key, **options):
        return field(label, "opt", flag, width=128, c=[dict(type=kind, id=key, **options)])

    def firewall(nat=False):
        actions = {0: "accept", **({20: "src-nat", 21: "masquerade", 22: "dst-nat", 23: "redirect"}
                                    if nat else {10: "drop", 11: "reject"})}
        fields = [
            field("Chain", "string", "s27", width=100),
            field("Action", "enm", "u28", values=enum(actions), width=118),
            optional("Protocol", "b194", "enm", "ub", values=enum(
                {1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 51: "ah", 58: "icmpv6"})),
            optional("Input interface", "b190", "enm", "u1", values=iface),
            optional("Output interface", "b191", "enm", "u2", values=iface),
            optional("Source", "b1a2", "network", "u32", maskid="u33"),
            optional("Destination", "b1a3", "network", "u34", maskid="u35"),
            optional("Source list", "b1b3", "string", "s59"),
            optional("Destination list", "b1b4", "string", "s5a"),
            optional("Source ports", "b1b7", "multinumber", "U62",
                     c=[dict(type="number", range=1, min=1, max=65535)]),
            optional("Destination ports", "b1b8", "multinumber", "U63",
                     c=[dict(type="number", range=1, min=1, max=65535)])]
        if nat:
            fields += [optional("Translate to", "b3ee", "ipaddr", "u3e8"),
                       optional("Target port", "b3ef", "number", "u3ea", min=1, max=65535)]
        fields.extend([{"type": "enable"}, {"type": "comment"}])
        return page("NAT" if nat else "Filter Rules", [20, 5 if nat else 3], fields,
                    group="IP", nameval="Chain", refetchonchange=1, ordered=1)

    resources = [
        ("CPU", "string", "s4"), ("CPU Count", "number", "u18"),
        ("CPU Load", "number", "u9"), ("CPU Frequency", "number", "u5"),
        ("Uptime", "interval", "u1"), ("Total Memory", "kbytes", "u2"),
        ("Free Memory", "kbytes", "u3"), ("Total HDD Size", "kbytes", "ua"),
        ("Free HDD Space", "kbytes", "ub"), ("Version", "string", "s16"),
        ("Board Name", "string", "s2c"), ("Architecture Name", "string", "s1a"),
        ("Build Time", "string", "s27")]
    pages = [
        page("Interfaces", [20, 0], [
            field("Name", "string", "s10006", width=140),
            field("Type", "enm", "u10001", values=enum({1: "Ethernet", 12: "Bridge", 30: "VLAN",
                  0: "Other", 40: "Bond", 70: "WireGuard", 80: "Loopback", 81: "Dummy",
                  82: "Veth", 83: "VRF", 84: "MACVLAN", 85: "IPVLAN", 86: "Tunnel"}), ro=1, width=96),
            field("MTU", "number", "u10064", min=68, max=65535, width=70),
            field("MAC Address", "macaddr", "r3e9", ro=1, width=150),
            field("Running", "bool", "b1000e", ro=1, width=80),
            field("Rx bytes", "bigdecimal", "q100fc", ro=1, width=100),
            field("Tx bytes", "bigdecimal", "q100fd", ro=1, width=100),
            {"type": "enable"}], title="Interface", nameval="Name", nonaddable=1, generic="iface"),
        page("Addresses", [20, 1], [
            field("Address", "network", "u1", maskid="u3", width=162),
            field("Network", "ipaddr", "u2", ro=1, width=124),
            field("Interface", "enm", "ua", values=iface, width=120),
            {"type": "dynamic"}], title="Address", group="IP", nameval="Address", refetchonchange=1),
        page("Routes", [44, 21], [
            field("Destination", "addr", "m105", allow="4", width=180),
            field("Gateway", "addr", "m10d", allow="4", width=160),
            {"type": "dynamic"}], title="Route", group="IP", nameval="Destination", refetchonchange=1),
        page("DNS", [14, 2], [
            field("Servers", "multi", "Ma", c=[dict(type="addr", allow="4", req=1)]),
            field("Allow Remote Requests", "bool", "b3")], kind="item", group="IP"),
        page("Address Lists", [20, 35], [
            field("List", "string", "sfe0010", width=156),
            field("Address", "network", "u3", maskid="u4", width=182),
            {"type": "enable"}, {"type": "comment"}], group="IP", nameval="List"),
        firewall(), firewall(True),
        page("Pool", [84, 2], [field("Name", "string", "sa", width=140),
             field("Ranges", "multinetwork", "Ub", c=[dict(type="network", range=1)], width=234)],
             group="IP", nameval="Name", refetchonchange=1),
        page("Neighbors", [10, 1], [field("Interface", "enm", "u4", values=iface, width=122),
             field("IP Address", "ipaddr", "u1", width=132),
             field("MAC Address", "macaddr", "r2", width=150),
             field("Identity", "string", "s6", width=150),
             field("Platform", "string", "s8", width=104),
             field("Version", "version", "s7", width=116),
             field("Board Name", "string", "sc", width=132),
             field("Interface Name", "string", "sf", width=125),
             field("Age", "number", "u3", postfix="s", width=60),
             field("Uptime", "interval", "ua", width=135),
             field("Discovered By", "set", "u16", values=enum({0:"CDP", 1:"LLDP", 2:"MNDP"}), width=110),
             field("IPv6 Address", "ip6addr", "ae"), field("IPv6", "bool", "bd"),
             field("Software ID", "string", "sb"), field("System Description", "string", "s10")],
             group="IP", ro=1, autorefresh=5000),
        page("Services", [68, 1], [field("Name", "string", "s1", width=172),
             field("Port", "number", "u2"), {"type": "enable"}], group="IP", ro=1, nameval="Name"),
        page("Identity", [24, 1], [field("Identity", "string", "sc")],
             group="System", kind="item", autostart=1),
        page("Resources", [24, 2], [field(*prop) for prop in resources],
             title="Resource", kind="item", group="System", ro=1, autorefresh=5000),
        page("Clock", [24, 0], [
            field("Time", "clocktime", "u1e", ro=1), field("Date", "clockdate", "u1f", ro=1),
            field("Time Zone Name", "string", "s1a"), field("GMT Offset", "timezone", "u1b", ro=1),
            field("DST Active", "bool", "b16", ro=1)], kind="item", group="System", autorefresh=5000),
        page("WireGuard", [20, 210], [
            field("Name", "string", "s1", width=125),
            field("Listen Port", "number", "u2", min=0, max=65535, width=95),
            field("Public Key", "string", "s3", width=394, ro=1)], nameval="Name", refetchonchange=1),
        page("WireGuard Peers", [20, 211], [
            field("Interface", "string", "s1", width=120), field("Allowed Addresses", "string", "s2", width=185),
            field("Endpoint", "string", "s3", width=147),
            field("Public Key", "string", "s4", width=360),
            field("Keepalive (s)", "number", "u5", min=0, max=65535, width=112)],
            nameval="Public Key", refetchonchange=1),
        page("Packages", [24, 23], [
            field("Name", "string", "s1", width=210), field("Version", "string", "s2", width=260)],
             group="System", ro=1, nameval="Name"),
        page("Users", [13, 1], [field("Name", "string", "s1", width=168)],
             group="System", ro=1, nameval="Name"),
        page("Log", [3, 4], [field("Buffer", "string", "s2", width=94),
             field("Message", "multilinestring", "s3", width=650)], ro=1),
    ]
    # Desktop clients look up this exact tab on startup for version polling.
    # An ISO installation has no online RouterOS package channel.
    packages = next(p for p in pages if p["name"] == "Packages")
    packages["c"].append({"name": "Check For Updates", "title": "Check For Updates",
                          "type": "item", "path": [24, 24], "ro": 1, "c": [
                              field("Installed Version", "string", "s1", ro=1),
                              field("Latest Version", "string", "s2", ro=1),
                              field("Status", "string", "s3", ro=1),
                              field("state", "number", "u5", nonpublic=1, ro=1)]})
    from openros_winbox_dhcp import menus as dhcp_menus
    from openros_winbox_jobs import menus as job_menus
    from openros_winbox_links import menus as link_menus
    pages.extend(link_menus())
    pages.extend(dhcp_menus())
    pages.extend(job_menus())
    for entry in pages:
        if entry.get("group"):
            entry["groupIcon"] = {"IP": 6, "System": 8}.get(entry["group"], 6)
        else:
            entry["icon"] = 5 if entry["name"] == "Interfaces" else 9
    # A local terminal is type 0. Never expose the outbound client types.
    console = page("Console", [], [
        field("Type", "enm", "u1", values=enum({0: "Local"}), **{"def": 0})
    ], group="Tools", kind="termopen", title="Console")
    console["groupIcon"] = 16
    pages.append(console)
    pages.append({"name": "New Terminal", "title": "Terminal", "icon": 16, "c": [
        {"type": "alias", "title": "Terminal", "group": "Tools", "autostart": 1,
         "open": "Console", "tab": "Console", "link": [{"dst": "Type", "conv": "put", "val": 0}]}]})
    from openros_winbox_sections import windows
    return windows(pages)


def files():
    from openros_presentation import revision
    return _files(revision())


@lru_cache(maxsize=1)
def _files(revision):
    """Build a menu-file list for the currently active package set.

    Keep all tabs of a shared window together. Local additions belong to the
    module that owns the window. Content hashes invalidate a stale client cache.
    """
    from openros_sections import registry
    owners = {}
    for p in registry().values():
        module = p["module"]
        if module == "openros" or not module.isascii() or not module.isalnum():
            continue
        key = p["group"], p["menu"]
        if key not in owners or module == "roteros":
            owners[key] = module
    groups = {"roteros": []}
    for window in menus():
        key = window.get("group", ""), window["name"]
        groups.setdefault(owners.get(key, "roteros"), []).append(window)
    result, listing = {"skins/.json": b"{}"}, []
    for module, windows in groups.items():
        if not windows:
            continue
        raw = json.dumps(windows, separators=(",", ":")).encode("ascii")
        data = gzip.compress(raw, mtime=0)
        token = hashlib.sha256(data).hexdigest()[:12]
        name, unique = module + ".jg", f"{module}-{token}.jg"
        listing.append('{ crc: %d, size: %d, name: "%s", unique: "%s", version: "7.24.8" },\n'
                       % (zlib.crc32(data), len(data), name, unique))
        for alias in (name, unique, name + ".gz", unique + ".gz"):
            result[alias] = data
    result["list"] = "".join(listing).encode("ascii")
    return result


def transfer(session, cmd, path, handle, size):
    """Bound open file count and retire each handle on the final read."""
    if not hasattr(session, "_downloads"):
        session._downloads = {}
        session._next_download = 1
    active = session._downloads
    if cmd == 7:
        if isinstance(path, bytes):
            path = path.decode("ascii", "replace")
        if not isinstance(path, str) or len(active) >= 16:
            raise ValueError("cannot open source file")
        data = files().get(path.removeprefix("/"))
        if data is None:
            raise ValueError("cannot open source file")
        key = session._next_download
        session._next_download += 1
        active[key] = (data, 0)
        return key, len(data)
    if type(handle) is not int or handle not in active:
        raise KeyError("unknown session id")
    if cmd == 5:
        del active[handle]
        return None
    if type(size) is not int or size <= 0:
        raise ValueError("invalid read length")
    data, pos = active[handle]
    chunk = data[pos:pos + min(size, 32768)]
    pos += len(chunk)
    if pos == len(data):
        del active[handle]
    else:
        active[handle] = (data, pos)
    return chunk, pos == len(data)
