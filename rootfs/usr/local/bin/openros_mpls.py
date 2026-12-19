# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Linux MPLS label space, interface input, static LFIB and IP imposition routes."""
from __future__ import annotations

import hashlib
import ipaddress as ip
import json
from pathlib import Path
import re
import socket
import struct
import sys

import openros_network as net
import openros_provider as provider
import openros_mpls_pw as pw
import openros_mpls_vpls as vpls
import openros_mpls_vpls_bgp as bgp

SETTINGS, INTERFACE = "mpls/settings", "mpls/interface"
LOCAL, REMOTE, FORWARD = "mpls/local-mapping", "mpls/remote-mapping", "mpls/forwarding-table"
SCHEMAS = {
    SETTINGS: ("set", "#platform-labels ?propagate-ttl #default-ttl !available !active-platform-labels !static-protocol"),
    INTERFACE: (provider.EDIT, "*interface ?input ?disabled comment !mtu !mpls-mtu !active !managed"),
    LOCAL: (provider.EDIT, "*#label *interface nexthop out-labels ?disabled comment !action !active !managed !dst-address !peer !used-afi"),
    REMOTE: (provider.EDIT, "*dst-address *#label *nexthop *interface additional-labels vrf ?disabled comment !active !managed !peer !used-afi !path"),
    FORWARD: ("", "!label !type !vrf !prefix !nexthops !interface !protocol !out-label !managed"),
    **pw.SCHEMAS,
    **bgp.SCHEMAS,
}
SINGLE = {SETTINGS}
HINTS = {
    SETTINGS: "Set platform-labels to the Linux incoming label table size. The highest usable label is one less. Set this before enabling MPLS input or LDP.",
    INTERFACE: "Enable input only on trusted MPLS links. MPLS MTU shows payload capacity for one 4-byte label.",
    LOCAL: "Static incoming label. Supply a directly reachable nexthop. Empty out-labels pops, a slash-separated stack swaps. Use lo without a nexthop to decapsulate locally. LDP rows are read-only.",
    REMOTE: "Push a label on a new IPv4 or IPv6 prefix via a directly connected next hop. Optional additional-labels follow the first label, outermost first. Select main or a managed VRF.",
    FORWARD: "Kernel incoming label routes. Static IP push routes appear under remote mappings.",
    **pw.HINTS,
    **bgp.HINTS,
}
SYS = Path("/proc/sys/net/mpls")
LINKS = Path("/sys/class/net")
KNOBS = {"platform-labels": "platform_labels", "propagate-ttl": "ip_ttl_propagate", "default-ttl": "default_ttl"}
DEFAULTS = {
    SETTINGS: {}, INTERFACE: {"input": True, "disabled": False},
    LOCAL: {"disabled": False, "out-labels": "", "nexthop": ""},
    REMOTE: {"disabled": False, "additional-labels": "", "vrf": "main"},
    **pw.DEFAULTS,
}
AF_MPLS = 28
PROTO = 242


def _id(*key):
    return "*D" + hashlib.sha256(str(key).encode()).hexdigest()[:8].upper()


def _dev(value):
    if value.lower() in ("all", "default", "any"):
        raise ValueError("Select a specific MPLS interface")
    return net.name(value)


def _stack(value, limit):
    if value == "":
        return ()
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{1,6}(?:/[1-9][0-9]{1,6}){0,6}", value):
        raise ValueError("Use slash-separated labels without leading zeroes")
    result = tuple(net.number(token, 16, 1048575) for token in value.split("/"))
    if len(result) > limit:
        raise ValueError("A label stack supports at most seven labels")
    return result


def _gateway(value):
    if "%" in value:
        raise ValueError("The egress interface scopes the next hop")
    addr = ip.ip_address(value)
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_reserved:
        raise ValueError("Use a unicast next hop")
    return addr


def _validate(tables):
    settings = tables[SETTINGS][0]
    maximum = settings.get("platform-labels", 0)
    if maximum != 0 and not 17 <= maximum <= 1048575:
        raise ValueError("The platform label table must be 0 or 17 to 1048575")
    if not 1 <= settings.get("default-ttl", 255) <= 255:
        raise ValueError("MPLS default TTL must be 1–255")
    labels = set()
    for path in (INTERFACE, LOCAL, REMOTE):
        keys = set()
        for row in tables[path]:
            dev = _dev(row["interface"])
            if len(row.get("comment", "")) > 255:
                raise ValueError("Comment too long")
            if path == INTERFACE:
                key = dev
                if not maximum and row["input"] and not row["disabled"]:
                    raise ValueError("Allocate the platform label table before enabling input")
            elif path == LOCAL:
                key = net.number(row["label"], 16, 1048574)
                labels.add(key)
                if not row["disabled"] and key >= maximum:
                    raise ValueError("Incoming label must be below platform-labels")
                stack = _stack(row["out-labels"], 7)
                if dev == "lo":
                    if stack or row["nexthop"]:
                        raise ValueError("Local decapsulation uses lo without a next hop or label stack")
                else:
                    _gateway(row["nexthop"])
            else:
                net.number(row["label"], 16, 1048575)
                _stack(row["additional-labels"], 6)
                prefix = ip.ip_network(row["dst-address"])
                if (str(prefix) != row["dst-address"] or prefix.is_multicast or prefix.is_loopback
                        or dev == "lo" or _gateway(row["nexthop"]).version != prefix.version):
                    raise ValueError("Use canonical unicast CIDR and a next hop in the same address family")
                key = _dev(row["vrf"]), str(prefix)
            if key in keys:
                raise ValueError("Duplicate MPLS interface, label or VRF destination")
            keys.add(key)
    pw.validate(tables, labels)


DB = provider.Database("mpls", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _attrs(raw):
    """Decode only well-formed rtnetlink attributes. Unknown fields are skipped."""
    result = {}
    while len(raw) >= 4:
        length, kind = struct.unpack_from("=HH", raw)
        if not 4 <= length <= len(raw):
            raise ValueError("Invalid route attribute")
        result[kind & 0x3fff] = raw[4:length]
        raw = raw[(length + 3) & ~3:]
    return result


def _dump(family):
    # iproute2 JSON formats for MPLS 'via', 'as' and encap vary by release.
    # Read the kernel's native route attributes instead of guessing ownership.
    request = struct.pack("=IHHIIB11x", 28, 26, 0x301, 1, 0, family)  # RTM_GETROUTE | DUMP
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as sock:
        sock.settimeout(4)
        sock.sendto(request, (0, 0))
        while True:
            raw, _, flags, source = sock.recvmsg(1 << 20)
            if source[0] or flags & socket.MSG_TRUNC or not raw:
                raise ValueError("Incomplete kernel routing snapshot")
            while len(raw) >= 16:
                length, typ, flags, sequence, _ = struct.unpack_from("=IHHII", raw)
                if not 16 <= length <= len(raw) or sequence != 1 or flags & 0x10:
                    raise ValueError("Kernel route dump interrupted")
                payload = raw[16:length]
                raw = raw[(length + 3) & ~3:]
                if typ == 3:  # NLMSG_DONE
                    if payload[:4] and int.from_bytes(payload[:4], sys.byteorder):
                        raise ValueError("Kernel route dump failed")
                    return
                if typ == 2:
                    raise ValueError("Kernel routing family unavailable")
                if typ == 24 and len(payload) >= 12 and payload[0] == family:
                    yield payload


def _labels(data):
    if len(data) % 4:
        raise ValueError("Invalid kernel label stack")
    return tuple(word[0] >> 12 for word in struct.iter_unpack("!I", data))


def _number(raw):
    return int.from_bytes(raw, sys.byteorder)


def _hop(attrs):
    try:
        dev = socket.if_indextoname(_number(attrs[4])) if 4 in attrs else ""
    except OSError:
        dev = ""
    via = attrs.get(18, b"")[2:] or attrs.get(5, b"")
    address = str(ip.ip_address(via)) if len(via) in (4, 16) else ""
    labels = _labels(attrs.get(19, b""))
    if _number(attrs.get(21, b"")) == 1:  # LWTUNNEL_ENCAP_MPLS
        labels = _labels(_attrs(attrs.get(22, b"")).get(1, b""))
    return dev, address, labels


def _routes(family):
    for raw in _dump(family):
        _, bits, _, _, table, proto, _, typ, _ = struct.unpack_from("=8BI", raw)
        attrs = _attrs(raw[12:])
        if 15 in attrs:
            table = _number(attrs[15])
        if family == AF_MPLS:
            if not attrs.get(1):
                continue
            dst = _labels(attrs[1])[0]
        else:
            default = bytes(4 if family == socket.AF_INET else 16)
            dst = str(ip.ip_network((ip.ip_address(attrs.get(1, default)), bits), strict=False))
        key = (family, table, dst)
        if 9 in attrs:  # A multi-path entry must never be mistaken for our single next hop.
            hops = attrs[9]
            while len(hops) >= 8:
                length, _, _, index = struct.unpack_from("=HBBi", hops)
                if not 8 <= length <= len(hops):
                    raise ValueError("Invalid kernel multipath entry")
                sub = _attrs(hops[8:length])
                sub[4] = struct.pack("=i", index)
                yield key, (proto, *_hop(sub), False)
                hops = hops[(length + 3) & ~3:]
        else:
            yield key, (proto, *_hop(attrs), typ == 1 and 30 not in attrs)


def _table(name, cfg):
    if name == "main":
        return 254
    link = cfg["links"].get(name, {})
    if link.get("kind") != "vrf":
        raise ValueError("Select a managed Linux VRF")
    table = net.number(link.get("table"), 1, 4294967295)
    if table in (253, 254, 255):
        raise ValueError("Reserved table number")
    return table


def _spec(path, row, cfg):
    if path == LOCAL:
        key = AF_MPLS, 254, row["label"]
        labels = _stack(row["out-labels"], 7)
    else:
        family = socket.AF_INET6 if ":" in row["dst-address"] else socket.AF_INET
        key = family, _table(row["vrf"], cfg), row["dst-address"]
        labels = (row["label"], *_stack(row["additional-labels"], 6))
    return key, (PROTO, row["interface"], str(ip.ip_address(row["nexthop"])) if row["nexthop"] else "", labels, True)


def _specs(tables):
    cfg = net.load()
    result = {}
    for path in (LOCAL, REMOTE):
        for row in tables[path]:
            if row["disabled"]:
                continue
            key, shape = _spec(path, row, cfg)
            if key in result:
                raise ValueError("Two MPLS mappings refer to the same kernel route")
            result[key] = shape
    return result


def _snapshot(keys):
    result = {key: [] for key in keys}
    for family in {k[0] for k in result}:
        for key, shape in _routes(family):
            if key in result:
                result[key].append(shape)
    return result


def _route(key, shape, adding, *, replacing=False):
    family, table, dest = key
    proto, dev, via, labels, _ = shape
    mode = "replace" if replacing else "add" if adding else "del"
    stack = "/".join(map(str, labels))
    if family == AF_MPLS:
        args = ["ip", "-f", "mpls", "route", mode, dest]
        if labels:
            args.extend(("as", stack))
        if via:
            args.extend(("via", "inet6" if ":" in via else "inet", via))
    else:
        args = ["ip", "-6" if family == socket.AF_INET6 else "-4", "route", mode, dest,
                "encap", "mpls", stack, "via", via, "table", table]
    net.command(*args, "dev", dev, "proto", proto)


def _sys(file):
    try:
        return int(file.read_text().strip())
    except OSError:
        raise ValueError("MPLS kernel feature or interface unavailable") from None


def _write(file, value):
    try:
        file.write_text(str(int(value)) + "\n")
    except OSError:
        raise ValueError("Kernel rejected the MPLS setting") from None


def _port(row):
    return bool(row and row["input"] and not row["disabled"])


def _apply(tables, previous, *, booting=False):
    if not booting:
        import openros_rsvp as rsvp
        rsvp.check_mpls(tables)
        vpls.check_static(tables)
        bgp.check_static(tables)
    before = _specs(previous)
    after = _specs(tables)
    changes = {key for key in before.keys() | after.keys() if before.get(key) != after.get(key)}
    existing = _snapshot(changes)
    for key in changes:
        if not existing[key]:
            continue
        if booting and existing[key] == [after.get(key)]:
            continue
        if existing[key] != [before.get(key)]:
            raise ValueError("A route or other label owner already uses this destination")
    settings, old = tables[SETTINGS][0], previous[SETTINGS][0]
    knobs, decreases, inputs = [], [], []
    for key, filename in KNOBS.items():
        if key not in settings or not booting and old.get(key) == settings[key]:
            continue
        file = SYS / filename
        current, desired = _sys(file), int(settings[key])
        if current == desired:
            continue
        if key == "platform-labels" and desired < current:
            # Reducing the table discards all high labels immediately. There
            # must be no affected route, including FRR/LDP and foreign ones.
            if any(k[2] >= desired and k[2] >= 16 for k, _ in _routes(AF_MPLS)):
                raise ValueError("Remove labels above the new limit first")
            if any(Path("/run/frr").glob("ldpd.pid")):
                raise ValueError("Stop LDP before shrinking the platform label table")
            decreases.append((file, current, desired))
        else:
            knobs.append((file, current, desired))
    was = {r["interface"]: r for r in previous[INTERFACE]}
    want = {r["interface"]: r for r in tables[INTERFACE]}
    for dev in was.keys() | want.keys():
        if not booting and was.get(dev) == want.get(dev):
            continue
        file = SYS / "conf" / dev / "input"
        if not file.exists() and dev not in want:
            continue
        current, desired = _sys(file), int(_port(want.get(dev)))
        if current != desired:
            inputs.append((file, current, desired))
    undo = []
    try:
        for file, current, desired in knobs:
            _write(file, desired)
            undo.append((_write, file, current))
        for key in changes:
            if key in before and existing[key]:
                _route(key, before[key], False)
                undo.append((_route, key, before[key], True))
        for key in changes:
            if key in after and not (booting and existing[key]):
                _route(key, after[key], True)
                undo.append((_route, key, after[key], False))
        observed = _snapshot(changes)
        if any(observed[k] != ([after[k]] if k in after else []) for k in changes):
            raise ValueError("The kernel did not install the requested MPLS route")
        for file, current, desired in inputs + decreases:
            _write(file, desired)
            undo.append((_write, file, current))
        pw.apply(tables, previous, undo)
    except Exception as exc:
        failed = False
        for operation, *args in reversed(undo):
            try:
                operation(*args)
            except Exception:
                failed = True
        if failed:
            raise ValueError("MPLS rollback incomplete. Review the affected routes and interfaces") from exc
        raise


def _interfaces(tables):
    saved = {row["interface"]: row for row in tables[INTERFACE]}
    entries = []
    for _, dev in socket.if_nameindex():
        file = SYS / "conf" / dev / "input"
        if not file.exists():
            continue
        try:
            enabled = bool(_sys(file))
            mtu = _sys(LINKS / dev / "mtu")
        except ValueError:
            continue
        row = saved.pop(dev, {})
        entries.append({".id": _id(dev), "interface": dev, "input": enabled, "disabled": not enabled,
                        **row, "active": enabled, "managed": bool(row), "mtu": mtu, "mpls-mtu": max(0, mtu - 4)})
    return entries + [{**r, "managed": True, "active": False} for r in saved.values()]


def _settings(tables):
    actual = {}
    for name, filename in KNOBS.items():
        file = SYS / filename
        if file.is_file():
            value = _sys(file)
            actual[name] = bool(value) if name == "propagate-ttl" else value
    return {**actual, **tables[SETTINGS][0], "available": "platform-labels" in actual,
            "active-platform-labels": actual.get("platform-labels", ""), "static-protocol": PROTO}


def read(path):
    if path in bgp.SCHEMAS:
        return bgp.read(path)
    tables = DB.load()
    if path == SETTINGS:
        return [_settings(tables)]
    if path == INTERFACE:
        return _interfaces(tables)
    if path in pw.SCHEMAS:
        return pw.read(tables) + bgp.dynamic_ports()
    cfg = net.load()
    available = (SYS / "platform_labels").exists()
    if path == FORWARD:
        if not available:
            return []
        owned = dict(_spec(LOCAL, row, cfg) for row in tables[LOCAL] if not row["disabled"])
        rows = []
        for key, shape in _routes(AF_MPLS):
            proto, dev, gateway, labels, _ = shape
            rows.append({".id": _id(key, shape), "label": key[2], "type": "swap" if labels else "pop",
                         "vrf": "main", "nexthops": gateway, "interface": dev, "protocol": proto,
                         "out-label": "/".join(map(str, labels)), "managed": owned.get(key) == shape})
        return rows
    if path not in (LOCAL, REMOTE):
        raise ValueError("Unsupported MPLS view")
    expected = {r[".id"]: _spec(path, r, cfg) for r in tables[path] if not r["disabled"]}
    active = _snapshot(k for k, _ in expected.values()) if available else {}
    rows = []
    for row in tables[path]:
        key, shape = expected.get(row[".id"], (None, None))
        result = {**row, "managed": True, "active": bool(shape and active.get(key) == [shape])}
        if path == LOCAL:
            result["action"] = "swap" if row["out-labels"] else "pop"
        else:
            result["path"] = "/".join(filter(None, [str(row["label"]), row["additional-labels"]]))
        rows.append(result)
    return rows


def change(path, verb, attrs):
    if path in bgp.SCHEMAS:
        return bgp.change(path, verb, attrs)
    with provider.locked("network"):
        attrs = dict(attrs)
        if path == INTERFACE and verb in ("set", "enable", "disable"):
            row = next((r for r in _interfaces(DB.load()) if r[".id"] == attrs.get(".id")), None)
            if row and not row["managed"]:
                attrs.pop(".id")
                if verb != "set" and attrs:
                    raise ValueError("Expected only an MPLS interface selector")
                if attrs.get("interface", row["interface"]) != row["interface"]:
                    raise ValueError("Select the original interface")
                attrs["interface"] = row["interface"]
                if verb != "set":
                    attrs["disabled"] = verb == "disable"
                verb = "add"
            elif row and verb == "enable":
                verb, attrs = "set", {".id": row[".id"], "input": True, "disabled": False}
        return DB.change(path, verb, attrs, apply=_apply)


def check_detach(devices):
    bgp.check_detach(devices)
    vpls.check_detach(devices)
    tables = DB.load()
    if any(row["interface"] in devices or row.get("vrf") in devices
           for path in (INTERFACE, LOCAL, REMOTE) for row in tables[path]):
        raise ValueError("Remove dependent MPLS interfaces and mappings first")
    pw.check_detach(tables, devices)


def check_bridge_policy(bridge, vlan_filtering):
    bgp.check_bridge_policy(bridge, vlan_filtering)
    vpls.check_bridge_policy(bridge, vlan_filtering)
    if DB.path.exists():
        pw.check_bridge_policy(DB.load(), bridge, vlan_filtering)


def check_route(prefix, table=254):
    import openros_rsvp as rsvp
    cfg = net.load()
    prefix = str(ip.ip_network(prefix, strict=False))
    rsvp.check_route(prefix,table)
    if any(not r["disabled"] and r["dst-address"] == prefix and _table(r["vrf"], cfg) == int(table)
           for r in DB.load()[REMOTE]):
        raise ValueError("The prefix is owned by an MPLS remote mapping")


def boot():
    if DB.path.exists():
        with provider.locked("network"):
            _apply(DB.load(), DB.empty()["tables"], booting=True)
    bgp.boot()
