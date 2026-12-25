# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Linux MPLS label space, interface input, static LFIB and IP imposition routes."""
from __future__ import annotations

from contextlib import nullcontext
import hashlib
import ipaddress as ip
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import time

import openros_network as net
import openros_provider as provider
import openros_mpls_pw as pw
import openros_mpls_vpls as vpls
import openros_mpls_vpls_bgp as bgp

SETTINGS, INTERFACE = "mpls/settings", "mpls/interface"
LOCAL, REMOTE, FORWARD = "mpls/local-mapping", "mpls/remote-mapping", "mpls/forwarding-table"
SCHEMAS = {
    SETTINGS: ("set", "#platform-labels #first-label dynamic-label-range ?propagate-ttl #default-ttl !available !active-platform-labels !static-protocol"),
    INTERFACE: (provider.EDIT + " move", "*interface ?input ?disabled comment #mpls-mtu !interfaces !mtu !active !managed !limited"),
    LOCAL: (provider.EDIT, "*#label dst-address vrf interface nexthop out-labels ?disabled comment !action !active !managed "
                            "!peer !used-afi"),
    REMOTE: (provider.EDIT, "*dst-address *#label *nexthop interface additional-labels vrf ?disabled comment !active !managed !peer !used-afi !path"),
    FORWARD: ("", "!label !type !action !vrf !prefix !nexthops !interface !protocol !out-label !managed"),
    **pw.SCHEMAS,
    **bgp.SCHEMAS,
}
SINGLE = {SETTINGS}
HINTS = {
    SETTINGS: "Incoming labels the kernel has room for, as dynamic-label-range=FIRST-LAST or as the table size platform-labels. LDP and BGP give out labels of that range, and start again when it moves. The first interface or label that needs the table gives it full size unless this is set.",
    INTERFACE: "Name an interface, a list of interfaces, or one of the built-in lists all, static, dynamic and none. The first entry that fits an interface counts. Enable input only on trusted MPLS links. Linux holds packets with labels to the MTU of the interface, so a larger MPLS MTU needs a larger MTU there.",
    LOCAL: "Static incoming label. With a dst-address the label is removed and the packet follows the routing table of its VRF. Or supply a directly reachable nexthop: empty out-labels pops, a slash-separated stack swaps. Use lo without a nexthop to decapsulate locally. LDP rows are read-only.",
    REMOTE: "Push a label on a new IPv4 or IPv6 prefix via a directly connected next hop. The interface follows from the next hop unless you give one. Optional additional-labels follow the first label, outermost first. Select main or a managed VRF.",
    FORWARD: "Kernel incoming label routes. Static IP push routes appear under remote mappings.",
    **pw.HINTS,
    **bgp.HINTS,
}
SYS = Path("/proc/sys/net/mpls")
LINKS = Path("/sys/class/net")
WATCH = "/usr/lib/frr/watchfrr.sh"
KNOBS = {"platform-labels": "platform_labels", "propagate-ttl": "ip_ttl_propagate", "default-ttl": "default_ttl"}
DEFAULTS = {
    SETTINGS: {}, INTERFACE: {"input": True, "disabled": False},
    LOCAL: {"disabled": False, "out-labels": "", "nexthop": ""},
    REMOTE: {"disabled": False, "additional-labels": "", "vrf": "main"},
    **pw.DEFAULTS,
}
AF_MPLS = 28
PROTO = 242
LAST = 1048575
# The lists that every router has.
LISTS = ("all", "static", "dynamic", "none")
# The interfaces that have MPLS input now. One that left its list, or lost its entry, must lose it again.
GIVEN = "openros-mpls-inputs.json"
# The interfaces that LDP works on. The routing menus say which.
SPOKEN = "openros-mpls-ldp.json"
# Who installed a label route, by the kernel's route protocol number.
OWNERS = {186: "vpn", 193: "ldp", 194: "traffic-eng"}


def _id(*key):
    return "*D" + hashlib.sha256(str(key).encode()).hexdigest()[:8].upper()


def _dev(value):
    if value.lower() in ("all", "default", "any"):
        raise ValueError("Select a specific MPLS interface")
    return net.name(value)


def _wide(value):
    """The name of an interface or of a list."""
    if not isinstance(value, str) or not value or len(value) > 128 or value != value.strip() or not value.isprintable():
        raise ValueError("Select an interface or an interface list")
    return value


def _ports_of(names):
    """The interfaces that each name stands for: the interface itself, or what is in the list now."""
    from openros_firewall_rules import members
    from openros_interfaces import FALLBACK
    here = {path.name for path in (SYS / "conf").glob("*")} if (SYS / "conf").is_dir() else set()
    lists = {name for name in names if name not in here}
    found = members(lists) if lists else {}
    # Devices that come with the drivers of the kernel, and those of a daemon, are no interfaces of the router.
    listed = {name for name in here - (FALLBACK - net.load()["links"].keys()) if not name.startswith(("pimreg", "pim6reg"))} if lists else ()
    return {name: {name} if name in here else found[name] & listed for name in names}


def reach(rows, reserved=()):
    """The entry that counts for each interface that is there: the first one that is on and names it or its list.
    reserved: interfaces that work without an entry for all of them, such as the uplink of a pseudowire."""
    rows = [row for row in rows if not row["disabled"]]
    ports, result = _ports_of({row["interface"] for row in rows}), {}
    for row in rows:
        for dev in ports[row["interface"]]:
            if dev == row["interface"] or dev not in reserved:
                result.setdefault(dev, row)
    return result


def inputs(tables):
    """The interfaces that take packets with labels: as their entry says, and without one those that LDP works on."""
    entries = reach(tables[INTERFACE], pw.reserved(tables))
    return {dev for dev, row in entries.items() if row["input"]} | _kept(SPOKEN) - entries.keys()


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


def _span(value):
    """The first label of a range, and the size of the table that has room for the last one."""
    match = re.fullmatch(r"([0-9]{1,7})-([0-9]{1,7})", value.replace(" ", ""))
    first, last = map(int, match.groups()) if match else (0, 0)
    if not 16 <= first <= last <= LAST:
        raise ValueError(f"Use a range of labels from 16 to {LAST}, such as 1000-3000")
    if last - first < 1024:
        raise ValueError("The range needs room for more than 1024 labels")
    return first, min(last + 1, LAST)


def _range(settings):
    """The first and the last label that a daemon may give out."""
    size = settings.get("platform-labels") or LAST
    return settings.get("first-label", 16), LAST if size == LAST else size - 1


def tell(settings=None):
    """Give FRR the range of labels. A daemon that took others before starts again, since it keeps what it has.
    FRR forgets this when it ends, so the service says it again after each start."""
    import openros_routing as routing
    started = settings is None
    if started:
        settings = DB.load()[SETTINGS][0] if DB.path.exists() else {}
    wanted = _range(settings)
    if started and wanted == (16, LAST) or not routing._running("zebra"):
        return
    line = f"mpls label dynamic-block {wanted[0]} {wanted[1]}" if wanted != (16, LAST) else "no mpls label dynamic-block"
    for _ in range(20):
        try:
            reply = subprocess.run(["/usr/bin/vtysh", "-d", "zebra", "-c", "configure terminal", "-c", line],
                                   stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=8)
        except (OSError, subprocess.TimeoutExpired):
            raise ValueError("FRR does not answer") from None
        if not reply.returncode or "outside the new dynamic label block" in reply.stdout:
            break
        time.sleep(.25)  # it has just started
    else:
        raise ValueError("FRR did not take the range of labels")
    for name in sorted(set(re.findall(r"chunk \[[0-9-]+\] for (ldp|bgp) outside", reply.stdout))):
        if routing._running(name + "d"):
            try:
                # What it starts keeps the output open, so there is none.
                subprocess.run([WATCH, "restart", name + "d"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=25, check=True)
            except (OSError, subprocess.SubprocessError):
                raise ValueError(f"{name}d did not start again with the new range of labels") from None


def _validate(tables):
    settings = tables[SETTINGS][0]
    maximum = settings.get("platform-labels", 0)
    if maximum != 0 and not 17 <= maximum <= 1048575:
        raise ValueError("The platform label table must be 0 or 17 to 1048575")
    if settings.get("first-label", 16) != 16 and not 16 < settings["first-label"] < maximum:
        raise ValueError("The first label must be from 16, and below platform-labels")
    if not 1 <= settings.get("default-ttl", 255) <= 255:
        raise ValueError("MPLS default TTL must be 1–255")
    labels = set()
    for path in (INTERFACE, LOCAL, REMOTE):
        keys = set()
        for row in tables[path]:
            dev = (_wide if path == INTERFACE else _dev)(row.get("interface", ""))
            if len(row.get("comment", "")) > 255:
                raise ValueError("Comment too long")
            if path == INTERFACE:
                key = row[".id"]  # the first entry for an interface counts, and another one may follow it
                net.number(row.get("mpls-mtu", 512), 512, 65535)
                if not maximum and row["input"] and not row["disabled"]:
                    raise ValueError("Allocate the platform label table before enabling input")
            elif path == LOCAL:
                key = net.number(row["label"], 16, 1048574)
                labels.add(key)
                if not row["disabled"] and key >= maximum:
                    raise ValueError("Incoming label must be below platform-labels")
                stack = _stack(row["out-labels"], 7)
                if row.get("dst-address"):
                    prefix = ip.ip_network(row["dst-address"])
                    if str(prefix) != row["dst-address"] or stack or row["nexthop"]:
                        raise ValueError("A label for a destination takes a canonical CIDR, and no next hop or label stack")
                elif dev == "lo":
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
            # FRR gives its routes a next hop object. The kernel tells the way of one that is no group with the route.
            yield key, (proto, *_hop(attrs), typ == 1 and (30 not in attrs or 4 in attrs))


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


def _ranged(tables, previous, *, booting=False):
    """Give FRR its labels before the table of the kernel shrinks, so that none of them is lost."""
    old, new = previous[SETTINGS][0], tables[SETTINGS][0]
    moved = booting or _range(old) != _range(new)
    if moved:
        tell(new)
        end = time.monotonic() + 6
        while time.monotonic() < end and any(proto in OWNERS and key[2] > _range(new)[1] for key, (proto, *_) in _routes(AF_MPLS)):
            time.sleep(.2)
    try:
        _apply(tables, previous, booting=booting)
    except Exception:
        if moved and not booting:
            tell(old)
        raise


def _kept(file):
    """The names of interfaces in a file of this start."""
    try:
        found = json.loads((provider.RUN / file).read_text())
        return {dev for dev in found if isinstance(dev, str)}
    except (OSError, ValueError, TypeError):
        return set()


def _turned(tables, before=()):
    """What to write so that the interfaces of the entries take packets with labels, and those that had an entry do not."""
    wanted, result = inputs(tables), []
    for dev in sorted(wanted | _kept(GIVEN) | set(before)):
        file = SYS / "conf" / dev / "input"
        if file.exists() and (current := _sys(file)) != (dev in wanted):
            result.append((file, current, int(dev in wanted)))
    return wanted, result


def carry(devices, held=False):
    """LDP works on these interfaces from now on. They take packets with labels, unless an entry says something else.
    held: whether the caller has the network lock."""
    if not (SYS / "conf").is_dir() or devices == _kept(SPOKEN):
        return
    net.atomic(provider.RUN / SPOKEN, json.dumps(sorted(devices)))
    refresh(held)


def refresh(held=False):
    """Follow interfaces that came or went, and lists that changed. True when an interface changed its state."""
    if not DB.path.exists():
        return False
    tables = DB.load()
    if not (tables[INTERFACE] or _kept(GIVEN) or _kept(SPOKEN)) or not (SYS / "conf").is_dir() or not _turned(tables)[1]:
        return False
    with nullcontext() if held else provider.locked("network"):
        tables = DB.load()
        wanted, turned = _turned(tables)
        for file, _, desired in turned:
            _write(file, desired)
        net.atomic(provider.RUN / GIVEN, json.dumps(sorted(wanted)))
        from openros_mpls_mangle import refresh as marks
        marks(tables)
    return bool(turned)


def follow_list(old, new):
    """An interface list has another name, or is gone, or has other members."""
    if not DB.path.exists():
        return
    with provider.locked("network"):
        for row in DB.load()[INTERFACE]:
            if old and old != new and row["interface"] == old:
                DB.change(INTERFACE, "set", {".id": row[".id"], "interface": new}, apply=_with_mangle)
    refresh()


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
    knobs, decreases = [], []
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
            decreases.append((file, current, desired))
        else:
            knobs.append((file, current, desired))
    # One that is not there yet gets its input when it comes.
    before_all = inputs(previous) if previous[INTERFACE] else ()
    ports, turned = (_turned(tables, before_all) if tables[INTERFACE] or before_all or _kept(GIVEN) or _kept(SPOKEN)
                     else (set(), []))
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
        for file, current, desired in turned + decreases:
            _write(file, desired)
            undo.append((_write, file, current))
        pw.apply(tables, previous, undo)
        if ports != _kept(GIVEN):
            net.atomic(provider.RUN / GIVEN, json.dumps(sorted(ports)))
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


def _limit(row, sizes):
    """What Linux holds packets with labels to when the entry asks for something else. sizes: the MTUs it reaches."""
    if "mpls-mtu" not in row or row["disabled"] or not sizes or sizes == {row["mpls-mtu"]}:
        return ""
    sizes = sorted(sizes)
    found = f"{sizes[0]} to {sizes[-1]}" if len(sizes) > 1 else sizes[0]
    return f"Linux holds packets with labels to the MTU of the interface, {found} here"


def _interfaces(tables):
    """The entries in their order, and after them the interfaces that none of them names."""
    counts, entries, named = reach(tables[INTERFACE], pw.reserved(tables)), [], set()
    for row in tables[INTERFACE]:
        named.add(row["interface"])
        found = sorted(dev for dev, first in counts.items() if first is row)
        sizes = {}
        for dev in found:
            try:
                sizes[dev] = _sys(LINKS / dev / "mtu"), bool(_sys(SYS / "conf" / dev / "input"))
            except ValueError:
                continue
        entries.append({**row, "interfaces": ",".join(found), "managed": True,
                        "active": bool(sizes) and all(on for _, on in sizes.values()),
                        **({"mtu": sizes[row["interface"]][0]} if row["interface"] in sizes else {}),
                        "limited": _limit(row, {size for _, size in ((dev, size) for dev, (size, _) in sizes.items() if dev != "lo")})})
    for _, dev in socket.if_nameindex():
        if dev in named:
            continue
        file = SYS / "conf" / dev / "input"
        if not file.exists():
            continue
        try:
            enabled = bool(_sys(file))
            mtu = _sys(LINKS / dev / "mtu")
        except ValueError:
            continue
        entries.append({".id": _id(dev), "interface": dev, "input": enabled, "disabled": not enabled,
                        "active": enabled, "managed": False, "mtu": mtu})
    return entries


def _label_range(size, first=16):
    return f"{first}-{LAST if size == LAST else size - 1}" if size > first else ""


def _settings(tables):
    actual = {}
    for name, filename in KNOBS.items():
        file = SYS / filename
        if file.is_file():
            value = _sys(file)
            actual[name] = bool(value) if name == "propagate-ttl" else value
    # Without a choice of the administrator the first MPLS entry gives the kernel the whole table.
    actual["dynamic-label-range"] = _label_range(actual.get("platform-labels", 0), tables[SETTINGS][0].get("first-label", 16)) or (
        "" if "platform-labels" in tables[SETTINGS][0] else _label_range(LAST))
    return {**actual, **tables[SETTINGS][0], "available": "platform-labels" in actual,
            "active-platform-labels": actual.get("platform-labels", ""), "static-protocol": PROTO}


def _bound(tables):
    """The destinations that labels stand for, as the static table, LDP and RSVP know them."""
    import openros_routing as routing
    import openros_rsvp as rsvp
    result = {"static": {row["label"]: row["dst-address"] for row in tables[LOCAL] if row.get("dst-address")}, "ldp": {}, "te": ()}
    try:
        result["ldp"] = {int(row["label"]): row["dst-address"] for row in routing._ldp("local") if row["label"].isdecimal()}
        if rsvp.DB.path.exists():
            result["te"] = {row["local-label"] for row in rsvp.DB.load()[rsvp.TUNNEL] if "local-label" in row}
    except (OSError, ValueError):
        pass  # The kernel's table is complete without the names of its owners.
    return result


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
        rows, prefixes = [], _bound(tables)
        for key, shape in _routes(AF_MPLS):
            proto, dev, gateway, labels, _ = shape
            rows.append({".id": _id(key, shape), "label": key[2], "action": "swap" if labels else "pop",
                         "type": OWNERS.get(proto, "traffic-eng" if key[2] in prefixes["te"] else ""),
                         "prefix": prefixes["ldp"].get(key[2], "") if proto != PROTO else prefixes["static"].get(key[2], ""),
                         "vrf": dev if cfg["links"].get(dev, {}).get("kind") == "vrf" else "main",
                         "nexthops": gateway, "interface": dev, "protocol": proto,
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


def _complete(path, attrs, old):
    """Work out the interface of a mapping that names a destination or a next hop alone."""
    if path == SETTINGS and "dynamic-label-range" in attrs:
        first, size = _span(attrs.pop("dynamic-label-range"))
        if attrs.setdefault("platform-labels", size) != size or attrs.setdefault("first-label", first) != first:
            raise ValueError("Set dynamic-label-range or platform-labels, not both")
    if path == LOCAL and (attrs.get("dst-address") or old.get("dst-address")) and attrs.get("dst-address") != "":
        if attrs.get("dst-address"):
            attrs["dst-address"] = str(ip.ip_network(attrs["dst-address"]))
        table = attrs.get("vrf", old.get("vrf", "main")) or "main"
        if attrs.get("interface", "lo") not in ("", "lo", table):
            raise ValueError("Give a destination or an interface with a next hop, not both")
        attrs.update({"interface": "lo" if table == "main" else table, "nexthop": "", "out-labels": ""})
    elif path == LOCAL and attrs.get("vrf"):
        raise ValueError("A VRF belongs to a destination")
    if path == REMOTE and attrs.get("nexthop", old.get("nexthop")) and not attrs.get("interface") and (
            "nexthop" in attrs or "interface" in attrs):
        hop = str(_gateway(attrs.get("nexthop", old.get("nexthop"))))
        table = attrs.get("vrf", old.get("vrf", "main"))
        try:
            found = json.loads(net.command("ip", "-j", "route", "get", hop,
                                           *(("vrf", _dev(table)) if table != "main" else ())))
        except ValueError:
            found = []
        if len(found) != 1 or "gateway" in found[0] or not found[0].get("dev") or found[0]["dev"] == "lo":
            raise ValueError("The next hop is not on a connected network")
        attrs["interface"] = found[0]["dev"]


def _room(path, verb, attrs):
    if (path in (INTERFACE, LOCAL) and verb in ("add", "set", "enable") and attrs.get("disabled") is not True
            and not (path == INTERFACE and attrs.get("input") is False)):
        allot()


def allot():
    """Give the kernel its label table when the first entry needs it. An administrator who set a size keeps it.
    Called with the network lock held."""
    if "platform-labels" not in DB.load()[SETTINGS][0]:
        size = _sys(SYS / "platform_labels")
        DB.change(SETTINGS, "set", {"platform-labels": size if size > 16 else LAST}, apply=_apply)


def _with_mangle(tables, previous):
    """Traffic class rules for all MPLS interfaces move with the interfaces."""
    from openros_mpls_mangle import refresh
    _apply(tables, previous)
    try:
        refresh(tables)
    except Exception:
        _apply(previous, tables)
        raise


def known(name):
    """Whether an interface or an interface list has this name."""
    if name in LISTS or name in {dev for _, dev in socket.if_nameindex()}:
        return True
    from openros_sections import _load
    return any(row["name"] == name for row in _load()["tables"].get("interface/list", ()))


def _fits(old, attrs):
    """Refuse an entry for something that is not there, or with a limit that Linux would not keep."""
    row = {**old, **attrs}
    name, size = row.get("interface", ""), row.get("mpls-mtu")
    if name != old.get("interface") and not known(name):
        raise ValueError("There is no interface or interface list of this name")
    if name not in {dev for _, dev in socket.if_nameindex()}:
        return
    if (SYS / "conf").is_dir() and not (SYS / "conf" / name).is_dir():
        raise ValueError("Linux takes no packets with labels on this kind of interface")
    if size not in ("", None) and int(size) < _sys(LINKS / name / "mtu"):
        raise ValueError("Linux cannot hold packets with labels to less than the MTU of the interface. Change that one")


def _place(rows, row, destination):
    if row[".id"] == destination:
        return
    rows.remove(row)
    at = next((place for place, other in enumerate(rows) if other[".id"] == destination), None)
    if at is None and destination != "end":
        raise ValueError("Select an entry and a destination or end")
    rows.insert(len(rows) if at is None else at, row)


def change(path, verb, attrs):
    if path in bgp.SCHEMAS:
        return bgp.change(path, verb, attrs)
    with provider.locked("network"):
        attrs = dict(attrs)
        if verb == "move":
            row = next((row for row in DB.load()[INTERFACE] if row[".id"] == attrs.get(".id")), None)
            if path != INTERFACE or row is None or attrs.keys() != {".id", "destination"}:
                raise ValueError("Select an entry and a destination or end")
            return DB.change(path, "set", {".id": row[".id"], "disabled": row["disabled"]}, apply=_with_mangle,
                             linked=lambda tables, _, moved: _place(tables[path], moved, attrs["destination"]))
        if verb in ("add", "set") and path in (SETTINGS, LOCAL, REMOTE):
            old = next((row for row in DB.load()[path] if row[".id"] == attrs.get(".id")), {})
            _complete(path, attrs, old)
        _room(path, verb, attrs)
        if path == INTERFACE and verb in ("add", "set") and {"interface", "mpls-mtu"} & attrs.keys():
            shown = next((row for row in _interfaces(DB.load()) if row[".id"] == attrs.get(".id")), {})
            _fits({key: shown[key] for key in ("interface", "mpls-mtu") if key in shown}, attrs)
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
        return DB.change(path, verb, attrs, apply={INTERFACE: _with_mangle, SETTINGS: _ranged}.get(path, _apply))


def check_detach(devices, *, port_only=False):
    bgp.check_detach(devices)
    vpls.check_detach(devices, port_only=port_only)
    tables = DB.load()
    if any(row["interface"] in devices or row.get("vrf") in devices
           for path in (INTERFACE, LOCAL, REMOTE) for row in tables[path]):
        raise ValueError("Remove dependent MPLS interfaces and mappings first")
    pw.check_detach(tables, devices, port_only=port_only)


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
            _ranged(DB.load(), DB.empty()["tables"], booting=True)
    bgp.boot()
