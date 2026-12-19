# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Typed DHCP views and fixed CLI operations for authenticated WinBox sessions."""
import ipaddress
import re

from openros_management import management_config
from openros_network import name as interface_name, ips, valid_range

SET, ADD, REMOVE = 0xFE0003, 0xFE0005, 0xFE0006
CLIENT, SERVER, LEASE = "ip/dhcp-client", "ip/dhcp-server", "ip/dhcp-server/lease"
WRITABLE = {CLIENT: {SET}, SERVER: {ADD, SET, REMOVE}, LEASE: {ADD, REMOVE}}

PATHS = {
    (84, 51): "ip/dhcp-client",
    (84, 52): "ip/dhcp-server",
    (84, 53): "ip/dhcp-server/lease",
}

# Keep the GUI and the M2 fields in the same order. These are OpenROS-local
# field numbers, with standard flags for disabled objects and dynamic leases.
VIEWS = {
    "ip/dhcp-client": ("DHCP Client", "interface", (
        ("Interface", "interface", 128), ("Status", "status", 108), ("Address", "address", 175))),
    "ip/dhcp-server": ("DHCP Server", "interface", (
        ("Name", "name", 138), ("Interface", "interface", 128), ("Address Pool", "address-pool", 180),
        ("Lease Time", "lease-time", 100), ("Gateway", "gateway", 142), ("DNS", "dns", 180))),
    "ip/dhcp-server/lease": ("DHCP Leases", "mac-address", (
        ("Address", "address", 142), ("MAC Address", "mac-address", 166), ("Status", "status", 98),
        ("Host Name", "host-name", 162), ("Server", "server", 126),
        ("Active Address", "active-address", 142))),
}


def menus():
    from openros_winbox_gui import field, page

    pages = []
    for path, base in PATHS.items():
        title, _, columns = VIEWS[base]
        fields = []
        for n, (label, _, width) in enumerate(columns, 1):
            options = {"ro": 1} if base == CLIENT or (base == LEASE and n not in (1, 2, 5)) else {}
            fields.append(field(label, "string", f"s{n:x}", width=width, **options))
        fields.append({"type": "dynamic" if base == LEASE else "enable"})
        options = {"nonaddable": 1} if ADD not in WRITABLE[base] else {}
        pages.append(page(title, list(path), fields, group="IP", nameval=columns[0][0],
                          refetchonchange=1, autorefresh=5000, **options))
    return pages


def records(base):
    from openros_winbox_objects import B, DISABLED, DYNAMIC, M2, NAME, Record, S, STD_ID, U, cli, number

    if base not in VIEWS:
        raise ValueError("Unknown DHCP view")
    _, key, columns = VIEWS[base]
    rows = cli(*base.split("/"), "print")
    if not isinstance(rows, list):
        raise ValueError("DHCP status unavailable")
    result = []
    for row in rows:
        if not isinstance(row, dict) or not row.get(key):
            raise ValueError("Invalid DHCP record")
        # A renewal, status change or new address does not change the row ID.
        identity = str(row[key])
        if key == "mac-address":
            identity = identity.lower()
        obj = M2().add(U, STD_ID, number(base + "/" + identity))
        obj.add(S, NAME, str(row.get(columns[0][1]) or identity)[:255])
        for n, (_, prop, _) in enumerate(columns, 1):
            value = str(row.get(prop) or "")[:255]
            obj.add(S, n, "".join(c for c in value if c.isprintable()))
        if base.endswith("/lease"):
            obj.add(B, DYNAMIC, bool(row.get("dynamic", False)))
        else:
            obj.add(B, DISABLED, bool(row.get("disabled", False)))
        result.append(Record(obj, row))
    return result


def _label(value):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}", value):
        raise ValueError("Invalid DHCP name")
    return value


def _device(value):
    if interface_name(value) == "lo":
        raise ValueError("Loopback is reserved")
    return value


def _active(base, dev):
    return any(r.data["interface"] == dev and not r.data.get("disabled") for r in records(base))


def _client(req, row):
    from openros_winbox_objects import B, DISABLED, cli, text, validate_fields

    validate_fields(req, {1, DISABLED})
    dev = _device(row.data["interface"])
    disabled = req.one(B, DISABLED)
    if disabled is None or text(req, 1, dev) != dev:
        raise ValueError("Only client enable or disable is supported")
    if disabled == row.data.get("disabled", False):
        return row.id
    if disabled and row.data.get("address"):
        address = ipaddress.IPv4Interface(row.data["address"]).ip
        if management_config().get("OPENROS_LISTEN") in ("0.0.0.0", str(address)):
            raise ValueError("Cannot release the management address through WinBox")
    if not disabled and _active(SERVER, dev):
        raise ValueError("DHCP server already active on this interface")
    cli("ip", "dhcp-client", "disable" if disabled else "enable", "interface=" + dev)
    return row.id


def _server(cmd, req, row, rows):
    from openros_winbox_objects import B, DISABLED, NAME, cli, number, text, validate_fields

    old = row.data if row else {}
    dev = _device(old["interface"] if row else text(req, 2, ""))
    # The CLI also resolves an interface argument as a server name. Reject
    # any collision before issuing a write, including on pre-existing records.
    other = [r.data for r in rows if r is not row]
    if any(dev in (r["interface"], r["name"]) for r in other):
        raise ValueError("Duplicate or ambiguous DHCP server interface")
    if cmd == REMOVE:
        cli("ip", "dhcp-server", "remove", "interface=" + dev)
        return row.id
    validate_fields(req, {1, 2, 3, 4, 5, 6, NAME, DISABLED})
    if text(req, 2, dev) != dev:
        raise ValueError("Changing a server interface requires a new entry")
    if cmd == SET and not any(req.has(k) for k in (1, 3, 4, 5, 6, NAME)):
        disabled = req.one(B, DISABLED)
        if disabled is None:
            raise ValueError("Expected a DHCP server setting")
        if not disabled and _active(CLIENT, dev):
            raise ValueError("DHCP client already active on this interface")
        cli("ip", "dhcp-server", "disable" if disabled else "enable", "interface=" + dev)
        return row.id
    name = _label(text(req, 1, text(req, NAME, old.get("name", dev))) or dev)
    if text(req, NAME, name) != name or any(name in (r["interface"], r["name"]) for r in other):
        raise ValueError("Duplicate or ambiguous DHCP server name")
    pool = text(req, 3, old.get("address-pool", ""))
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", pool):
        pool = valid_range(pool)
    lease = text(req, 4, old.get("lease-time", "12h")) or "12h"
    if not re.fullmatch(r"(?:[1-9][0-9]{0,8}[smhd]?|infinite)", lease):
        raise ValueError("Invalid DHCP lease time")
    disabled = req.one(B, DISABLED, old.get("disabled", False))
    args = ["interface=" + dev, "name=" + name, "address-pool=" + pool,
            "lease-time=" + lease, "disabled=" + ("yes" if disabled else "no")]
    for field, key, parse in ((5, "gateway", ipaddress.IPv4Address), (6, "dns", ips)):
        value = text(req, field)
        if value:
            args.append(key + "=" + str(parse(value)))
        elif value == "" and old.get(key):
            raise ValueError("Cannot clear " + key + " on an existing server")
    if not disabled and _active(CLIENT, dev):
        raise ValueError("DHCP client already active on this interface")
    cli("ip", "dhcp-server", "add" if cmd == ADD else "set", *args)
    return number(SERVER + "/" + dev)


def _lease(cmd, req, row, rows):
    from openros_winbox_objects import DYNAMIC, cli, number, text, validate_fields

    if cmd == REMOVE:
        if row.data.get("dynamic", True):
            raise ValueError("Only static reservations can be removed")
        mac = row.data["mac-address"].lower()
    else:
        validate_fields(req, {1, 2, 5, DYNAMIC})
        mac = text(req, 2, "").lower()
    if (not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac)
            or int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00"):
        raise ValueError("Expected a unicast MAC address")
    if cmd == REMOVE:
        cli("ip", "dhcp-server", "lease", "remove", "mac-address=" + mac)
        return row.id
    addr = str(ipaddress.IPv4Address(text(req, 1, "")))
    server = _label(text(req, 5, "") or "all")
    if any(r.data["mac-address"].lower() == mac or addr in (r.data.get("address"), r.data.get("active-address"))
           for r in rows):
        raise ValueError("Address or MAC already leased")
    cli("ip", "dhcp-server", "lease", "add", "mac-address=" + mac, "address=" + addr, "server=" + server)
    return number(LEASE + "/" + mac)


def mutate(base, cmd, req):
    from openros_winbox_objects import STD_ID, U, selected, validate_fields

    if cmd not in WRITABLE.get(base, ()):
        raise ValueError("Unsupported DHCP operation")
    ident = req.one(U, STD_ID)
    if cmd == ADD and ident not in (None, 0, 0xFFFFFFFF):
        raise ValueError("Cannot specify an ID for a new DHCP object")
    if cmd == REMOVE:
        validate_fields(req, set())
    rows = records(base)
    row = None if cmd == ADD else selected(rows, ident)
    if base == CLIENT:
        return _client(req, row)
    if base == SERVER:
        return _server(cmd, req, row, rows)
    return _lease(cmd, req, row, rows)
