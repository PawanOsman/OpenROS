# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox views for managed bridges, member ports and VLANs."""

BRIDGE, PORT, VLAN = "interface/bridge", "interface/bridge/port", "interface/vlan"
PATHS = {(20, 220): BRIDGE, (20, 221): PORT, (20, 222): VLAN}


def menus():
    from openros_winbox_gui import field, page
    iface = {"type": "dynamic", "path": [20, 0]}
    bridges = {"type": "dynamic", "path": [20, 220]}
    return [
        page("Bridges", [20, 220], [
            field("Name", "string", "s10006", width=180),
            field("Running", "bool", "b1000e", width=96, ro=1),
            field("MTU", "number", "u10064", width=96, ro=1)],
            nameval="Name", group="Bridge", refetchonchange=1),
        page("Ports", [20, 221], [
            field("Interface", "enm", "u1", values=iface, width=158),
            field("Bridge", "enm", "u2", values=bridges, width=158)],
            group="Bridge", nameval="Interface", refetchonchange=1),
        page("VLAN", [20, 222], [
            field("Name", "string", "s10006", width=140),
            field("VLAN ID", "number", "u7d1", min=1, max=4094, width=86),
            field("Interface", "enm", "u7d2", values=iface, width=144),
            field("Running", "bool", "b1000e", width=96, ro=1)],
            nameval="Name", refetchonchange=1)
    ]


def records(base):
    import openros_winbox_objects as wb
    if base == PORT:
        result = []
        for name, bridge in wb.network_config()["ports"].items():
            ident = wb.interface_id(name)
            if ident == 0xffffffff:
                continue
            obj = wb.M2().add(wb.U, wb.STD_ID, ident).add(wb.S, wb.NAME, name)
            obj.add(wb.U, 1, ident).add(wb.U, 2, wb.interface_id(bridge))
            result.append(wb.Record(obj, {"name": name, "bridge": bridge}))
        return result
    kind = {BRIDGE: "bridge", VLAN: "vlan"}[base]
    return [row for row in wb.interface_rows() if row.data["kind"] == kind]


def mutate(base, cmd, req):
    import openros_winbox_objects as wb
    ident = req.one(wb.U, wb.STD_ID)
    if cmd == wb.REMOVE:
        wb.validate_fields(req, set())
        row = wb.selected(records(base), ident)
        if base != PORT:
            return wb.edit_interface(cmd, req, row)
        wb.cli("interface", "bridge", "port", "remove", "interface=" + row.data["name"])
        return ident
    if cmd != wb.ADD or ident not in (None, 0, 0xffffffff):
        raise ValueError("Expected a new link or an existing entry to remove")
    if base == PORT:
        wb.validate_fields(req, {1, 2})
        port = req.one(wb.U, 1)
        name = wb.interface_name(port)
        bridge = wb.selected(records(BRIDGE), req.one(wb.U, 2)).data["name"]
        if name in ("lo", bridge) or name in wb.network_config()["ports"]:
            raise ValueError("Select an unassigned bridge port")
        wb.cli("interface", "bridge", "port", "add", "interface=" + name, "bridge=" + bridge)
        return port
    allowed = {wb.NAME, 0x10006, wb.DISABLED}
    if base == VLAN:
        allowed.update((0x7D1, 0x7D2))
        if not 1 <= req.one(wb.U, 0x7D1, 0) <= 4094:
            raise ValueError("VLAN ID must be 1 to 4094")
    wb.validate_fields(req, allowed)
    typed = wb.M2().add(wb.U, 0x10001, {BRIDGE: 12, VLAN: 30}[base])
    typed.items.extend(req.items)
    return wb.edit_interface(cmd, typed, None)
