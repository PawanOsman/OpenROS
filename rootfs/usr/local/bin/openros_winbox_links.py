# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bridges, member ports and VLANs for the console and the API, in WinBox fields."""

BRIDGE, PORT, VLAN = "interface/bridge", "interface/bridge/port", "interface/vlan"
MENUS = BRIDGE, PORT, VLAN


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
