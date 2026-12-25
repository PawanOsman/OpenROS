# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Narrow Linux bridge MST netlink operations for OpenROS-owned bridges.

Names and values follow the Linux 6.12 if_bridge.h, if_link.h and rtnetlink.h
UAPI. Using the kernel API also supports systems predating bridge(8) mst.
"""
import os
import socket
import struct

BRIDGE = 7
RTM_NEWLINK, RTM_GETLINK, RTM_SETLINK, RTM_NEWVLAN = 16, 18, 19, 112
RTM_GETVLAN = 114
IFLA_LINKINFO, IFLA_AF_SPEC, IFLA_EXT_MASK = 18, 26, 29
IFLA_BR_MULTI_BOOLOPT, BR_BOOLOPT_MST_ENABLE = 46, 2
IFLA_BRIDGE_MST, IFLA_BRIDGE_MST_ENTRY = 6, 1
IFLA_BRIDGE_MST_ENTRY_MSTI, IFLA_BRIDGE_MST_ENTRY_STATE = 1, 2
BRIDGE_VLANDB_GLOBAL_OPTIONS, BRIDGE_VLANDB_GOPTS_ID, BRIDGE_VLANDB_GOPTS_MSTI = 2, 1, 18
VLAN = struct.Struct("=BxxxI")
VLAN_FLAGS, DUMP_STATS, DUMP_GLOBAL = 1, 1, 2
VLAN_ENTRY, VLAN_INFO, VLAN_RANGE, VLAN_STATS = 1, 1, 2, 5
COUNTERS = ("rx-bytes", "rx-packets", "tx-bytes", "tx-packets")
STATES = {"disabled": 0, "learning": 2, "forwarding": 3, "blocking": 4}
HEADER = struct.Struct("=IHHII")
ATTR = struct.Struct("=HH")
LINK = struct.Struct("=BxHiII")


def _attr(key, payload):
    length = ATTR.size + len(payload)
    return ATTR.pack(length, key) + payload + b"\0" * (-length % 4)


def _attrs(data):
    while len(data) >= ATTR.size:
        length, key = ATTR.unpack_from(data)
        if length < ATTR.size or length > len(data):
            raise ValueError("Invalid bridge attribute")
        yield key & 0x3fff, data[ATTR.size:length]
        data = data[(length + 3) & ~3:]


def _request(kind, payload):
    dump = kind in (RTM_GETLINK, RTM_GETVLAN)
    flags = 1 | (0x300 if dump else 4)  # request with dump or acknowledgment
    packet = HEADER.pack(HEADER.size + len(payload), kind, flags, 1, 0) + payload
    rows = []
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as conn:
        conn.settimeout(2)
        conn.sendto(packet, (0, 0))
        for _ in range(256):
            data, _, status, sender = conn.recvmsg(1 << 17)
            if sender[0] or status & socket.MSG_TRUNC:
                raise ValueError("Incomplete kernel bridge response")
            while len(data) >= HEADER.size:
                length, msg, flags, seq, _pid = HEADER.unpack_from(data)
                if length < HEADER.size or length > len(data) or seq != 1 or flags & 0x10:
                    raise ValueError("Interrupted bridge dump")
                body = data[HEADER.size:length]
                data = data[(length + 3) & ~3:]
                if msg in (2, 3):  # NLMSG_ERROR or NLMSG_DONE
                    error = struct.unpack_from("=i", body)[0] if len(body) >= 4 else 0
                    if error:
                        raise ValueError("Kernel declined bridge MST operation: " + os.strerror(-error))
                    return rows
                if (kind, msg) in ((RTM_GETLINK, RTM_NEWLINK), (RTM_GETVLAN, RTM_NEWVLAN)):
                    rows.append(body)
    raise ValueError("Bridge state exceeds the local dump limit")


def enable(bridge):
    link = LINK.pack(0, 0, socket.if_nametoindex(bridge), 0, 0)
    bit = 1 << BR_BOOLOPT_MST_ENABLE
    option = _attr(IFLA_BR_MULTI_BOOLOPT, struct.pack("=II", bit, bit))
    info = _attr(1, b"bridge\0") + _attr(2, option)
    _request(RTM_NEWLINK, link + _attr(IFLA_LINKINFO, info))


def assign(bridge, vid, identifier):
    header = struct.pack("=BxxxI", BRIDGE, socket.if_nametoindex(bridge))
    opts = _attr(BRIDGE_VLANDB_GOPTS_ID, struct.pack("=H", vid))
    opts += _attr(BRIDGE_VLANDB_GOPTS_MSTI, struct.pack("=H", identifier))
    _request(RTM_NEWVLAN, header + _attr(0x8000 | BRIDGE_VLANDB_GLOBAL_OPTIONS, opts))


def set_port(port, identifier, state):
    link = LINK.pack(BRIDGE, 0, socket.if_nametoindex(port), 0, 0)
    data = _attr(IFLA_BRIDGE_MST_ENTRY_MSTI, struct.pack("=H", identifier))
    data += _attr(IFLA_BRIDGE_MST_ENTRY_STATE, bytes([STATES[state]]))
    # The kernel refuses this one without the mark of a nested attribute.
    entry = _attr(0x8000 | IFLA_BRIDGE_MST_ENTRY, data)
    _request(RTM_SETLINK, link + _attr(IFLA_AF_SPEC, _attr(IFLA_BRIDGE_MST, entry)))


def _vlans(device, mode, kind):
    index = socket.if_nametoindex(device)
    header = VLAN.pack(BRIDGE, index) + _attr(VLAN_FLAGS, struct.pack("=I", mode))
    for body in _request(RTM_GETVLAN, header):
        if len(body) < VLAN.size or VLAN.unpack_from(body)[1] != index:
            continue
        for key, payload in _attrs(body[VLAN.size:]):
            if key == kind:
                yield dict(_attrs(payload))


def assignments(bridge):
    """Read actual VID-to-MSTI bindings including compressed ranges."""
    result = {}
    for entry in _vlans(bridge, DUMP_GLOBAL, BRIDGE_VLANDB_GLOBAL_OPTIONS):
        start = struct.unpack("=H", entry[BRIDGE_VLANDB_GOPTS_ID])[0]
        end = struct.unpack("=H", entry[VLAN_RANGE])[0] if VLAN_RANGE in entry else start
        msti = struct.unpack("=H", entry.get(BRIDGE_VLANDB_GOPTS_MSTI, b"\0\0"))[0]
        if not 1 <= start <= end <= 4094:
            raise ValueError("Invalid kernel bridge VID range")
        for vid in range(start, end + 1):
            if vid in result:
                raise ValueError("Overlapping kernel bridge VID range")
            result[vid] = msti
    return result


def tagged_memberships(port):
    """A protected path must have only tagged VLANs, with no ingress PVID."""
    result = set()
    for entry in _vlans(port, 0, VLAN_ENTRY):
        flags, start = struct.unpack("=HH", entry[VLAN_INFO])
        end = struct.unpack("=H", entry[VLAN_RANGE])[0] if VLAN_RANGE in entry else start
        if not 1 <= start <= end <= 4094 or flags & (2 | 4):
            raise ValueError("Unexpected native VLAN on protected MST link")
        result.update(range(start, end + 1))
    return result


def counters(port):
    result = {}
    for entry in _vlans(port, DUMP_STATS, VLAN_ENTRY):
        # A range or a missing stats block cannot yield per-VID counters.
        if VLAN_STATS not in entry or VLAN_RANGE in entry:
            continue
        _, vid = struct.unpack("=HH", entry[VLAN_INFO])
        values = dict(_attrs(entry[VLAN_STATS]))
        result[vid] = {key: struct.unpack("=Q", values[i])[0]
                       for i, key in enumerate(COUNTERS, start=1) if i in values}
    return result


def states():
    header = LINK.pack(BRIDGE, 0, 0, 0, 0)
    rows = _request(RTM_GETLINK, header + _attr(IFLA_EXT_MASK, struct.pack("=I", 1 << 7)))
    result = {}
    for row in rows:
        index = LINK.unpack_from(row)[2]
        af = dict(_attrs(row[LINK.size:])).get(IFLA_AF_SPEC, b"")
        for kind, payload in _attrs(dict(_attrs(af)).get(IFLA_BRIDGE_MST, b"")):
            if kind != IFLA_BRIDGE_MST_ENTRY:
                continue
            entries = dict(_attrs(payload))
            identifier = struct.unpack("=H", entries[IFLA_BRIDGE_MST_ENTRY_MSTI])[0]
            state = entries[IFLA_BRIDGE_MST_ENTRY_STATE][0]
            result[socket.if_indextoname(index), identifier] = next(
                (name for name, n in STATES.items() if n == state), "unknown")
    return result
