# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Managed bridge VLAN membership, bridge settings and VXLAN endpoints."""
import ipaddress
import json
from pathlib import Path
import re

import openros_network as net

VLANS = "interface/bridge/vlan"
SETTINGS = "interface/bridge/settings"
VTEPS = "interface/vxlan/vteps"
FDB = "interface/vxlan/fdb"
PERSIST = {VLANS, SETTINGS, VTEPS}
SCHEMAS = {
    VLANS: ("add set remove enable disable", "*+bridge *+#vlan-ids tagged untagged ?disabled comment !dynamic !current-tagged !current-untagged"),
    SETTINGS: ("add set remove", "*+bridge ?vlan-filtering ?igmp-snooping ?stp !running"),
    VTEPS: ("add remove", "*interface *remote-ip comment !active"),
    FDB: ("", "!interface !mac-address !remote-ip !vni !state !flags"),
    "interface/monitor-slaves": ("", "!bonding !port !flags !partner-system-id !partner-system-priority "
                                 "!partner-key !partner-flags !interface !status !speed !duplex !link-failures !?active "
                                 "!key !system-id !system-priority !aggregator-id !port-number !partner-port-number "
                                 "!port-priority !partner-port-priority !port-state !partner-port-state"),
}
HINTS = {
    "interface/monitor-slaves": "LACP flags use A activity, T short timeout, G aggregation, S synchronization, "
                                "C collecting, D distributing, F defaulted and E expired. Peer identity is per member.",
    VLANS: "One VLAN ID (2–4094) per entry. Edit port lists on that VID, or disable to release owned memberships. Untagged controls egress only. Ingress PVID is unchanged.",
    SETTINGS: "Add one policy per managed bridge. Prepare memberships before enabling filtering. Removal restores Linux defaults (STP and filtering off, IGMP snooping on).",
    VTEPS: "Permanent IPv4 flood destination for a managed VXLAN. Learned forwarding entries are in FDB.",
}
DEFAULTS = {"vlan-filtering": False, "stp": False, "igmp-snooping": True}
SYS = Path("/sys/class/net")


def _value(dev, path):
    try:
        return (SYS / dev / path).read_text().strip()
    except OSError:
        return ""


def _ports(row):
    result = {}
    for field in ("tagged", "untagged"):
        if row.get(field):
            for port in row[field].split(","):
                dev = net.name(port.strip())
                if dev in result:
                    raise ValueError("Specify each VLAN member once")
                result[dev] = field
    if not result:
        raise ValueError("Specify at least one VLAN member")
    return result


def _endpoint(row):
    addr = ipaddress.IPv4Address(row["remote-ip"])
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_reserved:
        raise ValueError("Expected a unicast remote IPv4 address")
    return net.name(row["interface"]), str(addr)


def validate(tables):
    seen = set()
    for r in tables.get(VLANS, []):
        key = net.name(r["bridge"]), net.number(r["vlan-ids"], 2, 4094)
        if type(r.get("disabled", False)) is not bool:
            raise ValueError("Invalid VLAN status")
        if key in seen:
            raise ValueError("Duplicate bridge and VLAN ID")
        seen.add(key)
        _ports(r)
    seen.clear()
    for r in tables.get(SETTINGS, []):
        bridge = net.name(r["bridge"])
        if bridge in seen or any(type(r[k]) is not bool for k in DEFAULTS.keys() & r.keys()):
            raise ValueError("Invalid or duplicate bridge policy")
        seen.add(bridge)
    seen.clear()
    for r in tables.get(VTEPS, []):
        key = _endpoint(r)
        if key in seen:
            raise ValueError("Duplicate VXLAN destination")
        seen.add(key)


def check_detach(devices, *, port_only=False):
    from openros_sections import _load
    import openros_redundancy as redundancy
    import openros_hotspot as hotspot
    from openros_pppoe import guard_interface
    from openros_qos import owns
    from openros_dhcp_edge import check_detach as check_dhcp
    from openros_mpls import check_detach as check_mpls
    from openros_mpls_mangle import check_detach as check_mangle
    from openros_rsvp import check_detach as check_te
    from openros_switch_chip import check_detach as check_switch
    from openros_l2tp import check_detach as check_l2tp
    from openros_policy import check_detach as check_ingress
    check_ingress(devices)
    from openros_switch_rules import check_detach as check_switch_rules
    check_switch_rules(devices)
    from openros_fabric import check_detach as check_fabric
    check_fabric(devices)
    from openros_shares import check_detach as check_shares
    check_shares(devices)
    from openros_reverse import check_detach as check_reverse
    check_reverse(devices)
    from openros_gateway import check_detach as check_gateway
    from openros_media import check_detach as check_media
    check_gateway(devices)
    check_media(devices)
    from openros_home import check_detach as check_home
    check_home(devices)
    from openros_routing_sstp import check_detach as check_sstp
    check_sstp(devices, port_only=port_only)
    from openros_ppp_tunnels import check_detach as check_tunnels
    check_tunnels(devices, port_only=port_only)
    from openros_webcache import check_detach as check_webcache
    check_webcache(devices, port_only=port_only)
    from openros_routing_switch import check_detach as check_routing_switch
    from openros_routing_l2tp import check_detach as check_subscriber_l2tp
    check_routing_switch(devices, port_only=port_only)
    check_subscriber_l2tp(devices, port_only=port_only)
    check_l2tp(devices, port_only=port_only)
    check_mpls(devices)
    check_mangle(devices)
    check_te(devices)
    check_switch(devices)
    for device in devices:
        guard_interface(device)
        if owns(device):
            raise ValueError("Remove the associated queue tree before detaching this interface")
    check_dhcp(devices)
    redundancy.check_detach(devices, port_only=port_only)
    hotspot.check_detach(devices)
    tables = _load()["tables"]
    for r in tables.get(VLANS, []):
        if devices.intersection(_ports(r)) or (not port_only and r["bridge"] in devices):
            raise ValueError("Remove related bridge VLAN entries first")
    if not port_only and (any(r["interface"] in devices for r in tables.get(VTEPS, [])) or
                          any(r["bridge"] in devices for r in tables.get(SETTINGS, []))):
        raise ValueError("Remove related VXLAN endpoints or bridge policies first")


def _fdb(cfg):
    links = cfg["links"]
    for r in json.loads(net.command("bridge", "-j", "fdb", "show")):
        dev = r.get("ifname") or r.get("dev")
        if links.get(dev, {}).get("kind") == "vxlan" and r.get("dst"):
            yield {"interface": dev, "mac-address": r.get("mac"), "remote-ip": r["dst"],
                   "vni": r.get("vni", links[dev]["vni"]), "state": r.get("state", ""), "flags": r.get("flags", [])}


def _vlan_map(cfg, pvids=None):
    members = {}
    for item in json.loads(net.command("bridge", "-j", "vlan", "show")):
        dev = item["ifname"]
        bridge = cfg["ports"].get(dev, dev)
        if cfg["links"].get(bridge, {}).get("kind") != "bridge":
            continue
        for v in item.get("vlans", []):
            mode = "untagged" if "Egress Untagged" in v.get("flags", []) else "tagged"
            for vid in range(v["vlan"], v.get("vlanEnd", v["vlan"]) + 1):
                members.setdefault((bridge, vid), {})[dev] = mode
                if pvids is not None and "PVID" in v.get("flags", []):
                    pvids.add((dev, vid))
    return members


def _lacp(name):
    """Read the actor and partner from the same port, including standby aggregators."""
    try:
        report = (Path("/proc/net/bonding") / net.name(name)).read_text()
    except OSError:
        return {}
    ports = {}
    current = role = None
    for line in report.splitlines():
        label, _, value = line.strip().partition(":")
        value = value.strip()
        if label == "Slave Interface":
            current = ports.setdefault(value, {})
            role = None
        elif current is None:
            continue
        elif label == "Aggregator ID" and value.isdecimal():
            current["aggregator-id"] = int(value)
        elif label in ("details actor lacp pdu", "details partner lacp pdu"):
            role = "" if "actor" in label else "partner-"
        elif role is not None:
            if label == "system mac address" and re.fullmatch(r"(?:[\da-fA-F]{2}:){5}[\da-fA-F]{2}", value):
                current[role + "system-id"] = value.upper()
            elif label in ("system priority", "port key", "oper key", "port number", "port priority",
                           "port state") and value.isdecimal():
                current[role + ("key" if label.endswith(" key") else label.replace(" ", "-"))] = int(value)
    return ports


def _bonds(cfg, selected=None):
    for name, link in cfg["links"].items():
        if link["kind"] != "bonding" or selected and selected != name:
            continue
        lacp = _lacp(name)
        for slave in _value(name, "bonding/slaves").split():
            fields = lacp.get(slave, {}).copy()
            for prefix, endpoint in (("", "actor"), ("partner-", "partner")):
                key = prefix + "port-state"
                if key not in fields:
                    value = _value(slave, "bonding_slave/ad_" + endpoint + "_oper_port_state")
                    if value.isdecimal():
                        fields[key] = int(value)
                if key in fields:
                    fields[prefix + "flags"] = "".join(c for bit, c in enumerate("ATGSCDFE")
                                                       if fields[key] & (1 << bit))
            yield {"bonding": name, "port": slave, "interface": slave, **fields,
                   "status": _value(slave, "bonding_slave/mii_status"),
                   "speed": _value(slave, "speed"), "duplex": _value(slave, "duplex"),
                   "link-failures": _value(slave, "bonding_slave/link_failure_count"),
                   "active": _value(slave, "bonding_slave/state") == "active"}


def monitor(arguments):
    """One snapshot per invocation. Interactive views refresh via normal management polling."""
    args = [arg for arg in arguments if arg not in ("once", "once=yes", "as-value", "--as-value", "--json")]
    if len(args) > 1:
        raise ValueError("Choose one managed bond and optionally specify once")
    cfg = net.load()
    selected = net.name(args[0].removeprefix("bond=")) if args else None
    if selected and cfg["links"].get(selected, {}).get("kind") != "bonding":
        raise ValueError("Select an existing managed bond")
    return list(_bonds(cfg, selected))


def read(path, rows):
    cfg = net.load()
    if path == FDB:
        return list(_fdb(cfg))
    if path == VTEPS:
        active = {(r["interface"], r["remote-ip"]) for r in _fdb(cfg) if r["mac-address"] == "00:00:00:00:00:00"}
        return [dict(r, active=_endpoint(r) in active) for r in rows]
    if path == SETTINGS:
        return [{**DEFAULTS, **r, "running": (SYS / r["bridge"] / "bridge").is_dir()} for r in rows]
    if path == VLANS:
        data = {(r["bridge"], r["vlan-ids"]): dict(r, dynamic=False) for r in rows}
        for (bridge, vid), ports in _vlan_map(cfg).items():
            item = data.setdefault((bridge, vid), {"bridge": bridge, "vlan-ids": vid, "dynamic": True})
            for mode in ("tagged", "untagged"):
                item["current-" + mode] = ",".join(sorted(p for p in ports if ports[p] == mode))
        return list(data.values())
    return list(_bonds(cfg))


def _membership(bridge, vid, dev, mode, adding):
    args = ["bridge", "vlan", "add" if adding else "del", "dev", dev, "vid", vid]
    if adding and mode == "untagged":
        args.append("untagged")
    if bridge == dev:
        args.append("self")
    net.command(*args)


def _settings(dev, row):
    props = {**DEFAULTS, **(row or {})}
    net.command("ip", "link", "set", "dev", dev, "type", "bridge",
                "stp_state", int(props["stp"]), "mcast_snooping", int(props["igmp-snooping"]),
                "vlan_filtering", int(props["vlan-filtering"]))


def apply(path, before, after):
    row = after or before
    cfg = net.load()
    if path == VTEPS:
        dev, dest = _endpoint(row)
        if cfg["links"].get(dev, {}).get("kind") != "vxlan":
            raise ValueError("Select a managed VXLAN")
        net.command("bridge", "fdb", "append" if after else "del", "00:00:00:00:00:00",
                    "dev", dev, "dst", dest, "self", "permanent")
        return
    bridge = net.name(row["bridge"])
    if cfg["links"].get(bridge, {}).get("kind") != "bridge" or not (SYS / bridge / "bridge").is_dir():
        raise ValueError("Select a managed Linux bridge")
    if path == SETTINGS:
        if before and before["bridge"] != bridge:
            raise ValueError("Cannot move a bridge policy")
        from openros_mpls import check_bridge_policy
        filtering = (after or {}).get("vlan-filtering", DEFAULTS["vlan-filtering"])
        if _value(bridge, "bridge/vlan_filtering") != str(int(filtering)):
            from openros_wifi_ports import RUN
            for marker in RUN.glob("*/guard"):
                if json.loads(marker.read_text()).get("bridge") == bridge:
                    raise ValueError("Disable wired 802.1X ports on this bridge before changing filtering")
        check_bridge_policy(bridge, (after or {}).get("vlan-filtering", DEFAULTS["vlan-filtering"]))
        try:
            _settings(bridge, after)
        except Exception:
            _settings(bridge, before)
            raise
        return
    vid = net.number(row["vlan-ids"], 2, 4094)
    if before and (before["bridge"] != bridge or before["vlan-ids"] != vid):
        raise ValueError("Create a separate record to move a VLAN or change its ID")
    previous = _ports(before) if before and not before.get("disabled") else {}
    wanted = _ports(after) if after and not after.get("disabled") else {}
    changed = sorted(dev for dev in previous.keys() | wanted.keys() if previous.get(dev) != wanted.get(dev))
    if not changed:
        return
    pvids = set()
    existing = _vlan_map(cfg, pvids).get((bridge, vid), {})
    for dev in changed:
        if dev != bridge and (cfg["ports"].get(dev) != bridge or (SYS / dev / "master").resolve().name != bridge):
            raise ValueError("Select ports already attached to the bridge")
        if (dev, vid) in pvids or existing.get(dev) != previous.get(dev):
            raise ValueError("VLAN membership conflicts with the running configuration")
    undo = []
    try:
        for dev in changed:
            for entries, add in ((previous, False), (wanted, True)):
                if dev in entries:
                    _membership(bridge, vid, dev, entries[dev], add)
                    undo.append((dev, entries[dev], not add))
        live = _vlan_map(cfg).get((bridge, vid), {})
        if any(live.get(dev) != wanted.get(dev) for dev in changed):
            raise ValueError("Kernel did not apply requested VLAN membership")
    except Exception:
        errors = []
        for dev, mode, add in reversed(undo):
            try:
                protected = set()
                current = _vlan_map(cfg, protected).get((bridge, vid), {}).get(dev)
                if (dev, vid) in protected or current != (None if add else mode):
                    raise ValueError("VLAN changed during rollback")
                _membership(bridge, vid, dev, mode, add)
            except Exception:
                errors.append(dev)
        if errors:
            raise ValueError("VLAN rollback requires review on " + ", ".join(sorted(set(errors)))) from None
        raise
