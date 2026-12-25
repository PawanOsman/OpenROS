# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Managed bridge VLAN membership, bridge settings and VXLAN endpoints."""
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys

import openros_mvrpd
import openros_network as net

VLANS = "interface/bridge/vlan"
SETTINGS = "interface/bridge/settings"
VTEPS = "interface/vxlan/vteps"
FDB = "interface/vxlan/fdb"
PERSIST = {VLANS, SETTINGS, VTEPS}
SCHEMAS = {
    VLANS: ("add set remove enable disable", "*+bridge *vlan-ids tagged untagged mvrp-forbidden ?disabled comment !dynamic !current-tagged !current-untagged"),
    SETTINGS: ("add set remove", "*+bridge ?vlan-filtering ?igmp-snooping ?stp ?rstp ?mstp !running"),
    VTEPS: ("add set remove enable disable", "*interface *remote-ip ?disabled comment !active"),
    FDB: ("", "!interface !mac-address !remote-ip !vni !state !flags"),
    "interface/monitor-slaves": ("", "!bonding !port !flags !partner-system-id !partner-system-priority "
                                 "!partner-key !partner-flags !interface !status !speed !duplex !link-failures !?active "
                                 "!key !system-id !system-priority !aggregator-id !port-number !partner-port-number "
                                 "!port-priority !partner-port-priority !port-state !partner-port-state"),
}
HINTS = {
    "interface/monitor-slaves": "LACP flags use A activity, T short timeout, G aggregation, S synchronization, "
                                "C collecting, D distributing, F defaulted and E expired. Peer identity is per member.",
    VLANS: "VLAN IDs such as 10 or 10,20-30, each once per bridge. Disable an entry to release its memberships. Untagged controls egress only. A port also stays in the VLAN of its PVID.",
    SETTINGS: "Add one policy per managed bridge. Prepare memberships before enabling filtering. Removal restores Linux defaults (STP and filtering off, IGMP snooping on).",
    VTEPS: "Permanent IPv4 flood destination for a managed VXLAN. Learned forwarding entries are in FDB.",
}
# rstp comes on top of stp, and mstp on top of both: what does not know it runs the protocol of the kernel, and makes no loop.
# A bridge without a policy, or with one from before there was rstp, has none of them.
DEFAULTS = {"vlan-filtering": False, "stp": False, "rstp": False, "mstp": False, "igmp-snooping": True}
# What a bridge gets that is new, as on the reference.
NEW = {"stp": True, "rstp": True, "igmp-snooping": False}
# What a policy is applied for: a change, a new bridge, or the start of the router.
_purpose = ContextVar("purpose", default="change")
SYS = Path("/sys/class/net")


def _value(dev, path):
    try:
        return (SYS / dev / path).read_text().strip()
    except OSError:
        return ""


def _vids(row):
    """The VLAN IDs of an entry, written like 10 or 10,20-30."""
    result = set()
    for part in str(row["vlan-ids"]).split(","):
        match = re.fullmatch(r"([0-9]{1,4})(?:-([0-9]{1,4}))?", part.strip())
        if not match:
            raise ValueError("Expected VLAN IDs such as 10 or 20-30")
        first, last = net.number(match[1], 1, 4094), net.number(match[2] or match[1], 1, 4094)
        if first > last:
            raise ValueError("Expected VLAN IDs such as 10 or 20-30")
        result.update(range(first, last + 1))
    return result


def _spans(vids):
    """VLAN IDs with neighbours joined, as the bridge tool takes them."""
    runs = []
    for vid in sorted(vids):
        if runs and runs[-1][1] == vid - 1:
            runs[-1][1] = vid
        else:
            runs.append([vid, vid])
    return [str(first) if first == last else f"{first}-{last}" for first, last in runs]


def _ports(row):
    result = {}
    for field in ("tagged", "untagged"):
        if row.get(field):
            for port in row[field].split(","):
                dev = net.name(port.strip())
                if dev in result:
                    raise ValueError("Specify each VLAN member once")
                result[dev] = field
    return result


def _endpoint(row):
    addr = ipaddress.IPv4Address(row["remote-ip"])
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_reserved:
        raise ValueError("Expected a unicast remote IPv4 address")
    return net.name(row["interface"]), str(addr)


def validate(tables):
    seen = set()
    for r in tables.get(VLANS, []):
        keys = {(net.name(r["bridge"]), vid) for vid in _vids(r)}
        if type(r.get("disabled", False)) is not bool:
            raise ValueError("Invalid VLAN status")
        if keys & seen:
            raise ValueError("Duplicate bridge and VLAN ID")
        seen |= keys
        _ports(r)
        for port in filter(None, (r.get("mvrp-forbidden") or "").split(",")):
            net.name(port.strip())
    seen.clear()
    for r in tables.get(SETTINGS, []):
        bridge = net.name(r["bridge"])
        if bridge in seen or any(type(r[k]) is not bool for k in DEFAULTS.keys() & r.keys()):
            raise ValueError("Invalid or duplicate bridge policy")
        if r.get("rstp") and not r.get("stp"):
            raise ValueError("The rapid spanning tree needs stp to be on too")
        if r.get("mstp") and not (r.get("rstp") and r.get("vlan-filtering")):
            raise ValueError("mstp requires vlan-filtering")
        seen.add(bridge)
    seen.clear()
    for r in tables.get(VTEPS, []):
        key = _endpoint(r)
        if type(r.get("disabled", False)) is not bool:
            raise ValueError("Invalid VXLAN destination status")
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
    check_mpls(devices, port_only=port_only)
    check_mangle(devices)
    check_te(devices)
    check_switch(devices)
    for device in devices:
        guard_interface(device)
        if owns(device):
            raise ValueError("Remove the associated queue tree before detaching this interface")
    from openros_pppoe import check_detach as check_pppoe
    check_pppoe(devices, port_only=port_only)
    check_dhcp(devices)
    redundancy.check_detach(devices, port_only=port_only)
    hotspot.check_detach(devices)
    tables = _load()["tables"]
    check_vlans(devices, tables, port_only=port_only)
    if not port_only and (any(r["interface"] in devices for r in tables.get(VTEPS, [])) or
                          any(r["bridge"] in devices for r in tables.get(SETTINGS, []))):
        raise ValueError("Remove related VXLAN endpoints or bridge policies first")


def check_vlans(devices, tables=None, *, port_only=True):
    from openros_sections import _load
    for r in (tables or _load()["tables"]).get(VLANS, []):
        if devices.intersection(_ports(r)) or (not port_only and r["bridge"] in devices):
            raise ValueError("Remove related bridge VLAN entries first")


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
        # The address of all zeros is how the kernel keeps the VTEPs that get what has no known place.
        return [{**row, "mac-address": row["mac-address"].upper()} for row in _fdb(cfg) if row["mac-address"] != "00:00:00:00:00:00"]
    if path == VTEPS:
        active = {(r["interface"], r["remote-ip"]) for r in _fdb(cfg) if r["mac-address"] == "00:00:00:00:00:00"}
        return [{"disabled": False, **r, "active": _endpoint(r) in active} for r in rows]
    if path == SETTINGS:
        return [{**DEFAULTS, **r, "running": (SYS / r["bridge"] / "bridge").is_dir()} for r in rows]
    if path == VLANS:
        live, result, known, others = _vlan_map(cfg), [], set(), {}
        for r in rows:
            keys = [(r["bridge"], vid) for vid in sorted(_vids(r))]
            known.update(keys)
            result.append({**r, "dynamic": False, **_current([live[key] for key in keys if key in live])})
        heard = {bridge: openros_mvrpd.learned(bridge) for bridge in {bridge for bridge, _ in live}}
        for (bridge, vid), ports in live.items():
            if (bridge, vid) not in known:
                only = {(dev, vid) for dev in ports} <= heard[bridge]
                others.setdefault((bridge, tuple(sorted(ports.items())), only), set()).add(vid)
        for (bridge, ports, only), vids in others.items():
            for span in [",".join(_spans(vids))] if only else _spans(vids):
                ref = hashlib.sha256(f"{bridge}/{ports if only else span}".encode()).hexdigest()[:7].upper()
                result.append({".id": "*" + ref, "bridge": bridge, "vlan-ids": span, "dynamic": True, **_current([dict(ports)])})
        return result
    return list(_bonds(cfg))


def _current(found):
    return {"current-" + mode: ",".join(sorted({p for ports in found for p in ports if ports[p] == mode}))
            for mode in ("tagged", "untagged")}


def _members(row):
    """{(device, VLAN ID): tagged or untagged} of an entry that is on."""
    if not row or row.get("disabled"):
        return {}
    return {(dev, vid): mode for dev, mode in _ports(row).items() for vid in _vids(row)}


def _join(bridge, keys, modes, pvids):
    """Bring the membership of these (device, VLAN ID) pairs in step with modes. A port never leaves the VLAN
    that its untagged frames belong to."""
    groups = {}
    for key in keys:
        own = key in pvids
        groups.setdefault((key[0], modes.get(key) or ("untagged" if own else None), own), set()).add(key[1])
    for (dev, mode, own), vids in groups.items():
        for span in _spans(vids):
            net.command("bridge", "vlan", "add" if mode else "del", "dev", dev, "vid", span, *(["pvid"] if own and mode else []),
                        *(["untagged"] if mode == "untagged" else []), *(["self"] if dev == bridge else []))


def rejoin(cfg, dev):
    """Give a port that came back the VLANs that the table has for it."""
    from openros_sections import _load
    bridge, pvids = cfg["ports"][dev], set()
    wanted = {key: mode for row in _load()["tables"].get(VLANS, []) if row["bridge"] == bridge
              for key, mode in _members(row).items() if key[0] == dev}
    if wanted:
        _vlan_map(cfg, pvids)
        _join(bridge, wanted, wanted, pvids)


@contextmanager
def purpose(word):
    token = _purpose.set(word)
    try:
        yield
    finally:
        _purpose.reset(token)


def start(bridge):
    """Let a new bridge run what begin() saves for it later. Ports that come after this lose their link once and not twice."""
    with purpose("new"):
        _settings(bridge, NEW)


def begin(bridge, **values):
    """The policy of a new bridge. It may ask for the rapid spanning tree also when that cannot run: see unserved()."""
    from openros_sections import change
    with purpose("new"):
        change(SETTINGS, "add", {"bridge": bridge, **NEW, **values})


def release(bridge):
    """Take away the policy of a bridge that is about to go, and return what begin() takes to put it back."""
    from openros_sections import _load, change
    row = next((row for row in _load()["tables"].get(SETTINGS, ()) if row["bridge"] == bridge), None)
    if row:
        change(SETTINGS, "remove", {".id": row[".id"]})
    return row and {key: value for key, value in row.items() if key not in (".id", "bridge")}


def unserved(bridge):
    """The protocol of a bridge that is set to rstp or mstp and works without it, because the program did not start."""
    from openros_sections import _load
    if _value(bridge, "bridge/stp_state") not in ("0", "1"):
        return ""
    return next(("mstp" if row.get("mstp") else "rstp" for row in _load()["tables"].get(SETTINGS, ())
                 if row["bridge"] == bridge and row.get("rstp")), "")


def _instances(bridge, on):
    """Give the ports of a bridge a state for each instance of the spanning tree, or one for all VLANs again. The kernel
    changes that only while no port is in a VLAN, so they leave theirs for a moment. The ports are closed by then."""
    ports = {port.name for port in (SYS / bridge / "brif").iterdir()}
    kept = [(row["ifname"], vlan) for row in json.loads(net.command("bridge", "-j", "vlan", "show")) if row["ifname"] in ports
            for vlan in row.get("vlans", [])]

    def each(verb):
        for dev, vlan in kept:
            words = [word for flag, word in (("PVID", "pvid"), ("Egress Untagged", "untagged")) if verb == "add" and flag in vlan.get("flags", [])]
            net.command("bridge", "vlan", verb, "dev", dev, "vid", *_spans(range(vlan["vlan"], vlan.get("vlanEnd", vlan["vlan"]) + 1)), *words)
    try:
        each("del")
        net.command("ip", "link", "set", "dev", bridge, "type", "bridge", "mst_enabled", int(on))
    finally:
        each("add")


def _settings(dev, row):
    import openros_rstpd as rapid
    props = {**DEFAULTS, **(row or {})}
    if props["stp"] and not props["rstp"] and _purpose.get() != "boot":
        from openros_interfaces import only_rapid
        if found := only_rapid(net.load(), dev):
            raise ValueError("Only protocol-mode=rstp and mstp know " + ", ".join(found))
    if (props["stp"] or props["rstp"]) and _purpose.get() != "boot":
        import openros_snooping as snooping
        if snooping.reserved(net.load(), dev):
            raise ValueError(snooping.STP)
    import openros_snooping
    openros_snooping.settle(net.load(), {dev: props["vlan-filtering"]})
    other = rapid.by_instance(dev) != props["mstp"]
    if other:
        rapid.halt(dev)
        if not props["mstp"]:
            # Without filtering the kernel would not look at the state of a port with instances at all.
            _instances(dev, False)
    if not props["rstp"]:
        rapid.turn_off(dev, props["stp"], other)
    net.command("ip", "link", "set", "dev", dev, "type", "bridge", *([] if props["rstp"] else ["stp_state", int(props["stp"])]),
                "mcast_snooping", int(props["igmp-snooping"]), "vlan_filtering", int(props["vlan-filtering"]))
    if other and props["mstp"]:
        _instances(dev, True)
    if props["rstp"]:
        why = _purpose.get()
        try:
            rapid.turn_on(net.load(), dev, **({"wait": 0} if why == "boot" else {}))
        except (ValueError, OSError):
            # A bridge that never had this protocol works without one until it can have it, and its row says so.
            if why != "new":
                raise


def boot(row):
    """Bring a bridge under its policy before it gets its ports. They stay closed until the program for the rapid spanning
    tree answers. Where the kernel cannot leave them to it, its own protocol keeps loops away."""
    if not (SYS / net.name(row["bridge"])).exists():
        # A bridge that is not there has no ports either. The rest of the network still starts.
        print("OpenROS: no bridge " + row["bridge"] + " now, its settings wait", file=sys.stderr)
        return
    try:
        with purpose("boot"):
            apply(SETTINGS, None, row)
    except (ValueError, OSError):
        if not row.get("rstp"):
            raise
        print("OpenROS: no rapid spanning tree on " + row["bridge"] + ", the first one runs instead", file=sys.stderr)
        net.command("ip", "link", "set", "dev", net.name(row["bridge"]), "type", "bridge", "stp_state", 1)
        with purpose("boot"):
            apply(SETTINGS, None, {**row, "rstp": False, "mstp": False})


def apply(path, before, after):
    with openros_mvrpd.alone():
        _apply(path, before, after)


def _apply(path, before, after):
    row = after or before
    cfg = net.load()
    if path == VTEPS:
        old, new = (_endpoint(r) if r and not r.get("disabled") else None for r in (before, after))
        if cfg["links"].get(_endpoint(row)[0], {}).get("kind") != "vxlan":
            raise ValueError("Select a managed VXLAN")
        for verb, end in (("del", old), ("append", new)) if old != new else ():
            if end:
                net.command("bridge", "fdb", verb, "00:00:00:00:00:00", "dev", end[0], "dst", end[1], "self", "permanent")
        return
    bridge = net.name(row["bridge"])
    if after is None and not (SYS / bridge).exists():
        # The bridge is gone and took its settings and memberships with it.
        return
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
        # Another setting can change while the rapid spanning tree still does not start.
        without = bool(before and before.get("rstp")) and _value(bridge, "bridge/stp_state") != "2"
        try:
            with purpose("new" if without else _purpose.get()):
                _settings(bridge, after)
        except Exception:
            with purpose("new" if without else _purpose.get()):
                _settings(bridge, before)
            raise
        openros_mvrpd.settle(cfg)
        return
    if before and before["bridge"] != bridge:
        raise ValueError("Create a separate record to move a VLAN")
    _vlans(cfg, bridge, before, after)
    from openros_sections import _load
    entries = [r for r in _load()["tables"].get(VLANS, []) if not before or r[".id"] != before[".id"]]
    openros_mvrpd.settle(cfg, [*entries, *([after] if after else [])])


def _vlans(cfg, bridge, before, after):
    """Change who is in the VLANs of an entry."""
    previous, wanted = _members(before), _members(after)
    # A port without a device now, such as a wire of /interface/vpls or an unplugged adapter, joins its VLANs when it is back.
    away = {dev for dev, _ in previous.keys() | wanted.keys() if cfg["ports"].get(dev) == bridge and not (SYS / dev).exists()}
    changed = {key for key in previous.keys() | wanted.keys() if previous.get(key) != wanted.get(key) and key[0] not in away}
    if not changed:
        return
    pvids = set()
    existing = _vlan_map(cfg, pvids)
    # Where a neighbour got a port into a VLAN, the entry takes over.
    heard = openros_mvrpd.learned(bridge)
    for dev in {dev for dev, _ in changed} - {bridge}:
        if cfg["ports"].get(dev) != bridge or (SYS / dev / "master").resolve().name != bridge:
            raise ValueError("Select ports already attached to the bridge")
    if any(existing.get((bridge, vid), {}).get(dev) != previous.get((dev, vid)) for dev, vid in changed - pvids - heard):
        raise ValueError("VLAN membership conflicts with the running configuration")

    def differing(modes):
        live = _vlan_map(cfg)
        return {(dev, vid) for dev, vid in changed
                if live.get((bridge, vid), {}).get(dev) != (modes.get((dev, vid)) or ("untagged" if (dev, vid) in pvids else None))}

    try:
        _join(bridge, changed, wanted, pvids)
        if differing(wanted):
            raise ValueError("Kernel did not apply requested VLAN membership")
    except Exception:
        try:
            _join(bridge, differing(previous), previous, pvids)
        except (ValueError, OSError):
            raise ValueError("VLAN rollback requires review on " + ", ".join(sorted({dev for dev, _ in changed}))) from None
        raise
