# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Dedicated VLAN-aware MST bridges and Linux batman-adv mesh interfaces.

Existing bridges, physical radios, addresses and routes stay under their
original owners. A dedicated bridge takes only explicitly enrolled managed veth
and VLAN links, a mesh every Ethernet interface that is no port of another one.
Never issue user-selected batctl subcommands.
"""
from collections import defaultdict
import hashlib
import ipaddress as ip
import json
from pathlib import Path
import re
import subprocess
import sys
import time

import openros_fabric_mst as mst
import openros_network as net
import openros_provider as provider
import openros_storage as storage

INSTANCE = "interface/bridge/msti"
OVERRIDE = "interface/bridge/port/mst-override"
MESH = "interface/mesh"
PORT = MESH + "/port"
FDB = MESH + "/fdb"
TRACE = MESH + "/mesh-traceroute"
TRACE_RESULT = Path("/run/openros-mesh-trace.json")
SYS = Path("/sys/class/net")
SINGLE = {TRACE}
STATS = " !rx-bytes !rx-packets !tx-bytes !tx-packets"
SCHEMAS = {
    INSTANCE: (provider.EDIT, "*bridge *#identifier *vlan-mapping ?disabled comment !status "
               "!current-vlan-mapping !ports !forwarding-ports !blocking-ports !protected-paths !mac-address" + STATS),
    OVERRIDE: (provider.EDIT, "*bridge *interface *#identifier state ?disabled comment !status "
               "protection-group #priority #internal-path-cost !preferred-path "
               "!current-vlan-mapping !?carrier !?in-sync" + STATS),
    MESH: (provider.EDIT, "*name #mtu admin-mac-address #originator-interval ?disabled comment "
           "arp #arp-timeout routing-algorithm #hop-penalty ?fragmentation ?distributed-arp ?bridge-loop-avoidance "
           "?mesh-portal #gateway-down-kbit #gateway-up-kbit ?gateway-client #gateway-selection-class "
           "!gateway-mode !selected-gateway !gateway-next-hop !gateway-port !advertised-down-kbit !advertised-up-kbit "
           "!current-algorithm !primary-interface !current-originator-interval !current-hop-penalty !gateways "
           "!mac-address !protocol !status !?carrier !actual-mtu !active-ports !current-arp !current-arp-timeout" + STATS),
    PORT: (provider.EDIT, "*interface *mesh #path-cost #hello-interval #throughput-kbit ?disabled comment "
           "!?active !?primary !current-path-cost !current-hello-interval !current-throughput-kbit !?in-sync "
           "!status !port-type !?carrier !actual-mtu !mac-address !neighbors !next-hop-count" + STATS),
    FDB: ("", "!mesh !type !mac-address !originator !next-hop !interface !vid !age !lifetime !metric !seq-number "
          "!metric-type !originator-age !previous-sequence !flags !?best !crc32"),
    TRACE: ("set", "mesh address #vid !time !status !~output !originator !next-hop !interface !duration-ms !hops !path "
            "!?reached !round-trip-ms !unanswered-hops !~hop-times"),
}
DEFAULTS = {
    INSTANCE: {"disabled": True},
    OVERRIDE: {"state": "blocking", "disabled": True},
    MESH: {"mtu": 1400, "originator-interval": 1000, "disabled": True},
    PORT: {"path-cost": 0, "disabled": True},
}
HINTS = {
    INSTANCE: "Create a dedicated new Linux MST bridge. Name must be unused. Map tagged VLANs 2–4094 to an instance. Starts disabled. No BPDU exchange or automatic loop protection. Editing rebuilds only this isolated bridge.",
    OVERRIDE: "Assign a dedicated VLAN or veth link to an MST instance. Starts disabled and blocking. "
              "Use state=auto and the same protection-group for equivalent uplinks. Only the best carrier-up "
              "link forwards, ranked by cost, then priority, then name. No remote BPDU election.",
    MESH: "Linux batman-adv over dedicated isolated links. Use BATMAN_IV or BATMAN_V, arp=enabled or disabled "
          "and a per-link ARP timer in seconds. Mesh portal advertises batman-adv gateway bandwidth. "
          "Gateway client selects a remote gateway. Provide internet service separately.",
    PORT: "Assign an Ethernet interface that is no port of a bridge, a bond or another mesh. Path cost is a 0–255 hard-interface penalty. "
          "BATMAN_V allows a hello interval in milliseconds and bandwidth override in kbit/s. Starts disabled.",
    FDB: "Live batman-adv translation tables. Lifetime in seconds estimates time until local entry aging. "
         "Global clients follow originator announcements. Originator age is independent of client activity.",
    TRACE: "Choose a managed mesh and a learned originator or unique remote client MAC. A VID selects a client "
           "in that VLAN. Routes to clients end at their serving originator. Only the most recent result is kept.",
}


def _name(value):
    if net.name(value).lower() in ("all", "none", "lo", "default", "any"):
        raise ValueError("Select a distinct device name")
    return value


def _mac(value):
    if (not re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", value)
            or int(value[:2], 16) & 1 or value == "00:00:00:00:00:00"):
        raise ValueError("Use a unicast MAC address")
    return value.lower()


def _vlans(row):
    vids = set()
    for token in row["vlan-mapping"].split(","):
        m = re.fullmatch(r"([0-9]{1,4})(?:-([0-9]{1,4}))?", token.strip())
        if not m or not 2 <= int(m[1]) <= int(m[2] or m[1]) <= 4094:
            raise ValueError("Use VLANs or ranges between 2 and 4094")
        for vid in range(int(m[1]), int(m[2] or m[1]) + 1):
            if vid in vids or len(vids) >= 64:
                raise ValueError("Use up to 64 distinct tagged VLANs per instance")
            vids.add(vid)
    return sorted(vids)


def _known(dev):
    return any(_owned(dev, kind) for kind in ("batadv", "bridge"))


def _validate(tables):
    if sum(len(rows) for rows in tables.values()) > 128:
        raise ValueError("Limit of 128 fabric records")
    parents, uses, entries = {}, {}, set()
    mapping = defaultdict(set)
    for row in tables[INSTANCE]:
        dev = _name(row["bridge"])
        key = dev, net.number(row["identifier"], 1, 4094)
        vids = _vlans(row)
        if key in parents or mapping[dev].intersection(vids):
            raise ValueError("Repeated MSTI or VLAN on this bridge")
        mapping[dev].update(vids)
        parents[key] = row
    for row in tables[MESH]:
        dev = _name(row["name"])
        if dev in mapping:
            raise ValueError("Mesh and MST bridge names must differ")
        net.number(row["mtu"], 1280, 1500)
        net.number(row["originator-interval"], 100, 60000)
        if row.get("arp", "enabled") not in ("enabled", "disabled"):
            raise ValueError("Select enabled or disabled ARP")
        if row.get("routing-algorithm", "BATMAN_IV") not in ("BATMAN_IV", "BATMAN_V"):
            raise ValueError("Use BATMAN_IV or BATMAN_V")
        if row.get("mesh-portal") and row.get("gateway-client"):
            raise ValueError("A gateway cannot also be a gateway client")
        for key in ("gateway-down-kbit", "gateway-up-kbit"):
            if key in row and net.number(row[key], 100, 100000000) % 100:
                raise ValueError("Advertised rates use steps of 100 kbit/s")
        if row.get("mesh-portal") and not {"gateway-down-kbit", "gateway-up-kbit"} <= row.keys():
            raise ValueError("Provide gateway download and upload rates before advertising service")
        if "gateway-selection-class" in row:
            if row.get("routing-algorithm") == "BATMAN_V":
                if net.number(row["gateway-selection-class"], 100, 100000000) % 100:
                    raise ValueError("BATMAN_V uses a gateway switch threshold in steps of 100 kbit/s")
            else:
                net.number(row["gateway-selection-class"], 1, 255)
        # 0: the time of the kernel.
        net.number(row.get("arp-timeout", 0), 0, 3600)
        if "hop-penalty" in row:
            net.number(row["hop-penalty"], 0, 255)
        if row.get("admin-mac-address"):
            _mac(row["admin-mac-address"])
        parents[dev, 0] = row
    if len({k[0] for k in parents}) > 16 or sum(map(len, mapping.values())) > 256:
        raise ValueError("Use up to 16 fabric devices and 256 tagged VLANs")
    memberships = 0
    for kind in (OVERRIDE, PORT):
        for row in tables[kind]:
            port = _name(row["interface"])
            owner = row["mesh"] if kind == PORT else row["bridge"]
            key = owner, 0 if kind == PORT else net.number(row["identifier"], 1, 4094)
            if key not in parents:
                raise ValueError(f"{port} is a port of the mesh {owner}. Remove it there first" if kind == PORT and _known(owner)
                                 else f"There is no mesh {owner}" if kind == PORT else "Create the corresponding instance first")
            if port in {k[0] for k in parents} or uses.setdefault(port, owner) != owner or (port, key) in entries:
                raise ValueError("A port can belong to only one fabric device and once per instance")
            entries.add((port, key))
            if kind == PORT:
                net.number(row["path-cost"], 0, 255)
                if "hello-interval" in row or "throughput-kbit" in row:
                    if parents[key].get("routing-algorithm") != "BATMAN_V":
                        raise ValueError("Select BATMAN_V for ELP or throughput overrides")
                    if "hello-interval" in row:
                        net.number(row["hello-interval"], 100, 60000)
                    if "throughput-kbit" in row:
                        if net.number(row["throughput-kbit"], 0, 100000000) % 100:
                            raise ValueError("Use bandwidth steps of 100 kbit/s or 0 for automatic measurement")
            else:
                if row["state"] == "auto":
                    provider.label(row.get("protection-group"))
                    if net.number(row.get("priority", 128), 0, 240) % 16:
                        raise ValueError("Use a port priority from 0 to 240 in steps of 16")
                    net.number(row.get("internal-path-cost", 20000), 1, 200000000)
                elif row["state"] not in mst.STATES:
                    raise ValueError("Use blocking, learning, forwarding, auto or disabled")
                elif row.keys() & {"protection-group", "priority", "internal-path-cost"}:
                    raise ValueError("Protection settings require state=auto")
                memberships += len(_vlans(parents[key]))
    if memberships > 512:
        raise ValueError("Limit of 512 MST port VLAN memberships")


# What a new batman-adv device does.
MESH_USUAL = {"arp": "enabled", "fragmentation": True, "distributed-arp": True, "hop-penalty": 30, "originator-interval": 1000, "mtu": 1500}
DB = provider.Database("fabric", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _plans(tables):
    result = {}
    for row in tables[INSTANCE]:
        if not row["disabled"]:
            plan = result.setdefault(row["bridge"], {"kind": "bridge", "ports": [], "vlans": {}})
            plan["vlans"][row["identifier"]] = _vlans(row)
    for row in tables[MESH]:
        # The device of a disabled mesh stays, since addresses and other settings name it.
        result[row["name"]] = {"kind": "batadv", "params": {k:v for k,v in row.items() if k != "comment"}, "ports": []}
    # The ports of a disabled mesh or instance wait until it is enabled.
    active = {(row["name"], 0) for row in tables[MESH] if not row["disabled"]}
    active |= {(row["bridge"], row["identifier"]) for row in tables[INSTANCE] if not row["disabled"]}
    for path in (OVERRIDE, PORT):
        for row in tables[path]:
            if not row["disabled"] and (row.get("bridge", row.get("mesh")), row.get("identifier", 0)) in active:
                result[row.get("bridge", row.get("mesh"))]["ports"].append({k:v for k,v in row.items() if k != "comment"})
    return result


def _ports(plan):
    return {r["interface"] for r in plan["ports"]}


def _protected(plan):
    return plan["kind"] == "bridge" and any(r["state"] == "auto" for r in plan["ports"])


def _path_selection(rows):
    groups = defaultdict(list)
    for row in rows:
        if row.get("state") == "auto" and not row.get("disabled"):
            key = (row["bridge"], row["identifier"], row["protection-group"])
            groups[key].append(row)
    result = {}
    for key, choices in groups.items():
        live = [r for r in choices if _get(SYS / r["interface"] / "carrier") == "1"]
        if live:
            primary = min(live, key=lambda r: (r.get("internal-path-cost", 20000),
                                               r.get("priority", 128), r["interface"]))
            result[key] = primary["interface"]
        else:
            result[key] = ""
    return result


def _chosen(row, paths):
    if row["state"] != "auto":
        return row["state"]
    key = row["bridge"], row["identifier"], row["protection-group"]
    return "forwarding" if row["interface"] == paths.get(key) else "blocking"


def _fixed_plan(plan, paths):
    return {**plan, "ports": [{**r, "state": _chosen(r, paths)} for r in plan["ports"]]}


def _checkpoint(dev):
    return Path("/run") / ("openros-mst-" + _name(dev) + ".json")


def _pins(dev, plan):
    result = {x: _get(SYS / x / "ifindex") for x in _ports(plan) | {dev}}
    if not all(result.values()) or not _owned(dev, "bridge"):
        raise ValueError("Protected MST device changed")
    return result


def _save_protection(dev, pins, paths):
    data = {"pins": pins, "paths": [[*k, v] for k, v in sorted(paths.items())]}
    storage._write(_checkpoint(dev), json.dumps(data).encode())


def _validate_memberships(dev, plan):
    expected = defaultdict(set)
    for row in plan["ports"]:
        expected[row["interface"]].update(plan["vlans"][row["identifier"]])
    ports = {p.name for p in (SYS / dev / "brif").iterdir()}
    if ports != set(expected) or any(mst.tagged_memberships(port) != expected[port] for port in ports):
        raise ValueError("Protected MST membership changed")


def _reselect(dev, plan, *, initialize=False):
    """Break before make, recording the blocked intermediate state for retry."""
    selected = _path_selection(plan["ports"])
    pins = _pins(dev, plan)
    if initialize:
        previous = {}
    else:
        saved = json.loads(storage._read(_checkpoint(dev), 65536))
        if saved["pins"] != pins:
            raise ValueError("Protected MST link identity changed")
        previous = {(bridge, key, group): port for bridge, key, group, port in saved["paths"]}
        if previous == selected:
            return
    _validate_memberships(dev, plan)
    before = _fixed_plan(plan, previous)
    # Do not enable a replacement until every displaced path is confirmed
    # blocked, including simultaneous changes across multiple MSTIs.
    held = {k: v if previous.get(k) == v else "" for k, v in selected.items()}
    closed = _fixed_plan(plan, held)
    _update_states(dev, before, closed, fail_closed=True)
    _save_protection(dev, pins, held)
    if selected == held or _path_selection(plan["ports"]) != selected:
        return
    if _pins(dev, plan) != pins:
        raise ValueError("MST link changed during handover")
    _validate_memberships(dev, plan)
    after = _fixed_plan(plan, selected)
    _update_states(dev, closed, after)
    try:
        _save_protection(dev, pins, selected)
    except OSError:
        _update_states(dev, after, closed, fail_closed=True)
        raise


def _monitor():
    while True:
        try:
            with provider.locked("network"), provider.locked(DB.name):
                targets = {dev: plan for dev, plan in _plans(DB.load()).items() if _protected(plan)}
                if not targets:
                    return
                for dev, plan in targets.items():
                    try:
                        _reselect(dev, plan)
                    except (KeyError, ValueError, OSError, TypeError):
                        # A missing checkpoint, drift or a failed confirmation
                        # must never be treated as permission to open a port.
                        continue
        except (OSError, ValueError):
            pass
        time.sleep(1)


def _off(plan):
    return plan["kind"] == "batadv" and plan["params"]["disabled"]


def owns(dev):
    if not DB.path.exists():
        return False
    active = _plans(DB.load())
    return dev in active and not _off(active[dev]) or any(dev in _ports(p) for p in active.values())


def meshed(dev):
    """Whether this is a port of a mesh, which carries the frames of the mesh and nothing else changes on it."""
    return DB.path.exists() and any(plan["kind"] == "batadv" and dev in _ports(plan) for plan in _plans(DB.load()).values())


def held(dev):
    """Whether this is a port of a fabric or a bridge of its own. A mesh interface is used as any other."""
    if not DB.path.exists():
        return False
    active = _plans(DB.load())
    return active.get(dev, {}).get("kind") == "bridge" or any(dev in _ports(p) for p in active.values())


def check_detach(devices):
    if any(held(dev) for dev in devices):
        raise ValueError("Disable the corresponding mesh or MST attachment first")


def _tag(dev, kind):
    return "openros-fabric-" + kind + "-" + dev


def _owned(dev, kind):
    try:
        mark = (SYS / dev / "ifalias").read_text().strip()
        # A mesh keeps its device, and with it the mark, when it gets another name.
        return mark.startswith(_tag("", kind)) if kind == "batadv" else mark == _tag(dev, kind)
    except OSError:
        return False


def _master(dev):
    path = SYS / dev / "master"
    return path.resolve().name if path.is_symlink() else ""


def _inventory():
    return {row["ifname"]: row for row in json.loads(net.command("ip", "-j", "-d", "address", "show"))}


def _idle(dev, cfg, info):
    if (any(owner == dev for owner, _ in cfg["addresses"])
            or dev in cfg["ports"] or dev in cfg["servers"] or cfg["dhcp"].get(dev)
            or dev in cfg["queues"] or any(r.get("interface") == dev for r in cfg["routes"])
            or any(v.get("link") == dev for v in cfg["links"].values())
            or any(not (a.get("family") == "inet6" and ip.IPv6Address(a["local"]).is_link_local)
                   for a in info.get("addr_info", []))):
        raise ValueError("Select an idle interface without addresses or network dependencies")


def _preflight(dev, old, new):
    cfg, links = net.load(), _inventory()
    if old and dev in links:
        if not _owned(dev, old["kind"]) or links[dev].get("linkinfo", {}).get("info_kind") != old["kind"]:
            raise ValueError("Fabric device ownership changed")
        actual = {d for d in links if _master(d) == dev}
        if _master(dev) or actual - _ports(old):
            raise ValueError("External attachment on managed fabric")
        _idle(dev, cfg, links[dev])
    elif dev in links:
        raise ValueError("An existing interface cannot be adopted as a fabric")
    if not new:
        return
    if (dev in cfg["links"] or any(entry.get("peer") == dev for entry in cfg["links"].values())):
        raise ValueError("Choose an unused fabric name")
    _idle(dev, cfg, {})
    for port in _ports(new):
        if not old or port not in _ports(old):
            # guard_interface() also rejects this fabric's own saved members
            # during boot. Check the other exclusive owners here instead.
            from openros_pppoe import owns as pppoe
            from openros_wifi_ports import reserved
            from openros_lines import owns as lines
            if reserved(port) or pppoe(port) or lines(port):
                raise ValueError("An exclusive service already owns this fabric port")
            from openros_flow import check_detach as check_flow
            check_flow({port})
        kind = cfg["links"].get(port, {}).get("kind")
        link = links.get(port, {})
        if (kind not in ("vlan", "veth") or link.get("linkinfo", {}).get("info_kind") != kind
                or "UP" not in link.get("flags", [])):
            raise ValueError("Use an enabled managed VLAN or veth interface")
        if _master(port) and (not old or _master(port) != dev or port not in _ports(old)):
            raise ValueError("The fabric port is already attached")
        _idle(port, cfg, link)


def _free(port, dev, plan):
    """Refuse an interface that cannot carry the frames of a mesh."""
    from openros_wifi_ports import reserved
    from openros_lines import owns as lines
    from openros_flow import check_detach as check_flow
    if not (SYS / port).exists():
        raise ValueError(f"There is no interface {port}")
    if _get(SYS / port / "type") != "1" or port == "lo" or (SYS / port / "bridge").exists() or "DEVTYPE=vrf" in _get(SYS / port / "uevent"):
        raise ValueError(f"{port} carries no Ethernet frames of its own")
    if _master(port) not in ("", dev) or net.load()["ports"].get(port):
        raise ValueError(f"{port} is a port of another interface already")
    if reserved(port) or lines(port):
        raise ValueError(f"Another service has {port} for itself")
    check_flow({port})
    # A mesh that may split its frames, which is the usual case, works on links with the MTU of its own.
    if int(_get(SYS / port / "mtu")) < (plan["params"]["mtu"] + 64 if plan["params"].get("fragmentation") is False else 1280):
        raise ValueError("Allow at least 64 bytes for mesh overhead")


def _unused(dev, cfg):
    if (any(dev in cfg[key] for key in ("ports", "dhcp", "dhcp-clients", "servers", "queues"))
            or any(owner == dev for owner, _ in cfg["addresses"]) or any(row.get("interface") == dev for row in cfg["routes"])
            or any(link.get("link") == dev for link in cfg["links"].values()) or _master(dev)):
        raise ValueError("Remove the addresses, routes and ports of this mesh first")
    net.check_features({dev})


def _delete(dev, plan):
    if not (SYS / dev).exists():
        return
    if not _owned(dev, plan["kind"]):
        raise ValueError("Refusing to remove an unowned device")
    net.command("ip", "link", "set", "dev", dev, "down")
    for port in sorted(_ports(plan)):
        if _master(port) == dev:
            net.command("ip", "link", "set", "dev", port, "nomaster")
    net.command("ip", "link", "del", "dev", dev)
    if _protected(plan):
        _checkpoint(dev).unlink(missing_ok=True)


def _bridge(dev, plan):
    # Create all tagged memberships while the bridge is down. No implicit
    # VLAN 1 or untagged fallback. Verify every state before forwarding.
    mst.enable(dev)
    for port in sorted(_ports(plan)):
        net.command("ip", "link", "set", "dev", port, "master", dev)
    for row in plan["ports"]:
        for vid in plan["vlans"][row["identifier"]]:
            net.command("bridge", "vlan", "add", "dev", row["interface"], "vid", vid)
    for identifier, vids in plan["vlans"].items():
        for vid in vids:
            net.command("bridge", "vlan", "add", "dev", dev, "vid", vid, "self")
            mst.assign(dev, vid, identifier)
    for row in plan["ports"]:
        mst.set_port(row["interface"], row["identifier"], row["state"])
    _assert_states(dev, plan)


def _assert_states(dev, plan):
    expected = {vid: key for key, vids in plan["vlans"].items() for vid in vids}
    if mst.assignments(dev) != expected:
        raise ValueError("Unexpected VLAN membership or MSTI assignment")
    current = mst.states()
    for row in plan["ports"]:
        if (_master(row["interface"]) != dev
                or current.get((row["interface"], row["identifier"])) != row["state"]):
            raise ValueError("Kernel MST state differs from the requested policy")


def _state_only(before, after):
    if before and _protected(before) or after and _protected(after):
        return False
    if not before or not after or before["kind"] != "bridge" or after["kind"] != "bridge":
        return False
    def without_state(plan):
        return [{k:v for k,v in row.items() if k != "state"} for row in plan["ports"]]
    return before["vlans"] == after["vlans"] and without_state(before) == without_state(after)


def _update_states(dev, before, after, *, fail_closed=False):
    # No link teardown or counter reset for a state-only edit. Confirm the
    # complete original map before allowing a currently blocked port to open.
    _assert_states(dev, before)
    applied = []
    try:
        for old, new in zip(before["ports"], after["ports"]):
            if old["state"] != new["state"]:
                if _master(new["interface"]) != dev or not _owned(dev, "bridge"):
                    raise ValueError("MST attachment changed")
                mst.set_port(new["interface"], new["identifier"], new["state"])
                applied.append(old)
        _assert_states(dev, after)
    except Exception:
        if fail_closed:
            # A failed block or readback cannot justify reopening the old path.
            raise
        for row in reversed(applied):
            if _master(row["interface"]) != dev or not _owned(dev, "bridge"):
                raise ValueError("MST port changed during rollback") from None
            mst.set_port(row["interface"], row["identifier"], row["state"])
        _assert_states(dev, before)
        raise


ARP_TIMER = Path("/proc/sys/net/ipv4/neigh")


def _arp_timer(dev):
    return ARP_TIMER / _name(dev) / "base_reachable_time_ms"


def _mesh_info(dev):
    info = json.loads(net.command("batctl", "meshif", dev, "mesh_json"))
    if not isinstance(info, dict) or info.get("mesh_ifname") != dev:
        raise ValueError("Cannot identify batman-adv mesh")
    return info


def _gateway(dev, params):
    mode = "server" if params.get("mesh-portal") else "client" if params.get("gateway-client") else "off"
    args = ["batctl", "meshif", dev, "gw_mode", mode]
    if mode == "server":
        args.append(f'{params["gateway-down-kbit"]}kbit/{params["gateway-up-kbit"]}kbit')
    elif mode == "client" and "gateway-selection-class" in params:
        args.append(str(params["gateway-selection-class"]))
    net.command(*args)
    info = _mesh_info(dev)
    if info.get("gw_mode") != mode:
        raise ValueError("Kernel did not apply mesh gateway mode")
    if mode == "server":
        for direction in ("down", "up"):
            if info.get("gw_bandwidth_" + direction) != params["gateway-" + direction + "-kbit"] // 100:
                raise ValueError("Kernel did not apply the advertised mesh bandwidth")
    if mode == "client" and "gateway-selection-class" in params:
        scale = 100 if info.get("algo_name") == "BATMAN_V" else 1
        if info.get("gw_sel_class") != params["gateway-selection-class"] // scale:
            raise ValueError("Kernel did not apply gateway selection class")


def _mesh(dev, plan, before=None):
    """Give the device its settings. before: the plan it has, or None for a new one."""
    params, old = {**MESH_USUAL, **plan["params"]}, {**MESH_USUAL, **(before or {"params": {}})["params"]}
    changed = {key for key in params.keys() | old.keys() if params.get(key) != old.get(key)}
    if params.get("admin-mac-address") and "admin-mac-address" in changed:
        net.command("ip", "link", "set", "dev", dev, "address", params["admin-mac-address"])
    if "arp" in changed:
        net.command("ip", "link", "set", "dev", dev, "arp", "on" if params["arp"] == "enabled" else "off")
    if "arp-timeout" in changed:
        timer = _arp_timer(dev)
        value = str(params["arp-timeout"] * 1000) if params.get("arp-timeout") else _get(ARP_TIMER / "default/base_reachable_time_ms")
        timer.write_text(value + "\n")
        if timer.read_text().strip() != value:
            raise ValueError("Unable to confirm mesh ARP reachability timer")
    for field, option in (("fragmentation", "fragmentation"), ("distributed-arp", "distributed_arp_table"), ("hop-penalty", "hop_penalty"),
                          ("originator-interval", "orig_interval")):
        if field in changed:
            net.command("batctl", "meshif", dev, option, int(params[field]))
    _loops(dev, params, net.load())
    if str(params["mtu"]) != _get(SYS / dev / "mtu"):
        net.command("ip", "link", "set", "dev", dev, "mtu", params["mtu"])
    if changed & {"mesh-portal", "gateway-client", "gateway-down-kbit", "gateway-up-kbit", "gateway-selection-class"}:
        _gateway(dev, params)
    net.command("ip", "link", "set", "dev", dev, "down" if params["disabled"] else "up")


def _loops(dev, params, cfg):
    """Loop avoidance is for a mesh that is a port of a bridge. It keeps every broadcast back for the first half a minute,
    so a mesh with addresses of its own works without it unless somebody asked for it."""
    net.command("batctl", "meshif", dev, "bridge_loop_avoidance", int(params.get("bridge-loop-avoidance", dev in cfg["ports"])))


def bridged(dev, cfg):
    """Follow a mesh interface that joins a bridge or leaves it. The caller has the network lock."""
    plan = _plans(DB.load()).get(dev) if DB.path.exists() else None
    if plan and plan["kind"] == "batadv" and _owned(dev, "batadv"):
        _loops(dev, plan["params"], cfg)


def _mesh_ports(dev, plan, before=None, attempt=False):
    """Give the mesh its ports. attempt: one that cannot be used now does not keep the others from working."""
    was = {row["interface"]: row for row in before["ports"]} if before else {}
    wanted = {row["interface"]: row for row in plan["ports"]}
    for path in SYS.glob("*/master"):
        port = path.parent.name
        if _master(port) == dev and port not in wanted:
            net.command("ip", "link", "set", "dev", port, "nomaster")
    settings = net.load()["settings"]
    for port, row in wanted.items():
        try:
            joined = _master(port) != dev
            if joined:
                _free(port, dev, plan)
                net.command("ip", "link", "set", "dev", port, "master", dev)
                if not net.yes(settings.get(port, {}).get("disabled", "no")):
                    net.command("ip", "link", "set", "dev", port, "up")
            if not joined and was.get(port) == row:
                continue
            net.command("batctl", "hardif", port, "hop_penalty", row["path-cost"])
            if "hello-interval" in row:
                net.command("batctl", "hardif", port, "elp_interval", row["hello-interval"])
            if "throughput-kbit" in row:
                net.command("batctl", "hardif", port, "throughput_override", str(row["throughput-kbit"]) + "kbit")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            if not attempt:
                raise
            print(f"OpenROS: {port} is not in the mesh {dev}: {exc}", file=sys.stderr)


def _algorithm(plan):
    return plan["params"].get("routing-algorithm", "BATMAN_IV")


def _new_mesh(dev, plan, index=""):
    cfg = net.load()
    if dev in cfg["links"] or any(entry.get("peer") == dev for entry in cfg["links"].values()):
        raise ValueError("Choose an unused fabric name")
    net.command("ip", "link", "add", *(["index", index] if index else []), "name", dev, "type", "batadv", "ra", _algorithm(plan))
    # The kernel drops an alias given while a device is made.
    net.command("ip", "link", "set", "dev", dev, "alias", _tag(dev, "batadv"))


def _mesh_apply(dev, old, new, *, starting=False):
    """Bring one mesh in step with its settings. Addresses, routes and other settings on it stay."""
    if new is None:
        if (SYS / dev).exists():
            _unused(dev, net.load())
            _delete(dev, old)
        return
    there = (SYS / dev).exists()
    if there and not _owned(dev, "batadv"):
        raise ValueError("An existing interface cannot be adopted as a fabric")
    before, index = old if there else None, _get(SYS / dev / "ifindex")
    again = before is not None and _algorithm(before) != _algorithm(new)
    if again:
        # The kernel fixes the protocol when it makes the device.
        cfg = net.load()
        if any(link.get("link") == dev for link in cfg["links"].values()):
            raise ValueError("Remove the interfaces made on this mesh first")
        net.check_features({dev})
        net.check_clients(cfg, {dev})
        net.command("ip", "link", "del", "dev", dev)
        before = None
    try:
        if again or not there:
            _new_mesh(dev, new, index if again else "")
        _mesh(dev, new, before)
        _mesh_ports(dev, new, before, starting)
    except Exception:
        if not there and (SYS / dev).exists():
            _delete(dev, new)
        raise
    if not starting and (again or not there):
        import openros_interfaces
        cfg = net.load()
        net.restore_link(cfg, dev)
        openros_interfaces.join(dev)


def _create(dev, plan, index=""):
    kind = plan["kind"]
    options = ["stp_state", "0", "vlan_filtering", "1", "vlan_default_pvid", "0",
               "vlan_stats_enabled", "1", "vlan_stats_per_port", "1"]
    # A device that is made again keeps its number, since other settings and open windows refer to it.
    net.command("ip", "link", "add", *(["index", index] if index else []), "name", dev, "type", kind, *options)
    try:
        # The kernel drops an alias given while a device is made.
        net.command("ip", "link", "set", "dev", dev, "alias", _tag(dev, kind))
    except ValueError:
        net.command("ip", "link", "del", "dev", dev)
        raise
    try:
        if not _owned(dev, kind):
            raise ValueError("Kernel did not assign the fabric ownership marker")
        initial = _fixed_plan(plan, {}) if _protected(plan) else plan
        _bridge(dev, initial)
        net.command("ip", "link", "set", "dev", dev, "up")
        _assert_states(dev, initial)
        if _protected(plan):
            _reselect(dev, plan, initialize=True)
    except Exception:
        _delete(dev, plan)
        raise


def _apply(tables, previous, *, starting=False):
    old, new = _plans(previous), _plans(tables)
    changed = sorted(dev for dev in old.keys() | new.keys() if old.get(dev) != new.get(dev))
    kinds = {dev: (new.get(dev) or old[dev])["kind"] for dev in changed}
    done = []
    try:
        for dev in (dev for dev in changed if kinds[dev] == "batadv"):
            done.append(dev)
            try:
                _mesh_apply(dev, old.get(dev), new.get(dev), starting=starting)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                if not starting:
                    raise
                print(f"OpenROS: the mesh {dev} does not start: {exc}", file=sys.stderr)
        _apply_bridges({dev: plan for dev, plan in old.items() if plan["kind"] == "bridge"},
                       {dev: plan for dev, plan in new.items() if plan["kind"] == "bridge"})
    except Exception:
        failed = []
        for dev in reversed(done):
            try:
                _mesh_apply(dev, new.get(dev), old.get(dev))
            except (OSError, ValueError, subprocess.SubprocessError):
                failed.append(dev)
        if failed:
            raise ValueError("Review fabric rollback on " + ",".join(failed)) from None
        raise


def _apply_bridges(old, new):
    if any(_protected(plan) for plan in new.values()):
        provider.worker(__file__, "fabric")
    changed = sorted(dev for dev in old.keys() | new.keys() if old.get(dev) != new.get(dev))
    for dev in changed:
        _preflight(dev, old.get(dev), new.get(dev))
    if len(changed) == 1 and _state_only(old.get(changed[0]), new.get(changed[0])):
        dev = changed[0]
        return _update_states(dev, old[dev], new[dev])
    removed, created = [], []
    numbers = {dev: _get(SYS / dev / "ifindex") for dev in changed if dev in old}
    try:
        for dev in changed:
            if dev in old:
                _delete(dev, old[dev])
                removed.append(dev)
        for dev in changed:
            if dev in new:
                _create(dev, new[dev], numbers.get(dev))
                created.append(dev)
    except Exception:
        failed = []
        for dev in reversed(created):
            try:
                _delete(dev, new[dev])
            except Exception:
                failed.append(dev)
        for dev in removed:
            try:
                _create(dev, old[dev], numbers.get(dev))
            except Exception:
                failed.append(dev)
        if failed:
            raise ValueError("Review fabric rollback on " + ",".join(failed)) from None
        raise


def _query(dev, operation):
    if operation not in ("originators_json", "transtable_global_json", "transtable_local_json", "neighbors_json",
                         "gateways_json", "hardifs_json"):
        raise ValueError("Unsupported mesh view")
    try:
        rows = json.loads(net.command("batctl", "meshif", dev, operation))
    except ValueError as exc:
        # A mesh without an active port has empty tables, which batctl prints and then reports as a failure.
        if str(exc) != "[]":
            raise
        rows = []
    if not isinstance(rows, list) or len(rows) > 8192:
        raise ValueError("Unsupported mesh table size or format")
    return rows


def _originators(dev):
    return {r["orig_address"].lower(): r for r in _query(dev, "originators_json") if r.get("best", False)}


def _fdb(dev):
    routes = _originators(dev)
    for scope in ("local", "global"):
        for row in _query(dev, "transtable_" + scope + "_json"):
            mac, orig = row["tt_address"], row.get("orig_address", "")
            hop = routes.get(orig.lower(), {})
            vid = row.get("tt_vid", "")
            identity = (dev, scope, mac, orig, vid)
            rid = "*" + hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:8].upper()
            raw_flags = row.get("tt_flags", {})
            flags = {k for k, enabled in raw_flags.items() if enabled is True} if isinstance(raw_flags, dict) else set()
            info = {"flags": ",".join(sorted(flags))}
            if "tt_crc32" in row:
                info["crc32"] = row["tt_crc32"]
            if scope == "global":
                info["best"] = bool(row.get("best"))
                if "tt_last_ttvn" in row:
                    info["previous-sequence"] = row["tt_last_ttvn"]
                if "last_seen_msecs" in hop:
                    info["originator-age"] = str(hop["last_seen_msecs"]) + "ms"
                if "throughput" in hop or "tq" in hop:
                    info["metric-type"] = "throughput" if "throughput" in hop else "tq"
            elif isinstance(raw_flags, dict) and raw_flags.get("nopurge") is False:
                # BATADV_TT_LOCAL_TIMEOUT is 600,000 ms. The periodic purge
                # worker can mark an expired entry pending announcement.
                if "pending" in flags:
                    info["lifetime"] = 0
                elif type(row.get("last_seen_msecs")) is int:
                    info["lifetime"] = max(0, 600 - row["last_seen_msecs"] // 1000)
            yield {".id": rid, "mesh": dev, "type": scope, "mac-address": mac, "vid": vid,
                   "originator": orig, "next-hop": hop.get("neigh_address", ""),
                   "interface": hop.get("hard_ifname", ""), "metric": hop.get("throughput", hop.get("tq", "")),
                   "age": str(row["last_seen_msecs"]) + "ms" if "last_seen_msecs" in row else "",
                   "seq-number": row.get("tt_ttvn", ""), **info}


def _trace(attrs):
    if attrs.keys() - {"mesh", "address", ".id", "vid"} or not {"mesh", "address"} <= attrs.keys():
        raise ValueError("Select a mesh and known originator MAC")
    dev, client = _name(attrs["mesh"]), _mac(attrs["address"])
    vid = net.number(attrs["vid"], 0, 4094) if "vid" in attrs else None
    with provider.locked("diagnostic", wait=False):
        with provider.locked(DB.name):
            if not any(row["name"] == dev and not row["disabled"] for row in DB.load()[MESH]):
                raise ValueError("Select an enabled managed mesh")
            if not _owned(dev, "batadv"):
                raise ValueError("Mesh ownership changed")
            routes = _originators(dev)
            target = client
            if vid is not None or target not in routes:
                candidates = {_mac(r["orig_address"]) for r in _query(dev, "transtable_global_json")
                              if r.get("tt_address", "").lower() == client and r.get("orig_address")
                              and (vid is None or r.get("tt_vid") == vid)}
                if len(candidates) != 1 or not candidates.issubset(routes):
                    raise ValueError("Choose an unambiguous remote client or learned originator")
                target = candidates.pop()
            hop = routes[target]
            started = time.monotonic()
            try:
                cp = subprocess.run(["batctl", "meshif", dev, "traceroute", "-n", "-T", target],
                                    timeout=8, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
                output, state = cp.stdout, "finished" if cp.returncode == 0 else "unavailable"
            except subprocess.TimeoutExpired as error:
                output, state = error.stdout or b"", "timed out"
        transcript = output[:4096].decode("ascii", "replace")
        hops, samples, elapsed = [], [], []
        for line in transcript.splitlines():
            entry = re.match(r"^\s*([1-9]\d{0,2})[.:]?\s+((?:[0-9a-f]{2}:){5}[0-9a-f]{2}|\*)", line, re.I)
            if entry:
                hops.append(entry[2].lower())
                measurements = re.findall(r"(\d+(?:\.\d+)?)\s*ms\b", line[entry.end():])
                samples.append(entry[1] + " " + entry[2] + " " + (",".join(measurements) or "*"))
                if entry[2].lower() == target:
                    elapsed = [float(v) for v in measurements]
        reached = target in hops
        if state == "finished" and not reached:
            state = "incomplete"
        row = {"mesh": dev, "address": client, "status": state, "time": int(time.time()),
               "originator": target, "next-hop": hop.get("neigh_address", ""), "interface": hop.get("hard_ifname", ""),
               "duration-ms": round((time.monotonic() - started) * 1000), "output": transcript,
               "hops": len(hops), "path": ",".join(hops), "reached": reached, "hop-times": "\n".join(samples),
               "unanswered-hops": hops.count("*")}
        if vid is not None:
            row["vid"] = vid
        if elapsed:
            row["round-trip-ms"] = round(sum(elapsed) / len(elapsed), 3)
        storage._write(TRACE_RESULT, json.dumps(row).encode())
        return row


def _get(path):
    try:
        return path.read_text().strip()
    except OSError:
        return ""


def _link(dev):
    base = SYS / dev
    result = {"carrier": _get(base / "carrier") == "1", "mac-address": _get(base / "address"),
              "actual-mtu": _get(base / "mtu")}
    for key in mst.COUNTERS:
        value = _get(base / "statistics" / key.replace("-", "_"))
        if value.isdecimal():
            result[key] = int(value)
    return result


def _ranges(vids):
    ranges = []
    for vid in sorted(vids):
        if ranges and vid == ranges[-1][1] + 1:
            ranges[-1][1] = vid
        else:
            ranges.append([vid, vid])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in ranges)


def _bridge_details(row, path, tables, live, mappings, counters, selected):
    dev, key = row["bridge"], row["identifier"]
    if dev not in mappings:
        mappings[dev] = mst.assignments(dev)
    vids = {vid for vid, instance in mappings[dev].items() if instance == key}
    row["current-vlan-mapping"] = _ranges(vids)
    exact = any(r["bridge"] == dev and r["identifier"] == key and set(_vlans(r)) == vids
                for r in tables[INSTANCE])
    if path == OVERRIDE:
        port = row["interface"]
        if _master(port) != dev:
            return
        ports = [port]
        row["carrier"] = _get(SYS / port / "carrier") == "1"
        row["status"] = live.get((port, key), "absent")
        row["in-sync"] = exact and row["status"] == _chosen(row, selected)
        if row["state"] == "auto":
            row["preferred-path"] = selected.get((dev, key, row["protection-group"]), "")
    else:
        expected = {r["interface"]: _chosen(r, selected) for r in tables[OVERRIDE] if r["bridge"] == dev
                    and r["identifier"] == key and not r["disabled"]}
        found = {port: state for (port, instance), state in live.items() if instance == key and _master(port) == dev}
        ports = sorted(found)
        row["ports"] = ",".join(ports)
        row["protected-paths"] = ",".join(group + "=" + (port or "blocked")
            for (bridge, identifier, group), port in sorted(selected.items()) if (bridge, identifier) == (dev, key))
        row["mac-address"] = _get(SYS / dev / "address")
        for state in ("blocking", "forwarding"):
            row[state + "-ports"] = ",".join(port for port in ports if found[port] == state)
        row["status"] = "in sync" if exact and expected == found else "drift"
    totals = dict.fromkeys(mst.COUNTERS, 0)
    for port in ports:
        if port not in counters:
            counters[port] = mst.counters(port)
        for vid in vids:
            values = counters[port].get(vid)
            if not values or values.keys() != totals.keys():
                return
            for key, number in values.items():
                totals[key] += number
    if ports and vids:
        row.update(totals)


def _mesh_details(dev, info, row):
    for key, field in (("gw_mode", "gateway-mode"), ("algo_name", "current-algorithm"),
                       ("hard_ifname", "primary-interface"), ("orig_interval", "current-originator-interval"),
                       ("hop_penalty", "current-hop-penalty")):
        if key in info:
            row[field] = info[key]
    if info.get("gw_mode") == "server":
        for direction in ("down", "up"):
            raw = info.get("gw_bandwidth_" + direction)
            if type(raw) is int:
                row["advertised-" + direction + "-kbit"] = 100 * raw
    elif info.get("gw_mode") == "client":
        gateways = _query(dev, "gateways_json")
        row["gateways"] = len(gateways)
        selected = [gateway for gateway in gateways if gateway.get("best")]
        if len(selected) == 1:
            for key, field in (("orig_address", "selected-gateway"), ("router", "gateway-next-hop"),
                               ("hard_ifname", "gateway-port")):
                if key in selected[0]:
                    row[field] = selected[0][key]


def _port_details(row, info, ports):
    port = row["interface"]
    if "hard_ifname" in info:
        row["primary"] = info["hard_ifname"] == port
    if port not in ports:
        return
    link = ports[port]
    row["active"] = bool(link.get("active"))
    for key, field, scale in (("hop_penalty", "path-cost", 1), ("elp_interval", "hello-interval", 1),
                              ("throughput_override", "throughput-kbit", 100)):
        if type(link.get(key)) is int:
            row["current-" + field] = link[key] * scale
    row["in-sync"] = all(row.get("current-" + field) == row[field]
                         for field in ("path-cost", "throughput-kbit", "hello-interval") if field in row)


def read(path):
    if path == TRACE:
        return [json.loads(storage._read(TRACE_RESULT, 32768)) if TRACE_RESULT.exists() else {}]
    with provider.locked(DB.name):
        tables = DB.load()
        if path == FDB:
            rows = []
            for mesh in tables[MESH]:
                if not mesh["disabled"] and _owned(mesh["name"], "batadv"):
                    for row in _fdb(mesh["name"]):
                        if len(rows) >= 8192:
                            raise ValueError("Mesh translation tables exceed the view limit")
                        rows.append(row)
            return rows
        details = []
        live = mst.states() if path in (INSTANCE, OVERRIDE) and any(not r["disabled"] for r in tables[path]) else {}
        mappings, counters, peers, settings = {}, {}, {}, {}
        selected = _path_selection(tables[OVERRIDE]) if path in (INSTANCE, OVERRIDE) else {}
        for source in tables[path]:
            row = dict(source)
            dev = row.get("name") or row.get("mesh") or row.get("bridge")
            kind = "bridge" if path in (INSTANCE, OVERRIDE) else "batadv"
            row["status"] = "disabled" if row["disabled"] else "absent"
            if kind == "batadv" and path == MESH:
                row["protocol"] = "batman-adv"
            if not row["disabled"] and _owned(dev, kind):
                if path in (INSTANCE, OVERRIDE):
                    _bridge_details(row, path, tables, live, mappings, counters, selected)
                elif path == PORT:
                    port = row["interface"]
                    if _master(port) == dev:
                        row["status"] = "attached"
                        row.update(_link(port))
                        row["port-type"] = net.load()["links"].get(port, {}).get("kind", "")
                        if dev not in settings:
                            try:
                                settings[dev] = (_mesh_info(dev), {p["hard_ifname"]: p for p in _query(dev, "hardifs_json")
                                                                 if p.get("hard_ifname")})
                            except (ValueError, OSError, subprocess.SubprocessError):
                                settings[dev] = None
                        if settings[dev]:
                            _port_details(row, *settings[dev])
                        if dev not in peers:
                            try:
                                peers[dev] = (_query(dev, "neighbors_json"), _originators(dev))
                            except (ValueError, OSError, subprocess.SubprocessError):
                                peers[dev] = None
                        if peers[dev]:
                            neighbors, routes = peers[dev]
                            row["neighbors"] = ",".join(sorted({n["neigh_address"] for n in neighbors
                                                               if n.get("hard_ifname") == port and n.get("neigh_address")}))
                            row["next-hop-count"] = sum(hop.get("hard_ifname") == port for hop in routes.values())
                else:
                    row["status"] = "present"
                    row.update(_link(dev))
                    try:
                        _mesh_details(dev, _mesh_info(dev), row)
                    except (ValueError, OSError, subprocess.SubprocessError):
                        row["status"] = "present, mesh details unavailable"
                    row["active-ports"] = ",".join(sorted(r["interface"] for r in tables[PORT]
                        if r["mesh"] == dev and not r["disabled"] and _master(r["interface"]) == dev
                        and _get(SYS / r["interface"] / "carrier") == "1"))
                    flags = _get(SYS / dev / "flags")
                    if flags:
                        row["current-arp"] = "disabled" if int(flags, 0) & 0x80 else "enabled"
                    timer = _get(_arp_timer(dev))
                    if timer.isdecimal():
                        row["current-arp-timeout"] = int(timer) / 1000
            details.append(row)
        return details


def change(path, verb, attrs):
    if path == TRACE and verb == "set":
        return _trace(attrs)
    with provider.locked("network"):
        return DB.change(path, verb, attrs, apply=_apply)


def prepare():
    """Make the devices of the meshes before the network settings that name them. Their ports follow in boot()."""
    if DB.path.exists():
        with provider.locked(DB.name):
            for dev, plan in _plans(DB.load()).items():
                if plan["kind"] == "batadv":
                    try:
                        _mesh_apply(dev, None, {**plan, "ports": []}, starting=True)
                    except (OSError, ValueError, subprocess.SubprocessError) as exc:
                        print(f"OpenROS: the mesh {dev} does not start: {exc}", file=sys.stderr)


def boot():
    with provider.locked("network"), provider.locked(DB.name):
        _apply(DB.load(), DB.empty()["tables"], starting=True)


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    _monitor()
