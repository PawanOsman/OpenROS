# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Static, directly attached Ethernet pseudowires using Linux tc MPLS actions.

The bridge-facing end of each veth is the logical wire port. Its peer adds
the MPLS shim and outer Ethernet header on egress. An exact peer MAC, local
MAC and bottom label match on ingress restores the original Ethernet frame.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

import openros_network as net
import openros_provider as provider
import openros_storage as storage

PATH = "interface/vpls"
SCHEMAS = {
    PATH: (provider.EDIT, "*name *bridge *interface *peer-mac *#local-label *#remote-label #mtu mac-address "
           "#bridge-pvid #bridge-cost #bridge-horizon ?disabled comment "
           "!running !status !pw-type !pw-control-word !pw-l2mtu !actual-mac-address !actual-pvid "
           "!dynamic !bgp-vpls !bgp-vpls-prefix !remote-peer !remote-status "
           "!actual-cost !isolated !rx-bytes !tx-bytes !rx-packets !tx-packets"),
}
DEFAULTS = {PATH: {"disabled": True, "mtu": 1400}}
HINTS = {
    PATH: "Static single-label Ethernet over a dedicated unnumbered link. Reverse the labels at the peer. "
          "Use bridge-pvid for an untagged access service on a filtering bridge. Horizon 1 joins the single "
          "Linux isolated-port group. Horizon 0 is unrestricted. Bridge cost affects STP. Starts disabled.",
}
SYS = Path("/sys/class/net")
PREF = 32017
PROTOCOL = "0x8847"
# Places of the rules of /mpls/mangle. They see what no pseudowire has taken.
MARKING = set(range(43120, 43129))


def _peer(row):
    if row.get("_bgp"):
        return "orbp" + row[".id"][1:].lower()
    return ("orvd" if row.get("_dynamic") else "orpw") + row[".id"][1:].lower()


def _marker(row):
    if row.get("_bgp"):
        return Path("/run") / ("openros-bgp-pw-" + row[".id"][1:])
    return Path("/run") / (("openros-vpls-" if row.get("_dynamic") else "openros-pw-") + row[".id"][1:])


def _mac(value):
    if (not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[a-fA-F0-9]{2}", value)
            or value == "00:00:00:00:00:00" or int(value[:2], 16) & 1):
        raise ValueError("A unicast Ethernet peer MAC is required")
    return value.lower()


def _port_mac(row):
    value = row.get("mac-address")
    if value:
        mac = _mac(value)
        if not int(mac[:2], 16) & 2:
            raise ValueError("Choose a locally administered unicast port MAC")
        return mac
    # The service port's MAC is independent of both transport MACs. Keep
    # it stable when a port is recreated or the configuration is restored.
    suffix = hashlib.sha256(("OpenROS-vpls-" + row[".id"]).encode()).digest()[:5]
    return "02:" + suffix.hex(":")


def validate(tables, labels):
    if len(tables[PATH]) > 64:
        raise ValueError("Use at most 64 static pseudowires")
    devices, uplinks, macs = set(), set(), set()
    filtering = {}
    for row in tables[PATH]:
        names = {net.name(row[k]) for k in ("interface", "bridge", "name")} | {_peer(row)}
        if len(names) != 4 or "lo" in names or row["interface"] in uplinks:
            raise ValueError("Select distinct bridge, pseudowire and dedicated uplink names")
        if row["name"] in devices or _peer(row) in devices:
            raise ValueError("Duplicate pseudowire device")
        devices.update((row["name"], _peer(row)))
        uplinks.add(row["interface"])
        label = net.number(row["local-label"], 16, 1048575)
        net.number(row["remote-label"], 16, 1048575)
        if label in labels:
            raise ValueError("Pseudowire labels and incoming route labels must be distinct")
        labels.add(label)
        net.number(row["mtu"], 576, 9000)
        net.number(row.get("bridge-pvid", 0), 0, 4094)
        if not row["disabled"]:
            mode = bool(row.get("bridge-pvid"))
            if filtering.setdefault(row["bridge"], mode) != mode:
                raise ValueError("Active pseudowires on a bridge must agree on VLAN filtering mode")
        net.number(row.get("bridge-horizon", 0), 0, 1)
        if "bridge-cost" in row:
            net.number(row["bridge-cost"], 1, 65535)
        mac = _port_mac(row)
        if mac in macs or mac == _mac(row["peer-mac"]):
            raise ValueError("Select a distinct virtual port MAC for each Ethernet service")
        macs.add(mac)
    reserved = uplinks | devices
    if (uplinks & devices or any(r["bridge"] in reserved for r in tables[PATH])
            or any(r["interface"] in reserved for key in ("mpls/interface", "mpls/local-mapping",
                   "mpls/remote-mapping") for r in tables[key])):
        raise ValueError("An Ethernet pseudowire requires a dedicated transport interface")


def reserved(tables):
    """The interfaces of the wires. An MPLS entry for a list leaves them out."""
    return {dev for row in tables.get(PATH, ()) for dev in (row["interface"], row["name"], _peer(row))}


def check_detach(tables, devices, *, port_only=False):
    for row in tables[PATH]:
        if devices & ({row["interface"], row["bridge"]} if port_only else {row["name"], row["interface"], row["bridge"], _peer(row)}):
            raise ValueError("Remove dependent static pseudowires first")


def check_bridge_policy(tables, bridge, vlan_filtering):
    for row in tables[PATH]:
        if (row.get("bridge") == bridge and not row["disabled"]
                and bool(row.get("bridge-pvid")) != bool(vlan_filtering)):
            raise ValueError("Disable dependent VPLS ports before changing bridge VLAN filtering")


def _text(dev, attribute):
    try:
        return (SYS / dev / attribute).read_text().strip()
    except OSError:
        return ""


def _membership(wire):
    memberships = {}
    for link in json.loads(net.command("bridge", "-j", "vlan", "show", "dev", wire) or "[]"):
        if link.get("ifname") != wire:
            continue
        for vlan in link.get("vlans", []):
            first = net.number(vlan["vlan"], 1, 4094)
            last = net.number(vlan.get("vlanEnd", first), first, 4094)
            flags = set(vlan.get("flags", []))
            for vid in range(first, last + 1):
                memberships[vid] = flags
    return memberships


def _access_vlan(memberships):
    if len(memberships) == 1:
        vid, flags = next(iter(memberships.items()))
        if {"PVID", "Egress Untagged"} <= flags:
            return vid
    return None


def _port_state(row):
    wire = row["name"]
    if not row.get("bridge"):
        return {"actual-mac-address": _text(wire, "address").lower()}
    filtering = _text(row["bridge"], "bridge/vlan_filtering")
    cost = _text(wire, "brport/path_cost")
    return {"actual-mac-address": _text(wire, "address").lower(),
            "actual-cost": int(cost) if cost.isdecimal() else "",
            "actual-pvid": _access_vlan(_membership(wire)) if filtering == "1" else 0 if filtering == "0" else None,
            "isolated": {"0": False, "1": True}.get(_text(wire, "brport/isolated"))}


def _admitted(row, state):
    if not row.get("bridge"):
        # Its bridge, if any, is that of /interface/bridge/port, where it can change at any time.
        return state["actual-mac-address"] == _port_mac(row)
    return (state["actual-mac-address"] == _port_mac(row)
            and state["actual-pvid"] == row.get("bridge-pvid", 0)
            and ("bridge-cost" not in row or state["actual-cost"] == row["bridge-cost"])
            and (state["isolated"] is True if row.get("bridge-horizon") else state["isolated"] is not True))


def _admit(row):
    """Attach the newly created, still-down veth without modifying other ports."""
    dev = row["name"]
    if not row.get("bridge"):
        from openros_interfaces import join
        join(dev)
        if not _admitted(row, _port_state(row)):
            raise ValueError("The new service port did not keep its address")
        return
    net.command("ip", "link", "set", "dev", dev, "master", row["bridge"])
    pvid = row.get("bridge-pvid", 0)
    if pvid:
        memberships = _membership(dev)
        inherited = _access_vlan(memberships)
        if memberships and inherited is None:
            raise ValueError("Unexpected pre-existing VLAN policy on new pseudowire port")
        if inherited != pvid:
            if inherited is not None:
                net.command("bridge", "vlan", "del", "dev", dev, "vid", inherited)
            net.command("bridge", "vlan", "add", "dev", dev, "vid", pvid, "pvid", "untagged")
    if "bridge-cost" in row:
        net.command("bridge", "link", "set", "dev", dev, "cost", row["bridge-cost"])
    if row.get("bridge-horizon"):
        net.command("bridge", "link", "set", "dev", dev, "isolated", "on")
    if not _admitted(row, _port_state(row)):
        raise ValueError("The new service port did not acquire its requested bridge and VLAN policy")


def _filters(dev, direction):
    return json.loads(net.command("tc", "-j", "filter", "show", "dev", dev, direction) or "[]")


def _remove_empty_clsact(dev):
    # A later administrator may have attached other filters to our clsact.
    if not _filters(dev, "ingress") and not _filters(dev, "egress"):
        net.command("tc", "qdisc", "del", "dev", dev, "clsact")


def _identity(row):
    dev, peer, wire = row["interface"], _peer(row), row["name"]
    return {key: _text(key, "ifindex") for key in (dev, peer, wire)}


def _owned(row):
    marker = _marker(row)
    if not marker.exists():
        return False
    data = json.loads(storage._read(marker, 4096))
    wire, peer = row["name"], _peer(row)
    return (data["indexes"] == _identity(row)
            and _text(wire, "ifalias") == data["alias"] == _text(peer, "ifalias")
            and _text(wire, "iflink") == _text(peer, "ifindex")
            and (not (master := row.get("_bond", row.get("bridge"))) or (SYS / wire / "master").resolve().name == master))


def _fingerprint(row):
    # Include classifier keys and action identities. Never include changing
    # packet counters, ages or hardware offload status in ownership decisions.
    filters = []
    for dev, kind in ((row["interface"], "flower"), (_peer(row), "matchall")):
        pref = row.get("_pref", PREF) if kind == "flower" else PREF
        candidates = [r for r in _filters(dev, "ingress") if r.get("kind") == kind
                      and str(r.get("pref")) == str(pref) and isinstance(r.get("options"), dict)
                      and r["options"].get("actions")]
        if len(candidates) != 1:
            return ""
        obj = candidates[0]["options"]
        actions = [(a.get("kind"), a.get("index"), a.get("to_dev"), a.get("label"), a.get("control_action"))
                   for a in obj["actions"]]
        filters.append((dev, kind, obj.get("handle"), obj.get("keys"), actions))
    return hashlib.sha256(json.dumps(filters, sort_keys=True).encode()).hexdigest()


def _installed(row):
    if not _owned(row):
        return False
    if row.get("_dynamic"):
        saved = json.loads(storage._read(_marker(row), 4096))
        return bool(saved.get("filters")) and saved["filters"] == _fingerprint(row)
    return (any(r.get("kind") == "flower" and str(r.get("pref")) == str(PREF)
                for r in _filters(row["interface"], "ingress"))
            and any(r.get("kind") == "matchall" and str(r.get("pref")) == str(PREF)
                    for r in _filters(_peer(row), "ingress")))


def _remove_filter(dev, pref=PREF):
    net.command("tc", "filter", "del", "dev", dev, "ingress", "protocol", PROTOCOL,
                "pref", pref, "handle", "1", "flower")


def _add_filter(row, local):
    net.command("tc", "filter", "add", "dev", row["interface"], "ingress", "protocol", PROTOCOL,
                "pref", row.get("_pref", PREF), "handle", "1", "flower", "skip_hw", "dst_mac", local,
                "src_mac", _mac(row["peer-mac"]), "mpls_label", row["local-label"], "mpls_bos", 1,
                "action", "vlan", "pop_eth", "action", "mpls", "pop", "protocol", "0x6558",
                "action", "mirred", "egress", "redirect", "dev", _peer(row))


def _create(row, *, shared=False):
    dev, bridge, wire, peer = row["interface"], row.get("bridge"), row["name"], _peer(row)
    cfg = net.load()
    if bridge and cfg["links"].get(bridge, {}).get("kind") != "bridge":
        raise ValueError("Select a managed Linux bridge for the Ethernet service")
    if bridge and _text(bridge, "bridge/vlan_filtering") != ("1" if row.get("bridge-pvid") else "0"):
        raise ValueError("Specify a bridge-pvid from 1 to 4094 only on a VLAN-filtering bridge")
    if (dev in cfg["ports"] or (SYS / dev / "master").is_symlink() or _text(dev, "type") != "1"
            or (SYS / dev / "bridge").exists() or _text(dev, "flags") == "" or not int(_text(dev, "flags"), 0) & 1):
        raise ValueError("Use an Ethernet uplink that is up and no port of a bridge or bond")
    # What LDP or BGP signals follows the route to its peer, so VLANs, VRRP and an address of DHCP on the uplink do not matter.
    if not row.get("_dynamic") and (any((SYS / dev).glob("upper_*")) or cfg["dhcp"].get(dev)
                                    or (Path("/run") / f"udhcpc.{dev}.pid").exists()):
        raise ValueError("Use a dedicated Ethernet uplink without VLANs and without a DHCP client")
    if any((SYS / name).exists() or name in cfg["links"] for name in (wire, peer)):
        raise ValueError("Pseudowire device name is already in use")
    if not row.get("_dynamic"):
        for entry in json.loads(net.command("ip", "-j", "address", "show", "dev", dev)):
            if any(a.get("family") == "inet" or a.get("scope") != "link" for a in entry.get("addr_info", [])):
                raise ValueError("The static pseudowire transport must be unnumbered")
    transport_labels = row.get("_labels", [])
    if int(_text(dev, "mtu")) < row["mtu"] + 18 + 4 * len(transport_labels):
        raise ValueError("Uplink MTU must allow the inner Ethernet header and MPLS stack")
    local = _mac(_text(dev, "address"))
    if local == _mac(row["peer-mac"]):
        raise ValueError("Remote MAC cannot equal the local uplink MAC")
    port_mac = _port_mac(row)
    if any(_text(p.name, "address").lower() == port_mac for p in SYS.iterdir()):
        raise ValueError("Virtual service port MAC is already present on this router")
    ingress = [q["kind"] for q in json.loads(net.command("tc", "-j", "qdisc", "show", "dev", dev))
               if q["kind"] in ("clsact", "ingress")]
    if shared:
        if not row.get("_dynamic") or ingress != ["clsact"]:
            raise ValueError("Expected an owned VPLS ingress policy")
    elif ingress:
        raise ValueError("The transport interface already has an ingress policy")
    alias = "OpenROS-pw-" + row[".id"][1:]
    undo = []
    try:
        net.command("ip", "link", "add", "name", wire, "mtu", row["mtu"], "type", "veth",
                    "peer", "name", peer, "mtu", row["mtu"])
        undo.append((net.command, "ip", "link", "del", "dev", wire))
        net.command("ip", "link", "set", "dev", wire, "address", port_mac)
        for endpoint in (wire, peer):
            net.command("ip", "link", "set", "dev", endpoint, "alias", alias)
            ipv6 = Path("/proc/sys/net/ipv6/conf") / endpoint / "disable_ipv6"
            if ipv6.exists():
                ipv6.write_text("1\n")
        net.command("tc", "qdisc", "add", "dev", peer, "clsact")
        # Preserve the complete Ethernet frame under a bottom service label.
        # Apply any transport labels in reverse order after creating the new
        # Ethernet header. The first route label becomes the outermost label.
        actions = ["action", "mpls", "mac_push", "label", row["remote-label"], "ttl", 64, "bos", 1,
                   "action", "vlan", "push_eth", "dst_mac", _mac(row["peer-mac"]), "src_mac", local]
        for label in reversed(transport_labels):
            actions.extend(("action", "mpls", "push", "label", net.number(label, 16, 1048575), "ttl", 64, "bos", 0))
        net.command("tc", "filter", "add", "dev", peer, "ingress", "protocol", "all", "pref", PREF,
                    "matchall", "skip_hw", *actions, "action", "mirred", "egress", "redirect", "dev", dev)
        if not shared:
            net.command("tc", "qdisc", "add", "dev", dev, "clsact")
            undo.append((_remove_empty_clsact, dev))
        _add_filter(row, local)
        undo.append((_remove_filter, dev, row.get("_pref", PREF)))
        if row.get("_bond") or row.get("_access"):
            from openros_mpls_vpls_bundle import admit,release_access
            admit(row)
            if row.get("_access"):
                undo.append((release_access,row))
        else:
            _admit(row)
        marker = {"indexes": _identity(row), "alias": alias, "mac": local}
        if row.get("_dynamic"):
            marker.update(binding=row, filters=_fingerprint(row))
            if not marker["filters"]:
                raise ValueError("Linux tc cannot confirm the installed pseudowire filters")
        storage._write(_marker(row), json.dumps(marker).encode())
        undo.append((_marker(row).unlink,))
        net.command("ip", "link", "set", "dev", peer, "up")
        net.command("ip", "link", "set", "dev", wire, "up")
    except Exception as exc:
        errors = False
        for operation, *args in reversed(undo):
            try:
                operation(*args)
            except Exception:
                errors = True
        if errors:
            raise ValueError("Partial pseudowire creation could not be fully undone") from exc
        raise


def _destroy(row):
    if not _installed(row):
        raise ValueError("Pseudowire ownership or live filters changed outside OpenROS")
    dev = row["interface"]
    local = json.loads(storage._read(_marker(row)))["mac"]
    if row.get("_access"):
        from openros_mpls_vpls_bundle import release_access
        release_access(row)
    _remove_filter(dev, row.get("_pref", PREF))
    try:
        net.command("ip", "link", "del", "dev", row["name"])
    except Exception:
        _add_filter(row, local)
        raise
    _remove_empty_clsact(dev)
    _marker(row).unlink(missing_ok=True)


def withdraw(row):
    """Block both directions before detaching a withdrawn dynamic binding."""
    if not row.get("_dynamic"):
        raise ValueError("Expected a dynamic binding")
    data = json.loads(storage._read(_marker(row), 4096))
    # If the uplink was replaced or an administrator took over its filters,
    # still quiesce the owned veth. Never delete an unrecognized classifier.
    for dev in (row["name"], _peer(row)):
        if (_text(dev, "ifindex") and _text(dev, "ifindex") == data["indexes"].get(dev)
                and _text(dev, "ifalias") == data["alias"]):
            net.command("ip", "link", "set", "dev", dev, "down")
    _destroy(row)


def apply(tables, previous, undo):
    def active(state):
        return {r[".id"]: {k: v for k, v in r.items() if k != "comment"}
                for r in state[PATH] if not r["disabled"]}
    old, new = active(previous), active(tables)
    if any(old[k] != new[k] for k in old.keys() & new.keys()):
        raise ValueError("Disable the pseudowire before editing the transport or labels")
    for key in old.keys() - new.keys():
        if not _marker(old[key]).exists() and not (SYS / old[key]["name"]).exists():
            continue
        _destroy(old[key])
        undo.append((_create, old[key]))
    for key in new.keys() - old.keys():
        if not _installed(new[key]):
            _create(new[key])
            undo.append((_destroy, new[key]))


def read(tables):
    rows = []
    for entry in tables[PATH]:
        dev = entry["name"]
        installed = not entry["disabled"] and _installed(entry)
        state = _port_state(entry) if installed else {}
        admitted = installed and _admitted(entry, state)
        mtu = _text(entry["interface"], "mtu")
        transport = (installed and mtu.isdecimal() and int(mtu) >= entry["mtu"] + 18
                     and _text(entry["interface"], "address").lower() == json.loads(storage._read(_marker(entry), 2048))["mac"])
        running = (admitted and transport and _text(entry["interface"], "carrier") == "1"
                   and _text(dev, "carrier") == "1")
        status = ("disabled" if entry["disabled"] else "absent" if not installed else
                  "policy-mismatch" if not admitted else "transport-mismatch" if not transport else
                  "active" if running else "link-down")
        item = {**entry, "mac-address": _port_mac(entry), "bridge-horizon": entry.get("bridge-horizon", 0),
                "bridge-pvid": entry.get("bridge-pvid", 0), "pw-type": "ethernet", "pw-control-word": False,
                "pw-l2mtu": max(0, int(mtu) - 18) if mtu.isdecimal() else "",
                "running": running, "status": status, **state}
        if installed:
            for attr in ("rx-bytes", "tx-bytes", "rx-packets", "tx-packets"):
                item[attr] = int(_text(dev, "statistics/" + attr.replace("-", "_")) or 0)
        rows.append(item)
    return rows
