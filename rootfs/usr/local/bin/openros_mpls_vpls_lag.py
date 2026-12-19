# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""One BGP VPLS PE with an IEEE 802.3ad customer attachment.

The kernel bond distributes frames. No per-slave PW or bridge membership
is created. This does not advertise an EVPN Ethernet Segment.
https://docs.kernel.org/networking/bonding.html
https://github.com/torvalds/linux/blob/v6.1/include/uapi/linux/if_bonding.h
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess

import openros_mpls_pw as pw
import openros_network as net
import openros_storage as storage

PATH = "interface/vpls/bgp-vpls/lag"
FIELDS = ("?lacp-all-active slaves slave-macs lacp-partner #min-links !lag-ready !lag-state "
          "!active-links !distributing !aggregator !partner-system !partner-key !transmit-hash-policy "
          "!active-capacity-mbps ")
SCHEMA = ("", "!bgp-vpls !bonding !interface !permanent-mac !link !speed !duplex !aggregator "
          "!actor-state !partner-state !collecting !distributing !selected !link-failures "
          "!rx-packets !tx-packets !rx-bytes !tx-bytes !peer !remote-site !actor-key !actor-port-number "
          "!partner-system !partner-key !partner-port-number !partner-system-priority !?identity-confirmed")
HINT = ("Live LACP members for a local attachment or an aggregate over 2–8 VPLS paths. "
        "Only members in the active aggregator with synchronized actor and partner count.")


def members(service):
    return service.get("slaves", "").split(",") if service.get("lacp-all-active") else []


def _pins(service):
    return dict(zip(members(service), (pw._mac(v) for v in service["slave-macs"].split(","))))


def validate(services, peers):
    reserved = {p["interface"] for p in peers} | {s["bridge"] for s in services}
    reserved.update(s["attachment"] for s in services if s.get("attachment"))
    for row in services:
        if not row.get("lacp-all-active"):
            if any(row.get(k) for k in ("slaves", "slave-macs", "lacp-partner")) or "min-links" in row:
                raise ValueError("LACP properties require lacp-all-active=yes")
            continue
        if (not row.get("attachment") or row.get("multihoming-peer") or row.get("allow-isolated-df")
                or "ce-id" in row or "df-hold-time" in row):
            raise ValueError("Choose one dedicated LACP bond without a partner PE, CE ID or DF settings")
        bond = net.name(row["attachment"])
        if bond in ("all", "default", "lo") or any(p["interface"] == bond for p in peers):
            raise ValueError("Choose a distinct bonded customer attachment")
        names = members(row)
        if not 2 <= len(names) <= 8 or len(row.get("slave-macs", "").split(",")) != len(names):
            raise ValueError("Supply two to eight slaves and a corresponding permanent MAC for each")
        names = {net.name(n) for n in names}
        pins = set(_pins(row).values())
        if (len(names) != len(members(row)) or len(names) != len(pins)
                or pw._mac(row.get("lacp-partner")) in pins or names & {"lo", "all", "default"}):
            raise ValueError("Use distinct physical interfaces, MACs and the remote LACP system MAC")
        net.number(row.get("min-links", 2), 1, len(names))
        if row["disabled"]:
            continue
        if (reserved.intersection(names) or any(other is not row and not other["disabled"] and
                (other["bridge"] == row["bridge"] or other.get("attachment") == bond) for other in services)):
            raise ValueError("Use a dedicated bridge, bond and physical ports for each LACP attachment")
        reserved.update(names)


def _marker(service):
    return Path("/run") / ("openros-bgp-lag-" + service[".id"][1:] + ".json")


def _up(dev):
    return bool(int(pw._text(dev, "flags"), 0) & 1)


def _number(dev, option):
    value = pw._text(dev, option)
    return int(value) if value.isdecimal() else 0


def _options(service):
    # Linux encodes layer2+3 as 2. Fast requests one LACPDU per second.
    return {"miimon": 100, "xmit_hash_policy": 2, "lacp_rate": 1,
            "min_links": service.get("min-links", 2)}


def _read_options(service):
    bond = service["attachment"]
    result = {}
    for option in _options(service):
        parts = pw._text(bond, "bonding/" + option).split()
        if not parts or not parts[-1].isdecimal():
            raise ValueError("Missing Linux bond control")
        result[option] = int(parts[-1])
    return result


def _set_options(service, desired):
    bond = service["attachment"]
    previous = _read_options(service)
    for option in previous:
        if previous[option] != desired[option]:
            (pw.SYS / bond / "bonding" / option).write_text(str(int(desired[option])) + "\n")
    if _read_options(service) != desired:
        raise ValueError("The bond did not accept its LACP settings")


def _master(dev):
    path = pw.SYS / dev / "master"
    return path.resolve().name if path.is_symlink() else ""


def _standalone(dev, cfg):
    if (dev in cfg["servers"] or cfg["dhcp"].get(dev) or (Path("/run") / f"udhcpc.{dev}.pid").exists()
            or any(d == dev for d, _ in cfg["addresses"]) or any(q.get("interface") == dev for q in cfg["queues"].values())):
        raise ValueError("Keep addresses, DHCP and queues off the dedicated customer attachment")
    addresses = json.loads(net.command("ip", "-j", "address", "show", "dev", dev))
    if (len(addresses) != 1 or any(a.get("family") != "inet6" or a.get("scope") != "link"
                                  for a in addresses[0].get("addr_info", []))):
        raise ValueError("Use unnumbered links for the LACP service")
    for family in ("-4", "-6"):
        routes = json.loads(net.command("ip", family, "-j", "route", "show", "table", "all", "dev", dev))
        if any(family == "-4" or not entry.get("dst", "").startswith(("fe80:", "ff00:")) for entry in routes):
            raise ValueError("Remove routed service dependencies from the LACP attachment")


def _profile(service):
    dev = service["attachment"]
    return (pw._text(dev, "bonding/mode").startswith("802.3ad ")
            and pw._text(dev, "bonding/all_slaves_active") == "0"
            and pw._text(dev, "bonding/broadcast_neighbor") in ("", "0")
            and pw._text(dev, "bonding/lacp_active") not in ("off 0", "0")
            and pw._text(dev, "bonding/arp_interval") == "0")


def _identity(service):
    names = [service["attachment"], service["bridge"], *members(service)]
    return {d: _number(d, "ifindex") for d in names}


def _owned(service):
    file = _marker(service)
    if file.is_symlink() or file.stat().st_uid != 0:
        raise ValueError("Untrusted LACP ownership record")
    saved = json.loads(storage._read(file, 8192))
    bond = service["attachment"]
    if (saved["indexes"] != _identity(service) or saved["pins"] != _pins(service)
            or _master(bond) != service["bridge"] or not _profile(service)):
        raise ValueError("LACP ownership changed")
    slaves = set(pw._text(bond, "bonding/slaves").split())
    if not slaves <= saved["pins"].keys():
        raise ValueError("Unexpected member on the VPLS bond")
    for dev, mac in saved["pins"].items():
        owner = _master(dev)
        field = "bonding_slave/perm_hwaddr" if owner == bond else "address"
        if (owner != (bond if dev in slaves else "") or pw._text(dev, field).lower() != mac):
            raise ValueError("LACP member ownership or permanent MAC changed")
    return saved, slaves


def _link(dev, *args):
    net.command("ip", "link", "set", "dev", dev, *args)


def release(service):
    if not _marker(service).exists():
        return
    saved, slaves = _owned(service)
    bond = service["attachment"]
    desired = _options(service)
    if any(value not in (saved["before"][k], desired[k]) for k, value in _read_options(service).items()):
        raise ValueError("LACP settings changed outside OpenROS")
    _link(bond, "down")
    for dev in reversed(members(service)):
        if dev in slaves:
            if _master(dev) != bond or _number(dev, "ifindex") != saved["indexes"][dev]:
                raise ValueError("LACP member changed during release")
            _link(dev, "nomaster")
        if _up(dev) != saved["up"][dev]:
            _link(dev, "up" if saved["up"][dev] else "down")
    _set_options(service, saved["before"])
    _link(bond, "up")
    _marker(service).unlink()


def acquire(service):
    bond, bridge = service["attachment"], service["bridge"]
    if _marker(service).exists():
        _, attached = _owned(service)
        if set(members(service)) == attached and _read_options(service) == _options(service):
            return
        raise ValueError("Incomplete LACP ownership. Disable the existing service first")
    cfg = net.load()
    link = cfg["links"].get(bond, {})
    if (link.get("kind") != "bonding" or link.get("mode", "802.3ad") != "802.3ad"
            or not _profile(service) or not _up(bond) or pw._text(bond, "bonding/slaves")
            or {k for k, v in cfg["ports"].items() if v == bridge} != {bond}
            or _master(bond) != bridge or {p.name for p in (pw.SYS / bridge / "brif").iterdir()} != {bond}):
        raise ValueError("Use an empty, up managed 802.3ad bond as the only customer bridge port")
    _standalone(bridge, cfg)
    _standalone(bond, cfg)
    pins = _pins(service)
    for dev, mac in pins.items():
        root = pw.SYS / dev
        if (dev in cfg["links"] or dev in cfg["ports"] or _master(dev) or any(root.glob("upper_*"))
                or not (root / "device").exists() or pw._text(dev, "type") != "1"
                or pw._text(dev, "addr_assign_type") != "0" or pw._text(dev, "address").lower() != mac
                or net.yes(str(cfg["settings"].get(dev, {}).get("disabled", "no")).lower())
                or _number(dev, "mtu") != _number(bond, "mtu") or _number(dev, "mtu") < service["pw-l2mtu"]):
            raise ValueError("Use free physical Ethernet ports with pinned permanent MACs and the bond MTU")
        _standalone(dev, cfg)
        from openros_pppoe import guard_interface
        guard_interface(dev)
        if any(q.get("kind") in ("clsact", "ingress") for q in json.loads(net.command(
                "tc", "-j", "qdisc", "show", "dev", dev))):
            raise ValueError("Remove existing ingress policies before assigning an LACP member")
    saved = {"indexes": _identity(service), "pins": pins, "up": {d: _up(d) for d in pins},
             "before": _read_options(service)}
    if not all(saved["indexes"].values()):
        raise ValueError("LACP interface unavailable")
    storage._write(_marker(service), json.dumps(saved).encode())
    try:
        _link(bond, "down")
        _set_options(service, _options(service))
        for dev in pins:
            _owned(service)
            if saved["up"][dev]:
                _link(dev, "down")
            _link(dev, "master", bond)
        _link(bond, "up")
        if _owned(service)[1] != set(pins):
            raise ValueError("Incomplete attachment")
    except Exception as exc:
        try:
            release(service)
        except Exception:
            raise ValueError("LACP rollback incomplete. Inspect the dedicated bond and member state") from exc
        raise ValueError("Kernel could not activate the LACP attachment") from exc


def _member(service, dev, aggregate):
    bond = service["attachment"]
    actor = _number(dev, "bonding_slave/ad_actor_oper_port_state")
    partner = _number(dev, "bonding_slave/ad_partner_oper_port_state")
    group = _number(dev, "bonding_slave/ad_aggregator_id")
    speed, duplex = _number(dev, "speed"), pw._text(dev, "duplex")
    link = pw._text(dev, "carrier") == "1" and pw._text(dev, "bonding_slave/mii_status") == "up"
    # Aggregation + synchronization + collecting + distributing at both
    # ends. Never count an expired/defaulted LACP state as negotiated.
    ready = all(bits & 0xfc == 0x3c for bits in (actor, partner))
    selected = bool(ready and group and group == aggregate and link and speed and duplex == "full"
                    and pw._text(dev, "bonding_slave/state") == "active" and _master(dev) == bond)
    result = {"bgp-vpls": service["name"], "bonding": bond, "interface": dev, "link": link,
              "permanent-mac": pw._text(dev, "bonding_slave/perm_hwaddr"), "speed": speed, "duplex": duplex,
              "aggregator": group, "actor-state": actor, "partner-state": partner,
              "collecting": bool(actor & 0x10), "distributing": bool(actor & 0x20), "selected": selected,
              "link-failures": _number(dev, "bonding_slave/link_failure_count")}
    for key in ("rx-packets", "tx-packets", "rx-bytes", "tx-bytes"):
        result[key] = _number(dev, "statistics/" + key.replace("-", "_"))
    return result


def negotiated_members(service, names, aggregate, partner, partner_key):
    """Correlate per-port LACP identities with the bond and reject duplicate CE links."""
    import openros_switching as switching
    report = switching._lacp(service["attachment"])
    rows = [_member(service, dev, aggregate) for dev in names]
    remote_ports, local_ports, actor_keys, priorities = [], [], set(), set()
    for row in rows:
        info = report.get(row["interface"], {})
        for key, field in (("system-id", "partner-system"), ("key", "partner-key"),
                           ("port-number", "partner-port-number"), ("system-priority", "partner-system-priority")):
            if "partner-" + key in info:
                row[field] = info["partner-" + key]
        for key in ("key", "port-number"):
            if key in info:
                row["actor-" + key] = info[key]
        if not row["selected"]:
            continue
        row["identity-confirmed"] = bool(
            info.get("partner-system-id", "").lower() == partner and info.get("partner-key") == partner_key
            and info.get("port-number") and info.get("partner-port-number")
            and info.get("aggregator-id") == aggregate and info.get("port-state") == row["actor-state"]
            and info.get("partner-port-state") == row["partner-state"]
            and "key" in info and "partner-system-priority" in info)
        if not row["identity-confirmed"]:
            row["selected"] = False
            continue
        remote_ports.append(info["partner-port-number"])
        local_ports.append(info["port-number"])
        actor_keys.add(info["key"])
        priorities.add(info["partner-system-priority"])
    if (len(set(remote_ports)) != len(remote_ports) or len(set(local_ports)) != len(local_ports)
            or len(actor_keys) > 1 or len(priorities) > 1):
        for row in rows:
            row["identity-confirmed"] = row["selected"] = False
    return rows


def status(service, failure=""):
    bond = service["attachment"]
    result = {"lag-ready": False, "active-links": 0, "distributing": "", "attachment-up": False,
              "lag-state": "Missing member ownership or changed LACP settings"}
    try:
        _, attached = _owned(service)
        if (attached != set(members(service)) or _read_options(service) != _options(service)
                or pw._text(bond, "brport/hairpin_mode") != "0"):
            return result, []
        aggregate = _number(bond, "bonding/ad_aggregator")
        partner = pw._text(bond, "bonding/ad_partner_mac").lower()
        partner_key = _number(bond, "bonding/ad_partner_key")
        rows = negotiated_members(service, members(service), aggregate, partner, partner_key)
        selected = [r for r in rows if r["selected"]]
        count = len(selected)
        result.update({"partner-system": partner, "partner-key": partner_key,
                       "aggregator": aggregate, "active-links": count, "transmit-hash-policy": "layer2+3",
                       "distributing": ",".join(r["interface"] for r in selected),
                       "active-capacity-mbps": sum(r["speed"] for r in selected)})
        if partner != pw._mac(service["lacp-partner"]):
            reason = "LACP partner absent or mismatched"
        elif any(r.get("identity-confirmed") is False for r in rows):
            reason = "Unconfirmed or duplicate LACP port identity"
        elif not aggregate or count < service.get("min-links", 2):
            reason = "Insufficient negotiated LACP members"
        elif (len({r["speed"] for r in selected}) != 1 or any(r["distributing"] and not r["selected"] for r in rows)):
            reason = "Inconsistent distributing members"
        else:
            reason = failure
        result.update({"lag-ready": not reason, "attachment-up": not reason,
                       "lag-state": reason or ("All links active" if count == len(rows) else "Degraded")})
        return result, rows
    except (OSError, ValueError, subprocess.SubprocessError):
        return result, []
