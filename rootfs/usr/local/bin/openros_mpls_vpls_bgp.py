# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Opt-in RFC 4761 VPLS configuration, import policy and Linux forwarding.

Keep BGP and the data plane separate. The only peer-derived values used in
the kernel are checked labels and an allowlisted numeric next hop. Uplinks,
bridges, VLAN assignment and local labels are strictly local choices.
"""
from __future__ import annotations

import asyncio
from collections import Counter
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
import time

import openros_mpls_pw as pw
import openros_mpls_vpls as ldp
import openros_mpls_vpls_lag as lag
import openros_mpls_vpls_bundle as bundle
import openros_mpls_vpls_mh as mh
import openros_mpls_vpls_wire as wire
import openros_network as net
import openros_provider as provider
import openros_storage as storage

SERVICE = "interface/vpls/bgp-vpls"
PEER, ROUTE = SERVICE + "/peer", SERVICE + "/route"
SCHEMAS = {
    SERVICE: (provider.EDIT, "*name *route-distinguisher *#site-id *import-route-targets *export-route-targets "
              "*bridge *#label-base #block-offset #block-size #local-pref #bridge-cost #bridge-pvid "
              "attachment multihoming-peer #ce-id #df-hold-time ?allow-isolated-df !df-state !designated-forwarder "
              "!?df-active !?attachment-up !hold-remaining ?df-drain !df-partners !df-established !df-candidates "
              "#pw-l2mtu ?disabled comment !vrf !pw-type !pw-control-word !bridge-horizon !state "
              "!advertised !discovered !forwarding " + lag.FIELDS + bundle.FIELDS),
    lag.PATH: lag.SCHEMA,
    PEER: (provider.EDIT, "*name *interface *local-address *remote-address *router-id *#as #remote-as services !session-type "
           "?passive #hold-time next-hop-prefix peer-mac ?disabled comment !state !remote-id "
           "!prefix-count !advertised !negotiated-hold !uptime !?rib-complete !?end-sent "
           "!?route-refresh !refresh-requests !session-generation !refused-routes"),
    ROUTE: ("", "!bgp-vpls !peer !route-distinguisher !site-id !next-hop !route-targets !local-pref !as-path "
            "!route-type !pe-id !preference !attachment-down !flush !selected !origin "
            "!block-offset !block-size !label-base !pw-l2mtu !interface !name !local-label !remote-label "
            "!transport-labels !transport-mode !transport-next-hop !transport-neighbor-state !running !state"),
}
HINTS = {
    SERVICE: "RFC 4761 on an existing bridge. Use distinct site IDs, matching route targets and a free "
             "local label block covering all remote IDs. Only raw Ethernet without a control word. "
             "For single active set attachment and a comma-separated multihoming-peer list. Use df-drain "
             "to relinquish forwarding while keeping sessions up. Use the same "
             "site ID and RD on redundant PEs or distinct site IDs and RDs with a common ce-id. "
             "Loss of the partner session suspends forwarding. Only one member may be configured "
             "to continue independently with allow-isolated-df. For one PE with multiple active "
             "links, use lacp-all-active with an empty managed 802.3ad attachment, slaves, slave-macs "
             "and the remote lacp-partner system MAC. For 2–8 independent PEs choose bundle-mode access "
             "on each and aggregator at the far end. Match bundle-peers, bundle-sites and bundle-rds in order.",
    lag.PATH: lag.HINT,
    PEER: "Dedicated IPv4 VPLS session. Set passive on one end only. Remote AS defaults to local AS. "
          "A different remote AS requires an on-link peer and a comma-separated services allowlist for "
          "both import and export. Internal peers default to all local services. Only internal peers "
          "may specify a next-hop-prefix for trusted reflected endpoints.",
    ROUTE: "Imported VPLS routes matching the configured route targets. Forwarding requires reciprocal "
           "label blocks, a resolved neighbor and a direct link or labeled transport route.",
}
DEFAULTS = {
    SERVICE: {"disabled": True, "local-pref": 100, "block-offset": 1, "block-size": 64,
              "pw-l2mtu": 1500, "bridge-pvid": 0},
    PEER: {"disabled": True, "passive": False, "hold-time": 90},
}
RUN = Path("/run/openros-bgp-vpls-state.json")
MAX_PORTS = 32


def _enabled(rows):
    return [r for r in rows if not r["disabled"]]


def _block(row):
    return range(row["label-base"], row["label-base"] + row["block-size"])


def _validate(data):
    if len(data[SERVICE]) > 16 or len(data[PEER]) > 8:
        raise ValueError("Use at most 16 VPLS services and 8 BGP peers")
    for key, path in (("interface", PEER), ("bridge", SERVICE)):
        for row in data[path]:
            name = net.name(row[key])
            if name.lower() in ("any", "default", "all", "lo") or name.startswith(("orbv", "orbp")):
                raise ValueError("Select an explicit VPLS transport or bridge")
            if len(row.get("comment", "")) > 255:
                raise ValueError("Comment too long")
    labels, rds, rt, bridges, domains = set(), set(), set(), {}, set()
    for row in data[SERVICE]:
        rd = wire.target(row["route-distinguisher"])
        imports = set(wire.targets(row["import-route-targets"]))
        exports = set(wire.targets(row["export-route-targets"]))
        offset = net.number(row["block-offset"], 0, 65535)
        size = net.number(row["block-size"], 1, 4096)
        base = net.number(row["label-base"], 16, 1048574)
        net.number(row["site-id"], 1, 65535)
        net.number(row["local-pref"], 0, 4294967295)
        net.number(row["pw-l2mtu"], 1500, 9000)
        pvid = net.number(row["bridge-pvid"], 0, 4094)
        if "bridge-cost" in row:
            net.number(row["bridge-cost"], 1, 65535)
        if base + size > 1048575 or offset + size > 65536:
            raise ValueError("Label block exceeds the MPLS label or site ID range")
        if row["disabled"]:
            continue
        if rd in rds or rt.intersection(imports | exports) or labels.intersection(_block(row)):
            raise ValueError("Use distinct local route distinguishers, targets and label blocks per VPLS")
        domain = row["bridge"], pvid
        if domain in domains or bridges.setdefault(row["bridge"], bool(pvid)) != bool(pvid):
            raise ValueError("Use a distinct bridge or VLAN with consistent filtering per VPLS")
        labels.update(_block(row))
        rds.add(rd)
        rt.update(imports | exports)
        domains.add(domain)
    neighbors, listeners, identities = set(), set(), set()
    configured = {s["name"] for s in data[SERVICE]}
    for row in data[PEER]:
        local, remote = (wire.address(row[k]) for k in ("local-address", "remote-address"))
        router = wire.address(row["router-id"])
        asn = net.number(row["as"], 1, 4294967294)
        remote_as = net.number(row.get("remote-as", asn), 1, 4294967294)
        if {asn, remote_as}.intersection((wire.AS_TRANS, 65535)) or local == remote or remote == router:
            raise ValueError("Supply distinct peer endpoints, a valid local router ID and a nonreserved AS")
        if wire.external(row) and (not row.get("services") or row.get("next-hop-prefix")):
            raise ValueError("Direct eBGP VPLS requires an explicit services list and no next-hop-prefix")
        if row.get("services"):
            names = row["services"].split(",")
            if len(names) != len(set(names)) or not set(names) <= configured:
                raise ValueError("List distinct configured VPLS service names separated by commas")
        net.number(row["hold-time"], 15, 180)
        if row.get("next-hop-prefix"):
            prefix = ipaddress.IPv4Network(row["next-hop-prefix"])
            if prefix.prefixlen < 24 or str(prefix) != row["next-hop-prefix"]:
                raise ValueError("Use canonical /24 to /32 for explicitly trusted PE next hops")
            wire.address(prefix.network_address)
        if row.get("peer-mac"):
            pw._mac(row["peer-mac"])
        if row["disabled"]:
            continue
        identities.add((router, asn))
        if (row["interface"] in bridges or len(identities) > 1 or remote in neighbors
                or row["passive"] and local in listeners):
            raise ValueError("Use one local AS/router ID, distinct peers and one listener per local address outside VPLS bridges")
        neighbors.add(remote)
        if row["passive"]:
            listeners.add(local)
    if neighbors & {wire.address(p["local-address"]) for p in _enabled(data[PEER])}:
        raise ValueError("A local VPLS address cannot also be a peer")
    mh.validate(data[SERVICE], data[PEER])


DB = provider.Database("bgp-vpls", SCHEMAS, DEFAULTS, set(), _validate)
validate_settings = DB.validate_settings


def reserved_labels(data=None):
    return {n for row in _enabled((data or DB.load())[SERVICE]) for n in _block(row)}


def _ports():
    # Only private markers with a matching local name and ID are candidates
    # for cleanup. pw.withdraw additionally verifies ifindexes and filters.
    ports = {}
    for marker in Path("/run").glob("openros-bgp-pw-*"):
        ident = marker.name.removeprefix("openros-bgp-pw-")
        if not re.fullmatch("[A-F0-9]{8}", ident) or marker.is_symlink() or marker.stat().st_uid != 0:
            continue
        row = json.loads(storage._read(marker, 4096))["binding"]
        if (row.get("_bgp") is not True or row.get("_dynamic") is not True or row[".id"] != "*" + ident
                or row["name"] != "orbv" + ident.lower() or not 33000 <= row["_pref"] < 33000 + MAX_PORTS):
            raise ValueError("VPLS port marker ownership mismatch")
        net.name(row["bridge"])
        net.name(row["interface"])
        ports[row[".id"]] = row
    return ports


def check_detach(devices):
    if not DB.path.exists():
        return
    data = DB.load()
    used = {r["bridge"] for r in data[SERVICE]} | {r["interface"] for r in data[PEER]}
    used.update(r["attachment"] for r in data[SERVICE] if r.get("attachment"))
    used.update(n for r in _enabled(data[SERVICE]) for n in lag.members(r))
    used.update(bundle.name(r) for r in _enabled(data[SERVICE]) if r.get("bundle-mode")==bundle.BOND)
    for row in _ports().values():
        used.update((row["name"], pw._peer(row)))
    if used.intersection(devices):
        raise ValueError("Remove dependent BGP VPLS records first")


def check_bridge_policy(bridge, vlan_filtering):
    if DB.path.exists():
        pw.check_bridge_policy({pw.PATH: DB.load()[SERVICE]}, bridge, vlan_filtering)


def check_ldp(rows, data=None):
    data = data or DB.load()
    uplinks = {p["interface"] for p in _enabled(data[PEER])}
    domains = {(s["bridge"], s["bridge-pvid"]) for s in _enabled(data[SERVICE])}
    protected = {s["bridge"] for s in _enabled(data[SERVICE]) if s.get("attachment") or s.get("bundle-mode")}
    for r in _enabled(rows):
        if (r.get("interface") in uplinks or r.get("bridge") in protected
                or (r.get("bridge"), r.get("bridge-pvid", 0)) in domains):
            raise ValueError("Separate BGP VPLS transports and service domains from other pseudowires")


def check_static(static, data=None):
    data = data or DB.load()
    check_ldp(static[pw.PATH], data)
    labels = reserved_labels(data)
    if labels:
        limit = static["mpls/settings"][0].get("platform-labels", 0)
        if max(labels) >= limit:
            raise ValueError("Allocate MPLS platform labels for the entire BGP VPLS label block")
        if (any(r["label"] in labels for r in static["mpls/local-mapping"])
                or any(r["local-label"] in labels for r in static[pw.PATH])):
            raise ValueError("BGP VPLS label block overlaps static MPLS configuration")


def check_frr(connections, data=None):
    if data is None and not DB.path.exists():
        return
    peers = {p["remote-address"] for p in _enabled((data or DB.load())[PEER])}
    if any(c["remote-address"] in peers for c in _enabled(connections)):
        raise ValueError("Use a separate neighbor for the dedicated BGP VPLS session")


def _backend(data, runtime=False):
    import openros_mpls as mpls
    import openros_rsvp as rsvp
    import openros_routing as routing
    services, peers = _enabled(data[SERVICE]), _enabled(data[PEER])
    if not services and not peers:
        return set()
    cfg = net.load()
    check_static(mpls.DB.load(), data)
    _, before, after, managed = routing._startup()
    check_frr(managed[routing.BGP], data)
    dynamic = managed[ldp.PATH]
    check_ldp(dynamic, data)
    for service in services:
        bridge = service["bridge"]
        if (cfg["links"].get(bridge, {}).get("kind") != "bridge" or
                pw._text(bridge, "bridge/vlan_filtering") != ("1" if service["bridge-pvid"] else "0")):
            raise ValueError("Create a matching managed bridge and access VLAN first")
    def check_transport(peer):
        dev = peer["interface"]
        if re.search(r"(?im)^\s*neighbor\s+" + re.escape(peer["remote-address"]) + r"\s+", before + after):
            raise ValueError("Another FRR configuration already uses that BGP neighbor")
        if (pw._text(dev, "type") != "1" or (pw.SYS / dev / "bridge").exists()
                or (pw.SYS / dev / "master").is_symlink() or dev in cfg["ports"]
                or any((pw.SYS / dev).glob("upper_*")) or cfg["dhcp"].get(dev)):
            raise ValueError("Select an independent, statically numbered Ethernet or VLAN transport")
        addresses = json.loads(net.command("ip", "-4", "-j", "address", "show", "dev", dev))
        sources = [a for e in addresses for a in e.get("addr_info", []) if a["local"] == peer["local-address"]]
        if not sources:
            raise ValueError("The BGP source address must belong to the specified transport")
        if runtime and pw._text(dev, "carrier") != "1":
            raise ValueError("Transport has lost carrier")
        if wire.external(peer):
            remote = wire.address(peer["remote-address"])
            networks = [ipaddress.IPv4Network((a["local"], a["prefixlen"]), strict=False) for a in sources]
            if not any(remote in n and (n.prefixlen >= 31 or remote not in (n.network_address, n.broadcast_address))
                       for n in networks):
                raise ValueError("The eBGP VPLS neighbor must share the local transport subnet")
            route = json.loads(net.command("ip", "-j", "-4", "route", "get", str(remote),
                                           "from", peer["local-address"]))
            if (len(route) != 1 or route[0].get("dev") != dev or route[0].get("gateway")
                    or route[0].get("type", "unicast") != "unicast"
                    or route[0].get("table", "main") not in ("main", 254)):
                raise ValueError("The eBGP peer requires a directly connected main-table route")

    unavailable = set()
    for peer in peers:
        try:
            check_transport(peer)
        except (ValueError, OSError, subprocess.SubprocessError):
            if not runtime:
                raise
            unavailable.add(peer[".id"])
    labels = reserved_labels(data)
    if labels:
        if max(labels) >= mpls._sys(mpls.SYS / "platform_labels"):
            raise ValueError("Insufficient active MPLS label space")
        if (any(key[2] in labels for key, _ in mpls._routes(mpls.AF_MPLS))
                or any(r.get("local-label") in labels for r in _enabled(rsvp.DB.load()[rsvp.TUNNEL]))
                or any((ldp._existing(r) or {}).get("local-label") in labels for r in dynamic)):
            raise ValueError("Overlapping active labels in the requested BGP VPLS block")
    return unavailable


def _apply(data, old):
    prior = {s[".id"]: s for s in _enabled(old[SERVICE])}
    current = {s[".id"]: s for s in _enabled(data[SERVICE])}
    for key in prior.keys() & current.keys():
        if ((prior[key].get("lacp-all-active") or current[key].get("lacp-all-active")
                or prior[key].get("bundle-mode") or current[key].get("bundle-mode"))
                and prior[key] != current[key]):
            raise ValueError("Disable the VPLS service before changing a managed LACP attachment")
    changed = {r[".id"] for path in (PEER, SERVICE) for r in data[path] if not r["disabled"] and r not in old[path]}
    # A drain only removes traffic. It must remain possible after loss of
    # the local attachment or partner transport, when activation would fail.
    if old[PEER] == data[PEER]:
        for key in prior.keys() & current.keys():
            if current[key] == {**prior[key], "df-drain": True}:
                changed.discard(key)
    if changed:
        _backend(data)
        for s in _enabled(data[SERVICE]):
            if s.get("attachment") and s[".id"] in changed and not mh.provisioned(s, net.load()):
                raise ValueError("Put only the selected attachment on the managed VPLS bridge")
    keep_services = {s[".id"] for s in _enabled(data[SERVICE]) if s in old[SERVICE]}
    keep_peers = {p[".id"] for p in _enabled(data[PEER]) if p in old[PEER]}
    if data[PEER] != old[PEER]:
        keep_services.difference_update(s[".id"] for s in data[SERVICE] if s.get("attachment"))
    for row in _ports().values():
        if row["_service"] not in keep_services or row["_peer"] not in keep_peers:
            pw.withdraw(row)
    bundle.cleanup()
    if (_enabled(data[PEER]) or _enabled(old[PEER])
            or any(s.get("lacp-all-active") for s in current.values())):
        provider.worker(__file__, "bgp-vpls")
    # One provider edit changes at most one row. Failed acquisitions undo
    # themselves. Database.change also invokes the inverse on storage errors.
    for key in prior.keys() - current.keys():
        if prior[key].get("lacp-all-active"):
            lag.release(prior[key])
    for key in current.keys() - prior.keys():
        if current[key].get("lacp-all-active"):
            lag.acquire(current[key])


def change(path, verb, attrs):
    with provider.locked("network"):
        return DB.change(path, verb, attrs, apply=_apply)


def boot():
    if not DB.path.exists():
        return
    with provider.locked("network"):
        data = DB.load()
        managed = [s for s in _enabled(data[SERVICE]) if s.get("lacp-all-active")]
        for service in managed:
            try:
                lag.acquire(service)
            except (OSError, ValueError, subprocess.SubprocessError):
                # No matching marker means no advertisement or data path.
                # Allow independent services to continue with intact bonds.
                continue
        if _enabled(data[PEER]) or managed:
            provider.worker(__file__, "bgp-vpls")


def _identity(*parts):
    return hashlib.sha256(repr(parts).encode()).hexdigest()[:8].upper()


def _resolve(data, snapshots, elections, roles):
    """Return policy-visible routes with groups of ranked alternative paths."""
    services = _enabled(data[SERVICE])
    local = {p[k] for p in _enabled(data[PEER]) for k in ("local-address", "router-id")}
    imports = [(s, set(wire.targets(s["import-route-targets"]))) for s in services]
    rows, candidates = [], []
    for peer in _enabled(data[PEER]):
        rib, sent, status = snapshots.get(peer[".id"], ({}, set(), {}))
        trusted = ipaddress.IPv4Network(peer.get("next-hop-prefix") or peer["remote-address"] + "/32")
        for (rd, site, offset), info in rib.items():
            matches = [s for s, targets in imports if targets & info["targets"]]
            if len(matches) != 1 or not wire.permitted(peer, matches[0]):
                continue
            service = matches[0]
            address, size, base = info["next-hop"], info["size"], info["base"]
            pe_id = mh.identity(info, status.get("remote-id", ""))
            token = _identity(peer[".id"], service[".id"], rd, site, offset)
            item = {".id": "*B" + token, "bgp-vpls": service["name"], "peer": peer["name"],
                    "route-distinguisher": wire.display(rd), "site-id": site, "next-hop": address,
                    "route-targets": ",".join(wire.display(v, True) for v in sorted(info["targets"])),
                    "local-pref": service["local-pref"] if wire.external(peer) else info["local-pref"],
                    "pe-id": pe_id, "attachment-down": info["down"], "flush": info["flush"],
                    "origin": info["origin"], "route-type": "ve" if size else "ce",
                    "preference": mh.preference(info), "selected": False,
                    "as-path": str(peer["remote-as"]) if wire.external(peer) else "",
                    "block-offset": offset, "block-size": size,
                    "label-base": base, "pw-l2mtu": info["mtu"], "interface": peer["interface"],
                    "running": False}
            rows.append(item)
            try:
                hop = wire.address(address)
            except ValueError:
                item["state"] = "Invalid BGP next hop"
                continue
            if (hop not in trusted or address in local or info["originator"] == wire.address(peer["router-id"]).packed
                    or info["originator"] and len(info["originator"]) != 4):
                item["state"] = "Unexpected next hop or reflected local path"
            elif not pe_id or pe_id in local:
                item["state"] = "Invalid or reflected PE identity"
            elif info["mtu"] != service["pw-l2mtu"]:
                item["state"] = "Service MTU mismatch"
            elif service.get("bundle-mode") and not bundle.permitted(service,peer,item,info,status):
                item["state"] = "Unrecognized bundle route"
            elif peer["name"] in mh.partners(service):
                item["state"] = "Local redundancy partner"
            elif rd == wire.target(service["route-distinguisher"]) or site == service["site-id"]:
                item["state"] = "Duplicate local site ID or route distinguisher"
            elif not size:
                item.update(state="CE membership", admitted=True)
            elif info["down"]:
                item["state"] = "Remote service down"
            elif not offset <= service["site-id"] < offset + size:
                item["state"] = "Remote block excludes local site"
            elif not 0 <= site - service["block-offset"] < service["block-size"]:
                item["state"] = "Expand local block to include remote site"
            elif wire.nlri(service) not in sent:
                item["state"] = "Local service not advertised"
            else:
                item.update({"admitted": True, "local-label": service["label-base"] + site - service["block-offset"],
                             "remote-label": base + service["site-id"] - offset})
                candidates.append((item, service, peer))
    grouped = elections.remote(rows, candidates, roles)
    # One exact label block per authorized transport and a distinct PE
    # identity for each leg. A duplicate router ID must never be counted twice.
    ids = Counter((r["bgp-vpls"],r["pe-id"]) for r,s,_ in candidates if s.get("bundle-mode"))
    result = []
    for group in grouped:
        if any(s.get("bundle-mode") and ids[r["bgp-vpls"],r["pe-id"]]!=1 for r,s,_ in group):
            for r,_,_ in group:
                r["state"] = "Duplicate bundle PE identity"
        else:
            result.append(group)
    return rows,result


def _choose(groups, generation, hosts):
    candidates = []
    bindings = {}
    probes = 0
    for alternatives in groups:
        for item, service, peer in alternatives:
            if len(candidates) >= MAX_PORTS:
                item["state"] = "Dynamic port limit reached"
                continue
            try:
                if probes >= 2 * MAX_PORTS:
                    raise ldp.Unavailable("Transport resolution limit reached")
                probes += 1
                bindings[item[".id"]] = _binding(item, service, peer, generation, hosts)
            except ldp.Unavailable as exc:
                item["state"] = str(exc)
                continue
            except (OSError, ValueError, subprocess.SubprocessError):
                item["state"] = "Transport unavailable"
                continue
            candidates.append((item, service, peer))
            break
    counts = Counter(key for r, _, _ in candidates for key in _keys(r))
    chosen = []
    for r, service, peer in candidates:
        if any(counts[key] != 1 for key in _keys(r)):
            r["state"] = "Conflicting site, endpoint or label"
        else:
            r.update(selected=True, state="Selected")
            chosen.append((r, bindings[r[".id"]]))
    return chosen


def _keys(row):
    return (row[".id"], row["local-label"], (row["bgp-vpls"], row["next-hop"]),
            (row["next-hop"], row["remote-label"]))


def _sharing(ports, dev):
    # Reuse a clsact only while all its ingress filters remain identified
    # as ours. Do not add to an unrelated or externally edited policy.
    members = [p for p in ports.values() if p["interface"] == dev]
    if not members:
        return False
    observed = pw._filters(dev, "ingress")
    owned = {str(p["_pref"]) for p in members}
    if (not observed or any(str(r.get("pref")) not in owned or r.get("kind") != "flower" for r in observed)
            or pw._filters(dev, "egress") or any(not pw._installed(p) for p in members)):
        raise ldp.Unavailable("Shared transport has unrecognized classifiers")
    return True


def _binding(item, service, peer, generation, hosts):
    addr = item["next-hop"]
    token = item[".id"][2:]
    row = {".id": "*" + token, "name": "orbv" + token.lower(), "interface": peer["interface"],
           "bridge": service["bridge"], "bridge-pvid": service["bridge-pvid"], "bridge-horizon": 1,
           "local-label": item["local-label"], "remote-label": item["remote-label"],
           "mtu": service["pw-l2mtu"], "remote-peer": addr, "_dynamic": True, "_bgp": True,
           "_controller": generation, "_service": service[".id"], "_peer": peer[".id"]}
    if "bridge-cost" in service:
        row["bridge-cost"] = service["bridge-cost"]
    if peer.get("peer-mac"):
        row["peer-mac"] = pw._mac(peer["peer-mac"])
    # No LDP adjacency inference. A routed PE requires an installed /32
    # transport LSP. Direct PEs may send one bottom-of-stack service label.
    row["peer-mac"], row["_labels"] = ldp._transport(row, addr, addr, set(), hosts, item)
    if wire.external(peer) and (row["_labels"] or addr != peer["remote-address"]):
        raise ldp.Unavailable("eBGP VPLS requires a directly attached PE")
    if service.get("bundle-mode"):
        if row["_labels"]:
            raise ldp.Unavailable("Require a direct Ethernet link for each bundle member")
        bundle.bind(row,service)
    item["transport-labels"] = "/".join(map(str, row["_labels"]))
    return row


def _withdraw(ports, keep=()):
    failed = False
    for key in list(ports):
        if key in keep:
            continue
        try:
            pw.withdraw(ports[key])
            del ports[key]
        except (OSError, ValueError, subprocess.SubprocessError):
            failed = True
    if failed:
        raise ValueError("VPLS withdrawal incomplete, inspect port ownership")


def _forward(groups, ports, generation, changed):
    import openros_mpls as mpls
    # Immediately quiesce any lost site, former DF or withdrawn alternative.
    _withdraw(ports, {"*" + r[".id"][2:] for group in groups for r, _, _ in group})
    if not groups:
        return
    hosts = {r["next-hop"] + "/32": [] for group in groups for r, _, _ in group}
    for (_, table, prefix), route in mpls._routes(socket.AF_INET):
        if table == 254 and prefix in hosts:
            hosts[prefix].append(route)
    chosen = _choose(groups, generation, hosts)
    # A failover always removes the previous veth (and its learned FDB
    # entries) before a second attachment may receive a frame.
    _withdraw(ports, {desired[".id"] for _, desired in chosen})
    created = 0
    for item, desired in chosen:
        key = "*" + item[".id"][2:]
        current = ports.get(key)
        try:
            if current:
                desired["_pref"] = current["_pref"]
                if desired != current or not ldp._valid(current):
                    pw.withdraw(current)
                    del ports[key]
                    current = None
            if not current:
                if changed.is_set() or created >= 4:
                    item["state"] = "Pending current snapshot"
                    continue
                occupied = {p["_pref"] for p in ports.values()}
                desired["_pref"] = next(n for n in range(33000, 33000 + MAX_PORTS) if n not in occupied)
                shared = _sharing(ports, desired["interface"])
                pw._create(desired, shared=shared)
                created += 1
                ports[key] = desired
                if not ldp._valid(desired):
                    raise ldp.Unavailable("Unconfirmed Linux forwarding")
            item.update(name=desired["name"], running=True, state="Forwarding installed")
            continue
        except ldp.Unavailable as exc:
            item["state"] = str(exc)
        except (ValueError, OSError, subprocess.SubprocessError):
            item["state"] = "Transport or Linux forwarding unavailable"
        if key in ports:
            pw.withdraw(ports.pop(key))


def _stamp(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def _sync(data, snapshots, generation, changed, elections):
    start = time.monotonic()
    with provider.locked("network"):
        if data != DB.load():
            return None
        ports = _ports()
        services, routes, roles, members = [], [], {}, []
        unavailable = set()
        error = ""
        try:
            unavailable = _backend(data, runtime=True)
            for key in unavailable:
                snapshots[key] = {}, set(), {"state": "Transport unavailable"}
            services, roles = elections.local(_enabled(data[SERVICE]), _enabled(data[PEER]), snapshots, ports)
            routes, groups = _resolve(data, snapshots, elections, roles)
            _forward(groups, ports, generation, changed)
            members = bundle.reconcile(_enabled(data[SERVICE]),ports,routes,roles)
            services = elections.after_forwarding(services, roles, groups)
        except (OSError, ValueError, subprocess.SubprocessError):
            services, roles = [], {}
            elections.clear()
            error = "Unavailable bridge, label space, transport or port ownership"
            try:
                _withdraw(ports)
            except ValueError:
                error = "Withdrawal incomplete, inspect port ownership"
            for item in routes:
                item.update(state=error, running=False)
        state = {"stamp": start, "config": _stamp(data), "error": error, "routes": routes, "roles": roles,
                 "bundle-members":members,
                 "peers": {key: {k: v for k, v in status.items() if not k.startswith("_")}
                           for key, (_, _, status) in snapshots.items()},
                 "exported": {s[".id"]: sum(wire.nlri(s) in sent for _, sent, _ in snapshots.values())
                              for s in services}}
        storage._write(RUN, json.dumps(state).encode())
        return services, unavailable


def _clear():
    with provider.locked("network"):
        _withdraw(_ports())
        bundle.cleanup()
        RUN.unlink(missing_ok=True)


async def _serve(guard, generation):
    changed, stop = asyncio.Event(), asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    sessions = {}
    elections = mh.Elections()
    try:
        while not stop.is_set() and guard.poll() is None:
            guard.stdin.write(b".")
            changed.clear()
            try:
                data = DB.load()
                active = {p[".id"]: p for p in _enabled(data[PEER])}
                for key in list(sessions):
                    if active.get(key) != sessions[key].peer or sessions[key].task.done():
                        await sessions.pop(key).stop()
                if active.keys() - sessions.keys():
                    # Never open even a control socket before the restored
                    # source, interface and FRR neighbor policy are admissible.
                    try:
                        unavailable = await asyncio.to_thread(_backend, data, True)
                        active = {key: p for key, p in active.items() if key not in unavailable}
                    except (ValueError, OSError, subprocess.SubprocessError):
                        active = {}
                for key, cfg in active.items():
                    if key not in sessions:
                        from openros_mpls_vpls_session import Session
                        sessions[key] = Session(cfg, changed)
                snapshots = {key: s.snapshot() for key, s in sessions.items()}
                result = await asyncio.to_thread(_sync, data, snapshots, generation, changed, elections)
                if result is not None:
                    services, unavailable = result
                    for key in unavailable.intersection(sessions):
                        await sessions.pop(key).stop()
                    # A new UPDATE or transport loss during kernel reconciliation
                    # invalidates this election. Recompute before advertising a DF.
                    if changed.is_set():
                        await asyncio.sleep(0.15)
                        continue
                    for key, session in sessions.items():
                        status = snapshots.get(key, ({}, set(), {}))[2]
                        if (status.get("state") == "Established" and status.get("session-generation") == session.epoch
                                and session.established):
                            session.publish(services)
            except Exception:
                elections.clear()
                await asyncio.gather(*(s.stop() for s in sessions.values()), return_exceptions=True)
                sessions.clear()
                await asyncio.to_thread(_clear)
            try:
                await asyncio.wait_for(changed.wait(), timeout=2)
                await asyncio.sleep(0.15)
            except asyncio.TimeoutError:
                pass
    finally:
        await asyncio.gather(*(s.stop() for s in sessions.values()), return_exceptions=True)
        guard.stdin.close()
        await asyncio.to_thread(_clear)


def _worker():
    generation = secrets.token_hex(16)
    guard = subprocess.Popen([sys.executable, "-B", str(Path(ldp.__file__).resolve()), "--guard", generation],
                             stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True, bufsize=0)
    asyncio.run(_serve(guard, generation))


def _current(data):
    try:
        state = json.loads(storage._read(RUN, 2 << 20))
        if state["config"] == _stamp(data) and 0 <= time.monotonic() - state["stamp"] < ldp.TIMEOUT:
            return state
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return {}


def read(path):
    data = DB.load()
    if path == lag.PATH:
        result = list(_current(data).get("bundle-members",[]))
        for service in _enabled(data[SERVICE]):
            if service.get("lacp-all-active"):
                _, rows = lag.status(service)
                for item in rows:
                    item[".id"] = "*L" + _identity(service[".id"], item["interface"])
                    result.append(item)
        return result
    state = _current(data)
    routes = state.get("routes", [])
    if path == ROUTE:
        return routes
    result = []
    for row in data[path]:
        item = {**row, "state": "disabled" if row["disabled"] else "Waiting for current state"}
        if path == PEER:
            item["session-type"] = "ebgp" if wire.external(row) else "ibgp"
            item.update(state.get("peers", {}).get(row[".id"], {}))
        else:
            learned = [r for r in routes if r["bgp-vpls"] == row["name"]]
            sent = state.get("exported", {}).get(row[".id"], 0)
            item.update({"vrf": "main", "pw-type": "ethernet", "pw-control-word": False,
                         "bridge-horizon": 1, "advertised": sent,
                         "discovered": sum(r["route-type"] == "ve" for r in learned),
                         "forwarding": sum(bool(r["running"]) for r in learned)})
            if not row["disabled"]:
                item.update(state.get("roles", {}).get(row[".id"], {}))
                if not _enabled(data[PEER]):
                    item["state"] = "No enabled peers"
                elif state:
                    item["state"] = (state["error"] or item.get("df-state") or item.get("bundle-state") or (item.get("lag-state") if item.get("lag-ready") is False else "")
                                     or ("Advertised" if sent else "Waiting for session"))
        result.append(item)
    return result


def dynamic_ports():
    if not DB.path.exists():
        return []
    data = DB.load()
    services = {s["name"]: s for s in data[SERVICE]}
    result = []
    for route in _current(data).get("routes", []):
        if not route["running"]:
            continue
        service = services[route["bgp-vpls"]]
        prefix = f"{route['route-distinguisher']}:{route['site-id']}:{route['block-offset']}"
        item = {k: route[k] for k in (".id", "name", "interface", "bgp-vpls", "local-label", "remote-label",
                                       "pw-l2mtu", "running")}
        item.update({"dynamic": True, "disabled": False, "bridge": service["bridge"], "bridge-horizon": 1,
                     "bridge-pvid": service["bridge-pvid"], "pw-type": "ethernet", "pw-control-word": False,
                     "bgp-vpls-prefix": prefix, "remote-peer": route["next-hop"], "mtu": service["pw-l2mtu"],
                     "status": route["state"], "remote-status": "BGP route imported"})
        for key in ("rx-bytes", "tx-bytes", "rx-packets", "tx-packets"):
            item[key] = int(pw._text(item["name"], "statistics/" + key.replace("-", "_")) or 0)
        result.append(item)
    return result


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("Expected --worker")
    _worker()
