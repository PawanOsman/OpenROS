# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""LDP-signaled Ethernet pseudowires, using FRR's bindings and Linux tc.

Scope: the 7.24.8 interface/vpls fields, PWid FEC (type 128), raw Ethernet,
no control word or status TLV. One numbered transport interface per wire.
FRR handles LDP on the wire. Only validated local FRR JSON supplies labels.
Linux tc supplies the data path independently of Zebra's native PW backend.

Protocol references:
https://www.rfc-editor.org/rfc/rfc4762
https://www.rfc-editor.org/rfc/rfc8077
https://docs.frrouting.org/en/stable-8.4/ldpd.html
https://github.com/FRRouting/frr/tree/stable/8.4/tests/topotests/ldp_vpls_topo1/r1
https://man7.org/linux/man-pages/man8/tc-mpls.8.html
"""
from __future__ import annotations

from collections import Counter
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import signal
import socket
import subprocess
import sys
import time

import openros_mpls_pw as pw
import openros_network as net
import openros_provider as provider
import openros_storage as storage

PATH = "interface/vpls/ldp"
SPEC = ("*name *bridge *interface *remote-peer *#vpls-id transport-address peer-mac #mtu #bridge-pvid "
        "#bridge-cost comment !running !local-label !remote-label !remote-status !remote-group !pw-l2mtu "
        "!pw-type !pw-control-word !bridge-horizon !frr-state !active-peer-mac !transport-labels "
        "!transport-mode !transport-next-hop !transport-neighbor-state "
        "!rx-bytes !tx-bytes !rx-packets !tx-packets")
HINT = ("IPv4 LDP Ethernet service. Stop FRR to edit. Use the peer LSR ID and matching numeric PW ID. "
        "Each service uses one numbered uplink or VLAN, minimum MTU 1518. Enable local LDP and allocate "
        "platform labels. Starts disabled. Separate signaling and Linux forwarding status. No control word.")
RUN = Path("/run/openros-vpls-status.json")
TIMEOUT = 15


def canonical(raw):
    names = {k.lstrip("*#") for k in SPEC.split() if not k.startswith("!")}
    if (not isinstance(raw.get(".id"), str) or not re.fullmatch(r"\*[A-F0-9]{1,8}", raw[".id"])
            or raw.keys() - names - {".id", "disabled"}
            or not {"name", "bridge", "interface", "remote-peer", "vpls-id", "disabled"} <= raw.keys()):
        raise ValueError("Invalid or incomplete LDP pseudowire")
    row = {"mtu": 1500, "bridge-pvid": 0, **raw}
    for k in ("name", "bridge", "interface"):
        value = row[k]
        if (not isinstance(value, str) or not re.fullmatch("[A-Za-z_][A-Za-z0-9_.-]{0,14}", value)
                or value.lower() in ("lo", "all", "default", "any")):
            raise ValueError("Use a specific Ethernet interface, bridge and Linux port name")
    if len({row["name"], row["bridge"], row["interface"], _peer(row)}) != 4:
        raise ValueError("The service port, bridge and underlay must be distinct")
    for k in ("remote-peer", "transport-address"):
        if k == "transport-address" and not row.get(k):
            row.pop(k, None)
            continue
        addr = ip.IPv4Address(str(row[k]))
        if (addr.is_reserved or addr.is_multicast or addr.is_loopback or addr.is_link_local
                or int(addr) < 1 << 24):
            raise ValueError("Specify a unicast IPv4 LSR and transport address")
        row[k] = str(addr)
    if row.get("peer-mac"):
        row["peer-mac"] = pw._mac(row["peer-mac"])
    else:
        row.pop("peer-mac", None)
    for field, low, high in (("vpls-id", 1, 4294967295), ("mtu", 1500, 9000),
                             ("bridge-pvid", 0, 4094), ("bridge-cost", 1, 65535)):
        if field in row:
            row[field] = net.number(row[field], low, high)
    row["disabled"] = net.yes(str(row["disabled"]).lower())
    if not isinstance(row.get("comment", ""), str) or len(row.get("comment", "")) > 255 or not row.get("comment", "").isprintable():
        raise ValueError("Invalid pseudowire comment")
    return row


def _peer(row):
    return pw._peer({**row, "_dynamic": True})


def _service(row):
    # One VPLS domain per bridge and access VLAN, independent of device names.
    raw = f"{row['bridge']}/{row['bridge-pvid']}".encode()
    return "ORV" + hashlib.sha256(raw).hexdigest()[:10]


def compile_service(plan, rows, instances, interfaces):
    if len(rows) > 32:
        raise ValueError("Use at most 32 dynamically signaled ports")
    instance = instances[0] if instances else None
    groups, modes, names, reserved = {}, {}, set(), set()
    for row in rows:
        plan.daemon[PATH, row[".id"]] = "ldpd"
        plan.unique(PATH, "peer and PW ID", (row["remote-peer"], row["vpls-id"]))
        plan.unique(PATH, "service and remote site", (_service(row), row["remote-peer"]))
        plan.unique(PATH, "dedicated uplink", row["interface"])
        ports = {row["name"], _peer(row)}
        if names & ports:
            raise ValueError("Service port name conflict")
        names.update(ports)
        reserved.update((row["bridge"], row["interface"]))
        if row["disabled"]:
            continue
        if not instance or instance["disabled"]:
            raise ValueError("Enable the IPv4 LDP instance before its VPLS services")
        if (row["remote-peer"] == instance["lsr-id"] or
                row.get("transport-address", row["remote-peer"]) == instance["transport-addresses"]):
            raise ValueError("A VPLS remote peer must not be the local LDP router")
        if modes.setdefault(row["bridge"], bool(row["bridge-pvid"])) != bool(row["bridge-pvid"]):
            raise ValueError("Pseudowires must agree on bridge VLAN filtering")
        groups.setdefault(_service(row), []).append(row)
    if names & (reserved | {r["interface"] for r in interfaces}):
        raise ValueError("A virtual service port cannot be an LDP discovery or transport interface")
    if {r["bridge"] for r in rows} & {r["interface"] for r in rows}:
        raise ValueError("Keep VPLS bridges separate from all transport links")
    for service, members in groups.items():
        if len({(r["mtu"], r["bridge"], r["bridge-pvid"]) for r in members}) != 1:
            raise ValueError("Use the same service MTU throughout the VPLS domain")
        base = (f"l2vpn {service} type vpls",)
        plan.add("ldpd", base, "vc type ethernet")
        plan.add("ldpd", base, f"mtu {members[0]['mtu']}")
        for row in members:
            ctx = (*base, "member pseudowire " + row["name"])
            # Establish negotiation policy before assigning a nonzero PW ID.
            plan.add("ldpd", ctx, "control-word exclude")
            plan.add("ldpd", ctx, "pw-status disable")
            plan.add("ldpd", ctx, "neighbor lsr-id " + row["remote-peer"])
            if row.get("transport-address"):
                plan.add("ldpd", ctx, "neighbor address " + row["transport-address"])
            plan.add("ldpd", ctx, f"pw-id {row['vpls-id']}")


def network_lock():
    return provider.locked("network")


def _configured():
    # Import only after routing initialization. Its managed block is atomic.
    import openros_routing as routing
    if not routing.CONFIG.exists():
        return []
    original = storage._read(routing.CONFIG)
    if PATH.encode() not in original:
        return []
    return routing._startup()[3][PATH]


def check_detach(devices):
    for row in _configured():
        if {row["name"], row["bridge"], row["interface"], _peer(row)}.intersection(devices):
            raise ValueError("Remove dependent LDP VPLS ports first")


def check_bridge_policy(bridge, vlan_filtering):
    pw.check_bridge_policy({pw.PATH: _configured()}, bridge, vlan_filtering)


def _check_ports(rows, tables):
    import openros_mpls_vpls_bgp as bgp
    bgp.check_ldp(rows)
    active = [r for r in rows if not r["disabled"]]
    if not active:
        return
    if not tables["mpls/settings"][0].get("platform-labels"):
        raise ValueError("Configure the MPLS platform label table for LDP VPLS")
    for row in active:
        for other in tables[pw.PATH]:
            if ({other["name"], other["interface"], pw._peer(other)}
                    & {row["name"], row["interface"], _peer(row)}):
                raise ValueError("Static and dynamic pseudowires cannot share ports or uplinks")
            if (not other["disabled"] and row["bridge"] == other["bridge"]
                    and (row["bridge-pvid"] == other.get("bridge-pvid", 0)
                         or bool(row["bridge-pvid"]) != bool(other.get("bridge-pvid")))):
                raise ValueError("Keep static pseudowires outside this dynamic split-horizon domain")


def check_static(tables):
    rows = _configured()
    _check_ports(rows, tables)
    labels = {r["label"] for r in tables["mpls/local-mapping"] if not r["disabled"]}
    for row in rows:
        live = _existing(row)
        if live and (live["local-label"] in labels or
                     live["local-label"] >= tables["mpls/settings"][0].get("platform-labels", 0)):
            raise ValueError("A negotiated VPLS service already uses this label space")


def _existing(row):
    marker = pw._marker({**row, "_dynamic": True})
    if not marker.exists():
        return None
    data = json.loads(storage._read(marker, 4096))
    saved = data.get("binding", {})
    if (not saved.get("_dynamic") or saved.get(".id") != row[".id"]
            or any(saved.get(k) != row[k] for k in ("name", "interface", "bridge"))):
        raise ValueError("Pseudowire runtime ownership mismatch")
    return saved


def _withdraw(row):
    live = _existing(row)
    if live:
        pw.withdraw(live)


def prepare_change(before, after):
    import openros_mpls as mpls
    active = [r for r in after if not r["disabled"]]
    if active:
        _check_ports(after, mpls.DB.load())
        if not any(os.access(p, os.X_OK) for p in ("/usr/lib/frr/ldpd", "/usr/libexec/frr/ldpd")):
            raise ValueError("This image lacks the FRR LDP daemon")
        if not shutil.which("tc", path="/usr/sbin:/sbin:/usr/bin:/bin"):
            raise ValueError("Linux traffic control is unavailable")
        cfg = net.load()
        for row in active:
            bridge, dev = row["bridge"], row["interface"]
            if (cfg["links"].get(bridge, {}).get("kind") != "bridge"
                    or pw._text(bridge, "bridge/vlan_filtering") != ("1" if row["bridge-pvid"] else "0")):
                raise ValueError("Configure a matching bridge and access VLAN policy first")
            if not (pw.SYS / dev).exists() or dev in cfg["ports"]:
                raise ValueError("Select an existing independent LDP transport interface")
            if int(pw._text(dev, "mtu") or 0) < row["mtu"] + 18:
                raise ValueError("Allow 18 bytes above the Ethernet service MTU on the transport")
            if not _existing(row) and any((pw.SYS / name).exists() or name in cfg["links"]
                                          for name in (row["name"], _peer(row))):
                raise ValueError("Service port name is already in use")
    # Called with FRR stopped and both writer locks held. Clean up any
    # previous labels synchronously before an identity can be reassigned.
    for row in before:
        _withdraw(row)
    if active:
        provider.worker(__file__, "vpls")


def boot():
    if any(not r["disabled"] for r in _configured()):
        provider.worker(__file__, "vpls")


class Unavailable(ValueError):
    """Only bounded, locally generated reasons may enter the public view."""


def _frr():
    import openros_routing as routing
    if not routing._running("ldpd"):
        raise Unavailable("LDP daemon stopped")

    def query(command):
        try:
            text = routing._run(["/usr/bin/vtysh", "-d", "ldpd", "-c", command], timeout=2)
            if not text.strip() or len(text) > 4 << 20:
                raise ValueError
            data = json.loads(text)
            if not isinstance(data, dict):
                raise ValueError
            return data
        except (ValueError, OSError):
            raise Unavailable("FRR LDP or L2VPN JSON unavailable") from None

    # The neighbor and VC must both agree with each PWid FEC. Never treat
    # an unrelated binding, or a label in a previous session, as usable.
    bindings = query("show l2vpn atom binding json")
    circuits = query("show l2vpn atom vc json")
    discovery = query("show mpls ldp discovery json").get("adjacencies", [])
    neighbors = query("show mpls ldp neighbor json").get("neighbors", [])
    if (not isinstance(discovery, list) or not isinstance(neighbors, list)
            or not all(isinstance(v, dict) for v in (*discovery, *neighbors, *bindings.values(), *circuits.values()))):
        raise Unavailable("Unsupported FRR LDP response format")
    nbors = {(n.get("neighborId"), n.get("transportAddress")) for n in neighbors
             if n.get("addressFamily") == "ipv4" and n.get("state") == "OPERATIONAL"}
    adjacent = {(r.get("neighborId"), r.get("interface")) for r in discovery
                if r.get("addressFamily") == "ipv4" and r.get("type") == "link"}
    return bindings, circuits, nbors, adjacent


def _snapshot(rows):
    import openros_mpls as mpls
    bindings, circuits, neighbors, adjacent = _frr()
    try:
        limit = mpls._sys(mpls.SYS / "platform_labels")
        occupied = {key[2] for key, _ in mpls._routes(mpls.AF_MPLS)}
        static = mpls.DB.load()
        occupied.update(r["label"] for r in static[mpls.LOCAL])
        occupied.update(r["local-label"] for r in static[pw.PATH])
        import openros_mpls_vpls_bgp as bgp
        occupied.update(bgp.reserved_labels())
        _check_ports(rows, static)
        hosts = {r.get("transport-address", r["remote-peer"]) + "/32": [] for r in rows}
        for (_, table, prefix), route in mpls._routes(socket.AF_INET):
            if table == 254 and prefix in hosts:
                hosts[prefix].append(route)
    except (ValueError, OSError):
        raise Unavailable("MPLS label space, static configuration or kernel routes unavailable") from None
    if limit <= 16:
        raise Unavailable("Allocate MPLS platform labels first")
    labels = Counter(v["localLabel"] for v in bindings.values() if type(v.get("localLabel")) is int)
    return bindings, circuits, neighbors, adjacent, limit, occupied, labels, hosts


def _transport(row, peer, address, adjacent, hosts, status=None):
    dev = row["interface"]
    if pw._text(dev, "carrier") != "1":
        raise Unavailable("Transport link down")
    route = json.loads(net.command("ip", "-j", "-4", "route", "get", address))
    if (len(route) != 1 or route[0].get("dev") != dev or route[0].get("type", "unicast") != "unicast"
            or route[0].get("table", "main") not in ("main", 254)):
        raise Unavailable("Peer is not reachable on the selected transport")
    gateway = route[0].get("gateway", "")
    stack = []
    if gateway:
        gateway = str(ip.IPv4Address(gateway))
    # On-link /32 LSPs have an output interface and MPLS encapsulation
    # without an IPv4 gateway. Never silently send just the service label
    # on a transport which explicitly requires an outer label stack.
    candidates = hosts[address + "/32"]
    if len(candidates) > 1:
        raise Unavailable("Multi-path transport is unsupported")
    if candidates:
        _, oif, via, labels, single = candidates[0]
        if not single or oif != dev or via != gateway:
            raise Unavailable("Transport next hop and installed host route disagree")
        stack = list(labels)
    if route[0].get("encap") and not stack:
        raise Unavailable("Transport encapsulation lacks a verified MPLS host route")
    if gateway and not stack and (peer, dev) not in adjacent:
        raise Unavailable("Missing MPLS transport label or direct adjacency")
    if len(stack) > 3 or any(not 16 <= n <= 1048575 for n in stack):
        raise Unavailable("Unsupported transport label stack")
    if int(pw._text(dev, "mtu") or 0) < row["mtu"] + 18 + 4 * len(stack):
        raise Unavailable("Insufficient transport MTU for the negotiated stack")
    nexthop = gateway or address
    if status is not None:
        status["transport-next-hop"] = nexthop
        status["transport-mode"] = ("routed LSP" if gateway else "on-link LSP") if stack else (
            "adjacent LDP peer" if gateway else "direct")
    neighbors = json.loads(net.command("ip", "-j", "-4", "neigh", "show", "to", nexthop, "dev", dev))
    candidates = [r for r in neighbors if r.get("dst") == nexthop and r.get("dev", dev) == dev]
    if len(candidates) != 1:
        raise Unavailable("Waiting for an unambiguous transport neighbor")
    state = candidates[0].get("state", [])
    if isinstance(state, str):
        state = [state]
    if status is not None:
        status["transport-neighbor-state"] = ",".join(state)
    if (not candidates[0].get("lladdr") or not state or
            set(state) - {"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT"}):
        raise Unavailable("Transport neighbor has no usable Ethernet binding")
    mac = pw._mac(candidates[0]["lladdr"])
    if row.get("peer-mac") and row["peer-mac"] != mac:
        raise Unavailable("Transport MAC differs from the configured pin")
    return mac, stack


def _desired(row, observed, status):
    bindings, circuits, neighbors, adjacent, limit, occupied, counts, hosts = observed
    peer, vcid = row["remote-peer"], row["vpls-id"]
    endpoint = row.get("transport-address", peer)
    if (peer, endpoint) not in neighbors:
        raise Unavailable("Waiting for an operational IPv4 LDP peer")
    status["remote-status"] = "LDP operational"
    circuit = circuits.get(row["name"], {})
    if (circuit.get("peerId") != peer or circuit.get("vcId") != vcid
            or circuit.get("VpnName", circuit.get("vpnName")) != _service(row)):
        raise Unavailable("FRR has no matching VPLS circuit")
    # FRR's native pseudowire status can remain down on Linux. It is
    # reported independently, never used as proof of tc forwarding.
    reported = str(circuit.get("status", "")).lower()
    status["frr-state"] = reported if reported in ("up", "down") else "unknown"
    found = [v for v in bindings.values() if v.get("destination") == peer and v.get("vcId") == vcid]
    if len(found) != 1:
        raise Unavailable("Waiting for one matching PWid binding")
    record = found[0]
    for side in ("local", "remote"):
        label = record.get(side + "Label")
        if type(label) is not int or not 16 <= label <= 1048575:
            raise Unavailable("Waiting for valid local and remote service labels")
        status[side + "-label"] = label
        if record.get(side + "VcType") != "Ethernet":
            raise Unavailable("Peer must negotiate raw Ethernet encapsulation")
        if record.get(side + "ControlWord") != 0:
            raise Unavailable("A control word is unsupported")
        if record.get(side + "IfMtu") != row["mtu"]:
            raise Unavailable("Service MTU mismatch or missing MTU information")
    local = status["local-label"]
    if local >= limit or counts[local] != 1 or local in occupied:
        raise Unavailable("Local label outside platform limits or already in use")
    status["remote-status"] = "labels negotiated"
    group = record.get("remoteGroupID")
    if type(group) is int and 0 <= group <= 4294967295:
        status["remote-group"] = group
    mac, stack = _transport(row, peer, endpoint, adjacent, hosts, status)
    status["active-peer-mac"] = mac
    status["transport-labels"] = "/".join(map(str, stack))
    return {**{k: v for k, v in row.items() if k != "comment"},
            "_dynamic": True, "local-label": local, "remote-label": status["remote-label"],
            "bridge-horizon": 1, "peer-mac": mac, "_labels": stack}


def _valid(live):
    if not pw._installed(live):
        return False
    marker = json.loads(storage._read(pw._marker(live), 4096))
    from openros_mpls_vpls_bundle import valid
    return (valid(live)
            and marker["mac"] == pw._text(live["interface"], "address").lower()
            and pw._text(live["name"], "carrier") == "1"
            and pw._text(live["interface"], "carrier") == "1")


def _install(row, desired):
    current = _existing(row)
    if current and (current != desired or not _valid(current)):
        _withdraw(row)
        current = None
    if not current:
        if any(q.get("kind") in ("ingress", "clsact") for q in json.loads(
                net.command("tc", "-j", "qdisc", "show", "dev", row["interface"]))):
            raise Unavailable("Transport already has an ingress policy")
        try:
            pw._create(desired)
        except (OSError, ValueError, subprocess.SubprocessError):
            raise Unavailable("Linux tc MPLS, Ethernet actions or bridge admission unavailable") from None
    if not _valid(desired):
        raise Unavailable("Linux forwarding path was not confirmed")


def _state(rows, generation):
    captured = time.monotonic()
    reason = ""
    try:
        observation = _snapshot(rows)
    except Unavailable as error:
        reason = str(error)
    except Exception:
        reason = "Cannot obtain a complete control plane snapshot"
    states = {}
    with network_lock():
        # Never apply a stale label to a service modified while vtysh ran.
        if rows != _configured():
            return
        for row in rows:
            if row["disabled"]:
                continue
            status = {"running": False, "remote-status": "unavailable"}
            states[row[".id"]] = status
            try:
                if reason:
                    raise Unavailable(reason)
                if time.monotonic() - captured > TIMEOUT:
                    raise Unavailable("Routing snapshot expired")
                desired = _desired(row, observation, status)
                desired["_controller"] = generation
                _install(row, desired)
                status.update(running=True, state="forwarding installed")
                continue
            except Unavailable as error:
                status["state"] = str(error)
            except Exception:
                status["state"] = "Transport or forwarding backend unavailable"
            # Missing peer, label withdrawal, a renumbered neighbor and any
            # unsupported daemon response must stop the old forwarding path.
            try:
                _withdraw(row)
            except Exception:
                status["state"] = "Withdrawal incomplete, inspect port ownership"
        storage._write(RUN, json.dumps({"stamp": captured, "states": states}).encode())


def _withdraw_all(rows):
    with network_lock():
        for row in rows:
            try:
                _withdraw(row)
            except Exception:
                pass  # Never delete objects whose identity cannot be confirmed.
        RUN.unlink(missing_ok=True)


def _guard(generation):
    # The sampler is the sole writer of the inherited pipe. EOF also occurs
    # on SIGKILL. A hung or crashed sampler cannot renew the forwarding lease.
    while select.select([0], [], [], TIMEOUT * 2)[0]:
        if not os.read(0, 4096):
            break
    os.close(0)
    with network_lock():
        for marker in (*Path("/run").glob("openros-vpls-*"), *Path("/run").glob("openros-bgp-pw-*")):
            match = re.fullmatch("openros-(?:vpls|bgp-pw)-([0-9A-F]{1,8})", marker.name)
            if not match:
                continue
            try:
                if marker.is_symlink() or marker.stat().st_uid != 0:
                    continue
                binding = json.loads(storage._read(marker, 4096)).get("binding", {})
                # A new sampler may already have reclaimed this port. Do
                # not detach its replacement, even if the PW ID is the same.
                if (binding.get("_controller") == generation and binding.get("_dynamic") is True
                        and binding.get(".id") == "*" + match[1]):
                    for key in ("name", "interface", "bridge"):
                        net.name(binding[key])
                    pw.withdraw(binding)
            except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
                continue
        from openros_mpls_vpls_bundle import cleanup
        cleanup(generation)


def _worker():
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    generation = secrets.token_hex(16)
    guard = subprocess.Popen([sys.executable, "-B", str(Path(__file__).resolve()), "--guard", generation],
                             stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True, bufsize=0)
    last = []
    try:
        while not stopping and guard.poll() is None:
            guard.stdin.write(b".")
            try:
                rows = _configured()
                if any(not r["disabled"] for r in rows):
                    last = rows
                    _state(rows, generation)
                elif last:
                    _withdraw_all(last)
                    last = []
            except Exception:
                _withdraw_all(last)
            time.sleep(2)
    finally:
        guard.stdin.close()
        _withdraw_all(last)


def read(rows):
    import openros_routing as routing
    with network_lock():
        daemon = routing._running("ldpd") if rows else False
        runtime = json.loads(storage._read(RUN)) if RUN.exists() else {}
        fresh = time.monotonic() - runtime.get("stamp", -TIMEOUT) < TIMEOUT
        result = []
        for row in rows:
            item = {**row, "pw-type": "ethernet", "pw-control-word": False,
                    "bridge-horizon": 1, "pw-l2mtu": row["mtu"], "running": False}
            if row["disabled"]:
                item["state"] = "disabled"
            elif not daemon:
                item["state"] = "LDP daemon stopped"
            elif not fresh or row[".id"] not in runtime.get("states", {}):
                item["state"] = "Waiting for current LDP and kernel state"
            else:
                item.update(runtime["states"][row[".id"]])
                if item["running"]:
                    try:
                        live = _existing(row)
                        if not live or not _valid(live):
                            raise ValueError
                        for key in ("rx-bytes", "tx-bytes", "rx-packets", "tx-packets"):
                            item[key] = int(pw._text(row["name"], "statistics/" + key.replace("-", "_")) or 0)
                    except (ValueError, OSError, subprocess.SubprocessError):
                        item.update(running=False, state="Forwarding path unavailable")
            result.append(item)
        return result


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        _worker()
    elif len(sys.argv) == 3 and sys.argv[1] == "--guard" and re.fullmatch("[0-9a-f]{32}", sys.argv[2]):
        _guard(sys.argv[2])
    else:
        raise SystemExit("Expected --worker")
