# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Typed OpenROS routing adapters for FRR and the kernel MPLS data plane.

The caller applies the OpenROS Safe Mode guard to changes. Only typed protocol
commands reach vtysh. Administrator configuration outside the managed block
is preserved. Structural edits require a stopped routing daemon.
"""
import fcntl
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
from collections import Counter
from copy import deepcopy
from datetime import datetime, timedelta

from openros_storage import _read
import openros_routing_policy as policy
import openros_routing_identity as identity
import openros_routing_filters as filters
import openros_routing_multicast as multicast
import openros_routing_views as views
import openros_mpls as mpls
import openros_mpls_vpls as vpls

SERVICE = "routing/frr"
BGP, OSPF, RIP = policy.BGP, policy.OSPF, policy.RIP
SESSION = "routing/bgp/session"
HINTS = {**policy.HINTS, **mpls.HINTS,
         views.LSA: "Live OSPF database. Body is FRR's decoded JSON. Link instance ID applies to link-scoped OSPFv3 advertisements.",
         views.RIP: "Operational RIPv2 and RIPng interfaces with usable addresses and current daemon timers in seconds.",
         SESSION: "The session counters belong to the TCP peer and are repeated across its address families. "
                  "Stop shuts down the managed neighbor across all families until Clear removes the stopped flag."}
SINGLE = {*mpls.SINGLE, policy.SETTINGS}
SECRET_FIELDS = {policy.KEY: {"key"}, BGP: {"tcp-md5-key"}}
SCHEMAS = {
    **policy.SCHEMAS,
    **views.SCHEMAS,
    **filters.SCHEMAS,
    **multicast.SCHEMAS,
    SERVICE: ("enable disable", "!name !?running !?enabled !daemons"),
    SESSION: ("stop clear", "!name !remote-address !remote-as !local-as !state !uptime !prefix-count !afi !vrf "
              "!instance !remote-afi !remote-id !remote-capabilities !?remote-gr-restart !remote-gr-time !remote-eor "
              "!local-role !local-address !local-afi !local-id !local-capabilities !local-eor !multihop !default-originate "
              "!hold-time !keepalive-time !?use-bfd !nexthop-choice !?as-override !allow-as-in !?remove-private-as "
              "!input-filter !output-filter !output-selection-policy !tx-rx-messages !?ibgp !?ebgp !?limit-exceeded !?stopped "
              "!local-port !remote-port !remote-role !tx-rx-updates !prefixes-sent !connections-dropped !last-reset "
              "!?managed !?tcp-md5-configured !?route-reflector-client"),
    "routing/ospf/neighbor": ("", "!router-id !version !address !state !interface !priority !dead-time !adjacency "
                              "!area !dr !bdr !ls-retransmits !ls-requests !db-summaries"),
    "routing/ospf/interface": ("", "!interface !version !address !area !state !type !cost !priority !dr !bdr "
                              "!instance-id !hello-interval !dead-interval !transmit-delay !retransmit-interval !passive"),
    "routing/rip/route": ("", "!dst-address !gateway !metric !interface !distance !uptime"),
    "routing/rip/neighbor": ("", "!instance !afi !address !packets-bad !entries-bad !distance !last-update"),
    "routing/bfd/session": ("", "!remote-address !local-address !interface !state !uptime !vrf"),
    "mpls/ldp/neighbor": ("", "!peer !transport !used-afi !state !uptime"),
    **mpls.SCHEMAS,
}

CONFIG = Path("/etc/frr/frr.conf")
LOCK = Path("/run/openros-routing.lock")
BEGIN = "! BEGIN OpenROS managed routing\n"
END = "! END OpenROS managed routing\n"
RECORD = "! OpenROS row "
PROTOCOLS = {"bgpd": "bgp", "ospfd": "ospf", "ospf6d": "ospf6", "ripd": "rip", "ripngd": "ripng"}


def _running(daemon):
    try:
        pid = Path(f"/run/frr/{daemon}.pid").read_text().strip()
        return pid.isdecimal() and Path(f"/proc/{pid}/comm").read_text().strip() == daemon
    except OSError:
        return False


def _service():
    settings = Path("/etc/openros/config.json")
    config = json.loads(_read(settings)) if settings.exists() else {}
    active = [name for name in ("zebra", "bgpd", "ospfd", "ospf6d", "ripd", "ripngd", "bfdd", "ldpd", "pimd", "pim6d")
              if _running(name)]
    return {".id": "*1", "name": "FRR", "running": "zebra" in active,
            "enabled": bool(config.get("frr_enabled")), "daemons": ",".join(active)}


def _run(argv, timeout=8):
    try:
        reply = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                               stdin=subprocess.DEVNULL, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ValueError("Routing service unavailable or timed out") from error
    # A daemon can be running before its first protocol instance is created.
    if argv[-1].startswith("show ") and reply.stdout.strip() in (
            "% RIP instance not found", "% RIP instance is disabled",
            "% RIPng instance not found", "% RIPng instance is disabled",
            "% No BGP process is configured", "% OSPF is not enabled", "% OSPF6 is not enabled",
            "% OSPF6 is not running", "% OSPF6 is not running."):
        return ""
    if reply.returncode or re.search(r"^\s*%", reply.stdout, re.M):
        # Daemon errors may quote confidential configuration. Do not echo them.
        raise ValueError("Routing backend rejected the operation")
    return reply.stdout


def _vty(daemon, *commands):
    args = ["/usr/bin/vtysh", "-d", daemon]
    for command in commands:
        args.extend(("-c", command))
    return _run(args)


def _show(daemon, command):
    if not _running(daemon):
        return {}
    result = _vty(daemon, command)
    return json.loads(result) if result.strip() else {}


def _item(identity, values):
    ident = hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:8].upper()
    return {".id": "*" + ident, **{k: v for k, v in values.items() if v is not None}}


def _session_fields(details, afi, configured):
    values = {"managed": bool(configured)}
    if configured:
        values.update({k: v for k, v in configured.items() if k in (
            "name", "instance", "local-role", "multihop", "use-bfd")})
        if afi == "ipv4Unicast":
            values.update({k: v for k, v in configured.items() if k in (
                "default-originate", "input-filter", "output-filter", "output-selection-policy")})
    if not details:
        return values
    values.update({"remote-id": details.get("remoteRouterId"), "local-id": details.get("localRouterId"),
                   "remote-role": details.get("remoteRole"), "connections-dropped": details.get("connectionsDropped"),
                   "last-reset": details.get("lastReset"), "limit-exceeded": bool(details.get("prefixesConfigExceedMax")),
                   "stopped": bool(details.get("adminShutDown"))})
    if details.get("nbrInternalLink") or details.get("nbrExternalLink"):
        values["ibgp"] = bool(details.get("nbrInternalLink"))
        values["ebgp"] = bool(details.get("nbrExternalLink"))
    if "local-role" not in values and details.get("localRole"):
        values["local-role"] = details["localRole"]
    if details.get("hostLocal") not in (None, "unknown", "0.0.0.0", "::"):
        values["local-address"] = details["hostLocal"]
    for key, source in (("local-port", "portLocal"), ("remote-port", "portForeign")):
        if details.get(source, -1) > 0:
            values[key] = details[source]
    if "authenticationEnabled" in details:
        values["tcp-md5-configured"] = bool(details["authenticationEnabled"])
    for key, source in (("hold-time", "bgpTimerHoldTimeMsecs"), ("keepalive-time", "bgpTimerKeepAliveIntervalMsecs")):
        if source in details:
            ms = details[source]
            values[key] = "infinity" if ms == 0 and key == "hold-time" else f"{ms // 1000}s"
    for suffix, source in (("messages", "total"), ("updates", "updates")):
        stats = details.get("messageStats", {})
        sent, received = stats.get(source + "Sent"), stats.get(source + "Recv")
        if sent is not None and received is not None:
            values["tx-rx-" + suffix] = f"{sent}/{received}"
    caps = details.get("neighborCapabilities", {})
    protocols = caps.get("multiprotocolExtensions", {})
    restart = details.get("gracefulRestartInfo", {})
    for side, flag, eor in (("remote", "received", "endOfRibRecv"), ("local", "advertised", "endOfRibSend")):
        if caps:
            values[side + "-capabilities"] = ",".join(sorted(k for k, v in caps.items()
                                                              if v in (flag, "advertisedAndReceived")))
        if isinstance(protocols, dict) and protocols:
            values[side + "-afi"] = ",".join(sorted(k for k, v in protocols.items() if isinstance(v, dict)
                                                     and (v.get(flag) or v.get("advertisedAndReceived"))))
        if eor in restart and isinstance(restart[eor], dict):
            values[side + "-eor"] = ",".join(sorted(k for k, active in restart[eor].items() if active))
    if "rBitReceived" in caps:
        values["remote-gr-restart"] = bool(caps["rBitReceived"])
    if "gracefulRestartRemoteTimerSec" in caps:
        values["remote-gr-time"] = str(caps["gracefulRestartRemoteTimerSec"]) + "s"
    family = details.get("addressFamilyInfo", {}).get(afi)
    if isinstance(family, dict):
        values.update({"prefixes-sent": family.get("sentPrefixCounter"),
                       "route-reflector-client": bool(family.get("routeReflectorClient")),
                       "as-override": bool(family.get("overrideASNsInOutboundUpdates")),
                       "allow-as-in": family.get("allowAsInCount"),
                       "remove-private-as": bool(family.get("privateAsNumsRemovedInUpdatesToNbr")
                                                 or family.get("privateAsNumsAllRemovedInUpdatesToNbr"))})
        if family.get("routerAlwaysNextHop"):
            values["nexthop-choice"] = "force-self"
        elif family.get("unchangedNextHopPropogatedToNbr"):
            values["nexthop-choice"] = "propagate"
    return values


def _bgp(instances, plan=None):
    data = _show("bgpd", "show bgp summary json")
    by_vrf = {}
    rows = []
    details, bindings = {}, {}
    if not instances and data:
        try:
            details = _show("bgpd", "show bgp neighbors json")
        except ValueError:
            pass
        try:
            bindings = (plan or policy.Plan(_startup()[3])).bgp_effective
        except (OSError, ValueError):
            pass
    for afi, summary in data.items():
        if not isinstance(summary, dict) or not isinstance(summary.get("peers"), dict):
            continue
        vrf = summary.get("vrfName", "default")
        local = summary.get("as")
        peers = summary["peers"]
        if instances:
            instance = by_vrf.setdefault(vrf, {"name": vrf, "vrf": vrf, "as": local,
                                               "router-id": summary.get("routerId"), "peers": set()})
            instance["peers"].update(peers)
            continue
        for ipaddr, peer in peers.items():
            info, configured = {}, {}
            if vrf == "default":
                candidate = bindings.get(ipaddr, {})
                if (candidate and candidate["remote-as"] == peer.get("remoteAs")
                        and candidate["as"] == peer.get("localAs", local)):
                    configured = candidate
                live = details.get(ipaddr)
                if isinstance(live, dict) and live.get("remoteAs") == peer.get("remoteAs"):
                    info = live
            rows.append(_item((vrf, afi, ipaddr), {
                "name": peer.get("hostname") or ipaddr, "remote-address": ipaddr,
                "remote-as": peer.get("remoteAs"), "local-as": peer.get("localAs", local),
                "state": peer.get("state"), "uptime": peer.get("peerUptime"),
                "prefix-count": peer.get("pfxRcd"), "afi": afi, "vrf": vrf,
                **_session_fields(info, afi, configured)}))
    for vrf, entry in by_vrf.items():
        entry["peers"] = len(entry["peers"])
        rows.append(_item(vrf, entry))
    return rows


def _session_action(verb, attrs):
    """Persist an administrative stop through the same checked delta as a managed peer."""
    if (set(attrs) - {".id", "flag"} or "flag" in attrs and verb != "clear"
            or attrs.get("flag", "stopped") != "stopped"):
        raise ValueError("Select one BGP session. Clear accepts flag=stopped")
    original, before, after, previous = _startup()
    old = policy.Plan(previous)
    selected = [r for r in _bgp(False, old) if r[".id"] == attrs.get(".id")]
    if len(selected) != 1 or not selected[0]["managed"] or "stopped" not in selected[0]:
        raise ValueError("Select a current managed BGP session with live neighbor detail")
    row = selected[0]
    data = deepcopy(previous)
    target = next(r for r in data[BGP] if r["remote-address"] == row["remote-address"] and not r["disabled"])
    if row["stopped"] != bool(target.get("session-stopped")):
        raise ValueError("The peer's administrative state differs from the managed configuration")
    stop = verb == "stop"
    if stop != row["stopped"]:
        if stop:
            target["session-stopped"] = True
        else:
            target.pop("session-stopped")
        new = policy.Plan(data)
        delta = _delta(old, new, before + after)
        if delta is None:
            raise ValueError("The BGP daemon is no longer available")
        _commit(original, before + _render(data, new) + after, delta)
    return {".id": row[".id"], "remote-address": row["remote-address"], "stopped": stop}


def _ospf_neighbors():
    data = _show("ospfd", "show ip ospf neighbor json")
    neighbors = data.get("neighbors", data)
    rows = []
    for router, peers in neighbors.items():
        if not isinstance(peers, list):
            continue
        for peer in peers:
            addr, name = peer.get("ifaceAddress"), peer.get("ifaceName")
            rows.append(_item((router, addr, name), {
                "router-id": router, "version": 2, "address": addr, "state": peer.get("nbrState"),
                "interface": name, "priority": peer.get("nbrPriority"),
                "dead-time": peer.get("deadTime"), "adjacency": peer.get("upTime")}))
    if _running("ospf6d") and _ospf6_configured():
        try:
            extra = views.ospf6_neighbors(_show, _item)
            if extra:
                return [*rows, *extra]
        except ValueError:
            pass  # Older daemons expose only the text form.
        for line in _vty("ospf6d", "show ipv6 ospf6 neighbor").splitlines():
            fields = line.split()
            if len(fields) < 6 or not fields[1].isdigit():
                continue
            try:
                router = str(ip.IPv4Address(fields[0]))
            except ValueError:
                continue
            iface = fields[5].split("[")[0]
            rows.append(_item((3, router, iface), {"router-id": router, "version": 3, "interface": iface,
                             "priority": int(fields[1]), "dead-time": fields[2], "state": fields[3],
                             "adjacency": fields[4]}))
    return rows


def _ospf6_configured():
    return any(s.strip() == "router ospf6" for s in _vty("ospf6d", "show running-config").splitlines())


def _ospf_interfaces():
    data = _show("ospfd", "show ip ospf interface json")
    rows = []
    for name, entry in data.get("interfaces", {}).items():
        address = entry.get("ipAddress")
        rows.append(_item((name, address), {
            "interface": name, "version": 2, "address": address, "area": entry.get("area"),
            "state": entry.get("state"), "type": entry.get("networkType"),
            "cost": entry.get("cost"), "priority": entry.get("priority"),
            "dr": entry.get("drId"), "bdr": entry.get("bdrId"),
            "hello-interval": entry["timerMsecs"] / 1000 if isinstance(entry.get("timerMsecs"), int) else None,
            "dead-interval": entry.get("timerDeadSecs"),
            "retransmit-interval": entry.get("timerRetransmitSecs"),
            "transmit-delay": entry.get("transmitDelaySecs"),
            "passive": entry.get("timerPassiveIface")}))
    if _running("ospf6d") and _ospf6_configured():
        try:
            extra = views.ospf6_interfaces(_show, _item)
            if extra:
                return [*rows, *extra]
        except ValueError:
            pass
        current = None
        for line in _vty("ospf6d", "show ipv6 ospf6 interface").splitlines():
            found = re.match(r"^(\S+) is (up|down)\b", line)
            if found:
                current = _item((3, found[1]), {"interface": found[1], "state": found[2], "version": 3})
                rows.append(current)
            elif current:
                for key, pattern in (("area", r"\barea\s+([0-9.]+)"), ("cost", r"\bcost:?\s+(\d+)"),
                                     ("priority", r"\bpriority:?\s+(\d+)"), ("state", r"\bstate\s+(\w+)"),
                                     ("type", r"\btype:?\s+([\w-]+)"), ("address", r"\binet6:\s+([0-9a-f:/]+)")):
                    match = re.search(pattern, line, re.I)
                    if match:
                        current[key] = match[1]
    return rows


def _rip_routes():
    data = _show("zebra", "show ip route rip json")
    if _running("ripngd"):
        data.update(_show("zebra", "show ipv6 route ripng json"))
    rows = []
    for prefix, routes in data.items():
        for route in routes:
            for hop in route.get("nexthops") or [{}]:
                gateway, iface = hop.get("ip"), hop.get("interfaceName")
                rows.append(_item((prefix, gateway, iface), {
                    "dst-address": prefix, "gateway": gateway, "interface": iface,
                    "metric": route.get("metric"), "distance": route.get("distance"),
                    "uptime": route.get("uptime")}))
    return rows


def _rip_neighbors():
    instances = {r["afi"]: r["name"] for r in _startup()[3][policy.RIP_INSTANCE] if not r["disabled"]}
    rows = []
    for afi, daemon, command in (("ipv4", "ripd", "show ip rip status"), ("ipv6", "ripngd", "show ipv6 ripng status")):
        if _running(daemon):
            rows.extend(views.rip_neighbors(_vty(daemon, command), _item, instances.get(afi, "default"), afi))
    return rows


def _bfd():
    peers = _show("bfdd", "show bfd peers json")
    if isinstance(peers, dict):
        peers = peers.get("peers", [])
    rows = []
    for peer in peers:
        address = peer.get("peer", peer.get("peer-address"))
        local = peer.get("local", peer.get("local-address"))
        iface, vrf = peer.get("interface"), peer.get("vrf")
        rows.append(_item((address, local, iface, vrf), {
            "remote-address": address, "local-address": local, "interface": iface,
            "vrf": vrf, "state": peer.get("status"), "uptime": peer.get("uptime")}))
    return rows


def _mpls(interfaces):
    root = Path("/proc/sys/net/mpls")
    if not root.is_dir():
        return []
    rows = []
    if interfaces:
        for _, dev in socket.if_nameindex():
            path = root / "conf" / dev / "input"
            try:
                enabled = path.read_text().strip() == "1"
                mtu = int((Path("/sys/class/net") / dev / "mtu").read_text())
            except FileNotFoundError:
                continue
            rows.append(_item(dev, {"interface": dev, "input": enabled, "mtu": mtu}))
        return rows
    for route in json.loads(_run(["ip", "-j", "-f", "mpls", "route", "show"])):
        for hop in route.get("nexthops") or [route]:
            via, iface = hop.get("via", hop.get("gateway")), hop.get("dev")
            if isinstance(via, dict):
                via = via.get("host")
            rows.append(_item((route.get("dst"), iface, via), {
                "label": route.get("dst"), "type": route.get("type"), "nexthops": via,
                "interface": iface, "protocol": route.get("protocol"), "out-label": hop.get("newdst")}))
    return rows


def _ldp(table):
    if not _running("ldpd") or not re.search(r"(?m)^mpls ldp\s*$", _vty("ldpd", "show running-config")):
        return []
    neighbor = table == "neighbor"
    lines = _vty("ldpd", "show mpls ldp " + ("neighbor" if neighbor else "binding"))
    rows = []
    for line in lines.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] not in ("ipv4", "ipv6"):
            continue
        try:
            if neighbor:
                peer = str(ip.IPv4Address(fields[1].removesuffix(":0")))
                transport = str(ip.ip_address(fields[3]))
                rows.append(_item((peer, transport), {"peer": peer, "transport": transport, "used-afi": fields[0],
                                                        "state": fields[2], "uptime": fields[4]}))
            else:
                prefix = str(ip.ip_network(fields[1]))
                # FRR reports AF, destination, next hop, local and remote labels, use flag.
                dest = fields[2]
                label = fields[3 if table == "local" else 4]
                if label in ("-", "none"):
                    continue
                attrs = {"dst-address": prefix, "peer": dest, "label": label, "used-afi": fields[0]}
                if table == "remote" and len(fields) > 5:
                    attrs["active"] = fields[5]
                rows.append(_item((prefix, dest, label), attrs))
        except ValueError:
            continue
    return rows


def _record(path, row):
    return RECORD + json.dumps([path, row], separators=(",", ":"), sort_keys=True)


def _legacy_render(data):
    """Recognize v1 blocks exactly, without accepting edited FRR directives."""
    fields = {BGP: {"name", "as", "remote-address", "remote-as"},
              OSPF: {"area", "networks"}, RIP: {"networks"}}
    if any(rows and path not in fields for path, rows in data.items()):
        return None
    lines = []
    for path in fields:
        active = []
        for row in data[path]:
            if row.keys() != fields[path] | {".id", "disabled"}:
                return None
            lines.append(_record(path, row))
            if not row["disabled"]:
                active.append(row)
        if active:
            if path == BGP:
                lines.append(f"router bgp {active[0]['as']}")
                lines.extend(f" neighbor {r['remote-address']} remote-as {r['remote-as']}" for r in active)
            elif path == OSPF:
                lines.append("router ospf")
                lines.extend(f" network {r['networks']} area {r['area']}" for r in active)
            else:
                lines.append("router rip")
                lines.extend(f" network {r['networks']}" for r in active)
            lines.append("exit")
    return BEGIN + "\n".join(lines) + "\n" + END if lines else ""


def _render(data, plan):
    lines = [_record(path, row) for path in policy.SPECS for row in data[path]]
    lines.extend(policy.render(plan.commands))
    return BEGIN + "\n".join(lines) + "\n" + END if lines else ""


def _startup():
    original = _read(CONFIG).decode() if CONFIG.exists() else ""
    data = {path: [] for path in policy.SPECS}
    if BEGIN in original or END in original:
        if original.count(BEGIN) != 1 or original.count(END) != 1:
            raise ValueError("Invalid OpenROS routing block")
        before, block = original.split(BEGIN)
        if END not in block:
            raise ValueError("Invalid OpenROS routing block")
        block, after = block.split(END)
        for line in block.splitlines():
            if line.startswith(RECORD):
                key, row = json.loads(line[len(RECORD):])
                if not isinstance(key, str) or key not in data or not isinstance(row, dict):
                    raise ValueError("Invalid OpenROS routing entry")
                data[key].append(row)
        plan = policy.Plan(data)
        if BEGIN + block + END not in (_render(data, plan), _legacy_render(data)):
            # Prior releases rendered OSPFv3 area bindings and some PIM
            # directives in different contexts. Accept only exact old output.
            if not any(BEGIN + block + END == _render(data, policy.Plan(data, **options))
                       for options in ({"legacy_cache": True}, {"legacy_protocols": True})):
                raise ValueError("OpenROS routing block was edited externally")
    else:
        # FRR ignores everything after a final 'end'. Keep that line last.
        end = re.search(r"^end[ \t]*\r?$", original, re.M)
        before, after = (original[:end.start()], original[end.start():]) if end else (original, "")
    return original, before, after, data


def _persist(text):
    """Replace the managed file atomically, retaining FRR's directory permissions."""
    import pwd
    user = pwd.getpwnam("frr")
    fd, temp = tempfile.mkstemp(dir=CONFIG.parent)
    try:
        with os.fdopen(fd, "w") as output:
            os.fchown(fd, user.pw_uid, user.pw_gid)
            os.fchmod(fd, 0o640)
            output.write(text)
            output.flush()
            os.fsync(fd)
        os.replace(temp, CONFIG)
        directory = os.open(CONFIG.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temp).unlink(missing_ok=True)


def _external_conflict(daemon, external):
    if daemon == "zebra":
        pattern = r"link-params|(?:ip\s+)?router-id"
    elif daemon == "pimd":
        pattern = r"ip\s+(?:pim|igmp)|router\s+pim|ip\s+prefix-list\s+ORPIM_SSM(?:_[a-f0-9]+)?"
    elif daemon == "pim6d":
        pattern = r"ipv6\s+(?:pim|mld)|router\s+pim6|ipv6\s+prefix-list\s+ORPIM6_SSM(?:_[a-f0-9]+)?"
    elif daemon == "bfdd":
        pattern = r"bfd"
    elif daemon == "ldpd":
        # Integrated ACLs are shared by several FRR daemons. Also refuse
        # to bind a managed name referenced in an administrator route-map.
        if any(re.search(r"(?im)^[ \t]*(?![!#])\S[^\r\n]*\b" + re.escape(name) + r"\b", external)
               for _, name, _ in policy.LDP_FILTERS.values()):
            return True
        pattern = r"mpls\s+ldp|l2vpn\s+\S+\s+type\s+vpls|member\s+pseudowire"
    else:
        pattern = r"router\s+" + PROTOCOLS[daemon]
        if daemon == "ospfd":
            pattern += r"|ip\s+ospf"
        elif daemon == "ospf6d":
            pattern += r"|ipv6\s+ospf6"
        elif daemon == "bgpd":
            pattern += (r"|ip\s+prefix-list\s+OR[NP]?_\S+|route-map\s+OR[MSV]_\S+|rpki"
                        r"|bgp\s+as-path\s+access-list\s+ORA_\S+"
                        r"|bgp\s+(?:community|extcommunity|large-community)-list\s+(?:standard|expanded)\s+OR[CELX]_\S+")
        elif daemon == "ripd":
            pattern += r"|key\s+chain\s+ORK_\S+|ip\s+rip|access-list\s+ORRIP_COST|ip\s+prefix-list\s+ORR4_\S+"
        elif daemon == "ripngd":
            pattern += r"|ipv6\s+ripng|ipv6\s+access-list\s+ORRIP_COST|ipv6\s+prefix-list\s+ORR6_\S+"
    return re.search(r"^[ \t]*(?:" + pattern + r")(?:\s|$)", external, re.M | re.I)


def _preflight(plan):
    # Parse just the managed fragment, never another administrator's file.
    if not plan.commands:
        return
    with tempfile.NamedTemporaryFile(mode="w", prefix="openros-frr-", dir="/run") as file:
        file.write("\n".join(policy.render(plan.commands)) + "\n")
        file.flush()
        try:
            _run(["/usr/bin/vtysh", "-C", "-f", file.name])
        except ValueError:
            if any(c.text.startswith("bsr candidate-") for c in plan.commands):
                raise ValueError("FRR rejected the PIM configuration. Check the candidate settings and use the pinned FRR package set.") from None
            raise


def _present(cmd):
    running = _vty(cmd.daemon, "show running-config")
    lines = [line.strip() for line in running.splitlines()]
    found = [s for s in lines if s == cmd.subject or s.startswith(cmd.subject + " ")]
    if cmd.daemon == "bgpd" and any(s.startswith("router bgp ") and s != cmd.context[0] for s in lines):
        raise ValueError("Local AS conflicts with the running BGP instance")
    if not found:
        return False
    expected = {cmd.text}
    if cmd.daemon == "ospfd":
        prefix, _, area = cmd.text.rpartition(" ")
        expected.add(prefix + " " + str(int(ip.IPv4Address(area))))
    # Removing a neighbor also removes any authentication or policy attached
    # manually. Require complete agreement with the single managed statement.
    if len(found) != 1 or found[0] not in expected or cmd.context[0] not in lines:
        raise ValueError("Routing object changed outside OpenROS")
    return True


def _delta(old, new, external):
    before, after = Counter(old.commands), Counter(new.commands)
    changes = [(cmd, False) for cmd in (before - after).elements()]
    changes.extend((cmd, True) for cmd in (after - before).elements())
    for daemon in {cmd.daemon for cmd in [*new.commands, *old.commands]}:
        if _external_conflict(daemon, external):
            raise ValueError("This protocol is also present outside the managed FRR block")
    if not changes:
        return None
    _preflight(new)
    live = [(cmd, add) for cmd, add in changes if _running(cmd.daemon)]
    if not live:
        return None
    if len(changes) != 1 or not live[0][0].inverse:
        raise ValueError("Stop FRR before structural changes or changes to a live routing policy")
    cmd, add = live[0]
    if _present(cmd) == add:
        raise ValueError("Routing state differs from the saved configuration")
    return cmd, add


def _apply_live(cmd, add):
    action = cmd.text if add else cmd.inverse
    _vty(cmd.daemon, "configure terminal", *cmd.context, action, "end")
    if _present(cmd) != add:
        raise ValueError("FRR did not apply the routing operation")


def _commit(original, text, delta):
    from openros_storage import FILE_LIMIT
    if len(text.encode()) > FILE_LIMIT:
        raise ValueError("Routing configuration exceeds the storage file limit")
    if (_read(CONFIG).decode() if CONFIG.exists() else "") != original:
        raise ValueError("FRR configuration changed concurrently")
    if text == original:
        return
    try:
        _persist(text)
    except OSError:
        if CONFIG.exists() and _read(CONFIG).decode() == text:
            _persist(original)
        raise
    if delta is None:
        return
    cmd, add = delta
    try:
        _apply_live(cmd, add)
    except ValueError as exc:
        problems = []
        try:
            if _present(cmd) == add:
                _apply_live(cmd, not add)
        except ValueError:
            problems.append("running daemon")
        try:
            if _read(CONFIG).decode() == text:
                _persist(original)
            else:
                problems.append("concurrent startup edit")
        except OSError:
            problems.append("startup file")
        if problems:
            raise ValueError("FRR rollback needs review: " + ", ".join(problems)) from exc
        raise ValueError("FRR rejected the operation. The previous routing entry and startup file were restored.") from exc


def guard_igmp_proxy():
    """Called under openros-network.lock before starting the IGMP proxy."""
    saved = _read(CONFIG).decode() if CONFIG.exists() else ""
    if _running("pimd") or _external_conflict("pimd", saved):
        raise ValueError("Disable PIM and IGMP joins and stop pimd before using IGMP proxy")


def _check_nbma_bindings(rows):
    """FRR chooses an NBMA interface by subnet. Reject ambiguous IPv4 pins."""
    pinned = [row for row in rows if not row["disabled"] and row.get("interface") and ":" not in row["address"]]
    if not pinned:
        return
    prefixes, local = [], set()
    for link in json.loads(_run(["ip", "-j", "-4", "address", "show"])):
        for info in link.get("addr_info", []):
            if info.get("family") != "inet" or info.get("tentative") or info.get("dadfailed"):
                continue
            local.add(info["local"])
            subnet = ip.IPv4Network((info.get("peer", info["local"]), info["prefixlen"]), strict=False)
            prefixes.append((subnet, link["ifname"]))
    for row in pinned:
        neighbor = ip.IPv4Address(row["address"])
        matches = {dev for subnet, dev in prefixes if neighbor in subnet and (
            subnet.prefixlen >= 31 or neighbor not in (subnet.network_address, subnet.broadcast_address))}
        if row["address"] in local or matches != {row["interface"]}:
            raise ValueError("An NBMA neighbor must be uniquely on-link via the indicated interface")


def prepare_start():
    """Refresh elected IDs and migrate previously generated RTR syntax offline."""
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if _running("watchfrr") or _running("zebra"):
            return
        original, before, after, data = _startup()
        if BEGIN not in original:
            return
        multicast.check_bindings(data)
        _check_nbma_bindings(data[policy.STATIC])
        identity.refresh(data[policy.ID], _run)
        plan = policy.Plan(data)
        updated = before + _render(data, plan) + after
        if updated == original:
            return
        if any(_external_conflict(daemon, before + after) or _running(daemon)
               for daemon in {command.daemon for command in plan.commands}):
            raise ValueError("Cannot refresh managed routing while another configuration or daemon is active")
        _preflight(plan)
        _commit(original, updated, None)


def _new_row(path, fields):
    if path in (BGP, policy.TEMPLATE, policy.VPN, policy.RIP_INSTANCE, policy.ROUTER, policy.INSTANCE, RIP,
                policy.STATIC, filters.RPKI) or path in multicast.SPECS:
        optional = {field.lstrip("?#") for field in policy.SPECS[path].split() if not field.startswith(("*", "!"))}
        fields = {k: v for k, v in fields.items() if v != "" or k not in optional or k in ("redistribute", "comment")}
    if path == policy.ID:
        fields.pop("dynamic-id", None)
        if fields.get("id") in ("", "auto", "dynamic"):
            fields.pop("id")
    if path == policy.KEY:
        for key in ("valid-from", "valid-till"):
            if fields.get(key) in ("", "none", "infinite"):
                fields.pop(key)
    row = policy.canonical(path, fields)
    if path == policy.ID:
        identity.refresh([row], _run)
    return row


def _managed_change(path, verb, attrs):
    original, before, after, previous = _startup()
    if path == policy.VPLS:
        if _running("watchfrr") or _service()["daemons"]:
            raise ValueError("Stop FRR before changing LDP pseudowires")
        if _external_conflict("ldpd", before + after):
            raise ValueError("Existing external LDP or VPLS configuration cannot be adopted")
    if path in policy.LDP_FILTERS:
        if _running("watchfrr") or _service()["daemons"]:
            raise ValueError("Stop FRR before changing LDP filters")
        if _external_conflict("ldpd", before + after):
            raise ValueError("LDP or a reserved label ACL is already configured outside OpenROS")
    data = deepcopy(previous)
    rows = data[path]
    attrs = dict(attrs)
    if path == BGP and "session-stopped" in attrs:
        raise ValueError("Use BGP Sessions to stop or clear a peer")
    if path == policy.ID and "dynamic-id" in attrs:
        raise ValueError("dynamic-id is calculated from local addresses")
    if path == policy.SETTINGS:
        if attrs.pop(".id", "*1") != "*1" or not attrs:
            raise ValueError("Specify at least one gateway setting")
        if rows:
            attrs[".id"] = rows[0][".id"]
        else:
            verb = "add"
    if path in multicast.SPECS:
        if _running("watchfrr") or _service()["daemons"]:
            raise ValueError("Stop FRR before changing PIM or IGMP joins")
        if path == multicast.RP and verb in ("add", "set"):
            multicast.rp_timers(attrs, policy._duration)
    if path in (BGP, policy.TEMPLATE, policy.INSTANCE):
        for alias, key in (("local.as", "as"), ("remote.address", "remote-address"), ("remote.as", "remote-as"),
                           ("local.address", "local-address"), ("local.role", "local-role"), ("remote.port", "remote-port"),
                           ("ignore-as-path-len", "ignore-as-path"), ("output.as-override", "as-override"),
                           ("output.remove-private-as", "remove-private-as"), ("output.default-originate", "default-originate"),
                           ("input.allow-as", "allow-as-in"), ("input.filter", "input-filter"),
                           ("output.filter-chain", "output-filter"), ("output.filter-select", "output-selection-policy")):
            if alias in attrs:
                if key in attrs:
                    raise ValueError("Duplicate BGP property")
                attrs[key] = attrs.pop(alias)
    if verb == "add":
        if ".id" in attrs:
            raise ValueError("A new routing object cannot set its ID")
        if path == policy.FILTER and "sequence" not in attrs:
            last = max((r["sequence"] for r in rows if r["chain"] == attrs.get("chain")), default=0)
            attrs["sequence"] = last + 10
        if path in policy.LDP_FILTERS and "sequence" not in attrs:
            attrs["sequence"] = max((r["sequence"] for r in rows), default=0) + 10
        ident = "*1" if path == policy.SETTINGS else "*" + secrets.token_hex(4).upper()
        new = _new_row(path, {"disabled": path == policy.VPLS, **attrs, ".id": ident})
        rows.append(new)
    else:
        ident = attrs.pop(".id", "")
        old = next((row for row in rows if row[".id"] == ident), None)
        if old is None:
            raise ValueError("Routing entry not found")
        if verb != "set" and attrs:
            raise ValueError("Only an ID is accepted for this action")
        if verb == "remove":
            rows.remove(old)
            new = None
        else:
            if verb in ("enable", "disable"):
                attrs = {"disabled": verb == "disable"}
            if verb == "refresh" and ("id" in old or old["disabled"]):
                raise ValueError("Select an enabled dynamic router ID")
            if not attrs and verb != "refresh":
                raise ValueError("Provide routing properties to set")
            new = _new_row(path, {**old, **attrs})
            rows[rows.index(old)] = new
    proposed = policy.Plan(data)
    if path == policy.STATIC and new:
        _check_nbma_bindings([new])
    if path in (multicast.INSTANCE, multicast.TEMPLATE, multicast.GMP) and new and not new["disabled"]:
        multicast.check_bindings(data, (path, ident, new.get("name")))
    if path in multicast.SPECS and any(c.daemon == "pimd" for c in proposed.commands):
        import openros_redundancy as redundancy
        if redundancy._load()["tables"][redundancy.PROXY][0]["enabled"] or redundancy._running(redundancy.PROXY):
            raise ValueError("Disable IGMP proxy before enabling PIM or IGMP joins")
    if path == BGP:
        mpls.bgp.check_frr(data[BGP])
    if path == policy.VPLS:
        vpls.prepare_change(previous[path], data[path])
    if path in (policy.VPN, filters.RPKI) and new and not new["disabled"] and new.get("vrf", "default") != "default":
        from openros_network import load
        if load()["links"].get(new["vrf"], {}).get("kind") != "vrf":
            raise ValueError("Create the managed VRF before enabling this routing service")
    delta = _delta(policy.Plan(previous), proposed, before + after)
    if before and not before.endswith("\n"):
        before += "\n"
    _commit(original, before + _render(data, proposed) + after, delta)
    return _public(path, new) if new else {".id": ident, "removed": True}


def _public(path, row):
    private = SECRET_FIELDS.get(path, ())
    if path == BGP:
        row = {**row, "tcp-md5-configured": bool(row.get("tcp-md5-key"))}
    if path == multicast.RP and row["interval"] <= 26214:
        return {**row, "holdtime": str(multicast.rp_holdtime(row["interval"])) + "s"}
    if path == policy.SETTINGS:
        private = ("disabled",)
    return {k: v for k, v in row.items() if k not in private}


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported routing operation")
    if path in mpls.SCHEMAS:
        return mpls.change(path, verb, attrs)
    if path == views.HOP:
        return views.probe(attrs, _item, read(policy.SETTINGS)[0])
    if path == SERVICE:
        if attrs and attrs != {".id": "*1"}:
            raise ValueError("Expected the FRR service ID")
        # Start re-enters prepare_start in the service process.
        _run(["/usr/local/bin/openros", "service", "frr", verb], timeout=45)
        return _service()
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if path == SESSION:
            return _session_action(verb, attrs)
        if path in (policy.VPLS, BGP) or path in multicast.SPECS:
            # Always acquire the network lock after the routing writer lock.
            # The reconciler only needs the network lock and atomic config reads.
            with vpls.network_lock():
                return _managed_change(path, verb, attrs)
        return _managed_change(path, verb, attrs)


def _key_status(keys, chains):
    now = datetime.now().replace(microsecond=0)
    key_status, chain_status = {}, {}
    for chain in chains:
        matching = [k for k in keys if k["chain"] == chain["name"]]
        send, accept, changes = [], [], []
        for key in matching:
            status = {}
            for kind, (start, end) in policy.rip_lifetimes(key, chain.get("accept-grace", 0)).items():
                active = (not key["disabled"] and not chain["disabled"] and
                          (start is None or start <= now) and (end is None or now <= end))
                status["valid-now" if kind == "send" else "accept-now"] = active
                if active:
                    (send if kind == "send" else accept).append(key["key-id"])
                if kind == "accept":
                    if start:
                        status["accept-from"] = start.isoformat()
                    if end:
                        status["accept-till"] = end.isoformat()
                if not key["disabled"] and not chain["disabled"]:
                    if start and start > now:
                        changes.append(start)
                    if end and end >= now:
                        changes.append(end + timedelta(seconds=1))
            key_status[key[".id"]] = status
        state = {"keys": len(matching), "valid-keys": len(send), "accept-key-ids": ",".join(map(str, sorted(accept)))}
        if send:
            state["send-key-id"] = min(send)
        if changes:
            state["next-transition"] = min(changes).isoformat()
        chain_status[chain["name"]] = state
    return key_status, chain_status


def _cache_status(rows):
    try:
        observed = filters.sessions(_show, rows, _item)
    except (OSError, ValueError):
        return {}
    result = {}
    for entry in observed:
        key = entry["vrf"], entry["address"], entry["port"], entry["preference"]
        attrs = {"cache-state": entry["state"], "selected": entry["selected"]}
        for field in ("source-address", "refresh-interval", "retry-interval", "expire-interval"):
            if field in entry:
                attrs["active-" + field] = entry[field]
        for field in ("vrf-ipv4-prefixes", "vrf-ipv6-prefixes"):
            if field in entry:
                attrs[field] = entry[field]
        result[key] = attrs
    return result


def read(path):
    if path in mpls.SCHEMAS:
        rows = mpls.read(path)
        if path in (mpls.LOCAL, mpls.REMOTE):
            dynamic = _ldp("local" if path == mpls.LOCAL else "remote")
            rows.extend({**r, ".id": "*L" + r[".id"][1:], "managed": False} for r in dynamic)
        return rows
    if path == SERVICE:
        return [_service()]
    if path == views.HOP:
        return views.nexthops(_item)
    if path in (views.LSA, views.RIP, filters.SESSION) or path in multicast.VIEWS:
        data = _startup()[3]
        if path == filters.SESSION:
            return filters.sessions(_show, data[filters.RPKI], _item)
        if path == views.LSA:
            instance = next((r["name"] for r in data[policy.ROUTER] if not r["disabled"] and r["version"] == 2), "default")
            rows = views.ospf(_show, _item, instance)
            if _running("ospf6d") and _ospf6_configured():
                name = next((r["name"] for r in data[policy.ROUTER] if not r["disabled"] and r["version"] == 3), "default")
                rows.extend(views.ospf6_lsa(_show, _item, name))
            return rows
        if path == views.RIP:
            instances = {r["afi"]: r["name"] for r in data[policy.RIP_INSTANCE] if not r["disabled"]}
            return [row for afi, daemon in (("ipv4", "ripd"), ("ipv6", "ripngd")) if _running(daemon)
                    for row in views.rip(_vty, _run, _item, instances.get(afi, "default"), afi)]
        return [row for (afi, vrf), instance in multicast.domains(data).items()
                for row in multicast.read(path, _show, _item, instance, afi, _vty, vrf)]
    if path in policy.SPECS:
        with LOCK.open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_SH)
            data = _startup()[3]
            plan = policy.Plan(data)
        result = []
        live = _bgp(True) if path == policy.INSTANCE else []
        rows = data[path]
        neighbors = []
        if path == policy.STATIC and rows:
            try:
                neighbors = _ospf_neighbors()
            except ValueError:
                pass  # An unavailable daemon does not prevent editing its saved neighbors.
        if path in (policy.KEY, policy.CHAIN):
            key_status, chains = _key_status(data[policy.KEY], data[policy.CHAIN])
        cache = _cache_status(rows) if path == filters.RPKI else {}
        elections = None
        if path == policy.ID and any("id" not in row for row in rows):
            try:
                elections = identity.snapshot(_run)
            except (OSError, ValueError):
                pass
        candidate = {}
        if path in (multicast.BSR, multicast.RP) and any(not r["disabled"] for r in rows):
            for name in {r["instance"] for r in rows if not r["disabled"]}:
                instance = plan.index[multicast.INSTANCE][name]
                daemon = plan.daemon[multicast.INSTANCE, instance[".id"]]
                try:
                    candidate[name] = multicast.candidate_status(path, _show, daemon, instance.get("vrf", "default"))
                except (OSError, ValueError):
                    pass
        if path == policy.SETTINGS:
            settings = _public(path, rows[0]) if rows else {".id": "*1", **policy.DEFAULTS[path]}
            settings["single-process"] = False
            processes = [name for name in ("zebra", *PROTOCOLS, "bfdd", "ldpd", "pimd", "pim6d") if _running(name)]
            settings["routing-processes"] = ",".join(processes)
            settings["process-count"] = len(processes)
            try:
                details = []
                settings["policy-rules"] = views.policy_rules(_run, details)
                settings["policy-rule-detail"] = "\n".join(details)
            except ValueError:
                pass
            return [settings]
        if path == policy.VPLS:
            return vpls.read(rows)
        if path in policy.LDP_FILTERS:
            rows = sorted(rows, key=lambda r: r["sequence"])
        for row in rows:
            daemon = plan.daemon[path, row[".id"]]
            state = "daemon running" if _running(daemon) else "pending daemon start"
            entry = {**_public(path, row), "state": "disabled" if row["disabled"] else state}
            if row.get("instance") in candidate and not row["disabled"]:
                entry.update(candidate[row["instance"]])
            if path in (policy.INSTANCE, policy.ROUTER, policy.RIP_INSTANCE, filters.RPKI, multicast.INSTANCE, multicast.GMP):
                entry.setdefault("vrf", "default")
            if path == policy.STATIC and not row["disabled"]:
                adjacent = next((n for n in neighbors if n.get("address") == row["address"] and
                                 ("interface" not in row or n.get("interface", "").split(":")[0] == row["interface"])), {})
                for field, source in (("adjacency-state", "state"), ("router-id", "router-id"), ("uptime", "adjacency")):
                    if source in adjacent:
                        entry[field] = adjacent[source]
            if path == policy.KEY:
                entry.update(key_status[row[".id"]])
            if path == policy.CHAIN:
                entry.update(chains[row["name"]])
                entry["interfaces"] = ",".join(r["interfaces"] for r in data[RIP] if not r["disabled"]
                                                 and r.get("key-chain") == row["name"])
            if path == policy.ID:
                entry.update(identity.election_status(row, elections))
            if path == filters.RPKI and not row["disabled"]:
                entry.update(cache.get((entry["vrf"], row["address"], row["port"], row["preference"]), {}))
                timers = ("refresh-interval", "retry-interval", "expire-interval")
                if all("active-" + field in entry for field in timers):
                    entry["timers-in-sync"] = all(entry["active-" + field] == row[field] for field in timers)
            if path == policy.INSTANCE:
                entry["peers"] = next((r["peers"] for r in live if r["vrf"] == "default"), 0)
            if path == policy.VPN:
                entry["label-allocation-policy"] = "auto"
            if path in (policy.LDP, policy.LDP_INTERFACE):
                entry["afi"] = "ipv4"
            if path in policy.LDP_FILTERS:
                entry["afi"] = "ipv4"
                entry["vrf"] = "main"
                entry["unmatched"] = "deny" if any(not r["disabled"] for r in rows) else "unfiltered"
            if path == policy.LDP_INTERFACE:
                root = Path("/proc/sys/net/mpls")
                try:
                    entry["platform-labels"] = int((root / "platform_labels").read_text())
                    entry["input"] = (root / "conf" / row["interface"] / "input").read_text().strip() == "1"
                except OSError:
                    entry["state"] = "disabled" if row["disabled"] else "kernel interface unavailable"
            result.append(entry)
        if path == policy.INSTANCE:
            # Preserve visibility of implicit or administrator-managed instances.
            result.extend({**r, "dynamic": True, "state": "observed"} for r in live
                          if not data[path] or r["vrf"] != "default")
        return result
    sources = {
        SESSION: lambda: _bgp(False),
        "routing/ospf/neighbor": _ospf_neighbors,
        "routing/ospf/interface": _ospf_interfaces,
        "routing/rip/route": _rip_routes,
        "routing/rip/neighbor": _rip_neighbors,
        "routing/bfd/session": _bfd,
        "mpls/ldp/neighbor": lambda: _ldp("neighbor"),
    }
    if path not in sources:
        raise ValueError("Unknown routing table")
    return sources[path]()
