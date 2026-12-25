# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Typed OpenROS routing adapters for FRR and the kernel MPLS data plane.

The caller applies the OpenROS Safe Mode guard to changes. Only typed protocol
commands reach vtysh. Administrator configuration outside the managed block
is preserved. A change goes to the running daemons at once. FRR starts by
itself with the first protocol, unless the administrator has disabled it.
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
import threading
import time
from contextlib import contextmanager, nullcontext, suppress
from copy import deepcopy
from datetime import datetime, timedelta

from openros_storage import _read
import openros_routing_policy as policy
import openros_routing_identity as identity
import openros_routing_filters as filters
import openros_routing_live as live
import openros_routing_match as match
import openros_routing_isis as isis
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
SECRET_FIELDS = {policy.KEY: {"key"}, BGP: {"tcp-md5-key"}, OSPF: {"auth-key"}, RIP: {"password"}}
SCHEMAS = {
    **policy.SCHEMAS,
    **views.SCHEMAS,
    **filters.SCHEMAS,
    **multicast.SCHEMAS,
    **isis.SCHEMAS,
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
    **mpls.SCHEMAS,
}

# The menus whose optional numbers and switches can be unset.
CLEARS = policy.SPECS.keys() - {policy.KEY, policy.VPLS, policy.SETTINGS}

CONFIG = Path("/etc/frr/frr.conf")
LOCK = Path("/run/openros-routing.lock")
_WAITS = threading.local()
LOG = Path("/run/openros-frr.log")
DEFAULT = {".id": "*1", "name": "default", "disabled": False}
BEGIN = "! BEGIN OpenROS managed routing\n"
END = "! END OpenROS managed routing\n"
RECORD = "! OpenROS row "
PROTOCOLS = {"bgpd": "bgp", "ospfd": "ospf", "ospf6d": "ospf6", "ripd": "rip", "ripngd": "ripng", "isisd": "isis"}


def _running(daemon):
    try:
        pid = Path(f"/run/frr/{daemon}.pid").read_text().strip()
        return pid.isdecimal() and Path(f"/proc/{pid}/comm").read_text().strip() == daemon
    except OSError:
        return False


def _service():
    settings = Path("/etc/openros/config.json")
    config = json.loads(_read(settings)) if settings.exists() else {}
    active = [name for name in ("zebra", "bgpd", "ospfd", "ospf6d", "ripd", "ripngd", "isisd", "bfdd", "ldpd", "pimd", "pim6d")
              if _running(name)]
    return {".id": "*1", "name": "FRR", "running": "zebra" in active,
            "enabled": bool(config.get("frr_enabled")), "daemons": ",".join(active)}


def _run(argv, timeout=8, env=None):
    try:
        reply = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                               env={**(env or {}), "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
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
    data = _show("bgpd", "show bgp vrf all summary json")
    by_vrf = {}
    rows = []
    details, bindings = {}, {}
    if not instances and data:
        try:
            details = _show("bgpd", "show bgp vrf all neighbors json")
        except ValueError:
            pass
        try:
            bindings = (plan or policy.Plan(_startup()[3])).bgp_effective
        except (OSError, ValueError):
            pass
    for afi, summary in ((afi, summary) for found in data.values() if isinstance(found, dict) for afi, summary in found.items()):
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
            candidate = bindings.get((vrf, ipaddr), {})
            if (candidate and candidate.get("remote-as", peer.get("remoteAs")) == peer.get("remoteAs")
                    and candidate["as"] == peer.get("localAs", local)):
                configured = candidate
            live = (details.get(vrf) or {}).get(ipaddr)
            if isinstance(live, dict) and live.get("remoteAs") == peer.get("remoteAs"):
                info = live
            rows.append(_item((vrf, afi, ipaddr), {
                "name": peer.get("hostname") or ipaddr, "remote-address": ipaddr,
                "remote-as": peer.get("remoteAs") or None, "local-as": peer.get("localAs", local),
                "state": peer.get("state"), "uptime": peer.get("peerUptime"),
                "prefix-count": peer.get("pfxRcd"), "afi": afi, "vrf": vrf,
                **_session_fields(info, afi, configured)}))
    for vrf, entry in by_vrf.items():
        entry["peers"] = len(entry["peers"])
        rows.append(_item(vrf, entry))
    return rows


def _session_action(verb, attrs):
    """Persist an administrative stop through the same change as a managed peer."""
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
    name = old.bgp_effective[row["vrf"], row["remote-address"]]["name"]
    target = next(r for r in data[BGP] if r["name"] == name)
    if row["stopped"] != bool(target.get("session-stopped")):
        raise ValueError("The peer's administrative state differs from the managed configuration")
    stop, follow = verb == "stop", None
    if stop != row["stopped"]:
        if stop:
            target["session-stopped"] = True
        else:
            target.pop("session-stopped")
        follow = _switch(original, before, after, old, data)
    return {".id": row[".id"], "remote-address": row["remote-address"], "stopped": stop}, follow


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
    said = _vty("ldpd", "show running-config") if _running("ldpd") else ""
    if not re.search(r"(?m)^mpls ldp\s*$", said):
        return []
    # ldpd has a label for the routes of both families, also when it speaks to nobody about one of them.
    spoken = set(re.findall(r"(?m)^ address-family (ipv[46])\s*$", said))
    lines = _vty("ldpd", "show mpls ldp binding")
    rows = []
    for line in lines.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] not in spoken:
            continue
        try:
            prefix = str(ip.ip_network(fields[1]))
            # FRR reports AF, destination, LSR ID of the peer, local and remote labels, use flag.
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
        found = BEGIN + block + END

        def text(**options):
            try:
                return _render(data, policy.Plan(data, **options))
            except policy.ldp.Apart:
                return ""  # rules that meant something else in an older release
        if found not in (text(), _legacy_render(data)):
            # Prior releases rendered OSPFv3 area bindings, some PIM directives, label
            # filters and community patterns differently. Accept only exact old output.
            older = [text(), *(text(**{name: True}) for name in ("legacy_wires", "legacy_links", "legacy_labels", "legacy_external",
                                                                 "legacy_cache", "legacy_protocols"))]
            if found not in older and found not in map(filters.older_patterns, older):
                raise ValueError("OpenROS routing block was edited externally")
            policy.ldp.settle(data)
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
        pattern = r"link-params|(?:ip\s+)?router-id|(?:ip|ipv6)\s+protocol\s+ospf6?"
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
               for _, first, _ in policy.LDP_FILTERS.values() for name in (first, first.replace("4", "6"))):
            return True
        pattern = r"mpls\s+ldp|l2vpn\s+\S+\s+type\s+vpls|member\s+pseudowire"
    else:
        pattern = r"router\s+" + PROTOCOLS[daemon]
        if daemon == "ospfd":
            pattern += r"|ip\s+ospf|key\s+chain\s+ORO_\S+"
        elif daemon == "ospf6d":
            pattern += r"|ipv6\s+ospf6|ipv6\s+prefix-list\s+ORO_\S+"
        elif daemon == "bgpd":
            pattern += (r"|(?:ip|ipv6)\s+prefix-list\s+OR[GNP]?_\S+|route-map\s+OR(?:[BMSTUV]|V6)_\S+|rpki"
                        r"|bgp\s+as-path\s+access-list\s+ORA_\S+"
                        r"|bgp\s+(?:community|extcommunity|large-community)-list\s+(?:standard|expanded)\s+OR[CELX]_\S+")
        elif daemon == "ripd":
            pattern += r"|key\s+chain\s+ORK_\S+|ip\s+rip|access-list\s+ORRIP_COST|ip\s+prefix-list\s+ORR4_\S+"
        elif daemon == "isisd":
            pattern += r"|(?:ip|ipv6)\s+router\s+isis|isis"
        elif daemon == "ripngd":
            pattern += r"|ipv6\s+ripng|ipv6\s+access-list\s+ORRIP_COST|ipv6\s+prefix-list\s+ORR6_\S+"
    return re.search(r"^[ \t]*(?:" + pattern + r")(?:\s|$)", external, re.M | re.I)


def _preflight(plan):
    # Parse just the managed fragment, never another administrator's file.
    if plan.commands and not live.feed(policy.render(plan.commands), _run, check=True):
        raise ValueError("FRR does not accept this configuration")


def _labelled(plan):
    """The interfaces that LDP works on."""
    return {cmd.context[2].removeprefix("interface ") for cmd in plan.commands
            if cmd.daemon == "ldpd" and len(cmd.context) == 3 and cmd.context[2].startswith("interface ")}


def _room(plan, held=False):
    """Linux has room for no label at first, and refuses those of ldpd then."""
    if _labelled(plan) and (mpls.SYS / "platform_labels").exists():
        with nullcontext() if held else vpls.network_lock():
            mpls.allot()


def _carry(plan):
    _room(plan)
    mpls.carry(_labelled(plan))


def _commit(original, text):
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


def _switch(original, before, after, old, data, held=False):
    """Save a new set of rows and bring the running daemons to it. held: whether the caller has the network lock.

    Returns what is left to do without the locks, which a start of FRR takes itself: nothing, or the service action
    together with both texts of the configuration file."""
    new = policy.Plan(data)
    for daemon in {cmd.daemon for cmd in [*new.commands, *old.commands]}:
        if _external_conflict(daemon, before + after):
            raise ValueError("This protocol is also present outside the managed FRR block")
    changed = new.commands != old.commands
    if changed:
        _preflight(new)
        _room(new, held)
    if before and not before.endswith("\n"):
        before += "\n"
    text = before + _render(data, new) + after
    _commit(original, text)
    if not changed:
        return None
    mpls.carry(_labelled(new), held)
    if not _running("zebra"):
        return ("enable", original, text) if _wanted(new) else None
    if any(not _running(daemon) for daemon in {cmd.daemon for cmd in new.commands}):
        return "restart", original, text
    commands = live.steps(old.commands, new.commands)
    try:
        understood = live.feed(policy.render(commands), _run)
        for command in live.afterwards(commands) if understood else ():
            _run(["/usr/bin/vtysh", "-c", command])
    except ValueError:
        understood = False
    return None if understood else ("restart", original, text)


def _frr(verb):
    """Start or restart FRR. Safe Mode has let the change pass that needs it, and the command has to know that."""
    from openros_safemode import environment
    _run(["/usr/local/bin/openros", "service", "frr", verb], timeout=45, env=environment())


def _wanted(plan):
    """Whether FRR has to start for a configuration. An administrator who disabled the service keeps it stopped."""
    settings = Path("/etc/openros/config.json")
    if settings.exists() and "frr_enabled" in json.loads(_read(settings)):
        return False
    return any(cmd.context and not cmd.context[0].startswith(("route-map ", "key chain ")) for cmd in plan.commands)


def _follow(action, original, text):
    """Start or restart FRR after a change, and go back to the previous configuration when it does not accept it."""
    def service(verb):
        size = LOG.stat().st_size if LOG.exists() else 0
        _frr(verb)
        with LOG.open("rb") as log:
            log.seek(size)
            # vtysh goes on after a command that it cannot parse, and only says so.
            return not re.search(rb"processing failure|^\s*% (?:Unknown|Ambiguous|Command incomplete)", log.read(), re.M)
    try:
        if service(action):
            return
    except ValueError:
        pass
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if _read(CONFIG).decode() == text:
            _persist(original)
            _carry(policy.Plan(_startup()[3]))
    if action == "restart":
        service(action)
    raise ValueError("FRR did not accept the change. The previous configuration is back in use.")


def guard_igmp_proxy():
    """Called under openros-network.lock before starting the IGMP proxy."""
    saved = _read(CONFIG).decode() if CONFIG.exists() else ""
    if _running("pimd") or _external_conflict("pimd", saved):
        raise ValueError("Remove the PIM instance and the joins of IGMP groups before using the IGMP proxy")


def release_multicast():
    """pimd keeps the multicast routes of Linux after its last row is gone. FRR starts without it when it has none.
    Called without locks before the IGMP proxy starts."""
    saved = _read(CONFIG).decode() if CONFIG.exists() else ""
    if _running("pimd") and not re.search(r"(?m)^\s*(ip (pim|igmp)|router pim)(\s|$)", saved):
        _frr("restart")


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
    """Refresh elected IDs and interface matches, and migrate previously generated RTR syntax offline."""
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if _running("watchfrr") or _running("zebra"):
            # A restart. The rows are settled already, and only the kernel may lack something.
            with suppress(ValueError):
                _carry(policy.Plan(_startup()[3]))
            return
        original, before, after, data = _startup()
        if BEGIN not in original:
            mpls.carry(set())
            return
        match.settle(policy.active(data), _run)
        multicast.check_bindings(policy.active(data))
        _check_nbma_bindings(policy.active(data)[policy.STATIC])
        identity.refresh(policy.active(data)[policy.ID], _run)
        plan = policy.Plan(data)
        _carry(plan)
        updated = before + _render(data, plan) + after
        if updated == original:
            return
        if any(_external_conflict(daemon, before + after) or _running(daemon)
               for daemon in {command.daemon for command in plan.commands}):
            raise ValueError("Cannot refresh managed routing while another configuration or daemon is active")
        _preflight(plan)
        _commit(original, updated)


def _starting():
    """Whether FRR is on its way up or down. Its script stays until the daemons have read the configuration."""
    for path in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            if b"/frrinit.sh\0" in path.read_bytes():
                return True
        except OSError:
            continue  # the process ended
    return False


def rematch(patience=25):
    """Follow a change of addresses, interfaces or interface lists in the templates that name them.

    An address often comes while FRR starts at boot. Some daemons are not there yet then, which must not start FRR a
    second time, and the others may already have read the file. So this waits for the end of a start and looks again."""
    end = time.monotonic() + patience
    while True:
        with LOCK.open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            original, before, after, previous = _startup()
            if not any(previous[path] for path in (*policy.MATCHED, *policy.TAKERS)) and not any(
                    "waiting" in row for rows in previous.values() for row in rows):
                return
            data = deepcopy(previous)
            match.settle(policy.active(data), _run)
            _awake(data, _once(_run))
            if data == previous:
                return
            if not _starting() or time.monotonic() >= end:
                follow = _switch(original, before, after, policy.Plan(previous), data)
                break
        time.sleep(.2)
    if follow:
        _follow(*follow)


def follow_list(old, new):
    """An interface list has another name, or it is gone and only its number is left. Say so in the rows that name it.

    Other members need nothing here: openros_routing_follow sees that change and calls rematch()."""
    if not old or old == new or not CONFIG.exists():
        return
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        original, before, after, previous = _startup()
        data = deepcopy(previous)
        for path in policy.MATCHED:
            for row in data[path]:
                key = "interface" if path == policy.LDP_INTERFACE else "interfaces"
                names = row.get(key, "").split(",")
                if old in names:
                    row[key] = ",".join(new if name == old else name for name in names)
        if data == previous:
            return
        match.settle(policy.active(data), _run)
        _awake(data, _once(_run))
        follow = _switch(original, before, after, policy.Plan(previous), data)
    if follow:
        _follow(*follow)


@contextmanager
def patience():
    """Keep a row that cannot run yet, and rows whose instance or area goes away. They wait until they can.

    The console, REST and WinBox work so, as the original does. Any other caller gets an error and no change."""
    before, _WAITS.on = getattr(_WAITS, "on", False), True
    try:
        yield
    finally:
        _WAITS.on = before


def waits(path):
    return getattr(_WAITS, "on", False) and path in policy.SPECS and path != policy.VPLS


def _once(run):
    """The answers of one moment. Several plans are tried for one change."""
    known = {}

    def ask(argv, **options):
        if tuple(argv) not in known:
            known[tuple(argv)] = run(argv, **options)
        return known[tuple(argv)]
    return ask


def _ready(path, data, row, run):
    """What only the running system can tell about a row that is to run."""
    if row["disabled"]:
        return
    if path == policy.STATIC:
        _check_nbma_bindings([row])
    if path in (multicast.INSTANCE, multicast.TEMPLATE, multicast.GMP):
        multicast.check_bindings(policy.active(data), (path, row[".id"], row.get("name")))
    if path in (policy.VPN, filters.RPKI) and row.get("vrf", "default") != "default":
        from openros_network import load
        if load()["links"].get(row["vrf"], {}).get("kind") != "vrf":
            raise ValueError("Create the managed VRF before enabling this routing service")


def _named(path, row):
    """The rows that a row names, as (table, name)."""
    for (table, field), target in policy.REFERENCES.items():
        if table == path:
            for name in str(row.get(field) or "").split(","):
                if re.match(r"[A-Za-z_]", name):
                    yield target, name


def _leave_alone(data, path, name):
    """Let the rows wait that run only as long as the row of that name does, and what needs those."""
    queue = [(path, name)]
    while queue:
        gone = queue.pop()
        for table, rows in data.items():
            for row in rows:
                if "waiting" not in row and gone in _named(table, row):
                    row["waiting"] = _inactive(*gone)
                    if "name" in row:
                        queue.append((table, row["name"]))


# The settings that name a filter chain or a selection chain.
CHAINED = {policy.FILTER: ("input-filter", "output-filter", "import-filter", "export-filter", "in-filter", "out-filter",
                           "l1-out-filter", "l2-out-filter", "do-where"),
           policy.filters.SELECT: ("output-selection-policy", "export-select", "out-select", "l1-out-select", "l2-out-select")}


def _release(data, path, row):
    """Let what needs a filter rule, or a list that rules name, wait after it went away. True when there is something."""
    name, found = row.get("chain") or row.get("set") or row.get("name"), False
    if path == policy.LDP:
        for user in (user for table in (policy.LDP_INTERFACE, policy.LDP_NEIGHBOR, *policy.LDP_FILTERS) for user in data[table]):
            if "waiting" not in user and not user["disabled"]:
                user["waiting"], found = "there is no LDP instance that works", True
        return found
    for table, rows in data.items():
        for user in rows:
            if "waiting" in user or user["disabled"]:
                continue
            if path in CHAINED:
                used = any(user.get(field) == name for field in CHAINED[path])
            elif table == policy.FILTER:
                used = path == policy.filters.RPKI and "rpki" in user["rule"] or bool(
                    name and re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w.-])", user["rule"]))
            else:
                used = any(user.get(field) == name for field, listed in policy.LISTS.items() if listed == path)
            if not used:
                continue
            found = True
            user["waiting"] = f"what it needs from {path} is not there"
            if table in CHAINED:
                _release(data, table, user)
            elif "name" in user:
                _leave_alone(data, table, user["name"])
    return found


def _inactive(path, name):
    return f"the {path.rpartition('/')[2]} {name} is not active"


def _lacks(data, path, row):
    """What a row has to wait for, as far as the other rows tell."""
    if lack := policy.lacking(path, row):
        return lack
    for target, name in _named(path, row):
        found = next((other for other in data[target] if other.get("name") == name), None)
        if found is None and (target == policy.CHAIN or (target, name) in ((policy.TEMPLATE, "default"), (policy.ID, "main"))):
            continue  # these work without a row of their own
        if found is None or "waiting" in found or found["disabled"] and not row["disabled"]:
            return _inactive(target, name)
    return None


def _follow_name(data, path, old, new):
    """Another name for a row goes to every row that names it."""
    for (table, field), target in policy.REFERENCES.items():
        if target == path:
            for row in data[table]:
                names = str(row.get(field) or "").split(",")
                if old in names:
                    row[field] = ",".join(new if name == old else name for name in names)


def _try(data, run, checks=()):
    for path, row in checks:
        if path == policy.ID:
            identity.refresh([row], run)
    policy.ldp.settle(data)
    match.settle(policy.active(data), run)
    plan = policy.Plan(data)
    for path, row in checks:
        _ready(path, data, row, run)
    return plan


def _awake(data, run):
    """Start the rows that no longer have to wait."""
    again = True
    while again:
        again = False
        for path in policy.SPECS:
            for row in data[path]:
                if row.get("waiting", policy.ldp.APART) == policy.ldp.APART:
                    continue  # policy.ldp.settle() starts that one
                reason = row.pop("waiting")
                try:
                    if lack := _lacks(data, path, row):
                        raise ValueError(lack)
                    _try(data, run, [(path, row)])
                    again = again or "waiting" not in row
                except ValueError as error:
                    row["waiting"] = (str(error) or reason)[:256]


def _new_row(path, fields):
    if path not in (policy.KEY, policy.VPLS, policy.SETTINGS):
        optional = {field.lstrip("?#") for field in policy.SPECS[path].split() if not field.startswith(("*", "!"))}
        fields = {k: v for k, v in fields.items()
                  if v != "" or k not in optional and not waits(path) or k in ("redistribute", "comment")}
    if path == policy.ID:
        fields.pop("dynamic-id", None)
        if fields.get("id") in ("", "auto", "dynamic"):
            fields.pop("id")
    if path == policy.KEY:
        for key in ("valid-from", "valid-till"):
            if fields.get(key) in ("", "none", "infinite"):
                fields.pop(key)
    lack = policy.lacking(path, fields) if waits(path) else None
    if lack:
        fields["waiting"] = lack
    try:
        row = policy.canonical(path, fields)
    except policy.Inconsistent as error:
        if not waits(path):
            raise
        row = policy.canonical(path, {**fields, "waiting": str(error)})
    if row.get("vrf") == "default" and path != policy.VPN:
        del row["vrf"]
    if path == policy.ID and "waiting" not in row:
        try:
            identity.refresh([row], _run)
        except ValueError as error:
            if not waits(path):
                raise
            row["waiting"] = str(error)
    return row


def _together(path, before, after):
    """Refuse a change after which FRR cannot tell the rules of a label filter apart. With patience() the rule waits instead."""
    late, early = ({row[".id"] for row in data[path] if row.get("waiting") == policy.ldp.APART} for data in (after, before))
    if late - early and not waits(path):
        raise ValueError(policy.ldp.APART)


def _managed_change(path, verb, attrs, held=False):
    original, before, after, previous = _startup()
    if path == policy.VPLS:
        if _external_conflict("ldpd", before + after):
            raise ValueError("Existing external LDP or VPLS configuration cannot be adopted")
    if path in policy.LDP_FILTERS:
        if _external_conflict("ldpd", before + after):
            raise ValueError("LDP or a reserved label ACL is already configured outside OpenROS")
    data = deepcopy(previous)
    rows = data[path]
    attrs = dict(attrs)
    if verb == "move":
        _move(path, rows, attrs)
        if path in policy.MATCHED:
            # Another row can be the first one now that has an interface.
            match.settle(policy.active(data), _run)
        if path in policy.LDP_FILTERS:
            policy.ldp.settle(data)
            _together(path, previous, data)
        return {".id": attrs[".id"]}, _switch(original, before, after, policy.Plan(previous), data, held)
    if match.KEPT & attrs.keys():
        raise ValueError("These values follow from interfaces, networks and address lists")
    if "*name" in policy.SPECS[path].split() and not attrs.get("name", verb != "add"):
        raise ValueError("The name cannot be empty, because other items refer to it")
    if path == policy.TEMPLATE and attrs.get(".id") == DEFAULT[".id"]:
        if verb in ("remove", "disable", "enable"):
            raise ValueError("The default template always exists")
        if not any(r[".id"] == DEFAULT[".id"] for r in rows):
            # The built-in template is stored as soon as something in it is set.
            rows.insert(0, dict(DEFAULT))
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
        if path == multicast.RP and verb in ("add", "set"):
            multicast.rp_timers(attrs, policy._duration)
        if path == multicast.GMP and attrs.get("interfaces") and "vrf" not in attrs:
            attrs["vrf"] = multicast.home(attrs["interfaces"])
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
        if path == policy.INSTANCE:
            # A peer without filters exchanges routes, as it does on the original.
            attrs.setdefault("ebgp-requires-policy", False)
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
        if attrs.get("name", old.get("name")) != old.get("name"):
            _follow_name(data, path, old.get("name"), attrs["name"])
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
            new = _new_row(path, {**{k: v for k, v in old.items() if k not in match.KEPT and k != "waiting"}, **attrs})
            rows[rows.index(old)] = new
    if path == policy.FILTER and new and not new["disabled"] and (name := policy.filters.language.circle(rows, new)):
        raise ValueError(f"the jump to '{name}' closes a circle of chains")
    run = _once(_run)
    proposed = _arrange(path, data, new, None if verb == "add" else old, run)
    if (not waits(path) or new and "waiting" in new) and (unmet := proposed.chains.unmet - policy.Plan(previous).chains.unmet):
        # On the console a chain may be empty, and then it rejects. A mistake in a rule must not empty one that is in use.
        raise ValueError(new and new.get("waiting") or "A referenced filter chain is missing or empty: " + min(unmet))
    _awake(data, run)
    if path in policy.LDP_FILTERS and new and not new["disabled"]:
        _together(path, previous, data)
    if path in multicast.SPECS and any(c.daemon == "pimd" for c in proposed.commands):
        import openros_redundancy as redundancy
        if redundancy._load()["tables"][redundancy.PROXY][0]["enabled"] or redundancy._running(redundancy.PROXY):
            raise ValueError("Disable IGMP proxy before enabling PIM or IGMP joins")
    if path == BGP:
        mpls.bgp.check_frr(policy.active(data)[BGP])
    if path == policy.VPLS:
        vpls.prepare_change(previous[path], data[path])
    follow = _switch(original, before, after, policy.Plan(previous), data, held)
    if path == policy.VPLS:
        vpls.follow(previous[path], data[path])
    return (_public(path, new) if new else {".id": ident, "removed": True}), follow


def _arrange(path, data, new, old, run):
    """The plan with the changed row, which waits when it cannot run. Without patience() that is an error instead."""
    patient = waits(path)
    runs = new is not None and not new["disabled"] and "waiting" not in new
    if patient and not runs and old and "name" in old and "waiting" not in old and not old["disabled"]:
        _leave_alone(data, path, old["name"])
    try:
        lack = _lacks(data, path, new) if patient and new and "waiting" not in new else None
        if lack:
            raise ValueError(lack)
        return _try(data, run, [(path, new)] if new and "waiting" not in new else ())
    except ValueError as error:
        if patient and not runs and old and _release(data, path, old):
            return _try(data, run)
        if not patient or new is None or "waiting" in new:
            raise
        new["waiting"] = str(error)[:256]
        try:
            return _try(data, run)
        except ValueError:
            # What runs now needs this row as it was.
            raise error from None


def _arranged(path, rows):
    """Filter rules in the order FRR tries them. Each chain keeps the places that its rules have in the table."""
    if path != policy.FILTER:
        return rows
    chains = {}
    for row in sorted(rows, key=lambda r: r["sequence"]):
        chains.setdefault(row["chain"], []).append(row)
    return [chains[row["chain"]].pop(0) for row in rows]


def _move(path, rows, attrs):
    if set(attrs) != {".id", "destination"}:
        raise ValueError("Select an entry and a destination or end")
    numbered = path == policy.FILTER or path in policy.LDP_FILTERS
    rows[:] = sorted(rows, key=lambda row: row["sequence"]) if path in policy.LDP_FILTERS else _arranged(path, rows)
    chosen = next((row for row in rows if row[".id"] == attrs[".id"]), None)
    target = attrs["destination"]
    if chosen is None or target != "end" and target not in (row[".id"] for row in rows):
        raise ValueError("Routing entry not found")
    if target != chosen[".id"]:
        rows.remove(chosen)
        rows.insert(len(rows) if target == "end" else [row[".id"] for row in rows].index(target), chosen)
    if numbered:
        mine = [row for row in rows if row.get("chain") == chosen.get("chain")]
        numbers = sorted({row["sequence"] for row in mine})
        if len(numbers) < len(mine):
            numbers = [10 * place for place in range(1, len(mine) + 1)]
        for row, number in zip(mine, numbers):
            row["sequence"] = number


def secrets_of(path, ident):
    """The keys of one item, for the history of changes. None when there is no such item. Never sent to a client."""
    row = next((row for row in _startup()[3].get(path, ()) if row[".id"] == ident), None)
    return None if row is None else {key: row[key] for key in SECRET_FIELDS.get(path, ()) if row.get(key)}


def _public(path, row):
    private = SECRET_FIELDS.get(path, ())
    if path == BGP:
        row = {**row, "tcp-md5-configured": bool(row.get("tcp-md5-key"))}
    if path == multicast.RP and row["interval"] <= 26214:
        return {**row, "holdtime": str(multicast.rp_holdtime(row["interval"])) + "s"}
    if path == policy.SETTINGS:
        private = ("disabled",)
    if path == policy.FILTER:
        private = ("listed",)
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
        _frr(verb)
        return _service()
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if path == SESSION:
            result, follow = _session_action(verb, attrs)
        elif path in (policy.VPLS, BGP) or path in multicast.SPECS:
            # Always acquire the network lock after the routing writer lock.
            # The reconciler only needs the network lock and atomic config reads.
            with vpls.network_lock():
                result, follow = _managed_change(path, verb, attrs, held=True)
        else:
            result, follow = _managed_change(path, verb, attrs)
    if follow:
        _follow(*follow)
    return result


def _key_status(keys, chains):
    now = datetime.now().replace(microsecond=0)
    key_status, chain_status = {}, {}
    # A key also makes a chain that has no entry of its own.
    known = {chain["name"] for chain in chains}
    for chain in [*chains, *({"name": name, "disabled": False} for name in sorted({k["chain"] for k in keys} - known))]:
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
        observed = filters.sessions(_show, [row for row in rows if "waiting" not in row], _item)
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
    if path in (views.LSA, views.RIP, filters.SESSION) or path in multicast.VIEWS or path in isis.VIEWS:
        data = policy.active(_startup()[3])
        if path in isis.VIEWS:
            return isis.read(path, _show, _item, data, lambda daemon, command: _vty(daemon, command) if _running(daemon) else "")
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
        saved, data = data, policy.active(data)
        result = []
        live = _bgp(True) if path == policy.INSTANCE else []
        rows = saved[path]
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
        if path in (multicast.BSR, multicast.RP):
            for name in {r["instance"] for r in data[path] if not r["disabled"]}:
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
        rows = _arranged(path, rows)
        idle = policy.filters.language.idle(plan.rows[path]) if path == policy.FILTER else {}
        for row in rows:
            if row[".id"] in idle:
                row = {**row, "waiting": f"the chain {idle[row['.id']]} has no rule that works, so this one rejects"}
            if "waiting" in row:
                result.append({**_public(path, row), "state": "disabled" if row["disabled"] else "waiting"})
                continue
            daemon = plan.daemon.get((path, row[".id"]), "bgpd")
            state = "daemon running" if _running(daemon) else "pending daemon start"
            entry = {**_public(path, row), "state": "disabled" if row["disabled"] else state}
            if row.get("instance") in candidate and not row["disabled"]:
                entry.update(candidate[row["instance"]])
            if path in (policy.INSTANCE, policy.ROUTER, policy.RIP_INSTANCE, filters.RPKI, multicast.INSTANCE, multicast.GMP, isis.INSTANCE):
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
                entry["interfaces"] = ",".join(r.get("interfaces", "all") for r in data[RIP] if not r["disabled"]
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
                entry["afi"] = ",".join(policy.ldp.families(row, next(iter(data[policy.LDP]), {})))
            if path in policy.LDP_FILTERS:
                entry["afi"] = "ip,ipv6" if "prefix" not in row else "ipv6" if ":" in row["prefix"] else "ip"
                entry["vrf"] = "main"
                entry["unmatched"] = "permit"
            if path == policy.LDP_INTERFACE:
                root, ports = Path("/proc/sys/net/mpls"), policy.ldp.devices(row)
                try:
                    entry["platform-labels"] = int((root / "platform_labels").read_text())
                    if ports:
                        entry["input"] = all((root / "conf" / port / "input").read_text().strip() == "1" for port in ports)
                    elif not row["disabled"]:
                        entry["state"] = "no interface"
                except OSError:
                    entry["state"] = "disabled" if row["disabled"] else "kernel interface unavailable"
            result.append(entry)
        if path == policy.LDP_NEIGHBOR:
            result = policy.ldp.neighbors(result, policy.ldp.sessions(_vty, _item) if _running("ldpd") else [])
        if path == policy.TEMPLATE:
            if not any(r.get("name") == "default" for r in rows):
                result.insert(0, {**DEFAULT, "state": "built in"})
            result = [{**r, "default": True} if r[".id"] == DEFAULT[".id"] else r for r in result]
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
    }
    if path not in sources:
        raise ValueError("Unknown routing table")
    return sources[path]()
