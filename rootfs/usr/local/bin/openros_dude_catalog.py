# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Passive Dude inventory, topology, local chart expressions and event rules."""
import ipaddress as ip
import hashlib
import json
from pathlib import Path
import re
import socket
import math
import statistics
import time
from datetime import datetime
from urllib.parse import urlsplit

import openros_discovery as discovery
import openros_dude_mibs as mibs
import openros_dude_monitor as monitor
import openros_extras as extras
import openros_logging as logging
import openros_provider as provider
import openros_script as script

DEVICE = "dude/devices/device"
TYPES, GROUPS, MAC = ("dude/devices/" + key for key in ("device-type", "device-group", "mac-mapping"))
LINK, LINKS = "dude/links/link", "dude/links/link-type"
FILES, FUNCTIONS, RULES, TOOLS = "dude/files", "dude/functions", "dude/syslog-rules", "dude/tools"
MAPS = "dude/network-maps/network-map"
ELEMENTS, PASSIVE = MAPS + "-elements", "dude/network-maps/discoveries"
NEIGHBORS, BOARD = "dude/routeros-info/neighbors", "dude/routeros-info/routerboard"
HEALTH, LEASES = "dude/routeros-info/health", "dude/routeros-info/dhcp-leases"
NETWORKS = "dude/networks"
EDIT = "add set remove"

SCHEMAS = {
    DEVICE: (provider.EDIT, "*name *addresses type ?disabled comment dns-names snmp-profile parents custom-field-1 custom-field-2 custom-field-3 "
             + monitor.POLL + " !monitoring !status !uptime !active-alarms !groups !source !dynamic "
             "!mac-addresses !interfaces !routeros-board !routeros-connection-status !services !failed-services "
             "!missing-services !service-status !url !?mac-conflict !observations !observation-sources "
             "!routeros-serial-number !routeros-last-refresh"),
    TYPES: (EDIT + " move", "*name image #scale url required-services allowed-services ignored-services "
                  "!devices !image-status !image-size !image-width !image-height !monitored !alarmed"),
    GROUPS: (EDIT, "*name *devices !members !expanded-devices !observed !status !unseen !disabled-members !service-alarms !alerting-devices !maps"),
    MAC: ("", "!address !mac !source-device !source-type !interface !inventory-name !host-name !?conflict !status "
          "!expires-after !state !age !age-source !last-used !last-confirmed"),
    LINKS: (EDIT + " move", "*name interface style #thickness snmp-type snmp-speed snmp-profile ?require-up !state !speed !matched !profile-status !rx-rate !tx-rate"),
    FILES: ("", "!name !type !size !creation-time !modification-time !device-types !devices !network-maps !references !format "
            "!image-status !image-width !image-height !map-elements !overrides"),
    FUNCTIONS: (EDIT, "*name description *code !data-source !unit !last-value"),
    RULES: (provider.EDIT + " move", "source-address regexp topics log-action action notification #minimum-matches #window-seconds #cooldown ?disabled "
                          "!matched !last-match !last-topics !last-action !pending !overruns !notifications-sent !suppressed !status"),
    TOOLS: (EDIT, "*name *device *type command !result !members !status"),
    MAPS: (EDIT, "*name #default-zoom ?enabled probe-interval probe-timeout #probe-down-count ?use-notifications "
                 "notifications label-refresh-interval !status !elements !links !alarms !pending !last-check !networks"),
    ELEMENTS: (EDIT, "*network-map *device label-template shape label-refresh-interval image #image-scale #item-x #item-y "
                     "!label !type !status !style !thickness !dynamic !interface !groups !addresses !services "
                     "!device-type !image-bitmap !speed !rx-rate !tx-rate !service-status !url !parent !source"),
    PASSIVE: (provider.EDIT, "*network-map *network black-list agent device-name-preference mode scan-interval "
                             "?identify-device-types ?add-networks ?add-links ?layer-2-structure ?ppp-links ?graph-services "
                             "?graph-links ?add-serviceless ?disabled !observed !last-refresh"),
    NETWORKS: ("", "!name !subnets !map"),
    NEIGHBORS: ("", "!device !interface !ip-address !ipv6-address !mac-address !identity !platform !version "
                "!board-name !interface-name !software-id !age !uptime !discovered-by !?ipv6 !inventory-name "
                "!host-name !dhcp-server !lease-status !?mac-conflict !unpacking !age-source !state !last-used !last-confirmed"),
    BOARD: ("", "!device !?routerboard !model !vendor !serial-number !firmware-type !factory-firmware "
            "!current-firmware !upgrade-firmware !bios-version !architecture !driver !revision !source !peer !last-refresh !status "
            "!board-identifier !mac-address !address !snapshot-age !?firmware-differs !health-sensors"),
    HEALTH: ("", "!device !name !value !unit !temperature !voltage !current !power-consumption !fan-speed !source !peer !last-refresh !status"),
    LEASES: ("", "!device !address !mac-address !server !status !dynamic !disabled !lease-time !block-access !client-id "
             "!always-broadcast !dhcp-options !dhcp-option-set !comment !active-address !active-mac-address "
             "!active-client-id !active-host-name !active-server !expires-after !last-seen !agent-circuit-id "
             "!agent-remote-id !interface !inventory-name"),
    **mibs.SCHEMAS,
}
DEFAULTS = {
    DEVICE: {"disabled": False}, TYPES: {"scale": 100}, GROUPS: {},
    LINKS: {"style": "solid", "thickness": 1}, FUNCTIONS: {}, TOOLS: {},
    RULES: {"action": "notify", "disabled": False, "source-address": "127.0.0.1"},
    MAPS: {"default-zoom": 100, "enabled": True},
    ELEMENTS: {"label-template": "{name} ({status})", "shape": "rectangle"},
    PASSIVE: {"disabled": False, "add-links": True}, **mibs.DEFAULTS,
}
HINTS = {
    DEVICE: "The built-in local router is read-only. Added devices are identified in existing neighbor caches "
            "by comma-separated unicast IPs. An observed entry is not a reachability test: Monitoring shows the result of the device's services.",
    TYPES: "Use independent lists of named Netwatch services to require, allow or ignore. "
           "Optional HTTPS reference, local Files image (.pbm, text P1, up to 32×32) and scale.",
    GROUPS: "Comma-separated inventory names, local, or group:NAME. Nested groups are expanded once per device. Circular references are rejected.",
    MAC: "Cached ARP, NDP and MNDP observations and active or reserved DHCP bindings. Conflicts compare hardware addresses on the same interface.",
    LINKS: "Style links by interface with solid, dashed or dotted lines of thickness 1–10. "
           "Optional SNMP profile matches ifType and speed in bit/s from a recent loopback refresh. "
           "Without an interface, the first entry whose snmp-type and snmp-speed fit a link applies to it.",
    FILES: "Private Files metadata with inventory references and configured map use. Contents are never returned.",
    FUNCTIONS: "Try avg(cpu-load,5), min, max, sum, delta, first, last, rate, trend, change, count, stdev, median, range or p1 through p99. "
               "Use a measured source or fn-NAME. Windows cover 1–60 frames. Rate measures a counter change per second.",
    RULES: "Match local memory log entries in order. Use accept to notify and stop, passthrough or notify to notify and go on, "
           "count, or discard to hide the entry from later rules. Topics and input memory action are optional filters. "
           "A notification that is defined under Dude Notifications is sent without the text of the log entry.",
    TOOLS: "Choose local, an inventory name, or group:NAME. Queries include addresses, mac, status, groups, interfaces, "
           "services, alarms, type, maps, networks, leases, board, url, failed-services, missing-services and uptime. "
           "Type execute keeps a command that WinBox runs on the computer of its user, never on the router.",
    MAPS: "Maps combine inventory, cached neighbors and existing service observations. Probe timing and alarm counts "
          "apply to cached service checks while Dude polling is enabled. Notifications are local event labels.",
    ELEMENTS: "Choose an inventory name or local. Labels accept {name}, {addresses}, {status}, {type}, {groups}, "
              "{services}, {service-status} and {interfaces}. Optional local PBM image and scale. Generated entries are read-only.",
    PASSIVE: "Use local passive neighbors, active DHCP leases or both, or mode fast to also ping every address of an IPv4 network of up to /22. Choose an included CIDR and optional excluded CIDRs. Prefer identity, address, "
             "inventory or mac labels. Service status and link rates come from existing local measurements.",
    NEIGHBORS: "Existing MNDP and kernel neighbor cache, with exact inventory and DHCP matches. No probes are sent.",
    BOARD: "Local hardware and cached RouterBOARD profiles matched to enabled inventory addresses. No device logins.",
    HEALTH: "Local hardware sensors and the last authorized health snapshot for each matching inventory device.",
    LEASES: "Local assignments and current DHCP leases with inventory and server-interface matches. Edit leases under IP DHCP Server.",
    NETWORKS: "Locally connected subnets and enabled maps with overlapping discovery rules.",
    **mibs.HINTS,
}


# ifType numbers by the device type the kernel reports.
IF_TYPES = {"1": 6, "512": 23, "768": 131, "769": 131, "772": 24, "776": 131, "778": 131, "801": 71, "802": 71, "803": 71, "823": 131}


def _if_type(name):
    base = Path("/sys/class/net") / name
    if (base / "bridge").is_dir():
        return 209
    if (Path("/proc/net/vlan") / name).exists():
        return 135
    return IF_TYPES.get(extras._text(base / "type"), 1)


def link_style(styles, name):
    """The link type of an interface: its own entry, or the first that fits its kind and speed."""
    own = next((row for row in styles if row.get("interface") == name), None)
    if own:
        return own if own["matched"] else None
    kind, speed = _if_type(name), extras._text(Path("/sys/class/net") / name / "speed")
    for row in styles:
        if ("interface" not in row and int(row["snmp-type"]) == kind
                and (not row.get("snmp-speed") or speed.isdecimal() and int(row["snmp-speed"]) == int(speed) * 10**6)):
            return row
    return None


def _list(text):
    return [s.strip() for s in text.split(",")] if text else []


def _networks(text):
    parts = _list(text)
    if len(parts) > 16 or "%" in (text or ""):
        raise ValueError("Use at most 16 explicit networks")
    return [ip.ip_network(s) for s in parts]


def _groups(tables):
    entries = {"group:"+r["name"]:_list(r["devices"]) for r in tables[GROUPS]}
    visiting,done = set(),{}
    def expand(name):
        if name in done:
            return done[name]
        if name in visiting or name not in entries:
            raise ValueError("Missing group or circular group reference")
        visiting.add(name)
        members = entries[name]
        if not members or len(set(members))!=len(members):
            raise ValueError("Choose distinct devices or subgroups")
        result = {}
        for item in members:
            result.update(dict.fromkeys(expand(item) if item.startswith("group:") else [item]))
        visiting.remove(name)
        done[name] = list(result)
        return done[name]
    for name in entries:
        expand(name)
    return done


def _formula(row):
    match = re.fullmatch(r"(avg|min|max|sum|delta|first|last|count|median|p[1-9][0-9]?|stdev|range|rate|change|trend)"
                         r"\(\s*([A-Za-z0-9_.-]+)\s*,\s*([1-9][0-9]?)\s*\)", row["code"].strip())
    if not match or int(match[3]) > 60:
        raise ValueError("Expected a local function such as avg(cpu-load,5) with 1–60 frames")
    return match[1], match[2], int(match[3])


def _plan(tables, base=None):
    pending = {"fn-" + r["name"]: _formula(r) for r in tables[FUNCTIONS]}
    while pending:
        ready = [name for name, (_, source, _) in pending.items() if source not in pending]
        if not ready:
            raise ValueError("Circular function dependency")
        for key in ready:
            op, source, width = pending.pop(key)
            if base is not None and source not in base:
                raise ValueError("Choose a measured source or existing fn-NAME")
            if op in ("delta", "rate","trend","change") and width < 2:
                raise ValueError("Delta and rate require two or more frames")
            yield key, op, source, width


def units(tables, base):
    result = dict(base)
    for key, op, name, _ in _plan(tables, result):
        result[key] = ("samples" if op == "count" else "%" if op=="change" else
                       result[name] + "/s" if op in ("rate","trend") else result[name])
    return result


def dependencies(tables, source):
    by_key = {"fn-" + r["name"]: r for r in tables[FUNCTIONS]}
    result = []
    while source in by_key and len(result) < len(by_key):
        row = by_key[source]
        result.append(row["code"])
        source = _formula(row)[1]
    return hashlib.sha256(json.dumps(result).encode()).hexdigest() if result else ""


def enrich(tables, history):
    # Derive results again from raw frames, even after a formula is edited.
    # A missing sensor acts as a gap, never a zero reading.
    rows = [{**f, "values": dict(f["values"])} for f in history]
    for key, op, name, width in _plan(tables):
        for idx, frame in enumerate(rows, 1):
            window = [f for f in rows[max(0, idx-width):idx] if name in f["values"]]
            values = [f["values"][name] for f in window]
            if not values or name not in frame["values"] or op in ("rate", "delta","trend","change") and len(values)<2:
                continue
            if op=="change":
                if not values[0]:
                    continue
                result = 100*(values[-1]-values[0])/abs(values[0])
            elif op=="trend":
                start = datetime.fromisoformat(window[0]["time"])
                times = [(datetime.fromisoformat(f["time"])-start).total_seconds() for f in window]
                if any(a>=b for a,b in zip(times,times[1:])):
                    continue
                result = statistics.linear_regression(times,values).slope
            elif op.startswith("p"):
                result = sorted(values)[math.ceil(int(op[1:])*len(values)/100)-1]
            elif op == "rate":
                elapsed = (datetime.fromisoformat(window[-1]["time"]) - datetime.fromisoformat(window[0]["time"])).total_seconds()
                if elapsed <= 0 or any(b < a for a, b in zip(values, values[1:])):
                    continue
                result = (values[-1] - values[0]) / elapsed
            else:
                result = {"min": min, "max": max, "avg": statistics.mean, "median": statistics.median,
                          "sum": sum, "last": lambda v:v[-1], "delta": lambda v:v[-1]-v[0],
                          "range": lambda v:max(v)-min(v), "stdev": statistics.pstdev, "count": len,
                          "first": lambda v:v[0]}[op](values)
            if math.isfinite(result):
                frame["values"][key] = round(result, 3)
    return rows


def validate(tables, base):
    import openros_dude_maps as maps_runtime
    for path in DEFAULTS:
        limit = {DEVICE: 128, ELEMENTS: 128, RULES: 8, MAPS: 16, PASSIVE: 16, FUNCTIONS: 16}.get(path, 32)
        if len(tables[path]) > limit:
            raise ValueError(f"Limit of {limit} for {path}")
    mibs.validate(tables)
    maps_runtime.validate(tables)
    types = {r["name"] for r in tables[TYPES]}
    for row in tables[TYPES]:
        if not 10 <= row["scale"] <= 400:
            raise ValueError("Use an image scale from 10 to 400 percent")
        if row.get("image"):
            from openros_files import _name
            _name(row["image"])
        if row.get("url"):
            url = urlsplit(row["url"])
            if (url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None
                    or url.query or url.fragment or "\\" in row["url"] or " " in row["url"] or url.port == 0):
                raise ValueError("Use an HTTPS reference without credentials, query or fragment")
        groups = [_list(row.get(k)) for k in ("required-services", "allowed-services", "ignored-services")]
        names = [provider.label(s) for group in groups for s in group]
        if len(names) > 16 or len(names) != len(set(names)):
            raise ValueError("Use at most 16 distinct service names across the three policies")
    devices = {"local"}
    addresses = set()
    for row in tables[DEVICE]:
        if row["name"] == "local" or row.get("type") and row["type"] not in types:
            raise ValueError("Use a non-reserved name and an existing device type")
        devices.add(row["name"])
        values = _list(row["addresses"])
        if not 1 <= len(values) <= 8:
            raise ValueError("Supply one to eight unicast addresses per device")
        for item in values:
            addr = ip.ip_address(item)
            if ("%" in item or addr.is_unspecified or addr.is_multicast or addr.is_loopback
                    or addr in addresses or addr == ip.IPv4Address("255.255.255.255")):
                raise ValueError("Use unique unicast addresses")
            addresses.add(addr)
    for members in _groups(tables).values():
        if set(members) - devices:
            raise ValueError("Choose distinct existing device names")
    targets = devices | {"group:" + g["name"] for g in tables[GROUPS]}
    for row in tables[TOOLS]:
        if row["type"] == "execute":
            if row["device"] not in targets | {"all"} or not 1 <= len(row.get("command", "")) <= 512 or not row["command"].isprintable():
                raise ValueError("Choose a device or all, and enter a command for the computer that runs WinBox")
            continue
        if row.get("command"):
            raise ValueError("Only a tool of type execute has a command")
        if row["device"] not in targets or row["type"] not in (
                "addresses", "mac", "status", "groups", "interfaces", "type", "alarms", "services", "maps", "board", "url", "uptime",
                "leases","networks","service-status","failed-services","missing-services"):
            raise ValueError("Choose an inventory device and a supported local query")
    units(tables, base)
    for row in tables[RULES]:
        if not (1<=row.get("minimum-matches",1)<=64 and 1<=row.get("window-seconds",60)<=86400
                and 0<=row.get("cooldown",0)<=86400):
            raise ValueError("Choose 1–64 matches, a window of 1–86400 seconds and cooldown of 0–86400 seconds")
        if (row["action"] not in ("notify", "count", "discard", "accept", "passthrough", "drop")
                or ip.ip_address("127.0.0.1") not in ip.ip_network(row["source-address"], strict=False)):
            raise ValueError("Use a prefix containing the local 127.0.0.1 log source and accept, passthrough, notify, count, drop or discard")
        if row.get("log-action"):
            provider.label(row["log-action"])
        if row.get("topics"):
            logging._levels(row["topics"])
        if row.get("notification"):
            provider.label(row["notification"])
        if script.pattern_cost(row.get("regexp", "")) > 64:
            raise ValueError("Log pattern is too complex")
    seen = set()
    for row in tables[LINKS]:
        interface = row.get("interface")
        if interface is None and not row.get("snmp-type"):
            raise ValueError("Choose an interface or an SNMP type for the link type")
        if (interface is not None and (not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._:-]{0,14}", interface) or interface in seen)
                or row["style"] not in ("solid", "dashed", "dotted") or not 1 <= row["thickness"] <= 10):
            raise ValueError("Use one link type per interface, solid/dashed/dotted style and thickness 1–10")
        if interface is not None:
            seen.add(interface)
    maps = {r["name"] for r in tables[MAPS]}
    if any(not 10 <= r["default-zoom"] <= 400 for r in tables[MAPS]):
        raise ValueError("Use zoom from 10 to 400 percent")
    seen = set()
    for row in tables[ELEMENTS]:
        key = row["network-map"], row["device"]
        leftover = re.sub(r"\{(name|status|addresses|type|groups|services|service-status|interfaces)\}", "", row["label-template"])
        if key in seen or key[0] not in maps or key[1] not in devices:
            raise ValueError("Select an existing map and a distinct device")
        if (len(row["label-template"]) > 128 or "{" in leftover or "}" in leftover
                or row["shape"] not in ("rectangle", "ellipse", "diamond")):
            raise ValueError("Use a supported label template and shape")
        if any(not 0 <= row.get(k, 0) <= 65535 for k in ("item-x", "item-y")):
            raise ValueError("Use a position from 0 to 65535")
        seen.add(key)
    for row in tables[PASSIVE]:
        if row["network-map"] not in maps or len(_networks(row["network"])) != 1:
            raise ValueError("Select an existing map and one network")
        _networks(row.get("black-list"))


def _inventory_names(tables):
    return {address: row["name"] for row in tables[DEVICE] if not row["disabled"] for address in _addresses(row)}


def _lease_rows(tables):
    import openros_dhcp as dhcp
    import openros_network as network
    cfg = network.load()
    names = _inventory_names(tables)
    ports = {row["name"]: dev for dev, row in cfg["servers"].items()}
    allowed = {token.lstrip("!") for token in SCHEMAS[LEASES][1].split()}
    for mac, row in dhcp.lease_rows(cfg).items():
        server = row.get("active-server", row.get("server"))
        values = {k: v for k, v in row.items() if k in allowed}
        values["mac-address"] = mac
        values["device"] = socket.gethostname()
        values["interface"] = ports.get(server, "")
        values["inventory-name"] = names.get(row.get("active-address", row.get("address")), "")
        for key in ("agent-circuit-id", "agent-remote-id"):
            if row.get("active-" + key):
                values[key] = row["active-" + key]
        yield extras._row(LEASES, mac, **values)


def _neighbors(include_failed=False):
    for row in discovery.neighbors(independent=True):
        if not include_failed and {"failed", "incomplete"} & set(row.get("state", "").split(",")):
            continue
        if row.get("ipv6-address"):
            addr6 = ip.IPv6Address(row["ipv6-address"])
            if addr6.is_unspecified or addr6.is_multicast or addr6.is_loopback:
                row.pop("ipv6-address")
        addr = ip.ip_address(row["address"])
        field = "ip-address" if addr.version == 4 else "ipv6-address"
        yield {**row, field: str(addr), "device": socket.gethostname(),
               "ipv6": addr.version == 6 or bool(row.get("ipv6-address"))}


def _bindings(path, tables, neighbors):
    names = _inventory_names(tables)
    leases, rows, addresses = {}, [], {}

    def remember(address, mac, interface, kind, device, **details):
        if not address or not mac:
            return
        address = str(ip.ip_address(address))
        mac = mac.upper()
        addresses.setdefault((interface, address), set()).add(mac)
        ref = (kind, interface, address, mac)
        rows.append(extras._row(MAC, ref, address=address, mac=mac, interface=interface,
                                **{"source-device": device, "source-type": kind,
                                   "inventory-name": names.get(address, ""), **details}))

    for item in _lease_rows(tables):
        if item.get("disabled") or item.get("block-access"):
            continue
        server = item["interface"]
        addr = item.get("active-address")
        mac = item.get("active-mac-address", item["mac-address"]).upper()
        if addr:
            leases[server, addr, mac] = item
            remember(addr, mac, server, "dhcp", item["device"], status=item["status"],
                     **{"host-name": item.get("active-host-name", ""), "expires-after": item.get("expires-after", "")})
        if not item["dynamic"] and item.get("address") != addr:
            remember(item.get("address"), item["mac-address"], server, "dhcp-reservation", item["device"],
                     status=item["status"])
    for n in neighbors:
        addr, interface = n["address"], n["interface"]
        mac = n.get("mac-address", "").upper()
        ipv6 = n.get("ipv6-address", "")
        lease = leases.get((interface, addr, mac), {})
        n.update({"inventory-name": names.get(addr) or names.get(ipv6, ""),
                  "host-name": lease.get("active-host-name", ""), "dhcp-server": lease.get("active-server", ""),
                  "lease-status": lease.get("status", "")})
        for address in dict.fromkeys((addr, ipv6)):
            details = {key: n[key] for key in ("state", "age", "age-source", "last-used", "last-confirmed") if key in n}
            remember(address, mac, interface, n["discovered-by"], n["device"], status=n.get("state", "cached"),
                     **{"host-name": n["host-name"], **details})
    if path == NEIGHBORS:
        for n in neighbors:
            n["mac-conflict"] = any(len(addresses.get((n["interface"], a), ())) > 1
                                    for a in (n["address"], n.get("ipv6-address")))
        return [{k: v for k, v in n.items() if k != "address"} for n in neighbors]
    for row in rows:
        row["conflict"] = len(addresses[row["interface"], row["address"]]) > 1
    return rows


def _cached_boards(tables):
    """Read only the authorized serial-bound snapshots from the peer service."""
    import openros_board_peer as peer
    names = _inventory_names(tables)
    if not names or not peer.DB.path.exists():
        return []
    result = []
    with provider.locked(peer.DB.name):
        for profile in peer.DB.load()[peer.BASE]:
            name = names.get(str(ip.ip_address(profile["address"])))
            if not name or profile["disabled"]:
                continue
            snapshot = peer._snapshot(profile)
            info = snapshot.get("info", {})
            if (not snapshot.get("_leaf") or info.get("serial-number") != profile["serial-number"]):
                continue
            allowed = ("serial-number", "model", "revision", "firmware-type",
                       "factory-firmware", "current-firmware", "upgrade-firmware")
            public = {k: info[k] for k in allowed if k in info}
            meta = {"device": name, "peer": profile["name"], "source": "RouterBOARD peer", "last-refresh": snapshot["stamp"],
                    "status": "cached" if peer._fresh(snapshot) else "stale"}
            board = extras._row(BOARD, profile[".id"], **meta, **public, routerboard=True, vendor="MikroTik")
            board["address"] = profile["address"]
            if snapshot.get("time") is not None:
                elapsed = time.monotonic() - snapshot["time"]
                if elapsed >= 0:
                    board["snapshot-age"] = int(elapsed)
            if board.get("current-firmware") and board.get("upgrade-firmware"):
                board["firmware-differs"] = board["current-firmware"] != board["upgrade-firmware"]
            sensors = [_sensor(meta, s.get(".id"), s.get("name", ""), s["value"], s.get("type", ""))
                       for s in snapshot.get(peer.HEALTH, []) if "value" in s]
            if peer.HEALTH in snapshot and peer.HEALTH.split("/")[-1] not in snapshot.get("unavailable", []):
                board["health-sensors"] = len(sensors)
            result.append((board, sensors))
    return result


def _sensor(meta, ident, label, value, unit):
    field = {"c": "temperature", "°c": "temperature", "v": "voltage", "a": "current",
             "w": "power-consumption", "rpm": "fan-speed"}.get(unit.lower())
    row = extras._row(HEALTH, (meta["device"], ident), name=label, value=value, unit=unit, **meta)
    if field:
        row[field] = value
    return row


def _assets(path, tables):
    import openros_dude_maps as maps
    from openros_files import read
    assets = {item["name"]: item for item in read("file")}
    types, devices, elements = tables[TYPES], tables[DEVICE], tables[ELEMENTS]
    images = {}

    def metadata(name):
        if not name:
            return {"image-status": "unset"}
        if name not in assets:
            return {"image-status": "missing"}
        if name not in images:
            status = "invalid" if name.lower().endswith(".pbm") else "unsupported"
            details = {"image-status": status}
            bitmap = maps._bitmap(name)
            if bitmap:
                width, height = bitmap.partition("/")[0].split("x")
                details = {"image-status": "ready", "image-width": int(width), "image-height": int(height)}
            images[name] = details
        return images[name]

    if path == TYPES:
        return [{**row, "devices": sum(d.get("type") == row["name"] for d in devices),
                 **metadata(row.get("image")), "image-size": assets.get(row.get("image"), {}).get("size", "")}
                for row in types]
    result = []
    for name, asset in assets.items():
        using = {row["name"] for row in types if row.get("image") == name}
        selected = {r["name"] for r in devices if r.get("type") in using}
        inherited = [r for r in elements if r["device"] in selected and not r.get("image")]
        overrides = [r for r in elements if r.get("image") == name]
        selected.update(r["device"] for r in overrides)
        used = {r["network-map"] for r in inherited + overrides}
        details = metadata(name) if using or overrides or name.lower().endswith(".pbm") else {}
        if details.get("image-status") == "ready":
            details = {**details, "format": "PBM P1"}
        result.append({**asset, **details, "modification-time": asset["last-modified"],
                       "references": len(using) + len(overrides), "overrides": len(overrides),
                       "map-elements": len(inherited) + len(overrides), "network-maps": ",".join(sorted(used)),
                       "device-types": ",".join(sorted(using)), "devices": ",".join(sorted(selected))})
    return result


def _addresses(row):
    return {str(ip.ip_interface(item).ip) for item in _list(row["addresses"])}


def _devices(tables, neighbors, status, alarms):
    groups = _groups(tables)
    local = extras.read(DEVICE)[0]
    local.update({"status": status, "active-alarms": alarms, "source": "local", "disabled": False, "dynamic": True})
    local["uptime"] = int(float(Path("/proc/uptime").read_text().split()[0]))
    addresses = {addr for row in neighbors for addr in (row["address"], row.get("ipv6-address")) if addr}
    rows = {"local": local}
    for row in tables[DEVICE]:
        found = bool(addresses & _addresses(row))
        state = "disabled" if row["disabled"] else "observed" if found else "unseen"
        rows[row["name"]] = {**row, "status": state, "source": "passive", "dynamic": False}
    for name, row in rows.items():
        row["groups"] = ",".join(g["name"] for g in tables[GROUPS] if name in groups["group:"+g["name"]])
    return rows


def _links(tables, links):
    import openros_dude_maps as maps
    styles = list(maps.styles(tables))
    for item in links:
        style = link_style(styles, item["name"])
        if style:
            item.update(type=style["name"], style=style["style"], thickness=style["thickness"])
    return links


def _tools(tables, devices):
    groups = _groups(tables)
    tools = tables[TOOLS]
    leases = list(_lease_rows(tables)) if any(r["type"]=="leases" for r in tools) else []
    boards = {}
    if any(tool["type"] == "board" for tool in tools):
        for info, _ in _cached_boards(tables):
            boards[info["device"]] = info.get("model", "")
        import openros_routerboard as board
        boards["local"] = next((r.get("model", "") for r in board.read(board.BASE)), "")
    if any(r["type"] in ("interfaces", "mac") for r in tools):
        links = json.loads(extras._run("ip", "-j", "link", "show"))
        for key, attr in (("interfaces", "ifname"), ("mac-addresses", "address")):
            devices["local"][key] = ",".join(sorted({r.get(attr, "") for r in links} - {""}))[:1024]
    result = []
    for row in tools:
        kind, target = row["type"], row["device"]
        if kind == "execute":
            result.append({**row, "status": "runs in WinBox"})
            continue
        members = groups.get(target, [target])
        values = []
        for key in members:
            dev = devices[key]
            if kind == "alarms":
                value = dev.get("failed-services") or str(dev.get("active-alarms", 0))
            elif kind == "maps":
                value = ",".join(sorted({r["network-map"] for r in tables[ELEMENTS] if r["device"] == key}))
            elif kind == "board":
                value = boards.get(key, "")
            elif kind=="leases":
                value = ",".join(sorted({r.get("active-address") or r.get("address","") for r in leases
                                         if r.get("inventory-name")==key and r.get("status")=="bound"}))
            elif kind=="networks":
                value = ",".join(sorted({r["network"] for r in tables[PASSIVE] if not r["disabled"]
                                         and any(ip.ip_address(a) in ip.ip_network(r["network"]) for a in _addresses(dev))}))
            else:
                value = dev.get("mac-addresses" if kind == "mac" else kind, "")
            if value != "":
                values.append((key + "=" if target in groups else "") + str(value))
        text = " | ".join(values)
        status = ("truncated" if len(text) > 1024 else "unavailable" if not text
                  else "partial" if len(values) < len(members) else "ok")
        result.append({**row, "members": len(members), "result": text[:1024], "status": status})
    return result


def inventory(path, tables, links, status, alarms, ram=None):
    import openros_dude_maps as maps
    if path == FILES:
        return _assets(path, tables)
    if path == LEASES:
        return list(_lease_rows(tables))
    if path == BOARD:
        import openros_routerboard as board
        local = [{**row, "device": socket.gethostname(), "source": "local", "status": "current"}
                 for row in board.read(board.BASE)]
        return [*local, *(item for item, _ in _cached_boards(tables))]
    if path == HEALTH:
        import openros_hardware as hardware
        local = [_sensor({"device": socket.gethostname(), "source": r.get("source") or "local", "status": "current"},
                         r[".id"], r["name"], r["value"], r["type"]) for r in hardware._sensor_rows()]
        return [*local, *(sensor for _, sensors in _cached_boards(tables) for sensor in sensors)]
    if path in mibs.SCHEMAS:
        return mibs.read(path, tables)
    if path == LINK:
        return _links(tables, list(links()))
    if path == LINKS:
        by_name = {r["name"]: r for r in links()}
        return [{**r, **({"state": by_name.get(r["interface"], {}).get("state", "missing"),
                          "speed": by_name.get(r["interface"], {}).get("speed", "")} if "interface" in r else {})}
                for r in maps.styles(tables)]
    if path == NETWORKS:
        rows = extras.read(path)
        active = {row["name"] for row in tables[MAPS] if row["enabled"]}
        for row in rows:
            prefix = ip.ip_network(row["subnets"], strict=False)
            row["map"] = ",".join(sorted({r["network-map"] for r in tables[PASSIVE]
                                         if not r["disabled"] and r["network-map"] in active
                                         and ip.ip_network(r["network"]).overlaps(prefix)}))
        return rows
    neighbors = list(_neighbors(include_failed=path in (NEIGHBORS, MAC)))
    if path in (NEIGHBORS, MAC):
        return _bindings(path, tables, neighbors)
    devices = _devices(tables, neighbors, status, alarms)
    watchers = maps._watchers(tables)
    maps.policies(tables, devices, neighbors, watchers)
    if path == TYPES:
        result = _assets(path, tables)
        for row in result:
            matched = [item for item in devices.values() if item.get("type") == row["name"]]
            row["monitored"] = sum(r["service-status"] not in ("disabled", "unmonitored") for r in matched)
            row["alarmed"] = sum(r["service-status"] == "alarm" for r in matched)
        return result
    if path == DEVICE:
        boards = {}
        for cached, _ in _cached_boards(tables):
            boards.setdefault(cached["device"], []).append(cached)
        for name, items in boards.items():
            item = devices[name]
            item["routeros-board"] = ",".join(sorted({c["model"] for c in items if c.get("model")}))[:1024]
            item["routeros-connection-status"] = ",".join(sorted({c["status"] for c in items}))
            item["routeros-serial-number"] = ",".join(sorted({c["serial-number"] for c in items}))[:1024]
            item["routeros-last-refresh"] = max(c["last-refresh"] for c in items)
        return list(devices.values())
    if path == GROUPS:
        result = []
        groups = _groups(tables)
        for row in tables[path]:
            members = groups["group:"+row["name"]]
            count = sum(key == "local" or devices[key]["status"] == "observed" for key in members)
            alarmed = [key for key in members if devices[key]["service-status"] == "alarm" or devices[key]["status"] == "alarm"]
            shown = sorted({e["network-map"] for e in tables[ELEMENTS] if e["device"] in members})
            result.append({**row, "members": len(members),"expanded-devices":",".join(members)[:1024],
                           "observed": count, "service-alarms": len(alarmed),
                           "maps": ",".join(shown), "alerting-devices": ",".join(alarmed),
                           "unseen": ",".join(key for key in members if devices[key]["status"] == "unseen"),
                           "disabled-members": ",".join(key for key in members if devices[key]["disabled"]),
                           "status": "alarm" if alarmed else "observed" if count == len(members) else "partial" if count else "unseen"})
        return result
    if path == TOOLS:
        return _tools(tables, devices)
    if path in (MAPS, ELEMENTS, PASSIVE):
        return maps.projection(path, tables, devices, neighbors, watchers, ram or {}, status in ("sampling", "alarm"))
    raise ValueError("Unknown Dude inventory")


def process_logs(tables, ram, events, max_events):
    rules = [r for r in tables[RULES] if not r["disabled"]]
    if not rules:
        ram.pop("rules", None)
        ram.pop("cursor", None)
        return
    # The memory logger owns the redaction policy. Never copy message bodies
    # to a second database or send them to an external notification channel.
    messages = logging.messages()
    previous = ram.get("cursor")
    index = next((i + 1 for i, item in enumerate(messages) if item[".id"] == previous),
                 len(messages) if previous is None else 0)
    overrun = bool(previous and not index)
    batch = messages[index:index+32]
    ram["cursor"] = batch[-1][".id"] if batch else messages[-1][".id"] if messages else ""
    updates, levels = {}, {}
    positions = {item[".id"]:i for i, item in enumerate(messages)}
    for row in rules:
        key = row[".id"]
        prior = ram.get("rules", {}).get(key, {})
        same = prior.get("rule") == row
        if same:
            state = dict(prior)
            if overrun:
                state["overruns"] = state.get("overruns", 0) + 1
        else:
            state = {"rule": row, "matched": 0, "last-match": "", "after": messages[-1][".id"] if messages else ""}
        if state.get("after") not in positions:
            state.pop("after", None)
        state["pending"] = max(0, len(messages)-max(index+len(batch), positions.get(state.get("after"), -1)+1))
        updates[key] = state
        if row.get("topics"):
            levels[key] = logging._levels(row["topics"])
    for item in batch:
        for row in rules:
            key = row[".id"]
            state = updates[key]
            if positions[item[".id"]] <= positions.get(state.get("after"), -1):
                continue
            if row.get("log-action") and row["log-action"] != item["action"]:
                continue
            if key in levels and not levels[key].intersection(item["topics"].split(",")):
                continue
            if row.get("regexp") and not script.safe_match(item["message"][:512], row["regexp"]):
                continue
            state["matched"] += 1
            state["last-match"] = item["time"]
            state["last-topics"] = item["topics"]
            state["last-action"] = item["action"]
            if row["action"] in ("discard", "drop"):
                break
            if row["action"] != "count":
                now = time.monotonic()
                recent = [ts for ts in state.get("recent",[]) if 0<=now-ts<=row.get("window-seconds",60)]
                state["recent"] = (recent+[now])[-64:]
                if len(state["recent"])<row.get("minimum-matches",1) or now<state.get("resume",0):
                    state["suppressed"] = state.get("suppressed",0)+1
                    if row["action"] == "accept":
                        break
                    continue
                state["resume"] = now+row.get("cooldown",0)
                state["notifications-sent"] = state.get("notifications-sent",0)+1
                state["recent"] = []
                event = extras._row(events, ("log", key, item[".id"]), time=item["time"],
                                    status="matched", value=state["matched"], unit="events",
                                    name=row.get("notification") or key, **{"data-source": "local-log"})
                ram["events"] = (ram["events"] + [event])[-max_events:]
                event["condition"] = monitor.matched(row, now, state, tables)
                if row["action"] == "accept":
                    break
    ram["rules"] = updates
