# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Aggregate routed service counters. No packets, hosts or flows are exported."""
import json
from pathlib import Path
import subprocess
import sys
import time

import openros_network as net
import openros_provider as provider
import openros_storage as storage

BASE = "tool/apptraffic/"
CONFIG, APPS, CATEGORIES = (BASE + part for part in ("configuration", "applications", "categories"))
SINGLE = {CONFIG}
WINDOWS = (("minute", 60), ("10-minutes", 600), ("hour", 3600), ("day", 86400), ("week", 604800))
DIRECTIONS = ("upload", "download")
METRICS = " ".join(f"!{d}-last-{w}" for w, _ in WINDOWS for d in DIRECTIONS) + " !total-upload !total-download"
METRICS += " !upload-rate !download-rate !sample-seconds"
SCHEMAS = {
    CONFIG: ("set", "?enable-statistics wan-interface ?classify-translated-ports !status !classifier !sample-age !active-interfaces !history-span"),
    APPS: ("clear reset-counters", "!application !category " + METRICS),
    CATEGORIES: ("clear reset-counters", "!category " + METRICS),
}
HINTS = {
    CONFIG: "Select up to eight WAN interfaces. Only forwarded traffic crossing a WAN boundary counts. Classify Translated Ports uses the internal service for DNAT. Interface and classifier changes reset counters.",
    APPS: "Service-port estimates in bytes. Encryption and nonstandard ports can obscure actual applications. Clear a selected application or all counters.",
    CATEGORIES: "Sum of application estimates per category. Clear removes the selected category's contribution from each window and total.",
}
DEFAULTS = {CONFIG: {"enable-statistics": False, "wan-interface": ""}}
TABLE = "openros_apptraffic"
OWNER = "openros_service_counters_v1"
HISTORY = Path("/run/openros-apptraffic.json")
# Each classified packet returns from its own subchain after exactly one
# counter. No verdict bypasses another forward chain or changes connection state.
SERVICES = (
    ("HTTP", "Web", ("tcp",), (80, 8080)),
    ("HTTPS", "Web", ("tcp",), (443, 8443)),
    ("QUIC port 443", "Web", ("udp",), (443,)),
    ("DNS", "Infrastructure", ("tcp", "udp"), (53,)),
    ("Encrypted DNS", "Infrastructure", ("tcp", "udp"), (853,)),
    ("NTP", "Infrastructure", ("udp",), (123,)),
    ("SSH", "Remote access", ("tcp",), (22,)),
    ("RDP", "Remote access", ("tcp", "udp"), (3389,)),
    ("SMTP", "Mail", ("tcp",), (25, 465, 587)),
    ("IMAP", "Mail", ("tcp",), (143, 993)),
    ("POP3", "Mail", ("tcp",), (110, 995)),
    ("SMB", "Files", ("tcp",), (445,)),
    ("FTP control", "Files", ("tcp",), (21,)),
    ("SIP", "Voice", ("tcp", "udp"), (5060, 5061)),
    ("MQTT", "IoT", ("tcp",), (1883, 8883)),
    ("NFS", "Files", ("tcp", "udp"), (2049,)),
    ("TFTP", "Files", ("udp",), (69,)),
    ("WebRTC STUN and TURN", "Voice", ("tcp", "udp"), (3478, 5349)),
    ("IPsec IKE and NAT-T", "VPN", ("udp",), (500, 4500)),
    ("WireGuard default", "VPN", ("udp",), (51820,)),
    ("OpenVPN default", "VPN", ("tcp", "udp"), (1194,)),
    ("L2TP", "VPN", ("udp",), (1701,)),
    ("BGP", "Infrastructure", ("tcp",), (179,)),
    ("SNMP", "Infrastructure", ("udp",), (161, 162)),
    ("Syslog", "Infrastructure", ("udp",), (514,)),
    ("Syslog TLS", "Infrastructure", ("tcp",), (6514,)),
    ("LDAP", "Infrastructure", ("tcp",), (389, 636)),
    ("RADIUS", "Infrastructure", ("udp",), (1812, 1813)),
    ("CoAP", "IoT", ("udp",), (5683, 5684)),
    ("WinBox default", "Remote access", ("tcp",), (8291,)),
    ("VNC default", "Remote access", ("tcp",), (5900,)),
    ("ICMP", "Infrastructure", (1,58), ()),
    ("IPsec ESP and AH", "VPN", (50,51), ()),
    ("GRE", "Tunnels", (47,), ()),
    ("IP in IP", "Tunnels", (4,41), ()),
    ("SCTP", "Other protocols", (132,), ()),
    ("Other", "Unclassified", (), ()),
)
GROUPS = tuple(dict.fromkeys(row[1] for row in SERVICES))
NAMES = tuple(f"app_{i}_{d}" for i in range(len(SERVICES)) for d in DIRECTIONS)


def _links(row):
    names = [net.name(name.strip()) for name in row["wan-interface"].split(",")] if row["wan-interface"] else []
    if (row["enable-statistics"] and not names or len(names) > 8 or len(set(names)) != len(names)
            or set(names) & {"lo", "default", "all"}):
        raise ValueError("Choose up to eight distinct routed WAN interfaces")
    return names


def _validate(tables):
    _links(tables[CONFIG][0])


DB = provider.Database("apptraffic", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _snapshot(*, replacing=False):
    tables = json.loads(net.command("nft", "-j", "list", "tables", "inet"))["nftables"]
    if not any(r.get("table", {}).get("name") == TABLE for r in tables):
        return None, []
    objects = json.loads(net.command("nft", "-j", "list", "table", "inet", TABLE))["nftables"]
    if not any(r.get("chain", {}).get("name") == OWNER for r in objects):
        raise ValueError("The reserved traffic table is owned by another service")
    handle = net.number(next(r["table"]["handle"] for r in objects if "table" in r), 1, 2**64 - 1)
    if replacing:
        return handle, []
    counters = {r["counter"]["name"]: r["counter"]["bytes"] for r in objects if "counter" in r}
    if counters.keys() != set(NAMES):
        raise ValueError("The traffic counter table is incomplete")
    return handle, [net.number(counters[k], 0, 2**64 - 1) for k in NAMES]


def _rules(devices, translated=False):
    family = "inet " + TABLE
    lines = ["create table " + family, f"add chain {family} {OWNER}",
             f"add chain {family} transit {{ type filter hook forward priority 50; policy accept; }}"]
    for direction in DIRECTIONS:
        lines.append(f"add chain {family} {direction}")
        wan, other = ("oifname", "iifname") if direction == "upload" else ("iifname", "oifname")
        ports = "{ " + ", ".join(f'"{dev}"' for dev in devices) + " }"
        lines.append(f"add rule {family} transit {wan} {ports} {other} != {ports} jump {direction}")
        if translated:
            lines.append(f"add chain {family} translated_{direction}")
            lines.append(f"add rule {family} {direction} ct status dnat goto translated_{direction}")
        for i, (_, _, protocols, ports) in enumerate(SERVICES):
            label = f"app_{i}_{direction}"
            lines.append(f"add counter {family} {label}")
            action = f'counter name "{label}" return'
            selectors = [(direction,"ct original proto-dst")]
            if translated:
                selectors.append(("translated_"+direction,"ct reply proto-src"))
            for chain, field in selectors:
                prefix = f"add rule {family} {chain}"
                if not protocols:
                    lines.append(f"{prefix} {action}")
                elif not ports:
                    for protocol in protocols:
                        lines.append(f"{prefix} meta l4proto {protocol} {action}")
                else:
                    match = str(ports[0]) if len(ports) == 1 else "{ " + ", ".join(map(str, ports)) + " }"
                    for protocol in protocols:
                        lines.append(f"{prefix} meta l4proto {protocol} {field} {match} {action}")
    return lines


def _apply(tables, previous):
    cfg = tables[CONFIG][0]
    if previous and not cfg["enable-statistics"] and not previous[CONFIG][0]["enable-statistics"]:
        return
    handle, _ = _snapshot(replacing=True)
    lines = [f"delete table inet handle {handle}"] if handle else []
    if cfg["enable-statistics"]:
        devices = _links(cfg)
        if previous and not all((Path("/sys/class/net") / dev).is_dir() for dev in devices):
            raise ValueError("No such WAN interface")
        provider.worker(__file__, DB.name)
        if handle and previous and cfg == previous[CONFIG][0]:
            return
        lines.extend(_rules(devices,cfg.get("classify-translated-ports",False)))
    if lines:
        net.command("nft", "-f", "-", stdin="\n".join(lines) + "\n")
    HISTORY.unlink(missing_ok=True)


def boot():
    if DB.path.is_file():
        with provider.locked(DB.name):
            tables = DB.load()
            if tables[CONFIG][0]["enable-statistics"]:
                _apply(tables, None)


def _load():
    try:
        return json.loads(storage._read(HISTORY))
    except FileNotFoundError:
        return {}


def _save(state):
    storage._write(HISTORY, json.dumps(state, separators=(",", ":")).encode())


def _sample():
    handle, counts = _snapshot()
    if handle is None:
        raise ValueError("Traffic counters are unavailable")
    now = int(time.monotonic())
    state = _load()
    if (state.get("handle") != handle or not state.get("samples") or len(state.get("zero", [])) != len(counts)
            or any(old > cur for old, cur in zip(state["samples"][-1][1], counts))):
        state = {"handle": handle, "samples": [], "zero": [0] * len(counts)}
    points = state["samples"]
    if points and points[-1][0] == now:
        points.pop()
    points.append([now, counts])
    # Compact cumulative readings into five-second, minute, five-minute
    # and half-hour intervals. Retain one point before the week boundary.
    kept, last = [], None
    for stamp, values in reversed(points):
        age = now - stamp
        step = 5 if age <= 600 else 60 if age <= 3600 else 300 if age <= 86400 else 1800
        slot = (step, stamp // step)
        if slot != last or age >= 604800:
            kept.append([stamp, values])
            last = slot
        if age >= 604800:
            break
    state["samples"] = kept[::-1]
    _save(state)
    return state


def _groups(path):
    if path == APPS:
        return [({".id": f"*{i+1:X}", "application": app, "category": category}, [i])
                for i, (app, category, _, _) in enumerate(SERVICES)]
    if path == CATEGORIES:
        return [({".id": f"*{i+1:X}", "category": group},
                 [j for j, s in enumerate(SERVICES) if s[1] == group]) for i, group in enumerate(GROUPS)]
    raise ValueError("Unsupported traffic view")


def _rows(path, state):
    points = state["samples"]
    now, counts = points[-1]
    zeros = state["zero"]
    baselines = {}
    for title, seconds in WINDOWS:
        baselines[title] = next((v for t, v in reversed(points) if t <= now - seconds), zeros)
    previous = next(((t,v) for t,v in reversed(points) if 5<=now-t<=15),None)
    result = []
    for row, apps in _groups(path):
        for offset, d in enumerate(DIRECTIONS):
            indices = [2*i + offset for i in apps]
            row["total-" + d] = sum(counts[i] - zeros[i] for i in indices)
            if previous:
                stamp,base = previous
                row["sample-seconds"] = now-stamp
                row[d+"-rate"] = round(8*sum(counts[i]-max(zeros[i],base[i]) for i in indices)/(now-stamp))
            for title, base in baselines.items():
                row[d + "-last-" + title] = sum(counts[i] - max(zeros[i], base[i]) for i in indices)
        result.append(row)
    return result


def read(path):
    with provider.locked(DB.name):
        cfg = DB.load()[CONFIG][0]
        if path == CONFIG:
            state = _load()
            points = state.get("samples")
            age = int(time.monotonic()) - points[-1][0] if points else None
            devices = _links(cfg)
            live = [dev for dev in devices if (Path("/sys/class/net") / dev).is_dir()]
            status = ("disabled" if not cfg["enable-statistics"] else
                      "interface missing" if len(live) < len(devices) else
                      "inactive" if age is None or age > 15 else "collecting")
            return [{**cfg, "status": status,
                     "classifier": "protocol and translated service port" if cfg.get("classify-translated-ports") else "protocol and original service port",
                     "active-interfaces": ",".join(live) if cfg["enable-statistics"] else "",
                     "history-span": str(points[-1][0] - points[0][0]) + "s" if points else "",
                     "sample-age": "" if age is None else f"{age}s"}]
        if not cfg["enable-statistics"]:
            return []
        return _rows(path, _sample())


def change(path, verb, attrs):
    if path == CONFIG:
        return DB.change(path, verb, attrs, apply=_apply)
    if verb=="reset-counters" and set(attrs)=={".id"}:
        verb="clear"
    if verb != "clear" or attrs.keys() - {".id"}:
        raise ValueError("Select an application, category or the entire view to clear")
    with provider.locked(DB.name):
        if not DB.load()[CONFIG][0]["enable-statistics"]:
            raise ValueError("Statistics are disabled")
        indices = [i for row, apps in _groups(path) if ".id" not in attrs or attrs[".id"] == row[".id"] for i in apps]
        if not indices:
            raise ValueError("Unknown traffic counter")
        state = _sample()
        for i in indices:
            state["zero"][2*i:2*i+2] = state["samples"][-1][1][2*i:2*i+2]
        _save(state)
        return {**attrs, "cleared-applications": len(indices)}


def _worker():
    while True:
        try:
            with provider.locked(DB.name):
                if DB.load()[CONFIG][0]["enable-statistics"]:
                    _sample()
        except (ValueError, OSError, KeyError, subprocess.SubprocessError):
            pass
        time.sleep(5)


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    _worker()
