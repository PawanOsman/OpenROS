# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Local Dude monitoring. Persistent definitions, bounded volatile measurements."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

import openros_dude_catalog as catalog
import openros_dude_monitor as monitor
import openros_extras as extras
import openros_packages as packages
import openros_provider as provider
import openros_storage as storage

SETTINGS, SERVER = "dude/settings", "dude/server-config"
DEVICE, LINKS, SERVICES = "dude/devices/device", "dude/links/link", "dude/services"
PROBES, EVENTS = "dude/probes", "dude/notifications"
CHART, LINE = "dude/charts/chart", "dude/charts/chart-line"
SOURCE, HISTORY = "dude/charts/data-source", "dude/charts/history"
SCHEMAS = {
    SETTINGS: ("set", "?enabled !data-directory !status !last-sample !samples !active-alarms"),
    SERVER: ("set", "?polling-enabled default-snmp-profile #probe-interval #probe-timeout #probe-down-count !history-limit !event-limit"),
    LINKS: ("", "!name !device !type !speed !state !carrier !rx-bytes !tx-bytes !rx-errors !tx-errors !style !thickness"),
    SERVICES: (provider.EDIT, monitor.SERVICE + " !status !probe-port !process-count !data-source " + monitor.SEEN),
    CHART: ("add set remove", "*name !lines !samples"),
    LINE: ("add set remove", "*chart *data-source !unit !last-value !minimum !maximum !average"),
    SOURCE: ("", "!name !type !unit !device !interval !last-value-time !last-value"),
    HISTORY: ("", "!time !chart !data-source !value !unit"),
    PROBES: (provider.EDIT, "*name data-source #threshold condition ?disabled " + monitor.PROBE + " !unit !last-value !status !consecutive"),
    EVENTS: (provider.EDIT, monitor.ALERT + " !time !data-source !status !value !unit !threshold !condition"),
    **catalog.SCHEMAS,
}
SINGLE = {SETTINGS, SERVER}
HINTS = {
    SETTINGS: "Opt-in monitoring of this router and of added devices that have a probe. Chart and probe definitions survive reboot on a data disk. Samples and events are held in RAM.",
    SERVER: "Use a sampling interval of 5–3600 seconds and 1–20 consecutive violations before raising an alarm.",
    CHART: "Group local data sources into named charts. Remove chart lines before deleting a chart.",
    LINE: "Choose a chart name and one of the measured data source names. Statistics cover the latest 60 samples.",
    PROBES: "Type local watches a data source of this router: use above or below, or for a required service service-sshd with below "
            "and threshold 1. The other types test a device: icmp, tcp and udp with send and receive, dns, snmp, random, or logic over other probes.",
    EVENTS: "Definitions of type log, syslog, email or group, followed by the latest 128 alarm and recovery events. Use them on services "
            "and devices. Email goes to the recipient set under Tools E-mail. Texts accept [Device.Name], [Device.Address], [Probe.Name], "
            "[Service.Status] and [Service.ProblemDescription].",
    HISTORY: "Timestamped chart points since startup. Missing readings and counter resets produce gaps.",
    SERVICES: "Add a device and a probe to test it while the Dude is enabled. The other rows are processes of this router with their ports.",
    SOURCE: "Traffic aggregates non-loopback interfaces. A packet crossing several interfaces can be counted more than once.",
    **catalog.HINTS,
}
SERVERS = ("sshd", "dnsmasq", "chronyd", "snmpd", "mosquitto", "freeradius", "bgpd", "ospfd",
           "ovs-vswitchd", "zabbix_agentd", "collectd", "keepalived", "igmpproxy", "hostapd", "kea-dhcp6")
UNITS = {"cpu-load": "%", "memory-used": "%", "disk-used": "%", "free-memory": "bytes",
         "free-hdd-space": "bytes", "uptime": "seconds", "rx-bytes": "bytes", "tx-bytes": "bytes",
         "rx-rate": "bit/s", "tx-rate": "bit/s", "rx-errors": "errors", "tx-errors": "errors",
         "temperature": "C", **{"service-" + name: "processes" for name in SERVERS}}
DEFAULTS = {SETTINGS: {"enabled": False},
            SERVER: {"polling-enabled": True, "probe-interval": 30, "probe-down-count": 3},
            CHART: {}, LINE: {}, PROBES: {"condition": "above", "disabled": False}, SERVICES: {"disabled": False}, EVENTS: {},
            **catalog.DEFAULTS}
INITIAL = {CHART: [{"name": "System"}, {"name": "Traffic"}],
           LINE: [{"chart": "System", "data-source": key} for key in ("cpu-load", "memory-used", "disk-used")]
                 + [{"chart": "Traffic", "data-source": key} for key in ("rx-rate", "tx-rate")],
           PROBES: [{"name": "ping", "type": "icmp"}]
                   + [{"name": name, "type": "tcp", "port": port, "connect-only": True} for name, port in (
                       ("ftp", 21), ("ssh", 22), ("telnet", 23), ("smtp", 25), ("http", 80), ("https", 443), ("winbox", 8291))]}
RAM = Path("/run/openros-dude.json")
SAMPLES, MAX_EVENTS = 60, 128


def _validate(tables):
    catalog.validate(tables, UNITS)
    units = catalog.units(tables, UNITS)
    server = tables[SERVER][0]
    if not 5 <= server["probe-interval"] <= 3600 or not 1 <= server["probe-down-count"] <= 20:
        raise ValueError("Invalid sampling interval or probe count")
    if len(tables[PROBES]) > 64 or len(tables[CHART]) > 8 or len(tables[LINE]) > 16:
        raise ValueError("Use at most 64 probes, 8 charts and 16 lines")
    charts = {row["name"] for row in tables[CHART]}
    selected = set()
    for row in tables[LINE]:
        key = row["chart"], row["data-source"]
        if key in selected or key[0] not in charts or key[1] not in units:
            raise ValueError("Select an existing chart and a distinct local source for each line")
        selected.add(key)
    monitor.validate(tables)
    for row in tables[PROBES]:
        if row.get("type", "local") != "local":
            continue
        if "threshold" not in row:
            raise ValueError("Choose a local data source and a threshold, or another type of probe")
        if row.get("data-source") not in units or row["condition"] not in ("above", "below"):
            raise ValueError("Choose a local data source with condition above or below")
        if units[row["data-source"]] == "%" and row["threshold"] > 100:
            raise ValueError("Percentage thresholds cannot exceed 100")


class DudeDatabase(provider.Database):
    def validate_settings(self, data):
        # Older files have precisely the original five tables. Upgrade them
        # in memory and persist the extra tables on the next management edit.
        tables = data.get("tables") if isinstance(data, dict) else None
        if isinstance(tables, dict) and tables.keys() == {SETTINGS, SERVER, CHART, LINE, PROBES}:
            tables.update({name: [] for name in catalog.DEFAULTS})
        if isinstance(tables, dict):
            for name in (SERVICES, EVENTS):
                tables.setdefault(name, [])
        super().validate_settings(data)


SECRET_FIELDS = catalog.mibs.SECRET_FIELDS
DB = DudeDatabase("dude", SCHEMAS, DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS, initial=INITIAL)
validate_settings = DB.validate_settings


def dump():
    """Every table of the Dude as one file. It has the passwords of devices, so it is for a private file."""
    with provider.locked("dude"):
        return (json.dumps({"schema": 1, "tables": DB.load()}, sort_keys=True) + "\n").encode()


def restore(raw):
    """Take the tables of such a file in place of those there are."""
    try:
        data = json.loads(raw)
    except ValueError:
        raise ValueError("This file is no export of the Dude") from None
    DB.validate_settings(data)
    with provider.locked("dude"):
        storage._write(DB.path, (json.dumps(data, sort_keys=True) + "\n").encode())


def _runtime():
    if not RAM.exists():
        return {"history": [], "events": [], "probes": {}, "counter": {}, "sequence": 0}
    return json.loads(storage._read(RAM, 1 << 20))


def _enabled(tables):
    return tables[SETTINGS][0]["enabled"] and tables[SERVER][0]["polling-enabled"]


def _counts():
    counts = {name: 0 for name in SERVERS}
    for file in Path("/proc").glob("[0-9]*/comm"):
        name = extras._text(file)
        if name in counts and (file.parent / "exe").exists():
            counts[name] += 1
    return counts


def _service_rows():
    processes = extras._processes(*SERVERS)
    counts = _counts()
    for name, count in counts.items():
        handles = processes.get(name, set())
        ports = sorted({p for proto in ("tcp", "udp") for _, p in extras._listeners(handles, proto)}) if handles else []
        yield extras._row(SERVICES, name, device=socket.gethostname(), probe=name,
                          status="listening" if ports else "running" if count else "stopped",
                          **{"process-count": count, "probe-port": ",".join(map(str, ports)),
                             "data-source": "service-" + name})


def _links():
    for dev in sorted(Path("/sys/class/net").glob("*")):
        if dev.name == "lo" or not dev.is_dir():
            continue
        fields = {}
        for key in ("rx-bytes", "tx-bytes", "rx-errors", "tx-errors"):
            value = extras._text(dev / "statistics" / key.replace("-", "_"))
            if value.isdecimal():
                fields[key] = int(value)
        speed = extras._text(dev / "speed")
        yield extras._row(LINKS, dev.name, name=dev.name, device=socket.gethostname(),
                          type=extras._text(dev / "type"), speed=int(speed) if speed.isdecimal() else "",
                          state=extras._text(dev / "operstate"), carrier=extras._text(dev / "carrier") == "1", **fields)


def _measure(old, interval):
    now = time.monotonic()
    values = {"uptime": int(float(Path("/proc/uptime").read_text().split()[0]))}
    cpu = [int(v) for v in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
    counter = {"time": now, "total": sum(cpu), "idle": cpu[3] + cpu[4]}
    mem = {k: int(v.split()[0]) * 1024 for k, _, v in
           (line.partition(":") for line in Path("/proc/meminfo").read_text().splitlines())
           if k in ("MemTotal", "MemAvailable")}
    values["free-memory"] = mem["MemAvailable"]
    values["memory-used"] = round(100 * (1 - mem["MemAvailable"] / mem["MemTotal"]), 2)
    disk = os.statvfs(storage.RW)
    values["free-hdd-space"] = disk.f_frsize * disk.f_bavail
    if disk.f_blocks:
        values["disk-used"] = round(100 * (1 - disk.f_bfree / disk.f_blocks), 2)
    temps = [extras._text(zone) for zone in Path("/sys/class/thermal").glob("thermal_zone*/temp")]
    readings = [int(t) / 1000 for t in temps if t.lstrip("-").isdigit() and -80000 <= int(t) <= 200000]
    if readings:
        values["temperature"] = max(readings)
    values.update({"service-" + name: count for name, count in _counts().items()})
    links = list(_links())
    counter["devices"] = [r["name"] for r in links]
    for key in ("rx-bytes", "tx-bytes", "rx-errors", "tx-errors"):
        values[key] = sum(r.get(key, 0) for r in links)
    elapsed = now - old.get("time", now)
    if 0 < elapsed < interval * 2.5:
        ticks = counter["total"] - old["total"]
        idle = counter["idle"] - old["idle"]
        if 0 <= idle <= ticks and ticks:
            values["cpu-load"] = round(100 * (ticks - idle) / ticks, 2)
    for direction in ("rx", "tx"):
        key = direction + "-bytes"
        counter[key] = values[key]
        if (0 < elapsed < interval * 2.5 and counter["devices"] == old.get("devices")
                and values[key] >= old[key]):
            values[direction + "-rate"] = round(8 * (values[key] - old[key]) / elapsed, 2)
    return values, counter


def _signature(row, server, tables):
    formula = catalog.dependencies(tables, row["data-source"])
    return [row["name"], row["data-source"], row["condition"], row["threshold"],
            row["disabled"], server["probe-down-count"], formula]


def _sample(tables, ram):
    server = tables[SERVER][0]
    values, counter = _measure(ram["counter"], server["probe-interval"])
    ram["counter"] = counter
    ram["sequence"] += 1
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    frame = {"time": stamp, "values": values, "seq": ram["sequence"]}
    ram["history"] = (ram["history"] + [frame])[-SAMPLES:]
    values = catalog.enrich(tables, ram["history"])[-1]["values"]
    units = catalog.units(tables, UNITS)
    updated = {}
    for row in tables[PROBES]:
        if row["disabled"] or row.get("type", "local") != "local":
            continue
        key, source = row[".id"], row["data-source"]
        previous = ram["probes"].get(key, {})
        signature = _signature(row, server, tables)
        if previous.get("signature") != signature:
            previous = {}
        alarm = previous.get("alarm", False)
        state = {"signature": signature, "count": 0, "alarm": alarm, "status": "unavailable"}
        updated[key] = state
        if source not in values:
            continue
        value, threshold = values[source], row["threshold"]
        bad = value > threshold if row["condition"] == "above" else value < threshold
        state["count"] = min(previous.get("count", 0) + 1, server["probe-down-count"]) if bad else 0
        state["alarm"] = bad and (alarm or state["count"] >= server["probe-down-count"])
        state["status"] = "alarm" if state["alarm"] else "pending" if bad else "ok"
        if state["alarm"] != alarm:
            event = extras._row(EVENTS, (frame["seq"], key), time=stamp, name=row["name"],
                                status="alarm" if state["alarm"] else "recovered", value=value,
                                threshold=threshold, condition=row["condition"], unit=units[source],
                                **{"data-source": source})
            ram["events"] = (ram["events"] + [event])[-MAX_EVENTS:]
    ram["probes"] = updated
    try:
        if tables[catalog.MAPS]:
            import openros_dude_maps as maps
            maps.sample(tables, ram, stamp, MAX_EVENTS, bool(any(p["alarm"] for p in updated.values())))
        else:
            ram.pop("maps", None)
        ram.pop("map-error", None)
    except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError):
        ram["map-error"] = True
    try:
        catalog.process_logs(tables, ram, EVENTS, MAX_EVENTS)
        ram.pop("log-error", None)
    except (OSError, KeyError, ValueError):
        # A missing memory log cannot invalidate independent telemetry.
        ram["log-error"] = True
    encoded = json.dumps(ram, separators=(",", ":")).encode()
    if len(encoded) > 1 << 20:
        # Preserve independent alarms and telemetry if a map exceeds the
        # shared runtime limit, including escaped multibyte identity labels.
        ram.pop("maps", None)
        ram["map-error"] = True
        encoded = json.dumps(ram, separators=(",", ":")).encode()
    storage._write(RAM, encoded)


def _apply(tables, previous=None):
    if _enabled(tables):
        provider.worker(__file__, "dude")
        catalog.mibs.schedule(tables)
    monitor.start(tables)


def change(path, verb, attrs):
    packages.require("dude")
    if path == catalog.mibs.PROFILES and verb == "refresh":
        with provider.locked("dude"):
            return catalog.mibs.refresh(DB.load(), attrs)
    if verb == "move":
        return _move(path, attrs)
    def linked(tables,previous,row):
        monitor.tidy(path, row, DEFAULTS[path])
        if verb!="set" or not attrs.get("name"):
            return
        old = next((r.get("name") for r in previous[path] if r[".id"]==row[".id"]),None)
        name = row["name"]
        if not old or name==old:
            return
        if path in (catalog.GROUPS,DEVICE):
            if path==catalog.GROUPS:
                old,name = "group:"+old,"group:"+name
            for group in tables[catalog.GROUPS]:
                group["devices"] = ",".join(name if member==old else member for member in catalog._list(group["devices"]))
        if path==catalog.FUNCTIONS:
            old,name = "fn-"+old,"fn-"+name
            for function in tables[path]:
                op,source,width = catalog._formula(function)
                if source==old:
                    function["code"] = f"{op}({name},{width})"
        refs = {catalog.MAPS:((catalog.ELEMENTS,"network-map"),(catalog.PASSIVE,"network-map")),
                catalog.GROUPS:((catalog.TOOLS,"device"),), DEVICE:((catalog.TOOLS,"device"),(catalog.ELEMENTS,"device"),(SERVICES,"device")),
                catalog.mibs.PROFILES:((catalog.LINKS,"snmp-profile"),(PROBES,"snmp-profile"),(DEVICE,"snmp-profile"),(SERVER,"default-snmp-profile")), catalog.TYPES:((DEVICE,"type"),),
                PROBES:((SERVICES,"probe"),), CHART:((LINE,"chart"),),catalog.FUNCTIONS:((LINE,"data-source"),(PROBES,"data-source"))}
        for target,field in refs.get(path,()):
            for item in tables[target]:
                if item.get(field)==old:
                    item[field] = name
        lists = {EVENTS:((SERVICES,"notifications"),(DEVICE,"notifications"),(EVENTS,"members")),DEVICE:((DEVICE,"parents"),),
                 PROBES:((PROBES,"probes"),)}
        for target,field in lists.get(path,()):
            for item in tables[target]:
                if item.get(field):
                    item[field] = ",".join(name if member==old else member for member in catalog._list(item[field]))
    return DB.change(path, verb, attrs, apply=_apply,linked=linked)


def _move(path, attrs):
    """Put one row of an ordered table before another, or at the end."""
    with provider.locked("dude"):
        tables = DB.load()
        rows = tables[path]
        row = next((r for r in rows if r[".id"] == attrs[".id"]), None)
        target = next((r for r in rows if r[".id"] == attrs["destination"]), None)
        if row is None or target is None and attrs["destination"] != "end":
            raise ValueError("No such entry")
        if row is not target:
            rows.remove(row)
            rows.insert(rows.index(target) if target else len(rows), row)
        storage._write(DB.path, (json.dumps({"schema": 1, "tables": tables}, sort_keys=True) + "\n").encode())
    return {".id": row[".id"]}


def boot():
    if packages.enabled("dude"):
        with provider.locked("dude"):
            _apply(DB.load())


def _worker():
    # The inherited provider lock admits one sampler. A paused sampler
    # sleeps without collecting anything and can resume on reconfiguration.
    while packages.enabled("dude"):
        delay = 2
        try:
            with provider.locked("dude"):
                tables = DB.load()
                if _enabled(tables):
                    interval = tables[SERVER][0]["probe-interval"]
                    ram = _runtime()
                    if time.monotonic() - ram["counter"].get("time", -interval) >= interval:
                        _sample(tables, ram)
                    delay = 1
        except (OSError, ValueError, KeyError, IndexError):
            delay = 5
        time.sleep(delay)


def read(path):
    packages.require("dude")
    if path not in SCHEMAS:
        raise ValueError("Unknown monitoring view")
    with provider.locked("dude"):
        tables = DB.load()
        ram = _runtime()
    if path == SERVICES:
        return [*monitor.services(tables, _enabled(tables)), *_service_rows()]
    server = tables[SERVER][0]
    interval = server["probe-interval"]
    frames = catalog.enrich(tables, ram["history"])
    units = catalog.units(tables, UNITS)
    latest = frames[-1] if frames else {"time": "", "values": {}}
    values = latest["values"]
    age = time.monotonic() - ram["counter"].get("time", 0)
    status = ("disabled" if not tables[SETTINGS][0]["enabled"] else
              "paused" if not server["polling-enabled"] else "starting" if not frames else
              "stale" if age > interval * 2 + 5 else "sampling")
    probes = {}
    for row in tables[PROBES]:
        if row.get("type", "local") != "local":
            continue
        saved = ram["probes"].get(row[".id"], {})
        if saved.get("signature") == _signature(row, server, tables) and not row["disabled"]:
            probes[row[".id"]] = saved
    alarms = sum(1 for entry in probes.values() if entry["alarm"])
    if path == SETTINGS:
        return [{**tables[path][0], "status": status, "data-directory": "/run",
                 "last-sample": latest["time"], "samples": len(frames), "active-alarms": alarms}]
    if path == SERVER:
        return [{**server, "history-limit": SAMPLES, "event-limit": MAX_EVENTS}]
    if path == catalog.RULES:
        rows = []
        for row in tables[path]:
            saved = ram.get("rules", {}).get(row[".id"], {})
            if saved.get("rule") != row:
                saved = {}
            rows.append({**row, "matched": saved.get("matched", 0), "last-match": saved.get("last-match", ""),
                         "notifications-sent":saved.get("notifications-sent",0),"suppressed":saved.get("suppressed",0),
                         "last-topics": saved.get("last-topics", ""), "last-action": saved.get("last-action", ""),
                         "pending": saved.get("pending", 0), "overruns": saved.get("overruns", 0),
                         "status": "disabled" if row["disabled"] else "log unavailable" if ram.get("log-error") else status})
        return rows
    if path in (catalog.FUNCTIONS, SOURCE):
        # Preserve an on-demand snapshot even when background sampling is off.
        stamp = latest["time"]
        if status != "sampling":
            readings, _ = _measure({}, interval)
            values = catalog.enrich(tables, [{"values": readings}])[0]["values"]
            stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if path == catalog.FUNCTIONS:
            return [{**r, "data-source": key, "unit": units[key], "last-value": values.get(key, "")}
                    for r in tables[path] for key in ("fn-" + r["name"],)]
        return [extras._row(SOURCE, key, name=key, type="local" if key in UNITS else "function", device=socket.gethostname(),
                            unit=unit, interval=interval if status == "sampling" else 0,
                            **{"last-value": values.get(key, ""), "last-value-time": stamp if key in values else ""})
                for key, unit in units.items()]
    if path == LINKS or path in catalog.SCHEMAS:
        health = "alarm" if alarms and status == "sampling" else status
        rows = catalog.inventory(path, tables, _links, health, alarms, ram)
        if path == DEVICE:
            states = monitor.device_states(tables, _enabled(tables))
            for row in rows:
                row["monitoring"] = states.get(row["name"] if not row["dynamic"] else "local", "unknown")
        return rows
    if path == EVENTS:
        return [*tables[path], *sorted([*ram["events"], *monitor.events()], key=lambda row: row["time"], reverse=True)[:MAX_EVENTS]]
    if path == PROBES:
        rows = []
        for row in tables[path]:
            if row.get("type", "local") != "local":
                used = sum(service["probe"] == row["name"] for service in tables[SERVICES])
                rows.append({**row, "status": "disabled" if row["disabled"] else f"{used} service{'s' * (used != 1)}"})
                continue
            source = row["data-source"]
            probe = probes.get(row[".id"], {})
            health = "disabled" if row["disabled"] else status
            if not row["disabled"] and status == "sampling":
                health = probe.get("status", "waiting")
            rows.append({**row, "unit": units[source], "status": health, "last-value": values.get(source, ""),
                         "consecutive": probe.get("count", 0)})
        return rows
    if path == CHART:
        return [{**row, "lines": sum(line["chart"] == row["name"] for line in tables[LINE]),
                 "samples": len(frames)} for row in tables[path]]
    rows = []
    for row in tables[LINE]:
        source = row["data-source"]
        points = [frame for frame in frames if source in frame["values"]]
        if path == HISTORY:
            for frame in points:
                rows.append(extras._row(HISTORY, (row[".id"], frame["seq"]), chart=row["chart"],
                                        time=frame["time"], value=frame["values"][source], unit=units[source],
                                        **{"data-source": source}))
        else:
            numbers = [f["values"][source] for f in points]
            rows.append({**row, "minimum": min(numbers, default=""), "maximum": max(numbers, default=""),
                         "average": round(sum(numbers) / len(numbers), 2) if numbers else "",
                         "unit": units[source], "last-value": values.get(source, "")})
    return rows


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("Expected --worker")
    _worker()
