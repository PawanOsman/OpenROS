# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Opt-in management graph collectors and explicit endpoint health checks."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import hashlib
import ipaddress as ip
import json
import math
from pathlib import Path
import re
import subprocess
import sys
import time

import openros_dude as dude
import openros_extras as extras
import openros_network as network
import openros_observer_netwatch as watch
import openros_observer_history as history
import openros_provider as provider
import openros_storage as storage

BASE = "tool/graphing"
LINK, QUEUE, RESOURCE = (BASE + "/" + name for name in ("interface", "queue", "resource"))
VIEWS = {path + "-graphs": path for path in (LINK, QUEUE, RESOURCE)}
WATCH = watch.WATCH
SINGLE = {BASE}
RULE = "allow-address ?store-on-disk ?disabled !status !samples !last-sample !targets"
CLIENT = ContextVar("openros_graph_client", default=None)
SCHEMAS = {
    BASE: ("set", "store-every page-refresh sample-interval !collectors !storage !last-save !history-limit"),
    LINK: (provider.EDIT, "*interface " + RULE),
    QUEUE: (provider.EDIT, "*simple-queue ?allow-target " + RULE),
    RESOURCE: (provider.EDIT, RULE),
    LINK + "-graphs": ("", "!time !interface !rx-bytes !tx-bytes !rx-packets !tx-packets !rx-rate !tx-rate !rx-packet-rate !tx-packet-rate"),
    QUEUE + "-graphs": ("", "!time !simple-queue !interface !bytes !packets !drops !backlog !rate !packet-rate !drop-rate "
                         "!ingress-bytes !ingress-packets !ingress-drops !ingress-rate !ingress-packet-rate !ingress-drop-rate"),
    RESOURCE + "-graphs": ("", "!time !cpu-load !memory-used !disk-used !free-memory !free-hdd-space !temperature !uptime"),
    WATCH: (provider.EDIT, watch.FIELDS),
}
HINTS = {
    BASE: "Samples are taken as often as a page refreshes, and at least once a minute. Set sample-interval for another interval (10s–1h). Store every sets the disk interval (1m–1d). "
          "Only explicitly selected histories are saved to a mounted data disk. Management access only.",
    LINK: "Use an interface or all for up to 16 links. Allow Address limits web graphs to listed IPs or CIDRs. Explicit names override all.",
    QUEUE: "Select a simple queue or all. HTB egress and ingress policing counters. Allow Target also admits authenticated web clients in the target interface's directly connected subnets.",
    RESOURCE: "Use separate collectors for groups of clients. Optional Allow Address accepts comma-separated IPs or CIDRs for authenticated web graph access. Each collector retains its own history.",
    LINK + "-graphs": "Newest samples first. With no configured interface rules this shows the current counters.",
    QUEUE + "-graphs": "Ingress appears where a policing queue reports counters. Counter resets, queue replacement or missing readings can leave gaps.",
    RESOURCE + "-graphs": "Measurements since enabling the collector. The first sample has no CPU rate.",
    WATCH: watch.HINT,
}
DEFAULTS = {BASE: {"store-every": "5m", "page-refresh": "5m"}, WATCH: watch.DEFAULTS,
            **{path: {"store-on-disk": False, "disabled": False} for path in VIEWS.values()}}
GRAPHS = Path("/run/openros-graphs.json")
RESULTS = Path("/run/openros-netwatch.json")
ARCHIVE = storage.RW / ".openros-graphs.json"
LIMIT = 96
# Endpoints that are tested at the same time.
PROBES = 16
TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00")
METRICS = {
    LINK: {"rx-bytes", "tx-bytes", "rx-packets", "tx-packets", "rx-rate", "tx-rate", "rx-packet-rate", "tx-packet-rate"},
    QUEUE: {"bytes", "packets", "drops", "backlog", "rate", "packet-rate", "drop-rate",
            "ingress-bytes", "ingress-packets", "ingress-drops", "ingress-rate", "ingress-packet-rate", "ingress-drop-rate"},
    RESOURCE: {"cpu-load", "memory-used", "disk-used", "free-memory", "free-hdd-space", "temperature", "uptime"},
}


@contextmanager
def web_client(address):
    """Bind web graph visibility to the direct HTTP peer, never a forwarded header."""
    token = CLIENT.set(str(ip.ip_address(address)))
    try:
        yield
    finally:
        CLIENT.reset(token)


def _prefixes(row):
    text = row.get("allow-address", "")
    if not text:
        return []
    values = text.split(",")
    if len(values) > 16 or "%" in text:
        raise ValueError("Use at most 16 unscoped addresses or prefixes")
    return [ip.ip_network(item.strip(), strict=False) for item in values]


def _queue_networks():
    try:
        devs = {}
        for entry in json.loads(network.command("ip", "-j", "address", "show")):
            if "UP" not in entry.get("flags", []):
                continue
            devs[entry["ifname"]] = [ip.ip_network((a["local"], a["prefixlen"]), strict=False)
                                      for a in entry.get("addr_info", []) if a["prefixlen"] > 0]
        result = {}
        for dev, cfg in network.load()["queues"].items():
            name = cfg["name"]
            result[name] = devs.get(dev, []) if name not in result and dev == cfg["target"] else []
        return result
    except (OSError, KeyError, ValueError, TypeError, subprocess.SubprocessError):
        return {}


def _allowed(rules, client):
    if client is None:
        return rules
    addr = ip.ip_address(client)
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    queues = None
    result = []
    for key, path, row in rules:
        prefixes = _prefixes(row)
        restrict = row.get("allow-target", False)
        if restrict:
            if queues is None:
                queues = _queue_networks()
            prefixes.extend(queues.get(row["simple-queue"], []))
        if (not prefixes and not restrict) or any(addr in prefix for prefix in prefixes):
            result.append((key, path, row))
    return result


def _validate(tables):
    settings = tables[BASE][0]
    refresh(settings)
    _period(settings)
    watch.duration(settings["store-every"], 60, 86400)
    watch.validate(tables[WATCH])
    for path in VIEWS.values():
        for row in tables[path]:
            _prefixes(row)
    if any(len(tables[p])>16 for p in VIEWS.values()):
        raise ValueError("Use at most 16 collectors per graph type")
    for path, key, width in ((LINK, "interface", 15), (QUEUE, "simple-queue", 63)):
        names = [row[key] for row in tables[path]]
        if any(
                not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]*", item) or len(item) > width for item in names):
            raise ValueError("Use a simple name per graph target")


def _period(settings):
    """How often to measure: as set, or as often as a page refreshes but at least once a minute, so that no graph gets coarse."""
    if settings.get("sample-interval"):
        return watch.duration(settings["sample-interval"], 10, 3600)
    return min(60, max(10, refresh(settings) or 60))


def refresh(settings):
    """After how many seconds a page asks again, or 0 for never."""
    return 0 if settings["page-refresh"] == "never" else watch.duration(settings["page-refresh"], 1, 86400)


DB = provider.Database("observer", SCHEMAS, DEFAULTS, SINGLE, _validate, retired={WATCH: {"script-policy"}})
validate_settings = DB.validate_settings


def _rules(tables):
    targets = {}
    if tables[QUEUE]:
        for dev, config in network.load()["queues"].items():
            target = config["name"]
            targets[target] = "" if target in targets else dev
    for path, field in ((LINK, "interface"), (QUEUE, "simple-queue"), (RESOURCE, "")):
        reserved = {row.get(field) for row in tables[path]}
        for row in tables[path]:
            if row["disabled"]:
                continue
            names = [row.get(field, "")]
            if field and row[field] == "all":
                values = ({p.name for p in Path("/sys/class/net").glob("*")} if path == LINK
                          else set(targets))
                names = sorted(n for n in values - reserved if re.fullmatch(
                    r"[A-Za-z0-9_][A-Za-z0-9_.:-]*", n) and len(n) <= (15 if path == LINK else 63))
                others = sum(r.get(field)!="all" for r in tables[path])
                wildcards = sum(r.get(field)=="all" for r in tables[path])
                names = names[:max(1,(16-others)//wildcards)]
            for name in names:
                current = {**row, field: name} if field else row
                key = path + ":" + row[".id"] + ":" + name
                if path == QUEUE and row.get("allow-target"):
                    key += ":" + targets.get(name, "")
                yield hashlib.sha256(key.encode()).hexdigest(), path, current


def _start(tables, previous=None):
    # Wake an existing worker even after the last rule was removed, so its
    # retired disk series can be discarded on the next configuration reload.
    if previous is not None or any(not r["disabled"] for path in (*VIEWS.values(), WATCH) for r in tables[path]):
        provider.worker(__file__, "observer")


def change(path, verb, attrs):
    return DB.change(path, verb, attrs, apply=_start)


def boot():
    with provider.locked("observer"):
        _start(DB.load())


def _stamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _load(path):
    try:
        data = json.loads(storage._read(path, 2 << 20))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


def _write(path, data):
    storage._write(path, json.dumps(data, separators=(",", ":"), allow_nan=False).encode())


def _archive(rules, restore_ram=False):
    try:
        saved = _load(ARCHIVE) if storage.status()["persistent"] else {}
    except (OSError, ValueError):
        # A data-volume error should not prevent volatile samples or checks.
        saved = {}
    cached = _load(GRAPHS).get("rows", {}) if restore_ram else {}
    series = {}
    for key, path, row in rules:
        points = cached.get(key, {}).get("points") or (saved.get(key) if row["store-on-disk"] else None)
        if not isinstance(points, list):
            continue
        for point in points[-LIMIT:]:
            if not isinstance(point, dict):
                continue
            labels = {"time"}
            if path == QUEUE:
                if not isinstance(point.get("interface"), str) or not re.fullmatch(
                        r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}", point["interface"]):
                    continue
                labels.add("interface")
            if (isinstance(point.get("time"), str) and TIMESTAMP.fullmatch(point["time"])
                    and point.keys() <= METRICS[path] | labels
                    and all(type(v) in (int, float) and -1000 <= v < 2**80 and math.isfinite(v)
                            for name, v in point.items() if name not in labels)):
                series.setdefault(key, []).append(point)
    return series


def _links(names):
    for name in names:
        base = Path("/sys/class/net") / name / "statistics"
        values = {}
        for key in ("rx-bytes", "tx-bytes", "rx-packets", "tx-packets"):
            value = extras._text(base / key.replace("-", "_"))
            if value.isdecimal():
                values[key] = int(value)
        if len(values) == 4:
            yield name, values


def _queues():
    targets = {}
    policed = set()
    for dev, cfg in network.load()["queues"].items():
        name = cfg["name"]
        targets[name] = None if name in targets else dev
        if not cfg.get("download-only"):
            policed.add(dev)
    result = {}
    ingress = {}
    for item in json.loads(network.command("tc", "-s", "-j", "qdisc", "show") or "[]"):
        stats = item.get("stats") if isinstance(item.get("stats"), dict) else item
        values = {k: stats[k] for k in ("bytes", "packets", "drops", "backlog") if type(stats.get(k)) is int}
        if "bytes" not in values:
            continue
        if item.get("kind") == "htb" and item.get("handle") == "1:":
            result[item["dev"]] = values
        if item.get("kind") == "ingress" and item.get("handle") == "ffff:" and item["dev"] in policed:
            ingress[item["dev"]] = {"ingress-" + k:v for k, v in values.items() if k != "backlog"}
    return {name: (dev, {**result[dev], **ingress.get(dev, {})}) for name, dev in targets.items() if dev in result}


def _rates(values, previous, now, interval, identity):
    elapsed = now - previous.get("at", now)
    if 0 < elapsed <= interval * 2.5 and previous.get("identity") == identity:
        for key, rate, factor in (("rx-bytes", "rx-rate", 8), ("tx-bytes", "tx-rate", 8),
                                  ("rx-packets", "rx-packet-rate", 1), ("tx-packets", "tx-packet-rate", 1),
                                  ("drops", "drop-rate", 1),
                                  ("ingress-bytes", "ingress-rate", 8), ("ingress-packets", "ingress-packet-rate", 1),
                                  ("ingress-drops", "ingress-drop-rate", 1),
                                  ("bytes", "rate", 8), ("packets", "packet-rate", 1)):
            if key in values and key in previous and values[key] >= previous[key]:
                values[rate] = round(factor * (values[key] - previous[key]) / elapsed, 2)
    return {"at": now, "identity": identity, **values}


def _sample(rules, graphs, previous, interval, now):
    stamp = _stamp()
    collected = {}
    links = dict(_links(row["interface"] for _, path, row in rules if path == LINK))
    try:
        queues = _queues() if any(path == QUEUE for _, path, _ in rules) else {}
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        queues = {}
    for key, path, row in rules:
        item = graphs.setdefault(key, {"points": []})
        previous_row = previous.get(key, {})
        if path == RESOURCE:
            readings, collected[key] = dude._measure(previous_row, interval)
            values = {k: v for k, v in readings.items() if k in METRICS[path]}
        else:
            if path == LINK:
                dev = row["interface"]
                values = dict(links.get(dev, {}))
            else:
                dev, values = queues.get(row["simple-queue"], ("", {}))
                values = dict(values)
            if not values:
                item["status"] = "missing or ambiguous target"
                continue
            identity = [dev, extras._text(Path("/sys/class/net") / dev / "ifindex")]
            collected[key] = _rates(values, previous_row, now, interval, identity)
        point = {"time": stamp, **values}
        if path == QUEUE:
            point["interface"] = dev
        if item["points"] and item["points"][-1]["time"] == stamp:
            item["points"].pop()
        item["points"] = (item["points"] + [point])[-LIMIT:]
        item["status"] = "sampling"
        item["at"] = now
    return collected


class Graphs:
    def __init__(self):
        self.rows = {}
        self.previous = {}
        self.rules = []
        self.sample_at = self.save_at = 0
        self.archive = set()
        self.saved = ""
        self.storage = "memory"
        self.dirty = False
        self.series = {}
        self.refresh_at = 0

    def configure(self, tables):
        self.refresh_at = time.monotonic() + 30
        new = list(_rules(tables))
        settings = tables[BASE][0]
        interval = _period(settings)
        save_interval = watch.duration(settings["store-every"], 60, 86400)
        if (new == self.rules and interval == getattr(self, "interval", None)
                and save_interval == getattr(self, "save_interval", None)):
            return
        first = not hasattr(self, "interval")
        saved = _archive(new, first) if first or any(row["store-on-disk"] for _, _, row in new) else {}
        self.rules = new
        self.rows = {key: self.rows.get(key, {"points": saved.get(key, [])}) for key, _, _ in new}
        self.previous = {key: v for key, v in self.previous.items() if key in self.rows}
        self.archive = {key for key, _, row in new if row["store-on-disk"]}
        try:
            mounted = bool(self.archive and storage.status()["persistent"])
        except (ValueError, OSError):
            mounted = False
        next_series = {}
        for key, path, _ in new:
            if key in self.series:
                next_series[key] = self.series[key]
            else:
                kind = path.rsplit("/", 1)[1]
                initial = history.load(key, kind) if first else {}
                if not any(initial.values()):
                    initial = history.load(key, kind, mounted and key in self.archive)
                if not any(initial.values()):
                    for point in self.rows[key]["points"]:
                        try:
                            history.record(initial, kind, point)
                        except (ValueError, OverflowError):
                            continue
                next_series[key] = initial
        self.series = next_series
        history.retire(self.series)
        self.interval = interval
        self.save_interval = save_interval
        self.sample_at = self.save_at = 0
        self.dirty = True

    def tick(self, now):
        changed = self.dirty
        if self.rules and now >= self.sample_at:
            last = {k: v["points"][-1]["time"] for k, v in self.rows.items() if v["points"]}
            self.previous = _sample(self.rules, self.rows, self.previous, self.interval, now)
            for key, path, _ in self.rules:
                points = self.rows[key]["points"]
                if points and points[-1]["time"] != last.get(key):
                    history.record(self.series[key], path.rsplit("/", 1)[1], points[-1])
                if self.dirty or key in self.previous:
                    history.write(key, self.series[key])
            self.sample_at = now + self.interval
            changed = True
        if now >= self.save_at and (self.archive or self.dirty):
            self.save_at = now + self.save_interval
            try:
                mounted = storage.status()["persistent"]
                if self.archive and mounted:
                    _write(ARCHIVE, {k: self.rows[k]["points"] for k in self.archive})
                    for key in self.archive:
                        history.write(key, self.series[key], True)
                    self.saved, self.storage = _stamp(), "data disk"
                else:
                    if mounted:
                        ARCHIVE.unlink(missing_ok=True)
                    self.saved = ""
                    self.storage = "no data disk" if self.archive else "memory"
                if mounted:
                    history.retire(self.archive, True)
            except (OSError, ValueError):
                self.storage = "save failed"
            changed = True
        if changed:
            _write(GRAPHS, {"rows": self.rows, "storage": self.storage, "last-save": self.saved})
            self.dirty = False


class Watches:
    def __init__(self, executor):
        self.executor = executor
        self.pending = {}
        self.due = {}
        self.results = {}
        self.active = {}
        self.dirty = False

    def configure(self, tables):
        now = time.monotonic()
        self.active = {watch.signature(row): row for row in tables[WATCH] if not row["disabled"]}
        self.results = {k: v for k, v in self.results.items() if k in self.active}
        self.due = {key: self.due.get(key, max(now + watch.duration(row["start-delay"], 0, 86400),
                                               watch.duration(row["startup-delay"], 0, 86400)))
                    for key, row in self.active.items()}
        for key in list(self.pending):
            if key not in self.active:
                self.pending.pop(key).cancel()
        self.dirty = True

    def tick(self, now):
        for key, task in list(self.pending.items()):
            if not task.done():
                continue
            self.pending.pop(key)
            try:
                result = task.result()
            except Exception:
                # An unexpected protocol parser failure must stay local to this watch.
                result = {"status": "error", "reason": "Probe unavailable"}
            row = self.active[key]
            self.results[key] = result = watch.completed(row, self.results.get(key, {}), result)
            result["at"] = now
            for way in (result.get("_transition"), "test"):
                if way and row.get(way + "-script"):
                    from openros_script_hooks import tell
                    # Up or down first, as on the reference. The one after each test does not wait for it.
                    tell("netwatch-" + way, watch.title(row), row[way + "-script"], watch.seen(row, result), (row[".id"], way == "test"))
            self.dirty = True
        for key, due in sorted(self.due.items(), key=lambda pair: pair[1]):
            if len(self.pending) >= PROBES or due > now:
                break
            if key not in self.pending:
                row = self.active[key]
                self.pending[key] = self.executor.submit(watch.probe, row)
                self.due[key] = now + watch.duration(row["interval"], *watch.INTERVAL)
        if self.dirty:
            _write(RESULTS, self.results)
            self.dirty = False


def _worker():
    with ThreadPoolExecutor(max_workers=PROBES) as executor:
        graphs, watchers = Graphs(), Watches(executor)
        revision = None
        while True:
            try:
                with provider.locked("observer"):
                    stat = DB.path.stat()
                    current = stat.st_ino, stat.st_mtime_ns
                    if current != revision:
                        tables = DB.load()
                        watchers.configure(tables)
                        graphs.configure(tables)
                        revision = current
                    elif time.monotonic() >= graphs.refresh_at:
                        graphs.configure(tables)
                    # Do not schedule a retired endpoint after a committed edit.
                    watchers.tick(time.monotonic())
                graphs.tick(time.monotonic())
            except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError):
                time.sleep(2)
            time.sleep(0.5 if watchers.active else 2)


def _watch_rows(tables):
    results = _load(RESULTS)
    for row in tables[WATCH]:
        state = results.get(watch.signature(row), {}).copy() if not row["disabled"] else {}
        state.pop("_transition",None)
        status = state.pop("status", "disabled" if row["disabled"] else "waiting")
        if state and time.monotonic() - state.pop("at", 0) > 2 * watch.duration(row["interval"], *watch.INTERVAL) + 30:
            status = "stale"
        if row["type"] != "dns":
            address = watch.target(row["host"])
            if address:
                state["ip-address" if address.version == 4 else "ipv6-address"] = str(address)
        yield {**row, **state, "status": status}


def _points(path, rules, graphs, fallback=True):
    source = VIEWS[path]
    selected = [(key, r) for key, p, r in rules if p == source]
    if source == LINK and not selected and fallback:
        stamp = _stamp()
        for name, values in _links(sorted(dev.name for dev in Path("/sys/class/net").glob("*"))):
            yield extras._row(path, name, time=stamp, interface=name, **values)
        return
    points = []
    for key, row in selected:
        data = graphs.get(key, {})
        labels = {field: row[field] for field in ("simple-queue", "interface") if field in row}
        for item in data.get("points", []):
            points.append(extras._row(path, (key, item["time"]), **labels, **item))
    yield from sorted(points, key=lambda r: r["time"], reverse=True)


def dashboard(address, params):
    """Authenticated WebFig history for a single source and time scale."""
    path, selected = params.get("path", ""), params.get("target", "")
    period = params.get("period", "recent")
    if (params.keys() - {"path", "period", "target"} or path not in VIEWS
            or period not in ("recent", *history.PERIODS) or len(selected) > 80):
        raise ValueError("Choose one graph type, target and supported interval")
    with provider.locked("observer"):
        tables = DB.load()
    rules = [r for r in _rules(tables) if r[1] == VIEWS[path]]
    visible = _allowed(rules, address)
    keys = {}
    for key,source,row in visible:
        label = row.get("simple-queue",row.get("interface","Router"))
        if label in keys:
            label += " "+row[".id"]
        keys[label] = key,source
    interval = refresh(tables[BASE][0])
    sample = _period(tables[BASE][0])
    target = selected if selected in keys else next(iter(sorted(keys)), "")
    result = {"targets": sorted(keys), "target": target, "period": period, "points": [],
              "refresh": interval, "resolution": sample, "status": "no visible collector"}
    if not target:
        return result
    key, source = keys[target]
    state = _load(GRAPHS).get("rows", {}).get(key, {})
    result["status"] = state.get("status", "waiting")
    if state.get("status") == "sampling" and time.monotonic() - state.get("at", 0) > 2 * sample + 5:
        result["status"] = "stale"
    if period == "recent":
        result["points"] = state.get("points", [])
    else:
        result["resolution"] = max(sample, history.PERIODS[period][1])
        result["points"] = history.read(key, source.rsplit("/", 1)[1], period, int(time.time()))
    return result


def read(path):
    with provider.locked("observer"):
        tables = DB.load()
    if path == WATCH:
        return list(_watch_rows(tables))
    rules = list(_rules(tables))
    state = _load(GRAPHS)
    graphs = state.get("rows", {})
    settings = tables[BASE][0]
    if path == BASE:
        return [{**settings, "collectors": len(rules), "history-limit": LIMIT,
                 "storage": state.get("storage", "memory"), "last-save": state.get("last-save", "")}]
    if path in VIEWS:
        return list(_points(path, _allowed(rules, CLIENT.get()), graphs, fallback=not tables[LINK]))
    current = {}
    for key, kind, row in rules:
        if kind == path:
            current.setdefault(row[".id"], []).append(graphs.get(key, {}))
    rows = []
    for row in tables[path]:
        items = current.get(row[".id"], [])
        points = [point for item in items for point in item.get("points", [])]
        states = set()
        for item in items:
            state = item.get("status", "waiting")
            if state == "sampling" and time.monotonic() - item.get("at", 0) > 2 * _period(settings) + 5:
                state = "stale"
            states.add(state)
        status = ", ".join(sorted(states)) or ("disabled" if row["disabled"] else "no targets")
        rows.append({**row, "status": status, "samples": len(points), "targets": len(items),
                     "last-sample": max((p["time"] for p in points), default="")})
    return rows


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("Expected --worker")
    _worker()
