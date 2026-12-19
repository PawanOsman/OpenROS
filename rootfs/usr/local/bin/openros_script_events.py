# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Scheduler-owned local event sampling. No packets or external event commands."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import syslog
import time

import openros_network as net
import openros_provider as provider
import openros_script as language
import openros_scripts as scripts
import openros_script_bindings as bindings


BASE = "tool/traffic-monitor"
SINGLE = set()
SCHEMAS = {
    BASE: (provider.EDIT, "*name *interface traffic trigger threshold *~on-event policy ?disabled comment "
           "!running !status !rate !run-count !last-status !last-started !skipped"),
}
HINTS = {
    BASE: "Sample received or transmitted bits per second. Use above, below or always. "
          "Threshold accepts decimal k, M and G. Enter a stored script name or inline source. "
          "New monitors start disabled. Policy is read or read,write.",
}
DEFAULTS = {BASE: {"traffic": "received", "trigger": "above", "threshold": "0", "policy": "read",
                   "disabled": True, "comment": ""}}
STATUS = Path("/run/openros-script-events.json")
SPOOL = Path("/run/openros-lease-events")
EXTRA_LEASE_FIELDS = ("lease-hostname","lease-client-id","lease-agent-circuit-id","lease-agent-remote-id")
MAX_RULES = 64
MAX_PENDING = 32
MAX_AGE = 15
NAME = re.compile(r"[a-zA-Z_][a-zA-Z0-9_.-]{0,62}")


def validate_lease_script(value):
    """Validate syntax without running a hook or depending on restore order."""
    if not isinstance(value, str) or len(value.encode()) > 32768:
        raise ValueError("Expected a script name or at most 32 KiB of source")
    if value and not NAME.fullmatch(value.strip()):
        scripts.check_source(value)
    return value


def _threshold(value):
    match = re.fullmatch(r"([0-9]{1,13})([kKmMgG]?)", str(value))
    if not match:
        raise ValueError("Expected bits per second, optionally suffixed with k, M or G")
    scale = {"": 1, "k": 1000, "m": 10**6, "g": 10**9}
    result = int(match[1]) * scale[match[2].lower()]
    if result > 10**13:
        raise ValueError("Threshold exceeds 10 Tbps")
    return result


def _validate(tables):
    if len(tables[BASE]) > MAX_RULES:
        raise ValueError("At most 64 traffic monitors are supported")
    for row in tables[BASE]:
        net.name(row["interface"])
        if row["traffic"] not in ("received", "transmitted"):
            raise ValueError("Expected received or transmitted")
        if row["trigger"] not in ("above", "below", "always"):
            raise ValueError("Expected above, below or always")
        if row["policy"] not in ("read", "read,write"):
            raise ValueError("Event policy must be read or read,write")
        _threshold(row["threshold"])
        validate_lease_script(row["on-event"])


DB = provider.Database("script-events", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _fingerprint(row):
    return hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()


def read(path):
    rows = DB.read(path)
    try:
        stats = json.loads(STATUS.read_text()) if time.time() - STATUS.stat().st_mtime < 5 else {}
    except (OSError, ValueError):
        stats = {}
    for row in rows:
        live = stats.get(row[".id"], {})
        if live.get("generation") == _fingerprint(row):
            row.update({k: v for k, v in live.items() if k != "generation"})
        else:
            row.update(running=False, status="disabled" if row["disabled"] else "waiting")
    return rows


def change(path, verb, attrs):
    return DB.change(path, verb, attrs)


def _stamp(path):
    try:
        stat = path.stat()
        return stat.st_ino, stat.st_mtime_ns, stat.st_size
    except FileNotFoundError:
        return None


def _hooks(config):
    return {row["name"]: (dev, row["lease-script"]) for dev, row in config["servers"].items()
            if row.get("lease-script") and not row.get("disabled")}


def _counter(dev, direction):
    directory = Path("/sys/class/net") / net.name(dev)
    field = "rx_bytes" if direction == "received" else "tx_bytes"
    index = int((directory / "ifindex").read_text())
    count = int((directory / "statistics" / field).read_text())
    return index, count, time.monotonic_ns()


def _invoke(kind, identifier, generation, fields, queued):
    """Re-read the configured action before running a queued event."""
    import openros_safemode as safe
    started = None
    try:
        with safe.guard(["system", "script", "run"]):
            if time.monotonic() - queued > MAX_AGE:
                return "expired", None
            if kind == "traffic":
                row = next((r for r in DB.read(BASE) if r[".id"] == identifier), None)
                if not row or row["disabled"] or generation != _fingerprint(row):
                    return "cancelled", None
                source, name, policy = row["on-event"], row["name"], row["policy"]
            elif kind in ("netwatch-test","netwatch-up","netwatch-down"):
                import openros_observer as observer
                row = next((r for r in observer.DB.read(observer.WATCH) if r[".id"]==identifier),None)
                if not row or row["disabled"] or observer.watch.signature(row)!=generation:
                    return "cancelled", None
                latest = observer._load(observer.RESULTS).get(generation,{})
                action = kind.removeprefix("netwatch-")
                if (fields["done-tests"]!=latest.get("done-tests") or fields["last-check"]!=latest.get("last-check")
                        or time.monotonic()-latest.get("at",-MAX_AGE)>MAX_AGE
                        or action!="test" and latest.get("_transition")!=action):
                    return "expired", None
                source = row.get(action+"-script")
                if not source:
                    return "cancelled", None
                name,policy = identifier,row.get("script-policy","read")
            elif kind in bindings.KINDS:
                source = bindings.lookup(kind, identifier, generation)
                if not source:
                    return "cancelled", None
                name, policy = identifier, "read,write"
            elif kind == "lease":
                hook = _hooks(net.load()).get(identifier)
                if not hook or _fingerprint(hook) != generation:
                    return "cancelled", None
                source, name, policy = hook[1], identifier, "read,write"
            else:
                return "cancelled", None
            started = int(time.time())
            scripts.event(source, fields, name, policy)
            return "ok", started
    except (ValueError, KeyError, TypeError, OSError, RuntimeError):
        # Keep remote hostnames, addresses, script bodies and errors out of logs.
        return "failed", started


class Watcher:
    """One bounded queue and one script worker shared by all local hooks."""
    def __init__(self):
        self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="openros-events")
        self.observer = ThreadPoolExecutor(max_workers=1, thread_name_prefix="openros-local-state")
        self.observation = None
        self.pending = {}
        self.reset()
        self.warned = 0
        self.due = 0

    def reset(self):
        if self.observation:
            self.observation.cancel()
        self.observation = None
        self.bindings = bindings.Bindings()
        for future in self.pending:
            future.cancel()
        self.pending.clear()
        self.rows, self.samples, self.stats = [], {}, {}
        self.watch_seen = {}
        self.watch_stamp = None
        self.watch_since = time.monotonic()
        self.settings_stamp = self.network_stamp = self.lease_stamp = None
        self.config, self.hooks, self.bound = {}, {}, None
        self.since = time.monotonic_ns()
        self.expires = None

    def _warn(self):
        if time.monotonic() >= self.warned:
            syslog.syslog(syslog.LOG_WARNING, "Script event failed or skipped")
            self.warned = time.monotonic() + 60

    def _finish(self):
        for future, (kind, key, generation) in list(self.pending.items()):
            if not future.done():
                continue
            del self.pending[future]
            status, started = ("failed", None) if future.exception() else future.result()
            if status in ("failed", "expired"):
                self._warn()
            stat = self.stats.get(key)
            if kind == "traffic" and stat and stat["generation"] == generation:
                stat["last-status"] = status
                if started is not None:
                    stat["run-count"] += 1
                    stat["last-started"] = started
                else:
                    stat["skipped"] += 1

    def _submit(self, kind, key, generation, fields):
        token = (kind, key, generation)
        if len(self.pending) >= MAX_PENDING or kind == "traffic" and token in self.pending.values():
            if kind == "traffic":
                self.stats[key]["skipped"] += 1
            self._warn()
            return
        task = self.pool.submit(_invoke, *token, fields, time.monotonic())
        self.pending[task] = token
        if kind == "traffic":
            self.stats[key]["last-status"] = "pending"

    def _netwatch(self):
        import openros_observer as observer
        stamp = _stamp(observer.RESULTS)
        if not stamp or stamp==self.watch_stamp:
            return
        pending = observer._load(observer.RESULTS)
        now = time.monotonic()
        current = {}
        for row in observer.DB.read(observer.WATCH):
            if row["disabled"]:
                continue
            generation = observer.watch.signature(row)
            state = pending.get(generation)
            if not state or not isinstance(state.get("at"),(float,int)):
                continue
            stamp_at = state["at"]
            current[generation] = stamp_at
            if stamp_at<=max(self.watch_since,self.watch_seen.get(generation,0)) or not 0<=now-stamp_at<=MAX_AGE:
                continue
            # Only typed, bounded observations enter the interpreter as data.
            # Never interpolate names, replies or log text into source.
            fields = {k:v for k,v in state.items() if not k.startswith("_") and k not in ("at","reason","last-change")
                      and type(v) in (str,int,bool,float)}
            fields.update({"host":row["host"],"type":row["type"],"name":row.get("name","")})
            for action in (state.get("_transition"),"test"):
                if action in ("up","down","test") and row.get(action+"-script"):
                    self._submit("netwatch-"+action,row[".id"],generation,{**fields,"event":action})
        self.watch_seen = current
        self.watch_stamp = stamp

    def _traffic(self):
        stamp = _stamp(DB.path)
        if stamp != self.settings_stamp:
            self.rows = DB.read(BASE)
            self.settings_stamp = stamp
            valid = {row[".id"] for row in self.rows}
            for key in self.stats.keys() - valid:
                self.stats.pop(key)
                self.samples.pop(key, None)
        for row in self.rows:
            key, generation = row[".id"], _fingerprint(row)
            if self.stats.get(key, {}).get("generation") != generation:
                self.samples.pop(key, None)
                self.stats[key] = {"generation": generation, "run-count": 0, "skipped": 0}
            stat = self.stats[key]
            stat.update(running=False, status="disabled" if row["disabled"] else "waiting")
            stat.pop("rate", None)
            if row["disabled"]:
                continue
            try:
                index, count, now = _counter(row["interface"], row["traffic"])
            except (ValueError, OSError):
                stat.update(status="interface unavailable")
                self.samples.pop(key, None)
                continue
            previous = self.samples.get(key)
            self.samples[key] = (index, count, now, False)
            if not previous or index != previous[0] or count < previous[1] or now <= previous[2]:
                continue
            rate = (count - previous[1]) * 8_000_000_000 // (now - previous[2])
            trigger, threshold = row["trigger"], _threshold(row["threshold"])
            active = {"above": rate > threshold, "below": rate < threshold, "always": True}[trigger]
            self.samples[key] = (index, count, now, active)
            stat.update(rate=rate, running=True, status="matched" if active else "monitoring")
            if active and (trigger == "always" or not previous[3]):
                bindings = {k: row[k] for k in ("name", "interface", "traffic", "trigger")}
                bindings.update(threshold=threshold, value=rate, rate=rate)
                self._submit("traffic", key, generation, bindings)
        if self.stats:
            net.atomic(STATUS, json.dumps(self.stats))
        else:
            STATUS.unlink(missing_ok=True)

    def _notices(self,dhcp):
        """Consume only completed local events for known, enabled DHCP servers."""
        notices = {}
        now = time.monotonic_ns()
        if not SPOOL.is_dir() or SPOOL.is_symlink():
            return notices
        for path in sorted(SPOOL.glob("*.json"),key=lambda p:(len(p.name),p.name))[:128]:
            try:
                info = path.lstat()
                if path.is_symlink() or info.st_uid or info.st_mode & 0o077 or info.st_size>16384:
                    continue
                item = json.loads(path.read_text())
                if (self.bound is None or item["time"] < self.since or item["time"] > now
                        or now - item["time"] > MAX_AGE*10**9 or item["op"] not in ("add","del")):
                    continue
                mac = dhcp.mac(item["mac"])
                addr = ipaddress.IPv4Address(item["ip"])
                server = dhcp.origin(self.config,addr,live=True)
                if server not in self.hooks:
                    continue
                dev = self.hooks[server][0]
                if item["interface"] and item["interface"] != dev:
                    continue
                saved = self.config["leases"].get(mac,{})
                if saved.get("block-access") or saved.get("address",str(addr)) != str(addr):
                    continue
                fields = {k:item[k] for k in EXTRA_LEASE_FIELDS
                          if type(item.get(k)) is str and item[k].isprintable() and len(item[k].encode())<=765}
                key = (server,mac.upper(),str(addr))
                notices.setdefault(key,[]).append((item["op"]=="add",fields))
            except (OSError,KeyError,TypeError,ValueError):
                self._warn()
            finally:
                path.unlink(missing_ok=True)
        return notices

    def _transitions(self,live,notices):
        # Completed add/delete pairs can be invisible in both snapshots.
        # Ignore a late unpaired notice inconsistent with the current file.
        # This also de-duplicates callbacks when the file won the race.
        for key in sorted(set(self.bound) | set(live) | set(notices)):
            server,mac,address = key
            fields = {k:"" for k in EXTRA_LEASE_FIELDS}
            fields.update(self.bound.get(key,{}))
            fields.update({"leaseServerName":server,"leaseActMAC":mac,"leaseActIP":language.Address(address),
                           "interface":self.hooks[server][0]})
            state = key in self.bound
            transitions = []
            for new,extra in notices.get(key,()):
                fields.update(extra)
                if state != new:
                    transitions.append(dict(fields,leaseBound=int(new)))
                    state = new
            if state != (key in live):
                if transitions:
                    transitions.pop()
                else:
                    fields.update(live.get(key,{}))
                    transitions.append(dict(fields,leaseBound=int(key in live)))
            if key in live:
                live[key] = {**fields,**live[key]}
            for event in transitions:
                self._submit("lease",server,_fingerprint(self.hooks[server]),event)

    def _leases(self):
        import openros_dhcp as dhcp
        stamp = _stamp(net.STATE)
        if stamp != self.network_stamp:
            config = net.load()
            hooks = _hooks(config)
            if (hooks != self.hooks or any(config.get(k) != self.config.get(k)
                                          for k in ("servers", "pools", "addresses", "leases"))):
                self.bound = None
                self.since = time.monotonic_ns()
            self.config, self.hooks, self.network_stamp = config, hooks, stamp
        notices = self._notices(dhcp)
        if not self.hooks:
            return
        current = _stamp(dhcp.LEASES)
        if current is None and self.lease_stamp is not None:
            return  # A lease-file replacement is not a release of every address.
        if not notices and self.bound is not None and current == self.lease_stamp and (
                not self.expires or self.expires > time.time()):
            return
        live, expiry = {}, []
        for data in dhcp.lease_rows(self.config).values():
            server = data.get("active-server")
            if server not in self.hooks or data.get("status") != "bound" or data.get("blocked"):
                continue
            mac = dhcp.mac(data["active-mac-address"]).upper()
            address = str(ipaddress.IPv4Address(data["active-address"]))
            host = data.get("active-host-name", "")
            live[server, mac, address] = {
                "leaseServerName": server, "leaseActMAC": mac, "leaseActIP": language.Address(address),
                "lease-client-id":data.get("active-client-id",""),
                "lease-hostname": host if re.fullmatch(r"[A-Za-z0-9_.-]{1,255}", host) else "",
                "interface": self.hooks[server][0],
            }
            if int(data["expires"]):
                expiry.append(int(data["expires"]))
        if current != _stamp(dhcp.LEASES):
            return
        if self.bound is not None:
            self._transitions(live,notices)
        self.bound, self.lease_stamp, self.expires = live, current, min(expiry, default=None)

    def _connections(self):
        # A slow PPP reader cannot delay scheduled jobs or DHCP server events.
        if self.observation:
            if not self.observation.done():
                return
            task, self.observation = self.observation, None
            if task.exception():
                self._warn()
            else:
                started, changes, failed = task.result()
                if failed or time.monotonic() - started > MAX_AGE:
                    self._warn()
                if time.monotonic() - started <= MAX_AGE:
                    for event in changes:
                        self._submit(*event)
        self.observation = self.observer.submit(self.bindings.poll)

    def poll(self):
        if time.monotonic() < self.due:
            return
        self.due = time.monotonic() + 1
        self._finish()
        for sample in (self._traffic, self._leases, self._connections, self._netwatch):
            try:
                sample()
            except (OSError, ValueError, TypeError, KeyError, OverflowError):
                self._warn()
