# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The events of this router that start scripts. The scheduler looks for them about once a second."""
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
import openros_script_bindings as bindings
import openros_script_hooks as hooks
import openros_scripts as scripts


BASE = "tool/traffic-monitor"
SINGLE = set()
SCHEMAS = {
    BASE: (provider.EDIT, "*name *interface traffic trigger threshold ~on-event ?disabled comment "
           "!running !status !rate !run-count !last-started"),
}
HINTS = {
    BASE: "Sample received or transmitted bits per second. The script runs when the rate goes above the threshold, below it, "
          "or always when it crosses it. Threshold accepts decimal k, M and G. Enter a stored script name or inline source. "
          "New monitors start disabled.",
}
DEFAULTS = {BASE: {"traffic": "received", "trigger": "above", "threshold": "0",
                   "disabled": True, "comment": ""}}
STATUS = Path("/run/openros-script-events.json")
SPOOL = Path("/run/openros-lease-events")
HOST = r"[A-Za-z0-9_.-]{1,255}"
MAX_RULES = 64
# How old the notice of a lease may be, in seconds.
MAX_AGE = 15


def validate_lease_script(value):
    """The script of a hook is kept as it was written. As on the reference, a mistake in it shows in the log when it runs."""
    if not isinstance(value, str) or len(value.encode()) > 32768:
        raise ValueError("Expected a script name or at most 32 KiB of source")
    scripts.stored_source(value)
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
        _threshold(row["threshold"])
        validate_lease_script(row.get("on-event", ""))


DB = provider.Database("script-events", SCHEMAS, DEFAULTS, SINGLE, _validate, retired={BASE: {"policy"}})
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


class Watcher:
    """Looks for the events, and hands each to the runner with the script that the hook has at that moment."""
    def __init__(self, runner=None, boot=False):
        """boot: the router has just started, so what is there at the first look is new."""
        self.runner = runner or hooks.Runner()
        self.boot = boot
        self.observer = ThreadPoolExecutor(max_workers=1, thread_name_prefix="openros-local-state")
        self.observation = None
        self.bindings = bindings.Bindings(boot)
        self.rows, self.samples, self.stats = [], {}, {}
        self.settings_stamp = self.network_stamp = self.lease_stamp = None
        self.config, self.hooks, self.bound, self.fresh = {}, {}, None, set()
        self.since = 0 if boot else time.monotonic_ns()
        self.expires = None
        self.warned = 0
        self.due = 0

    def _warn(self):
        if time.monotonic() >= self.warned:
            syslog.syslog(syslog.LOG_WARNING, "The state of the events could not be read")
            self.warned = time.monotonic() + 60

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
                self.stats[key] = {"generation": generation, "run-count": 0}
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
            # The state goes on when the settings stay: above the threshold, or None before the first measurement.
            self.samples[key] = (index, count, now, previous[3] if previous and index == previous[0] else None)
            if not previous or index != previous[0] or count < previous[1] or now <= previous[2]:
                continue
            rate = (count - previous[1]) * 8_000_000_000 // (now - previous[2])
            trigger, above = row["trigger"], rate > _threshold(row["threshold"])
            self.samples[key] = (index, count, now, above)
            stat.update(rate=rate, running=True, status="monitoring" if above != (trigger != "below") else "matched")
            # As on the reference, a script runs when the rate crosses the threshold and not while it stays on one side.
            if above != previous[3] and trigger in ("always", "above" if above else "below") and row.get("on-event"):
                self.runner.add("traffic", row["name"], row["on-event"], {})
                stat.update({"run-count": stat["run-count"] + 1, "last-started": int(time.time())})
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
                if (item["time"] < self.since or item["time"] > now or item["op"] not in ("add","del")
                        or not self.boot and (self.bound is None or now - item["time"] > MAX_AGE*10**9)):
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
                name = item.get("lease-hostname")
                fields = {"lease-hostname": name} if type(name) is str and re.fullmatch(HOST, name) else {}
                key = (server,mac.upper(),str(addr))
                notices.setdefault(key,[]).append((item["op"]=="add",fields))
            except (OSError,KeyError,TypeError,ValueError):
                self._warn()
            finally:
                path.unlink(missing_ok=True)
        return notices

    def _transitions(self,dhcp,live,notices):
        # Completed add/delete pairs can be invisible in both snapshots.
        # Ignore a late unpaired notice inconsistent with the current file.
        # This also de-duplicates callbacks when the file won the race.
        for key in sorted(set(self.bound) | set(live) | set(notices)):
            server,mac,address = key
            fields = {"lease-hostname": "", **self.bound.get(key, {}), "leaseServerName": server, "leaseActMAC": mac, "leaseActIP": address}
            state = key in self.bound
            transitions = []
            for new,extra in notices.get(key,()):
                fields.update(extra)
                if state != new:
                    transitions.append(dict(fields,leaseBound=str(int(new))))
                    state = new
            if state != (key in live):
                if transitions:
                    transitions.pop()
                else:
                    fields.update(live.get(key,{}))
                    transitions.append(dict(fields,leaseBound=str(int(key in live))))
            if key in live:
                live[key] = {**fields,**live[key]}
            for event in transitions:
                if event["leaseBound"] == "1":
                    event["lease-options"] = dhcp.sent(self.config, server, address)
                self.runner.add("lease", server, self.hooks[server][1], event)

    def _leases(self):
        import openros_dhcp as dhcp
        stamp = _stamp(net.STATE)
        if stamp != self.network_stamp:
            config = net.load()
            found = _hooks(config)
            if self.bound is None and not self.boot:
                self.since = time.monotonic_ns()
            elif self.bound is not None:
                gone = {server: hook for server, hook in self.hooks.items() if server not in found}
                for key in sorted(self.bound):
                    row = config["servers"].get(self.hooks[key[0]][0], {})
                    if key[0] in gone:
                        # A server that is off gives up its leases. One that is gone or has no script tells nobody.
                        if row.get("name") == key[0] and row.get("lease-script") and row.get("disabled"):
                            self.runner.add("lease", key[0], row["lease-script"], {**self.bound[key], "leaseBound": "0"})
                        del self.bound[key]
                # What a server had given out when it got its script is no event.
                self.fresh = found.keys() - self.hooks.keys() & {row["name"] for row in self.config["servers"].values()}
            self.config, self.hooks, self.network_stamp, self.lease_stamp = config, found, stamp, None
        notices = self._notices(dhcp)
        if not self.hooks:
            return
        current = _stamp(dhcp.LEASES)
        if current is None and self.lease_stamp is not None:
            return  # A lease-file replacement is not a release of every address.
        if not notices and self.bound is not None and current == self.lease_stamp and (
                not self.expires or self.expires > time.time()):
            return
        live, expiry, held = {}, [], dhcp.leased()
        for data in dhcp.lease_rows(self.config).values():
            server = data.get("active-server")
            if server not in self.hooks or data.get("status") != "bound" or data.get("blocked"):
                continue
            mac = dhcp.mac(data["active-mac-address"]).upper()
            address = str(ipaddress.IPv4Address(data["active-address"]))
            host = data.get("active-host-name", "")
            live[server, mac, address] = {"leaseServerName": server, "leaseActMAC": mac, "leaseActIP": address,
                                          "lease-hostname": host if re.fullmatch(HOST, host) else ""}
            if int(data["expires"]):
                expiry.append(int(data["expires"]))
        if current != _stamp(dhcp.LEASES):
            return
        for key, row in (self.bound or {}).items():
            # A server that waits for its address or its pool still has its clients.
            if (key[1:] in held and not any(other[1:] == key[1:] for other in live)
                    and not self.config["leases"].get(dhcp.mac(key[1]), {}).get("block-access")):
                live[key] = row
        if self.bound is None and self.boot:
            # The leases from before the restart are none that somebody got now.
            self.bound = {key: row for key, row in live.items() if key not in notices}
        if self.bound is not None:
            self.bound.update({key: row for key, row in live.items() if key[0] in self.fresh})
            self.fresh = set()
            self._transitions(dhcp,live,notices)
        self.bound, self.lease_stamp, self.expires, self.boot = live, current, min(expiry, default=None), False

    def _connections(self):
        # A slow PPP reader cannot delay scheduled jobs or DHCP server events.
        if self.observation:
            if not self.observation.done():
                return
            task, self.observation = self.observation, None
            if task.exception():
                self._warn()
            else:
                changes, failed = task.result()
                if failed:
                    self._warn()
                for event in changes:
                    self.runner.add(*event)
        self.observation = self.observer.submit(self.bindings.poll)

    def poll(self):
        if time.monotonic() < self.due:
            return
        self.due = time.monotonic() + 1
        for sample in (self._traffic, self._leases, self._connections):
            try:
                sample()
            except (OSError, ValueError, TypeError, KeyError, OverflowError):
                self._warn()
