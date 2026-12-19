# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Opt-in, non-promiscuous NetFlow and IPFIX accounting for named local links.

Only statistics and exit are sent to private softflowd control sockets.
No sampled-packet export, capture files, custom filters or payload interface.
"""
from contextlib import suppress
import hashlib
import ipaddress as ip
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time

import openros_network as net
import openros_provider as provider

BASE = "ip/traffic-flow"
TARGET = BASE + "/target"
SINGLE = {BASE}
SCHEMAS = {
    BASE: ("set", "?enabled interfaces cache-entries active-flow-timeout inactive-flow-timeout "
           "?packet-sampling #packet-sampling-interval #packet-sampling-space tracking-level "
           "!running-interfaces !status !finished-flows !active-flows !unmanaged-packets !packets !exported-flows"),
    TARGET: (provider.EDIT, "*dst-address #port version ?disabled src-address !actual-src-address !out-interface !gateway !status !exported-flows !running-interfaces"),
}
HINTS = {
    BASE: "Local flow metadata only. Use up to four interfaces and four trusted private UDP collectors. Each format and source requires its own cache per interface. Changes restart exporters. UDP export is unencrypted.",
    TARGET: "Each collector can select an independent version and local source. Blank means route selection. Explicit binding requires exporter IP support. Statistics reflect local export, not remote delivery.",
}
DEFAULTS = {
    BASE: {"enabled": False, "interfaces": "", "cache-entries": "8k",
           "active-flow-timeout": "30m", "inactive-flow-timeout": "15s",
           "packet-sampling": False, "packet-sampling-interval": 1, "packet-sampling-space": 9},
    TARGET: {"port": 2055, "version": "9", "disabled": True},
}
RUN = Path("/run/openros-flow")
VERSIONS = {"1": "1", "5": "5", "9": "9", "ipfix": "10", "10": "10"}
PRIVATE = tuple(map(ip.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
COUNTERS = {"active-flows": "Number of active flows", "finished-flows": "Flows expired",
            "unmanaged-packets": "Ignored packets", "packets": "Packets processed",
            "exported-flows": "Flows exported"}


def _devices(cfg):
    devices = cfg["interfaces"].split(",") if cfg["interfaces"] else []
    if len(devices) > 4 or len(set(devices)) != len(devices):
        raise ValueError("Use up to four different interface names")
    for dev in devices:
        if ":" in net.name(dev) or dev.lower() in ("lo", "any", "all", "none", "nflog", "nfqueue", "dbus-system", "dbus-session"):
            raise ValueError("Select a specific non-loopback Linux interface")
    return devices


def _seconds(value):
    match = re.fullmatch(r"([0-9]{1,6})([smh]?)", value)
    if not match:
        raise ValueError("Expected a duration in seconds, minutes or hours")
    return net.number(int(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600}[match[2]], 1, 86400)


def _cache(cfg):
    if not re.fullmatch(r"(1|2|4|8|16|32|64)k", cfg["cache-entries"].lower()):
        raise ValueError("Use cache entries of 1k, 2k, 4k, 8k, 16k, 32k or 64k")
    return int(cfg["cache-entries"][:-1]) * 1024


def _validate(tables):
    cfg = tables[BASE][0]
    devices = _devices(cfg)
    if _cache(cfg) * len(devices) > 131072:
        raise ValueError("The combined flow cache must not exceed 128k entries")
    if _seconds(cfg["inactive-flow-timeout"]) > _seconds(cfg["active-flow-timeout"]):
        raise ValueError("The inactive timeout must not exceed the active timeout")
    net.number(cfg["packet-sampling-space"], 1, 65534)
    if cfg["packet-sampling-interval"] != 1:
        raise ValueError("The exporter supports sampling one packet followed by a skip interval")
    if cfg.get("tracking-level", "full") not in ("ip", "proto", "full"):
        raise ValueError("Choose ip, proto or full tracking")
    seen, versions, sources = set(), set(), set()
    if len(tables[TARGET]) > 16:
        raise ValueError("At most 16 collector entries")
    for row in tables[TARGET]:
        address = ip.ip_address(row["dst-address"])
        if "%" in row["dst-address"] or not (address.is_loopback or any(address in block for block in PRIVATE)):
            raise ValueError("Use a trusted loopback, RFC1918 or ULA collector")
        token = address, net.number(row["port"], 1, 65535)
        if token in seen:
            raise ValueError("Duplicate collector")
        seen.add(token)
        if row["version"].lower() not in VERSIONS:
            raise ValueError("Select version 1, 5, 9 or IPFIX")
        source = row.get("src-address", "")
        if source:
            src = ip.ip_address(source)
            if ("%" in source or src.version != address.version or src.is_unspecified or src.is_multicast
                    or src.is_loopback != address.is_loopback or src.is_link_local):
                raise ValueError("Select a local unicast source compatible with this collector")
            source = str(src)
        if not row["disabled"]:
            sources.add(source)
            versions.add(VERSIONS[row["version"].lower()])
    active = sum(not r["disabled"] for r in tables[TARGET])
    if active > 4:
        raise ValueError("Enable up to four collectors")
    if len(_instances(tables))*_cache(cfg)>131072:
        raise ValueError("Reduce the per-exporter cache or number of active interface and format pairs")
    if cfg["enabled"] and (not active or not devices):
        raise ValueError("Select interfaces and enable a collector first")


DB = provider.Database("flow", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _runtime():
    RUN.mkdir(mode=0o700, exist_ok=True)
    if RUN.is_symlink() or RUN.stat().st_uid != 0 or RUN.stat().st_mode & 0o077:
        raise ValueError("Private flow runtime directory required")


def _control(dev, action):
    if action not in ("statistics", "exit"):
        raise ValueError("Unknown statistics action")
    ctl = RUN / (net.name(dev) + ".ctl")
    if not ctl.is_socket() or ctl.is_symlink():
        raise ValueError("Flow accounting socket is unavailable")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(0.6)
        conn.connect(str(ctl))
        conn.sendall((action + "\n").encode())
        data = bytearray()
        while len(data) < 65536:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data.extend(chunk)
    text = data.decode("ascii", "replace")
    if not text.startswith("softflowd["):
        raise ValueError("Unknown flow service")
    return text


def _stats(dev):
    text = _control(dev, "statistics")
    counts = {}
    for key, caption in COUNTERS.items():
        match = re.search(r"^" + re.escape(caption) + r": ([0-9]+)", text, re.M)
        if match:
            counts[key] = int(match[1])
    if "active-flows" not in counts:
        raise ValueError("Unrecognized statistics response")
    return counts


def _stop(dev):
    ctl, pidfile = RUN / (dev + ".ctl"), RUN / (dev + ".pid")
    if ctl.exists():
        try:
            _control(dev, "exit")
        except (FileNotFoundError, ConnectionRefusedError):
            pass
        except OSError:
            raise ValueError("Unable to stop the managed flow exporter on " + dev) from None
        deadline = time.monotonic() + 2
        while ctl.exists():
            try:
                _stats(dev)
            except (FileNotFoundError, ConnectionRefusedError, ConnectionResetError):
                break
            if time.monotonic() >= deadline:
                raise ValueError("Flow exporter is still active on " + dev)
            time.sleep(0.04)
        ctl.unlink(missing_ok=True)
    pidfile.unlink(missing_ok=True)


def _route(row):
    source = row.get("src-address", "")
    dst = row["dst-address"]
    args = ["ip", "-j", "route", "get", dst]
    if source:
        args.extend(["from", source])
    route = json.loads(net.command(*args))[0]
    if not route.get("dev") or route.get("type", "unicast") not in ("unicast", "local"):
        raise ValueError("No route to the flow collector")
    return {"out-interface": route["dev"], "actual-src-address": source or route.get("prefsrc", ""),
            "gateway": route.get("gateway", "")}


def _instances(tables):
    groups = {}
    for row in tables[TARGET]:
        if not row["disabled"]:
            src = str(ip.ip_address(row["src-address"])) if row.get("src-address") else ""
            groups.setdefault((VERSIONS[row["version"].lower()],src),[]).append(row)
    result = {}
    for dev in _devices(tables[BASE][0]):
        for (version,src),targets in groups.items():
            name = "f"+hashlib.sha256(f"{dev}/{version}/{src}".encode()).hexdigest()[:14]
            if name in result:
                raise ValueError("Duplicate exporter instance")
            result[name] = dev,targets
    return result


def _args(binary, dev, cfg, active, instance):
    from openros_fabric import owns as fabric_port
    if fabric_port(dev):
        raise ValueError("Use a separate interface outside the dedicated fabric")
    index = socket.if_nametoindex(dev)
    if not 1 <= index <= 65535:
        raise ValueError("Flow interface index exceeds 16 bits")
    endpoints = []
    for target in active:
        addr = ip.ip_address(target["dst-address"])
        endpoints.append((str(addr) if addr.version == 4 else f"[{addr}]") + ":" + str(target["port"]))
    version = VERSIONS[active[0]["version"].lower()]
    args = [binary, "-N", "-T", cfg.get("tracking-level", "full"), "-i", f"{index}:{dev}", "-n", ",".join(endpoints),
            "-m", str(_cache(cfg)), "-v", version, "-P", "udp",
            "-c", str(RUN / (instance + ".ctl")), "-p", str(RUN / (instance + ".pid"))]
    if active[0].get("src-address"):
        args.extend(("-e", str(ip.ip_address(active[0]["src-address"]))))
    if cfg["packet-sampling"]:
        args.extend(("-s", str(1 + cfg["packet-sampling-space"])))
    unused = _seconds(cfg["inactive-flow-timeout"])
    for key in ("general", "tcp", "tcp.rst", "tcp.fin", "udp", "icmp"):
        args.extend(("-t", f"{key}={unused}"))
    args.extend(("-t", "maxlife=" + str(_seconds(cfg["active-flow-timeout"])),
                 "-t", "expint=" + str(min(unused, 5))))
    return args


def _start(tables):
    binary = shutil.which("softflowd", path="/usr/sbin:/usr/bin:/sbin:/bin")
    if not binary:
        raise ValueError("Install softflowd before enabling flow accounting")
    cfg = tables[BASE][0]
    active = [r for r in tables[TARGET] if not r["disabled"]]
    for target in active:
        try:
            _route(target)
        except (OSError, subprocess.SubprocessError, IndexError, ValueError):
            raise ValueError("No usable route from the selected source to " + target["dst-address"]) from None
    commands = {name: _args(binary, dev, cfg, targets, name) for name,(dev,targets) in _instances(tables).items()}
    started = []
    try:
        for dev, args in commands.items():
            ctl = RUN / (dev + ".ctl")
            if ctl.exists():
                try:
                    _stats(dev)
                except (FileNotFoundError, ConnectionRefusedError):
                    ctl.unlink(missing_ok=True)
                else:
                    raise ValueError("A managed exporter already exists for " + dev)
            started.append(dev)
            # Use daemon mode so softflowd drops privileges after binding.
            cp = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=4,
                                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
            if cp.returncode:
                raise ValueError("Flow exporter rejected interface " + dev)
            deadline = time.monotonic() + 3
            while True:
                try:
                    _stats(dev)
                    break
                except (OSError, ValueError):
                    if time.monotonic() >= deadline:
                        raise ValueError("Flow exporter did not start on " + dev) from None
                    time.sleep(.08)
    except Exception:
        failed = []
        for dev in reversed(started):
            try:
                _stop(dev)
            except (OSError, ValueError):
                failed.append(dev)
        if failed:
            raise ValueError("Check flow exporter shutdown on " + ",".join(failed)) from None
        raise


def _transition(tables, previous):
    cfg, old = tables[BASE][0], previous[BASE][0]
    if tables==previous or not old["enabled"] and not cfg["enabled"]:
        return
    _runtime()
    if old["enabled"]:
        failures = []
        for dev in _instances(previous):
            try:
                _stop(dev)
            except (OSError, ValueError):
                failures.append(dev)
        if failures:
            raise ValueError("Could not confirm shutdown of " + ",".join(failures))
    if cfg["enabled"]:
        try:
            _start(tables)
        except Exception:
            if old["enabled"]:
                _start(previous)
            raise


def change(path, verb, attrs):
    with provider.locked("network"):
        return DB.change(path, verb, attrs, apply=_transition)


def check_detach(devices):
    cfg = DB.load()[BASE][0]
    if cfg["enabled"] and set(_devices(cfg)) & set(devices):
        raise ValueError("Disable traffic flow before removing a selected interface")


def read(path):
    with provider.locked(DB.name):
        tables = DB.load()
        cfg = tables[BASE][0]
        counters = {}
        instances = _instances(tables)
        if cfg["enabled"]:
            _runtime()
            for dev in instances:
                with suppress(OSError, ValueError):
                    counters[dev] = _stats(dev)
        status = ("disabled" if not cfg["enabled"] else
                  "running" if len(counters)==len(instances) else "degraded")
        def totals_for(names):
            links = {}
            for name in names:
                if name in counters:
                    links.setdefault(instances[name][0],counters[name])
            totals = {key:sum(c[key] for c in links.values()) for key in COUNTERS
                      if links and all(key in c for c in links.values())}
            return {**totals,"running-interfaces":",".join(links)}
        if path == BASE:
            return [{"tracking-level": "full", **cfg, **totals_for(instances), "status": status}]
        rows = []
        for row in tables[TARGET]:
            result = {**row, "status": "disabled" if row["disabled"] else status}
            if not row["disabled"]:
                keys = [name for name,(_,targets) in instances.items() if row in targets]
                if cfg["enabled"]:
                    result["status"] = "exporting" if all(k in counters for k in keys) else "degraded"
                result.update({k:v for k,v in totals_for(keys).items() if k in ("running-interfaces","exported-flows")})
                try:
                    result.update(_route(row))
                except (OSError, ValueError, subprocess.SubprocessError, IndexError):
                    result["status"] = "route unavailable"
            rows.append(result)
        return rows


def boot():
    with provider.locked("network"), provider.locked(DB.name):
        tables = DB.load()
        if not tables[BASE][0]["enabled"]:
            return
        _runtime()
        _start(tables)
