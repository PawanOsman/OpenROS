# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Opt-in, non-promiscuous NetFlow and IPFIX accounting for local links.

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
    BASE: "Flow metadata of the interfaces and interface lists you select, sent to up to four UDP collectors you trust. Bridge ports count through their bridge. "
          "Every interface, format and source has an exporter with a share of the cache, 32 at most. UDP export is unencrypted, "
          "so a collector outside your own network lets others read it.",
    TARGET: "Each collector can select an independent version and local source. Blank means route selection. Explicit binding requires exporter IP support. Statistics reflect local export, not remote delivery.",
}
DEFAULTS = {
    BASE: {"enabled": False, "interfaces": "all", "cache-entries": "128k",
           "active-flow-timeout": "30m", "inactive-flow-timeout": "15s",
           "packet-sampling": False, "packet-sampling-interval": 0, "packet-sampling-space": 0},
    TARGET: {"port": 2055, "version": "9", "disabled": True},
}
RUN = Path("/run/openros-flow")
JAIL = Path("/run/softflowd/chroot")
VERSIONS = {"1": "1", "5": "5", "9": "9", "ipfix": "10", "10": "10"}
BUILTIN = {"all", "none", "static", "dynamic"}
MOST_FLOWS, MOST_EXPORTERS = 1 << 17, 32
FAILED = RUN / "failed.json"  # Exporters that did not start, so that following the interfaces does not try again.
COUNTERS = {"active-flows": "Number of active flows", "finished-flows": "Flows expired",
            "unmanaged-packets": "Ignored packets", "packets": "Packets processed",
            "exported-flows": "Flows exported"}


def _words(cfg):
    words = cfg["interfaces"].split(",") if cfg["interfaces"] else []
    if len(words) > 16 or len(set(words)) != len(words):
        raise ValueError("Use up to 16 different interfaces or lists")
    return words


def _groups(words):
    """Those that name a group or an interface list instead of one interface."""
    lists = {row["name"] for row in _lists().get("interface/list", ())} if set(words) - BUILTIN else set()
    return [word for word in words if word in BUILTIN | lists]


def _lists():
    from openros_sections import _load
    try:
        return _load()["tables"]
    except (OSError, ValueError, KeyError):
        return {}


def _links():
    """The interfaces that carry packets of their own: {name: number}. A port counts through its bridge or bond."""
    from openros_fabric import owns as fabric_port
    links = {row["ifname"]: row for row in json.loads(net.command("ip", "-j", "-d", "link", "show") or "[]")}
    found = {}
    for name, row in links.items():
        master = links.get(row.get("master"), {}).get("linkinfo", {}).get("info_kind", "vrf")
        kind = row.get("linkinfo", {}).get("info_kind")
        if ("UP" in row.get("flags", ()) and row.get("link_type") in ("ether", "ppp", "none") and master == "vrf"
                and kind not in ("vrf", "dummy", "ifb") and row["ifindex"] <= 65535 and not fabric_port(name)):
            found[name] = row["ifindex"]
    return dict(sorted(found.items(), key=lambda item: item[1]))


def _devices(cfg):
    """The interfaces that are measured now, those that were named first."""
    words = _words(cfg)
    groups = _groups(words)
    named = [word for word in words if word not in groups]
    if not groups:
        return named
    from openros_firewall_rules import members
    chosen = set().union(*members(groups).values())
    return named + [name for name in _links() if name in chosen and name not in named]


def _seconds(value):
    match = re.fullmatch(r"([0-9]{1,6})([smh]?)", value)
    if not match:
        raise ValueError("Expected a duration in seconds, minutes or hours")
    return net.number(int(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600}[match[2]], 1, 86400)


def _cache(cfg):
    found = re.fullmatch(r"((?:1|2|4|8|16|32|64|128|256|512)k|(?:1|2|4|8|16|32)m)", cfg["cache-entries"].lower())
    if not found:
        raise ValueError("Use cache entries of 1k to 512k or 1M to 32M, in powers of two")
    return int(found[1][:-1]) << (10 if found[1].endswith("k") else 20)


def _share(cfg, exporters):
    """How many flows one exporter keeps. All of them share the cache, of which OpenROS uses up to 128k entries.

    The share halves when their number doubles, so that one more interface seldom restarts the others."""
    return max(1024, min(_cache(cfg), MOST_FLOWS) >> max(exporters - 1, 0).bit_length())


def _validate(tables):
    cfg = tables[BASE][0]
    words = _words(cfg)
    for dev in set(words) - set(_groups(words)):
        if ":" in net.name(dev) or dev.lower() in ("lo", "any", "nflog", "nfqueue", "dbus-system", "dbus-session"):
            raise ValueError("Select interfaces or interface lists. The loopback interface is not measured")
    _cache(cfg)
    if _seconds(cfg["inactive-flow-timeout"]) > _seconds(cfg["active-flow-timeout"]):
        raise ValueError("The inactive timeout must not exceed the active timeout")
    net.number(cfg["packet-sampling-space"], 0, 65534)
    if cfg["packet-sampling"] and (cfg["packet-sampling-interval"] != 1 or not cfg["packet-sampling-space"]):
        raise ValueError("The exporter samples one packet and skips the next ones. Use an interval of 1 and a space of 1 or more")
    net.number(cfg["packet-sampling-interval"], 0, 1)
    if cfg.get("tracking-level", "full") not in ("ip", "proto", "full"):
        raise ValueError("Choose ip, proto or full tracking")
    seen, versions, sources = set(), set(), set()
    if len(tables[TARGET]) > 16:
        raise ValueError("At most 16 collector entries")
    for row in tables[TARGET]:
        address = ip.ip_address(row["dst-address"])
        if "%" in row["dst-address"] or address.is_multicast or address.is_unspecified or address.is_link_local or str(address) == "255.255.255.255":
            raise ValueError("Use the unicast address of a collector")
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
    if sum(not r["disabled"] for r in tables[TARGET]) > 4:
        raise ValueError("Enable up to four collectors")


DB = provider.Database("flow", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _runtime():
    RUN.mkdir(mode=0o700, exist_ok=True)
    if RUN.is_symlink() or RUN.stat().st_uid != 0 or RUN.stat().st_mode & 0o077:
        raise ValueError("Private flow runtime directory required")
    # softflowd locks itself into this empty directory when it drops its rights, and /run starts empty.
    JAIL.mkdir(mode=0o755, parents=True, exist_ok=True)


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


def _reachable(row):
    try:
        return _route(row)
    except (OSError, subprocess.SubprocessError, IndexError, ValueError):
        return None


def _instances(tables):
    """The exporters that should run now: {name: (interface, its arguments, its collectors)}.

    The name tells everything that needs a new start. A collector without a route waits for one."""
    cfg, groups = tables[BASE][0], {}
    if not cfg["enabled"]:
        return {}
    for row in tables[TARGET]:
        if not row["disabled"] and _reachable(row):
            src = str(ip.ip_address(row["src-address"])) if row.get("src-address") else ""
            groups.setdefault((VERSIONS[row["version"].lower()], src), []).append(row)
    pairs = [(dev, targets) for dev in (_devices(cfg) if groups else ()) for targets in groups.values()][:MOST_EXPORTERS]
    result = {}
    for dev, targets in pairs:
        try:
            args = _args(dev, cfg, targets, _share(cfg, len(pairs)))
        except OSError:
            continue  # The interface is not there.
        result["f" + hashlib.sha256("\0".join(args).encode()).hexdigest()[:14]] = dev, args, targets
    return result


def _args(dev, cfg, active, cache):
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
    args = ["-N", "-T", cfg.get("tracking-level", "full"), "-i", f"{index}:{dev}", "-n", ",".join(endpoints),
            "-m", str(cache), "-v", version, "-P", "udp"]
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


def _running():
    return {path.stem for path in RUN.glob("f*.ctl")}


def _launch(name, dev, args):
    binary = shutil.which("softflowd", path="/usr/sbin:/usr/bin:/sbin:/bin")
    if not binary:
        raise ValueError("Install softflowd before enabling flow accounting")
    # In daemon mode softflowd drops its rights after binding.
    done = subprocess.run([binary, *args, "-c", str(RUN / (name + ".ctl")), "-p", str(RUN / (name + ".pid"))],
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    if done.returncode:
        raise ValueError("Flow exporter rejected interface " + dev)
    deadline = time.monotonic() + 3
    while True:
        try:
            _stats(name)
            return
        except (OSError, ValueError):
            if time.monotonic() >= deadline:
                raise ValueError("Flow exporter did not start on " + dev) from None
            time.sleep(.08)


def _alive(name):
    try:
        return bool(_stats(name))
    except (OSError, ValueError):
        return False


def _reconcile(tables, again=False):
    """Run the exporters that should run and no other. True when one was started or stopped.

    An interface that was named must work. One of a group that the exporter cannot read is left out."""
    wanted, running = _instances(tables), _running()
    if not wanted and not running:
        return False
    _runtime()
    if again:
        FAILED.unlink(missing_ok=True)
    try:
        failed = set(json.loads(FAILED.read_text()))
    except (OSError, ValueError):
        failed = set()
    keep = {name for name in running & wanted.keys() if _alive(name)}
    stuck = []
    for name in running - keep:
        try:
            _stop(name)
        except (OSError, ValueError):
            stuck.append(name)
    if stuck:
        raise ValueError("Could not confirm shutdown of " + ",".join(stuck))
    words, moved = _words(tables[BASE][0]), bool(running - keep)
    for name, (dev, args, _) in wanted.items():
        if name in keep or name in failed and not again:
            continue
        try:
            _launch(name, dev, args)
            moved = True
        except (OSError, ValueError, subprocess.SubprocessError):
            with suppress(OSError, ValueError):
                _stop(name)
            if again and dev in words:
                raise
            failed.add(name)
            FAILED.write_text(json.dumps(sorted(failed & wanted.keys())))
    return moved


def _named(tables):
    words = _words(tables[BASE][0])
    return set(words) - set(_groups(words))


def _transition(tables, previous):
    if tables == previous:
        return
    for dev in _named(tables) - _named(previous):
        if not Path("/sys/class/net", dev).exists():
            raise ValueError("There is no interface or interface list " + dev)
    try:
        _reconcile(tables, True)
    except Exception:
        _reconcile(previous, True)
        raise


def refresh():
    """Follow interfaces, routes and lists that changed, and start an exporter again that ended."""
    with provider.locked("network"), provider.locked(DB.name):
        return _reconcile(DB.load())


def change(path, verb, attrs):
    with provider.locked("network"):
        return DB.change(path, verb, attrs, apply=_transition)


def check_detach(devices):
    tables = DB.load()
    if tables[BASE][0]["enabled"] and _named(tables) & set(devices):
        raise ValueError("Disable traffic flow before removing a selected interface")


def follow_list(old, new):
    """An interface list has another name, or is gone, or has other members."""
    if not DB.path.exists():
        return
    words = _words(DB.load()[BASE][0])
    if old != new and old in words:
        words = [new if word == old else word for word in words]
        change(BASE, "set", {"interfaces": ",".join(filter(None, words)) or "none"})
    else:
        refresh()


def read(path):
    with provider.locked(DB.name):
        tables = DB.load()
        cfg = tables[BASE][0]
        counters = {}
        instances = _instances(tables)
        if instances:
            _runtime()
            for name in instances:
                with suppress(OSError, ValueError):
                    counters[name] = _stats(name)
        status = ("disabled" if not cfg["enabled"] else
                  "waits for a target" if all(row["disabled"] for row in tables[TARGET]) else
                  "waits for a route or an interface" if not instances else
                  "running" if len(counters) == len(instances) else "degraded")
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
                keys = [name for name, (_, _, targets) in instances.items() if row in targets]
                if cfg["enabled"]:
                    result["status"] = "exporting" if keys and all(k in counters for k in keys) else "degraded"
                result.update({k:v for k,v in totals_for(keys).items() if k in ("running-interfaces","exported-flows")})
                try:
                    result.update(_route(row))
                except (OSError, ValueError, subprocess.SubprocessError, IndexError):
                    result["status"] = "route unavailable"
            rows.append(result)
        return rows


def boot():
    with provider.locked("network"), provider.locked(DB.name):
        _reconcile(DB.load())
