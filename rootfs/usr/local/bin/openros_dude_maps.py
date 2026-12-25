# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Dude map projection and alarms over prior observations. No network requests."""
from collections import defaultdict
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import time

import openros_dude_catalog as d
import openros_extras as extras
import openros_files as files
from openros_observer_netwatch import duration
import openros_provider as provider

EVENTS = "dude/notifications"
MONITOR = "dude/server-config"
MAX_ELEMENTS = 512
MAX_OBSERVATIONS = 512
LABELS = ("inventory", "identity", "address", "mac")


def _timer(row, key, default, low=5, high=86400):
    return duration(row.get(key) or default, low, high)


def validate(tables):
    profiles = {r["name"]:r for r in tables[d.mibs.PROFILES]}
    for row in tables[d.LINKS]:
        name = row.get("snmp-profile")
        if (name or row.get("require-up") or "interface" in row) and (name or row.get("snmp-type") or row.get("snmp-speed") or row.get("require-up")) and (
                not name or profiles.get(name, {}).get("interface") != row.get("interface")):
            raise ValueError("Select a matching interface SNMP profile to use SNMP link criteria")
        for field, limit in (("snmp-type", 65535), ("snmp-speed", 10**16)):
            if row.get(field) and (not re.fullmatch("[1-9][0-9]{0,16}", row[field]) or int(row[field]) > limit):
                raise ValueError("SNMP link selectors use numeric ifType and speed in bit/s")
    for row in tables[d.MAPS]:
        _timer(row, "probe-interval", "30s")
        _timer(row, "probe-timeout", "5s", .001, 60)
        _timer(row, "label-refresh-interval", "30s")
        if not 1 <= row.get("probe-down-count", 1) <= 20:
            raise ValueError("Use 1–20 map observations before raising an alarm")
        labels = d._list(row.get("notifications"))
        if len(labels) > 4 or len(set(labels)) != len(labels):
            raise ValueError("Use up to four distinct event labels")
        for name in labels:
            provider.label(name)
    for row in tables[d.ELEMENTS]:
        if row.get("image"):
            files._name(row["image"])
        if not 10 <= row.get("image-scale", 100) <= 400:
            raise ValueError("Use a 10–400 percent image scale")
        _timer(row, "label-refresh-interval", "30s")
    for row in tables[d.PASSIVE]:
        if row.get("mode") not in (None, "", "passive","leases","combined","fast") or row.get("agent") not in (None, "", "local"):
            raise ValueError("Use the local neighbor cache, active DHCP leases, both, or fast to scan by ping")
        if row.get("mode") == "fast":
            prefix = ip.ip_network(row["network"])
            if prefix.version != 4 or prefix.prefixlen < 22:
                raise ValueError("Scan an IPv4 network of up to 1022 addresses by ping")
        if row.get("device-name-preference") and row["device-name-preference"] not in LABELS:
            raise ValueError("Choose inventory, identity, address or mac")
        _timer(row, "scan-interval", "30s")


def _bitmap(name):
    # Accept only plain PBM pixel grids. Never forward source bytes, XML or URLs.
    if not name.lower().endswith(".pbm"):
        return ""
    try:
        with files._directory() as directory:
            if directory is None:
                return ""
            with files._open(directory, name) as (fd, _):
                raw = os.read(fd, files.MAX_FILE).decode("ascii")
        lines = " ".join(line.partition("#")[0] for line in raw.splitlines())
        magic, w, h, pixels = lines.split(None, 3)
        width, height = int(w), int(h)
        pixels = "".join(pixels.split())
        if (magic == "P1" and 1 <= width <= 32 and 1 <= height <= 32 and
                len(pixels) == width * height and set(pixels) <= {"0", "1"}):
            return f"{width}x{height}/" + format(int(pixels, 2), "x")
    except (ValueError, OSError):
        pass
    return ""


def styles(tables):
    profiles = {r["name"]:r for r in d.mibs.read(d.mibs.PROFILES, tables)} if tables[d.mibs.PROFILES] else {}
    for row in tables[d.LINKS]:
        profile = profiles.get(row.get("snmp-profile"), {})
        matched = not row.get("snmp-profile") or (
            profile.get("status") == "ok" and profile.get("interface") == row["interface"]
            and (not row.get("require-up") or profile.get("if-oper-status")==profile.get("if-admin-status")==1)
            and all(not row.get(k) or int(row[k]) == profile.get(f)
                    for k, f in (("snmp-type", "if-type"), ("snmp-speed", "if-speed"))))
        rates = {"rx-rate":profile.get("in-rate",""),"tx-rate":profile.get("out-rate","")} if matched else {}
        yield {**row, "matched": matched, "profile-status": profile.get("status", ""),**rates}


def _watchers(tables):
    # Netwatch scheduling is independent. Reading its cache starts no checks.
    import openros_observer as observer
    result = defaultdict(dict)
    try:
        for row in observer.read(observer.WATCH):
            if row["disabled"] or not row.get("name"):
                continue
            host = row["dns-server"] if row["type"] == "dns" else row["host"]
            result[str(ip.ip_address(host))][row["name"]] = row
    except (OSError, ValueError, KeyError):
        result.clear()
    # Services of a device go by the name of their probe.
    addresses = {row["name"]: row["addresses"] for row in tables[d.DEVICE]}
    if any(row["device"] == "local" for row in tables[d.monitor.SERVICES]):
        addresses["local"] = extras.read(d.DEVICE)[0]["addresses"]
    for row in d.monitor.services(tables, True):
        for item in d._list(addresses.get(row["device"])):
            if row["status"] != "disabled":
                result[str(ip.ip_interface(item).ip)][row["probe"]] = {
                    "status": {"unstable": "up"}.get(row["status"], row["status"]),
                    "last-check": max(row.get("time-last-up", ""), row.get("time-last-down", ""))}
    return result


def _services(addresses, watchers):
    return {name:row for address in addresses for name, row in watchers.get(address, {}).items()}


def _classify(services, types):
    candidates = []
    for row in types.values():
        required = set(d._list(row.get("required-services")))
        if required and all(services.get(name, {}).get("status") == "up" for name in required):
            candidates.append((len(required), row["name"]))
    return min(candidates, key=lambda pair:(-pair[0], pair[1]))[1] if candidates else ""


def _health(dev, services, dtype, timeout=60):
    required = set(d._list(dtype.get("required-services")))
    allowed = set(d._list(dtype.get("allowed-services")))
    ignored = set(d._list(dtype.get("ignored-services")))
    selected = sorted(((required | allowed) if allowed else (set(services) | required)) - ignored)
    failures, unavailable, statuses, stamps = [], [], [], []
    for name in selected:
        state = services.get(name, {})
        value = state.get("status", "missing")
        if state.get("last-check"):
            stamps.append(state["last-check"])
        if value == "up":
            for k in ("rtt-max", "http-response-time", "tcp-connect-time", "dns-response-time"):
                if state.get(k) and duration(state[k], 0, 86400) > timeout:
                    value = "timeout"
                    break
        if value in ("down", "error", "timeout"):
            failures.append(name)
        elif value != "up" and (name in required or state):
            unavailable.append(name)
        statuses.append(name + "=" + value)
    status = ("disabled" if dev.get("disabled") else "alarm" if failures else "unknown" if unavailable
              else "ok" if services and selected else "unmonitored")
    if dev.get("disabled"):
        statuses, failures, unavailable = [], [], []
    return {"service-status": status, "services": ",".join(statuses)[:1024],
            "failed-services": ",".join(failures), "missing-services": ",".join(unavailable),
            "url": dtype.get("url", "")}, max(stamps, default="")


def policies(tables, devices, neighbors, watchers):
    types = {row["name"]:row for row in tables[d.TYPES]}
    by_address = defaultdict(list)
    macs = defaultdict(set)
    for row in neighbors:
        for address in {row["address"], row.get("ipv6-address")} - {None, ""}:
            by_address[address].append(row)
            if row.get("mac-address"):
                macs[row["interface"], address].add(row["mac-address"])
    for key, dev in devices.items():
        addresses = d._addresses(dev)
        observations = [] if dev.get("disabled") else list({
            r[".id"]: r for address in sorted(addresses) for r in by_address.get(address, ())
        }.values())
        if key == "local":
            dev["interfaces"] = ",".join(sorted(e.name for e in Path("/sys/class/net").glob("*") if e.name != "lo" and e.is_dir()))[:1024]
        else:
            dev["observations"] = len(observations)
            dev["observation-sources"] = ",".join(sorted({r["discovered-by"] for r in observations}))
            dev["mac-conflict"] = any(len(macs[r["interface"], addr]) > 1 for r in observations
                                      for addr in (r["address"], r.get("ipv6-address")) if addr in addresses)
            dev["mac-addresses"] = ",".join(sorted({r.get("mac-address", "") for r in observations} - {""}))[:1024]
            dev["interfaces"] = ",".join(sorted({r["interface"] for r in observations}))[:1024]
            if observations:
                dev["uptime"] = next((r["uptime"] for r in observations if r.get("uptime") is not None), "")
        services = _services(addresses, watchers)
        health, _ = _health(dev, services, types.get(dev.get("type"), {}))
        dev.update(health)


def _identity(row):
    return hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()[:24]


def _sources(rule,neighbors,tables):
    mode = rule.get("mode") or "passive"
    if mode!="leases":
        yield from neighbors
    if mode=="fast":
        known = {row["address"] for row in neighbors}
        for address in d.monitor.saved().get("scans", {}).get(rule["network"], ()):
            if address not in known:
                yield {"address":address,"interface":"","identity":"","mac-address":""}
    if mode in ("leases","combined"):
        for lease in d._lease_rows(tables):
            addr = lease.get("active-address") or lease.get("address")
            if addr and lease.get("status")=="bound" and not lease.get("disabled"):
                yield {"address":addr,"interface":lease.get("interface",""),
                       "identity":lease.get("active-host-name") or lease.get("host-name",""),
                       "mac-address":lease.get("active-mac-address") or lease.get("mac-address","")}


def _observed(rule, neighbors,tables):
    prefix = ip.ip_network(rule["network"])
    excluded = d._networks(rule.get("black-list"))
    seen = set()
    for row in _sources(rule,neighbors,tables):
        for item in dict.fromkeys((row["address"], row.get("ipv6-address"))):
            if not item:
                continue
            addr = ip.ip_address(item)
            pair = str(addr), row["interface"]
            if pair not in seen and addr in prefix and not any(addr in n for n in excluded):
                seen.add(pair)
                yield {"address": pair[0], "interface": pair[1], "identity": str(row.get("identity", ""))[:64],
                       "mac-address": str(row.get("mac-address", ""))[:32]}


def _cache(tables, neighbors, state, now, stamp):
    enabled = {r["name"] for r in tables[d.MAPS] if r["enabled"]}
    updated = {}
    remaining = MAX_OBSERVATIONS
    for rule in tables[d.PASSIVE]:
        if rule["disabled"] or rule["network-map"] not in enabled:
            continue
        key = _identity(rule)
        previous = state.get(key, {})
        if previous and now - previous["at"] < _timer(rule, "scan-interval", "30s"):
            current = {**previous, "rows": previous["rows"][:remaining],
                       "limited": previous["limited"] or len(previous["rows"]) > remaining}
        else:
            values = list(_observed(rule, neighbors,tables))
            current = {"at": now, "time": stamp, "rows": values[:remaining], "limited": len(values) > remaining}
        remaining -= len(current["rows"])
        updated[key] = current
    return updated


def _counters(previous, now, links):
    rows = {}
    for dev in links():
        if len(rows) >= 128:
            break
        name = dev["name"]
        key = extras._text(Path("/sys/class/net") / name / "ifindex")
        old = previous.get(name, {})
        elapsed = now - old.get("at", now)
        item = {"at": now, "index": key, "speed": dev["speed"]}
        for direction in ("rx", "tx"):
            field = direction + "-bytes"
            if field not in dev:
                continue
            item[field] = dev[field]
            if old.get("index") == key and field in old and dev[field] >= old[field] and elapsed > 0:
                item[direction + "-rate"] = round(8*(dev[field]-old[field])/elapsed)
        rows[name] = item
    return rows


def _association(row, known, devices, watchers, types, rule):
    addr = row["address"]
    key = known.get(addr, addr)
    dev = devices.get(key, {"name": key, "addresses": addr})
    if dev.get("disabled"):
        return
    services = _services(d._addresses(dev), watchers)
    if not services and not rule.get("add-serviceless", True):
        return
    dtype = dev.get("type") or (_classify(services, types) if rule.get("identify-device-types") else "")
    preference = rule.get("device-name-preference") or "inventory"
    text = {"inventory": dev["name"] if key in devices else row["identity"], "identity": row["identity"],
            "address": addr, "mac": row["mac-address"]}[preference]
    return key, {**dev, "type": dtype}, services, text or addr


def _associations(tables, state, devices, watchers, neighbors):
    known = {addr:key for key, row in devices.items() for addr in d._addresses(row)}
    types = {r["name"]:r for r in tables[d.TYPES]}
    active = {row["name"] for row in tables[d.MAPS] if row["enabled"]}
    for rule in tables[d.PASSIVE]:
        if rule["disabled"] or rule["network-map"] not in active:
            continue
        saved = state.get("discovery", {}).get(_identity(rule))
        source = saved["rows"] if saved is not None else _observed(rule, neighbors,tables)
        for row in source:
            match = _association(row, known, devices, watchers, types, rule)
            if match:
                yield rule, row, match


def _signal(dev, services, types, config):
    health, stamp = _health(dev, services, types.get(dev.get("type"), {}),
                            _timer(config, "probe-timeout", "5s", .001, 60))
    status = health["service-status"]
    if dev.get("status") == "alarm":
        status, stamp = "alarm", ""
    return status, stamp


def sample(tables, ram, stamp, limit, local_alarm):
    """Update independent map timers from existing observations and append transition events."""
    import openros_dude as dude
    now = time.monotonic()
    previous = ram.get("maps", {})
    enabled = {row["name"]:row for row in tables[d.MAPS] if row["enabled"]}
    if not enabled:
        ram.pop("maps", None)
        return
    neighbors = list(d._neighbors())
    devices = d._devices(tables, neighbors, "alarm" if local_alarm else "sampling", int(local_alarm))
    watchers = _watchers(tables)
    types = {r["name"]:r for r in tables[d.TYPES]}
    state = {"discovery": _cache(tables, neighbors, previous.get("discovery", {}), now, stamp)}
    if any(r.get("graph-links") and not r["disabled"] for r in tables[d.PASSIVE]):
        state["counters"] = _counters(previous.get("counters", {}), now, dude._links)
    selected = defaultdict(dict)
    for row in tables[d.ELEMENTS]:
        name, key = row["network-map"], row["device"]
        dev = devices[key]
        if name in enabled and not dev.get("disabled"):
            selected[name][key] = _signal(dev, _services(d._addresses(dev), watchers), types, enabled[name])
    for rule, _, (key, dev, services, _) in _associations(tables, state, devices, watchers, neighbors):
        name = rule["network-map"]
        selected[name][key] = _signal(dev, services, types, enabled[name])
    alerts = {row["name"]: row for row in tables[EVENTS]}
    for name, config in enabled.items():
        key = _identity(config)
        old = previous.get(key, {})
        period = _timer(config, "probe-interval", str(tables[MONITOR][0]["probe-interval"]))
        if old and now-old["at"] < period:
            state[key] = old
            continue
        down = config.get("probe-down-count", tables[MONITOR][0]["probe-down-count"])
        tracked = {}
        for device, (status, when) in selected[name].items():
            prior = old.get("items", {}).get(device, {})
            alarm = prior.get("alarm", False)
            count = prior.get("count", 0)
            if status == "alarm":
                if not when or when != prior.get("stamp"):
                    count = min(down, count+1)
                alarm = alarm or count >= down
            elif status == "ok" or device == "local" and status == "unmonitored":
                alarm, count = False, 0
            elif status == "unmonitored":
                continue
            else:
                count = 0
            tracked[device] = {"alarm": alarm, "count": count, "stamp": when}
            if config.get("use-notifications") and alarm != prior.get("alarm", False):
                for label in d._list(config.get("notifications")) or [name]:
                    event = extras._row(EVENTS, (ram["sequence"], name, device, label), time=stamp, name=label,
                                        status="alarm" if alarm else "recovered", value=count, unit="observations",
                                        threshold=down, condition="consecutive", **{"data-source": f"map/{name}/{device}"})
                    ram["events"] = (ram["events"]+[event])[-limit:]
                    if label in alerts:
                        text = f"{device} on the Dude map {name} is {'down' if alarm else 'up again'}"
                        event["condition"] = d.monitor.send(alerts[label], text, text, alerts)
        state[key] = {"items": tracked, "time": stamp, "at": now}
    ram["maps"] = state


def projection(path, tables, devices, neighbors, watchers, ram, polling):
    maps = {r["name"]:r for r in tables[d.MAPS]}
    link_styles = list(styles(tables))
    state = ram.get("maps", {}) if polling else {}
    types = {r["name"]:r for r in tables[d.TYPES]}
    bitmap, limited, chosen = {}, set(), {}
    observed = defaultdict(int)

    def place(token, row):
        if token in chosen:
            return
        if len(chosen) >= MAX_ELEMENTS:
            limited.add(token[0])
            return
        chosen[token] = row

    def element(row, dev, services, dynamic, label=""):
        name = row["network-map"]
        cfg = maps[name]
        key = row["device"]
        dtype = types.get(dev.get("type"), {})
        icon = row.get("image") or dtype.get("image", "")
        if icon and path == d.ELEMENTS and icon not in bitmap:
            bitmap[icon] = _bitmap(icon)
        enabled = cfg["enabled"] and not dev.get("disabled")
        health, _ = _health(dev, services, dtype, _timer(cfg, "probe-timeout", "5s", .001, 60))
        saved = state.get(_identity(cfg), {}).get("items", {}).get(key, {})
        status = ("disabled" if not enabled else "alarm" if saved.get("alarm") else "pending" if saved.get("count")
                  else dev.get("status", "observed"))
        values = {**dev, **health, "status": status}
        if not dynamic:
            label = re.sub(r"\{([\w-]+)\}", lambda m:str(values.get(m[1], "")), row["label-template"])[:256]
        return {**row, "label": label, "type": "device", "dynamic": dynamic, "image": icon,
                "image-bitmap": bitmap.get(icon, ""), "image-scale": row.get("image-scale", dtype.get("scale", 100)),
                "label-refresh-interval": row.get("label-refresh-interval") or cfg.get("label-refresh-interval") or "30s",
                "device-type": dev.get("type", ""), "groups": dev.get("groups", ""),
                "addresses": dev["addresses"], "status": status, "services": health["services"],
                "service-status": health["service-status"], "url": health["url"]}

    for row in tables[d.ELEMENTS]:
        key = row["device"]
        dev = devices[key]
        place((row["network-map"], key), element(row, dev, _services(d._addresses(dev), watchers), False))
    for rule in tables[d.PASSIVE]:
        name = rule["network-map"]
        if rule["disabled"] or not maps[name]["enabled"]:
            continue
        if state.get("discovery", {}).get(_identity(rule), {}).get("limited"):
            limited.add(name)
        if rule.get("add-networks"):
            token = name, "prefix", rule["network"]
            place(token, extras._row(d.ELEMENTS, token, device=rule["network"], label=rule["network"],
                                      type="network", dynamic=True, status="configured", **{"network-map": name}))
    for rule, observation, (key, dev, services, label) in _associations(tables, state, devices, watchers, neighbors):
        name = rule["network-map"]
        observed[rule[".id"]] += 1
        token = name, key
        if token not in chosen:
            if len(chosen) >= MAX_ELEMENTS:
                limited.add(name)
                continue
            row = extras._row(d.ELEMENTS, token, device=key, shape="rectangle", **{"network-map": name})
            place(token, element(row, dev, services, True, label))
        if rule.get("graph-services"):
            for entry in d._list(chosen[token].get("services")):
                title, _, status = entry.partition("=")
                target = name, key, "service", title
                place(target, extras._row(d.ELEMENTS, target, type="service", dynamic=True, device=key,
                                          source=observation["address"], label=title, status=status, **{"network-map": name}))
        if not rule["add-links"]:
            continue
        port = observation["interface"]
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}", port):
            continue
        sysfs = Path("/sys/class/net") / port
        if not rule.get("ppp-links", True) and extras._text(sysfs / "type") == "512":
            continue
        parent = ""
        if rule.get("layer-2-structure"):
            try:
                parent = Path(os.readlink(sysfs / "master")).name
            except OSError:
                pass
        style = d.link_style(link_styles, port) or {}
        counters = state.get("counters", {}).get(port, {}) if rule.get("graph-links") else {}
        rates = {k:counters[k] for k in ("speed", "rx-rate", "tx-rate") if k in counters}
        edge = name, key, "link", port
        place(edge, extras._row(d.ELEMENTS, edge, type="link", label=port, device=key, interface=port,
                                style=style.get("style", "solid"), thickness=style.get("thickness", 1),
                                source=observation["address"], parent=parent, status="observed",
                                dynamic=True, **{"network-map": name}, **rates))
    if path == d.ELEMENTS:
        return list(chosen.values())
    if path == d.PASSIVE:
        return [{**r, "mode": r.get("mode") or "passive", "agent": "local", "observed": observed[r[".id"]],
                 "last-refresh": state.get("discovery", {}).get(_identity(r), {}).get("time", "")} for r in tables[path]]
    result = []
    for name, cfg in maps.items():
        members = [r for r in chosen.values() if r["network-map"] == name]
        previous = state.get(_identity(cfg), {})
        items = previous.get("items", {}).values()
        alarms = sum(bool(e["alarm"]) for e in items)
        pending = sum(bool(e["count"]) and not e["alarm"] for e in items)
        status = ("disabled" if not cfg["enabled"] else "polling stopped" if not polling else
                  "unavailable" if ram.get("map-error") else "waiting" if not previous
                  else "alarm" if alarms else "pending" if pending else "limited" if name in limited else "active")
        result.append({**cfg, "elements": len(members), "links": sum(e["type"] == "link" for e in members),
                       "networks": sum(e["type"] == "network" for e in members), "alarms": alarms, "pending": pending,
                       "last-check": previous.get("time", ""), "status": status})
    return result
