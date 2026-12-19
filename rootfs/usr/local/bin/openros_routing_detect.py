# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Local link classification with an optional operator-selected reachability target.

Dynamic list membership is computed from each live snapshot and never written
to sections.json. Static members always win. No DHCP or route changes occur.
"""
import hashlib
import ipaddress as ip
import json
from pathlib import Path
import re
import subprocess
import sys
import time

import openros_network as net
import openros_provider as provider
import openros_storage as storage

BASE = "interface/detect-internet"
STATE = BASE + "/state"
SINGLE = {BASE}
LIST = "interface/list"
MEMBER = LIST + "/member"
OUTPUTS = ("lan-interface-list", "wan-interface-list", "internet-interface-list")
DEFAULTS = {"detect-interface-list": "none", **dict.fromkeys(OUTPUTS, "none"),
            "cloud-request-interval": "1m", "probe-address": "none"}
SCHEMAS = {
    BASE: ("set", " ".join(DEFAULTS) + " #minimum-replies !status !detected !lan-count !wan-count !internet-count "
           "!last-sample !pending-count"),
    STATE: ("", "!interface !state !?carrier !?default-route !?selected !gateway !probe !last-sample "
            "!address !mac-address !ipv4-gateway !ipv6-gateway !rtt-ms !link-changes !ifindex "
            "!consecutive-replies !sample-age !classification-reason"),
}
HINTS = {
    BASE: "Choose all, none or a static list. Output lists receive dynamic members. WAN requires a live default route. Internet additionally requires a public IPv4 or IPv6 probe target and 1–5 consecutive replies. No DHCP or vendor cloud requests.",
    STATE: "Local detection from carrier, interface addresses and main table default routes. A reply to the configured target is limited evidence of reachability.",
}
CACHE = Path("/run/openros-detect-internet.json")


def _interval(row):
    clock = re.fullmatch(r"([0-9]{1,2}):([0-5][0-9]):([0-5][0-9])", row["cloud-request-interval"])
    if clock:
        return net.number(int(clock[1]) * 3600 + int(clock[2]) * 60 + int(clock[3]), 30, 3600)
    m = re.fullmatch(r"([0-9]{1,5})([smh]?)", row["cloud-request-interval"])
    if not m:
        raise ValueError("Use seconds, minutes or hours for the probe interval")
    return net.number(int(m[1]) * {"": 1, "s": 1, "m": 60, "h": 3600}[m[2]], 30, 3600)


def _validate(tables):
    row = tables[BASE][0]
    source = provider.label(row["detect-interface-list"])
    dest = [provider.label(row[k]) for k in OUTPUTS if row[k] != "none"]
    if len(set(dest)) != len(dest) or source in dest or "all" in dest:
        raise ValueError("Use distinct named output lists, separate from the input")
    if row["probe-address"] != "none":
        addr = ip.ip_address(row["probe-address"])
        if ("%" in row["probe-address"] or not addr.is_global or addr.is_multicast
                or addr.is_loopback or addr.is_unspecified or getattr(addr, "ipv4_mapped", None)):
            raise ValueError("Use one public unicast probe address or none")
    _interval(row)
    net.number(row.get("minimum-replies", 1), 1, 5)


DB = provider.Database("detect-internet", SCHEMAS, {BASE: DEFAULTS}, SINGLE, _validate)
validate_settings = DB.validate_settings


def _references(row, tables):
    names = {r["name"] for r in tables.get(LIST, [])}
    return sorted({row[k] for k in ("detect-interface-list", *OUTPUTS)} - {"none", "all"} - names)


def _active(row):
    return row["detect-interface-list"] != "none" and row["probe-address"] != "none"


def _snapshot(row, tables):
    from openros_runtime import _ifaces, _json, value
    source = row["detect-interface-list"]
    members = {r["interface"] for r in tables.get(MEMBER, []) if r["list"] == source}
    defaults = {}
    for family in (4, 6):
        for route in _json("ip", "-j", "-" + str(family), "route", "show", "table", "main"):
            if route.get("dst") != "default" or route.get("type", "unicast") != "unicast":
                continue
            for hop in route.get("nexthops") or [route]:
                flags = set(hop.get("flags", [])) | set(route.get("flags", []))
                if hop.get("dev") and not {"dead", "linkdown"}.intersection(flags):
                    defaults.setdefault((family, hop["dev"]), set()).add(hop.get("gateway") or "direct")
    result = []
    for iface in _ifaces():
        name = iface["name"]
        if name == "lo":
            continue
        selected = source == "all" or source != "none" and name in members
        sys = Path("/sys/class/net") / name
        v4, v6 = (defaults.get((family, name), set()) for family in (4, 6))
        gateways = v4 | v6
        up = iface["carrier"] and not iface["disabled"]
        if not up:
            state = "no-link"
        elif gateways:
            state = "wan"
        else:
            state = "lan" if iface["address"] else "unknown"
        result.append({".id": iface[".id"], "interface": name, "state": state, "selected": selected,
                       "carrier": iface["carrier"], "default-route": bool(gateways),
                       "address": iface["address"], "mac-address": iface["mac-address"],
                       "ifindex": value(sys / "ifindex"), "link-changes": value(sys / "carrier_changes"),
                       "ipv4-gateway": ",".join(sorted(v4)), "ipv6-gateway": ",".join(sorted(v6)),
                       "gateway": ",".join(sorted(gateways))})
    return result


def _fingerprint(row, entry):
    # Per-link evidence. Never transfer a successful probe to a replacement
    # interface, another address, the other IP family or a reconnected cable.
    return hashlib.sha256(json.dumps([row, entry], sort_keys=True).encode()).hexdigest()


def _cached():
    try:
        latest = json.loads(storage._read(CACHE, 262144))
        if isinstance(latest, dict) and isinstance(latest.get("samples"), dict):
            return latest["samples"]
    except (OSError, ValueError):
        pass
    return {}


def _observed(row, tables):
    snapshot = _snapshot(row, tables)
    if not _active(row):
        return snapshot, {}
    samples = _cached()
    latest = {}
    for entry in snapshot:
        if not entry["selected"] or entry["state"] != "wan":
            continue
        if not entry["ipv%d-gateway" % ip.ip_address(row["probe-address"]).version]:
            entry["probe"] = "no matching route"
            continue
        sample = samples.get(_fingerprint(row, entry), {})
        if not sample or not 0 <= time.monotonic() - sample["monotonic"] <= 2 * _interval(row) + 20:
            entry["probe"] = "awaiting current sample"
            continue
        if sample["monotonic"] > latest.get("monotonic", -1):
            latest = sample
        streak = sample.get("streak", int(sample["result"] == "reply"))
        entry.update(probe=sample["result"], **{"last-sample": sample["time"], "rtt-ms": sample.get("rtt", ""),
                     "sample-age": int(time.monotonic() - sample["monotonic"]), "consecutive-replies": streak})
        if sample["result"] == "reply" and streak >= row.get("minimum-replies", 1):
            entry["state"] = "internet"
        elif sample["result"] == "reply":
            entry["probe"] = "confirming reachability"
    return snapshot, latest


def members(tables):
    static = tables.get(MEMBER, [])
    if not DB.path.exists():
        return static
    row = DB.load()[BASE][0]
    if row["detect-interface-list"] == "none" or _references(row, tables):
        return static
    generated = []
    seen = {(r["list"], r["interface"]) for r in static}
    ids = {r[".id"] for r in static}
    for entry in _observed(row, tables)[0]:
        if not entry["selected"]:
            continue
        state = entry["state"]
        for category in (("wan", "internet") if state == "internet" else (state,)):
            name = row.get(category + "-interface-list", "none")
            identity = name, entry["interface"]
            if name == "none" or identity in seen:
                continue
            rid = "*" + hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:8].upper()
            if rid in ids:
                continue
            ids.add(rid)
            seen.add(identity)
            generated.append({".id": rid, "list": name, "interface": entry["interface"], "dynamic": True})
    return [*static, *generated]


def read(path):
    from openros_sections import _load
    tables = _load()["tables"]
    row = DB.load()[BASE][0]
    entries, latest = _observed(row, tables)
    if path == STATE:
        for entry in entries:
            reason = {"no-link": "no carrier or administratively down", "lan": "address without a default route",
                      "internet": "confirmed reply on current uplink", "unknown": "no address or default route",
                      "wan": entry.get("probe", "usable default route")}
            entry["classification-reason"] = reason[entry["state"]] if entry["selected"] else "outside detection list"
        return entries
    missing = _references(row, tables)
    status = "local classification"
    if missing:
        status = "missing lists " + ", ".join(missing)
    elif row["detect-interface-list"] == "none":
        status = "disabled"
    elif _active(row):
        status = "sampled" if latest else "awaiting current sample"
    active = [r for r in entries if r["selected"]]
    return [{**row, "status": status, "detected": len(active),
             "minimum-replies": row.get("minimum-replies", 1),
             "pending-count": sum(r.get("probe") in ("confirming reachability", "awaiting current sample") for r in active),
             "lan-count": sum(r["state"] == "lan" for r in active),
             "wan-count": sum(r["state"] in ("wan", "internet") for r in active),
             "internet-count": sum(r["state"] == "internet" for r in active),
             "last-sample": latest.get("time", "")}]


def change(path, verb, attrs):
    from openros_sections import _exclusive, _load

    def references(tables, previous):
        missing = _references(tables[BASE][0], _load()["tables"])
        if missing:
            raise ValueError("Create the named interface lists first")

    with _exclusive():
        result = DB.change(path, verb, attrs, apply=references)
    boot()
    return result


def _sample(row):
    from openros_sections import _load
    tables = _load()["tables"]
    if _references(row, tables):
        return
    snapshot = _snapshot(row, tables)
    addr = ip.ip_address(row["probe-address"])
    previous = _cached()
    candidates = {_fingerprint(row, r): r for r in snapshot if r["selected"] and r["state"] == "wan"
                  and r["ipv%d-gateway" % addr.version]}
    if len(candidates) > 512:
        raise ValueError("Select up to 512 WAN interfaces for probing")
    results = {k: previous[k] for k in candidates if k in previous}
    # Keep the existing eight-echo budget but rotate through larger uplink lists.
    for key in sorted(candidates, key=lambda k: previous.get(k, {}).get("monotonic", -1))[:8]:
        dev = net.name(candidates[key]["interface"])
        current = _load()["tables"]
        if DB.load()[BASE][0] != row or _references(row, current):
            return
        if not any(key == _fingerprint(row, item) for item in _snapshot(row, current)):
            continue
        sample = {}
        try:
            reply = subprocess.run(["ping", "-" + str(addr.version), "-I", dev, "-n", "-c", "1", "-W", "1",
                                    "-w", "2", str(addr)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, timeout=3, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
            sample["result"] = {0: "reply", 1: "no reply"}.get(reply.returncode, "unavailable")
            elapsed = re.search(rb"\btime([=<])([0-9.]{1,12}) ms", reply.stdout[:4096])
            if not reply.returncode and elapsed:
                sample["rtt"] = (elapsed[1].lstrip(b"=") + elapsed[2]).decode("ascii")
        except (OSError, subprocess.TimeoutExpired):
            sample["result"] = "unavailable"
        now = time.monotonic()
        previous_sample = previous.get(key, {})
        recent = (previous_sample.get("result") == "reply" and
                  0 <= now - previous_sample.get("monotonic", -1) <= 2 * _interval(row) + 20)
        streak = 1 + previous_sample.get("streak", 1) if recent else 1
        results[key] = {**sample, "time": int(time.time()), "monotonic": now,
                        "streak": min(streak, 65535) if sample["result"] == "reply" else 0}
    storage._write(CACHE, json.dumps({"samples": results}).encode())


def boot():
    if DB.path.exists() and _active(DB.load()[BASE][0]):
        provider.worker(__file__, DB.name)


def _worker():
    previous, next_poll = None, 0
    while True:
        with provider.locked(DB.name):
            row = DB.load()[BASE][0]
            if not _active(row):
                CACHE.unlink(missing_ok=True)
                return
        if previous != row or time.monotonic() >= next_poll:
            try:
                _sample(row)
            except (OSError, ValueError, subprocess.SubprocessError):
                CACHE.unlink(missing_ok=True)
            previous, next_poll = row, time.monotonic() + _interval(row)
        time.sleep(3)


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    _worker()
