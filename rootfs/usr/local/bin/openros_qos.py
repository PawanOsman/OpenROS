# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Owned egress HTB queue trees with bounded classifiers and per-leaf qdiscs."""
from collections import defaultdict
from contextlib import contextmanager
from copy import deepcopy
import fcntl
import hashlib
import ipaddress as ip
import json
from pathlib import Path
import re
import secrets
import socket
import subprocess

import openros_network as net


TREE = "queue/tree"
TYPE = "queue/type"
SCHEMAS = {
    TREE: ("add set remove enable disable", "*name *+parent packet-marks dst-address queue-type #priority "
           "limit-at *max-limit ?disabled comment !interface !handle !state !bytes !packets !dropped !rate"),
    TYPE: ("add set remove", "*type-name *kind #limit comment !instances !dynamic"),
}
HINTS = {
    TREE: "Egress shaping. Set parent to an interface for the root, or the name of another class for a child. "
          "Each child needs one numeric Linux packet mark or a destination subnet. Marks take precedence, "
          "then the longest matching prefix. Use rates such as 5M or 500k. Leave at least 1k of each "
          "parent's guaranteed rate for unmatched traffic. Rebuilding a tree resets counters.",
    TYPE: "Use fq-codel, sfq or pfifo and an optional packet limit. Built-in profiles are read-only.",
}
SINGLE = set()
STATE = Path("/etc/openros/qos.json")
LOCK = Path("/run/openros-network.lock")
RUN = Path("/run/openros-qos")
BUILTINS = {"fq-codel": 10240, "sfq": 127, "pfifo": 1000}
FIELDS = {"name", "parent", "interface", "packet-marks", "dst-address", "queue-type", "priority",
          "limit-at", "max-limit", "disabled", "comment", ".id"}
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}")
DEVICE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}")


def _rate(text):
    match = re.fullmatch(r"([1-9][0-9]{0,12})([kKmMgG]?)(?:bit|bps)?", str(text))
    if match:
        bps = int(match[1]) * {"": 1, "k": 1000, "m": 1000000, "g": 1000000000}[match[2].lower()]
        if 1000 <= bps <= 1_000_000_000_000:
            return bps
    raise ValueError("Expected an integer rate from 1k through 1000G")


def _mark(text):
    if re.fullmatch(r"(?:0x[0-9a-fA-F]{1,8}|[1-9][0-9]{0,9})", str(text)):
        number = int(str(text), 0)
        if 1 <= number <= 0xffffffff:
            return number
    raise ValueError("Expected one nonzero numeric Linux packet mark")


def _prefix(value):
    if not isinstance(value, str) or "/" not in value or "%" in value:
        raise ValueError("Use an explicit IPv4 or IPv6 subnet")
    prefix = ip.ip_network(value)
    if not prefix.prefixlen:
        raise ValueError("Use the root class for unmatched traffic")
    return prefix


def _minor(row):
    return int(row[".id"][1:], 16)


def _major(root):
    return f"{0xc000 + _minor(root):x}:"


def _rate_at(row):
    return _rate(row.get("limit-at") or (row["max-limit"] if row["parent"] == row["interface"] else "1k"))


def _profiles(data):
    profiles = {kind: {"type-name": kind, "kind": kind, "limit": limit} for kind, limit in BUILTINS.items()}
    profiles.update({row["type-name"]: row for row in data["types"]})
    return profiles


def _validate_fields(row, key, keys, ids):
    if (not isinstance(row, dict) or row.keys() - keys or not isinstance(row.get(key), str)
            or not NAME.fullmatch(row[key]) or not isinstance(row.get(".id"), str)
            or not re.fullmatch(r"\*[1-9A-F][0-9A-F]{0,2}", row[".id"]) or row[".id"] in ids):
        raise ValueError("Invalid queue entry or duplicate ID")
    ids.add(row[".id"])
    comment = row.get("comment", "")
    if not isinstance(comment, str) or len(comment) > 256 or not comment.isprintable():
        raise ValueError("Invalid queue comment")


def validate_settings(data):
    if (not isinstance(data, dict) or data.keys() != {"schema", "types", "trees"}
            or type(data["schema"]) is not int or data["schema"] != 1
            or not isinstance(data["types"], list) or len(data["types"]) > 128
            or not isinstance(data["trees"], list) or len(data["trees"]) > 256):
        raise ValueError("Invalid OpenROS queue configuration")
    ids, names = set(), set(BUILTINS)
    for row in data["types"]:
        _validate_fields(row, "type-name", {".id", "type-name", "kind", "limit", "comment"}, ids)
        kind = row.get("kind")
        if row["type-name"] in names or not isinstance(kind, str) or kind not in BUILTINS:
            raise ValueError("Choose a unique queue type name and fq-codel, sfq or pfifo")
        if type(row.get("limit")) is not int or not 1 <= row["limit"] <= (127 if kind == "sfq" else 65535):
            raise ValueError("Invalid queue packet limit (1–127 for sfq, 1–65535 otherwise)")
        names.add(row["type-name"])
    by_name, roots, selectors = {}, set(), set()
    for row in data["trees"]:
        _validate_fields(row, "name", FIELDS, ids)
        dev, name, parent = row.get("interface"), row["name"], row.get("parent")
        if (not isinstance(dev, str) or not DEVICE.fullmatch(dev) or dev == "lo" or not isinstance(parent, str)
                or name in by_name or name == parent or type(row.get("disabled")) is not bool
                or type(row.get("priority")) is not int or not 1 <= row["priority"] <= 8
                or not isinstance(row.get("queue-type"), str) or row["queue-type"] not in names):
            raise ValueError("Invalid interface, class name, priority or queue type")
        ceiling = _rate(row.get("max-limit"))
        if "limit-at" in row and _rate(row["limit-at"]) > ceiling:
            raise ValueError("limit-at cannot exceed max-limit")
        keys = {"packet-marks", "dst-address"} & row.keys()
        if parent == dev:
            if dev in roots or keys or _rate_at(row) != ceiling:
                raise ValueError("Use one unclassified root per interface with its full maximum rate")
            roots.add(dev)
        else:
            if len(keys) != 1:
                raise ValueError("A child class requires one packet mark or destination subnet")
            match = _mark(row["packet-marks"]) if "packet-marks" in keys else _prefix(row["dst-address"])
            if (dev, match) in selectors:
                raise ValueError("Duplicate queue classifier")
            selectors.add((dev, match))
        by_name[name] = row
    if roots & by_name.keys():
        raise ValueError("Queue names must not shadow root interfaces")
    budgets = defaultdict(int)
    for row in by_name.values():
        dev = row["interface"]
        child = row
        for depth in range(8):
            if child["parent"] == dev:
                break
            parent = by_name.get(child["parent"])
            if not parent or parent["interface"] != dev:
                raise ValueError("A parent queue is missing or belongs to a different interface")
            if not child["disabled"] and parent["disabled"]:
                raise ValueError("Disable child queues before disabling their parent")
            if _rate(child["max-limit"]) > _rate(parent["max-limit"]):
                raise ValueError("A child cannot exceed its parent's maximum rate")
            if depth == 0 and not child["disabled"]:
                budgets[parent["name"]] += _rate_at(child)
            child = parent
        else:
            raise ValueError("Queue cycles and trees deeper than eight levels are unsupported")
    for name, used in budgets.items():
        if used + 1000 > _rate_at(by_name[name]):
            raise ValueError("Child guarantees must leave at least 1k available in " + name)


def _load():
    data = json.loads(STATE.read_text()) if STATE.exists() else {"schema": 1, "types": [], "trees": []}
    validate_settings(data)
    return data


def owns(dev):
    """Called by simple queues while they already hold the network lock."""
    return (STATE.exists() and isinstance(dev, str) and bool(DEVICE.fullmatch(dev))
            and (_marker(dev).exists() or any(r["interface"] == dev and not r["disabled"] for r in _load()["trees"])))


@contextmanager
def _locked():
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _plan(data, dev):
    """Generate complete tc argv lists. Every active class has a direct-traffic leaf."""
    rows = [r for r in data["trees"] if r["interface"] == dev and not r["disabled"]]
    if not rows:
        return None
    root = next(r for r in rows if r["parent"] == dev)
    major, profiles = _major(root), _profiles(data)
    children = defaultdict(list)
    for row in rows:
        children[row["parent"]].append(row)
    commands, filters = [], []

    def visit(row, parent):
        index, rate, ceiling = _minor(row), _rate_at(row), _rate(row["max-limit"])
        handle, leaf = major + f"{index:x}", major + f"{0x4000 + index:x}"
        peers = children[row["name"]]
        residual = rate - sum(_rate_at(item) for item in peers)
        for up, target, guaranteed in ((parent, handle, rate), (handle, leaf, residual)):
            commands.append(["class", "add", "dev", dev, "parent", up, "classid", target, "htb",
                             "rate", f"{guaranteed}bit", "ceil", f"{ceiling}bit", "prio", str(row["priority"] - 1)])
        profile = profiles[row["queue-type"]]
        commands.append(["qdisc", "add", "dev", dev, "parent", leaf, "handle", f"{0xa000 + index:x}:",
                         profile["kind"].replace("-", "_"), "limit", str(profile["limit"])])
        if "packet-marks" in row:
            filters.append((-129, "all", ["handle", hex(_mark(row["packet-marks"])), "fw", "classid", leaf]))
        elif "dst-address" in row:
            prefix = _prefix(row["dst-address"])
            filters.append((-prefix.prefixlen, "ip" if prefix.version == 4 else "ipv6",
                            ["flower", "dst_ip", str(prefix), "classid", leaf]))
        for child in peers:
            visit(child, handle)

    visit(root, major)
    for priority, (_, family, args) in enumerate(sorted(filters), 1):
        commands.append(["filter", "add", "dev", dev, "parent", major, "protocol", family,
                         "pref", str(priority), *args])
    return major, f"{0x4000 + _minor(root):x}", commands


def _tc(*args, query=False):
    try:
        cp = subprocess.run(["tc", *args], text=True, capture_output=True, timeout=4)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("Traffic control unavailable or timed out") from None
    if cp.returncode:
        raise ValueError("The kernel rejected the traffic control operation")
    if query:
        data = json.loads(cp.stdout)
        if not isinstance(data, list) or any(not isinstance(row, dict) for row in data):
            raise ValueError("Unexpected traffic control response")
        return data


def _marker(dev):
    return RUN / (dev + ".json")


def _qdiscs(dev):
    return _tc("-j", "qdisc", "show", "dev", dev, query=True)


def _available(dev):
    # A default kernel qdisc has handle 0:. Do not claim multiqueue,
    # ingress, custom or otherwise unrecognized configurations.
    discs = _qdiscs(dev)
    if len(discs) > 1 or any(not q.get("root") or q.get("handle") != "0:" or
                             q.get("kind") not in ("noqueue", "pfifo_fast", "fq_codel") for q in discs):
        raise ValueError("Existing qdiscs prevent installing an OpenROS tree on " + dev)


def _fingerprint(dev, major):
    discs = _qdiscs(dev)
    if not any(q.get("root") and q.get("kind") == "htb" and q.get("handle") == major for q in discs):
        raise ValueError("The managed HTB root is missing on " + dev)
    classes = _tc("-j", "class", "show", "dev", dev, query=True)
    filters = _tc("-j", "filter", "show", "dev", dev, "parent", major, query=True)
    # Class-specific filters would also disappear with a root deletion. Our
    # own classifiers always attach directly to the root.
    for item in classes:
        handle = item.get("handle", "")
        if handle.startswith(major) and re.fullmatch(r"[0-9a-f]+:[0-9a-f]+", handle):
            if _tc("-j", "filter", "show", "dev", dev, "parent", handle, query=True):
                raise ValueError("External class filters present on " + dev)
    def stable(rows):
        return sorted(json.dumps({k: v for k, v in r.items() if k not in ("refcnt", "stats", "used")},
                                 sort_keys=True) for r in rows)
    digest = hashlib.sha256(json.dumps([stable(d) for d in (discs, classes, filters)]).encode()).hexdigest()
    return {"index": socket.if_nametoindex(dev), "root": major, "hash": digest}


def _owned(dev, plan):
    if not _marker(dev).exists():
        _available(dev)
        return False
    saved = json.loads(_marker(dev).read_text())
    if not plan or saved != _fingerprint(dev, plan[0]):
        raise ValueError("Traffic control changed outside OpenROS on " + dev)
    return True


def _delete(dev, major):
    _tc("qdisc", "del", "dev", dev, "root", "handle", major)
    _marker(dev).unlink(missing_ok=True)


def _install(dev, plan):
    major, default, commands = plan
    _available(dev)
    RUN.mkdir(mode=0o700, exist_ok=True)
    # Never replace an existing root. tc add fails if another owner got there first.
    _tc("qdisc", "add", "dev", dev, "root", "handle", major, "htb", "default", default)
    try:
        for args in commands:
            _tc(*args)
        net.atomic(_marker(dev), json.dumps(_fingerprint(dev, major)))
    except (OSError, ValueError):
        _delete(dev, major)
        raise


def _apply(before, after, *, replay=False):
    devices = sorted({r["interface"] for data in (before, after) for r in data["trees"]})
    simple = net.load()["queues"]
    edits = []
    for dev in devices:
        old, new = _plan(before, dev), _plan(after, dev)
        if (old == new and not replay) or (replay and not new):
            continue
        if dev in simple:
            raise ValueError("A simple queue already owns " + dev)
        if not (Path("/sys/class/net") / dev).exists():
            raise ValueError("Queue interface unavailable: " + dev)
        live = _owned(dev, old)
        if not replay or not live:
            edits.append((dev, old if live else None, new))
    undo = []
    try:
        for dev, old, new in edits:
            if old:
                _owned(dev, old)
                _delete(dev, old[0])
            undo.append((dev, old, new))
            if new:
                _install(dev, new)
        if not replay:
            net.atomic(STATE, json.dumps(after, sort_keys=True) + "\n")
    except (ValueError, OSError) as error:
        failed = []
        for dev, old, new in reversed(undo):
            try:
                if new and _marker(dev).exists() and _owned(dev, new):
                    _delete(dev, new[0])
                if old:
                    _install(dev, old)
            except (ValueError, OSError):
                failed.append(dev)
        if failed:
            raise ValueError("Queue rollback needs review on " + ", ".join(failed)) from error
        raise


def _type_rows(data):
    profiles = _profiles(data)
    result = []
    for name, row in profiles.items():
        instances = sum(r["queue-type"] == name and not r["disabled"] for r in data["trees"])
        result.append({**row, "name": name, "instances": instances, "dynamic": name in BUILTINS})
    return result


def _tree_rows(data):
    result = []
    for dev in sorted({r["interface"] for r in data["trees"]}):
        plan = _plan(data, dev)
        stats, status = {}, "inactive"
        if plan and _marker(dev).exists():
            try:
                if _owned(dev, plan):
                    stats = {r.get("handle"): r for r in _tc("-s", "-j", "class", "show", "dev", dev, query=True)}
                    status = "running"
            except (OSError, ValueError):
                status = "ownership unverified"
        for row in data["trees"]:
            if row["interface"] != dev:
                continue
            item = {**row, "state": "disabled" if row["disabled"] else status}
            if plan and not row["disabled"]:
                item["handle"] = plan[0] + f"{_minor(row):x}"
                current = stats.get(item["handle"], {})
                for key in ("bytes", "packets", "drops", "rate"):
                    if key in current:
                        item["dropped" if key == "drops" else key] = current[key]
            result.append(item)
    return result


def read(path):
    if path not in SCHEMAS:
        raise ValueError("Unsupported queue menu")
    with _locked():
        data = _load()
        return _type_rows(data) if path == TYPE else _tree_rows(data)


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported queue operation")
    attrs = attrs.copy()
    with _locked():
        before = _load()
        data = deepcopy(before)
        rows = data["types" if path == TYPE else "trees"]
        if verb == "add":
            allocated = {_minor(r) for r in data["types"] + data["trees"]}
            ident = secrets.choice([i for i in range(1, 4096) if i not in allocated])
            row = {".id": f"*{ident:X}"}
            if path == TREE:
                parent = attrs.get("parent")
                dev = next((r["interface"] for r in rows if r["name"] == parent), parent)
                row.update({"disabled": False, "interface": dev, "queue-type": "fq-codel", "priority": 8})
            rows.append(row)
        else:
            ref = attrs.pop(".id", "")
            row = next((r for r in rows if r[".id"] == ref), None)
            if not row:
                raise ValueError("Select a managed queue entry")
        if verb in ("add", "set"):
            if not attrs or {".id", "interface"} & attrs.keys() or verb == "set" and "parent" in attrs:
                raise ValueError("Expected writable queue settings")
            row.update(attrs)
            if path == TYPE and "kind" in attrs and "limit" not in attrs:
                row["limit"] = BUILTINS.get(attrs["kind"])
        elif attrs:
            raise ValueError("Unexpected queue operation arguments")
        elif verb == "remove":
            rows.remove(row)
        else:
            row["disabled"] = verb == "disable"
        validate_settings(data)
        _apply(before, data)
        return row


def boot():
    if STATE.exists():
        with _locked():
            data = _load()
            _apply(data, data, replay=True)
