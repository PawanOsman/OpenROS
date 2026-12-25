# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Simple queues, queue trees, queue types and the queue of each interface.

An interface that shapes traffic has one HTB root, and nftables sorts the packets into its classes. Simple queues and the
trees of "global" are sorted after routing and before source NAT, so a simple queue sees the hosts behind the router. A tree
of one interface is sorted where packets leave it, which works for a bridge port too. The kernel shapes what leaves an
interface: a queue that is not tied to one holds its rate on each interface its packets leave through."""
from contextlib import contextmanager
from copy import deepcopy
import fcntl
import hashlib
import ipaddress as ip
import json
from pathlib import Path
import re
import subprocess
import time
import zlib

import openros_firewall_rules as rules
import openros_network as net


TREE, TYPE, SIMPLE, INTERFACE = "queue/tree", "queue/type", "queue/simple", "queue/interface"
RESETS = "reset-counters reset-counters-all"
SPEEDS = "max-limit limit-at burst-limit burst-threshold burst-time priority bucket-size queue"
SEEN = ("bytes", "packets", "rate", "packet-rate", "dropped", "queued-bytes", "queued-packets")
SHOWN = " ".join("!" + key for key in SEEN) + " !pcq-queues !load !?invalid"
TYPE_FIELDS = {
    "pfifo": {"pfifo-limit": "50"}, "bfifo": {"bfifo-limit": "15000"}, "mq-pfifo": {"mq-pfifo-limit": "50"}, "none": {},
    "sfq": {"sfq-perturb": "5", "sfq-allot": "1514"},
    "red": {"red-limit": "60", "red-min-threshold": "10", "red-max-threshold": "50", "red-burst": "20", "red-avg-packet": "1000"},
    "pcq": {"pcq-rate": "0", "pcq-limit": "50", "pcq-total-limit": "2000", "pcq-burst-rate": "0", "pcq-burst-threshold": "0",
            "pcq-burst-time": "10s", "pcq-classifier": "", "pcq-src-address-mask": "32", "pcq-dst-address-mask": "32",
            "pcq-src-address6-mask": "128", "pcq-dst-address6-mask": "128"},
    "codel": {"codel-limit": "1000", "codel-interval": "100ms", "codel-target": "5ms", "codel-ecn": "false", "codel-ce-threshold": ""},
    "fq-codel": {"fq-codel-limit": "10240", "fq-codel-interval": "100ms", "fq-codel-target": "5ms", "fq-codel-ecn": "true",
                 "fq-codel-ce-threshold": "", "fq-codel-flows": "1024", "fq-codel-memlimit": "33554432", "fq-codel-quantum": "1514"},
    "cake": {"cake-bandwidth": "0", "cake-autorate-ingress": "false", "cake-overhead": "0", "cake-mpu": "", "cake-atm": "none",
             "cake-overhead-scheme": "", "cake-rtt": "100ms", "cake-rtt-scheme": "none", "cake-diffserv": "diffserv3",
             "cake-flowmode": "triple-isolate", "cake-ack-filter": "none", "cake-nat": "false", "cake-wash": "false", "cake-memlimit": ""}}
SCHEMAS = {
    SIMPLE: ("add set remove enable disable move " + RESETS, "name target dst parent packet-marks " + SPEEDS
             + " total-max-limit total-burst-limit total-burst-threshold total-burst-time total-bucket-size total-queue time ?disabled comment " + SHOWN + " !?dynamic " + " ".join("!total-" + key for key in SEEN)),
    TREE: ("add set remove enable disable " + RESETS, "name *parent packet-mark dst-address " + SPEEDS
           + " ?disabled comment !interface " + SHOWN),
    TYPE: ("add set remove", "*name *kind " + " ".join(key for table in TYPE_FIELDS.values() for key in table) + " !?default"),
    INTERFACE: ("set", "!interface queue !active-queue !default-queue"),
}
HINTS = {
    SIMPLE: "The first queue that matches takes the packet. Upload is what the target sends, download is what it gets. "
            "Write the two as upload/download. One value alone is for the upload.",
    TREE: "The parent is an interface, another queue, or global for every interface. A queue without a packet mark takes what "
          "no other queue of the interface wants.",
    TYPE: "How packets wait in a queue. pcq shares the rate between hosts. codel runs as fq-codel with a single flow.",
    INTERFACE: "The queue of an interface without shaping. While queues shape it, the active queue is queue-tree.",
}
SINGLE = set()
STATE = Path("/etc/openros/qos.json")
LOCK = Path("/run/openros-network.lock")
RUN = Path("/run/openros-qos")
MADE = RUN / "made"
NETWORKS = Path("/sys/class/net")
EMPTY = {"schema": 2, "simple": [], "tree": [], "types": [], "interfaces": {}}
TABLE, PORTS = "inet openros_queues", "netdev openros_queues"
MAJOR = 0x7100
# A top class cannot borrow, so one without a limit gets a rate no interface has.
UNLIMITED = 100 * 10 ** 9
LAST, TREES = 0xFFF, 0x1000000
DEVICE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:@-]{0,14}")
CLASSIFIERS = ("src-address", "dst-address", "src-port", "dst-port")
CAKE = {"cake-atm": ("none", "atm", "ptm"), "cake-diffserv": ("diffserv3", "diffserv4", "diffserv8", "besteffort", "precedence"),
        "cake-flowmode": ("flowblind", "srchost", "dsthost", "hosts", "flows", "dual-srchost", "dual-dsthost", "triple-isolate"),
        "cake-ack-filter": ("none", "filter", "aggressive"),
        "cake-rtt-scheme": ("none", "datacentre", "lan", "metro", "regional", "internet", "oceanic", "satellite", "interplanetary")}
RTTS = {"datacentre": "100us", "lan": "1ms", "metro": "10ms", "regional": "30ms", "internet": "100ms", "oceanic": "300ms",
        "satellite": "1000ms", "interplanetary": "3600000ms"}
# What a link adds to a packet, the least size it sends, and its cells.
SCHEMES = {"raw": (0, 0, "none"), "conservative": (48, 0, "atm"), "ipoa-vcmux": (8, 0, "atm"), "ipoa-llcsnap": (16, 0, "atm"),
           "bridged-vcmux": (24, 0, "atm"), "bridged-llcsnap": (32, 0, "atm"), "pppoa-vcmux": (10, 0, "atm"), "pppoa-llc": (14, 0, "atm"),
           "pppoe-vcmux": (32, 0, "atm"), "pppoe-llcsnap": (40, 0, "atm"), "pppoe-ptm": (30, 0, "ptm"), "bridged-ptm": (22, 0, "ptm"),
           "via-ethernet": (0, 0, "none"), "ethernet": (38, 84, "none"), "ether-vlan": (4, 0, "none"), "docsis": (18, 64, "none")}
BUILTINS = {
    "default": (1, "pfifo", {}), "ethernet-default": (2, "pfifo", {}), "wireless-default": (3, "sfq", {}),
    "synchronous-default": (4, "red", {}), "hotspot-default": (5, "sfq", {}),
    "pcq-upload-default": (0xFFFFFFFA, "pcq", {"pcq-classifier": "src-address"}),
    "pcq-download-default": (0xFFFFFFFB, "pcq", {"pcq-classifier": "dst-address"}),
    "only-hardware-queue": (0xFFFFFFFC, "none", {}), "multi-queue-ethernet-default": (0xFFFFFFFD, "mq-pfifo", {}),
    "default-small": (0xFFFFFFFE, "pfifo", {"pfifo-limit": "10"})}
DEFAULTS = {"max-limit": "0", "limit-at": "0", "burst-limit": "0", "burst-threshold": "0", "burst-time": "0s", "priority": "8",
            "bucket-size": "0.1", "queue": "default-small"}
# The settings that a limit for both directions together has, too.
TOTALS = ("max-limit", "burst-limit", "burst-threshold", "burst-time", "bucket-size", "queue")
# What stands where a queue names a parent or a type that was removed.
GONE = re.compile(r"\*[0-9A-F]{1,8}")
OLD_NAMES = {TREE: {"queue-type": "queue", "packet-marks": "packet-mark"}, TYPE: {"type-name": "name"}}


# ---- values ----
def _speed(value):
    return str(rules.count(re.sub(r"(?<=\w)(?:bit|bps)$", "", str(value) or "0"), 0, UNLIMITED, "rate"))


def _ratio(value):
    if not re.fullmatch(r"\d{1,2}(?:\.\d{1,3})?", value) or float(value) > 10:
        raise ValueError("bucket-size goes from 0 to 10")
    return f"{float(value):g}"


NORMAL = {"max-limit": _speed, "limit-at": _speed, "burst-limit": _speed, "burst-threshold": _speed,
          "burst-time": lambda value: rules.duration(rules.seconds(value)), "bucket-size": _ratio,
          "priority": lambda value: str(rules.count(value, 1, 8, "priority")), "queue": str}


def _both(key, value, old=None):
    """A setting for upload and download. One value is for the upload, and the download keeps what it has."""
    first, slash, second = str(value).partition("/")
    return "/".join(NORMAL[key](part.strip()) for part in (first, second if slash else (old or DEFAULTS[key]).split("/")[-1]))


def _target(value, most=128):
    """Networks and interfaces, separated by commas."""
    result = []
    for part in filter(None, (part.strip() for part in str(value).split(","))):
        try:
            result.append(str(ip.ip_network(part, strict=False)))
        except ValueError:
            if "/" in part or not DEVICE.fullmatch(part):
                raise ValueError("expected an address, a network or an interface: " + part) from None
            result.append(part)
    if len(result) > most or len(result) != len(set(result)):
        raise ValueError("too many addresses, or one twice")
    return ",".join(result)


def _marks(value):
    names = [part.strip() for part in str(value).split(",") if part.strip()]
    for name in names:
        rules.mark(name)
    if len(names) != len(set(names)):
        raise ValueError("a packet mark is named twice")
    return ",".join(names)


def _milliseconds(value):
    match = re.fullmatch(r"(\d{1,8}(?:\.\d{1,3})?)(us|ms|s)?", str(value))
    number = float(match[1]) * {"us": 0.001, "ms": 1, "s": 1000, None: 1}[match[2]] if match else -1
    if not 0 <= number <= 60000:
        raise ValueError("expected a time such as 5ms")
    return f"{number * 1000:g}us" if 0 < number < 1 else f"{number:g}ms"


def _type_value(key, value):
    value = str(value).strip()
    if key in CAKE:
        if value not in CAKE[key]:
            raise ValueError(f"{key} is one of " + ", ".join(CAKE[key]))
        return value
    for field, known in (("cake-overhead-scheme", SCHEMES), ("pcq-classifier", CLASSIFIERS)):
        if key == field:
            names = [part for part in value.split(",") if part]
            if set(names) - set(known):
                raise ValueError(f"{key} takes " + ", ".join(known))
            return ",".join(name for name in known if name in names)
    if key in ("codel-ecn", "fq-codel-ecn", "cake-nat", "cake-wash", "cake-autorate-ingress"):
        return "true" if rules.yes(value) else "false"
    if key.endswith(("-interval", "-target", "-rtt")):
        return _milliseconds(value)
    if key.endswith("ce-threshold"):
        return "" if value in ("", "4294967295") else _milliseconds(value + ("us" if value.isdecimal() else ""))
    if key == "pcq-burst-time":
        return rules.duration(rules.seconds(value))
    if key in ("pcq-rate", "pcq-burst-rate", "pcq-burst-threshold", "cake-bandwidth"):
        return _speed(value)
    if key == "cake-overhead":
        if not re.fullmatch(r"-?\d{1,3}", value) or not -64 <= int(value) <= 256:
            raise ValueError("cake-overhead goes from -64 to 256")
        return str(int(value))
    if value == "" and key in ("cake-mpu", "cake-memlimit"):
        return ""
    edges = {"cake-mpu": (0, 256), "cake-memlimit": (0, 1 << 31), "fq-codel-memlimit": (1, 1 << 31), "fq-codel-quantum": (0, (1 << 32) - 1),
             "fq-codel-flows": (1, 65536), "sfq-allot": (0, 32767), "sfq-perturb": (0, 3600), "red-avg-packet": (1, 65535),
             "red-burst": (1, 10000), "pcq-src-address-mask": (1, 32), "pcq-dst-address-mask": (1, 32),
             "pcq-src-address6-mask": (1, 128), "pcq-dst-address6-mask": (1, 128)}
    return str(rules.count(value, *edges.get(key, (1, 10 ** 7))))


# ---- the saved settings ----
def _number(row):
    return int(row[".id"][1:], 16)


def _index(row):
    """The number of a queue within its menu."""
    return _number(row) & 0xFFFFFF


def types(data):
    found = {name: {".id": f"*{number:X}", "name": name, "kind": kind, **TYPE_FIELDS[kind], **changed, "default": True}
             for name, (number, kind, changed) in BUILTINS.items()}
    for row in data["types"]:
        # A row with the name of a system type holds what was changed of it.
        base = found.get(row["name"], {**TYPE_FIELDS[row["kind"]], "default": False})
        found[row["name"]] = {**base, **{key: value for key, value in row.items() if key != "idle"}}
    for row in found.values():
        scheme, chosen = row.get("cake-rtt-scheme", "none"), [part for part in row.get("cake-overhead-scheme", "").split(",") if part]
        if scheme != "none":
            row["cake-rtt"] = RTTS[scheme]
        if chosen and row["cake-overhead"] == "0":
            sizes = [SCHEMES[name] for name in chosen]
            row.update({"cake-overhead": str(sum(size[0] for size in sizes)), "cake-atm": sizes[0][2]})
            row["cake-mpu"] = row["cake-mpu"] or str(max(size[1] for size in sizes) or "")
    return found


def _migrated(data):
    """The settings of earlier releases. There a class with others below it also took what none of them did."""
    new = deepcopy(EMPTY)
    limits = {"fq-codel": "fq-codel-limit", "pfifo": "pfifo-limit"}
    kept = [("fq-codel", "fq-codel", 10240), ("sfq", "sfq", None), ("pfifo", "pfifo", 1000)]
    kept = [row for row in kept if any(tree["queue-type"] == row[0] for tree in data["trees"])]
    for number, (name, kind, limit) in enumerate(kept + [(row["type-name"], row["kind"], row["limit"]) for row in data["types"]], 6):
        new["types"].append({".id": f"*{number:X}", "name": name, "kind": kind, **({limits[kind]: str(limit)} if kind in limits else {})})
    parents = {row["parent"] for row in data["trees"]}

    def add(row, **values):
        new["tree"].append({".id": f"*{TREES + len(new['tree']):X}", "disabled": row["disabled"], "queue": row["queue-type"],
                            "priority": str(row["priority"]), **values})
    for row in data["trees"]:
        values = {old: row[old] for old in ("name", "parent", "max-limit", "limit-at", "comment", "dst-address") if row.get(old)}
        if row.get("packet-marks"):
            values["packet-mark"] = str(int(row["packet-marks"], 0) & rules.PACKET_MARK)
        add(row, **values)
        if row["name"] in parents:
            add(row, name=row["name"] + "-other", parent=row["name"])
    return new


def validate_settings(data):
    if isinstance(data, dict) and data.get("schema") == 1 and data.keys() == {"schema", "types", "trees"}:
        data = _migrated(data)
    if (not isinstance(data, dict) or data.keys() != EMPTY.keys() or data["schema"] != 2 or not isinstance(data["interfaces"], dict)
            or any(not isinstance(data[key], list) or any(not isinstance(row, dict) for row in data[key]) for key in ("simple", "tree", "types"))):
        raise ValueError("Invalid OpenROS queue configuration")
    if len(data["simple"]) > 1000 or len(data["tree"]) > 1000 or len(data["types"]) > 256:
        raise ValueError("too many queues")
    for key, low, high in (("types", 6, LAST), ("simple", 1, LAST), ("tree", TREES, TREES + LAST)):
        names, ids = set(), set()
        for row in data[key]:
            name, ident, comment = row.get("name"), str(row.get(".id")), row.get("comment", "")
            if not isinstance(name, str) or not name.isprintable() or not 0 < len(name) <= 128 or name != name.strip() or '"' in name:
                raise ValueError("expected a name of up to 128 characters")
            if name in names or ident in ids:
                raise ValueError("the name is taken: " + name)
            if key == "types" and name in BUILTINS and (ident, row.get("kind")) == (f"*{BUILTINS[name][0]:X}", BUILTINS[name][1]):
                pass
            elif not re.fullmatch(r"\*[0-9A-F]{1,7}", ident) or not low <= _number(row) <= high or key == "types" and name in BUILTINS:
                raise ValueError("the name is taken: " + name if key == "types" and name in BUILTINS else "invalid queue number")
            if not isinstance(comment, str) or len(comment) > 256 or not comment.isprintable():
                raise ValueError("invalid comment")
            names.add(name)
            ids.add(ident)
    _validate_types(data)
    known = types(data)
    for key, allowed in (("simple", {"target", "dst", "packet-marks", "time", *("total-" + part for part in TOTALS)}), ("tree", {"packet-mark", "dst-address"})):
        names = {row["name"]: row for row in data[key]}
        for row in data[key]:
            if row.keys() - {".id", "name", "parent", "disabled", "comment", *SPEEDS.split()} - allowed or not isinstance(row.get("disabled"), bool):
                raise ValueError("unknown queue setting")
            for part in [part for part in SPEEDS.split() if part in row]:
                row[part] = _both(part, row[part]) if key == "simple" else NORMAL[part](str(row[part]))
            for part in str(row.get("queue", DEFAULTS["queue"])).split("/"):
                if not GONE.fullmatch(part) and (part not in known or known[part]["kind"] == "none"):
                    raise ValueError("no such queue type: " + part if part not in known else f"{part} is for interfaces only")
            for most, sure in zip(str(row.get("max-limit", 0)).split("/"), str(row.get("limit-at", 0)).split("/")):
                if int(most) and int(sure) > int(most):
                    raise ValueError("limit-at is above max-limit")
            _depth(row, names, key == "simple")
    for row in data["simple"]:
        row["target"], row["dst"] = _target(row.get("target", "")), _target(row.get("dst", ""), 1)
        row["packet-marks"] = _marks(row.get("packet-marks", ""))
        if row.get("time"):
            row["time"] = rules.normal("time", row["time"])
        for part in TOTALS:
            if "total-" + part in row:
                row["total-" + part] = NORMAL[part](str(row["total-" + part]))
        chosen = row.get("total-queue", DEFAULTS["queue"])
        if not GONE.fullmatch(chosen) and chosen not in known:
            raise ValueError("no such queue type: " + chosen)
        if chosen != DEFAULTS["queue"] and not GONE.fullmatch(chosen) and not _divides(known[chosen]):
            raise ValueError("total-queue takes a pcq type with a rate and a classifier. Linux has no queue for both directions "
                             "together in which packets could wait")
    for row in data["tree"]:
        row["packet-mark"] = _marks(row.get("packet-mark", ""))
        if row.get("dst-address"):
            row["dst-address"] = str(ip.ip_network(row["dst-address"], strict=False))
    for dev, name in data["interfaces"].items():
        if not DEVICE.fullmatch(dev) or name not in known:
            raise ValueError("invalid interface queue")
    return data


def _validate_types(data):
    for row in data["types"]:
        if row.get("kind") not in TYPE_FIELDS:
            raise ValueError("kind is one of " + ", ".join(sorted(TYPE_FIELDS)))
        if "/" in row["name"] or "," in row["name"]:
            raise ValueError("the name of a queue type has no comma and no slash")
        # Values of another kind wait aside. They count again with a kind that takes them.
        for key, value in row.get("idle", {}).items():
            if key in TYPE_FIELDS[row["kind"]] or not any(key in fields for fields in TYPE_FIELDS.values()):
                raise ValueError("unknown queue setting")
            row["idle"][key] = _type_value(key, value)
        for key in row.keys() - {".id", "name", "kind", "comment", "idle"}:
            if key not in TYPE_FIELDS[row["kind"]]:
                raise ValueError(f"{key} does not go with kind={row['kind']}")
            row[key] = _type_value(key, row[key])
        full = {**TYPE_FIELDS[row["kind"]], **row}
        if row["kind"] == "red" and not int(full["red-min-threshold"]) < int(full["red-max-threshold"]) <= int(full["red-limit"]):
            raise ValueError("red needs its lower threshold below the upper one, and that not above the queue size")
        if row["kind"] == "pcq":
            if full["pcq-limit"] != "50":
                raise ValueError("the hosts of a pcq queue share pcq-total-limit, OpenROS has no size for each of them")
            whole = {"32", "128", "64"}
            if full["pcq-rate"] == "0" and any(full[key] not in whole for key in full if key.endswith("-mask")):
                raise ValueError("pcq groups addresses by a mask only together with pcq-rate")


def _divides(kind):
    """Whether a queue type gives each host a rate."""
    return kind["kind"] == "pcq" and int(kind["pcq-rate"]) > 0 and bool(kind["pcq-classifier"])


def _depth(row, names, simple):
    """The queues above one, the nearest first."""
    found, at = [], row
    while True:
        parent = at.get("parent") or "none"
        if parent not in names:
            break
        at = names[parent]
        if at is row or len(found) > 3:
            raise ValueError("a queue is its own parent, or there are more than five levels")
        found.append(at)
    if not GONE.fullmatch(parent) and (simple and parent != "none" or not simple and (parent == "none" or not DEVICE.fullmatch(parent))):
        raise ValueError("no such parent: " + parent)
    return found


def _off(row, above=()):
    """True for a queue that does not run: it or one above it is disabled, or its parent or type was removed."""
    return any(item["disabled"] or any(GONE.fullmatch(part) for part in [item.get("parent", "none"), item.get("total-queue", ""), *item.get("queue", "").split("/")])
               for item in (row, *above))


def _load():
    return validate_settings(json.loads(STATE.read_text()) if STATE.exists() else deepcopy(EMPTY))


@contextmanager
def _locked():
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


# ---- the queues that other parts of the router make ----
def dynamic(owner, rows):
    """Make these the only queues of an owner, such as those of the signed-in guests. They last until a restart.

    A row has a name, a target, and settings of a simple queue. before tells its place: "first", "bottom" or the name of a
    saved queue. Rows with the same value of "shared" are one queue for the targets of all of them. What the queues of the
    user do not allow, such as a type that is not there, makes the row invalid and no error.
    """
    rows = [{key: value for key, value in row.items() if value not in ("", None)} for row in rows]
    if any(row.keys() - {"name", "target", "parent", "packet-marks", "before", "shared", "comment", *SPEEDS.split()}
           or not isinstance(row.get("name"), str) or not row.get("target") for row in rows):
        raise ValueError("unknown queue setting")
    with _locked():
        before = _made()
        after = {**before, "owners": {**before["owners"], owner: rows}}
        if before["owners"].get(owner, []) == rows:
            return
        after["numbers"] = _numbered(after)
        RUN.mkdir(mode=0o700, exist_ok=True)
        net.atomic(MADE, json.dumps(after, sort_keys=True) + "\n")
        try:
            _apply(_load())
        except (OSError, ValueError):
            net.atomic(MADE, json.dumps(before, sort_keys=True) + "\n")
            _apply(_load())
            raise


def _made():
    try:
        return json.loads(MADE.read_text())
    except (OSError, ValueError):
        return {"owners": {}, "numbers": {}}


def _merged(made):
    """The rows of all owners by the key they are known by."""
    found = {}
    for owner, rows in sorted(made["owners"].items()):
        for row in rows:
            key = "shared " + str(row["shared"]) if row.get("shared") else f"{owner} {row['name']} {row['target']}"
            if key in found:
                found[key] = {**row, **found[key], "target": ",".join(dict.fromkeys(f"{found[key]['target']},{row['target']}".split(",")))}
            else:
                found[key] = dict(row)
    return found


def _numbered(made):
    """A queue keeps its number while it is there. They come from above, those of the user from below."""
    kept = {key: number for key, number in made["numbers"].items() if key in _merged(made)}
    free = (number for number in range(LAST, 1000, -1) if number not in set(kept.values()))
    for key in _merged(made):
        if key not in kept:
            kept[key] = next(free, 0)
    return kept


def _together(data):
    """The settings with the queues other parts of the router make at their places. A name can be there twice, so theirs get
    one that no user can write."""
    made = _made()
    rows, last = _merged(made), []
    if not rows:
        return data
    known, names, placed = types(data), {row["name"]: row for row in data["simple"]}, {}
    for key, given in rows.items():
        number = made["numbers"].get(key) or 0
        row = {".id": f"*{number:X}", "name": f"\1{number:X}", "disabled": False, "dst": "", "packet-marks": "",
               "_name": given["name"], "_owner": True}
        try:
            row["target"], row["packet-marks"] = _target(given["target"]), _marks(given.get("packet-marks", ""))
            row.update({part: _both(part, given[part]) for part in SPEEDS.split() if part in given})
            row.update({part: str(given[part]) for part in ("comment", "parent") if given.get(part) not in (None, "none")})
            if not number or any(known.get(part, {}).get("kind", "none") == "none" for part in row.get("queue", DEFAULTS["queue"]).split("/")):
                raise ValueError("no such queue type")
            _depth(row, names, True)
        except ValueError:
            row.update({"disabled": True, "_bad": True, "target": str(given["target"])})
            row.pop("parent", None)
        place = given.get("before") or "bottom"
        (placed.setdefault(place, []) if place == "first" or place in names else last).append(row)
    simple = placed.get("first", [])
    for row in data["simple"]:
        simple += [*placed.get(row["name"], []) * (row["name"] != "first"), row]
    return {**data, "simple": simple + last}


def marks():
    """The packet marks that queues look for."""
    data = _load()
    return sorted({name for row in data["simple"] + data["tree"] for name in (row.get("packet-marks") or row.get("packet-mark") or "").split(",")
                   if name not in ("", "no-mark")})


# ---- interfaces ----
def _tc(*args, data=None, query=False):
    try:
        cp = subprocess.run(["tc", *args], input=data, text=True, capture_output=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("Traffic control unavailable or timed out") from None
    if cp.returncode:
        raise ValueError("The kernel rejected the queues: " + cp.stderr.strip()[:160])
    return json.loads(cp.stdout or "[]") if query else cp.stdout


def _nft(*args, data=None):
    cp = subprocess.run(["nft", *args], input=data, capture_output=True, text=True)
    if cp.returncode:
        raise ValueError("The kernel rejected the queues: " + cp.stderr.strip()[:240])
    return cp.stdout


def _links():
    """{interface: whether it is a port}. A port of a bridge or a bond sends what its master does, only a tree of its own shapes it."""
    found, simple = {}, net.load()["queues"]
    for path in sorted(NETWORKS.iterdir()):
        if path.name != "lo" and (path / "ifindex").exists() and path.name not in simple:
            found[path.name] = (path / "brport").exists() or (path / "bonding_slave").exists()
    return found


def _up(dev):
    try:
        return int((NETWORKS / dev / "flags").read_text(), 16) & 1
    except (OSError, ValueError):
        return 0


def _roots():
    """{interface: its first queue}. One question for all, as there can be a thousand sessions."""
    return {row["dev"]: row for row in reversed(_tc("-j", "qdisc", "show", "root", query=True)) if row.get("root")}


def _marker(dev):
    return RUN / (dev + ".json")


def owns(dev):
    """Whether a queue is made for this very interface. Asked with the network lock held."""
    if not isinstance(dev, str) or not DEVICE.fullmatch(dev) or not STATE.exists():
        return False
    return any(row["interface"] == dev and row["_on"] for row in _placed(_load()))


# ---- what the kernel gets ----
def _qdisc(kind):
    """A queue type as tc takes it."""
    get, name = kind.get, kind["kind"]
    if name in ("pfifo", "mq-pfifo"):
        return ["pfifo", "limit", get(name + "-limit")]
    if name == "bfifo":
        return ["bfifo", "limit", get("bfifo-limit")]
    if name == "sfq":
        # Less than this would only take longer to send the same packets. Without a value the kernel takes that of the interface.
        size = int(get("sfq-allot"))
        return ["sfq", "perturb", get("sfq-perturb"), *(["quantum", str(max(size, 256))] if size else [])]
    if name == "red":
        size = int(get("red-avg-packet"))
        low, high, most = (int(get("red-" + key)) * size for key in ("min-threshold", "max-threshold", "limit"))
        # The kernel wants a burst that reaches the lower threshold.
        burst = max(int(get("red-burst")), (2 * low + high) // (3 * size) + 1)
        return ["red", "limit", str(most), "min", str(low), "max", str(high), "avpkt", str(size), "burst", str(burst),
                "bandwidth", "100mbit", "probability", "0.02"]
    if name in ("codel", "fq-codel"):
        flows = ["flows", "1"] if name == "codel" else ["flows", get("fq-codel-flows"), "memory_limit", get("fq-codel-memlimit"),
                                                        "quantum", str(min(max(int(get("fq-codel-quantum")), 256), 1 << 20))]
        late = get(name + "-ce-threshold")
        return ["fq_codel", "limit", get(name + "-limit"), "interval", get(name + "-interval"), "target", get(name + "-target"),
                *flows, "ecn" if get(name + "-ecn") == "true" else "noecn", *(["ce_threshold", late] if late else [])]
    if name == "pcq":
        chosen = set(get("pcq-classifier").split(",")) - {""}
        # Every host gets the same share. CAKE does that by address, and by connection when ports count.
        flow = ("flows" if chosen & {"src-port", "dst-port"} else "hosts" if len(chosen) == 2 else
                "srchost" if chosen == {"src-address"} else "dsthost" if chosen else "flowblind")
        return ["cake", "unlimited", "besteffort", flow, "memlimit", str(int(get("pcq-total-limit")) * 1024)]
    speed = int(get("cake-bandwidth"))
    words = ["cake", *(["bandwidth", f"{speed}bit"] if speed else ["unlimited"]), get("cake-diffserv"), get("cake-flowmode"),
             "nat" if get("cake-nat") == "true" else "nonat", "wash" if get("cake-wash") == "true" else "nowash",
             {"none": "no-ack-filter", "filter": "ack-filter", "aggressive": "ack-filter-aggressive"}[get("cake-ack-filter")]]
    words += ["rtt", get("cake-rtt")]
    words += [get("cake-atm")] if get("cake-atm") != "none" else []
    words += ["overhead", get("cake-overhead")] if get("cake-overhead") != "0" else []
    words += ["mpu", get("cake-mpu")] if get("cake-mpu") not in ("", "0") else []
    words += ["memlimit", get("cake-memlimit")] if get("cake-memlimit") not in ("", "0") else []
    return words + (["autorate-ingress"] if get("cake-autorate-ingress") == "true" else [])


def _placed(data):
    """The queues of the trees with the interface they are on, "" for all of them."""
    names = {row["name"]: row for row in data["tree"]}
    result = []
    for row in data["tree"]:
        above = _depth(row, names, False)
        top = (above or [row])[-1]["parent"]
        result.append({**row, "interface": "" if top == "global" or GONE.fullmatch(top) else top, "_above": above, "_on": not _off(row, above)})
    return result


def _nodes(data):
    """Every class: (number, number of the one above, settings, whether others hang below, interface)."""
    result = []
    names = {row["name"]: row for row in data["simple"]}
    for row in data["simple"]:
        above = _depth(row, names, True)
        if _off(row, above):
            continue
        below = any(item.get("parent") == row["name"] and not _off(item) for item in data["simple"])
        for side in (0, 1):
            settings = {key: str(row.get(key, default)).split("/")[-1 if side else 0] for key, default in DEFAULTS.items()}
            result.append((2 * _index(row) + side, 2 * _index(above[0]) + side if above else None, settings, below, ""))
    placed = _placed(data)
    for row in placed:
        if row["_on"]:
            below = any(item["parent"] == row["name"] and item["_on"] for item in placed)
            settings = {key: row.get(key, default) for key, default in DEFAULTS.items()}
            result.append((_class(row), _class(row["_above"][0]) if row["_above"] else None, settings, below, row["interface"]))
    return result


def _class(row):
    """The class of a queue of a tree. Those of the simple queues come before."""
    return 0x2000 + _index(row)


# Below the class of a queue there can be one that caps a burst and one for what no child takes.
BURST, REST = 0x4000, 0x8000


def _bursts(settings):
    """The bytes a queue may send above its rate, and the highest rate of a burst."""
    limit, peak, threshold = (int(settings[key]) for key in ("max-limit", "burst-limit", "burst-threshold"))
    bucket = max(int(limit * float(settings["bucket-size"]) / 8), 3200)
    if not limit or peak <= limit or not threshold:
        return bucket, 0
    # At the higher rate, the average over burst-time reaches the threshold after this long.
    lasts = rules.seconds(settings["burst-time"]) * min(threshold, peak) / peak
    return bucket + int((peak - limit) * lasts / 8), peak if lasts else 0


def _ordered(nodes):
    """Parents before what hangs below them."""
    done, rest = set(), list(nodes)
    while rest:
        ready = [node for node in rest if node[1] is None or node[1] in done]
        if not ready:
            raise ValueError("a queue has no parent")
        yield from ready
        done |= {node[0] for node in ready}
        rest = [node for node in rest if node[0] not in done]


def _ends(nodes):
    """{class of a queue: the class its own packets go to}."""
    return {number: number | REST if below else number | BURST if _bursts(settings)[1] else number for number, _, settings, below, _ in nodes}


def _classes(nodes, known, dev):
    """The tc commands for one interface."""
    lines, ends = [f"qdisc add dev {dev} root handle {MAJOR:x}: htb default 0"], _ends(nodes)
    inner = {number: number | BURST if _bursts(settings)[1] else number for number, _, settings, _, _ in nodes}

    def add(number, parent, prio, rate, ceiling, burst=0):
        sizes = f" burst {burst} cburst {burst}" if burst else ""
        lines.append(f"class add dev {dev} parent {MAJOR:x}:{'' if parent is None else f'{parent:x}'} classid {MAJOR:x}:{number:x} htb "
                     f"rate {max(rate, 8)}bit ceil {max(ceiling, 8)}bit prio {prio} quantum {min(60000, max(1514, rate // 80))}{sizes}")
    for number, parent, settings, below, _ in _ordered(nodes):
        limit, prio = int(settings["max-limit"]) or UNLIMITED, int(settings["priority"]) - 1
        burst, peak = _bursts(settings)
        rate = limit if parent is None else min(max(int(settings["limit-at"]), 1000), limit)
        add(number, None if parent is None else inner[parent], prio, rate, limit, burst if limit < UNLIMITED else 0)
        if peak:
            add(number | BURST, number, prio, 1000, peak)
        if below:
            add(number | REST, inner[number], prio, 1000, limit)
        end = ends[number]
        lines.append(" ".join([f"qdisc add dev {dev} parent {MAJOR:x}:{end:x} handle {end:x}:", *_qdisc(known[settings["queue"]])]))
    return lines


def _among(what, values):
    return f"{what} {{ {', '.join(values)} }}"


def _marked(value):
    return [_among(f"meta mark & {rules.PACKET_MARK:#x}", (hex(rules.mark(name)) for name in value.split(",")))] if value else []


def _sides(row, side):
    """The matches of a simple queue for one direction. Any of them is enough."""
    def terms(value, where, port):
        nets = [ip.ip_network(part) for part in value.split(",") if "/" in part]
        links = [f'"{part}"' for part in value.split(",") if part and "/" not in part]
        found = []
        for version, word in ((4, "ip"), (6, "ip6")):
            chosen = [str(item) for item in ip.collapse_addresses(item for item in nets if item.version == version)]
            if chosen:
                found.append(f"meta nfproto ipv{version}" if chosen[0].endswith("/0") else _among(f"{word} {where}", chosen))
        return found + ([_among(port, links)] if links else [])
    first, second = ("daddr", "saddr") if side else ("saddr", "daddr")
    near, far = ("oifname", "iifname") if side else ("iifname", "oifname")
    times = rules.moments(row["time"]) if row.get("time") else [[]]
    return [" ".join([*filter(None, (one, other)), *_marked(row["packet-marks"]), *when])
            for one in terms(row["target"], first, near) or [""] for other in terms(row["dst"], second, far) or [""] for when in times]


def _shares(kind, name, table, sets, lost=None):
    """The rate each host of a pcq queue gets. lost: what counts the rest, when it is not named after the queue."""
    speed = int(kind.get("pcq-rate", 0)) if kind["kind"] == "pcq" else 0
    chosen = [part for part in str(kind.get("pcq-classifier", "")).split(",") if part]
    if not speed or not chosen:
        return []
    lines, peak, burst = [], int(kind["pcq-burst-rate"]), max(speed // 80, 3200)
    if peak > speed:
        burst += int((peak - speed) * rules.seconds(kind["pcq-burst-time"]) * min(int(kind["pcq-burst-threshold"]), peak) / peak / 8)
    for version, word, more in ((4, "ip", ""), (6, "ip6", "6")):
        keys, shapes = [], []
        for part in chosen:
            if part.endswith("port"):
                keys.append("th " + {"src-port": "sport", "dst-port": "dport"}[part])
                shapes.append("inet_service")
            else:
                mask = ip.ip_network(("0.0.0.0/" if version == 4 else "::/") + kind[f"pcq-{part}{more}-mask"]).netmask
                keys.append(f"{word} {'saddr' if part == 'src-address' else 'daddr'} & {mask}")
                shapes.append(f"ipv{version}_addr")
        sets.append(f"add set {table} {name}_hosts{version} {{ type {' . '.join(shapes)}; size 65535; flags dynamic,timeout; timeout 1m; }}")
        ports = "meta l4proto { 6, 17 } " if "inet_service" in shapes else ""
        lines.append(f"meta protocol {word} {ports}update @{name}_hosts{version} {{ {' . '.join(keys)} limit rate over {max(speed // 8, 1)} "
                     f"bytes/second burst {burst} bytes }} counter name {lost or name + '_lost'} drop")
    return lines


def _simple_table(data, chains, counted, sets):
    """Fill the chains of the simple queues and return the rules that lead to them."""
    known, nodes = types(data), _nodes(data)
    ends, used = _ends(nodes), {node[0] for node in nodes}
    active = [row for row in data["simple"] if 2 * _index(row) in used]

    def leads(rows):
        # Both directions of a queue come before the next queue, as the first match wins.
        return {side: [(row, side, match) for row in rows for match in _sides(row, side)] for side in (0, 1)}
    for row in active:
        number, below = _index(row), leads([item for item in active if item.get("parent") == row["name"]])
        total = max(int(row.get("total-max-limit", 0)) // 8, 0)
        if total:
            burst = _bursts({part: row.get("total-" + part, DEFAULTS[part]) for part in TOTALS})[0]
            sets.append(f"add limit {TABLE} total{number} {{ rate over {total} bytes/second burst {burst} bytes ; }}")
        shared = known.get(row.get("total-queue"), {"kind": ""})
        for side in (0, 1):
            mine = f"q{number}_{side}"
            counted += [mine, mine + "_lost"]
            kind = known[str(row.get("queue", DEFAULTS["queue"])).split("/")[-1 if side else 0]]
            chains[mine] = [*([f"limit name total{number} counter name {mine}_lost drop"] if total else []), *_shares(kind, mine, TABLE, sets),
                            *_shares(shared, f"both{number}", TABLE, [] if side else sets, mine + "_lost"),
                            f"counter name {mine}", *(f"{match} goto q{_index(item)}_{side}" for item, _, match in below[side]),
                            f"meta priority set {MAJOR:x}:{ends[2 * number + side]:x} accept"]
    names = {row["name"]: row for row in active}
    for row in active:
        # What a host sends to the router itself never waits in a queue, so it is cut to the same rates.
        number, limit = _index(row), int(str(row.get("max-limit", 0)).split("/")[0]) // 8
        if limit:
            sets.append(f"add limit {TABLE} in{number} {{ rate over {limit} bytes/second burst {max(limit // 10, 3200)} bytes ; }}")
        chain, line = chains.setdefault(f"in{number}", []), [row, *_depth(row, names, True)]
        chain += [f"{match} goto in{_index(item)}" for item, _, match in leads([item for item in active if item.get("parent") == row["name"]])[0]]
        for item in line:
            for name, key in (("in", "max-limit"), ("total", "total-max-limit")):
                if int(str(item.get(key, 0)).split("/")[0]) // 8:
                    chain.append(f"limit name {name}{_index(item)} counter name q{number}_0_lost drop")
            chain += _shares(known.get(item.get("total-queue"), {"kind": ""}), f"both{_index(item)}", TABLE, [], f"q{number}_0_lost")
        chain += _shares(known[str(row.get("queue", DEFAULTS["queue"])).split("/")[0]], f"q{number}_0", TABLE, [])
        chain += [*(f"counter name q{_index(item)}_0" for item in line), "accept"]
    tops = [leads([row]) for row in active if row.get("parent", "none") == "none"]
    return ([f"{match} goto q{_index(row)}_{side}" for top in tops for one in (0, 1) for row, side, match in top[one]],
            [f"{match} goto in{_index(row)}" for top in tops for row, _, match in top[0]])


def _tree_table(data, dev, table, chains, counted, sets):
    """The same for the queues of the trees on one interface, or on all of them for ""."""
    known, ends, lines = types(data), _ends(_nodes(data)), []
    rows = [row for row in _placed(data) if row["_on"] and row["interface"] == dev]
    for row in sorted(rows, key=lambda row: not (row["packet-mark"] or row.get("dst-address"))):
        mine = f"t{_index(row)}"
        counted += [mine, mine + "_lost"]
        terms = _marked(row["packet-mark"])
        if row.get("dst-address"):
            prefix = ip.ip_network(row["dst-address"])
            terms.append(f"{'ip' if prefix.version == 4 else 'ip6'} daddr {prefix}")
        if not terms and any(item["parent"] == row["name"] for item in rows):
            continue
        chains[mine] = [*_shares(known[row.get("queue", DEFAULTS["queue"])], mine, table, sets),
                        *(f"counter name t{_index(item)}" for item in (row, *row["_above"])),
                        f"meta priority set {MAJOR:x}:{ends[_class(row)]:x} accept"]
        lines.append(" ".join([*terms, "goto", mine]))
    return lines


def _tables(data, links):
    """The nftables rules, without the counters, and the names of those by table."""
    lines, counted = [], {TABLE: [], PORTS: []}
    ours = f"meta priority & 0xffff0000 == {MAJOR << 16:#x}"

    def write(table, chains, sets, bases):
        if any(rules_of for _, rules_of in bases):
            lines.extend([*sets, *(f"add chain {table} {name}" for name in chains), *(f"add chain {table} {head}" for head, _ in bases)])
            lines.extend(f"add rule {table} {name} {text}" for name, texts in chains.items() for text in texts)
            lines.extend(f"add rule {table} {head.partition(' ')[0]} {text}" for head, texts in bases for text in texts)
    chains, sets = {}, []
    found, arriving = _simple_table(data, chains, counted[TABLE], sets)
    found += _tree_table(data, "", TABLE, chains, counted[TABLE], sets)
    if found:
        # A packet in a tunnel comes by twice, its first class means nothing for the second look.
        found = ['oifname "lo" accept', *found, f"{ours} meta priority set 0"]
    write(TABLE, chains, sets, [("sorted { type filter hook postrouting priority 90; policy accept; }", found),
                                ("arriving { type filter hook input priority 90; policy accept; }", arriving and ['iifname "lo" accept', *arriving])])
    chains, sets, bases = {}, [], []
    for dev in sorted({row["interface"] for row in _placed(data) if row["_on"] and row["interface"] in links}):
        found = _tree_table(data, dev, PORTS, chains, counted[PORTS], sets)
        first = [] if links[dev] else [f"{ours} accept"]
        bases.append((f'on{(NETWORKS / dev / "ifindex").read_text().strip()} {{ type filter hook egress device "{dev}" priority 0; policy accept; }}',
                      first + found))
    write(PORTS, chains, sets, bases)
    return lines, counted


def _counters():
    """{name: (packets, bytes)}."""
    found = {}
    for table in (TABLE, PORTS):
        cp = subprocess.run(["nft", "-j", "list", "counters", "table", *table.split()], capture_output=True, text=True)
        for item in json.loads(cp.stdout)["nftables"] if not cp.returncode else ():
            if "counter" in item:
                found[item["counter"]["name"]] = (item["counter"]["packets"], item["counter"]["bytes"])
    return found


def _sort(data, links):
    """Load the nftables rules when they changed. Queues keep their counters."""
    lines, counted = _tables(data, links)
    digest, saved = hashlib.sha256("\n".join(lines).encode()).hexdigest(), RUN / "rules"
    if saved.exists() and saved.read_text() == digest:
        return
    before = _counters()
    head = []
    for table, names in counted.items():
        head.append(f"destroy table {table}")
        if names:
            head.append(f"add table {table}")
        head += [f"add counter {table} {name} {{ packets {packets} bytes {size} }}"
                 for name in names for packets, size in [before.get(name, (0, 0))]]
    saved.unlink(missing_ok=True)
    _nft("-f", "-", data="\n".join([*head, *lines]) + "\n")
    saved.write_text(digest)


def _changes(dev, before, lines):
    """The commands that turn the classes of an interface into others, or None when they have to be made anew."""
    def parts(given):
        return {(line.split()[0], line.split()[line.split().index("classid" if line.startswith("class") else "handle") + 1].strip(":")): line
                for line in given[1:]}

    def number(name):
        return name.rpartition(":")[2]
    if not before or not lines or before[0] != lines[0]:
        return None
    old, new = parts(before), parts(lines)
    gone = [key for key in old if new.get(key) != old[key]]
    classes = {number(name) for kind, name in gone if kind == "class"}
    if (any(kind == "qdisc" and number(name) not in classes for kind, name in gone)
            or any(number(line.split()[line.split().index("parent") + 1]) in classes for key, line in old.items() if key not in gone)):
        return None
    return [f"class del dev {dev} classid {name}" for kind, name in reversed(gone) if kind == "class"] + [
        line for key, line in new.items() if old.get(key) != line]


def _apply(data):
    """Give the kernel what the settings say. Interfaces whose classes stay the same keep them."""
    data = _together(data)
    nodes, known, links, wanted = _nodes(data), types(data), _links(), {}
    named, written = {node[4] for node in nodes if node[4]}, {}
    for dev, port in links.items():
        whole = not port and (_up(dev) or dev in named)
        mine = [node for node in nodes if node[4] == dev or not node[4] and whole]
        chosen = known[data["interfaces"].get(dev, "only-hardware-queue")]
        if mine:
            # Most interfaces get the same. A zero stands for the name.
            same = tuple(node[0] for node in mine)
            written[same] = written.get(same) or _classes(mine, known, "\0")
            wanted[dev] = [line.replace("\0", dev) for line in written[same]]
        elif chosen["kind"] != "none":
            wanted[dev] = [" ".join([f"qdisc add dev {dev} root handle {MAJOR + 1:x}:", *_qdisc(chosen)])]
    RUN.mkdir(mode=0o700, exist_ok=True)
    present = {path.stem for path in RUN.glob("*.json")}
    lost, roots = None, _roots() if present or wanted else {}
    others, gentle, alike = [], {}, {}
    for dev in sorted(present | wanted.keys()):
        lines, there = wanted.get(dev, []), (NETWORKS / dev).exists()
        text = "\n".join(lines)
        root = roots.get(dev, {}) if there else {}
        mine = root.get("handle") in (f"{MAJOR:x}:", f"{MAJOR + 1:x}:")
        before = _marker(dev).read_text() if mine and dev in present else ""
        if lines and before == text:
            continue
        if before or dev in present:
            # The kernel forgets what the classes dropped. A new interface has nothing to forget.
            lost = _dropped() if lost is None else lost
        change = tuple(given.replace(f" dev {dev} ", " dev \0 ") for given in (before, text))
        if change not in alike:
            alike[change] = _changes("\0", *(given.splitlines() for given in change))
        if alike[change]:
            gentle[dev] = [line.replace("\0", dev) for line in alike[change]]
        others.append((dev, lines, there, root, mine))

    def go_on(devices):
        """The other queues of these interfaces go on, with the packets that wait in them. False when the kernel refuses."""
        try:
            _tc("-batch", "-", data="\n".join(line for dev in devices for line in gentle[dev]) + "\n")
        except ValueError:
            return False
        for dev in devices:
            _marker(dev).write_text("\n".join(wanted[dev]))
        return True
    # One run of the program does for all of them. After a refusal each is tried by itself.
    done = set(gentle) if gentle and go_on(gentle) else {dev for dev in gentle if go_on([dev])}
    for dev, lines, there, root, mine in others:
        if dev in done:
            continue
        _marker(dev).unlink(missing_ok=True)
        if root and not mine and root.get("handle") != "0:":
            if lines and (dev in named or dev in data["interfaces"]):
                raise ValueError(f"{dev} has queues that were not made here")
            continue
        if mine:
            _tc("qdisc", "del", "dev", dev, "root")
        if lines and there:
            try:
                _tc("-batch", "-", data="\n".join(lines) + "\n")
            except ValueError:
                subprocess.run(["tc", "qdisc", "del", "dev", dev, "root"], capture_output=True)
                raise
            _marker(dev).write_text("\n".join(lines))
    if lost is not None:
        # A new queue can get the number of one that is gone, and starts with no drops.
        _count_from({node[0]: lost.get(node[0], 0) for node in nodes})
    _sort(data, links)


def _commit(before, after):
    try:
        _apply(after)
        net.atomic(STATE, json.dumps(after, sort_keys=True) + "\n")
    except (OSError, ValueError):
        _apply(before)
        raise


def refresh():
    """Follow interfaces that came or went, and the clock."""
    if STATE.exists() or MADE.exists():
        with _locked():
            _apply(_load())


# ---- the menus ----
def backlog():
    """{class: [dropped, queued bytes, queued packets, hosts of a pcq queue]} over all interfaces, as the kernel counts."""
    found, devices = {}, {path.stem for path in RUN.glob("*.json")}
    for row in _tc("-s", "-j", "qdisc", "show", query=True) if devices else ():
        handle = row.get("handle", ":").partition(":")[0]
        if row.get("root") or not handle or row.get("dev") not in devices:
            continue
        total = found.setdefault(int(handle, 16) & ~(BURST | REST), [0, 0, 0, 0])
        for n, key in enumerate(("drops", "backlog", "qlen")):
            total[n] += row.get(key, 0)
        total[3] += sum(tin.get(key, 0) for tin in row.get("tins", ()) for key in ("sparse_flows", "bulk_flows"))
    return found


def _kept(name):
    try:
        return json.loads((RUN / name).read_text())
    except (OSError, ValueError):
        return {}


def _base():
    """What the kernel had counted as dropped when the queue started to count anew."""
    return {int(key): value for key, value in _kept("dropped").items()}


def _dropped(waiting=None):
    waiting, base = backlog() if waiting is None else waiting, _base()
    return {number: max(waiting.get(number, [0])[0] - base.get(number, 0), 0) for number in waiting.keys() | base.keys()}


def _count_from(shown):
    waiting = backlog()
    base = {number: waiting.get(number, [0])[0] - shown.get(number, 0) for number in waiting.keys() | shown.keys()}
    (RUN / "dropped").write_text(json.dumps({number: value for number, value in base.items() if value}))


def _behind(data, dropped):
    """{counter of a queue: the packets that were dropped after it counted them}, in the queue and in those below it."""
    classes, names = {}, {row["name"]: row for row in data["simple"]}
    for row in data["simple"]:
        for item in (row, *_depth(row, names, True)):
            for side in (0, 1):
                classes.setdefault(f"q{_index(item)}_{side}", []).append(2 * _index(row) + side)
    for row in _placed(data):
        for item in (row, *row["_above"]):
            classes.setdefault(f"t{_index(item)}", []).append(_class(row))
    base = _kept("behind")
    return {name: max(sum(dropped.get(number, 0) for number in numbers) - base.get(name, 0), 0) for name, numbers in classes.items()}


_last = [0.0, {}, {}, {}]


def _speeds(data, waiting=None):
    """What got through and how fast, as {name: (packets, bytes)} and {name: (packet rate, bit rate)}. A counter stands in
    front of its queue, and the kernel tells only how many packets the queue dropped. They count with the usual size.
    waiting: a backlog() from just now."""
    def look(waiting=None):
        return time.monotonic(), _counters(), _behind(data, _dropped(waiting))

    def through(packets, size, lost):
        left = max(packets - lost, 0)
        return left, size * left // packets if packets > 0 else 0
    now, sizes, lost = look(waiting)
    fresh = now - _last[0] <= 0.5
    if sizes and not fresh:
        if now - _last[0] >= 10:
            # Without a recent look there is nothing to compare with.
            _last[0], _last[1], _last[3] = now, sizes, lost
            time.sleep(0.25)
            now, sizes, lost = look()
        spent, rates = max(now - _last[0], 0.001), {}
        for name, (packets, size) in sizes.items():
            before, was = _last[1].get(name, (0, 0)), _last[3].get(name, 0)
            more, bits = through(packets - before[0], size - before[1], max(lost.get(name, 0) - was, 0))
            rates[name] = max(round(more / spent), 0), max(round(bits * 8 / spent), 0)
        _last[:] = now, sizes, rates, lost
    return {name: through(*pair, lost.get(name, 0)) for name, pair in sizes.items()}, _last[2] if sizes else {}


def _missing(value):
    return any(part and "/" not in part and not (NETWORKS / part).exists() for part in value.split(","))


def _load_of(rate, limit):
    """0 up to half of the limit, 1 up to three quarters, 2 above."""
    share = rate / int(limit) if int(limit) else 0
    return 0 if share <= 0.5 else 1 if share <= 0.75 else 2


def _legacy():
    """Queues of the older console command, one for an interface. There the first rate is what the interface sends."""
    return {f"*{0xF000000 | zlib.crc32(dev.encode()) & 0xFFFFFF:X}": (dev, row) for dev, row in net.load()["queues"].items()}


def read(path):
    if path not in SCHEMAS:
        raise ValueError("Unsupported queue menu")
    data = _load()
    known = types(data)
    if path == TYPE:
        return list(known.values())
    if path == INTERFACE:
        from openros_interfaces import view
        used = {row["name"] for row in view()[0]}
        return [row for row in _interface_rows(data) if row["interface"] in {*used, "lo"}]
    waiting = backlog()
    (sizes, rates), dropped = _speeds(_together(data), waiting), _dropped(waiting)

    def seen(name, number):
        packets, size = sizes.get(name, (0, 0))
        fast, speed = rates.get(name, (0, 0))
        return size, packets, speed, fast, dropped.get(number, 0) + sizes.get(name + "_lost", (0, 0))[0], *waiting.get(number, [0, 0, 0, 0])[1:3]
    rows = []
    if path == SIMPLE:
        data = _together(data)
        for row in data["simple"]:
            number = _index(row)
            sides = [seen(f"q{number}_{side}", 2 * number + side) for side in (0, 1)]
            item = {**{key: f"{value}/{value}" for key, value in DEFAULTS.items()}, "parent": "none", **{key: value for key, value in row.items() if value != ""}}
            for n, key in enumerate(SEEN):
                item[key] = f"{sides[0][n]}/{sides[1][n]}"
                # As on the original, the two together count only while they have a limit together.
                item["total-" + key] = sides[0][n] + sides[1][n] if int(row.get("total-max-limit", 0)) else 0
            if any(known.get(name, {}).get("kind") == "pcq" for name in item["queue"].split("/")):
                item["pcq-queues"] = "/".join(str(waiting.get(2 * number + side, [0] * 4)[3]) for side in (0, 1))
            item["load"] = max(_load_of(side[2], limit) for side, limit in zip(sides, item["max-limit"].split("/")))
            lost = _off({**row, "disabled": False}, _depth(row, {other["name"]: other for other in data["simple"]}, True)) or bool(row.get("_bad"))
            if row.get("_owner"):
                item = {**{key: value for key, value in item.items() if key[0] != "_"}, "name": row["_name"], "disabled": False, "dynamic": True}
            rows.append({**item, "invalid": lost or _missing(row["target"]) or _missing(row["dst"])})
        for ident, (dev, row) in _legacy().items():
            sent, _, taken = row["max-limit"].partition("/")
            rows.append({**{key: f"{value}/{value}" for key, value in DEFAULTS.items()}, ".id": ident, "name": row["name"], "target": dev,
                         "parent": "none", "max-limit": f"{_speed(taken)}/{_speed(sent)}", "disabled": False, "invalid": _missing(dev)})
        return rows
    for row in _placed(data):
        number = _index(row)
        item = {**DEFAULTS, **{key: value for key, value in row.items() if key[0] != "_" and value != ""}}
        item.update(zip(SEEN, seen(f"t{number}", _class(row))))
        if known.get(item["queue"], {}).get("kind") == "pcq":
            item["pcq-queues"] = waiting.get(_class(row), [0] * 4)[3]
        item["load"] = _load_of(item["rate"], item["max-limit"])
        lost = not row["interface"] and _off({**row, "disabled": False}, row["_above"])
        rows.append({**item, "invalid": lost or bool(row["interface"]) and _missing(row["interface"])})
    return rows


def _interface_rows(data):
    rows, roots = [], _roots()
    for path in sorted(NETWORKS.iterdir()):
        if not (path / "ifindex").exists():
            continue
        dev = path.name
        plain = "no-queue" if (path / "tx_queue_len").read_text().strip() == "0" or dev == "lo" else "only-hardware-queue"
        chosen = data["interfaces"].get(dev, plain)
        shaped = _marker(dev).exists() and roots.get(dev, {}).get("handle") == f"{MAJOR:x}:"
        rows.append({".id": f"*{int((path / 'ifindex').read_text()):X}", "interface": dev, "queue": chosen,
                     "active-queue": "queue-tree" if shaped else chosen, "default-queue": plain})
    return rows


def change(path, verb, attrs):
    """Change a queue. The servers that name it, or its type, for their clients follow a new name."""
    kept = {SIMPLE: "simple", TYPE: "types"}.get(path) if verb == "set" and "name" in attrs else None
    before = {row[".id"]: row.get("name") for row in _load()[kept]} if kept else {}
    result = _change(path, verb, attrs)
    old, new = before.get(attrs.get(".id")), attrs.get("name")
    if old and old != new:
        from openros_dhcp6 import follow_name
        follow_name(("queue-type",) if path == TYPE else ("parent-queue", "insert-queue-before"), old, new)
    return result


def _change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported queue operation")
    if any(not isinstance(value, (str, int, bool)) for value in attrs.values()):
        raise ValueError("expected text values")
    attrs = {OLD_NAMES.get(path, {}).get(key, key): value for key, value in attrs.items()}
    ref = attrs.pop(".id", None)
    if path == SIMPLE and ref in _legacy():
        if verb != "remove":
            raise ValueError("this queue was made with the older console command: remove it here and add it again")
        import openros_runtime as runtime
        return runtime._queue("remove", {".id": runtime._id(_legacy()[ref][0])})
    with _locked():
        before = _load()
        data = deepcopy(before)
        if path == INTERFACE:
            return _set_interface(before, data, ref, attrs)
        rows = data[{SIMPLE: "simple", TREE: "tree", TYPE: "types"}[path]]
        if verb == "reset-counters-all":
            rows = _together(data)["simple"] if path == SIMPLE else rows
            _reset(rows, path)
            return {"reset": len(rows)}
        made = next((item for item in _together(data)["simple"] if item.get("_owner") and item[".id"] == ref), None) if path == SIMPLE else None
        if made:
            if verb != "reset-counters":
                raise ValueError("the router made this queue, change the setting it comes from")
            _reset([made], path)
            return {".id": ref}
        row = next((item for item in rows if item[".id"] == ref), None)
        system = next((item for item in types(data).values() if item["default"] and item[".id"] == ref), None) if path == TYPE else None
        if system:
            if verb != "set" or any(str(attrs.get(key, system[key])) != system[key] for key in ("name", "kind")):
                raise ValueError("a queue type of the system keeps its name and kind and stays")
            if row is None:
                row = {key: system[key] for key in (".id", "name", "kind")}
                rows.append(row)
        if verb == "add":
            if ref is not None:
                raise ValueError("a new queue gets its number from the router")
            used, first = {_number(item) for item in rows}, {SIMPLE: 1, TREE: TREES, TYPE: 6}[path]
            row = {".id": f"*{next(number for number in range(first, first + len(rows) + 1) if number not in used):X}"}
            if path != TYPE and not attrs.get("name"):
                named = {item["name"] for item in data["simple" if path == SIMPLE else "tree"] if "name" in item}
                attrs["name"] = next(f"queue{n}" for n in range(1, len(named) + 2) if f"queue{n}" not in named)
            row.update({} if path == TYPE else {"disabled": False})
            rows.append(row)
        elif row is None:
            raise ValueError("no such queue")
        if verb in ("add", "set"):
            _update(data, path, row, attrs)
            attrs = {}
        elif verb == "reset-counters":
            _reset([row], path)
            return {".id": ref}
        elif verb == "move":
            target = attrs.pop("destination", None)
            place = next((item for item in rows if item[".id"] == target), None)
            if place is None and target not in (None, "", "end"):
                raise ValueError("no such queue")
            if place is not row:
                rows.remove(row)
                rows.insert(len(rows) if place is None else rows.index(place), row)
        elif verb == "remove":
            if path == TYPE and row["name"] in data["interfaces"].values():
                raise ValueError("an interface uses this type")
            rows.remove(row)
            # What named it does not run any more, and keeps its number.
            for item in rows if path != TYPE else []:
                if item.get("parent") == row["name"]:
                    item["parent"] = row[".id"]
            for item in data["simple"] + data["tree"] if path == TYPE else []:
                for field in ("queue", "total-queue"):
                    if row["name"] in item.get(field, "").split("/"):
                        item[field] = "/".join(row[".id"] if part == row["name"] else part for part in item[field].split("/"))
        else:
            row["disabled"] = verb == "disable"
        if attrs:
            raise ValueError("unexpected queue settings")
        _commit(before, validate_settings(data))
        return dict(row)


def _update(data, path, row, attrs):
    allowed = {field.lstrip("*?") for field in SCHEMAS[path][1].split() if not field.startswith("!")}
    if attrs.keys() - allowed or not attrs:
        raise ValueError("unknown or read-only queue setting")
    old = row.get("name")
    row.update(row.pop("idle", {}))
    for key, value in attrs.items():
        if key in ("parent", "queue", "total-queue") and str(value) != row.get(key) and any(GONE.fullmatch(part) for part in str(value).split("/")):
            raise ValueError(f"no such {'parent' if key == 'parent' else 'queue type'}: {value}")
        if key == "disabled":
            row[key] = rules.yes(value)
        elif path == SIMPLE and key in NORMAL and value != "":
            row[key] = _both(key, value, row.get(key))
        elif value == "" or (key, value, path) == ("parent", "none", SIMPLE):
            row.pop(key, None)
        else:
            row[key] = str(value)
    if "name" not in row or path == TREE and "parent" not in row or path == TYPE and "kind" not in row:
        raise ValueError("name" + {SIMPLE: "", TREE: " and parent", TYPE: " and kind"}[path] + " must be given")
    if path == TYPE:
        aside = {key: row.pop(key) for key in list(row) if key not in (".id", "name", "kind", "comment", *TYPE_FIELDS.get(row["kind"], ()))}
        if aside:
            row["idle"] = aside
    if old and old != row["name"]:
        if path == TYPE:
            for item in data["simple"] + data["tree"]:
                for field in {"queue", "total-queue"} & item.keys():
                    item[field] = "/".join(row["name"] if part == old else part for part in item[field].split("/"))
            data["interfaces"] = {dev: row["name"] if name == old else name for dev, name in data["interfaces"].items()}
        else:
            for item in data["simple" if path == SIMPLE else "tree"]:
                if item.get("parent") == old:
                    item["parent"] = row["name"]


def _set_interface(before, data, ref, attrs):
    row = next((item for item in _interface_rows(data) if ref in (item[".id"], item["interface"])), None)
    if row is None or set(attrs) != {"queue"}:
        raise ValueError("choose an interface and its queue")
    dev, chosen = row["interface"], str(attrs["queue"])
    if chosen in ("", row["default-queue"]):
        data["interfaces"].pop(dev, None)
    elif row["default-queue"] == "no-queue":
        raise ValueError(f"{dev} has no queue of its own")
    elif dev in net.load()["queues"]:
        raise ValueError(f"{dev} is shaped by a simple queue")
    else:
        data["interfaces"][dev] = chosen
    _commit(before, validate_settings(data))
    return {**row, "queue": chosen}


def _reset(rows, path):
    known, shown, data = _counters(), _dropped(), _together(_load())
    behind, zero = _behind(data, shown), set()
    for row in rows:
        number = _index(row)
        for name in [f"q{number}_0", f"q{number}_1"] if path == SIMPLE else [f"t{number}"]:
            zero.add(name)
            for full in (name, name + "_lost"):
                if full in known:
                    _nft("reset", "counter", *(TABLE if path == SIMPLE else _home(full)).split(), full)
        for number in (2 * number, 2 * number + 1) if path == SIMPLE else (_class(row),):
            shown[number] = 0
    if RUN.exists():
        _count_from(shown)
        # The queues above and below go on with what they had.
        (RUN / "behind").unlink(missing_ok=True)
        after = {name: value - (0 if name in zero else behind.get(name, 0)) for name, value in _behind(data, shown).items()}
        (RUN / "behind").write_text(json.dumps({name: value for name, value in after.items() if value}))
    _last[0] = 0.0


def _home(name):
    """The table that holds a counter of a tree."""
    for table in (TABLE, PORTS):
        if not subprocess.run(["nft", "list", "counter", *table.split(), name], capture_output=True).returncode:
            return table
    raise ValueError("no such counter")


def boot():
    refresh()
