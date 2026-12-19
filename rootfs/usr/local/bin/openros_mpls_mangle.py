# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Per-port IPv4/IPv6-independent classification of the outer MPLS traffic class."""
import hashlib
import json
from pathlib import Path

import openros_network as net
import openros_provider as provider

MENU = "mpls/mangle"
SCHEMAS = {
    MENU: (provider.EDIT + " reset-counters", "*+interface *+chain *+#exp #set-exp #set-mark ?disabled "
           "comment !?active !packets !bytes"),
}
HINTS = {
    MENU: "One rule per interface, chain and outer MPLS EXP value (0–7). Select prerouting for ingress "
          "or postrouting for egress. Set EXP, a numeric Linux packet mark, or both. Uses an exclusive "
          "tc hook for untagged unicast MPLS. Starts disabled. Changing a rule resets its counters.",
}
DIRECTION = {"prerouting": "ingress", "postrouting": "egress"}
BASE = 43120
RUN = Path("/run/openros-mpls-mangle")


def _validate(tables):
    slots = set()
    for row in tables[MENU]:
        dev = net.name(row["interface"])
        if dev == "lo" or row["chain"] not in DIRECTION:
            raise ValueError("Select a network interface and prerouting or postrouting")
        slot = (dev, row["chain"], net.number(row["exp"], 0, 7))
        if slot in slots:
            raise ValueError("Duplicate MPLS traffic class on this hook")
        slots.add(slot)
        if "set-exp" in row:
            net.number(row["set-exp"], 0, 7)
        if "set-exp" not in row and "set-mark" not in row:
            raise ValueError("Specify set-exp or set-mark")
        if "set-mark" in row:
            net.number(row["set-mark"], 0, 0xffffffff)
    if len(slots) > 128:
        raise ValueError("At most 128 MPLS mangle rules")


DB = provider.Database("mpls-mangle", SCHEMAS, {MENU: {"disabled": True}}, set(), _validate)
validate_settings = DB.validate_settings


def _key(row):
    return row["interface"], DIRECTION[row["chain"]], BASE + row["exp"]


def _handle(row):
    return int(hashlib.sha256(("openros-mpls/" + row[".id"]).encode()).hexdigest()[:7], 16) or 1


def _filters(dev, direction):
    data = json.loads(net.command("tc", "-j", "-s", "filter", "show", "dev", dev, direction) or "[]")
    found = {}
    for item in data:
        opts = item.get("options")
        if not opts and item.get("kind") == "flower":
            continue  # iproute2 emits a classifier header before the actual rules.
        opts = opts or {}
        key = (dev, direction, item.get("pref"))
        if (item.get("kind") != "flower" or item.get("protocol") not in ("mpls_uc","0x8847")
                or key in found or item.get("chain", 0) != 0):
            raise ValueError("The tc hook contains other filters")
        try:
            handle = int(str(opts.get("handle")), 0)
        except ValueError:
            raise ValueError("Cannot identify existing tc filter") from None
        actions = opts.get("actions") or [{}]
        stats = actions[0].get("stats", {})
        found[key] = (handle, {k: int(stats.get(k, 0)) for k in ("bytes", "packets")})
    return found


def _qdisc(dev, create):
    root = Path("/sys/class/net") / net.name(dev)
    if not root.is_dir():
        if create:
            raise ValueError("MPLS mangle interface is missing")
        return False
    qdiscs = json.loads(net.command("tc", "-j", "qdisc", "show", "dev", dev) or "[]")
    if any(q.get("kind") == "clsact" for q in qdiscs):
        return True
    if not create:
        return False
    if any(q.get("kind") == "ingress" for q in qdiscs):
        raise ValueError("An ingress queue already owns the interface")
    net.command("tc", "qdisc", "add", "dev", dev, "clsact")
    return True


def _send(operation, row):
    dev, direction, pref = _key(row)
    args = ["tc", "filter", operation, "dev", dev, direction, "protocol", "mpls_uc",
            "pref", pref, "handle", hex(_handle(row)), "flower"]
    if operation != "del":
        args.extend(["skip_hw", "mpls_tc", row["exp"]])
        if "set-exp" in row:
            args.extend(["action", "mpls", "modify", "tc", row["set-exp"],
                         "pipe" if "set-mark" in row else "pass"])
        if "set-mark" in row:
            args.extend(["action", "skbedit", "mark", row["set-mark"], "pass"])
    net.command(*args)


def _enabled(tables):
    return {_key(row): row for row in tables[MENU] if not row["disabled"]}


def _apply(tables, previous):
    from openros_mpls import DB as mpls
    old, new = _enabled(previous), _enabled(tables)
    keys = {key for key in old.keys() | new.keys() if old.get(key) != new.get(key)}
    ingress = {dev for dev, direction, pref in new if direction == "ingress"}
    if ingress and mpls.path.exists() and any(r["interface"] in ingress and not r["disabled"]
                                              for r in mpls.load()["interface/vpls"]):
        raise ValueError("A VPLS transport needs a dedicated ingress traffic control hook")
    live = {}
    for dev, direction in sorted({key[:2] for key in keys}):
        if _qdisc(dev, any(key[:2] == (dev,direction) for key in new)):
            live.update(_filters(dev, direction))
    for key, (handle, _) in live.items():
        if key not in old or handle != _handle(old[key]):
            raise ValueError("Reserve a dedicated tc hook for OpenROS MPLS rules")
    undo = []
    try:
        for key in sorted(keys):
            if key in live and key in new:
                _send("replace", new[key])
                undo.append(("replace", old[key]))
            elif key in live:
                _send("del", old[key])
                undo.append(("add", old[key]))
            elif key in new:
                _send("add", new[key])
                undo.append(("del", new[key]))
            (RUN / (new.get(key) or old[key])[".id"][1:]).unlink(missing_ok=True)
    except Exception:
        for op, row in reversed(undo):
            _send(op, row)
        raise
    # Leave the empty clsact in place. Other owners can use its opposite hook.


def _live(rows):
    result = {}
    for dev, direction in sorted({_key(r)[:2] for r in rows if not r["disabled"]}):
        if _qdisc(dev, False):
            result.update(_filters(dev, direction))
    return result


def read(path):
    with provider.locked(DB.name):
        rows = DB.load()[MENU]
        live = _live(rows)
        for row in rows:
            handle, stats = live.get(_key(row), (None, {}))
            row["active"] = not row["disabled"] and handle == _handle(row)
            if row["active"]:
                baseline = RUN / row[".id"][1:]
                offsets = json.loads(baseline.read_text()) if baseline.exists() else {}
                row.update({k: v - offsets.get(k,0) if v >= offsets.get(k,0) else v for k,v in stats.items()})
        return rows


def change(path, verb, attrs):
    with provider.locked("network"):
        if verb == "reset-counters":
            with provider.locked(DB.name):
                row = next((r for r in DB.load()[MENU] if r[".id"] == attrs.get(".id")), None)
                if not row or row["disabled"] or set(attrs) != {".id"}:
                    raise ValueError("Select one enabled rule")
                handle, stats = _live([row]).get(_key(row), (None, {}))
                if handle != _handle(row):
                    raise ValueError("Rule is inactive")
                net.atomic(RUN / row[".id"][1:], json.dumps(stats))
                return {".id": row[".id"]}
        if verb == "set" and attrs.keys() & {"interface", "chain", "exp"}:
            raise ValueError("Recreate the rule to change its match")
        return DB.change(path, verb, attrs, apply=_apply)


def check_detach(devices):
    if DB.path.exists() and any(r["interface"] in devices for r in DB.load()[MENU]):
        raise ValueError("Remove MPLS traffic-class rules from this interface first")


def boot():
    with provider.locked("network"), provider.locked(DB.name):
        _apply(DB.load(), DB.empty()["tables"])
