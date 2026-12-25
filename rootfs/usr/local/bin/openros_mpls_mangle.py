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
    MENU: (provider.EDIT + " reset-counters reset-counters-all", "interface *+chain exp set-exp set-mark ?disabled "
           "comment !?active !packets !bytes"),
}
CLEARS = {MENU}
HINTS = {
    MENU: "One rule per interface, chain and outer MPLS EXP value (0–7), or without exp for every other packet. "
          "The chain forward sees MPLS packets that come in and output those that leave, also under their Linux names "
          "prerouting and postrouting. Without an interface, or with all, a rule covers every enabled MPLS interface. "
          "Set EXP, a packet mark by name or number, or both. Linux writes a new EXP when it forwards, so set it on "
          "output. Uses an exclusive tc hook for untagged unicast MPLS. Changing a rule resets its counters.",
}
DIRECTION = {"prerouting": "ingress", "postrouting": "egress", "forward": "ingress", "output": "egress"}
BASE, ANY = 43120, 8
RUN = Path("/run/openros-mpls-mangle")


def _everywhere(row):
    return row.get("interface", "") in ("", "all")


def _validate(tables):
    slots = set()
    for row in tables[MENU]:
        dev = "all" if _everywhere(row) else net.name(row["interface"])
        if dev == "lo" or row["chain"] not in DIRECTION:
            raise ValueError("Select a network interface, and the chain forward or output")
        slot = (dev, DIRECTION[row["chain"]], _exp(row))
        if slot in slots:
            raise ValueError("Duplicate MPLS traffic class on this hook")
        slots.add(slot)
        if row.get("set-exp"):
            net.number(row["set-exp"], 0, 7)
            if row["chain"] == "forward":
                raise ValueError("Linux writes a new EXP when it forwards a packet. Set it in the output chain")
        elif not row.get("set-mark"):
            raise ValueError("Specify set-exp or set-mark")
        if row.get("set-mark"):
            _mark(row)
    if len(slots) > 128:
        raise ValueError("At most 128 MPLS mangle rules")


def _exp(row):
    return net.number(row["exp"], 0, 7) if row.get("exp") else ANY


def _mark(row):
    """The number of a packet mark, the same as the firewall uses for the name."""
    from openros_firewall_rules import mark
    value = row["set-mark"]
    return net.number(value, 0, 0xffffffff) if value.isdecimal() else mark(value)


class Store(provider.Database):
    """Older settings hold EXP values and marks as numbers."""

    @staticmethod
    def _text(tables):
        return {path: [{key: str(value) if key in ("exp", "set-exp", "set-mark") else value for key, value in row.items()}
                       if isinstance(row, dict) else row for row in rows] if isinstance(rows, list) else rows
                for path, rows in tables.items()}

    def validate_settings(self, data):
        if isinstance(data, dict) and isinstance(data.get("tables"), dict):
            data = {**data, "tables": self._text(data["tables"])}
        super().validate_settings(data)

    def load(self):
        return self._text(super().load())


DB = Store("mpls-mangle", SCHEMAS, {MENU: {"disabled": False}}, set(), _validate)
validate_settings = DB.validate_settings


def _key(row, dev=None):
    return dev or row["interface"], DIRECTION[row["chain"]], BASE + _exp(row)


def _handle(row):
    return int(hashlib.sha256(("openros-mpls/" + row[".id"]).encode()).hexdigest()[:7], 16) or 1


def _ports(tables=None):
    """The interfaces that a rule for all of them covers. tables: the settings of MPLS when they are not saved yet."""
    from openros_mpls import DB as mpls, inputs
    if tables is None:
        if not mpls.path.exists():
            return []
        tables = mpls.load()
    return sorted(dev for dev in inputs(tables) if (Path("/sys/class/net") / dev).is_dir())


def _enabled(tables, ports):
    """Every place a rule belongs to. A rule for one interface goes before a rule for all of them."""
    rows = [row for row in tables[MENU] if not row["disabled"]]
    result = {_key(row, dev): row for row in rows if _everywhere(row) for dev in ports}
    result.update({_key(row): row for row in rows if not _everywhere(row)})
    return result


def _filters(dev, direction):
    from openros_mpls_pw import PREF
    from openros_mpls_vpls import PLACES
    data = json.loads(net.command("tc", "-j", "-s", "filter", "show", "dev", dev, direction) or "[]")
    found = {}
    for item in data:
        if direction == "ingress" and (item.get("pref") == PREF or item.get("pref") in PLACES):
            continue  # A pseudowire takes its own label first.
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


def _send(operation, key, row):
    dev, direction, pref = key
    args = ["tc", "filter", operation, "dev", dev, direction, "protocol", "mpls_uc",
            "pref", pref, "handle", hex(_handle(row)), "flower"]
    if operation != "del":
        args.extend(["skip_hw", *(("mpls_tc", _exp(row)) if row.get("exp") else ())])
        if row.get("set-exp"):
            args.extend(["action", "mpls", "modify", "tc", row["set-exp"],
                         "pipe" if row.get("set-mark") else "pass"])
        if row.get("set-mark"):
            args.extend(["action", "skbedit", "mark", _mark(row), "pass"])
    net.command(*args)


def _apply(tables, previous, *, before=None, labels=None):
    """before: the places the previous rules were in, when the MPLS interfaces themselves change."""
    from openros_mpls import DB as mpls
    ports = _ports(labels)
    old, new = _enabled(previous, ports) if before is None else before, _enabled(tables, ports)
    ingress = {dev for dev, direction, pref in new if direction == "ingress"}
    if ingress and mpls.path.exists() and any(r["interface"] in ingress and not r["disabled"]
                                              for r in mpls.load()["interface/vpls"]):
        raise ValueError("A VPLS transport needs a dedicated ingress traffic control hook")
    live = {}
    for dev, direction in sorted({key[:2] for key in old.keys() | new.keys()}):
        if _qdisc(dev, any(key[:2] == (dev, direction) for key in new)):
            live.update(_filters(dev, direction))
    known = {_handle(row) for table in (tables, previous) for row in table[MENU]}
    if any(handle not in known for handle, _ in live.values()):
        raise ValueError("Reserve a dedicated tc hook for OpenROS MPLS rules")
    keys = {key for key in old.keys() | new.keys() | live.keys()
            if old.get(key) != new.get(key) or (key in live) != (key in new)}
    undo = []
    try:
        for key in sorted(keys):
            if key in live and key in old and live[key][0] == _handle(old[key]):
                if key in new and _handle(new[key]) == live[key][0]:
                    _send("replace", key, new[key])
                    undo.append(("replace", key, old[key]))
                    continue
                _send("del", key, old[key])
                undo.append(("add", key, old[key]))
            elif key in live:
                stale = next(row for table in (previous, tables) for row in table[MENU] if _handle(row) == live[key][0])
                _send("del", key, stale)
            if key in new:
                _send("add", key, new[key])
                undo.append(("del", key, new[key]))
        for row in {row[".id"] for key in keys for row in (old.get(key), new.get(key)) if row}:
            (RUN / row[1:]).unlink(missing_ok=True)
    except Exception:
        for op, key, row in reversed(undo):
            _send(op, key, row)
        raise
    # Leave the empty clsact in place. Other owners can use its opposite hook.


def _live(rows):
    """The counters of each rule, added up over the interfaces it covers."""
    places = _enabled({MENU: rows}, _ports())
    found, result = {}, {}
    for dev, direction in sorted({key[:2] for key in places}):
        if _qdisc(dev, False):
            found.update(_filters(dev, direction))
    for key, row in places.items():
        handle, stats = found.get(key, (None, {}))
        if handle == _handle(row):
            total = result.setdefault(row[".id"], {"packets": 0, "bytes": 0})
            for name in total:
                total[name] += stats[name]
    return result


def read(path):
    with provider.locked(DB.name):
        rows = DB.load()[MENU]
        live = _live(rows)
        for row in rows:
            stats = live.get(row[".id"])
            row["active"] = stats is not None
            if stats:
                baseline = RUN / row[".id"][1:]
                offsets = json.loads(baseline.read_text()) if baseline.exists() else {}
                row.update({k: v - offsets.get(k, 0) if v >= offsets.get(k, 0) else v for k, v in stats.items()})
        return rows


def change(path, verb, attrs):
    with provider.locked("network"):
        if verb in ("reset-counters", "reset-counters-all"):
            with provider.locked(DB.name):
                rows = DB.load()[MENU]
                chosen = [r for r in rows if r[".id"] == attrs.get(".id")] if verb == "reset-counters" else rows
                if verb == "reset-counters" and (not chosen or chosen[0]["disabled"] or set(attrs) != {".id"}):
                    raise ValueError("Select one enabled rule")
                live = _live(rows)
                if verb == "reset-counters" and chosen[0][".id"] not in live:
                    raise ValueError("Rule is inactive")
                for row in chosen:
                    if row[".id"] in live:
                        net.atomic(RUN / row[".id"][1:], json.dumps(live[row[".id"]]))
                return {".id": attrs[".id"]} if verb == "reset-counters" else {}
        return DB.change(path, verb, attrs, apply=_apply)


def refresh(labels):
    """Follow a change of the MPLS interfaces. Called with the network lock held. labels: the settings of MPLS, which may
    not be saved yet."""
    if not DB.path.exists():
        return
    with provider.locked(DB.name):
        tables = DB.load()
        rows = {_handle(row): row for row in tables[MENU]}
        before = {}
        for device in Path("/sys/class/net").iterdir():
            for direction in ("ingress", "egress") if any(map(_everywhere, tables[MENU])) and _qdisc(device.name, False) else ():
                try:
                    found = _filters(device.name, direction)
                except ValueError:
                    continue  # Somebody else's hook.
                before.update({key: rows[handle] for key, (handle, _) in found.items() if handle in rows})
        _apply(tables, tables, before=before, labels=labels)


def check_detach(devices):
    if DB.path.exists() and any(r.get("interface") in devices for r in DB.load()[MENU]):
        raise ValueError("Remove MPLS traffic-class rules from this interface first")


def boot():
    with provider.locked("network"), provider.locked(DB.name):
        _apply(DB.load(), DB.empty()["tables"])
