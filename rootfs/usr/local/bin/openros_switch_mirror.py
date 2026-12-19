# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Pinned local switchdev port mirroring with mandatory classifier offload.

https://man7.org/linux/man-pages/man8/tc-matchall.8.html
https://man7.org/linux/man-pages/man8/tc-mirred.8.html
https://docs.kernel.org/networking/switchdev.html
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import secrets
import subprocess

import openros_network as net
import openros_provider as provider
import openros_storage as storage

PATH = "interface/ethernet/switch/mirror"
SCHEMAS = {
    PATH: (provider.EDIT, "*name *switch *mirror-source *source-port *mirror-target *target-port "
           "?mirror-ingress ?mirror-egress ?disabled comment !running !state !ingress-offloaded "
           "!egress-offloaded !source-link !target-link !source-ifindex !target-ifindex"),
}
HINTS = {
    PATH: "Hardware-only local port mirror. Enter the raw switch ID, Linux source and target names "
          "and their physical port names. Use a dedicated unnumbered analyzer port on the same chip. "
          "Starts disabled. Disable before changing ports or directions.",
}
SINGLE = set()
DEFAULTS = {PATH: {"disabled": True, "mirror-ingress": True, "mirror-egress": False}}
SYS = Path("/sys/class/net")
PREF = 31923
DIRECTIONS = ("ingress", "egress")
PINS = ("switch", "mirror-source", "source-port", "mirror-target", "target-port")
STATUS = Path("/run/openros-switch-mirror-status.json")


def _directions(row):
    return [d for d in DIRECTIONS if row["mirror-" + d]]


def _validate(tables):
    if len(tables[PATH]) > 32:
        raise ValueError("At most 32 hardware mirrors")
    sources, targets = set(), set()
    for row in tables[PATH]:
        chip = row["switch"]
        if not re.fullmatch(r"(?:[a-fA-F0-9]{2}){1,32}", chip) or not int(chip, 16):
            raise ValueError("Enter the nonzero hexadecimal phys_switch_id without a prefix")
        for k in ("source-port", "target-port"):
            if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,62}", row[k]):
                raise ValueError("Enter a physical port name from the switch ports view")
        src, dst = net.name(row["mirror-source"]), net.name(row["mirror-target"])
        if (src == dst or {src, dst}.intersection(("lo", "all", "default", "any"))
                or row["source-port"] == row["target-port"]):
            raise ValueError("Use two distinct hardware ports")
        if not _directions(row) or len(row.get("comment", "")) > 255:
            raise ValueError("Choose ingress, egress or both, and use a comment up to 255 characters")
        if row["disabled"]:
            continue
        source = {src, (chip.lower(), row["source-port"])}
        target = {dst, (chip.lower(), row["target-port"])}
        if sources.intersection(source | target) or targets.intersection(source):
            raise ValueError("Use one session per source and keep monitor ports separate from sources")
        sources.update(source)
        targets.update(target)


DB = provider.Database("switch-mirror", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _text(dev, field):
    try:
        return (SYS / dev / field).read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        return ""


def _identity(row):
    chip = row["switch"].lower()
    indexes = {}
    for side in ("source", "target"):
        name = row["mirror-" + side]
        index = _text(name, "ifindex")
        if (not index.isdecimal() or int(index) <= 0 or _text(name, "type") != "1"
                or _text(name, "phys_switch_id").lower() != chip
                or _text(name, "phys_port_name") != row[side + "-port"]):
            raise ValueError("Missing switch port or hardware identity mismatch")
        indexes[side] = int(index)
    if indexes["source"] == indexes["target"]:
        raise ValueError("Source and monitor port resolve to one device")
    return indexes


def _json(*args):
    result = json.loads(net.command(*args))
    if not isinstance(result, list) or any(not isinstance(r, dict) for r in result):
        raise ValueError("Unexpected Linux networking response")
    return result


def _admit(row):
    indexes = _identity(row)
    src, dst = row["mirror-source"], row["mirror-target"]
    # VLAN uppers can inherit switch identity. Reject aliases of the same
    # physical port, even when the interface names and ifindexes differ.
    for dev in SYS.iterdir():
        if (dev.name not in (src, dst) and _text(dev.name, "phys_switch_id").lower() == row["switch"].lower()
                and _text(dev.name, "phys_port_name") in (row["source-port"], row["target-port"])):
            raise ValueError("A switch port identity is ambiguous")
    for dev in (src, dst):
        info = _json("ip", "-d", "-j", "link", "show", "dev", dev)
        if (len(info) != 1 or "UP" not in info[0].get("flags", [])
                or info[0].get("linkinfo", {}).get("info_kind") not in (None, "dsa")):
            raise ValueError("Select two administratively up physical switch ports")
    cfg = net.load()
    if (dst in cfg["ports"] or cfg["dhcp"].get(dst) or dst in cfg["servers"]
            or (SYS / dst / "master").is_symlink() or any((SYS / dst).glob("upper_*"))
            or (Path("/run") / f"udhcpc.{dst}.pid").exists()):
        raise ValueError("Use a dedicated monitor port outside bridges, bonds, VRFs, VLANs and DHCP")
    addresses = _json("ip", "-j", "address", "show", "dev", dst)
    if (len(addresses) != 1 or any(a.get("family") != "inet6" or a.get("scope") != "link"
                                  for a in addresses[0].get("addr_info", []))):
        raise ValueError("Remove IP addresses from the dedicated monitor port")
    return indexes


def _clsact(dev):
    policies = [r for r in _json("tc", "-j", "-d", "qdisc", "show", "dev", dev)
                if r.get("kind") in ("clsact", "ingress")]
    if not policies:
        return False
    if (len(policies) != 1 or policies[0]["kind"] != "clsact"
            or policies[0].get("ingress_block") or policies[0].get("egress_block")):
        raise ValueError("A private clsact is required. Shared blocks and ingress qdiscs cannot be used")
    return True


def _filters(dev, direction):
    return _json("tc", "-j", "-d", "filter", "show", "dev", dev, direction)


def _marker(row):
    return Path("/run") / ("openros-switch-mirror-" + row[".id"][1:] + ".json")


def _load(row):
    path = _marker(row)
    if not path.exists():
        return None
    if path.is_symlink() or path.stat().st_uid != 0:
        raise ValueError("Untrusted switch mirror marker")
    record = json.loads(storage._read(path, 4096))
    if (record.get("pins") != {key: row[key] for key in PINS}
            or record.get("indexes") != _identity(row)
            or set(record.get("filters", {})) != set(_directions(row))):
        raise ValueError("Switch mirror port ownership changed")
    for entry in record["filters"].values():
        if (not re.fullmatch(r"[a-f0-9]{32}", entry.get("cookie", ""))
                or type(entry.get("handle")) is not int or not 1 <= entry["handle"] < 2 ** 31):
            raise ValueError("Invalid switch mirror ownership marker")
    return record


def _save(row, record):
    storage._write(_marker(row), json.dumps(record, sort_keys=True).encode())


def _observe(row, direction, spec):
    """Return the owned action's index and hardware state, or None if absent."""
    dev = row["mirror-source"]
    if not _clsact(dev):
        return None
    headers = [r for r in _filters(dev, direction) if str(r.get("pref")) == str(PREF)
               and r.get("chain", 0) == 0]
    if not headers:
        return None
    candidates = [r for r in headers if isinstance(r.get("options"), dict) and "handle" in r["options"]]
    if not candidates:
        raise ValueError("Cannot establish ownership of the existing filter")
    obj = candidates[0]
    options = obj["options"]
    actions = options.get("actions") or []
    if (len(candidates) != 1 or obj.get("kind") != "matchall" or obj.get("protocol") != "all"
            or options["handle"] != spec["handle"] or len(actions) != 1):
        raise ValueError("Mirror filter identity changed. Refusing to modify the classifier")
    action = actions[0]
    index = action.get("index")
    if (action.get("kind") != "mirred" or action.get("mirred_action") != "mirror"
            or action.get("direction") != "egress" or action.get("to_dev") != row["mirror-target"]
            or str(action.get("cookie", "")).lower().replace(":", "") != spec["cookie"]
            or type(index) is not int or index <= 0 or index != spec.get("index", index)):
        raise ValueError("Mirror action ownership changed. Refusing to modify the classifier")
    offloaded = (options.get("skip_sw") is True and options.get("in_hw") is True
                 and not options.get("not_in_hw") and not options.get("skip_hw"))
    return index, offloaded


def _remove(row):
    """Only delete the exact owned matchall handle. Never delete a qdisc."""
    record = _load(row)
    if record is None:
        dev = row["mirror-source"]
        if (SYS / dev).exists() and _clsact(dev) and any(
                str(r.get("pref")) == str(PREF) for d in _directions(row) for r in _filters(dev, d)):
            raise ValueError("No ownership marker for an existing filter at the mirror priority")
        return
    dev = row["mirror-source"]
    # Refuse ambiguous ownership before removing either half of a session.
    for direction, spec in record["filters"].items():
        _observe(row, direction, spec)
    for direction, spec in record["filters"].items():
        if _observe(row, direction, spec) is None:
            continue
        if record["indexes"] != _identity(row):
            raise ValueError("Switch port changed while removing mirror")
        net.command("tc", "filter", "del", "dev", dev, direction, "protocol", "all",
                    "pref", PREF, "handle", spec["handle"], "matchall")
        if _observe(row, direction, spec) is not None:
            raise ValueError("Mirror filter is still present after removal")
    _marker(row).unlink(missing_ok=True)


def _install(row):
    indexes = _admit(row)
    dev = row["mirror-source"]
    record = _load(row)
    if record:
        if all((_observe(row, d, spec) or (0, False))[1] for d, spec in record["filters"].items()):
            return
        raise ValueError("Partial mirror detected. Disable the session before retrying")
    if not _clsact(dev):
        net.command("tc", "qdisc", "add", "dev", dev, "clsact")
    if not _clsact(dev) or any(_filters(dev, d) for d in DIRECTIONS):
        raise ValueError("The source needs a private clsact with no existing filters")
    record = {"pins": {key: row[key] for key in PINS}, "indexes": indexes,
              "filters": {d: {"handle": 1 + secrets.randbelow(2 ** 31 - 1), "cookie": secrets.token_hex(16)}
                          for d in _directions(row)}}
    _save(row, record)
    try:
        for direction, spec in record["filters"].items():
            if _identity(row) != indexes or not _clsact(dev) or _filters(dev, direction):
                raise ValueError("Source policy or switch port changed during activation")
            net.command("tc", "filter", "add", "dev", dev, direction, "protocol", "all", "pref", PREF,
                        "handle", spec["handle"], "matchall", "skip_sw", "action", "mirred", "egress",
                        "mirror", "dev", row["mirror-target"], "cookie", spec["cookie"])
            observed = _observe(row, direction, spec)
            if not observed or not observed[1]:
                raise ValueError("Driver did not confirm hardware-only mirroring")
            spec["index"] = observed[0]
            _save(row, record)
        if _admit(row) != indexes:
            raise ValueError("Port changed during activation")
    except Exception as exc:
        try:
            _remove(row)
        except Exception:
            raise ValueError("Mirror activation failed and cleanup is incomplete. Inspect source filters") from exc
        raise


def _apply(data, previous):
    def active(tables):
        return {r[".id"]: r for r in tables[PATH] if not r["disabled"]}

    old, new = active(previous), active(data)
    for key in old.keys() & new.keys():
        if any(old[key][k] != new[key][k] for k in (*PINS, "mirror-ingress", "mirror-egress")):
            raise ValueError("Disable the mirror before changing physical ports or directions")
    for key in old.keys() - new.keys():
        _remove(old[key])
    for key in new.keys() - old.keys():
        _install(new[key])


def change(path, verb, attrs):
    with provider.locked("network"):
        try:
            return DB.change(path, verb, attrs, apply=_apply)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError("Switch mirror backend unavailable. Inspect device and filter state") from exc


def check_detach(devices):
    names = {devices} if isinstance(devices, str) else set(devices)
    if DB.path.exists() and any(names.intersection((r["mirror-source"], r["mirror-target"]))
                                for r in DB.load()[PATH] if not r["disabled"]):
        raise ValueError("Disable dependent hardware mirrors before detaching a port")


def _status(row, errors):
    result = {**row, "running": False, "ingress-offloaded": False, "egress-offloaded": False}
    if row["disabled"]:
        result["state"] = "disabled"
        return result
    try:
        indexes = _identity(row)
        for side in ("source", "target"):
            result[side + "-ifindex"] = indexes[side]
            result[side + "-link"] = _text(row["mirror-" + side], "carrier") == "1"
        record = _load(row)
        if not record:
            result["state"] = errors.get(row[".id"], "no owned mirror")
            return result
        for direction, spec in record["filters"].items():
            observed = _observe(row, direction, spec)
            result[direction + "-offloaded"] = bool(observed and observed[1])
        if not all(result[d + "-offloaded"] for d in _directions(row)):
            result["state"] = "absent or hardware offload lost"
        elif not result["source-link"] or not result["target-link"]:
            result["state"] = "offloaded, link down"
        else:
            result["running"], result["state"] = True, "offloaded"
    except (OSError, ValueError, subprocess.SubprocessError):
        result["state"] = "unavailable or ownership changed"
    return result


def read(path):
    if path != PATH:
        raise ValueError("Unsupported switch mirror menu")
    with provider.locked("network"):
        errors = json.loads(storage._read(STATUS, 8192)) if STATUS.exists() else {}
        return [_status(row, errors) for row in DB.load()[PATH]]


def boot():
    if not DB.path.exists():
        return
    with provider.locked("network"):
        failures = {}
        for row in DB.load()[PATH]:
            if not row["disabled"]:
                try:
                    _install(row)
                except (OSError, ValueError, subprocess.SubprocessError):
                    failures[row[".id"]] = "replay failed, inspect port identities and hardware support"
        storage._write(STATUS, json.dumps(failures).encode())
