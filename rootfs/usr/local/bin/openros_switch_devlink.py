# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Runtime-only mlxsw Spectrum drop-reporting policers through devlink.

https://man7.org/linux/man-pages/man8/devlink-trap.8.html
https://docs.kernel.org/networking/devlink/devlink-trap.html
https://github.com/torvalds/linux/blob/v6.1/drivers/net/ethernet/mellanox/mlxsw/spectrum_trap.c
"""
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess

import openros_provider as provider
import openros_storage as storage

BASE = "interface/ethernet/switch/devlink/"
TRAP, GROUP, POLICER = (BASE + k for k in ("trap", "group", "policer"))
DEVICE = "!device !driver !pci-id !switch-id "
COUNTERS = "!rx-packets !rx-bytes !rx-dropped"
WRITE = "!eligible !identity pin ?apply "
SCHEMAS = {
    TRAP: ("", DEVICE + "!name !group !type !action !generic !policer " + COUNTERS),
    GROUP: ("set", DEVICE + "!name !generic !trap-count #policer !original-policer ?restore " + WRITE + COUNTERS),
    POLICER: ("set", DEVICE + "!policer #rate #burst !groups !available " + WRITE + COUNTERS),
}
SINGLE = set()
HINTS = {
    TRAP: "Local mlxsw Spectrum packet trap actions and receive counters. CPU report statistics only.",
    GROUP: "Runtime only. Bind an eligible drop-report group to an unused policer on this chip or "
           "restore its previous binding. Copy identity into pin and set apply=yes. Trap actions stay unchanged.",
    POLICER: "Runtime only. Rate in packets/s, burst in packets (power of two). Only unused or dedicated "
             "drop-report policers may be edited. Copy the current identity into pin and set apply=yes.",
}
DRIVERS = {"mlxsw_spectrum", "mlxsw_spectrum2", "mlxsw_spectrum3", "mlxsw_spectrum4"}
DROP_GROUPS = {"l2_drops", "l3_drops", "acl_drops"}
PCI = Path("/sys/bus/pci/devices")
BDF = re.compile(r"[a-f0-9]{4}:[a-f0-9]{2}:[01][a-f0-9]\.[0-7]")
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,95}")


def _hash(*values):
    return hashlib.sha256(json.dumps(values, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _devices():
    if not PCI.is_dir():
        return {}
    result = {}
    for dev in PCI.iterdir():
        if not BDF.fullmatch(dev.name):
            continue
        try:
            driver = (dev / "driver").resolve().name
            if driver not in DRIVERS or (dev / "vendor").read_text().strip() != "0x15b3":
                continue
            model = (dev / "device").read_text().strip()
            if not re.fullmatch(r"0x[0-9a-f]{4}", model):
                continue
            ids = set()
            for port in (dev / "net").iterdir():
                try:
                    chip = (port / "phys_switch_id").read_text().strip().lower()
                    if re.fullmatch(r"(?:[a-f0-9]{2}){1,32}", chip) and int(chip, 16):
                        ids.add(chip)
                except OSError:
                    continue
            if len(ids) == 1:
                device = "pci/" + dev.name
                result[device] = {"device": device, "driver": driver, "pci-id": "15b3:" + model[2:],
                                  "switch-id": ids.pop()}
        except OSError:
            continue
    return result


def _run(*args):
    try:
        result = subprocess.run(["devlink", *map(str, args)], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5,
                                env={"PATH": "/usr/sbin:/sbin:/usr/bin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        raise ValueError("The devlink utility or Spectrum driver is unavailable") from None
    if result.returncode or len(result.stdout) > 4 << 20:
        raise ValueError("The kernel or driver rejected this devlink operation")
    return result.stdout


def _dump(*parts):
    key = "_".join(parts)
    data = json.loads(_run("-j", "-s", *parts, "show"))
    if not isinstance(data, dict) or not isinstance(data.get(key), dict):
        raise ValueError("Incomplete devlink trap inventory")
    return data[key]


def _int(value, low=0, high=2**32-1):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"Expected an integer in {low}..{high}")
    return value


def _name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError("Unsupported devlink identifier")
    return value


def _records(table, device, path, hardware):
    entries = table.get(device, [])
    if not isinstance(entries, list) or len(entries) > 4096:
        raise ValueError("Unexpected devlink record format")
    rows = {}
    for source in entries:
        if not isinstance(source, dict):
            raise ValueError("Invalid devlink record")
        key = _int(source.get("policer"), 1) if path == POLICER else _name(source.get("name"))
        if key in rows:
            raise ValueError("Ambiguous devlink identity")
        row = {**hardware, ".id": "*D" + _hash(path, hardware, key)[:12].upper()}
        if path == POLICER:
            row.update(policer=key, rate=_int(source.get("rate"), 1, 2**64-1),
                       burst=_int(source.get("burst"), 1, 2**64-1))
        else:
            row.update(name=key, generic=source.get("generic") is True)
            if path == TRAP:
                row.update(group=_name(source.get("group")), type=_name(source.get("type")),
                           action=_name(source.get("action")))
            else:
                row["policer"] = _int(source.get("policer", 0))
        stats = source.get("stats", {})
        rx = stats.get("rx", {}) if isinstance(stats, dict) else {}
        for k in ("packets", "bytes", "dropped"):
            if isinstance(rx, dict) and k in rx:
                row["rx-" + k] = _int(rx[k], 0, 2**64-1)
        rows[key] = row
    return rows


def _checkpoint(row):
    return Path("/run") / ("openros-devlink-" + row[".id"][1:] + ".json")


def _rates(p):
    return [p["rate"], p["burst"]]


def _original(group, policers):
    path = _checkpoint(group)
    if not path.exists():
        return 0
    try:
        data = json.loads(storage._read(path, 1024))
        original = _int(data["original"], 1)
        if (data["row"] == group[".id"] and data["bound"] == group["policer"]
                and original in policers and _rates(policers[original]) == data["rates"]):
            return original
    except (ValueError, OSError, TypeError, KeyError):
        pass
    return 0


def _config(rows):
    return {key: {k: v for k, v in row.items() if not k.startswith("rx-")
                  and k not in ("identity", "eligible", "original-policer", "groups", "available")}
            for key, row in rows.items()}


def _snapshot():
    devices = _devices()
    result = {}
    if not devices:
        return result
    traps, groups, policers = _dump("trap"), _dump("trap", "group"), _dump("trap", "policer")
    for device, hardware in devices.items():
        t = _records(traps, device, TRAP, hardware)
        g = _records(groups, device, GROUP, hardware)
        p = _records(policers, device, POLICER, hardware)
        members, users = defaultdict(list), defaultdict(list)
        complete = bool(t and g and p)
        for row in t.values():
            members[row["group"]].append(row)
            if row["group"] not in g:
                complete = False
            row["policer"] = g.get(row["group"], {}).get("policer", 0)
        for name, row in g.items():
            row["trap-count"] = len(members[name])
            if row["policer"]:
                users[row["policer"]].append(name)
                if row["policer"] not in p:
                    complete = False
        revision = _hash(_config(t), _config(g), _config(p))
        for name, row in g.items():
            row["eligible"] = bool(complete and name in DROP_GROUPS and row["generic"]
                                   and row["policer"] and members[name]
                                   and all(x["type"] == "drop" for x in members[name]))
            row["original-policer"] = _original(row, p)
        for index, row in p.items():
            refs = users[index]
            row.update(groups=",".join(sorted(refs)), available=not refs and complete,
                       eligible=complete and (not refs or len(refs) == 1 and g[refs[0]]["eligible"]))
        for row in [*g.values(), *p.values()]:
            # Exclude counters from this optimistic concurrency token.
            row["identity"] = f"{device}/{hardware['driver']}/{hardware['switch-id']}/{_hash(revision, row['.id'])[:24]}"
        result[device] = {TRAP: t, GROUP: g, POLICER: p}
    return result


def read(path):
    if path not in SCHEMAS:
        raise ValueError("Unknown switch devlink view")
    with provider.locked("switch-devlink"):
        return [row for chip in _snapshot().values() for row in chip[path].values()]


def _safe_rates(rate, burst):
    _int(rate, 1, 16384)
    _int(burst, 16, 4096)
    if burst & (burst - 1):
        raise ValueError("Spectrum requires a power-of-two burst in packets")


def _mutate(path, row, chip, attrs):
    device = row["device"]
    if path == GROUP:
        restore = attrs == {"restore": True}
        if not restore and set(attrs) != {"policer"}:
            raise ValueError("Specify a spare policer or restore=yes")
        target = _int(row["original-policer"] if restore else attrs["policer"], 1)
        if target not in chip[POLICER] or target == row["policer"]:
            raise ValueError("Choose another policer reported by this device")
        if not restore:
            dest = chip[POLICER][target]
            if not dest["available"]:
                raise ValueError("Choose an unused policer. Sharing a reporting budget is not permitted")
            _safe_rates(*_rates(dest))
            original = row["original-policer"] or row["policer"]
            record = {"row": row[".id"], "original": original, "bound": target,
                      "rates": _rates(chip[POLICER][original])}
        cmd = ["trap", "group", "set", device, "group", row["name"], "policer", target]
        expected = {"policer": target}
    else:
        if not attrs or attrs.keys() - {"rate", "burst"}:
            raise ValueError("Specify rate, burst or both")
        rate, burst = attrs.get("rate", row["rate"]), attrs.get("burst", row["burst"])
        _safe_rates(rate, burst)
        cmd = ["trap", "policer", "set", device, "policer", row["policer"], "rate", rate, "burst", burst]
        expected = {"rate": rate, "burst": burst}
    if _devices().get(device) != {k: row[k] for k in ("device", "driver", "switch-id", "pci-id")}:
        raise ValueError("Hardware changed during the operation")
    _run(*cmd)
    # Do not replay stale settings against a disappeared or reassigned
    # chip after a timeout, driver reset or competing administrator edit.
    try:
        live = _snapshot()[device][path][row["name"] if path == GROUP else row["policer"]]
        if live[".id"] != row[".id"] or any(live[k] != value for k, value in expected.items()):
            raise ValueError
        if path == GROUP:
            if restore:
                _checkpoint(row).unlink(missing_ok=True)
            else:
                storage._write(_checkpoint(row), json.dumps(record).encode())
            live["original-policer"] = 0 if restore else original
        return live
    except (ValueError, KeyError, OSError) as exc:
        raise ValueError("Driver accepted the change but final state is uncertain. Refresh the hardware views") from exc


def change(path, verb, attrs):
    if path not in (GROUP, POLICER) or verb != "set":
        raise ValueError("Only trap group binding and policer updates are supported")
    attrs = dict(attrs)
    ref, pin = attrs.pop(".id", None), attrs.pop("pin", None)
    if attrs.pop("apply", None) is not True or not pin:
        raise ValueError("Supply the live row identity as pin and explicitly set apply=yes")
    with provider.locked("switch-devlink"):
        candidates = [(row, chip) for chip in _snapshot().values() for row in chip[path].values()
                      if row[".id"] == ref and row["identity"] == pin]
        if len(candidates) != 1:
            raise ValueError("Device, settings or row changed. Refresh the hardware inventory")
        row, chip = candidates[0]
        if not row["eligible"]:
            raise ValueError("Control, exception and shared policer settings are protected")
        return _mutate(path, row, chip, attrs)
