# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Runtime-only Spectrum shared buffer thresholds on physical ports.

https://man7.org/linux/man-pages/man8/devlink-sb.8.html
https://github.com/torvalds/linux/blob/v6.12/drivers/net/ethernet/mellanox/mlxsw/spectrum_buffers.c
"""
import json
import re

import openros_provider as provider
import openros_switch_devlink as dl

POOL, PORT, CLASS = (dl.BASE + key for key in ("pool", "port-pool", "tc-bind"))
LIMITS = "!sb !pool !direction !mode !size !cell-size "
LINK = "!interface !port !ifindex !physical-port "
SCHEMAS = {
    POOL: ("", dl.DEVICE + LIMITS),
    PORT: ("set", LINK + LIMITS + "#threshold " + dl.DEVICE + dl.WRITE),
    CLASS: ("set", LINK + "!tc " + LIMITS + "#threshold " + dl.DEVICE + dl.WRITE),
}
HINTS = {
    POOL: "Shared buffer pools and cell sizes, in bytes, reported by the local Spectrum driver.",
    PORT: "Change a physical port's shared pool threshold, for this boot only.",
    CLASS: "Change a physical traffic class threshold while preserving direction and pool, for this boot only.",
}
for _path in (PORT, CLASS):
    HINTS[_path] += (" Use 3–16 for dynamic mode or a whole number of cells in bytes for static mode. "
                     "Record the original value, copy identity to pin and set apply=yes. Traffic may drop.")


def _dump(*args):
    key = "_".join(args[1:] if args[0] == "sb" else args)
    data = json.loads(dl._run("-j", "-n", *args, "show"))
    if not isinstance(data, dict) or not isinstance(data.get(key), dict):
        raise ValueError("Incomplete devlink shared buffer inventory")
    return data[key]


def _entries(items):
    if not isinstance(items, list) or len(items) > 4096 or any(not isinstance(x, dict) for x in items):
        raise ValueError("Unexpected devlink shared buffer records")
    return items


def _pools(devices):
    result = {}
    for device, entries in _dump("sb", "pool").items():
        if device not in devices:
            continue
        for item in _entries(entries):
            sb = dl._int(item.get("sb"))
            pool = dl._int(item.get("pool"), 0, 65535)
            key = (device, sb, pool)
            if (key in result or item.get("type") not in ("ingress", "egress")
                    or item.get("thtype") not in ("static", "dynamic")):
                raise ValueError("Ambiguous buffer pool")
            result[key] = {**devices[device], "sb": sb, "pool": pool, "mode": item["thtype"],
                           "direction": item["type"], "size": dl._int(item.get("size")),
                           "cell-size": dl._int(item.get("cell_size", 0)),
                           ".id": "*S" + dl._hash(devices[device], key)[:12].upper()}
    return result


def _port(chip, handle, item):
    if (not isinstance(item, dict) or item.get("flavour") != "physical" or item.get("type") != "eth"
            or not re.fullmatch(r"[1-9][0-9]{0,9}", handle.rsplit("/", 1)[1])):
        return None
    name = item.get("netdev")
    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", name):
        return None
    # Read from this exact PCI function, never follow a name from a different chip.
    root = dl.PCI / chip["device"].split("/")[1] / "net" / name
    try:
        index = (root / "ifindex").read_text().strip()
        physical = (root / "phys_port_name").read_text().strip()
        if ((root / "phys_switch_id").read_text().strip().lower() != chip["switch-id"]
                or not index.isdecimal() or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", physical)):
            return None
        return {"interface": name, "ifindex": int(index), "physical-port": physical, "port": handle}
    except OSError:
        return None


def _allowed(row, value):
    if type(value) is not int or not row["size"] or row.get("tc", 0) > 7:
        return False
    if row["mode"] == "dynamic":
        return 3 <= value <= 16
    return bool(0 < value <= row["size"] and row["cell-size"] and value % row["cell-size"] == 0)


def _snapshot(path):
    devices = dl._devices()
    if not devices:
        return []
    pools = _pools(devices)
    if path == POOL:
        return list(pools.values())
    ports = _dump("port")
    settings = _dump("sb", "tc", "bind") if path == CLASS else _dump("sb", "port", "pool")
    result = {}
    for handle, entries in settings.items():
        device = handle.rpartition("/")[0]
        if device not in devices:
            continue
        link = _port(devices[device], handle, ports.get(handle))
        if not link:
            continue
        for item in _entries(entries):
            pool = pools.get((device, dl._int(item.get("sb")), dl._int(item.get("pool"))))
            if not pool or (path == CLASS and pool["direction"] != item.get("type")):
                raise ValueError("Inconsistent port and pool inventory")
            row = {**pool, **link}
            if path == CLASS:
                row["tc"] = dl._int(item.get("tc"), 0, 65535)
            # Pool and policy are part of the write token, never the mutable selector.
            key = row["tc"] if path == CLASS else row["pool"]
            selector = (path, devices[device], link, row["sb"], row["direction"], key)
            ref = "*S" + dl._hash(selector)[:12].upper()
            if ref in result:
                raise ValueError("Duplicate buffer settings for one port")
            row[".id"] = ref
            row["threshold"] = dl._int(item.get("threshold"))
            row["eligible"] = _allowed(row, row["threshold"])
            row["identity"] = dl._hash(row)
            result[ref] = row
    return list(result.values())


def read(path):
    if path not in SCHEMAS:
        raise ValueError("Unknown shared buffer view")
    with provider.locked("switch-devlink"):
        return _snapshot(path)


def change(path, verb, attrs):
    if (verb != "set" or path not in (PORT, CLASS)
            or set(attrs) != {".id", "threshold", "pin", "apply"} or attrs["apply"] is not True):
        raise ValueError("Set threshold with the current identity as pin and apply=yes")
    with provider.locked("switch-devlink"):
        def current():
            for entry in _snapshot(path):
                if entry[".id"] == attrs[".id"]:
                    return entry
            raise ValueError("Port or pool disappeared. Refresh the buffer inventory")

        row = current()
        if row["identity"] != attrs["pin"]:
            raise ValueError("Port identity, threshold or pool changed. Refresh before applying")
        value = attrs["threshold"]
        if not row["eligible"] or not _allowed(row, value):
            raise ValueError("Choose an eligible row and a valid dynamic index or cell-aligned byte limit")
        if value == row["threshold"]:
            return row
        args = ["sb", "tc", "bind"] if path == CLASS else ["sb", "port", "pool"]
        args.extend(("set", row["port"], "sb", row["sb"]))
        if path == CLASS:
            args.extend(("tc", row["tc"], "type", row["direction"]))
        args.extend(("pool", row["pool"], "th", value))
        if current() != row:
            raise ValueError("Hardware settings changed during selection")
        try:
            dl._run(*args)
            after = current()
            expected = {**row, "threshold": value}
            if any(after[k] != v for k, v in expected.items() if k != "identity"):
                raise ValueError
            return after
        except (ValueError, OSError, KeyError) as exc:
            raise ValueError("Cannot confirm hardware update. Refresh before making another change") from exc
