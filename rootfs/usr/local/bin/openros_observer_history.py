# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bounded UTC time buckets for the authenticated graph pages."""
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import zlib

import openros_storage as storage

PERIODS = {"daily": (86400, 300), "weekly": (7*86400, 1800),
           "monthly": (31*86400, 7200), "yearly": (366*86400, 86400)}
COLUMNS = {"interface": ("rx-rate", "tx-rate", "rx-packet-rate", "tx-packet-rate"),
           "queue": ("rate", "packet-rate", "drop-rate", "backlog", "ingress-rate", "ingress-packet-rate", "ingress-drop-rate"),
           "resource": ("cpu-load", "memory-used", "disk-used", "free-memory", "free-hdd-space", "temperature")}
PREFIX = ".openros-rollups-"
MAX = 1 << 20


def _file(key, disk):
    if not re.fullmatch("[a-f0-9]{64}", key):
        raise ValueError("Invalid graph ID")
    return (storage.RW if disk else Path("/run")) / (PREFIX + key + ".z")


def _decode(key, disk):
    try:
        raw = storage._read(_file(key, disk), MAX)
        stream = zlib.decompressobj()
        data = stream.decompress(raw, MAX + 1)
        if not stream.eof or stream.unused_data or len(data) > MAX:
            return {}
        saved = json.loads(data)
        if isinstance(saved, dict) and saved.get("version") == 1 and isinstance(saved.get("samples"), dict):
            return saved["samples"]
    except (ValueError, OSError, zlib.error, RecursionError):
        pass
    return {}


def _valid(bucket, step, columns):
    if not (isinstance(bucket, list) and len(bucket) == len(columns)+1 and type(bucket[0]) is int
            and 0 <= bucket[0] <= 0xffffffff and bucket[0] % step == 0):
        return False
    for metrics in bucket[1:]:
        if metrics is None:
            continue
        if (not isinstance(metrics, list) or len(metrics) != 4 or type(metrics[0]) is not int
                or not 1 <= metrics[0] <= step or not all(type(n) in (float, int) and -10**12 <= n <= 10**30
                                                           and math.isfinite(n) for n in metrics[1:])
                or metrics[2] > metrics[3]):
            return False
    return True


def load(key, kind, disk=False):
    values = _decode(key, disk)
    result = {}
    for name, (width, step) in PERIODS.items():
        rows = values.get(name, [])
        result[name] = []
        if not isinstance(rows, list):
            continue
        for point in rows[-(width//step+1):]:
            if kind == "queue" and isinstance(point, list) and len(point) == 5:
                point = point + [None, None, None]
            if _valid(point, step, COLUMNS[kind]) and (not result[name] or point[0] > result[name][-1][0]):
                result[name].append(point)
    return result


def record(series, kind, point):
    when = int(datetime.fromisoformat(point["time"]).timestamp())
    columns = COLUMNS[kind]
    for period, (duration, step) in PERIODS.items():
        rows = series.setdefault(period, [])
        stamp = when - when % step
        while rows and rows[-1][0] > stamp:
            rows.pop()
        while rows and rows[0][0] < stamp - duration:
            rows.pop(0)
        if not rows or rows[-1][0] < stamp:
            rows.append([stamp] + [None] * len(columns))
        bucket = rows[-1]
        for i, field in enumerate(columns, 1):
            value = point.get(field)
            if value is None:
                continue
            if bucket[i] is None:
                bucket[i] = [1, value, value, value]
            else:
                n, total, low, high = bucket[i]
                if n < step:
                    bucket[i] = [n+1, total+value, min(low, value), max(high, value)]


def write(key, series, disk=False):
    raw = json.dumps({"version": 1, "samples": series}, separators=(",", ":"), allow_nan=False).encode()
    if len(raw) > MAX:
        raise ValueError("Graph series exceeds its storage limit")
    storage._write(_file(key, disk), zlib.compress(raw, 1))


def retire(keep, disk=False):
    root = storage.RW if disk else Path("/run")
    for path in root.glob(PREFIX + "*.z"):
        key = path.name[len(PREFIX):-2]
        if key not in keep and re.fullmatch("[0-9a-f]{64}", key):
            path.unlink(missing_ok=True)


def read(key, kind, period, now):
    duration, step = PERIODS[period]
    result = []
    for bucket in load(key, kind)[period]:
        if bucket[0] + step <= now - duration or bucket[0] > now:
            continue
        result.append({"time": datetime.fromtimestamp(bucket[0], timezone.utc).isoformat(timespec="seconds")})
        for field, values in zip(COLUMNS[kind], bucket[1:]):
            if values is None:
                continue
            n, total, low, high = values
            result[-1][field] = round(total / n, 3)
            result[-1][field + "-low"] = low
            result[-1][field + "-high"] = high
            result[-1][field + "-samples"] = n
    return result
