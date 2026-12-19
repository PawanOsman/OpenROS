# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Local cooling alarms and explicitly refreshed RouterBOARD fan controllers."""
import json
from pathlib import Path
import re
import sys
import syslog
import time

import openros_board_peer as board
import openros_hardware as hardware
import openros_provider as provider
import openros_storage as storage

BASE = "system/health/settings"
# One local policy plus a distinct row per selected remote board.
SINGLE = set()
SCHEMAS = {
    BASE: ("set", "!source !board !serial-number fan-mode fan-switch #fan-min-speed-percent "
           "fan-target-temp fan-full-speed-temp fan-control-interval #fan-on-threshold use-fan use-fan2 "
           "!last-refresh !?editable !peak-temperature !lowest-rpm !status !fan-sensors !fan-rpm !fan2-rpm "
           "!temperature-sensor !fan-alarm !last-change !lowest-speed-percent")
}
HINTS = {
    BASE: "Local monitor mode logs thermal threshold crossings. Select up to two fan sensor IDs from Fan Sensors. "
          "Fan On Threshold is the temperature in Celsius at which selected fans must report rotation. "
          "Use zero to turn off the stall alert. Minimum speed checks require a sensor with a declared maximum RPM. Cooling remains under firmware control. "
          "Remote controls apply only to a refreshed board with allow-fans enabled. Select its row explicitly."
}
DEFAULT = {"fan-mode": "disabled", "fan-target-temp": "65", "fan-full-speed-temp": "80", "fan-control-interval": "30s"}
STATE = Path("/run/openros-fans.json")


def _interval(value):
    match = re.fullmatch(r"([1-9][0-9]{0,3})(s|m)?", value)
    if not match:
        raise ValueError("Use a monitoring interval in seconds or minutes")
    seconds = int(match[1]) * (60 if match[2] == "m" else 1)
    if not 5 <= seconds <= 3600:
        raise ValueError("Use an interval of five seconds through one hour")
    return seconds


def _validate(tables):
    cfg = tables[BASE][0]
    if cfg.keys() - {".id", "fan-on-threshold", "use-fan", "use-fan2","fan-min-speed-percent"} != DEFAULT.keys() or cfg["fan-mode"] not in ("disabled", "monitor"):
        raise ValueError("Local firmware controls fan speeds. Choose monitor or disabled")
    low, high = cfg["fan-target-temp"], cfg["fan-full-speed-temp"]
    if (not all(re.fullmatch(r"[1-9][0-9]{0,2}", v) for v in (low, high))
            or not 10 <= int(low) <= int(high) - 3 or int(high) > 120):
        raise ValueError("Use 10 to 120 degrees Celsius with at least three degrees between alert levels")
    _interval(cfg["fan-control-interval"])
    selected = [cfg[k] for k in ("use-fan", "use-fan2") if cfg.get(k)]
    if len(set(selected)) != len(selected) or any(not re.fullmatch(r"\*[0-9A-F]{1,8}", name) for name in selected):
        raise ValueError("Select distinct hardware fan sensor IDs")
    threshold = cfg.get("fan-on-threshold", 0)
    percent = cfg.get("fan-min-speed-percent",0)
    if not 0<=percent<=100 or percent and not threshold:
        raise ValueError("Minimum fan speed requires a temperature threshold and 1–100 percent")
    if threshold and (not selected or not 10 <= threshold <= int(high)):
        raise ValueError("Choose fan sensors and a stall alarm threshold between 10 and the critical temperature")


DB = provider.Database("fans", SCHEMAS, {BASE: DEFAULT}, {BASE}, _validate)
validate_settings = DB.validate_settings


def _sample(cfg):
    sensors = list(hardware._sensor_rows())
    temps = [r for r in sensors if r["type"] == "C" and -50 <= r["value"] <= 180]
    fans = {r[".id"]:r for r in sensors if r["type"] == "rpm" and r["value"] >= 0}
    hottest = max(temps, key=lambda r:r["value"], default={})
    peak = hottest.get("value")
    selected = [cfg[k] for k in ("use-fan", "use-fan2") if cfg.get(k)]
    readings = [fans[key]["value"] for key in selected or fans if key in fans]
    speeds = [100*fans[key]["value"]/fans[key]["max-rpm"] for key in selected or fans if fans.get(key,{}).get("max-rpm")]
    alert = ""
    if cfg["fan-mode"] == "monitor" and cfg.get("fan-on-threshold") and peak is not None and peak >= cfg["fan-on-threshold"]:
        if len(readings) < len(selected):
            alert = "selected sensor unavailable"
        elif cfg.get("fan-min-speed-percent"):
            if len(speeds)!=len(selected):
                alert = "maximum RPM unavailable"
            elif min(speeds)<cfg["fan-min-speed-percent"]:
                alert = "selected fan under speed"
        if 0 in readings:
            alert = "selected fan stopped"
    status = ("disabled" if cfg["fan-mode"] == "disabled" else "no temperature sensors" if peak is None
              else "critical" if peak >= int(cfg["fan-full-speed-temp"])
              else "fan alarm" if alert else "warning" if peak >= int(cfg["fan-target-temp"]) else "normal")
    labels = [r[".id"] + "=" + r["source"] + "/" + r["name"] for r in fans.values()]
    return {"peak-temperature": "" if peak is None else peak, "lowest-rpm": min(readings, default=""),
            "lowest-speed-percent":round(min(speeds),1) if speeds else "",
            "temperature-sensor": hottest.get("name", ""), "fan-alarm": alert, "fan-sensors": ",".join(labels)[:1024],
            "fan-rpm": fans.get(cfg.get("use-fan"), {}).get("value", ""),
            "fan2-rpm": fans.get(cfg.get("use-fan2"), {}).get("value", ""),
            "status": status, "last-refresh": int(time.time())}


def _start(tables, previous=None):
    if tables[BASE][0]["fan-mode"] == "monitor":
        provider.worker(__file__, DB.name)
    STATE.unlink(missing_ok=True)


def boot():
    with provider.locked(DB.name):
        _start(DB.load())


def read(path):
    with provider.locked(DB.name):
        cfg = DB.load()[BASE][0]
        local = {**cfg, "source": "Linux sensors", "board": "local", "editable": True}
        try:
            data = json.loads(storage._read(STATE))
        except (FileNotFoundError, ValueError):
            data = {}
        if not data or abs(time.time() - data["last-refresh"]) > 2 * _interval(cfg["fan-control-interval"]) + 5:
            data = _sample(cfg)
            if cfg["fan-mode"] == "monitor":
                data["status"] = "worker inactive, current reading " + data["status"]
        local.update(data)
    return [local, *({**row, "source": "RouterOS peer", "status": "refreshed" if row["editable"] else "read only"}
                     for row in board.read(board.FANS))]


def change(path, verb, attrs):
    if path != BASE or verb != "set":
        raise ValueError("Select a cooling policy to edit")
    if attrs.get(".id", "*1") != "*1":
        return board.change(board.FANS, verb, attrs)
    return DB.change(BASE, verb, attrs, apply=_start)


def _worker():
    previous, deadline, changed = None, 0, 0
    while True:
        try:
            with provider.locked(DB.name):
                cfg = DB.load()[BASE][0]
                if cfg["fan-mode"] == "disabled":
                    previous, deadline = None, 0
                elif time.monotonic() >= deadline or not STATE.exists():
                    row = _sample(cfg)
                    level = row["status"]
                    state = level, row["fan-alarm"]
                    if state != previous or not STATE.exists():
                        if level in ("critical","fan alarm") or level=="normal" and previous and previous[0] in ("critical","fan alarm"):
                            from openros_mail import cooling
                            cooling(level)
                        changed = row["last-refresh"]
                        priority = {"normal": syslog.LOG_NOTICE, "critical": syslog.LOG_CRIT}.get(level, syslog.LOG_WARNING)
                        syslog.syslog(priority, "OpenROS cooling monitor " + level +
                                      " peak Celsius " + str(row["peak-temperature"] or "unavailable") + " " + row["fan-alarm"])
                    row["last-change"] = changed
                    storage._write(STATE, json.dumps(row).encode())
                    previous, deadline = state, time.monotonic() + _interval(cfg["fan-control-interval"])
        except (OSError, ValueError, KeyError):
            pass
        time.sleep(2)


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    _worker()
