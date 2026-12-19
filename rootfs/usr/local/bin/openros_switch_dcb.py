# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Per-port IEEE 802.1Qaz ETS and 802.1Qbb PFC via Linux DCB netlink.

Only verified physical switch ports with driver DCB methods are accepted.
Use dcb's JSON interface and read the programmed maps back from the driver.
https://man7.org/linux/man-pages/man8/dcb-ets.8.html
https://man7.org/linux/man-pages/man8/dcb-pfc.8.html
"""
import json
from pathlib import Path
import re
import subprocess

import openros_network as net
import openros_provider as provider
import openros_switching as switching

BASE = "interface/ethernet/switch/qos/dcb"
ETS = ("prio-tc","tc-tsa","tc-bw")
PFC = ("prio-pfc",)
RUN = Path("/run/openros-switch-dcb")
ERRORS = (OSError,ValueError,subprocess.SubprocessError)
SINGLE = set()
SCHEMAS = {
    BASE:(provider.EDIT, "*+interface *+switch-id *+port-id name prio-tc tc-tsa tc-bw prio-pfc ?pause ?disabled comment "
          "!state !driver !ets-cap !pfc-cap !actual-prio-tc !actual-tc-tsa !actual-tc-bw !actual-prio-pfc "
          "!pfc-requests !pfc-indications"),
}
HINTS = {BASE:"Native switch DCB. Supply the physical switch-id and port-id. ETS uses three maps of eight "
              "comma-separated values for priorities, scheduling (strict or ets), and percent shares. "
              "PFC uses eight on/off values. Disable before editing. Pause settings affect the whole link."}
DEFAULTS = {BASE:{"disabled":True}}
ORDER = {"ets":ETS,"pfc":PFC}


def _values(key,raw):
    values = raw.split(",") if isinstance(raw,str) else raw
    if not isinstance(values,list) or len(values)!=8:
        raise ValueError("Supply exactly eight values for "+key)
    result = []
    for item in values:
        if key == "prio-pfc" and type(item) is bool:
            item = "on" if item else "off"
        item = str(item).lower()
        if key in ("prio-tc","tc-bw"):
            item = str(net.number(item,0,7 if key=="prio-tc" else 100))
        elif item not in (("on","off") if key=="prio-pfc" else ("strict","ets")):
            raise ValueError("Unsupported DCB map value for "+key)
        result.append(item)
    return result


def _desired(row):
    result = {}
    for family,keys in ORDER.items():
        if not any(row.get(k) for k in keys):
            continue
        result[family] = {k:_values(k,row.get(k,"")) for k in keys}
    if not result:
        raise ValueError("Select ETS or PFC, or both")
    if "pause" in row:
        if "pfc" not in result:
            raise ValueError("Pause requires a PFC priority map")
        if not row["pause"]:
            result["pfc"]["prio-pfc"] = ["off"] * 8
    if "ets" in result:
        modes = result["ets"]["tc-tsa"]
        shares = [int(x) for x in result["ets"]["tc-bw"]]
        if any((v>0) != (mode=="ets") for v,mode in zip(shares,modes)) or sum(shares) not in (0,100):
            raise ValueError("ETS shares must be positive and total 100. Strict classes require zero")
    return result


def _validate(tables):
    devices,ports = set(),set()
    if len(tables[BASE]) > 128:
        raise ValueError("At most 128 hardware QoS ports")
    for row in tables[BASE]:
        name = net.name(row["interface"])
        identity = (row["switch-id"].lower(),row["port-id"])
        if (not re.fullmatch(r"[0-9a-f]{2,128}",identity[0]) or
                not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,64}",identity[1])):
            raise ValueError("Use the switch ID and port ID of a physical port")
        if identity in ports or name in devices:
            raise ValueError("Only one DCB policy per port")
        devices.add(name)
        ports.add(identity)
        _desired(row)


DB = provider.Database("switch-dcb",SCHEMAS,DEFAULTS,SINGLE,_validate)
validate_settings = DB.validate_settings


def _pin(row):
    dev = row["interface"]
    if (switching._value(dev,"phys_switch_id").lower()!=row["switch-id"].lower() or
            switching._value(dev,"phys_port_name")!=row["port-id"]):
        raise ValueError("Physical switch or port identity mismatch")
    return dev


def _read(dev,family,stats=None):
    data = json.loads(net.command("dcb","-j","-s",family,"show","dev",dev))
    if isinstance(data,list) and len(data)==1:
        data = data[0]
    if not isinstance(data,dict):
        raise ValueError("DCB driver state unavailable")
    data = {k.replace("_","-"):v for k,v in data.items()}
    cap = family+"-cap"
    limit = net.number(data.get(cap),1,8)
    maps = {key:_values(key,data.get(key)) for key in ORDER[family]}
    if stats is not None:
        stats[cap] = limit
        for k,v in maps.items():
            stats["actual-"+k] = ",".join(v)
        for k in ("requests","indications"):
            if isinstance(data.get(k),list) and len(data[k])==8:
                stats["pfc-"+k] = ",".join(str(net.number(v,0,2**64-1)) for v in data[k])
    return maps,limit


def _write(row,family,values):
    dev = _pin(row)
    args = ["dcb",family,"set","dev",dev]
    for name in ORDER[family]:
        args.append(name)
        args.extend(f"{i}:{v}" for i,v in enumerate(_values(name,values[name])))
    net.command(*args)
    if _read(dev,family)[0] != values:
        raise ValueError("Driver readback differs from the requested DCB maps")


def _marker(row):
    return RUN/(row[".id"][1:]+".json")


def _program(row,enabling):
    desired = _desired(row)
    marker = _marker(row)
    dev = _pin(row)
    now = {}
    for family,values in desired.items():
        active,limit = _read(dev,family)
        now[family] = active
        if family=="ets" and (max(map(int,values["prio-tc"]))>=limit or "ets" in values["tc-tsa"][limit:]):
            raise ValueError("Traffic class exceeds driver limit")
        if family=="pfc" and values["prio-pfc"].count("on")>limit:
            raise ValueError("Pause priorities exceed driver capability")
    if marker.exists():
        baseline = json.loads(marker.read_text())
        if (baseline["device"] != [dev,row["switch-id"],row["port-id"]] or
                baseline["desired"] != desired or now != desired):
            raise ValueError("DCB state changed outside OpenROS. Restore the expected maps before editing")
        if enabling:
            return
        goal = baseline["original"]
    elif enabling:
        goal = desired
        RUN.mkdir(mode=0o700,parents=True,exist_ok=True)
        net.atomic(marker,json.dumps({"device":[dev,row["switch-id"],row["port-id"]],
                                     "desired":desired,"original":now}))
    else:
        # A failed boot replay has no earlier settings for this boot to restore.
        return
    undo = []
    try:
        for family in (("ets","pfc") if enabling else ("pfc","ets")):
            if family not in goal or goal[family]==now[family]:
                continue
            if _read(dev,family)[0]!=now[family]:
                raise ValueError("Concurrent DCB change")
            undo.append(family)
            _write(row,family,goal[family])
        if not enabling:
            marker.unlink()
    except Exception as exc:
        failed = False
        for family in reversed(undo):
            try:
                _write(row,family,now[family])
            except ERRORS:
                failed = True
        if failed:
            raise ValueError("DCB rollback incomplete. Inspect the physical port") from exc
        if enabling:
            marker.unlink(missing_ok=True)
        raise


def _apply(tables,old):
    before,after = ({r[".id"]:r for r in t[BASE] if not r["disabled"]} for t in (old,tables))
    for key in before.keys() & after.keys():
        if _desired(before[key])!=_desired(after[key]):
            raise ValueError("Disable this port's policy before changing DCB maps")
    for key in before.keys()-after.keys():
        if _marker(before[key]).exists():
            _program(before[key],False)
    for key in after.keys()-before.keys():
        _program(after[key],True)


def read(path):
    result = DB.read(path)
    for row in result:
        row["state"] = "disabled" if row["disabled"] else "not applied"
        try:
            dev = _pin(row)
        except ERRORS:
            row["state"] = "port unavailable"
            continue
        # Some switch ports expose the driver on a parent device only.
        try:
            row["driver"] = (switching.SYS/dev/"device"/"driver").resolve(strict=True).name
        except OSError:
            row["driver"] = "unknown"
        actual = {}
        for family in ORDER:
            try:
                actual[family] = _read(dev,family,row)[0]
            except ERRORS:
                continue
        if not row["disabled"]:
            if not all(k in actual for k in _desired(row)):
                row["state"] = "driver unavailable"
            elif _marker(row).exists():
                row["state"] = "applied" if all(actual[k]==v for k,v in _desired(row).items()) else "changed"
    return result


def change(path,verb,attrs):
    with provider.locked("network"):
        return DB.change(path,verb,attrs,apply=_apply)


def check_detach(devices):
    if DB.path.exists() and any(r["interface"] in devices for r in DB.load()[BASE]):
        raise ValueError("Remove dependent switch DCB profiles first")


def boot():
    with provider.locked("network"):
        failed = False
        for row in DB.load()[BASE]:
            if not row["disabled"]:
                try:
                    _program(row,True)
                except ERRORS:
                    failed = True
        if failed:
            raise ValueError("Some switch ports could not restore their DCB policy")
