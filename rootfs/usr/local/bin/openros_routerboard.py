# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""RouterBOARD hardware and staged RouterBOOT preferences.

Uses only the Linux MikroTik driver sysfs interface documented by OpenWrt's
drivers/platform/mikrotik/{rb_hardconfig,rb_softconfig}.c. A generic x86
machine retains its DMI identity. Never read or write raw flash partitions.
"""
import json
import os
from pathlib import Path

import openros_provider as provider
from openros_network import atomic

BASE = "system/routerboard"
SETTINGS = BASE + "/settings"
ROOT = Path("/sys/firmware/mikrotik")
HARD, SOFT = ROOT / "hard_config", ROOT / "soft_config"
STAGE = Path("/run/openros-routerboot-stage.json")
SINGLE = {BASE, SETTINGS}
SCHEMAS = {
    BASE: ("", "!?routerboard !model !vendor !bios-version !architecture !serial-number !revision "
           "!firmware-type !current-firmware !factory-firmware !board-identifier !mac-address !driver"),
    SETTINGS: ("set commit discard", "?silent-boot baud-rate boot-delay enter-setup-on cpu-mode boot-protocol "
               "!boot-device !driver-state !available-settings !pending !?configured !?writable"),
}
HINTS = {
    BASE: "Local board identity from the Linux RouterBOOT driver or DMI. No firmware images are installed.",
    SETTINGS: "On a supported RouterBOARD, Set stages preferences in RAM. Commit writes the displayed changes "
              "to RouterBOOT through its driver. Discard cancels the pending edit. Never remove power during commit. "
              "Unavailable on generic x86, CHR and kernels without writable RouterBOOT sysfs.",
}
BAUD = tuple(str(n) for n in (1200,2400,4800,9600,19200,38400,57600,115200))
OPTIONS = {
    "baud-rate": ("uart_speed",{n:n for n in BAUD}),
    "enter-setup-on": ("boot_key",{"any-key":"any","delete-key":"del"}),
    "cpu-mode": ("cpu_mode",{"power-save":"powersave","regular":"regular"}),
    "boot-protocol": ("boot_proto",{"bootp":"bootp","dhcp":"dhcp"}),
    "silent-boot": ("silent_boot",{False:"off",True:"on"}),
    "boot-delay": ("boot_delay",{str(n)+"s":str(n) for n in range(1,31)}),
}


def _read(path):
    try:
        return path.read_text(errors="replace").strip()[:1024]
    except OSError:
        return ""


def _info():
    dmi = Path("/sys/class/dmi/id")
    model = _read(HARD/"product_name") or _read(HARD/"board_product_code") or _read(HARD/"board_identifier")
    if not model:
        return {".id":"*1","routerboard":False,"driver":"DMI","model":_read(dmi/"product_name"),
                "vendor":_read(dmi/"sys_vendor"),"bios-version":_read(dmi/"bios_version"),
                "architecture":os.uname().machine}
    return {".id":"*1","routerboard":True,"driver":"mikrotik","vendor":"MikroTik","model":model,
            "serial-number":_read(HARD/"board_serial"),"revision":_read(HARD/"board_revision"),
            "board-identifier":_read(HARD/"board_identifier"),"architecture":os.uname().machine,
            "mac-address":_read(HARD/"mac_base"),"current-firmware":_read(SOFT/"bios_version"),
            "factory-firmware":_read(HARD/"booter_version"),"firmware-type":"RouterBOOT"}


def _option(name):
    text = _read(SOFT/name)
    values = text.split()
    active = [v[1:-1] for v in values if v.startswith("[") and v.endswith("]")]
    return active[0] if len(active) == 1 else "", {v.strip("[]") for v in values}


def _writable(name):
    try:
        return bool((SOFT/name).stat().st_mode & 0o200)
    except OSError:
        return False


def _snapshot():
    active, choices = {}, {}
    for key,(name,mapping) in OPTIONS.items():
        current, supported = _option(name)
        for value,raw in mapping.items():
            if current == raw:
                active[key] = value
        if key in active and _writable(name):
            choices[key] = [v for v,raw in mapping.items() if raw in supported]
    return active, choices


def _stage():
    return json.loads(STAGE.read_text()) if STAGE.is_file() else {}


def _identity(info):
    return [info.get(k,"") for k in ("serial-number","model","board-identifier","mac-address")]


def read(path):
    with provider.locked("routerboot"):
        info = _info()
        if path == BASE:
            return [info]
        stage = _stage()
        active, choices = _snapshot()
        state = _read(SOFT/"commit") or "unavailable"
        writable = info["routerboard"] and _writable("commit") and bool(choices) and state == "clean"
        pending = stage.get("changes",{})
        return [{".id":"*1", **active, "boot-device":_option("boot_device")[0],
                 "available-settings":", ".join(choices),"driver-state":state,"writable":writable,
                 "pending":", ".join(f"{k}={v}" for k,v in pending.items()),"configured":bool(pending)}]


def _write(name,value):
    with (SOFT/name).open("w",encoding="ascii") as f:
        f.write(value + "\n")


def change(path,verb,attrs):
    attrs = dict(attrs)
    if path != SETTINGS or attrs.pop(".id","*1") != "*1":
        raise ValueError("Select local RouterBOOT settings")
    with provider.locked("routerboot"):
        if verb == "discard" and not attrs:
            STAGE.unlink(missing_ok=True)
            return {"discarded":True}
        info = _info()
        if not info["routerboard"] or not _writable("commit") or _read(SOFT/"commit") != "clean":
            raise ValueError("Requires an idle, writable MikroTik RouterBOOT driver")
        stage = _stage()
        active, choices = _snapshot()
        if stage and (stage["board"] != _identity(info) or active != stage["before"]):
            raise ValueError("Board or settings changed. Discard the previous edit")
        changes = stage.get("changes",{})
        if verb == "set" and attrs:
            changes.update(attrs)
            changes = {k:v for k,v in changes.items() if v != active.get(k)}
        elif verb != "commit" or attrs or not changes:
            raise ValueError("Stage a setting before committing")
        if any(k not in choices or v not in choices[k] for k,v in changes.items()):
            raise ValueError("Select a supported value and use time units for boot-delay")
        if verb == "set":
            if changes:
                atomic(STAGE,json.dumps({"board":_identity(info),"changes":changes,"before":active}))
            else:
                STAGE.unlink(missing_ok=True)
            return {"staged":list(changes)}
        # The driver owns the complete buffer. Never commit unrelated edits.
        try:
            for key,value in changes.items():
                field,mapping = OPTIONS[key]
                _write(field,mapping[value])
            if _snapshot()[0] != {**active,**changes} or _read(SOFT/"commit") != "dirty":
                raise ValueError("RouterBOOT did not accept the staged values")
        except (OSError,ValueError):
            if _read(SOFT/"commit") == "dirty":
                _write("commit","0")
            raise
        try:
            _write("commit","1")
        except OSError:
            raise ValueError("RouterBOOT write failed. Inspect the driver before retrying") from None
        if _read(SOFT/"commit") != "clean" or _snapshot()[0] != {**active,**changes}:
            raise ValueError("RouterBOOT write could not be confirmed")
        STAGE.unlink()
        return {"committed":list(changes)}
