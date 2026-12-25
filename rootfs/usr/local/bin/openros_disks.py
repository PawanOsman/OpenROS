# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Local storage: telemetry here, volumes and formatting in openros_system_disks.

SMART reads require an explicit refresh or an opt-in polling configuration.
The accounting reset and health snapshots live only under /run.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import syslog
import threading
import time

import openros_extras as linux
import openros_files as files
import openros_provider as provider
import openros_system_disks as volumes
from openros_network import atomic, number

DISK, SETTINGS, SMART = "disk", "disk/settings", "disk/smart-info"
PART, RAID, MEMBER = "disk/partition", "disk/raid", "disk/raid/member"
NVME, DISCOVER = "disk/nvme", "disk/nvme-discover"
BTRFS, DEVICES, SUBVOL = "disk/btrfs", "disk/btrfs/device", "disk/btrfs/subvolume"
BLOCK, BTR, RUN = Path("/sys/class/block"), Path("/sys/fs/btrfs"), Path("/run/openros-disks")
SINGLE = {SETTINGS}
COUNTERS = ("read-ops", "read-merges", "read-bytes", "read-time", "write-ops", "write-merges",
            "write-bytes", "write-time", "in-flight-ops", "active-time", "wait-time", "discard-ops",
            "discard-merges", "discard-bytes", "discard-time", "flush-ops", "flush-time")
ERRORS = {"write_errs": "write-errors", "read_errs": "read-errors", "flush_errs": "flush-errors",
          "corruption_errs": "corruption-errors", "generation_errs": "generation-errors"}
HEALTH = ("!health !last-seen !temperature !power-cycles !power-on-time !critical-warning !available-spare "
          "!available-spare-threshold !percentage-used !unsafe-shutdown !unrecovered-integrity-errors "
          "!host-read-commands !host-write-commands !host-read-bytes !host-write-bytes !warning-temperature-time "
          "!critical-temperature-time !reallocated-sectors !pending-sectors !uncorrectable-sectors !alarm")
IO = " ".join("!" + key for key in COUNTERS) + " !io-ops !read-rate !write-rate !read-ops-per-second !write-ops-per-second"
SCHEMAS = {
    DISK: ("add set remove enable disable reset-counters " + volumes.ACTIONS,
           "!name " + volumes.EDITABLE + " !default-slot !state !model !serial !fw-version !size !free !use !label !uuid !fs "
           "!mount-point !read-only !removable !sector-size !partitions !partition-number !rotational !physical-sector-size "
           "!io-errors !monitored !block-device !partition !mounted !empty !swap-enabled !guid-partition-table !raid-member "
           "!raid-uuid !raid-member-state !encrypted "
           + HEALTH + " " + IO),
    SETTINGS: ("set", "default-mount-point-template ?enabled devices #interval #temperature-threshold #wear-threshold !status !last-poll"),
    SMART: ("refresh", "!slot !type !model !fw-version !status !monitored !smart-enabled !attributes !~output " + HEALTH),
    PART: ("", "!name !slot !parent !partition-number !partition-offset !partition-size !read-only !mount-point !fs"),
    RAID: ("", linux.SCHEMAS[RAID][1] + " !metadata-version !layout !sync-speed !mismatch-count !component-size "
           "!reshape-position !consistency-policy !bitmap-location !health"),
    MEMBER: ("", "!name !raid-master !raid-role !state !raid-member-failed !errors !offset !size !recovery-start"),
    NVME: ("", linux.SCHEMAS[NVME][1] + " " + HEALTH),
    DISCOVER: ("", "!controller !transport !state !model !firmware !namespaces !queue-count"),
    BTRFS: ("", linux.SCHEMAS[BTRFS][1] + " !data-total !metadata-used !metadata-total !system-used !system-total "
            "!generation !nodesize !sectorsize !write-errors !read-errors !flush-errors !corruption-errors !generation-errors"),
    DEVICES: ("", "!fs !device-id !name !missing !in-filesystem-metadata !write-errors !read-errors "
              "!flush-errors !corruption-errors !generation-errors"),
    SUBVOL: ("", linux.SCHEMAS[SUBVOL][1] + " !path !fullname !top-level"),
}
HINTS = {
    DISK: "Disks, partitions and volumes. Add a tmpfs, RAM disk, file, NFS, SMB or SSH share, an iSCSI or NVMe disk of a server, "
          "a RAID array, an encrypted disk or a partition. A volume is mounted in the "
          "files directory without devices, set-user-id files or programs. A disk stays untouched until it is set up here. "
          "Everybody who reaches the port of an export can read and write that disk. "
          "Rates use bytes per second and times use milliseconds.",
    SETTINGS: "Choose up to eight comma-separated local drive slots or MD arrays. Monitoring starts disabled. "
              "Interval is 60–86400 seconds. Warnings on health transitions go to the system log.",
    SMART: "Refresh a selected local drive to request health, identity and attributes. Listing reads cached data. "
           "ATA standby is respected where supported. No self-test, power changes or SMART enable command.",
    PART: "Existing partitions from sysfs, with byte offsets and sizes. No partition or mount changes.",
    RAID: "Linux MD software RAID. Sync speed is in KiB/s. Mismatch count is from the last consistency check.",
    MEMBER: "Linux MD membership and per-device state. Offsets and sizes are in bytes.",
    NVME: "Local NVMe namespaces with cached health. Refresh a namespace under Smart Info.",
    DISCOVER: "Controllers already connected to the local kernel, including fabrics transports. No network discovery.",
    BTRFS: "Mounted Btrfs filesystems. Allocation in bytes and cumulative errors from kernel device statistics.",
    DEVICES: "Btrfs device membership and accumulated error counters. Blank counters are unavailable.",
    SUBVOL: "Currently mounted Btrfs subvolumes, including the root path and subvolume number.",
}
DEFAULTS = {DISK: volumes.DEFAULTS,
            SETTINGS: {"default-mount-point-template": "[slot]", "enabled": False, "devices": "", "interval": 600, "temperature-threshold": 65,
                       "wear-threshold": 95}}
SLOT = re.compile(r"(?:sd[a-z]{1,4}|nvme[0-9]{1,5}n[0-9]{1,6}|md[0-9]{1,6})")
_text, _num = linux._text, linux._integer_attr


def _selected(row):
    return row["devices"].split(",") if row["devices"] else []


def _validate(tables):
    volumes.check(tables[DISK])
    row = tables[SETTINGS][0]
    volumes._place(row["default-mount-point-template"], {})
    number(row["interval"], 60, 86400)
    number(row["temperature-threshold"], 20, 110)
    number(row["wear-threshold"], 1, 100)
    selected = _selected(row)
    if (len(selected) > 8 or len(set(selected)) != len(selected) or row["enabled"] and not selected
            or not all(SLOT.fullmatch(s) for s in selected)):
        raise ValueError("Choose one to eight unique sd, local nvme namespace or md slots")


class Database(provider.Database):
    def validate_settings(self, data):
        # Settings that were saved before the menu had volumes lack that table and the mount point.
        if isinstance(data, dict) and isinstance(data.get("tables"), dict) and data["tables"].keys() == {SETTINGS}:
            data["tables"][DISK] = []
            for row in data["tables"][SETTINGS] if isinstance(data["tables"][SETTINGS], list) else ():
                if isinstance(row, dict):
                    row.setdefault("default-mount-point-template", DEFAULTS[SETTINGS]["default-mount-point-template"])
        super().validate_settings(data)


SECRET_FIELDS = {DISK: volumes.PRIVATE}
DB = Database("disks", {**SCHEMAS, DISK: volumes.STORED}, DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def _cached(name):
    try:
        return json.loads((RUN / name).read_text())
    except FileNotFoundError:
        return {}


def _store(name, data):
    atomic(RUN / name, json.dumps(data, separators=(",", ":")))


def _identity(dev):
    # diskseq changes when a kernel slot is reused after a hot-unplug.
    parts = [str(dev.resolve()), _text(dev / "dev"), _text(dev / "diskseq"), _text(dev / "size")]
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


def _block_stats(dev):
    values = _text(dev / "stat").split()
    result = {}
    for key, value in zip(COUNTERS, values):
        if re.fullmatch("[0-9]{1,24}", value):
            result[key] = int(value) * (512 if key.endswith("-bytes") else 1)
    return result


def _statistics(rows):
    with provider.locked("disk-statistics"):
        previous, baseline, samples = _cached("stats"), _cached("baseline"), {}
        now = time.monotonic()
        for row in rows:
            if not row["_device"]:
                continue
            dev = BLOCK / row["_device"]
            key = _identity(dev)
            raw = _block_stats(dev)
            samples[key] = {"time": now, "values": raw}
            old = previous.get(key, {})
            for field, value in raw.items():
                start = baseline.get(key, {}).get(field, 0)
                row[field] = value if field == "in-flight-ops" or value < start else value - start
            row["io-ops"] = sum(row.get(key, 0) for key in ("read-ops", "write-ops", "discard-ops", "flush-ops"))
            if old and now - old["time"] < 0.5:
                samples[key] = old
            elif old and now - old["time"] < 300:
                for field, output in (("read-bytes", "read-rate"), ("write-bytes", "write-rate"),
                                      ("read-ops", "read-ops-per-second"), ("write-ops", "write-ops-per-second")):
                    if field in raw and field in old["values"]:
                        delta = raw[field] - old["values"][field]
                        if delta >= 0:
                            row[output] = round(delta / (now - old["time"]), 2)
        _store("stats", samples)


def _mounts():
    result = {}
    for row in linux._mounts():
        result.setdefault(row["device"], []).append(row)
    return result


def _mount_info(mounts, name):
    return {"mount-point": ",".join(r["mountpoint"] for r in mounts.get(name, []))[:1024],
            "fs": ",".join(sorted({r["filesystem"] for r in mounts.get(name, [])}))}


def _partitions():
    mounts = _mounts()
    rows = []
    for part in sorted(BLOCK.glob("*")):
        index = _num(part / "partition")
        if index == "":
            continue
        rows.append(linux._row(PART, part.name, name=part.name, slot=part.name, parent=part.resolve().parent.name,
                               **{"partition-number": index, "partition-offset": _num(part / "start", 512),
                                  "partition-size": _num(part / "size", 512), "read-only": _text(part / "ro") == "1"},
                               **_mount_info(mounts, part.name)))
    return rows


def _raid():
    rows = linux._raid()
    for row in rows:
        md = BLOCK / row["name"] / "md"
        for key, attr in (("metadata-version", "metadata_version"), ("layout", "layout"),
                          ("reshape-position", "reshape_position"), ("consistency-policy", "consistency_policy"),
                          ("bitmap-location", "bitmap/location")):
            row[key] = linux._clean(_text(md / attr))
        row["component-size"] = _num(md / "component_size", 512)
        row["sync-speed"] = _num(md / "sync_speed")
        row["mismatch-count"] = _num(md / "mismatch_cnt")
        row["health"] = ("inactive" if row["state"] in ("inactive", "clear", "suspended") else
                         "degraded" if row["degraded"] else "mismatches" if row["mismatch-count"] else
                         "active" if row["state"] else "unknown")
    return rows


def _members():
    rows = []
    for array in sorted(BLOCK.glob("md*")):
        for entry in sorted((array / "md").glob("dev-*")):
            name = entry.name[4:]
            state = linux._clean(_text(entry / "state"))
            rows.append(linux._row(MEMBER, (array.name, name), name=name, state=state, size=_num(entry / "size", 1024),
                                   errors=_num(entry / "errors"), offset=_num(entry / "offset", 512),
                                   **{"raid-role": _text(entry / "slot"), "raid-master": array.name,
                                      "raid-member-failed": "faulty" in state.split(","),
                                      "recovery-start": _text(entry / "recovery_start")}))
    return rows


def _btrfs(path):
    rows, devices = linux._btrfs(), []
    for row in rows:
        fs = BTR / row["uuid"]
        for key in ("generation", "nodesize", "sectorsize"):
            row[key] = _num(fs / key)
        for group in ("data", "metadata", "system"):
            for attr, suffix in (("bytes_used", "used"), ("total_bytes", "total")):
                value = _num(fs / "allocation" / group / attr)
                row["spaces" if group == "data" and suffix == "used" else group + "-" + suffix] = value
        for device in sorted((fs / "devinfo").glob("*")):
            if not device.name.isdecimal():
                continue
            link = device / "device"
            data = {"device-id": int(device.name), "missing": _text(device / "missing") == "1",
                    "in-filesystem-metadata": _text(device / "in_fs_metadata") == "1"}
            for key, val in re.findall(r"(?m)^([a-z_]+)\s+([0-9]{1,24})$", _text(device / "error_stats")):
                if key in ERRORS:
                    field = ERRORS[key]
                    data[field] = int(val)
                    row[field] = row.get(field, 0) + int(val)
            devices.append(linux._row(DEVICES, (fs.name, device.name), fs=fs.name,
                                      name=link.resolve().name if link.exists() else "", **data))
    return devices if path == DEVICES else rows


def _controllers():
    rows = []
    for dev in sorted(Path("/sys/class/nvme").glob("nvme*")):
        if not re.fullmatch(r"nvme[0-9]+", dev.name):
            continue
        fields = {key: linux._clean(_text(dev / attr)) for key, attr in
                  (("transport", "transport"), ("state", "state"), ("model", "model"), ("firmware", "firmware_rev"))}
        rows.append(linux._row(DISCOVER, dev.name, controller=dev.name,
                               namespaces=",".join(sorted(d.name for d in dev.glob("nvme*")
                                                          if re.fullmatch(r"nvme\d+(?:c\d+)?n\d+", d.name))),
                               **{"queue-count": _num(dev / "queue_count")}, **fields))
    return rows


def _local(slot):
    if not SLOT.fullmatch(slot):
        return False
    dev = BLOCK / slot
    if not dev.is_dir() or (dev / "partition").exists():
        return False
    if slot.startswith("md"):
        return (dev / "md").is_dir()
    if slot.startswith("nvme"):
        controller = slot.rsplit("n", 1)[0]
        if _text(Path("/sys/class/nvme") / controller / "transport") != "pcie":
            return False
    else:
        # Exclude optical, remotely attached SCSI and fabric-backed disks.
        path = str(dev.resolve())
        if (_text(dev / "device/type") != "0" or re.search(r"/(?:session|rport-|end_device-|iscsi|vmbus)", path)
                or not re.search(r"/(?:ata\d+|usb\d+|virtio\d+|host\d+)/", path)):
            return False
    try:
        node = (Path("/dev") / slot).lstat()
    except OSError:
        return False
    return (stat.S_ISBLK(node.st_mode)
            and _text(dev / "dev") == f"{os.major(node.st_rdev)}:{os.minor(node.st_rdev)}")


def _smart(slot):
    # Only named whole local devices are eligible. Never pass raw caller
    # arguments, SMART control flags, ATA passthrough strings or test modes.
    args = ["/usr/sbin/smartctl", "-j", "-i", "-H", "-A"]
    if slot.startswith("nvme"):
        args.extend(["-d", "nvme"])
    else:
        args.extend(["-n", "standby,3"])
    result = subprocess.run([*args, "/dev/" + slot], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=6, env={"LANG": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    if len(result.stdout) > 1 << 20:
        raise ValueError("Excessive SMART response")
    data = json.loads(result.stdout)
    if result.returncode == 3 and data.get("power_mode"):
        return {"status": "sleeping", "health": "unknown"}
    if result.returncode < 0 or result.returncode & 3:
        return {"status": "unavailable", "health": "unknown"}
    passed = data.get("smart_status", {}).get("passed")
    row = {"status": "partial" if result.returncode & 4 else "sampled",
           "health": "failed" if passed is False or result.returncode & 8 else "passed" if passed is True else "unknown"}
    if type(data.get("smart_support", {}).get("enabled")) is bool:
        row["smart-enabled"] = data["smart_support"]["enabled"]
    for source, target in (("firmware_version", "fw-version"), ("model_name", "model")):
        if isinstance(data.get(source), str):
            row[target] = linux._clean(data[source])[:128]
    temp, hours = data.get("temperature", {}).get("current"), data.get("power_on_time", {}).get("hours")
    if type(temp) is int and -80 <= temp <= 200:
        row["temperature"] = temp
    if type(hours) is int and hours >= 0:
        row["power-on-time"] = str(hours) + "h"
    if type(data.get("power_cycle_count")) is int:
        row["power-cycles"] = data["power_cycle_count"]
    nvme = data.get("nvme_smart_health_information_log", {})
    for source, target in (("critical_warning", "critical-warning"), ("available_spare", "available-spare"),
                           ("available_spare_threshold", "available-spare-threshold"), ("percentage_used", "percentage-used"),
                           ("unsafe_shutdowns", "unsafe-shutdown"), ("media_errors", "unrecovered-integrity-errors"),
                           ("host_reads", "host-read-commands"), ("host_writes", "host-write-commands"),
                           ("data_units_read", "host-read-bytes"), ("data_units_written", "host-write-bytes"),
                           ("warning_temp_time", "warning-temperature-time"), ("critical_comp_time", "critical-temperature-time")):
        if type(nvme.get(source)) is int:
            row[target] = nvme[source] * (512000 if source.startswith("data_units_") else 1)
    attrs = []
    for entry in data.get("ata_smart_attributes", {}).get("table", [])[:128]:
        code, raw = entry.get("id"), entry.get("raw", {}).get("value")
        if type(code) is not int or type(raw) is not int:
            continue
        label = linux._clean(str(entry.get("name", "")))[:48]
        attrs.append(f"{code} {label}={raw}")
        key = {5: "reallocated-sectors", 197: "pending-sectors", 198: "uncorrectable-sectors"}.get(code)
        if key:
            row[key] = raw
    if attrs:
        row["attributes"] = ", ".join(attrs)[:4096]
    table = []
    for item in data.get("ata_smart_attributes", {}).get("table", [])[:128]:
        fields = [item.get(name) for name in ("id", "value", "worst", "thresh")]
        raw = item.get("raw", {}).get("value")
        if all(type(v) is int for v in [*fields, raw]):
            name = linux._clean(str(item.get("name", "")))[:48]
            table.append(f"{fields[0]:3d} {name:48s} {fields[1]:4d} {fields[2]:5d} {fields[3]:5d} {raw}")
    if table:
        row["output"] = "ID  Attribute                                        Value Worst Limit Raw\n" + "\n".join(table)
    return row


def _report(row):
    """Render selected known metrics and normalized ATA data only, never raw device identifiers."""
    lines = [f"{k}={row[k]}" for k in ("slot", "type", "model", "fw-version", "status", "smart-enabled",
                                        *(field.lstrip("!?#") for field in HEALTH.split())) if row.get(k) not in ("", None)]
    details = row.get("output") or row.get("attributes")
    if details:
        lines.append(details)
    return {**row, "output": "\n".join(lines)[:16384]}


def _health(slot):
    if not SLOT.fullmatch(slot):
        return {}
    entry = _cached("health-" + slot)
    return entry.get("values", {}) if entry.get("identity") == _identity(BLOCK / slot) else {}


def _refresh(slot, settings, background=False):
    if not SLOT.fullmatch(slot):
        raise ValueError("Select a supported local disk")
    with provider.locked("disk-health-" + slot, wait=not background):
        ident = _identity(BLOCK / slot)
        previous = _health(slot)
        if not _local(slot):
            row = {"status": "missing or unsupported", "health": "unknown"}
        elif slot.startswith("md"):
            raid = next((item for item in _raid() if item["name"] == slot), {})
            row = {"status": "kernel", "health": raid.get("health", "unknown")}
        else:
            try:
                row = _smart(slot)
            except (ValueError, TypeError, OSError, AttributeError, subprocess.SubprocessError):
                row = {"status": "unavailable", "health": "unknown"}
        if _identity(BLOCK / slot) != ident:
            raise ValueError("Disk changed during polling")
        alarms = []
        if row["status"] in ("missing or unsupported", "unavailable"):
            alarms.append(row["status"])
        if row["health"] in ("failed", "degraded", "inactive", "mismatches"):
            alarms.append(row["health"])
        if row.get("temperature", -100) >= settings["temperature-threshold"]:
            alarms.append("temperature")
        if row.get("percentage-used", 0) >= settings["wear-threshold"]:
            alarms.append("wear")
        for field in ("critical-warning", "pending-sectors", "uncorrectable-sectors", "unrecovered-integrity-errors"):
            if row.get(field, 0):
                alarms.append(field)
        if row["status"] == "sleeping":
            row["alarm"] = previous.get("alarm", "")
        else:
            row["alarm"] = ", ".join(alarms)
        row["last-seen"] = time.strftime("%Y-%m-%d %H:%M:%S")
        if background and row["alarm"] != previous.get("alarm", ""):
            syslog.syslog(syslog.LOG_WARNING if row["alarm"] else syslog.LOG_INFO,
                          "OpenROS disk " + slot + " " + (row["alarm"] or "alarm cleared"))
        _store("health-" + slot, {"identity": ident, "values": row})
        return row


def table():
    """The rows of the Disks menu, with the device and the kind of each one for the operations."""
    settings = DB.read(SETTINGS)[0]
    monitored = _selected(settings) if settings["enabled"] else []
    rows = files._disks()
    for row in rows:
        slot = row["slot"]
        dev = BLOCK / slot
        row.update({"state": _text(dev / "device/state") or _text(dev / "md/array_state") or "present",
                    "fw-version": _text(dev / "device/rev") or _text(dev / "device/firmware_rev"),
                    "monitored": slot in monitored, "physical-sector-size": _num(dev / "queue/physical_block_size"),
                    "io-errors": _num(dev / "device/ioerr_cnt"),
                    "rotational": {"0": False, "1": True}.get(_text(dev / "queue/rotational"), "")})
        row.update({k: v for k, v in _health(slot).items() if "!" + k in HEALTH.split()})
    rows = volumes.rows(rows)
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    _statistics(rows)
    return rows


def read(path):
    if path not in SCHEMAS:
        raise ValueError("Unknown disk menu")
    if path == DISK:
        shown = {".id", *(field.lstrip("!?#") for field in SCHEMAS[DISK][1].split())}
        return [{key: value for key, value in row.items() if key in shown} for row in table()]
    if path == PART:
        return _partitions()
    if path in (BTRFS, DEVICES):
        return _btrfs(path)
    if path == SUBVOL:
        return [{**row, "path": row["name"], "fullname": row["name"], "top-level": str(row["subvolume"]) == "5"}
                for row in linux._subvolumes()]
    if path == MEMBER:
        return _members()
    if path == RAID:
        return _raid()
    if path == DISCOVER:
        return _controllers()
    if path == NVME:
        rows = linux._nvme()
        for row in rows:
            row.update({k: v for k, v in _health(row["name"]).items() if "!" + k in HEALTH.split()})
        return rows
    settings = DB.read(SETTINGS)[0]
    monitored = _selected(settings) if settings["enabled"] else []
    if path == SETTINGS:
        sample = _cached("poll")
        fresh = time.monotonic() - sample.get("time", -1000000) < settings["interval"] + 60
        settings["status"] = ("polling" if fresh else "waiting") if settings["enabled"] else "disabled"
        settings["last-poll"] = sample.get("when", "")
        return [settings]
    return [_report({".id": r[".id"], "slot": r["slot"], "model": r["model"], "type": r["type"],
                     "monitored": r["slot"] in monitored, "status": "not sampled", **_health(r["slot"])})
            for r in files._disks() if _local(r["slot"]) or r["slot"] in monitored]


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported disk operation")
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path == SETTINGS:
        def prepare(tables, previous):
            row = tables[SETTINGS][0]
            if row["enabled"] and not all(_local(slot) for slot in _selected(row)):
                raise ValueError("Select existing supported local slots")
        result = DB.change(path, verb, attrs, apply=prepare)
        boot()
        return result
    if path == DISK and verb != "reset-counters":
        rows = table()
        if verb not in volumes.ACTIONS.split():
            return volumes.change(verb, attrs, rows)
        row = next((r for r in rows if r[".id"] == attrs.get(".id")), None)
        if attrs.keys() - {".id"} or row is None and verb != "scan":
            raise ValueError("Select one disk")
        return volumes.action(verb, row)
    row = next((r for r in table() if r[".id"] == attrs.get(".id")), None)
    if not row or set(attrs) != {".id"} or not row["_device"]:
        raise ValueError("Select one local disk")
    slot = row["_device"]
    if path == SMART:
        if not _local(slot):
            raise ValueError("This disk has no health data")
        return _report({".id": row[".id"], "slot": slot, **_refresh(slot, DB.read(SETTINGS)[0])})
    present = {_identity(BLOCK / r["_device"]) for r in table() if r["_device"]}
    with provider.locked("disk-statistics"):
        baseline = {k: v for k, v in _cached("baseline").items() if k in present}
        dev = BLOCK / slot
        baseline[_identity(dev)] = _block_stats(dev)
        _store("baseline", baseline)
    return {".id": row[".id"], "slot": slot, "reset": True}


def boot():
    if DB.path.is_file() and (DB.read(SETTINGS)[0]["enabled"] or volumes.stored()):
        RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
        provider.worker(__file__, "disks")


def _volumes():
    # Disks that are plugged in later and servers that come back get their volumes.
    while True:
        try:
            volumes.settle()
        except (OSError, ValueError) as exc:
            syslog.syslog(syslog.LOG_WARNING, "OpenROS volumes: " + type(exc).__name__)
        time.sleep(10)


def _worker():
    threading.Thread(target=_volumes, daemon=True).start()
    while True:
        settings = DB.read(SETTINGS)[0]
        if not settings["enabled"]:
            if not volumes.stored():
                return
            time.sleep(5)
            continue
        for slot in _selected(settings):
            if DB.read(SETTINGS)[0] != settings:
                break
            try:
                _refresh(slot, settings, background=True)
            except (OSError, ValueError):
                continue
        else:
            _store("poll", {"time": time.monotonic(), "when": time.strftime("%Y-%m-%d %H:%M:%S")})
            until = time.monotonic() + settings["interval"]
            while time.monotonic() < until and DB.read(SETTINGS)[0] == settings:
                time.sleep(min(3, max(0, until - time.monotonic())))


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    _worker()
