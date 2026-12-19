# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Private text files, sanitized OpenROS support reports and Linux resource views."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time

import openros_packages as packages
import openros_safemode as safe
import openros_storage as storage

DIRECTORY = Path("/rw/files")
MAX_FILES = 256
MAX_FILE = 32 * 1024
MAX_TOTAL = 4 * 1024 * 1024
RESERVE = 2 * 1024 * 1024
REPORT = "openros-support-v1"
CREATED = b"user.openros.created"


def _stamp(when):
    return datetime.fromtimestamp(when, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _id(base, name):
    n = int.from_bytes(hashlib.sha256(f"{base}/{name}".encode()).digest()[:4], "big") & 0x7fffffff
    return f"*{n or 1:X}"


def _name(name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_. -]{0,126}", name):
        raise ValueError("Use a simple filename in the OpenROS files directory")
    if name.endswith((" ", ".")) or ".." in name:
        raise ValueError("Invalid filename")
    return name


def _report(name):
    return name.lower().endswith(".rif")


@contextmanager
def _directory(write=False):
    # Resolve every entry relative to the pinned directory, never via paths
    # provided by management clients. The directory is outside config backups.
    if write:
        DIRECTORY.mkdir(mode=0o700, exist_ok=True)
    try:
        fd = os.open(DIRECTORY, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        if write:
            raise
        yield None
        return
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise ValueError("Files directory must be private")
        fcntl.flock(fd, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        yield fd
    finally:
        os.close(fd)


def _private(info):
    return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
            and not info.st_mode & 0o077 and info.st_size <= MAX_FILE)


def _created(fd, info):
    try:
        value = int(os.getxattr(fd, CREATED))
        if 0 <= value <= 253402300799:
            return value
    except (OSError, ValueError):
        pass
    return getattr(info, "st_birthtime", info.st_ctime)


@contextmanager
def _open(directory, name):
    fd = os.open(_name(name), os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if not _private(info):
            raise ValueError("Only private regular text files are supported")
        yield fd, info
    finally:
        os.close(fd)


def _row(directory, name):
    with _open(directory, name) as (fd, info):
        row = {".id": _id("file", name), "name": name, "size": info.st_size,
               "creation-time": _stamp(_created(fd, info)), "last-modified": _stamp(info.st_mtime),
               "type": "support" if _report(name) else "text"}
        if _report(name):
            row["format"] = REPORT
        return row


def _listing(directory):
    if directory is None:
        return []
    rows = []
    for name in sorted(os.listdir(directory)):
        try:
            _name(name)
        except ValueError:
            continue
        if _private(os.stat(name, dir_fd=directory, follow_symlinks=False)):
            rows.append(_row(directory, name))
        if len(rows) > MAX_FILES:
            raise ValueError("Private file count exceeds limit")
    return rows


def _select(items, attrs):
    ref = attrs.get(".id", attrs.get("numbers", attrs.get("name")))
    if ref is None or ".id" in attrs and "numbers" in attrs:
        raise ValueError("Supply one file name or object ID")
    matches = [item for i, item in enumerate(items) if
               (ref == item["name"] if "numbers" not in attrs and ".id" not in attrs
                else str(ref) in (item[".id"], str(i)))]
    if len(matches) != 1:
        raise ValueError("File not found or ambiguous file ID")
    return matches[0]


def _vacant(directory, name):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise ValueError("File already exists")


def _contents(value):
    if not isinstance(value, str) or any(ord(c) < 32 and c not in "\r\n\t" for c in value):
        raise ValueError("File contents must be UTF-8 text")
    data = value.encode()
    if len(data) > MAX_FILE:
        raise ValueError("Maximum file size is 32 KiB")
    return data


def _save(directory, items, name, data, existing=None):
    total = sum(row["size"] for row in items)
    created = int(time.time())
    if existing is None:
        _vacant(directory, name)
        if len(items) >= MAX_FILES:
            raise ValueError("Maximum file count reached")
    else:
        total -= existing["size"]
        with _open(directory, name) as (fd, info):
            created = int(_created(fd, info))
    space = os.fstatvfs(directory)
    if total + len(data) > MAX_TOTAL or space.f_bavail * space.f_frsize < RESERVE + len(data):
        raise ValueError("Insufficient free space or private file quota exceeded")
    temporary = ".write-" + secrets.token_hex(16)
    fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            try:
                os.setxattr(out.fileno(), CREATED, str(created).encode())
            except OSError as exc:
                if exc.errno not in (errno.EOPNOTSUPP, errno.EPERM):
                    raise
            os.fsync(out.fileno())
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass
    return _row(directory, name)


def _fields(attrs, *keys):
    if attrs.keys() - set(keys):
        raise ValueError("Unsupported file attribute")


def _files(directory, verb, attrs):
    items = _listing(directory)
    if verb == "add":
        _fields(attrs, "name", "contents")
        name = _name(attrs.get("name"))
        if _report(name):
            raise ValueError("Use system sup-output to create a support report")
        return _save(directory, items, name, _contents(attrs.get("contents", "")))
    item = _select(items, attrs)
    name = item["name"]
    if verb == "set":
        _fields(attrs, ".id", "numbers", "name", "new-name", "contents")
        if _report(name):
            raise ValueError("Support reports are read-only")
        rename = attrs.get("new-name")
        if ".id" in attrs or "numbers" in attrs:
            if "name" in attrs and attrs["name"] != name:
                if rename is not None:
                    raise ValueError("Specify one new filename")
                rename = attrs["name"]
        if (rename is not None) == ("contents" in attrs):
            raise ValueError("Rename the file or change its contents in one operation")
        if rename is None:
            return _save(directory, items, name, _contents(attrs["contents"]), item)
        rename = _name(rename)
        if _report(rename):
            raise ValueError("The .rif suffix is reserved for support reports")
        _vacant(directory, rename)
        os.rename(name, rename, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
        return _row(directory, rename)
    _fields(attrs, ".id", "numbers", "name")
    if attrs.get("name", name) != name:
        raise ValueError("Conflicting file selectors")
    if verb == "get":
        with _open(directory, name) as (fd, info):
            value = os.read(fd, MAX_FILE + 1)
            if len(value) != info.st_size:
                raise ValueError("File changed while being read")
            return {**item, "contents": value.decode()}
    if verb == "remove":
        os.unlink(name, dir_fd=directory)
        os.fsync(directory)
        return {".id": item[".id"], "name": name, "removed": True}
    raise ValueError("Expected file add, set, get or remove")


def _text(path, default=""):
    try:
        return Path(path).read_text(errors="replace").strip()
    except OSError:
        return default


def _number(path):
    value = _text(path)
    return int(value) if value.isdecimal() else 0


def _driver(path):
    try:
        return (path / "driver").readlink().name
    except OSError:
        return ""


def _disks():
    rows = []
    for path in sorted(Path("/sys/block").glob("*")):
        name = path.name
        if name.startswith(("loop", "ram", "zram", "fd")):
            continue
        kind = next((typ for prefix, typ in (("nvme", "nvme"), ("vd", "virtio"), ("sr", "optical"),
                     ("md", "raid"), ("dm-", "device-mapper"), ("mmcblk", "mmc"), ("sd", "scsi"))
                     if name.startswith(prefix)), "block")
        rows.append({".id": _id("disk", name), "name": name, "slot": name, "type": kind,
                     "model": _text(path / "device/model"), "serial": _text(path / "device/serial"),
                     "size": _number(path / "size") * 512, "read-only": bool(_number(path / "ro")),
                     "removable": bool(_number(path / "removable")),
                     "sector-size": _number(path / "queue/logical_block_size"),
                     "partitions": len(list(path.glob("*/partition")))})
    return rows


def _cpu_times():
    result = {}
    for line in _text("/proc/stat").splitlines():
        values = line.split()
        if len(values) >= 9 and re.fullmatch(r"cpu[0-9]+", values[0]):
            # guest and guest_nice are already part of user and nice.
            result[values[0]] = tuple(map(int, values[1:9]))
    return result


def _cpus():
    models = {}
    for block in _text("/proc/cpuinfo").split("\n\n"):
        fields = {k.strip(): v.strip() for k, _, v in (line.partition(":") for line in block.splitlines())}
        models["cpu" + fields.get("processor", "")] = fields
    old = _cpu_times()
    time.sleep(.12)
    result = []
    for key, values in _cpu_times().items():
        diff = [max(0, end - start) for start, end in zip(old.get(key, values), values)]
        total = sum(diff)
        model = models.get(key, {})
        mhz = _number(f"/sys/devices/system/cpu/{key}/cpufreq/scaling_cur_freq") // 1000
        if not mhz and (freq := model.get("cpu MHz", "").split(".")[0]).isdigit():
            mhz = int(freq)
        result.append({".id": _id("cpu", key), "cpu": key, "name": model.get("model name", ""),
                       "frequency": mhz, "load": round(100 * (total - diff[3] - diff[4]) / max(total, 1)),
                       "disk": round(100 * diff[4] / max(total, 1)),
                       "irq": round(100 * (diff[5] + diff[6]) / max(total, 1))})
    return result


def _hardware(bus=None):
    rows = []
    for kind in ([bus] if bus else ["pci", "usb"]):
        for path in sorted(Path("/sys/bus", kind, "devices").glob("*")):
            if kind == "usb":
                vendor, device = _text(path / "idVendor"), _text(path / "idProduct")
                if not vendor or not device:
                    continue
                label = _text(path / "product")
            else:
                vendor, device = _text(path / "vendor"), _text(path / "device")
                label = _text(path / "class")
            rows.append({".id": _id(kind, path.name), "name": path.name, "type": kind,
                         "vendor": vendor, "device": device, "driver": _driver(path), "description": label})
    return rows


def _interrupts():
    rows = []
    lines = _text("/proc/interrupts").splitlines()
    width = len(lines[0].split()) if lines else 0
    for line in lines[1:]:
        irq, _, source = line.partition(":")
        irq, values = irq.strip(), source.split()
        if not irq.isdecimal() or not width or len(values) < width or not all(v.isdecimal() for v in values[:width]):
            continue
        path = Path("/proc/irq", irq)
        actions = _text(Path("/sys/kernel/irq", irq, "actions"))
        rows.append({".id": _id("irq", irq), "irq": int(irq), "name": " ".join(values[width:]),
                     "users": actions, "count": sum(map(int, values[:width])),
                     "cpu": _text(path / "smp_affinity_list"), "active-cpu": _text(path / "effective_affinity_list")})
    return rows


def _support():
    # Explicit, aggregate-only schema. Never walk /etc, read logs, capture
    # process arguments, serialize interface labels or include identifying IDs.
    memory = {k: int(v.split()[0]) for k, _, v in (line.partition(":") for line in _text("/proc/meminfo").splitlines())
              if k in ("MemTotal", "MemAvailable", "MemFree", "SwapTotal", "SwapFree")}
    media = storage.status()
    data = {"format": REPORT, "generated-utc": _stamp(time.time()), "kernel": os.uname().release,
            "architecture": os.uname().machine, "uptime-seconds": int(float(_text("/proc/uptime", "0").split()[0])),
            "cpu-count": len(_cpu_times()), "memory-kib": memory,
            "storage": {"persistent": media["persistent"], "restore-pending": media["restore_pending"]},
            "network-replay-error": Path("/run/openros-replay-errors").exists(),
            "safe-mode-active": safe.status()["active"],
            "disks": [{k: row[k] for k in ("type", "size", "read-only", "partitions")} for row in _disks()],
            "packages": [{k: row[k] for k in ("name", "version", "status", "scheduled")} for row in packages.rows()]}
    return _contents(json.dumps(data, indent=2, sort_keys=True) + "\n")


def read(base):
    if base in ("file", "system/sup-output"):
        with _directory() as directory:
            return [r for r in _listing(directory) if base == "file" or _report(r["name"])]
    if base == "disk":
        return _disks()
    if base == "system/resource/cpu":
        return _cpus()
    if base == "system/resource/irq":
        return _interrupts()
    if base in ("system/resource/hardware", "system/resource/pci", "system/resource/usb"):
        return _hardware(None if base.endswith("hardware") else base.rsplit("/", 1)[1])
    raise ValueError("Unknown file or hardware view")


def change(base, verb, attrs):
    attrs = dict(attrs)
    if base == "file" and verb == "get":
        with _directory() as directory:
            return _files(directory, verb, attrs)
    if base == "file" and verb in ("add", "set", "remove"):
        with safe.guard(["file", verb]), _directory(write=True) as directory:
            return _files(directory, verb, attrs)
    if base == "system/sup-output" and verb in ("add", "make", "generate"):
        _fields(attrs, "name")
        name = _name(attrs.get("name", "supout.rif"))
        if not _report(name):
            raise ValueError("Support report names must end with .rif")
        with safe.guard(["system", "sup-output", "add"]), _directory(write=True) as directory:
            return _save(directory, _listing(directory), name, _support())
    raise ValueError("Unsupported operation on this file or hardware view")
