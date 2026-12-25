# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Private files and directories, sanitized OpenROS support reports and Linux resource views."""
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
import shutil
import stat
import syslog
import time

import openros_packages as packages
import openros_safemode as safe
import openros_storage as storage

DIRECTORY = Path("/rw/files")
MAX_FILES = 256
# So many entries are listed at most. A disk can hold more.
MAX_LISTED = 20000
MAX_DEPTH = 8
MAX_FILE = 32 * 1024
# A file that a client uploads may be larger and need not be text. Its contents never show.
MAX_UPLOAD = 2 * 1024 * 1024
MAX_TOTAL = 4 * 1024 * 1024
RESERVE = 2 * 1024 * 1024
REPORT = "openros-support-v1"
CREATED = b"user.openros.created"
# The page that the web proxy shows for a refusal. The proxy has no right to read it, so it is told when it changes.
PAGE = "webproxy/error.html"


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


def _path(name):
    """The parts of a file name. A name holds the directories the file is in, as in logs/today.txt."""
    if not isinstance(name, str) or len(name) > 255:
        raise ValueError("Use a simple filename in the OpenROS files directory")
    parts = name.removeprefix("/").split("/")
    if len(parts) > MAX_DEPTH:
        raise ValueError("Directories nest too deep")
    return [_name(part) for part in parts]


def sanitized(name):
    """The name of a new file, with underscores for what no file name has here or a command would read as syntax, when
    the console settings ask for that."""
    from openros_presentation import setting
    if not isinstance(name, str) or not setting("sanitize-names"):
        return name
    return "/".join(re.sub(r"^[.-]|[^A-Za-z0-9_.-]", "_", part) for part in name.split("/"))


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
    page = unknown = object()
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise ValueError("Files directory must be private")
        fcntl.flock(fd, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        page = _page() if write else unknown
        yield fd
    finally:
        changed = page is not unknown and _page() != page
        os.close(fd)
        if changed:
            _tell_proxy()


def _tell_proxy():
    try:
        import openros_webproxy
        openros_webproxy.page_changed()
    except Exception as error:
        # The file is written. That the proxy did not take it is no reason to refuse it.
        syslog.syslog(syslog.LOG_WARNING, "web proxy: the error page was not taken: " + type(error).__name__)


def _page():
    try:
        info = os.stat(DIRECTORY / PAGE, follow_symlinks=False)
        return info.st_ino, info.st_mtime_ns, info.st_size
    except OSError:
        return None


@contextmanager
def _parent(directory, name, make=False):
    """The open directory a file is in, and the name it has there. Each directory on the way is opened by itself, so
    that no link is followed."""
    *above, leaf = _path(name)
    here = os.dup(directory)
    try:
        for part in above:
            if make:
                try:
                    os.mkdir(part, 0o700, dir_fd=here)
                except FileExistsError:
                    pass
            try:
                inner = os.open(part, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=here)
            except NotADirectoryError:
                raise FileNotFoundError(errno.ENOENT, "No such directory", name) from None
            os.close(here)
            here = inner
            info = os.fstat(here)
            if not _own(info) and info.st_dev == os.fstat(directory).st_dev:
                raise ValueError("Files directory must be private")
        yield here, leaf
    finally:
        os.close(here)


def _own(info):
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077


def _private(info):
    return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
            and not info.st_mode & 0o077 and info.st_size <= MAX_UPLOAD)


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
    with _parent(directory, name) as (here, leaf):
        fd = os.open(leaf, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=here)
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


def _disks_in(directory):
    """The directories that are mounted disks. What lies on a disk takes nothing from the space of the router."""
    device, found = os.fstat(directory).st_dev, set()
    for leaf in os.listdir(directory):
        info = os.stat(leaf, dir_fd=directory, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode) and info.st_dev != device:
            found.add(leaf)
    return found


def _aside(directory, items, name):
    """The files that count for a new one of that name: None for a file on a disk, else what the router itself holds."""
    disks = _disks_in(directory)
    parts = _path(name)
    if len(parts) > 1 and parts[0] in disks:
        return None
    return [row for row in items if row["name"].split("/")[0] not in disks]


def _movable(directory, name):
    if name in _disks_in(directory):
        raise ValueError("failure: this is a mounted disk. Unmount or eject it under /disk")


def _listing(directory):
    """Every file and directory: first what is at the top, then what is in each directory."""
    if directory is None:
        return []
    rows, below, device = [], [""], os.fstat(directory).st_dev
    for above in below:
        with _parent(directory, above + "x") as (here, _):
            for leaf in sorted(os.listdir(here)):
                try:
                    _path(above + leaf)
                except ValueError:
                    continue
                info = os.stat(leaf, dir_fd=here, follow_symlinks=False)
                if _own(info) or stat.S_ISDIR(info.st_mode) and info.st_dev != device:
                    if above.count("/") < MAX_DEPTH - 1:
                        below.append(above + leaf + "/")
                    rows.append({".id": _id("file", above + leaf), "name": above + leaf, "size": 0,
                                 "creation-time": _stamp(info.st_ctime), "last-modified": _stamp(info.st_mtime),
                                 "type": "directory"})
                elif _private(info):
                    rows.append(_row(directory, above + leaf))
                elif stat.S_ISREG(info.st_mode) and info.st_dev != device:
                    # A file that something else put on the disk is listed. Its contents stay closed.
                    rows.append({".id": _id("file", above + leaf), "name": above + leaf, "size": info.st_size,
                                 "creation-time": _stamp(info.st_ctime), "last-modified": _stamp(info.st_mtime), "type": "text"})
                if len(rows) >= MAX_LISTED:
                    return rows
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
        with _parent(directory, name) as (here, leaf):
            os.stat(leaf, dir_fd=here, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise ValueError("failure: file already exists")


def _room(directory, items, name, more=1):
    """The files that share the space of the router with a new one, when there is room for more."""
    items = _aside(directory, items, name)
    if items is not None and len(items) + more > MAX_FILES:
        raise ValueError("Maximum file count reached")
    return items


def _make(directory, items, name):
    """A new directory, with the ones it is in."""
    _vacant(directory, name)
    _room(directory, items, name, len(_path(name)))
    with _parent(directory, name, make=True) as (here, leaf):
        os.mkdir(leaf, 0o700, dir_fd=here)
        os.fsync(here)
    return next(row for row in _listing(directory) if row["name"] == "/".join(_path(name)))


def _contents(value):
    if not isinstance(value, str) or any(ord(c) < 32 and c not in "\r\n\t" for c in value):
        raise ValueError("File contents must be UTF-8 text")
    data = value.encode()
    if len(data) > MAX_FILE:
        raise ValueError("Maximum file size is 32 KiB")
    return data


def _save(directory, items, name, data, existing=None):
    name = "/".join(_path(name))
    own = _aside(directory, items, name)
    total = sum(row["size"] for row in own or ())
    created = int(time.time())
    if existing is None:
        _vacant(directory, name)
        _room(directory, items, name, len(_path(name)))
    else:
        total -= existing["size"]
        with _open(directory, name) as (fd, info):
            created = int(_created(fd, info))
    if own is not None:
        space = os.fstatvfs(directory)
    else:
        with _parent(directory, _path(name)[0] + "/x") as (here, _):
            space = os.fstatvfs(here)
    if own is not None and total + len(data) > MAX_TOTAL or space.f_bavail * space.f_frsize < RESERVE + len(data):
        raise ValueError("Insufficient free space or private file quota exceeded")
    with _parent(directory, name, make=True) as (here, leaf):
        _replace(here, leaf, data, created)
    return _row(directory, name)


def _replace(directory, name, data, created):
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


def _readable(name):
    """Refuse a file with a key in it to an account that may not see keys. Another name would open it too."""
    from openros_system_accounts import trusted
    from openros_winbox_shell_files import private
    if private(name) and not trusted():
        from openros_rights import REFUSED
        raise ValueError(REFUSED)


def _bytes(directory, name):
    _readable(name)
    with _open(directory, name) as (fd, info), os.fdopen(os.dup(fd), "rb") as source:
        value = source.read(MAX_UPLOAD + 1)
        if len(value) != info.st_size:
            raise ValueError("File changed while being read")
        return value


def load(name):
    """The bytes of one private file, for a download."""
    with _directory() as directory:
        if directory is None:
            raise FileNotFoundError(name)
        return _bytes(directory, name)


def save(name, data):
    """Keep an uploaded file. It replaces one of the same name."""
    name = "/".join(_path(sanitized(name)))
    if _report(name):
        raise ValueError("The .rif suffix is reserved for support reports")
    if len(data) > MAX_UPLOAD:
        raise ValueError("Maximum file size is 2 MiB")
    with safe.guard(["file", "add"]), _directory(write=True) as directory:
        items = _listing(directory)
        return _save(directory, items, name, data, _file(items, name))


def _file(items, name):
    """The file that has a name. None when no file has it, an error when a directory does."""
    row = next((row for row in items if row["name"] == name), None)
    if row and row["type"] == "directory":
        raise ValueError("A directory has this name")
    return row


def _fields(attrs, *keys):
    if attrs.keys() - set(keys):
        raise ValueError("Unsupported file attribute")


def _files(directory, verb, attrs):
    items = _listing(directory)
    if verb == "add":
        _fields(attrs, "name", "contents", "type")
        name = "/".join(_path(sanitized(attrs.get("name"))))
        if attrs.get("type", "file") not in ("file", "directory"):
            raise ValueError("unknown file type")
        if attrs.get("type") == "directory":
            if attrs.get("contents"):
                raise ValueError("cannot set contents to a directory")
            return _make(directory, items, name)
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
        if rename is None and "contents" not in attrs:
            raise ValueError("Supply a new filename or new contents")
        folder = item["type"] == "directory"
        if folder and "contents" in attrs:
            raise ValueError("cannot set contents to a directory")
        data = _contents(attrs["contents"]) if "contents" in attrs else None
        if rename is not None:
            rename = sanitized(rename)
            _move(directory, items, item, "/".join(_path(rename)))
            name = "/".join(_path(rename))
        if data is not None:
            return _save(directory, items, name, data, item)
        return next(row for row in _listing(directory) if row["name"] == name)
    if verb == "copy":
        _fields(attrs, ".id", "numbers", "name", "new-name")
        return _copy(directory, items, item, sanitized(attrs.get("new-name")))
    _fields(attrs, ".id", "numbers", "name")
    if attrs.get("name", name) != name:
        raise ValueError("Conflicting file selectors")
    if verb == "get":
        if item["type"] == "directory":
            return item
        if item["size"] > MAX_FILE:
            raise ValueError("The file is too large to show")
        try:
            return {**item, "contents": _bytes(directory, name).decode()}
        except UnicodeDecodeError:
            raise ValueError("The file is not text") from None
    if verb == "remove":
        _movable(directory, name)
        with _parent(directory, name) as (here, leaf):
            if item["type"] == "directory":
                # The files in a directory go with it. rmtree follows no link.
                shutil.rmtree(leaf, dir_fd=here)
            else:
                os.unlink(leaf, dir_fd=here)
            os.fsync(here)
        return {".id": item[".id"], "name": name, "removed": True}
    raise ValueError("Expected file add, set, copy, get or remove")


def _move(directory, items, item, new):
    name = item["name"]
    _readable(name)
    if _report(new):
        raise ValueError("The .rif suffix is reserved for support reports")
    if (new + "/").startswith(name + "/"):
        raise ValueError("failure: file already exists" if new == name else "A directory cannot move into itself")
    _vacant(directory, new)
    _movable(directory, name)
    _room(directory, items, new, len(_path(new)) - 1)
    deep = max([row["name"].count("/") for row in items if row["name"].startswith(name + "/")], default=name.count("/"))
    if deep - name.count("/") + new.count("/") >= MAX_DEPTH:
        raise ValueError("Directories nest too deep")
    with _parent(directory, name) as (old, was), _parent(directory, new, make=True) as (here, leaf):
        try:
            os.rename(was, leaf, src_dir_fd=old, dst_dir_fd=here)
        except OSError as exc:
            if exc.errno != errno.EXDEV:
                raise
            raise ValueError("failure: the new name is on another disk. Copy the file there and remove this one") from None
        os.fsync(here)
        os.fsync(old)


def _copy(directory, items, item, new):
    """A copy of a file, or of a directory with all that is in it."""
    if new is None:
        raise ValueError("missing value(s) of argument(s) name")
    name, new = item["name"], "/".join(_path(new))
    if _report(new):
        raise ValueError("The .rif suffix is reserved for support reports")
    if item["type"] != "directory":
        return _save(directory, items, new, _bytes(directory, name))
    if (new + "/").startswith(name + "/"):
        raise ValueError("A directory cannot be copied into itself")
    inside = [row for row in items if row["name"].startswith(name + "/")]
    for row in inside:
        _path(new + row["name"][len(name):])
    own = _room(directory, items, new, len(inside) + len(_path(new)))
    if own is not None and sum(row["size"] for row in own) + sum(row["size"] for row in inside) > MAX_TOTAL:
        raise ValueError("Insufficient free space or private file quota exceeded")
    made = _make(directory, items, new)
    for row in inside:
        target = new + row["name"][len(name):]
        # A report keeps its name: it is a copy of one that this router made.
        if row["type"] == "directory":
            _make(directory, _listing(directory), target)
        else:
            _save(directory, _listing(directory), target, _bytes(directory, row["name"]))
    return made


def tree():
    """The files and the directories they are in."""
    with _directory() as directory:
        return _listing(directory)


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
            return [r for r in _listing(directory) if r["type"] != "directory" and (base == "file" or _report(r["name"]))]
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
    if base == "file" and verb in ("add", "set", "remove", "copy"):
        with safe.guard(["file", verb]), _directory(write=True) as directory:
            return _files(directory, verb, attrs)
    if base == "system/sup-output" and verb in ("add", "make", "generate"):
        _fields(attrs, "name")
        name = _name(attrs.get("name", "supout.rif"))
        if not _report(name):
            raise ValueError("Support report names must end with .rif")
        with safe.guard(["system", "sup-output", "add"]), _directory(write=True) as directory:
            items = _listing(directory)
            # A new report replaces the one of the same name.
            return _save(directory, items, name, _support(), _file(items, name))
    raise ValueError("Unsupported operation on this file or hardware view")
