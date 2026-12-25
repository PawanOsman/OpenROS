# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Changes to mounted Btrfs file systems: label, devices, balance, scrub and subvolumes.

A device is only added when nothing uses it and it holds no known data. Existing signatures are never overwritten."""
from contextlib import contextmanager
from datetime import datetime
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

import openros_disks as disks
import openros_extras as linux
import openros_provider as provider

BLOCK, FILES, HOME = Path("/sys/class/block"), Path("/sys/fs/btrfs"), "/mnt/openros-btrfs/"
PROFILES = ("single", "dup", "raid0", "raid1", "raid1c3", "raid1c4", "raid10")
GROUPS = ("data", "metadata", "system")
OPTIONS = "nosuid,nodev,noexec"
MOST = 256
TOP = 5


def _clean(value):
    return "".join(char for char in value if char.isprintable() or char == "\n").strip()


def _reason(output):
    """The line that names the fault. The tools print progress and hints around it."""
    lines = [line for line in _clean(output).splitlines() if line.strip()]
    errors = [line.removeprefix("ERROR: ") for line in lines if line.startswith("ERROR: ")]
    return (errors or lines or ["Btrfs could not complete the operation"])[-1][:200]


def _run(*args, accept=(0,), timeout=30):
    try:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                                env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/bin:/sbin"})
    except subprocess.TimeoutExpired:
        raise ValueError("Btrfs did not answer in time") from None
    if result.returncode not in accept:
        raise ValueError(_reason(result.stderr.decode(errors="replace")))
    return result.stdout.decode(errors="replace")


def _begin(*args):
    """Start work that can take hours. Errors that come at once are reported, the rest shows in the status."""
    with tempfile.TemporaryFile(dir="/run") as log:
        child = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
                                 env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/bin:/sbin"})
        try:
            code = child.wait(3)
        except subprocess.TimeoutExpired:
            return
        if code:
            log.seek(0)
            raise ValueError(_reason(log.read(4096).decode(errors="replace")))


def _mounts():
    """Btrfs mounts by the kernel name of the device they were made from."""
    found = {}
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        left, _, right = line.partition(" - btrfs ")
        if not right:
            continue
        fields, (source, options, *_) = left.split(), right.split()
        spot = re.sub(r"\\([0-7]{3})", lambda code: chr(int(code[1], 8)), fields[4])
        names = dict(part.partition("=")[::2] for part in options.split(","))
        found.setdefault(os.path.basename(os.path.realpath(source)), []).append(
            {"path": spot, "writable": "ro" not in fields[5].split(",") + options.split(","), "subvolume": names.get("subvolid", "")})
    return found


def _devices(uuid):
    return sorted(link.name for link in (FILES / uuid / "devices").glob("*"))


def _places(uuid, mounts=None):
    mounts = _mounts() if mounts is None else mounts
    return sorted((mount for dev in _devices(uuid) for mount in mounts.get(dev, ())), key=lambda mount: not mount["writable"])


def _place(uuid):
    places = _places(uuid)
    if not places:
        raise ValueError("Mount the Btrfs file system first")
    return places[0]["path"]


@contextmanager
def _top(uuid):
    """The whole file system on a private mount, since a normal mount can show one subvolume only."""
    spot = tempfile.mkdtemp(prefix="openros-btrfs-", dir="/run")
    try:
        _run("mount", "-t", "btrfs", "-o", f"subvolid={TOP},{OPTIONS}", "/dev/" + _devices(uuid)[0], spot)
        try:
            yield Path(spot)
        finally:
            _run("umount", spot, accept=(0, 1, 32))
    finally:
        os.rmdir(spot)


# ---- file systems ----
def _spaces(uuid):
    result = []
    for kind in GROUPS:
        for profile in sorted(path for path in (FILES / uuid / "allocation" / kind).glob("*") if path.is_dir()):
            used, total = (disks._num(profile / key) for key in ("used_bytes", "total_bytes"))
            if total not in (None, ""):
                result.append(f"{kind} {profile.name}: {int(used or 0) >> 10} of {int(total) >> 10} KiB")
    return result


SCRUB = ("Status", "Bytes scrubbed", "Error summary")


def _state(place):
    """What balance, replace and scrub do. Each tool also uses its exit code to tell that work is in progress."""
    balance = _clean(_run("btrfs", "balance", "status", place, accept=(0, 1)))
    replace = _clean(_run("btrfs", "replace", "status", "-1", place, accept=(0, 1, 2)))
    scrub = dict(re.findall(r"(?m)^(Status|Error summary|Bytes scrubbed): +(.+)$", _run("btrfs", "scrub", "status", place, accept=(0, 1, 2))))
    parts = re.search(r"is (\w+).*?(\d+) out of about (\d+) chunks", balance, re.S)
    return {
        "balance-status": f"{parts[1]}, {parts[2]} of about {parts[3]} chunks" if parts else "idle",
        "balancing": bool(parts and parts[1] == "running"),
        "replace-status": replace.splitlines()[-1] if replace else "", "replacing": "% done" in replace,
        "scrub-status": ", ".join(filter(None, map(scrub.get, SCRUB))) if "Status" in scrub else "never started",
        "scrubbing": scrub.get("Status") == "running",
    }


def filesystems():
    rows, errors, mounts = disks.read(disks.BTRFS), {}, _mounts()
    for row in disks.read(disks.DEVICES):
        errors.setdefault(row["fs"], []).append(row)
    for row in rows:
        members, places = errors.get(row["uuid"], []), _places(row["uuid"], mounts)
        row["mounts"] = [place["path"] for place in places]
        if places:
            shown = _run("btrfs", "filesystem", "show", "--raw", places[0]["path"])
            paths = {int(number): os.path.basename(path) for number, path in re.findall(r"(?m)^\s*devid +(\d+) .* path (/dev/\S+)$", shown)}
            for dev in members:
                dev["name"] = "" if dev["missing"] else dev["name"] or paths.get(dev["device-id"], "")
        row.update({"name": row["label"] or row["uuid"], "spaces": _spaces(row["uuid"]), "devs": [dev["name"] or "missing" for dev in members],
                    "missing": any(dev["missing"] for dev in members),
                    **{key: [str(dev.get(key, 0)) for dev in members] for key in disks.ERRORS.values()}})
        if places:
            row.update(_state(places[0]["path"]))
            found = re.match(r"ID (\d+)", _run("btrfs", "subvolume", "get-default", places[0]["path"]))
            row["default"] = int(found[1]) if found else TOP
    return rows


def set_label(uuid, value):
    if len(value.encode()) > 255 or not value.isprintable() or value.startswith("-"):
        raise ValueError("Use a printable label of up to 255 bytes that does not start with a minus")
    with provider.locked("btrfs"):
        _run("btrfs", "filesystem", "label", _place(uuid), value)


def set_default(uuid, subvolume):
    with provider.locked("btrfs"):
        _run("btrfs", "subvolume", "set-default", str(int(subvolume)), _place(uuid))


def _free(name):
    """The path of a device that nothing uses."""
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", name) or not (BLOCK / name).exists():
        raise ValueError("Choose a disk or partition of this router")
    path, folder = "/dev/" + name, (BLOCK / name).resolve()
    if any((folder / "holders").glob("*")) or any((part / "partition").exists() for part in folder.glob(name + "*")):
        raise ValueError("This disk has partitions or belongs to another device")
    try:
        # The kernel refuses this for a device that is mounted, used for swap or part of an array.
        fd = os.open(path, os.O_RDONLY | os.O_EXCL | os.O_NOFOLLOW)
    except OSError:
        raise ValueError("This disk is in use") from None
    try:
        if not stat.S_ISBLK(os.fstat(fd).st_mode):
            raise ValueError("Choose a disk or partition of this router")
    finally:
        os.close(fd)
    if _run("blkid", "-p", path, accept=(0, 2, 8)).strip():
        raise ValueError("This disk holds data. Erase it first if it is really the one to add")
    return path


def _member(uuid, name):
    if name not in _devices(uuid):
        raise ValueError("Choose a device of this file system")
    return "/dev/" + name


def add_device(uuid, name):
    with provider.locked("btrfs"):
        _run("btrfs", "device", "add", _free(name), _place(uuid), timeout=90)


def remove_device(uuid, name):
    with provider.locked("btrfs"):
        _begin("btrfs", "device", "remove", _member(uuid, name), _place(uuid))


def replace_device(uuid, old, new):
    with provider.locked("btrfs"):
        # In the foreground of its own session, so that an early failure is seen here.
        _begin("btrfs", "replace", "start", "-B", _member(uuid, old), _free(new), _place(uuid))


def balance(uuid, **profiles):
    options = [f"-{kind[0]}convert={profiles[kind]}" for kind in GROUPS if profiles.get(kind)]
    if any(profiles[kind] not in PROFILES for kind in profiles if profiles[kind]):
        raise ValueError("Choose a Btrfs profile")
    # The tool asks for this word before it converts the system chunks.
    force = ["--force"] if profiles.get("system") else []
    with provider.locked("btrfs"):
        _begin("btrfs", "balance", "start", *force, *(options or ["--full-balance"]), _place(uuid))


def control(uuid, tool, action):
    if (tool, action) not in (("replace", "cancel"), ("balance", "cancel"), ("scrub", "start"), ("scrub", "cancel")):
        raise ValueError("Unsupported Btrfs action")
    with provider.locked("btrfs"):
        place = _place(uuid)
        if action == "cancel" and not _state(place)[{"replace": "replacing", "balance": "balancing", "scrub": "scrubbing"}[tool]]:
            raise ValueError(f"No {tool} is running")
        _run("btrfs", tool, action, place)


def reset_counters(uuid):
    """Set the error counters of every device back to nothing."""
    with provider.locked("btrfs"):
        _run("btrfs", "device", "stats", "--reset", _place(uuid))


# ---- subvolumes ----
LISTED = re.compile(r"ID (\d+) gen (\d+) (?:cgen \d+ )?parent (\d+) top level (\d+) parent_uuid (\S+) +received_uuid (\S+) +uuid (\S+) path (.+)")
SHOWN = {"Creation time": "creation-date", "Send transid": "send-trans-id", "Send time": "send-time",
         "Receive transid": "receive-trans-id", "Receive time": "receive-time", "Flags": "flags"}


def _when(value):
    try:
        return int(datetime.strptime(value, "%Y-%m-%d %H:%M:%S %z").timestamp())
    except ValueError:
        return None


def subvolumes():
    result, mounts = [], _mounts()
    for fs in disks.read(disks.BTRFS):
        uuid, places = fs["uuid"], _places(fs["uuid"], mounts)
        if not places:
            continue
        place, known = places[0]["path"], {}
        listed = _run("btrfs", "subvolume", "list", "-p", "-u", "-q", "-R", place)
        default = re.match(r"ID (\d+)", _run("btrfs", "subvolume", "get-default", place))
        for line in listed.splitlines()[:MOST]:
            match = LISTED.fullmatch(line)
            if not match:
                continue
            number, generation, _, top, source, received, own, path = match.groups()
            details = dict(re.findall(r"(?m)^\t([A-Z][A-Za-z ]+): *\t+ *(.*)$", _run("btrfs", "subvolume", "show", "-r", number, place, accept=(0, 1))))
            row = {SHOWN[key]: value for key, value in details.items() if key in SHOWN and value not in ("-", "0", "")}
            spots = [mount["path"] for mount in places if mount["subvolume"] == number]
            row.update({"fs": fs["label"] or uuid, "fs-uuid": uuid, "path": path, "leaf": path.split("/")[-1], "subvolume": int(number),
                        "generation": int(generation), "top": int(top), "uuid": own, "source": "" if source == "-" else source,
                        "received-uuid": "" if received == "-" else received, "snapshot": source != "-",
                        "read-only": "readonly" in row.pop("flags", ""), "default": bool(default and default[1] == number),
                        "mount": bool(spots), "mountpoint": ",".join(spots), "fullname": f"{fs['label'] or uuid}/{path}"})
            row["creation-date"] = _when(row.get("creation-date", ""))
            for way in ("send", "receive"):
                # The tool shows the creation time where nothing was sent or received.
                row[way + "-time"] = _when(row.get(way + "-time", "")) if way + "-trans-id" in row else None
            known[own] = linux._row(disks.SUBVOL, (uuid, number), **row)
        numbers = {row["subvolume"]: row for row in known.values()}
        for row in known.values():
            row["parent-row"], row["top-row"] = known.get(row["source"]), numbers.get(row["top"])
            row["snapshots"] = [other for other in known.values() if other["source"] == row["uuid"]]
        result.extend(known.values())
    # Other tables choose a subvolume by its name, so equal paths on two file systems need the file system's name.
    paths = [row["path"] for row in result]
    for row in result:
        row["name"] = row["path"] if paths.count(row["path"]) == 1 else row["fullname"]
    return result


def _name(value):
    if not value or value in (".", "..") or "/" in value or not value.isprintable() or len(value.encode()) > 255:
        raise ValueError("Use a printable subvolume name without a slash")
    return value


def add_subvolume(uuid, name, source=None, read_only=False):
    _name(name)
    with provider.locked("btrfs"), _top(uuid) as top:
        target = top / name
        if os.path.lexists(target):
            raise ValueError("A file or subvolume with this name exists")
        if source:
            _run("btrfs", "subvolume", "snapshot", *(["-r"] if read_only else []), str(top / source), str(target))
        else:
            _run("btrfs", "subvolume", "create", str(target))
            if read_only:
                _run("btrfs", "property", "set", "-t", "subvol", str(target), "ro", "true")


def change_subvolume(row, name=None, read_only=None):
    with provider.locked("btrfs"), _top(row["fs-uuid"]) as top:
        path = top / row["path"]
        if name is not None:
            target = path.with_name(_name(name))
            if os.path.lexists(target):
                raise ValueError("A file or subvolume with this name exists")
            if row["read-only"]:
                raise ValueError("A read-only subvolume cannot be renamed")
            os.rename(path, target)
            path = target
        if read_only is not None:
            _run("btrfs", "property", "set", "-t", "subvol", str(path), "ro", "true" if read_only else "false")


def remove_subvolume(row):
    if row["mount"] or row["default"]:
        raise ValueError("This subvolume is mounted or the default one")
    with provider.locked("btrfs"), _top(row["fs-uuid"]) as top:
        _run("btrfs", "subvolume", "delete", str(top / row["path"]), timeout=90)


def stream_folder(uuid):
    """The name a send job knows a file system by."""
    for place in _places(uuid):
        if place["path"].startswith(HOME) and "/" not in place["path"].removeprefix(HOME):
            return place["path"].removeprefix(HOME)
    raise ValueError("Mount the file system in a folder of /mnt/openros-btrfs first")


# ---- the menus, for the windows and the console alike ----
def volumes():
    """File systems with the name of the subvolume that is mounted by default."""
    names = {(row["fs-uuid"], row["subvolume"]): row["name"] for row in subvolumes()}
    return [{**row, "default-subvolume": names.get((row["uuid"], row.get("default")), "")} for row in filesystems()]


def change_volume(verb, attrs, row):
    if verb != "set":
        raise ValueError("Use Format Drive in the Disks window to make or erase a file system")
    if "label" in attrs:
        set_label(row["uuid"], attrs["label"])
    if "default-subvolume" in attrs:
        wanted = next((item for item in subvolumes() if item["name"] == attrs["default-subvolume"]), None)
        if wanted is None or wanted["fs-uuid"] != row["uuid"]:
            raise ValueError("Choose a subvolume of this file system")
        set_default(row["uuid"], wanted["subvolume"])


def change_tree(verb, attrs, row):
    if attrs.pop("mount", "false") == "true" or attrs.pop("mountpoint", ""):
        raise ValueError("OpenROS mounts the file system as a whole. Mount a subvolume in the console")
    if verb == "add":
        uuid = next((fs["uuid"] for fs in filesystems() if fs["name"] == attrs.get("fs")), None)
        source = next((item for item in subvolumes() if item["name"] == attrs.get("parent")), None)
        if uuid is None or source and source["fs-uuid"] != uuid:
            raise ValueError("Choose a file system, and a parent that is on it")
        add_subvolume(uuid, attrs.get("name", ""), source and source["path"], attrs.get("read-only") == "true")
        made = next(item for item in subvolumes() if item["fs-uuid"] == uuid and item["path"] == attrs["name"])
        return {".id": made[".id"]}
    if verb == "remove":
        return remove_subvolume(row)
    if {"fs", "parent"} & attrs.keys():
        raise ValueError("The file system and the parent are fixed when a subvolume is made")
    change_subvolume(row, attrs.get("name"), {"true": True, "false": False}.get(attrs.get("read-only")))


def streams():
    """Stored streams. OpenROS knows the file system by the folder it is mounted in."""
    import openros_sections as sections
    folders = {}
    for fs in filesystems():
        for place in fs["mounts"]:
            folders[place.removeprefix(HOME)] = fs["name"]
    return [{**row, "fs": folders.get(row["fs"], "")} for row in sections.read("disk/btrfs/transfer")]


def change_stream(verb, attrs, row):
    import openros_sections as sections
    if verb == "add":
        uuid = next((fs["uuid"] for fs in filesystems() if fs["name"] == attrs.get("fs")), None)
        if uuid is None or attrs.get("type", "send") != "send":
            raise ValueError("OpenROS sends subvolumes of a file system to a file. It does not receive them")
        attrs["fs"] = stream_folder(uuid)
    return sections.change("disk/btrfs/transfer", verb, {**({".id": row[".id"]} if row else {}), **attrs})
