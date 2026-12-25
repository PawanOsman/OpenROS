# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Volumes of the Disks menu: temporary, file-backed and network volumes, partitions, mounts and formatting.
Arrays, encrypted disks and the disks of other machines are in openros_disk_types.

A volume is mounted below the files directory, without devices, set-user-id files or programs. Nothing is
mounted, written or partitioned before the administrator asks for it, and a device that anything uses, the
data disk of the router first of all, is never written: each write needs an exclusive hold on the device.
"""
from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import time

import openros_extras as linux
import openros_files as files
import openros_provider as provider

DISK = "disk"
BLOCK = Path("/sys/class/block")
RUN = Path("/run/openros-disks")
MEMORY = Path("/run/openros-ramdisks")
ACTIONS = "eject-drive trim scan scrub scrub-cancel"
# What is mounted as it is, what is a block device made by an entry, and what the kernel finds by itself.
SHARES = ("tmpfs", "nfs", "smb", "sshfs")
MADE = ("raid", "crypted", "iscsi", "nvme-tcp")
VOLUMES = SHARES + ("ramdisk", "file") + MADE
PRESENT = ("hardware", "partition")
REMOTE = ("nfs", "smb", "sshfs", "iscsi", "nvme-tcp")
PRIVATE = {"encryption-key", "smb-password", "sshfs-password"}
MEMBER = {"raid-master", "raid-role", "raid-member-failed"}
EXPORTS = {"nvme-tcp-export", "nvme-tcp-server-port", "nvme-tcp-server-nqn", "nvme-tcp-server-allow-host-name", "iscsi-export",
           "iscsi-server-port", "iscsi-server-iqn"}
EDITABLE = ("slot type parent partition-offset partition-size tmpfs-max-size ramdisk-size file-path file-size file-offset "
            "nfs-address nfs-share smb-address smb-share smb-user smb-password ?smb-encryption sshfs-address #sshfs-port sshfs-user "
            "sshfs-password sshfs-path raid-type #raid-device-count raid-chunk-size raid-max-component-size crypted-backend encryption-key "
            "iscsi-address #iscsi-port iscsi-iqn nvme-tcp-address #nvme-tcp-port nvme-tcp-nqn nvme-tcp-host-name "
            "raid-master raid-role ?raid-member-failed ?nvme-tcp-export #nvme-tcp-server-port nvme-tcp-server-nqn "
            "nvme-tcp-server-allow-host-name ?iscsi-export #iscsi-server-port iscsi-server-iqn "
            "mount-point-template ?mount-filesystem ?mount-read-only ?mount-compress ?swap ?disabled comment")
STORED = ("add set remove enable disable", "device raid-uuid " + EDITABLE)
DEFAULTS = {"slot": "", "type": "hardware", "device": "", "mount-point-template": "", "mount-filesystem": True,
            "mount-read-only": False, "mount-compress": False, "swap": False, "disabled": False, "comment": ""}
BELONGS = {"tmpfs": {"tmpfs-max-size"}, "ramdisk": {"ramdisk-size"}, "file": {"file-path", "file-size", "file-offset"},
           "nfs": {"nfs-address", "nfs-share"}, "partition": {"parent", "partition-offset", "partition-size"}, "hardware": set(),
           "smb": {"smb-address", "smb-share", "smb-user", "smb-password", "smb-encryption"},
           "sshfs": {"sshfs-address", "sshfs-port", "sshfs-user", "sshfs-password", "sshfs-path"},
           "raid": {"raid-type", "raid-device-count", "raid-chunk-size", "raid-max-component-size", "raid-uuid"},
           "crypted": {"crypted-backend", "encryption-key"}, "iscsi": {"iscsi-address", "iscsi-port", "iscsi-iqn"},
           "nvme-tcp": {"nvme-tcp-address", "nvme-tcp-port", "nvme-tcp-nqn", "nvme-tcp-host-name"}}
SIZES = {"tmpfs-max-size", "ramdisk-size", "file-size", "file-offset"}
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}")
PLACE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_. -]{0,62}")
OPTIONS = ("nosuid", "nodev", "noexec")
# Every option a file system gets on top of those. The files of a FAT volume have no owner of their own.
MOUNTS = {"ext2": (), "ext3": (), "ext4": ("errors=remount-ro",), "vfat": ("umask=077",), "exfat": ("umask=077",),
          "btrfs": (), "xfs": (), "ntfs": ("umask=077",), "iso9660": ("ro",), "squashfs": ("ro",)}
MAKE = {
    "ext4": (["mkfs.ext4", "-q", "-F"], "-L", 16), "fat32": (["mkfs.vfat", "-F", "32"], "-n", 11),
    "exfat": (["mkfs.exfat"], "-L", 15), "btrfs": (["mkfs.btrfs", "-q", "-f"], "-L", 255), "xfs": (["mkfs.xfs", "-q", "-f"], "-L", 12),
}
WRITES = ("wipe", "wipe-quick", "discard", "discard-secure")
CHECK = {"ext2": ["e2fsck", "-f"], "ext3": ["e2fsck", "-f"], "ext4": ["e2fsck", "-f"], "vfat": ["fsck.vfat"],
         "exfat": ["fsck.exfat"], "btrfs": ["btrfs", "check"], "xfs": ["xfs_repair"]}
ENV = {"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
_seen = {}


def _database():
    import openros_disks
    return openros_disks.DB


def _entries():
    return _database().load()[DISK]


def _types():
    # That module is built on this one.
    import openros_disk_types
    return openros_disk_types


def _place_of(row):
    """What stands for the disk of an entry in the settings: where it is attached, or the entry that makes it."""
    return row["device"] or row[".id"]


def size(value, what="size"):
    """Bytes from a plain number or one with a unit, as in 16M."""
    match = re.fullmatch(r"([0-9]{1,15})([KMGT]?)i?B?", str(value).strip(), re.I)
    if not match:
        raise ValueError("Invalid " + what)
    return int(match[1]) << {"": 0, "K": 10, "M": 20, "G": 30, "T": 40}[match[2].upper()]


def check(rows):
    slots, devices = set(), set()
    for row in rows:
        if row["type"] not in VOLUMES + PRESENT:
            raise ValueError("Unknown disk type")
        if not NAME.fullmatch(row["slot"]):
            raise ValueError("Use a slot name of up to 32 letters, digits, dots, dashes and underscores")
        if row["slot"] in slots or row["device"] and row["device"] in devices:
            raise ValueError("The slot name is in use")
        slots.add(row["slot"])
        devices.add(row["device"])
        if bool(row["device"]) != (row["type"] in PRESENT):
            raise ValueError("Invalid disk entry")
        if row.keys() & (set().union(*BELONGS.values()) - BELONGS[row["type"]]):
            raise ValueError("A setting does not belong to a disk of type " + row["type"])
        if row["mount-point-template"]:
            _place(row["mount-point-template"], {})
        if row["type"] == "tmpfs" and row.get("tmpfs-max-size") and size(row["tmpfs-max-size"]) < 1 << 16:
            raise ValueError("A temporary volume needs 64 KiB or more")
        if row["type"] == "ramdisk" and size(row.get("ramdisk-size") or 0) < 1 << 20:
            raise ValueError("A RAM disk needs a size of 1 MiB or more")
        if row["type"] == "file":
            _parts(row.get("file-path", ""))
            size(row.get("file-size") or 0)
            if size(row.get("file-offset") or 0) % 512:
                raise ValueError("The offset is a multiple of 512")
        if row["type"] == "nfs":
            _address(row.get("nfs-address", ""))
            if not re.fullmatch(r"/[A-Za-z0-9_./@+-]{0,200}", row.get("nfs-share", "")) or ".." in row["nfs-share"]:
                raise ValueError("The share is a path on the server that starts with /")
        if row["type"] == "raid" and not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{8}){3}", row.get("raid-uuid", "")):
            raise ValueError("Invalid disk entry")
        _types().check(row)


def _address(text):
    address = ipaddress.ip_address(text)
    if address.is_unspecified or address.is_multicast or address.is_loopback:
        raise ValueError("Give the address of the server")
    return f"[{address}]" if address.version == 6 else str(address)


def _parts(path):
    parts = path.strip("/").split("/")
    if len(parts) > 8 or not all(PLACE.fullmatch(part) and ".." not in part for part in parts):
        raise ValueError("Give the path of a file in the files directory")
    return parts


# ---- devices ----
def where(name, made=None):
    """A name for the place a disk is attached to. Kernel names change with the order of detection.
    made: the devices of the entries, {kernel name: entry}."""
    path = str((BLOCK / name).resolve())
    number = linux._text(BLOCK / name / "partition")
    if number:
        return where(Path(path).parent.name, made) + "#" + number
    if not name.startswith("loop"):
        made = _types().owners(_entries()) if made is None else made
        if name in made:
            return made[name][".id"]
    if name.startswith("loop"):
        return next((row[".id"] for row in _entries() if row["type"] in ("file", "ramdisk")
                     and str(_backing(row)) == linux._text(BLOCK / name / "loop/backing_file")), "loop:" + name)
    path = re.sub(r"/host\d+", "/host", path.split("/block/")[0])
    return re.sub(r"/(target)?\d+:(?=\d+:\d+)", r"/\1", path)


def _sequence(name):
    """A number that changes when another disk takes the place of a device. Partitions have the one of their disk."""
    path = (BLOCK / name).resolve()
    return linux._text((path.parent if (path / "partition").exists() else path) / "diskseq")


def _tree(name):
    """A disk with its partitions, or one partition."""
    return [name, *sorted(entry.parent.name for entry in (BLOCK / name).resolve().glob("*/partition"))]


def _mountinfo():
    rows = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        before, _, after = line.partition(" - ")
        row, info = before.split(), after.split()
        target = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), row[4])
        rows.append({"device": row[2], "target": target, "options": row[5].split(","), "type": info[0], "source": info[1]})
    return rows


def _own(target):
    return Path(target).parent == files.DIRECTORY


def uses(name, mounts=None):
    """What holds a disk or one of its partitions, apart from the volumes that this module mounted."""
    mounts = _mountinfo() if mounts is None else mounts
    for part in _tree(name):
        sources = {linux._text(BLOCK / part / "dev"), "/dev/" + part}
        if any(sources & {row["device"], row["source"]} and not _own(row["target"]) for row in mounts):
            return "The router uses this disk"
        if next((BLOCK / part / "holders").glob("*"), None):
            return "The disk belongs to an array or another volume"
        if _types().lent(part):
            return "The disk is exported"
    return ""


def _device(name):
    if not re.fullmatch(r"[a-z]{2,8}[a-z0-9]{0,24}|dm-[0-9]{1,6}", name) or not (BLOCK / name / "dev").exists():
        raise ValueError("Choose a disk that is present")
    return "/dev/" + name


def _exclusive(name):
    """The kernel gives an exclusive hold only on a device that nothing has mounted or claimed."""
    device = _device(name)
    reason = uses(name)
    if reason:
        raise ValueError(reason)
    if linux._text(BLOCK / name / "ro") != "0":
        raise ValueError("The disk is read only")
    try:
        return os.open(device, os.O_RDWR | os.O_EXCL | os.O_NOFOLLOW)
    except OSError as exc:
        raise ValueError("The disk is in use or does not answer") from exc


def probe(name):
    """Type, label and identifier of what a device holds. Kept for a moment, as clients ask every second."""
    key = name, _sequence(name), linux._text(BLOCK / name / "size")
    kept = _seen.get(key)
    if kept and time.monotonic() - kept[0] < 10:
        return kept[1]
    data = {}
    if linux._text(BLOCK / name / "size") not in ("", "0"):
        try:
            result = subprocess.run(["blkid", "-p", "-o", "export", _device(name)], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, env=ENV)
            for line in result.stdout[:4096].decode(errors="replace").splitlines():
                field, _, value = line.partition("=")
                data[field] = linux._clean(value.replace("\\ ", " "))
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    if len(_seen) > 64:
        _seen.clear()
    _seen[key] = time.monotonic(), data
    return data


def blank(name):
    """Whether a disk carries no signature of anything. A disk that cannot be read is not blank."""
    try:
        result = subprocess.run(["blkid", "-p", _device(name)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=10, env=ENV)
    except subprocess.SubprocessError:
        return False
    return result.returncode == 2


# ---- mounts ----
def _place(template, facts):
    name = re.sub(r"\[([a-z-]+)\]", lambda m: str(facts.get(m[1], "x" if not facts else "")), template)
    if not PLACE.fullmatch(name) or ".." in name or name.endswith((" ", ".")):
        raise ValueError("The mount point is one name, which may contain [slot], [model], [serial], [fs-label] or [fs-uuid]")
    return name


def _target(row, name=""):
    import openros_disks
    template = row["mount-point-template"] or _database().load()[openros_disks.SETTINGS][0]["default-mount-point-template"]
    info = probe(name) if name else {}
    device = BLOCK / name.split("#")[0] if name else None
    facts = {"slot": row["slot"], "fs-label": info.get("LABEL", ""), "fs-uuid": info.get("UUID", ""),
             "model": linux._text(device / "device/model") if name else "", "serial": linux._text(device / "device/serial") if name else ""}
    return files.DIRECTORY / _place(template, facts)


def _call(args, timeout=30, error="The disk utility reported an error", feed=None):
    # A service that the program leaves behind keeps its output open, so this is a file and not a pipe.
    with tempfile.TemporaryFile(dir="/run") as log:
        try:
            result = subprocess.run(args, input=feed, stdout=log, stderr=subprocess.STDOUT, timeout=timeout, env=ENV,
                                    **({} if feed is not None else {"stdin": subprocess.DEVNULL}))
        except subprocess.TimeoutExpired as exc:
            raise ValueError("The disk or the server does not answer") from exc
        log.seek(0)
        output = log.read(65536)
    lines = [line.strip() for line in output.decode(errors="replace").splitlines() if line.strip() and "dmesg" not in line and line != "Leaving."]
    text = linux._clean(lines[-1], 200) if lines else ""
    if result.returncode:
        problem = ValueError(error + (": " + text.split(": ")[-1] if text else ""))
        problem.output = "\n".join(lines)
        raise problem
    return text


def _mount(target, kind, source, options, work=None):
    """work(target, options) mounts what mount itself cannot."""
    if any(row["target"] == str(target) for row in _mountinfo()):
        return
    files.DIRECTORY.mkdir(mode=0o700, exist_ok=True)
    try:
        target.mkdir(mode=0o700)
    except FileExistsError:
        if target.is_symlink() or not target.is_dir() or any(target.iterdir()):
            raise ValueError("A file or a directory with content has the name of the mount point")
    options = list(dict.fromkeys((*OPTIONS, *options)))
    try:
        if work:
            work(target, options)
        else:
            _call(["mount", "-t", kind, "-o", ",".join(options), "--", source, str(target)], error="The volume was not mounted")
    except ValueError:
        target.rmdir()
        raise


def _unmount(devices=(), target=None):
    numbers = {linux._text(BLOCK / name / "dev") for name in devices}
    names = {"/dev/" + name for name in devices}
    for row in reversed(_mountinfo()):
        if _own(row["target"]) and (row["device"] in numbers or row["source"] in names or row["target"] == str(target)):
            gone = row["source"].startswith("/dev/") and _types().lost(row["source"][5:])
            _call(["umount", *(["--lazy"] if gone else []), "--", row["target"]], error="A program uses files on the disk")
            try:
                os.rmdir(row["target"])
            except OSError:
                pass


def _uptime():
    return float(Path("/proc/uptime").read_text().split()[0])


def _swaps():
    return {Path(line.split()[0]).name for line in linux._text("/proc/swaps").splitlines()[1:]}


def _swap(name, wanted):
    if (name in _swaps()) == wanted:
        return
    if not wanted:
        _call(["swapoff", "--", _device(name)], 120, "The swap space is still needed")
        return
    if probe(name).get("TYPE") != "swap":
        if not blank(name):
            raise ValueError("The disk has content. Wipe it before you use it as swap space")
        os.close(_exclusive(name))
        _call(["mkswap", "--", _device(name)], error="The swap space was not made")
        _seen.clear()
    _call(["swapon", "--discard=once", "--", _device(name)], error="The swap space was not enabled")


# ---- loop devices ----
def _backing(row):
    return MEMORY / row[".id"][1:] if row["type"] == "ramdisk" else files.DIRECTORY.joinpath(*_parts(row["file-path"]))


def _loops():
    return {linux._text(path / "loop/backing_file"): path.name for path in BLOCK.glob("loop*") if (path / "loop").is_dir()}


def _attach(row):
    path = _backing(row)
    if str(path) in _loops():
        return
    wanted = size(row.get("ramdisk-size") or row.get("file-size") or 0)
    if row["type"] == "ramdisk":
        MEMORY.mkdir(mode=0o700, exist_ok=True)
        free = os.sysconf("SC_AVPHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    else:
        if any(parent.is_symlink() for parent in (path, *path.parents)):
            raise ValueError("The path of the file contains a link")
        files.DIRECTORY.mkdir(mode=0o700, exist_ok=True)
        free = shutil.disk_usage(path.parent).free if path.parent.is_dir() else 0
    if not path.exists():
        if not wanted:
            raise ValueError("The file does not exist. Give a size to make it")
        if wanted > free - (32 << 20):
            raise ValueError("Not enough space for this size")
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.posix_fallocate(descriptor, 0, wanted)
        except OSError as exc:
            path.unlink()
            raise ValueError("Not enough space for this size") from exc
        finally:
            os.close(descriptor)
    elif not path.is_file():
        raise ValueError("The path is not a file")
    offset = ["--offset", str(size(row["file-offset"]))] if row.get("file-offset") else []
    _call(["losetup", "--find", "--partscan", *offset, "--", str(path)], error="The file was not attached")


def _detach(row):
    name = _loops().get(str(_backing(row)))
    if name:
        _unmount(_tree(name))
        reason = uses(name)
        if reason:
            raise ValueError(reason)
        _call(["losetup", "--detach", "/dev/" + name], error="The file is still in use")
    if row["type"] == "ramdisk":
        _backing(row).unlink(missing_ok=True)


# ---- state ----
def _names():
    """The kernel name for each stored place."""
    made = _types().owners(_entries())
    return {where(path.name, made): path.name for path in BLOCK.glob("*")
            if not path.name.startswith(("ram", "zram", "fd")) and linux._text(path / "size") not in ("", "0")}


def _failures(update=None):
    from openros_disks import _cached, _store
    data = _cached("volumes")
    if update:
        data.update(update)
        RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
        _store("volumes", {key: value for key, value in data.items() if value})
    return data


def _bring(row, names):
    """Attach and mount one entry."""
    kind, types = row["type"], _types()
    if kind in SHARES:
        if not row["mount-filesystem"]:
            return
        options = ["ro"] if row["mount-read-only"] else []
        if kind == "tmpfs":
            _mount(_target(row), "tmpfs", "tmpfs", [*options, "mode=0700", "size=" + str(size(row.get("tmpfs-max-size") or 64 << 20))])
        elif kind == "nfs":
            types.needed(row, "nfs-address", "nfs-share")
            _mount(_target(row), "nfs", _address(row["nfs-address"]) + ":" + row["nfs-share"],
                   [*options, "soft", "timeo=50", "retrans=2", "nolock"])
        else:
            types.needed(row, *(("smb-address", "smb-share") if kind == "smb" else ("sshfs-address",)))
            _mount(_target(row), kind, "", options, lambda target, all_: types.share(row, target, all_))
        return
    if kind in ("file", "ramdisk"):
        _attach(row)
        device = _loops().get(str(_backing(row)), "")
    elif kind in PRESENT:
        device = names.get(row["device"], "")
    else:
        device = types.up(row, names)
    if not device or types.exported(row):
        return
    if row.get("raid-master"):
        array = next((entry for entry in _entries() if entry[".id"] == row["raid-master"] and not entry["disabled"]), None)
        if array:
            try:
                _bring(array, {**names, _place_of(row): device})
                _failures({array[".id"]: ""})
            except ValueError as exc:
                # A disk that is in the array has done its part, also when the array holds nothing that can be mounted.
                if not isinstance(exc, types.Waiting) and not types.joined(array, device):
                    raise
                _failures({array[".id"]: str(exc)[:200]})
        return
    if _failures().get("ejected:" + device) == _sequence(device):
        return
    if row["swap"]:
        _swap(device, True)
        return
    system = probe(device).get("TYPE")
    if row["mount-filesystem"] and system in MOUNTS and not uses(device):
        options = list(MOUNTS[system])
        if row["mount-read-only"] or linux._text(BLOCK / device / "ro") == "1":
            options = [*(option for option in options if not option.startswith("errors=")), "ro"]
        if row["mount-compress"] and system == "btrfs":
            options.append("compress=zstd")
        if system == "ntfs":
            system = "ntfs3" if "ntfs3" in _known() else "ntfs-3g"
        _mount(_target(row, device), system, "/dev/" + device, options)


def _known():
    """The file systems of the kernel."""
    return {line.split()[-1] for line in linux._text(Path("/proc/filesystems")).splitlines() if line.strip()}


def _release(row, names, master=True):
    """End every use of the disk of an entry. The disk itself stays."""
    types, device = _types(), names.get(_place_of(row))
    if not device:
        return
    if row["type"] in ("iscsi", "nvme-tcp") and types.lost(device):
        # Writes that wait for the server hold up the end of the mount. Without the connection they fail.
        types.cut(row)
    if types.exported(row):
        types.export(names, without=row)
    if row.get("raid-master") and master:
        types.leave(device)
    if device in _swaps():
        _swap(device, False)
    _unmount([device])


def _drop(row, names):
    """Release what an entry holds."""
    if row["type"] in SHARES:
        _unmount(target=_target(row))
        return
    _release(row, names)
    if row["type"] in ("file", "ramdisk"):
        _detach(row)
    elif row["type"] in MADE:
        _types().down(row)


def _yield(entry, after, names):
    """Release only what a change of an entry touches. The content of a volume in memory is gone once it is dropped."""
    changed = {key for key in after.keys() | entry.keys() if (after.get(key) or "") != (entry.get(key) or "")} - {"comment"}
    if not changed:
        return
    place = {"slot", "mount-point-template", "mount-read-only"}
    if entry["type"] == "tmpfs" and changed <= place | {"tmpfs-max-size"} and entry["mount-filesystem"]:
        old, new = _target(entry), _target(after)
        if any(row["target"] == str(old) for row in _mountinfo()):
            if old != new:
                try:
                    new.mkdir(mode=0o700)
                except FileExistsError:
                    raise ValueError("A file or a directory has the name of the mount point") from None
                _call(["mount", "--move", "--", str(old), str(new)], error="The volume was not moved")
                old.rmdir()
            options = ["remount", *OPTIONS, "ro" if after["mount-read-only"] else "rw", "size=" + str(size(after.get("tmpfs-max-size") or 64 << 20))]
            _call(["mount", "-o", ",".join(options), "--", str(new)], error="The volume was not changed")
            return
    if entry["type"] not in SHARES and changed <= place | {"mount-filesystem", "mount-compress", "swap", "encryption-key"} | MEMBER | EXPORTS:
        if "encryption-key" in changed:
            _types().rekey(entry, after, names)
        if changed != {"encryption-key"}:
            _release(entry, names, "raid-master" in changed)
        return
    _drop(entry, names)


def settle():
    """Bring every enabled entry up. The worker repeats it for disks that appear later and servers that return."""
    with provider.locked("disk-volumes"):
        # A file may lie on another volume of the list, an array has its disks and an encrypted disk may lie on an array.
        for row in sorted(_entries(), key=lambda row: {"file": 1, "raid": 2, "crypted": 3}.get(row["type"], 0)):
            if row["disabled"]:
                continue
            try:
                _bring(row, _names())
                message = ""
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                message = str(exc)[:200] if isinstance(exc, ValueError) else "failed"
            if _failures().get(row[".id"], "") != message:
                _failures({row[".id"]: message})
        try:
            _types().export(_names())
            message = ""
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            message = str(exc)[:200] if isinstance(exc, ValueError) else "failed"
        if _failures().get("export", "") != message:
            _failures({"export": message})


def stored():
    return bool(_entries())


# ---- the table ----
# The size of what a server lends is not asked for: a server that is gone would hold up the listing.
AFAR = ("nfs", "nfs4", "cifs", "smb3", "fuse.sshfs")
# The kernel has names of its own for some file systems.
NAMES = {"nfs4": "nfs", "cifs": "smb", "smb3": "smb", "fuse.sshfs": "sshfs", "ntfs3": "ntfs", "fuseblk": "ntfs"}


def rows(present):
    """The disks of the kernel with their partitions, followed by the volumes of the list."""
    entries, names, mounts, swaps = _entries(), _names(), _mountinfo(), _swaps()
    failures, loops, result = _failures(), _loops(), []
    places = {name: place for place, name in names.items()}
    by_place = {row["device"]: row for row in entries if row["type"] in PRESENT}
    made = {names[row[".id"]]: row[".id"] for row in entries if row["type"] in MADE and row[".id"] in names}
    listed = [(row["name"], row, by_place.get(places.get(row["name"], ""), {})) for row in present if row["name"] not in made]
    facts = {row["name"]: {key: value for key, value in row.items() if key != ".id"} for row in present if row["name"] in made}
    for entry in entries:
        if entry["type"] in ("file", "ramdisk"):
            name = loops.get(str(_backing(entry)), "")
            listed.append((name, {"size": linux._integer_attr(BLOCK / name / "size", 512) if name else ""}, entry))
        elif entry["type"] in MADE:
            name = names.get(entry[".id"], "")
            listed.append((name, {**facts.get(name, {}), "size": linux._integer_attr(BLOCK / name / "size", 512) if name else ""}, entry))
        elif entry["type"] in PRESENT and entry["device"] not in names:
            listed.append(("", {"state": "missing"}, entry))
        elif entry["type"] not in PRESENT:
            listed.append(("", {}, entry))
    for name, row, entry in listed:
        whole = {**row, ".id": row.get(".id") or entry[".id"], "name": name or entry["slot"]}
        result.append(_describe(name, whole, entry, mounts, swaps, failures))
        parent = result[-1]
        for part in _tree(name)[1:] if name else ():
            size_, start = (linux._integer_attr(BLOCK / part / key, 512) for key in ("size", "start"))
            result.append(_describe(part, {
                ".id": files._id("disk", part), "name": part, "size": size_, "parent": parent["name"], "partition-offset": start,
                "partition-size": size_, "partition-number": linux._integer_attr(BLOCK / part / "partition"), "partition": True,
                "read-only": linux._text(BLOCK / part / "ro") == "1",
            }, by_place.get(places.get(part, ""), {}), mounts, swaps, failures))
    slots = {}
    for row in result:
        row["_place"] = row["_place"] or places.get(row["_device"], "")
        slots[row["_place"]] = row["slot"]
    backends = {row.get("crypted-backend") for row in entries}
    for row in result:
        row["encrypted"] = row["_place"] in backends
        # An item that is gone leaves its number, as in any other list.
        for key in ("raid-master", "crypted-backend"):
            if row.get(key):
                row[key] = slots.get(row[key], row[key])
    return result


def _describe(name, row, entry, mounts, swaps, failures):
    known = entry.get("type") in PRESENT
    row = {**row, **{key: entry[key] for key in entry if key not in {".id", "device", *PRIVATE, *(("type",) if known else ())}}}
    row.setdefault("disabled", False)
    row.setdefault("mount-filesystem", False)
    row["_device"], row["_place"] = name, _place_of(entry) if entry else ""
    row["default-slot"] = name
    row["slot"] = entry.get("slot") or name
    row["kind"] = entry["type"] if entry else "partition" if row.get("partition") else "hardware"
    row.setdefault("type", row["kind"])
    info, number = probe(name) if name else {}, linux._text(BLOCK / name / "dev") if name else ""
    found = [m for m in mounts if name and (m["device"] == number or m["source"] == "/dev/" + name)
             or not name and entry and m["type"] in ("tmpfs", *AFAR) and _own(m["target"])
             and m["target"] == str(_target(entry))]
    where_ = next((m["target"] for m in found if _own(m["target"])), found[0]["target"] if found else "")
    whole = info.get("USAGE", "filesystem") == "filesystem"
    row.update({
        "label": info.get("LABEL", "") if whole else "", "uuid": info.get("UUID", "") if whole else "",
        "fs": NAMES.get(found[0]["type"], found[0]["type"]) if found else info.get("TYPE", "") if whole else "",
        "mount-point": where_, "mounted": bool(found), "block-device": bool(name), "swap-enabled": name in swaps,
        "guid-partition-table": info.get("PTTYPE") == "gpt", "raid-member": info.get("TYPE") == "linux_raid_member",
        # A place for a disk with none in it. A disk without a file system is not empty in this sense.
        "empty": row["kind"] in PRESENT and not name,
        "ejected": bool(name) and failures.get("ejected:" + name) == _sequence(name),
    })
    if where_ and _own(where_) and found[0]["type"] not in AFAR:
        volume = os.statvfs(where_)
        row["size"] = row.get("size") or volume.f_blocks * volume.f_frsize
        row["free"] = volume.f_bavail * volume.f_frsize
        row["use"] = round(100 * (volume.f_blocks - volume.f_bfree) / max(1, volume.f_blocks))
    row.update(_types().facts(entry, name))
    problem = failures.get(entry.get(".id"), "") or (failures.get("export", "") if _types().exported(entry) else "")
    row["state"] = ("disabled" if entry.get("disabled") else "ejected" if row["ejected"] else problem or row.get("state")
                    or ("mounted" if found else "present" if name else "not mounted"))
    return row


# ---- changes ----
def change(verb, attrs, table):
    """table: the rows as the menu shows them."""
    attrs = dict(attrs)
    ref = attrs.pop(".id", None)
    row = next((item for item in table if item[".id"] == ref), None)
    if verb != "add" and row is None:
        raise ValueError("No such disk")
    with provider.locked("disk-volumes"):
        attrs = {key: "" if key in ("raid-master", "crypted-backend", "raid-max-component-size") and value == "none" else value
                 for key, value in attrs.items()}
        entry = next((item for item in _entries() if row and (item[".id"] == ref or item["type"] in PRESENT
                      and row["_device"] and item["device"] == where(row["_device"]))), None)
        if verb == "add":
            return _add(attrs, table)
        if verb == "remove":
            return _remove(row, entry)
        fixed = attrs.keys() & {"type", "parent", "partition-offset", "partition-size"}
        if fixed:
            raise ValueError("The type and the place of a disk are fixed. Remove it and add another")
        if any(attrs.get("slot") in (item["slot"], item["name"]) for item in table if item is not row) and attrs.get("slot"):
            raise ValueError("The slot name is in use")
        _linked(attrs, entry or {"type": row["kind"]}, table)
        if entry is None:
            if verb == "enable":
                return {".id": ref}
            values = {**attrs, "disabled": True} if verb == "disable" else attrs
            wanted = {"slot": row["slot"], "type": row["kind"], "device": where(row["_device"]), "mount-filesystem": False, **values}
            return _save("add", wanted, None, ref)
        return _save(verb, attrs, entry, ref)


def _linked(attrs, entry, table):
    """Find the disks that a change names, and refuse what a disk that holds data cannot take back."""
    types, entries = _types(), _entries()
    if attrs.get("crypted-backend"):
        backend = next((row for row in table if row["slot"] == attrs["crypted-backend"]), None)
        if backend is None or not backend["_place"] or backend["kind"] in SHARES or backend["_place"] == entry.get(".id"):
            raise ValueError("Choose the disk that is encrypted")
        attrs["crypted-backend"] = backend["_place"]
    if entry["type"] == "raid" and attrs.keys() & (BELONGS["raid"] - {"raid-uuid"}):
        if types.device(entry) or any((types.superblock(name) or ("",))[0] == entry["raid-uuid"] for _, name in types.members(entry, _names())):
            raise ValueError("The array has data. Only a new one can have another type or size")
    if "raid-master" in attrs and not attrs["raid-master"]:
        attrs.update({"raid-role": "", "raid-member-failed": False} if entry.get("raid-master") else {})
    elif not entry.get("raid-master") and not any(attrs.get(key) not in ("", None, False, "false", "no") for key in MEMBER):
        for key in attrs.keys() & MEMBER:
            del attrs[key]
    elif attrs.keys() & MEMBER:
        if entry["type"] in SHARES:
            raise ValueError("Only a disk can be part of an array")
        array = next((row for row in table if row["slot"] == attrs.get("raid-master")), None) if "raid-master" in attrs else \
            next((row for row in table if row[".id"] == entry.get("raid-master")), None)
        if array is None or array["kind"] != "raid" or array[".id"] == entry.get(".id"):
            raise ValueError("Choose the array in raid-master")
        array = next(row for row in entries if row[".id"] == array[".id"])
        same = entry.get("raid-master") == array[".id"]
        if "raid-role" in attrs and same and attrs["raid-role"] != entry.get("raid-role") and types.device(array):
            raise ValueError("The place in an array that runs is fixed. Take the disk out first")
        if "raid-role" in attrs or not same:
            attrs["raid-role"] = types.role(array, {row.get("raid-role") for row in entries if row.get("raid-master") == array[".id"]
                                                    and row[".id"] != entry.get(".id")}, attrs.get("raid-role"))
        attrs["raid-master"] = array[".id"]


def _save(verb, attrs, entry, ref=None):
    """Release the entry as it was, store the change and bring the entry up. A failure restores the former state."""
    db, names = _database(), _names()

    def apply(tables, previous):
        if entry and not entry["disabled"]:
            _yield(entry, next(item for item in tables[DISK] if item[".id"] == entry[".id"]), names)
    result = db.change(DISK, verb, _typed(attrs) if entry is None else {".id": entry[".id"], **_typed(attrs)}, apply=apply)
    row = next((item for item in _entries() if item[".id"] == result[".id"]), None)
    try:
        if row and not row["disabled"]:
            _bring(row, names)
            names = _names()
            for other in _entries():
                if other.get("crypted-backend") == _place_of(row) and not other["disabled"]:
                    _bring(other, names)
                    names = _names()
        _types().export(names)
        _failures({result[".id"]: "", "export": ""})
        if entry and any(entry.get(key) != row.get(key) for key in ("sshfs-address", "sshfs-port")):
            _types().forget(entry)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        if row["type"] in REMOTE or isinstance(exc, _types().Waiting):
            # The server or the other disk may be there later. The entry stays, says what is wrong, and is tried again.
            _failures({result[".id"]: str(exc)[:200] if isinstance(exc, ValueError) else "failed"})
            _worker()
            return {".id": ref or result[".id"]}
        if entry is None:
            db.change(DISK, "remove", {".id": result[".id"]})
        else:
            db.change(DISK, "set", {**{key: type(value)() for key, value in row.items() if key not in entry}, **entry})
            if not entry["disabled"]:
                try:
                    _bring(entry, names)
                except (ValueError, OSError, subprocess.SubprocessError):
                    pass
        raise exc if isinstance(exc, ValueError) else ValueError("The disk operation failed") from exc
    _worker()
    return {".id": ref or result[".id"]}


def _typed(attrs):
    from openros_sections import _validate, fields
    attrs = {key: str(size(value)) if key in SIZES and value else value for key, value in attrs.items()}
    return _validate({"fields": fields(STORED[1])}, attrs)


def _worker():
    import openros_disks
    openros_disks.boot()


def _add(attrs, table):
    kind = attrs.setdefault("type", "tmpfs")
    if kind not in VOLUMES + ("partition",):
        raise ValueError("A disk of this type appears when it is attached" if kind == "hardware" else "Unknown disk type")
    if kind == "partition":
        return _partition(attrs, table)
    taken = {name for row in table for name in (row["slot"], row["name"])}
    if not attrs.get("slot"):
        attrs["slot"] = next(f"{kind}{n}" for n in range(1, 1000) if f"{kind}{n}" not in taken)
    if attrs["slot"] in taken:
        raise ValueError("The slot name is in use")
    attrs = {key: value for key, value in attrs.items() if value != "" or key in DEFAULTS}
    if kind == "raid":
        attrs = {"raid-type": "0", "raid-device-count": "2", **attrs, "raid-uuid": _types().new_uuid()}
    _linked(attrs, {"type": "" if kind == "raid" else kind}, table)
    return _save("add", {key: value for key, value in attrs.items() if value != "" or key in DEFAULTS}, None)


def _wait(condition):
    for _ in range(50):
        found = condition()
        if found:
            return found
        time.sleep(0.1)
    raise ValueError("The kernel did not take over the partition table")


def _partition(attrs, table):
    wanted = attrs.pop("parent", "")
    parent = next((row for row in table if wanted in (row["name"], row["slot"]) and row["_device"]), None)
    if parent is None or parent.get("partition"):
        raise ValueError("Choose the disk that gets the partition")
    name, info = parent["_device"], probe(parent["_device"])
    if info.get("TYPE"):
        raise ValueError("The disk has a file system. Wipe it before you make partitions")
    start, length = (size(attrs.pop(key, 0) or 0) for key in ("partition-offset", "partition-size"))
    if start % 512 or length % 512:
        raise ValueError("The offset and the size are multiples of 512")
    _unmount(_tree(name)[1:])
    os.close(_exclusive(name))
    before = set(_tree(name))
    script = ("" if info.get("PTTYPE") else "label: gpt\n") + ",".join(
        ([f"start={start // 512}"] if start else []) + ([f"size={length // 512}"] if length else []) + ["type=linux"]) + "\n"
    try:
        _call(["sfdisk", "--wipe", "never", *(["--append"] if info.get("PTTYPE") else []), "--", _device(name)], 60,
              "The partition was not made", script.encode())
        _seen.clear()
        part = _wait(lambda: next(iter(set(_tree(name)) - before), None))
    finally:
        for row in _entries():
            if row["type"] == "partition" and not row["disabled"]:
                try:
                    _bring(row, _names())
                except (ValueError, OSError):
                    pass
    if attrs.keys() - {"type"}:
        _save("add", {"slot": part, "mount-filesystem": True, **attrs, "device": where(part)}, None)
    return {".id": files._id("disk", part)}


def _remove(row, entry):
    if row["kind"] == "hardware":
        if row["_device"]:
            raise ValueError("A disk that is attached stays in the list. Eject it instead")
        _database().change(DISK, "remove", {".id": entry[".id"]})
        return {".id": row[".id"], "removed": True}
    if row["kind"] == "partition" and row["_device"]:
        name = row["_device"]
        parent = (BLOCK / name).resolve().parent.name
        _unmount([name])
        os.close(_exclusive(name))
        _call(["sfdisk", "--delete", "--no-reread", "--force", _device(parent), str(row["partition-number"])], 60,
              "The partition was not removed")
        _call(["partx", "--delete", "--nr", str(row["partition-number"]), _device(parent)], error="The kernel still uses the partition")
        _seen.clear()
    if entry:
        if not entry["disabled"] and row["kind"] != "partition":
            _drop(entry, _names())
        _database().change(DISK, "remove", {".id": entry[".id"]})
        _failures({entry[".id"]: ""})
        _types().forget(entry)
    return {".id": row[".id"], "removed": True}


# ---- commands ----
def action(verb, row):
    if verb == "scan":
        for path in Path("/sys/class/scsi_host").glob("host*/scan"):
            path.write_text("- - -")
        _failures({key: "" for key in _failures() if key.startswith("ejected:")})
        settle()
        return {}
    name = row["_device"]
    if verb == "eject-drive":
        if not name or row.get("partition"):
            raise ValueError("Choose a whole disk")
        with provider.locked("disk-volumes"):
            for part in _tree(name):
                if part in _swaps():
                    _swap(part, False)
            _unmount(_tree(name))
            reason = uses(name)
            if reason:
                raise ValueError(reason)
            os.sync()
            _failures({"ejected:" + part: _sequence(part) for part in _tree(name)})
        return {}
    if verb == "trim":
        if not row["mounted"] or not _own(row["mount-point"]):
            raise ValueError("Only a mounted volume can be trimmed")
        return {"output": _call(["fstrim", "-v", "--", row["mount-point"]], 300, "The disk cannot trim")}
    path = BLOCK / name / "md/sync_action"
    if not name or not path.exists():
        raise ValueError("The disk is not a RAID array")
    path.write_text("check" if verb == "scrub" else "idle")
    return {}


def _run(args, stopped, say, allowed=(0,)):
    """Run a utility to its end and pass its lines on. It ends early when the client stops the command."""
    with tempfile.TemporaryFile(dir="/run") as log:
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, env=ENV)
        while process.poll() is None:
            if stopped.wait(0.2):
                process.terminate()
                process.wait(10)
                raise ValueError("The command was stopped")
        log.seek(0)
        for line in re.split(r"[\r\n]+", log.read(65536).decode(errors="replace"))[-200:]:
            if line.strip():
                say(linux._clean(line, 200))
    if process.returncode not in allowed:
        raise ValueError(f"{args[0]} ended with status {process.returncode}")
    return process.returncode


def _held(name, work):
    """Do something to a disk while nothing has it mounted, then mount it again."""
    with provider.locked("disk-volumes"):
        _unmount(_tree(name))
        try:
            os.close(_exclusive(name))
            return work()
        finally:
            _seen.clear()
            names = _names()
            for row in _entries():
                if not row["disabled"] and names.get(_place_of(row), "") in _tree(name):
                    try:
                        _bring(row, names)
                    except (ValueError, OSError, subprocess.SubprocessError) as exc:
                        _failures({row[".id"]: str(exc)[:200]})


def format(row, kind, label, table, say, stopped):
    """Make a file system on a disk or erase it. table: put it into a partition of an MBR table."""
    name = row["_device"]
    if not name:
        raise ValueError(f"{row['slot']} is not a block device")
    if kind == "xfs" and "xfs" not in _known():
        raise ValueError("This kernel has no XFS")
    if kind not in MAKE and kind not in WRITES:
        raise ValueError("Choose a file system")
    if label and (kind not in MAKE or not re.fullmatch(r"[A-Za-z0-9_. -]+", label) or len(label) > MAKE[kind][2]):
        raise ValueError("This label does not fit the file system")
    if table and (kind not in MAKE or row.get("partition")):
        raise ValueError("A partition table goes on a whole disk that gets a file system")
    device = _device(name)

    def work():
        say("Erasing the old signatures")
        for part in reversed(_tree(name)):
            if kind != "discard-secure":
                _run(["wipefs", "--all", "--force", "/dev/" + part], stopped, lambda line: None)
        if not row.get("partition") and len(_tree(name)) > 1:
            _call(["partx", "--delete", device], error="The kernel still uses a partition")
        if kind == "wipe":
            _zero(name, say, stopped)
        elif kind.startswith("discard"):
            _run(["blkdiscard", "--force", *(["--secure"] if kind == "discard-secure" else []), device], stopped, say)
        elif kind in MAKE:
            target = device
            if table:
                code = {"fat32": "c", "exfat": "7"}.get(kind, "83")
                _call(["sfdisk", "--wipe", "always", "--", device], 60, "The partition table was not made",
                      f"label: dos\ntype={code}\n".encode())
                target = "/dev/" + _wait(lambda: next(iter(_tree(name)[1:]), None))
            args, option, _ = MAKE[kind]
            say("Making " + kind)
            _run([*args, *([option, label] if label else []), target], stopped, say)
            return Path(target).name
        return ""
    made = _held(name, work)
    if not row.get("partition"):
        with provider.locked("disk-volumes"):
            for entry in _entries():
                if entry["device"].startswith(where(name) + "#") and entry["device"] not in _names():
                    _database().change(DISK, "remove", {".id": entry[".id"]})
    if made:
        # A volume that was formatted here is mounted, as long as its entry does not say otherwise.
        with provider.locked("disk-volumes"):
            place = where(made)
            if place.startswith("*") and "#" not in place:
                entry = next(item for item in _entries() if item[".id"] == place)
                _bring(entry, _names())
            elif not any(item["device"] == place for item in _entries()):
                _save("add", {"slot": row["slot"] if made == name else made, "device": place,
                              "type": "hardware" if made == name and not row.get("partition") else "partition"}, None)
    say("Done")


def _zero(name, say, stopped):
    total, done, block, shown = linux._integer_attr(BLOCK / name / "size", 512), 0, bytes(4 << 20), -1
    descriptor = _exclusive(name)
    try:
        while done < total:
            if stopped.is_set():
                raise ValueError("The command was stopped")
            done += os.write(descriptor, block[:total - done])
            if (percent := 100 * done // total) >= shown + 5:
                os.fdatasync(descriptor)
                shown = percent
                say(f"{percent}% erased")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def inspect(row, repair, say, stopped):
    """Check a file system. Only a repair writes to it."""
    name = row["_device"]
    kind = probe(name).get("TYPE") if name else ""
    if kind not in CHECK:
        raise ValueError(f"{row['slot']} has no file system that can be checked")
    if repair and kind == "btrfs":
        raise ValueError("Btrfs repairs itself from its copies. Scrub it instead")
    if kind == "btrfs":
        args = [*CHECK[kind], "--readonly"]
    elif kind == "xfs":
        args = [*CHECK[kind], *([] if repair else ["-n"])]
    else:
        args = [*CHECK[kind], "-y" if repair and kind != "vfat" else "-a" if repair else "-n"]
    device = _device(name)

    def work():
        status = _run([*args, device], stopped, say, (0, 1, 2, 4))
        say("No errors found" if not status else "Errors were corrected" if repair and status < 4 else "The file system has errors")
    _held(name, work)


def copy(source, target, offsets, length, say, stopped):
    """Copy bytes from one disk to another. The target must not be in use."""
    if not source["_device"] or not target["_device"]:
        raise ValueError("Choose two block devices")
    if source["_device"] == target["_device"] or target["_device"] in _tree(source["_device"]) or \
            source["_device"] in _tree(target["_device"]):
        raise ValueError("Choose two different disks")
    first, second = (linux._integer_attr(BLOCK / row["_device"] / "size", 512) for row in (source, target))
    total = length or first - offsets[0]
    if total <= 0 or offsets[0] + total > first or offsets[1] + total > second:
        raise ValueError("The range does not fit on the disks")

    def work():
        done, begin = 0, time.monotonic()
        reader = os.open(_device(source["_device"]), os.O_RDONLY | os.O_NOFOLLOW)
        try:
            writer = _exclusive(target["_device"])
            try:
                while done < total:
                    if stopped.is_set():
                        raise ValueError("The command was stopped")
                    chunk = os.pread(reader, min(4 << 20, total - done), offsets[0] + done)
                    if not chunk:
                        raise ValueError("The source ended early")
                    view = memoryview(chunk)
                    while view:
                        count = os.pwrite(writer, view, offsets[1] + done)
                        done, view = done + count, view[count:]
                    say(f"{done >> 20} of {total >> 20} MiB, {100 * done // total}%")
                os.fsync(writer)
            finally:
                os.close(writer)
        finally:
            os.close(reader)
        say(f"Copied {done} bytes in {time.monotonic() - begin:.1f} s")
    _held(target["_device"], work)


def discover(address, port, host, stopped):
    """Ask an NVMe over TCP server for the names it offers."""
    import json
    server = str(ipaddress.ip_address(address))
    if host and not re.fullmatch(r"nqn\.[A-Za-z0-9_.:-]{1,218}", host):
        raise ValueError("The host name starts with nqn.")
    # The name in the image is the same on every router. Each one needs its own.
    from openros_disk_types import own_host
    host = host or own_host()
    args = ["nvme", "discover", "--transport=tcp", "--traddr=" + server, "--trsvcid=" + str(port or 8009), "--output-format=json",
            "--ctrl-loss-tmo=5", "--hostnqn=" + host]
    lines = []
    try:
        _run(args, stopped, lines.append)
        records = json.loads("".join(lines)).get("records", [])
    except (ValueError, AttributeError):
        raise ValueError("The server did not answer") from None
    return [linux._clean(str(item.get("subnqn", "")), 223) for item in records[:200]]
