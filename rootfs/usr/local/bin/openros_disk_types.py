# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Volumes of the Disks menu that are made of other disks or come from a server, and disks lent to other machines.

RAID arrays (mdadm), encrypted disks (LUKS2), iSCSI and NVMe over TCP become a block device. SMB and SSH shares are
mounted as they are. An export makes a disk of this router one of another machine. Only a disk without any known
content is taken into a new array or encrypted, and only the volumes that this module made are ever released.
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
import time

import openros_extras as linux
import openros_system_disks as volumes

BLOCK = volumes.BLOCK
ARRAYS = Path("/run/mdadm/map")
HOSTS = Path("/etc/openros/disk-hosts")
CONFIG = Path("/sys/kernel/config")
SESSIONS = Path("/sys/class/iscsi_session")
FABRICS = Path("/sys/class/nvme")
# The levels of an array: what the listing calls them, the fewest disks and whether data is spread in chunks.
LEVELS = {"0": ("RAID0 striped", 2, True), "1": ("RAID1 mirrored", 2, False), "4": ("RAID4 1-parity-disk", 3, True),
          "5": ("RAID5 1-parity-disk", 3, True), "6": ("RAID6 2-parity-disks", 4, True), "linear": ("RAID linear", 2, False)}
CHUNKS = ("64K", "128K", "256K", "512K", "1M", "2M", "4M")
PORTS = {"iscsi-port": 3260, "nvme-tcp-port": 4420, "sshfs-port": 22, "iscsi-server-port": 3260, "nvme-tcp-server-port": 4420}
NQN = re.compile(r"nqn\.[A-Za-z0-9_.:-]{1,218}")
IQN = re.compile(r"(?:iqn\.[0-9]{4}-[0-9]{2}\.[a-z0-9.-]{1,120}(?::[A-Za-z0-9_.:-]{1,90})?|eui\.[0-9A-Fa-f]{16}|naa\.[0-9A-Fa-f]{16,32})")
HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
PERSON = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}")
SHARE = re.compile(r"[A-Za-z0-9_$][A-Za-z0-9_$ .-]{0,79}(?:/[A-Za-z0-9_$][A-Za-z0-9_$ .-]{0,79}){0,8}")
OWN = "2026-01.net.openros:"
DISCOVERY = "nqn.2014-08.org.nvmexpress.discovery"


class Waiting(ValueError):
    """The entry is complete later: a value is not set yet, or another disk is not there. It stays, with this as its state."""


# ---- settings ----
def port(row, key):
    return int(row.get(key) or PORTS[key])


def check(row):
    if any(not 0 <= int(row.get(key) or 0) <= 65535 for key in PORTS):
        raise ValueError("A port is 1 to 65535")
    for key in ("smb-address", "iscsi-address", "nvme-tcp-address"):
        if row.get(key):
            volumes._address(row[key])
    for key in volumes.PRIVATE:
        if len(row.get(key) or "") > 512 or any(c in (row.get(key) or "") for c in "\0\r\n"):
            raise ValueError("A password or key is one line of up to 512 characters")
    if row["type"] == "raid":
        level = row.get("raid-type") or "0"
        if level not in LEVELS:
            raise ValueError("Choose the RAID type 0, 1, 4, 5 or 6")
        if not LEVELS[level][1] <= int(row.get("raid-device-count") or 0) <= 64:
            raise ValueError(f"RAID {level} requires raid-device-count >= {LEVELS[level][1]}")
        if row.get("raid-chunk-size") and row["raid-chunk-size"] not in CHUNKS:
            raise ValueError("Choose a chunk size from 64K to 4M")
        if row.get("raid-max-component-size") not in (None, "", "none") and volumes.size(row["raid-max-component-size"]) < 1 << 20:
            raise ValueError("A component needs 1 MiB or more")
    if row.get("raid-role") and row["raid-role"] != "spare" and not re.fullmatch(r"[0-9]{1,2}", row["raid-role"]):
        raise ValueError("The role is spare or the number of the disk in the array")
    for key, pattern in (("iscsi-iqn", IQN), ("iscsi-server-iqn", IQN), ("nvme-tcp-nqn", NQN), ("nvme-tcp-server-nqn", NQN),
                         ("smb-user", PERSON), ("sshfs-user", PERSON), ("smb-share", SHARE)):
        if row.get(key) and not pattern.fullmatch(row[key]):
            raise ValueError("Invalid " + key)
    for key in ("nvme-tcp-host-name", "nvme-tcp-server-allow-host-name"):
        if row.get(key) and not NQN.fullmatch(row[key]) and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", row[key]):
            raise ValueError("Invalid " + key)
    if row.get("sshfs-address") and not HOST.fullmatch(row["sshfs-address"]):
        ipaddress.IPv6Address(row["sshfs-address"])
    if not re.fullmatch(r"[^\0-\x1f]{0,200}", row.get("sshfs-path") or ""):
        raise ValueError("Invalid sshfs-path")
    if sum(bool(row.get(key)) for key in ("iscsi-export", "nvme-tcp-export", "swap")) > 1:
        raise ValueError("Only one of iscsi-export, nvme-tcp-export or swap at the same time")


def needed(row, *keys):
    for key in keys:
        if not row.get(key):
            raise Waiting(key + " is not set")


# ---- which device belongs to which entry ----
def _arrays():
    """{uuid: kernel name} of the arrays, from the list that mdadm keeps. It has the bytes of each word the other way round."""
    found = {}
    for line in linux._text(ARRAYS).splitlines():
        words = line.split()
        if len(words) >= 3 and (BLOCK / words[0] / "md").is_dir():
            found["".join(bytes.fromhex(word)[::-1].hex() for word in words[2].split(":"))] = words[0]
    return found


def _luns(session):
    """The disks of an iSCSI session, by their number."""
    found = [(int(path.parent.parent.name.rpartition(":")[2]), path.name) for path in (session / "device").resolve().glob("target*/*/block/*")]
    return [name for _, name in sorted(found)]


def owners(entries):
    """{kernel name: entry} for the block devices that entries of this module made."""
    kinds, found = {row["type"] for row in entries}, {}
    if "crypted" in kinds:
        names = {linux._text(path / "dm/name"): path.name for path in BLOCK.glob("dm-*")}
        found.update({names[_mapping(row)]: row for row in entries if row["type"] == "crypted" and _mapping(row) in names})
    if "raid" in kinds:
        arrays = _arrays()
        found.update({arrays[key]: row for row in entries if row["type"] == "raid" and (key := row["raid-uuid"].replace("-", "")) in arrays})
    if "iscsi" in kinds:
        for session in SESSIONS.glob("session*"):
            row = next((row for row in entries if row["type"] == "iscsi" and row.get("iscsi-iqn") == linux._text(session / "targetname")), None)
            if row and (disks := _luns(session)):
                found[disks[0]] = row
    if "nvme-tcp" in kinds:
        for path in FABRICS.glob("nvme*"):
            row = next((row for row in entries if row["type"] == "nvme-tcp" and linux._text(path / "transport") == "tcp"
                        and row.get("nvme-tcp-nqn") == linux._text(path / "subsysnqn")), None)
            spaces = sorted(space.name for space in path.glob("nvme*n*") if (BLOCK / space.name).exists())
            if row and spaces:
                found[spaces[0]] = row
    return found


def device(row):
    return next(iter(owners([row])), "")


def _found(row):
    """The device of an entry that was just made."""
    for _ in range(50):
        if name := device(row):
            volumes._seen.clear()
            return name
        time.sleep(0.1)
    raise ValueError("The kernel shows no disk for this entry")


# ---- encryption ----
def _mapping(row):
    return "openros-" + row[".id"][1:]


# The time and the memory that each try of a key costs.
COST = ("--pbkdf-memory", "131072", "--iter-time", "1000")


def _crypted(row, names):
    needed(row, "crypted-backend", "encryption-key")
    backend = names.get(row["crypted-backend"])
    if not backend:
        raise Waiting("the disk below is not there")
    key, path = row["encryption-key"].encode(), "/dev/" + backend
    os.close(volumes._exclusive(backend))
    volumes._seen.clear()
    if volumes.probe(backend).get("TYPE") != "crypto_LUKS":
        if not volumes.blank(backend):
            raise ValueError("The disk below has content. Wipe it before you encrypt it")
        # The header takes 16 MiB. A small disk gets a small one.
        small = ["--luks2-metadata-size", "16k", "--luks2-keyslots-size", "256k"] if linux._integer_attr(BLOCK / backend / "size", 512) < 256 << 20 else []
        volumes._call(["cryptsetup", "luksFormat", "--type", "luks2", "--batch-mode", *COST, "--key-file", "-", *small, "--", path],
                      120, "The disk was not encrypted", key)
        volumes._seen.clear()
    volumes._call(["cryptsetup", "open", "--type", "luks", "--key-file", "-", "--", path, _mapping(row)], 120, "The key does not open the disk", key)
    return _found(row)


def rekey(before, after, names):
    """Give an encrypted disk its new key. The data stays as it is."""
    backend = names.get(before.get("crypted-backend"), "")
    if not backend or not before.get("encryption-key") or not after.get("encryption-key") or volumes.probe(backend).get("TYPE") != "crypto_LUKS":
        return
    ends = [os.pipe(), os.pipe()]
    try:
        for (_, write), row in zip(ends, (before, after)):
            os.write(write, row["encryption-key"].encode())
            os.close(write)
        result = subprocess.run(["cryptsetup", "luksChangeKey", "--batch-mode", *COST, "--key-file", f"/proc/self/fd/{ends[0][0]}", "--", "/dev/" + backend,
                                 f"/proc/self/fd/{ends[1][0]}"], pass_fds=[read for read, _ in ends], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=120, env=volumes.ENV)
    finally:
        for read, _ in ends:
            os.close(read)
    if result.returncode:
        raise ValueError("The key of the disk was not changed")


# ---- arrays ----
def new_uuid():
    text = secrets.token_hex(16)
    return "-".join(text[at:at + 8] for at in range(0, 32, 8))


def _part_of(md, name):
    """What the array says of one of its disks: (slot, state), or None."""
    path = BLOCK / md / "md" / ("dev-" + name)
    return (linux._text(path / "slot"), linux._text(path / "state")) if md and path.is_dir() else None


def joined(array, name):
    return bool(_part_of(device(array), name))


def superblock(name):
    """The array that a disk is or was part of: its uuid, its level, the number of its disks, the place in it and the chunk size."""
    if volumes.probe(name).get("TYPE") != "linux_raid_member":
        return None
    result = subprocess.run(["mdadm", "--examine", "/dev/" + name], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=10, env=volumes.ENV)
    data = dict(line.strip().split(" : ", 1) for line in result.stdout.decode(errors="replace").splitlines() if " : " in line)
    return (data.get("Array UUID", "").split(" ")[0].replace(":", "-"), data.get("Raid Level", "").removeprefix("raid"), data.get("Raid Devices", ""),
            data.get("Device Role", "").removeprefix("Active device "), data.get("Chunk Size", ""))


def members(row, names):
    """The enabled entries that belong to an array and are there: [(entry, kernel name)]."""
    return [(entry, name) for entry in volumes._entries() if entry.get("raid-master") == row[".id"] and not entry["disabled"]
            and (name := names.get(entry["device"] or entry[".id"]))]


def _mdadm(*args, error="The array was not changed"):
    return volumes._call(["mdadm", *args], 60, error)


def _free_array():
    return next(f"/dev/md{number}" for number in range(128) if not (BLOCK / f"md{number}").exists())


def _join(row, md, entry, name):
    known = superblock(name)
    _takes(row, entry, name, known)
    if known:
        try:
            _mdadm("--manage", "/dev/" + md, "--re-add", "/dev/" + name)
            return
        except ValueError:
            pass
    _mdadm("--manage", "/dev/" + md, "--add", "/dev/" + name, error=f"{entry['slot']} did not join the array")


def _takes(row, entry, name, known):
    """An array takes a disk without content, or one that was in it before."""
    if known and known[0] != row["raid-uuid"] or not known and not volumes.blank(name):
        raise ValueError(f"{entry['slot']} has content. Wipe it before it joins the array")
    os.close(volumes._exclusive(name))


def _raid(row, names):
    parts, md, count = members(row, names), device(row), int(row["raid-device-count"])
    good = [(entry, name) for entry, name in parts if not entry.get("raid-member-failed")]
    if md:
        for entry, name in parts:
            within = _part_of(md, name)
            if entry.get("raid-member-failed") and within:
                leave(name)
            elif not entry.get("raid-member-failed") and not within:
                _join(row, md, entry, name)
        volumes._seen.clear()
        return md
    if not good:
        raise Waiting("clear")
    known = [name for _, name in good if (superblock(name) or ("",))[0] == row["raid-uuid"]]
    if known:
        if len(known) < count and volumes._uptime() < 60:
            # Disks appear one after the other. An array that starts too early has to be repaired.
            raise Waiting("waiting for the other disks")
        _mdadm("--assemble", _free_array(), "--run", "--uuid=" + row["raid-uuid"].replace("-", ":"), *("/dev/" + name for name in known),
               error="The array did not start")
        md = _found(row)
        return _raid(row, names) if len(known) < len(good) else md
    places = {entry["raid-role"]: name for entry, name in good if entry.get("raid-role")}
    order = [places.get(str(number)) for number in range(count)]
    if None in order:
        raise Waiting("inactive")
    level = row.get("raid-type") or "0"
    if level == "linear":
        raise ValueError("This kernel has no linear arrays")
    spares = [name for _, name in good if name not in order] if level != "0" else []
    for entry, name in good:
        _takes(row, entry, name, superblock(name))
    limit = row.get("raid-max-component-size")
    _mdadm("--create", _free_array(), "--run", "--metadata=1.2", "--homehost=any", "--name=openros", "--uuid=" + row["raid-uuid"].replace("-", ":"),
           "--level=" + level, f"--raid-devices={count}", *([f"--spare-devices={len(spares)}"] if spares else []),
           *(["--chunk=" + (row.get("raid-chunk-size") or "1M")] if LEVELS[level][2] else ["--bitmap=internal"]),
           *([f"--size={volumes.size(limit) >> 10}K"] if limit not in (None, "", "none") else []),
           *("/dev/" + name for name in order + spares), error="The array was not made")
    return _found(row)


def leave(name):
    """Take a disk out of its array."""
    md = next((path.name for path in (BLOCK / name / "holders").glob("md*")), "")
    if not md:
        return
    try:
        _mdadm("--manage", "/dev/" + md, "--fail", "/dev/" + name)
    except ValueError:
        raise ValueError("The array needs this disk") from None
    for attempt in range(20):
        try:
            _mdadm("--manage", "/dev/" + md, "--remove", "/dev/" + name, error="The array still uses the disk")
            break
        except ValueError:
            if attempt == 19:
                raise
            time.sleep(0.1)
    volumes._seen.clear()


def role(array, others, wanted):
    """The place of a disk in an array: the one that is asked for, or the first free one. others: the roles that are taken."""
    count = int(array["raid-device-count"])
    if not wanted:
        return next((str(number) for number in range(count) if str(number) not in others), "spare")
    if wanted != "spare" and (not wanted.isdecimal() or int(wanted) >= count):
        raise ValueError("The raid-role is spare or a number below raid-device-count")
    if wanted != "spare" and wanted in others:
        raise ValueError("Another disk has this raid-role")
    return wanted


# ---- disks of a server ----
def machine():
    """A number that is the same for this machine at every start, and another one on any other machine."""
    cards = sorted(linux._text(path / "address") for path in Path("/sys/class/net").glob("*") if (path / "device").exists())
    return hashlib.sha256("|".join([linux._text(Path("/sys/class/dmi/id/product_uuid")), *cards]).encode()).hexdigest()


IFACE = Path("/var/lib/iscsi/ifaces/openros")


def lost(name):
    """Whether the server of a disk is gone. Whatever waits for such a disk would wait with it."""
    return linux._text(BLOCK / name / "device/state") in ("blocked", "transport-offline", "offline", "connecting", "resetting", "deleting")


def _node(row):
    address, number = ipaddress.ip_address(row["iscsi-address"]), port(row, "iscsi-port")
    return ("-m", "node", "-T", row["iscsi-iqn"], "-p", f"[{address}]:{number}" if address.version == 6 else f"{address}:{number}", "-I", "openros")


def _iscsiadm(*args, error="The iSCSI server did not answer"):
    return volumes._call(["iscsiadm", *args], 30, error)


def _iscsi(row, names):
    needed(row, "iscsi-address", "iscsi-iqn")
    # The tools keep their lock there and do not make the directory.
    Path("/run/lock").mkdir(mode=0o755, exist_ok=True)
    if not any(linux._text(path / "comm") == "iscsid" for path in Path("/proc").glob("[0-9]*")):
        volumes._call(["iscsid"], 10, "The iSCSI service did not start")
        time.sleep(0.3)
    # The name in the image is the same on every router. Each one needs its own.
    if not IFACE.exists():
        _iscsiadm("-m", "iface", "-I", "openros", "--op=new")
        for key, value in (("transport_name", "tcp"), ("initiatorname", f"iqn.{OWN}{machine()[:16]}")):
            _iscsiadm("-m", "iface", "-I", "openros", "--op=update", "-n", "iface." + key, "-v", value)
    _iscsiadm(*_node(row), "--op=new")
    for key, value in (("node.session.initial_login_retry_max", "1"), ("node.conn[0].timeo.login_timeout", "5"),
                       ("node.session.timeo.replacement_timeout", "20"), ("node.startup", "manual")):
        _iscsiadm(*_node(row), "--op=update", "-n", key, "-v", value)
    _iscsiadm(*_node(row), "--login")
    return _found(row)


def _host_name(text):
    return text if not text or NQN.fullmatch(text) else f"nqn.{OWN}{text}"


def own_host():
    return _host_name(machine()[:16])


def _nvme(row, names):
    needed(row, "nvme-tcp-address", "nvme-tcp-nqn")
    host = machine()
    volumes._call(["nvme", "connect", "--transport=tcp", "--traddr=" + str(ipaddress.ip_address(row["nvme-tcp-address"])),
                   f"--trsvcid={port(row, 'nvme-tcp-port')}", "--nqn=" + row["nvme-tcp-nqn"],
                   "--hostnqn=" + _host_name(row.get("nvme-tcp-host-name") or host[:16]),
                   "--hostid=" + "-".join((host[:8], host[8:12], host[12:16], host[16:20], host[20:32])), "--reconnect-delay=5", "--ctrl-loss-tmo=60"],
                  30, "The NVMe server did not answer")
    return _found(row)


def up(row, names):
    """Make the block device of an entry. The kernel name of it, also when it is there already."""
    if row["type"] != "raid" and (name := device(row)):
        return name
    return {"crypted": _crypted, "raid": _raid, "iscsi": _iscsi, "nvme-tcp": _nvme}[row["type"]](row, names)


def down(row):
    """Release the block device of an entry."""
    name = device(row)
    if name:
        if name in volumes._swaps():
            volumes._swap(name, False)
        volumes._unmount(volumes._tree(name))
        if reason := volumes.uses(name):
            raise ValueError(reason)
        if row["type"] == "crypted":
            volumes._call(["cryptsetup", "close", _mapping(row)], error="The disk is still in use")
        elif row["type"] == "raid":
            _mdadm("--stop", "/dev/" + name, error="The array is still in use")
    # A server that does not answer has no disk here, and still a connection that is to end.
    cut(row)
    volumes._seen.clear()


def cut(row):
    """End the connection to the server of a disk."""
    ends = []
    if row["type"] == "iscsi" and row.get("iscsi-iqn") and row.get("iscsi-address") and IFACE.exists():
        ends = [["iscsiadm", *_node(row), "--logout"], ["iscsiadm", *_node(row), "--op=delete"]]
    elif row["type"] == "nvme-tcp" and row.get("nvme-tcp-nqn"):
        ends = [["nvme", "disconnect", "--nqn=" + row["nvme-tcp-nqn"]]]
    for args in ends:
        try:
            volumes._call(args, error="The disk is still in use")
        except ValueError:
            if device(row):
                raise


# ---- directories of a server ----
REFUSED = "The server refuses the user, the password or an unencrypted session"
MOUNT_ERRORS = {"could not connect": "The server does not answer", "Connection refused": "The server does not answer",
                "timed out": "The server does not answer", "No route to host": "The server does not answer",
                "Permission denied": REFUSED, "Operation not supported": "The server cannot encrypt the session",
                "No such file": "The server has no share of this name"}


def share(row, target, options):
    """Mount an SMB or SSH share on a directory that exists."""
    try:
        _share(row, target, options)
    except ValueError as exc:
        output = getattr(exc, "output", "")
        if "reset by peer" in output:
            # All that sshfs says when ssh gives up.
            try:
                socket.create_connection((row["sshfs-address"], port(row, "sshfs-port")), 3).close()
            except OSError:
                raise ValueError("The server does not answer") from None
            raise ValueError("The server refuses the user or the password, or has another key than at the first connection") from None
        raise next((ValueError(reason) for words, reason in MOUNT_ERRORS.items() if words in output), exc) from None


def _share(row, target, options):
    if row["type"] == "smb":
        with tempfile.NamedTemporaryFile("w", dir="/run", prefix="openros-smb-") as secret:
            # A file that only root can read. Neither the process list nor the mount options show the password.
            secret.write(f"username={row.get('smb-user') or 'guest'}\npassword={row.get('smb-password') or ''}\n")
            secret.flush()
            options = ",".join([*options, "credentials=" + secret.name, "soft", "file_mode=0600", "dir_mode=0700",
                                *(["seal"] if row.get("smb-encryption") else [])])
            volumes._call(["mount", "-t", "cifs", "-o", options, "--",
                           f"//{volumes._address(row['smb-address']).strip('[]')}/{row['smb-share']}", str(target)], error="The share was not mounted")
        return
    HOSTS.mkdir(mode=0o700, parents=True, exist_ok=True)
    host = row["sshfs-address"]
    # The key of the server is learned at the first connection. Another key afterwards is refused.
    ssh = ("reconnect", "password_stdin", "StrictHostKeyChecking=accept-new", f"UserKnownHostsFile={HOSTS / row['.id'][1:]}",
           "GlobalKnownHostsFile=/dev/null", "ServerAliveInterval=15", "ServerAliveCountMax=3", "ConnectTimeout=5", "NumberOfPasswordPrompts=1",
           "PubkeyAuthentication=no")
    volumes._call(["sshfs", "-p", str(port(row, "sshfs-port")), "-o", ",".join([*options, *ssh]),
                   f"{row.get('sshfs-user') or 'admin'}@{f'[{host}]' if ':' in host else host}:{row.get('sshfs-path') or ''}", str(target)],
                  error="The share was not mounted", feed=(row.get("sshfs-password") or "").encode() + b"\n")


def forget(row):
    """The key of an SSH server belongs to its address. It goes with the entry."""
    if row["type"] == "sshfs":
        (HOSTS / row[".id"][1:]).unlink(missing_ok=True)


# ---- exports ----
def server_name(row, kind):
    key = "nvme-tcp-server-nqn" if kind == "nvme" else "iscsi-server-iqn"
    name = row.get(key) or f"{'nqn' if kind == 'nvme' else 'iqn'}.{OWN}{row['slot']}"
    return name if kind == "nvme" else name.lower()


def exported(row):
    return "nvme" if row.get("nvme-tcp-export") else "iscsi" if row.get("iscsi-export") else ""


def _wanted(names):
    """{kind: {name on the network: (device, port, the one host that may use it)}}"""
    found = {"nvme": {}, "iscsi": {}}
    for row in volumes._entries():
        name, kind = names.get(row["device"] or row[".id"]), exported(row)
        if kind and not row["disabled"] and name:
            found[kind][server_name(row, kind)] = ("/dev/" + name, port(row, "nvme-tcp-server-port" if kind == "nvme" else "iscsi-server-port"),
                                                   _host_name(row.get("nvme-tcp-server-allow-host-name") or "") if kind == "nvme" else "")
    return found


def _put(path, value):
    try:
        path.write_text(value)
    except OSError as exc:
        raise ValueError("The kernel refused the export: " + os.strerror(exc.errno or 0)) from exc


def _configfs(directory):
    if CONFIG.is_dir() and not os.path.ismount(CONFIG):
        volumes._call(["mount", "-t", "configfs", "configfs", str(CONFIG)], error="This kernel cannot export disks")
    if not directory.is_dir() and directory.name != "target":
        raise ValueError("This kernel cannot export disks")


def _listen(link, target, number):
    try:
        link.symlink_to(target)
    except OSError as exc:
        raise ValueError(f"Port {number} is in use") from exc


def _nvme_exports(wanted):
    root, wanted = CONFIG / "nvmet", dict(wanted)
    if wanted:
        _configfs(root)
    if not root.is_dir():
        return
    for here in list((root / "subsystems").iterdir()):
        links = list((root / "ports").glob("*/subsystems/" + here.name))
        current = (linux._text(here / "namespaces/1/device_path"), int(links[0].parts[-3]) if links else 0,
                   next((path.name for path in (here / "allowed_hosts").glob("*")), ""))
        if here.name == DISCOVERY or wanted.get(here.name) == current and wanted.pop(here.name):
            continue
        for link in links:
            link.unlink()
            if not any(link.parent.iterdir()):
                link.parent.parent.rmdir()
        for link in list((here / "allowed_hosts").glob("*")):
            link.unlink()
        for space in list((here / "namespaces").glob("*")):
            space.rmdir()
        here.rmdir()
    for name, (path, number, host) in wanted.items():
        here, place = root / "subsystems" / name, root / "ports" / str(number)
        here.mkdir()
        _put(here / "attr_model", "OpenROS disk")
        _put(here / "attr_serial", hashlib.sha256((machine() + name).encode()).hexdigest()[:16])
        if host:
            (root / "hosts" / host).mkdir(exist_ok=True)
            (here / "allowed_hosts" / host).symlink_to(root / "hosts" / host)
        else:
            _put(here / "attr_allow_any_host", "1")
        (here / "namespaces/1").mkdir()
        _put(here / "namespaces/1/device_path", path)
        _put(here / "namespaces/1/enable", "1")
        if not place.is_dir():
            place.mkdir()
            for key, value in (("addr_trtype", "tcp"), ("addr_adrfam", "ipv4"), ("addr_traddr", "0.0.0.0"), ("addr_trsvcid", str(number))):
                _put(place / key, value)
        _listen(place / "subsystems" / name, here, number)


def _store_name(name):
    return "openros-" + hashlib.sha256(name.encode()).hexdigest()[:12]


def _iscsi_exports(wanted):
    root, wanted = CONFIG / "target", dict(wanted)
    disks, fabric = root / "core/iblock_0", root / "iscsi"
    if wanted:
        _configfs(root)
        try:
            disks.mkdir(exist_ok=True)
            fabric.mkdir(exist_ok=True)
        except OSError as exc:
            raise ValueError("This kernel cannot export disks") from exc
    if not fabric.is_dir():
        return
    for here in [path for path in fabric.iterdir() if path.name.startswith(("iqn.", "eui.", "naa."))]:
        group, store = here / "tpgt_1", disks / _store_name(here.name)
        numbers = [int(path.name.rpartition(":")[2]) for path in (group / "np").glob("*")]
        if here.name in wanted and [linux._text(store / "udev_path"), numbers] == [wanted[here.name][0], [wanted[here.name][1]]]:
            del wanted[here.name]
            continue
        _put(group / "enable", "0")
        for place in list((group / "np").glob("*")):
            place.rmdir()
        for unit in list((group / "lun").glob("lun_*")):
            for link in [path for path in unit.iterdir() if path.is_symlink()]:
                link.unlink()
            unit.rmdir()
        group.rmdir()
        here.rmdir()
        if store.is_dir():
            store.rmdir()
    for name, (path, number, _) in wanted.items():
        store, group = disks / _store_name(name), fabric / name / "tpgt_1"
        store.mkdir(exist_ok=True)
        _put(store / "control", "udev_path=" + path)
        _put(store / "udev_path", path)
        _put(store / "enable", "1")
        group.parent.mkdir()
        group.mkdir()
        # Like the original: whoever reaches the port has the disk. A firewall rule decides who that is.
        for key, value in (("authentication", "0"), ("generate_node_acls", "1"), ("cache_dynamic_acls", "1"), ("demo_mode_write_protect", "0")):
            _put(group / "attrib" / key, value)
        (group / "lun/lun_0").mkdir()
        (group / "lun/lun_0/disk").symlink_to(store)
        try:
            (group / "np" / f"0.0.0.0:{number}").mkdir()
        except OSError as exc:
            raise ValueError(f"Port {number} is in use") from exc
        _put(group / "enable", "1")


def export(names, without=None):
    """Offer the disks that are to be exported, and no other. without: the entry whose export ends now."""
    wanted = _wanted(names)
    if without:
        wanted[exported(without)].pop(server_name(without, exported(without)), None)
    _nvme_exports(wanted["nvme"])
    _iscsi_exports(wanted["iscsi"])


def lent(name):
    """Whether other machines can write to a disk now."""
    path = "/dev/" + name
    return any(linux._text(space) == path for space in (CONFIG / "nvmet/subsystems").glob("*/namespaces/*/device_path")) or \
        any(linux._text(store) == path for store in (CONFIG / "target/core").glob("iblock_*/openros-*/udev_path"))


# ---- the table ----
def facts(entry, name):
    """What the listing says of an array, and of a disk that is or was in one."""
    found = {}
    if entry.get("type") == "raid":
        found["model"] = LEVELS[entry.get("raid-type") or "0"][0]
        if name:
            found["state"] = linux._text(BLOCK / name / "md/array_state")
    if name and (entry.get("raid-master") or volumes.probe(name).get("TYPE") == "linux_raid_member"):
        md = next((path.name for path in (BLOCK / name / "holders").glob("md*")), "")
        if state := _part_of(md, name):
            found["raid-member-state"] = ":".join(state)
        elif known := superblock(name):
            found["raid-member-state"] = (f"found raid superblock uuid:{known[0]} type:{LEVELS.get(known[1], ('RAID ' + known[1],))[0]} "
                                          f"device-count:{known[2]}" + (f" role:{known[3]}" if known[3] else "")
                                          + (f" chunk-size:{known[4]}" if known[4] else ""))
    return found
