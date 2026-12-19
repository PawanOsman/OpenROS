# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Standalone private LAN SMB3 service with an isolated password database."""
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import select
import shutil
import signal
import stat
import subprocess
import tempfile

import openros_network as net
import openros_provider as provider
import openros_storage as storage

SERVER = "ip/smb"
SHARE = SERVER + "/shares"
USER = SERVER + "/users"
ROOT = Path("/rw/shares")
RUN = Path("/run/openros-smb")
OWNER = RUN / "owner"
LAN = [ipaddress.IPv4Network(v) for v in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
SCHEMAS = {
    SERVER: ("set", "?enable domain interfaces allowed-address comment !status !running !active-shares !active-users !listen-address"),
    SHARE: (provider.EDIT, "*name *directory *valid-users invalid-users ?read-only ?disabled !require-encryption comment "
                           "!effective-users !writable-users !status !old-directory !space-free"),
    USER: (provider.EDIT, "*name *password ?read-only ?disabled !password-set comment !shares !writable-shares !status"),
}
SINGLE = {SERVER}
SECRET_FIELDS = {USER: {"password"}}
HINTS = {
    SERVER: "SMB3 only. Enter up to eight LAN interfaces and matching private IPv4 prefixes in the same order, separated by commas. Changes restart the service and disconnect existing sessions.",
    SHARE: "Single directory name under /rw/shares. Grant Unix access separately. Invalid users override valid users. "
           "Write access requires both user and share permission. Encryption is mandatory.",
    USER: "Use an existing non-administrator Unix login and a separate SMB password. Accounts start disabled and read only.",
}
DEFAULTS = {SERVER: {"enable": False, "domain": "WORKGROUP", "interfaces": "", "allowed-address": ""},
            SHARE: {"disabled": True, "read-only": True}, USER: {"disabled": True, "read-only": True}}


def _names(r, field="valid-users"):
    names = [part.strip() for part in r[field].split(",")] if r.get(field) else []
    if len(names) > 32 or len(set(names)) != len(names):
        raise ValueError("Choose up to 32 distinct SMB accounts")
    return names


def _permitted(row):
    blocked = set(_names(row, "invalid-users"))
    return [name for name in _names(row) if name not in blocked]


def _writers(row, users):
    return [name for name in _permitted(row) if not row["read-only"] and not users[name]["read-only"]]


def _description(value):
    # Samba expands percent substitutions and backslashes at configuration time.
    return "".join(c if c.isalnum() or c in " ._()-," else " " for c in value)[:96].strip()


def _validate(tables):
    config = tables[SERVER][0]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,14}", config["domain"]):
        raise ValueError("Use a simple SMB workgroup name")
    nics = config["interfaces"].split(",") if config["interfaces"] else []
    prefixes = config["allowed-address"].split(",") if config["allowed-address"] else []
    if len(set(nics))!=len(nics) or max(len(nics),len(prefixes))>8:
        raise ValueError("Choose up to eight distinct LAN interfaces")
    if config["enable"] and (not nics or len(nics)!=len(prefixes)):
        raise ValueError("Specify one allowed prefix per interface")
    if any(net.name(dev) in ("lo","all","default") or ":" in dev for dev in nics):
        raise ValueError("Select LAN interfaces")
    seen = []
    for text in prefixes:
        prefix = ipaddress.IPv4Network(text)
        if any(prefix.overlaps(other) for other in seen):
            raise ValueError("SMB networks must be distinct and non-overlapping")
        seen.append(prefix)
        if not any(prefix.subnet_of(lan) for lan in LAN) or prefix.prefixlen < 16:
            raise ValueError("Choose a private IPv4 LAN prefix of /16 or narrower")
    if len(tables[USER]) > 32 or len(tables[SHARE]) > 32:
        raise ValueError("Use at most 32 shares and users")
    users = {r["name"]: r for r in tables[USER]}
    for name, r in users.items():
        if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}", name) or name in ("root", "admin", "nobody"):
            raise ValueError("Select a non-administrator local login")
        if not 12 <= len(r["password"].encode()) <= 128 or any(c in r["password"] for c in "\r\n\0"):
            raise ValueError("Use 12–128 bytes for the SMB password")
    unique, folders = set(), set()
    for r in tables[SHARE]:
        key = r["name"].lower()
        folder = provider.label(r["directory"])
        if (key in unique or key in {"global", "homes", "printers", "ipc", "admin"}
                or folder in folders or not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", r["name"])):
            raise ValueError("Use distinct share and directory names")
        unique.add(key)
        folders.add(folder)
        if any(u not in users for u in _names(r) + _names(r, "invalid-users")):
            raise ValueError("Select existing SMB users in both permission lists")
        if r.get("old-directory"):
            provider.label(r["old-directory"])
        if not r["disabled"] and not _permitted(r):
            raise ValueError("Enable all permitted SMB accounts before enabling their shares")
    if config["enable"] and not any(not r["disabled"] for r in tables[SHARE]):
        raise ValueError("Enable at least one share first")


INTERNAL = {**SCHEMAS, SHARE: (provider.EDIT, SCHEMAS[SHARE][1].replace("!old-directory", "old-directory"))}
DB = provider.Database("shares", INTERNAL, DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def _folder(name):
    if not storage.status()["persistent"]:
        raise ValueError("SMB requires a persistent data disk")
    info = ROOT.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("The shares parent must be a root-owned directory without group or public write access")
    target = ROOT / provider.label(name)
    child = target.lstat()
    if not stat.S_ISDIR(child.st_mode) or child.st_dev != info.st_dev or child.st_mode & 0o002:
        raise ValueError("Choose a non-public directory on the trusted data disk")
    return target


def _config(tables, stage):
    options = tables[SERVER][0]
    ips = []
    prefixes = options["allowed-address"].split(",")
    for nic, text in zip(options["interfaces"].split(","),prefixes,strict=True):
        prefix = ipaddress.IPv4Network(text)
        links = json.loads(net.command("ip", "-j", "-4", "address", "show", "dev", nic))
        candidates = [a["local"] for link in links for a in link.get("addr_info", []) if
                      prefix.subnet_of(ipaddress.IPv4Network((a["local"], a["prefixlen"]), strict=False))
                      and any(ipaddress.IPv4Address(a["local"]) in lan for lan in LAN)]
        if len(candidates)!=1 or candidates[0] in ips:
            raise ValueError("Choose one matching private address per LAN")
        ips.append(candidates[0])
    lines = ["[global]", "server role = standalone server", "security = user",
             "workgroup = " + options["domain"], "server min protocol = SMB3",
             "server smb encrypt = required", "server signing = mandatory", "smb ports = 445",
             "disable netbios = yes", "bind interfaces only = yes", "interfaces = " + " ".join(ips),
             "hosts allow = " + " ".join(prefixes), "hosts deny = ALL", "map to guest = Never",
             "guest ok = no", "usershare max shares = 0", "wide links = no", "follow symlinks = no",
             "load printers = no", "disable spoolss = yes", "printing = bsd", "printcap name = /dev/null",
             "dns proxy = no", "log level = 0", "log file = /dev/null", "max smbd processes = 32",
             f"private dir = {stage}", f"lock directory = {stage}", f"pid directory = {stage}",
             f"state directory = {stage}", f"cache directory = {stage}", f"passdb backend = tdbsam:{stage}/accounts.tdb"]
    if _description(options.get("comment", "")):
        lines.append("server string = " + _description(options["comment"]))
    users = {r["name"]: r for r in tables[USER]}
    members = set()
    for r in tables[SHARE]:
        if r["disabled"]:
            continue
        permitted = [name for name in _permitted(r) if not users[name]["disabled"]]
        if not permitted:
            continue
        members.update(permitted)
        lines += ["", "[" + r["name"] + "]", "path = " + str(_folder(r["directory"])),
                  "valid users = " + " ".join(permitted), "read only = yes", "create mask = 0600",
                  "directory mask = 0700", "inherit permissions = no"]
        if r.get("invalid-users"):
            lines.append("invalid users = " + " ".join(_names(r, "invalid-users")))
        if _description(r.get("comment", "")):
            lines.append("comment = " + _description(r["comment"]))
        writers = _writers(r, users)
        if writers:
            lines.append("write list = " + " ".join(writers))
    for name in members:
        try:
            login = pwd.getpwnam(name)
        except KeyError:
            raise ValueError("A referenced local SMB user is missing") from None
        if not 1000 <= login.pw_uid < 65534 or 0 in os.getgrouplist(name, login.pw_gid):
            raise ValueError("System accounts cannot be shared")
    return "\n".join(lines) + "\n", [users[k] for k in sorted(members)]


def _owner():
    try:
        marker = json.loads(storage._read(OWNER, 1024))
        pid = marker["pid"]
        proc = Path("/proc") / str(pid)
        fd = os.pidfd_open(pid)
    except (FileNotFoundError, ProcessLookupError):
        return None
    try:
        if ((proc / "exe").resolve().name == "smbd" and proc.stat().st_uid == 0
                and (proc / "stat").read_text().rsplit(")", 1)[1].split()[19] == marker["birth"]
                and os.getpgid(pid) == pid):
            return fd
    except (FileNotFoundError, ProcessLookupError):
        pass
    except Exception:
        os.close(fd)
        raise
    os.close(fd)
    return None


def _stop():
    try:
        name = json.loads(storage._read(OWNER, 1024)).get("instance", "")
    except FileNotFoundError:
        return
    fd = _owner()
    if fd is not None:
        try:
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            if not select.select([fd], [], [], 8)[0]:
                raise ValueError("The SMB service is still stopping")
        finally:
            os.close(fd)
    if re.fullmatch("instance-[a-z0-9_]{8}", name):
        path = RUN / name
        if path.is_dir() and not path.is_symlink() and path.stat().st_uid == 0:
            shutil.rmtree(path)
    OWNER.unlink(missing_ok=True)


def _start(tables):
    RUN.mkdir(mode=0o700, exist_ok=True)
    info = RUN.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("SMB runtime storage must be a private root directory")
    if OWNER.exists():
        _stop()
    stage = Path(tempfile.mkdtemp(dir=RUN, prefix="instance-"))
    conf = stage / "smb.conf"
    child = None
    try:
        text, users = _config(tables, stage)
        storage._write(conf, text.encode())
        for user in users:
            result = subprocess.run(["smbpasswd", "-s", "-a", "-c", str(conf), user["name"]],
                                    input=((user["password"] + "\n") * 2).encode(), timeout=4,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if result.returncode:
                raise ValueError("Could not create the private SMB account database")
        child = subprocess.Popen(["smbd", "--foreground", "--no-process-group", "--configfile=" + str(conf)],
                                 cwd=stage, start_new_session=True, umask=0o077, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        birth = Path(f"/proc/{child.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        address = next(line[13:] for line in text.splitlines() if line.startswith("interfaces = "))
        storage._write(OWNER, json.dumps({"pid": child.pid, "birth": birth, "instance": stage.name, "address": address}).encode())
        try:
            child.wait(timeout=.7)
        except subprocess.TimeoutExpired:
            return
        raise ValueError("The dedicated SMB service could not start")
    except Exception:
        if child and child.poll() is None:
            child.terminate()
            child.wait(timeout=6)
        OWNER.unlink(missing_ok=True)
        shutil.rmtree(stage)
        raise


def _apply(tables, previous):
    old = previous[SERVER][0]["enable"]
    new = tables[SERVER][0]["enable"]
    if old and new:
        try:
            _start(tables)
        except Exception:
            _start(previous)
            raise
        return
    if old:
        _stop()
    elif new:
        _start(tables)


def boot():
    with provider.locked(DB.name):
        tables = DB.load()
        if tables[SERVER][0]["enable"]:
            _start(tables)


def read(path):
    with provider.locked(DB.name):
        tables = DB.load()
        rows = [DB.public(path, row) for row in tables[path]]
        users = {r["name"]:r for r in tables[USER]}
        shares = [s for s in tables[SHARE] if not s["disabled"] and any(not users[u]["disabled"] for u in _permitted(s))]
        fd = _owner()
        running = fd is not None
        if running:
            os.close(fd)
        marker = json.loads(storage._read(OWNER, 1024)) if running else {}
    if path == SERVER:
        rows[0].update({"running": running, "status": "running" if running else "stopped" if rows[0]["enable"] else "disabled",
                        "active-shares": len(shares) if running else 0, "listen-address": marker.get("address", ""),
                        "active-users": len({name for s in shares for name in _permitted(s) if not users[name]["disabled"]}) if running else 0})
    if path == USER:
        for row in rows:
            row["password-set"] = True
            row["shares"] = ",".join(s["name"] for s in shares if row["name"] in _permitted(s))
            row["writable-shares"] = ",".join(s["name"] for s in shares if row["name"] in _writers(s, users))
            row["status"] = ("disabled" if row["disabled"] else "unassigned" if not row["shares"]
                             else "configured" if not running else "available")
    if path == SHARE:
        for row in rows:
            row["require-encryption"] = True
            row["effective-users"] = ",".join(u for u in _permitted(row) if not users[u]["disabled"]) if not row["disabled"] else ""
            row["writable-users"] = ",".join(u for u in _writers(row, users) if not users[u]["disabled"]) if not row["disabled"] else ""
            row["status"] = ("disabled" if row["disabled"] else "no enabled users" if not row["effective-users"]
                             else "published" if running else "configured")
            try:
                volume = os.statvfs(_folder(row["directory"]))
                row["space-free"] = volume.f_bavail * volume.f_frsize
            except (OSError, ValueError):
                if not row["disabled"]:
                    row["status"] = "folder unavailable"
    return rows


def change(path, verb, attrs):
    if "old-directory" in attrs:
        raise ValueError("Previous directory is assigned automatically")
    def linked(tables,previous,row):
        if path==USER and verb=="set" and "name" in attrs:
            old = next(r["name"] for r in previous[USER] if r[".id"]==row[".id"])
            if old!=row["name"] and "password" not in attrs:
                raise ValueError("Set a fresh password for the new Unix account")
            for share in tables[SHARE]:
                for key in ("valid-users","invalid-users"):
                    if share.get(key):
                        share[key] = ",".join(row["name"] if name==old else name for name in _names(share,key))
    with provider.locked("network"):
        def prepare(table, values):
            if table == SHARE and verb == "set" and "directory" in values:
                old = next(row for row in DB.load()[table] if row[".id"] == attrs[".id"])
                if old["directory"] != values["directory"]:
                    values["old-directory"] = old["directory"]
        return DB.change(path, verb, attrs, apply=_apply, prepare=prepare, linked=linked)


def check_detach(devices):
    if DB.path.exists():
        row = DB.load()[SERVER][0]
        if row["enable"] and set(row["interfaces"].split(",")) & set(devices):
            raise ValueError("Disable SMB before detaching its management interface")
