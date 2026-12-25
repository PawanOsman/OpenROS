# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Restricted local Podman instances with tmpfs or pinned read-only file snapshots."""
from __future__ import annotations

from contextlib import contextmanager, suppress
from copy import deepcopy
from datetime import datetime, timezone
import fcntl
import hashlib
import ipaddress
import stat
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import subprocess
import time

import openros_extras as extras
import openros_packages as packages
import openros_storage as storage
import openros_workers as workers

MAIN = "container"
ENV = "container/envs"
MOUNTS = "container/mounts"
CONFIG = "container/config"
LAYERS = "container/layers"
LOG = "container/log"
EDIT = "add set remove enable disable"
SCHEMAS = {
    MAIN: (EDIT + " start stop restart kill repull run save",
           "*name image file remote-image envlists mountlists ~env tmpfs #memory-max #memory-high #swap-max #shm-size cpu-list "
           "?start-on-boot ?allow-outgoing-access hostname domain-name dns hosts workdir ?logging stop-signal #stop-time "
           "restart-policy #restart-max-count #restart-interval cmd entrypoint user interface shell healthcheck-cmd #healthcheck-interval "
           "#healthcheck-timeout #healthcheck-retries #healthcheck-start-period #healthcheck-start-interval ?stop-on-unhealthy "
           "comment !healthcheck-status !state !status !disabled !managed !owner !tag !os !arch !default-entrypoint "
           "!default-cmd !default-workdir !default-user !default-stop-signal !restart-count !cpu-usage !memory-current "
           "!swap-current !app-size !data-size"),
    ENV: (EDIT, "*list *key value ?disabled comment !value-set"),
    MOUNTS: (EDIT, "*list *dst #size ?disabled comment mode src sha256 !old-src"),
    CONFIG: ("set", "!provider !network !privileged !user !mounts !pull-policy !controllers !memory-max !max-containers "
             "#total-memory-high #total-memory-max #total-swap-max !memory-current !swap-current"),
    LAYERS: ("", "!name !size !type !approved !containers !bytes !tag"),
    LOG: ("", "!time !container !message"),
}
SINGLE = {CONFIG}
SECRET_FIELDS = {ENV: {"value"}}
IMAGES = Path("/rw/images")
# Options of a container beyond its image, lists and memory limit. An empty value removes the option.
OPTIONS = {"env", "tmpfs", "memory-high", "swap-max", "shm-size", "cpu-list", "hostname", "domain-name", "dns", "hosts",
           "workdir", "logging", "stop-signal", "stop-time", "restart-policy", "restart-max-count", "cmd", "entrypoint", "user",
           "interface", "shell", "restart-interval", "stop-on-unhealthy", "healthcheck-cmd", "healthcheck-interval",
           "healthcheck-timeout", "healthcheck-retries", "healthcheck-start-period", "healthcheck-start-interval"}
# The limits all containers share, in MiB, and the file of the kernel for each.
TOTALS = {"total-memory-high": "memory.high", "total-memory-max": "memory.max", "total-swap-max": "memory.swap.max"}
GROUP = Path("/sys/fs/cgroup/libpod_parent")
RANGES = {"memory-high": (16, 256), "swap-max": (0, 256), "shm-size": (1, 64), "stop-time": (0, 60), "restart-max-count": (1, 100),
          "restart-interval": (0, 86400), "healthcheck-interval": (5, 86400), "healthcheck-timeout": (1, 60),
          "healthcheck-retries": (1, 1000), "healthcheck-start-period": (0, 86400), "healthcheck-start-interval": (5, 86400)}
HINTS = {
    MAIN: "Use an approved local image: its ID from Layers, its tag as remote-image, or file for an archive an administrator placed in "
          "/rw/images. Nothing is downloaded. Add creates a stopped definition. Start runs the command of the image, or cmd, "
          "entrypoint and user when they are set. Disable pauses, Enable resumes. Sizes in MiB. env holds KEY=value "
          "lines, tmpfs /data/name:size:mode, hosts name:address.",
    ENV: "Named environment lists. Values are private. Stop every consuming instance before editing a list.",
    MOUNTS: "Choose tmpfs for temporary storage. To mount a public file from App Settings / Download Path, "
            "set src to its basename, a full SHA-256, mode ro and a /data/name destination. Size is the MiB limit.",
    CONFIG: "Local, non-root image processes. Network access is off by default. Outgoing access permits IPv4 connections including private destinations. An interface puts the container on a veth pair of the router instead. No host directories, pulls or privileged mode. cmd, entrypoint and user change what a container runs and as whom, never as root.",
    LAYERS: "Build a trusted image offline with LABEL io.openros.run=true. A local administrator loads the archive into rootful Podman. Use its full approved ID. Backups contain definitions only.",
    LOG: "Local lifecycle events since boot. Application output is kept for containers with logging enabled.",
}
STATE = Path("/etc/openros/containers.json")
RUN = Path("/run/openros-containers")
EVENTS = RUN / "events.json"
DEFAULTS = {MAIN: {"memory-max": 64, "envlists": "", "mountlists": "", "start-on-boot": False},
            ENV: {"disabled": False, "value": ""}, MOUNTS: {"disabled": False, "size": 8}}
LIMITS = {MAIN: 16, ENV: 128, MOUNTS: 64}
LISTS = {ENV: "envlists", MOUNTS: "mountlists"}
MAX_ACTIVE = 4
MAX_MEMORY = 256
CONTROLLERS = {"pids", "memory", "cpu"}
# Folders of a container that the engine fills itself.
OWN_FOLDERS = ("/proc", "/sys", "/dev", "/tmp")
# States of an instance whose program does not run.
ENDED = ("created", "configured", "stopped", "exited")
# An empty value takes a number of these menus back.
CLEARS = {MAIN, CONFIG}


@contextmanager
def _locked():
    RUN.mkdir(mode=0o700, exist_ok=True)
    if RUN.is_symlink() or RUN.stat().st_uid != 0 or RUN.stat().st_mode & 0o077:
        raise ValueError("Expected a private container runtime directory")
    fd = os.open(RUN / "lock", os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _name(value):
    if not isinstance(value, str) or not re.fullmatch("[A-Za-z][A-Za-z0-9_-]{0,31}", value):
        raise ValueError("Use 1 to 32 letters, digits, underscores or hyphens starting with a letter")
    return value


def _digest(value):
    if not isinstance(value, str) or not re.fullmatch("(?:sha256:)?[a-f0-9]{64}", value):
        raise ValueError("Select a full local image SHA-256 ID")
    return value.removeprefix("sha256:")


def _option(key, value):
    """The stored form of one container option."""
    if key in RANGES:
        low, high = RANGES[key]
        if not re.fullmatch("[0-9]{1,5}", str(value)) or not low <= int(value) <= high:
            raise ValueError(f"Expected {low} to {high} for {key}")
        return int(value)
    if key in ("logging", "stop-on-unhealthy"):
        if str(value).lower() not in ("true", "false", "yes", "no", "1", "0"):
            raise ValueError("Expected a boolean")
        return str(value).lower() in ("true", "yes", "1")
    if not isinstance(value, str):
        raise ValueError("Expected text for " + key)
    if key in ("hostname", "domain-name"):
        name = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
        if len(value) > 190 or not re.fullmatch(name + (r"(?:\." + name + ")*" if key == "domain-name" else ""), value):
            raise ValueError("Expected a host or domain name")
    elif key == "dns":
        servers = [str(ipaddress.ip_address(part.strip())) for part in value.split(",")]
        if len(servers) > 3:
            raise ValueError("Use at most three DNS servers")
        return ",".join(servers)
    elif key == "hosts":
        entries = [part.strip().partition(":") for part in value.split(",")]
        if len(entries) > 32:
            raise ValueError("Use at most 32 host entries")
        return ",".join(_option("domain-name", name) + ":" + str(ipaddress.ip_address(address)) for name, _, address in entries)
    elif key == "tmpfs":
        entries = []
        for part in value.split(","):
            dst, size, mode = (part.strip().split(":") + ["", ""])[:3]
            _normalize(MOUNTS, {"dst": dst, "size": size or "8"})
            if not re.fullmatch("[01]?[0-7]{3}", mode or "1777"):
                raise ValueError("Use an octal mode such as 0755 for temporary storage")
            entries.append(f"{dst}:{int(size or 8)}:{mode or '1777'}")
        return ",".join(entries)
    elif key == "env":
        lines = [line for line in value.replace("\r", "").split("\n") if line]
        for line in lines:
            name, _, text = line.partition("=")
            _normalize(ENV, {"key": name, "value": text})
        if len(lines) > 32 or len({line.partition("=")[0] for line in lines}) != len(lines):
            raise ValueError("Use up to 32 distinct environment keys")
        return "\n".join(lines)
    elif key == "cpu-list":
        cores = sorted({int(part) for part in value.split(",")}) if re.fullmatch(r"\d{1,3}(,\d{1,3})*", value) else []
        if not cores or cores[-1] >= (os.cpu_count() or 1):
            raise ValueError("Select CPU numbers of this router")
        return ",".join(map(str, cores))
    elif key == "workdir":
        if not re.fullmatch(r"/[A-Za-z0-9_./-]{0,254}", value) or ".." in value.split("/"):
            raise ValueError("Expected an absolute folder inside the container")
    elif key == "stop-signal":
        number = value.partition("-")[0]
        if number not in {str(int(s)) for s in signal.Signals if int(s) < 32}:
            raise ValueError("Choose a signal from 1 to 31")
        return number
    elif key in ("cmd", "entrypoint", "shell"):
        _words(value)
    elif key == "healthcheck-cmd":
        _test(value)
    elif key == "user":
        ids = value.split(":")
        if len(ids) > 2 or not all(re.fullmatch("[1-9][0-9]{0,4}", part) and int(part) < 65536 for part in ids):
            raise ValueError("Use the number of a user other than root, or user:group")
    elif key == "interface":
        names = value.split(",")
        if len(set(names)) != len(names) or len(names) > 4 or not all(re.fullmatch("[A-Za-z0-9_.-]{1,15}", name) for name in names):
            raise ValueError("Select up to four veth interfaces")
    elif key == "restart-policy":
        if value not in ("no", "on-failure", "always"):
            raise ValueError("Choose no, on-failure or always")
    return value


def _words(value):
    """The words of a command line. Quotes keep words together. No shell ever sees them."""
    if len(value) > 1024 or not value.isprintable():
        raise ValueError("Use one line of up to 1024 characters for a command")
    try:
        words = shlex.split(value)
    except ValueError:
        raise ValueError("A quote in the command is not closed") from None
    if not words or len(words) > 64:
        raise ValueError("Use 1 to 64 words for a command")
    return words


def _test(value):
    """The health check as Podman takes it, or None when the words switch the check off."""
    words = _words(value)
    kind = words[0].upper()
    if kind == "NONE" and len(words) == 1:
        return None
    if kind == "CMD-SHELL" and len(words) > 1:
        words = ["/bin/sh", "-c", " ".join(words[1:])]
    elif kind == "CMD":
        words = words[1:]
    if not words or words[0].upper() in ("NONE", "CMD", "CMD-SHELL"):
        raise ValueError("Give the program that checks the health of the container")
    if len(words) > 1:
        return json.dumps(words)
    if " " in words[0]:
        raise ValueError("Give the program and each of its arguments as a word of its own")
    # Podman would hand a list of one word to a shell, and this form not.
    return "CMD " + words[0]


def _normalize(path, values):
    allowed = {k.lstrip("*?#~") for k in SCHEMAS[path][1].split() if not k.startswith("!")}
    if path==MOUNTS:
        allowed.add("old-src")
    if values.keys() - allowed:
        raise ValueError("Unknown or read-only container attribute")
    clean = {}
    for key, value in values.items():
        if key in ("name", "list"):
            value = _name(value)
        elif key == "image":
            value = _digest(value)
        elif key in ("envlists", "mountlists"):
            if not isinstance(value, str):
                raise ValueError("Expected a comma-separated list")
            names = [_name(n.strip()) for n in value.split(",")] if value else []
            if len(set(names)) != len(names) or len(names) > 8:
                raise ValueError("Select up to eight distinct lists")
            value = ",".join(names)
        elif key == "key":
            if (not isinstance(value, str) or not re.fullmatch("[A-Za-z_][A-Za-z0-9_.-]{0,63}", value)
                    or value.startswith(("LD_", "DYLD_", "BASH_", "CONTAINERS_", "OCI_", "XDG_"))
                    or value in ("PATH", "HOME", "SHELL", "IFS", "ENV", "HOSTNAME", "GCONV_PATH")):
                raise ValueError("Expected the name of a variable of the application, not one of the system")
        elif key == "value":
            if not isinstance(value, str) or value and not value.isprintable() or len(value.encode()) > 1024:
                raise ValueError("Use one line of up to 1024 characters for the value of a variable")
        elif key in ("src","old-src"):
            if value!="tmpfs":
                from openros_exchange_store import filename
                filename(value)
        elif key=="mode":
            if value not in ("rw","ro"):
                raise ValueError("Choose ro for a public file or rw for temporary storage")
        elif key=="sha256":
            value = _digest(value) if value else ""
        elif key == "dst":
            if isinstance(value, str) and value and value[0] != "/":
                value = "/" + value
            if (not isinstance(value, str) or not re.fullmatch(r"(?:/[A-Za-z0-9_.-]{1,64}){1,8}", value)
                    or {".", ".."} & set(value.split("/")) or value in ("/run", "/etc") or any((value + "/").startswith(own + "/") for own in OWN_FOLDERS)):
                raise ValueError("Mount on a folder of the application, such as /data")
        elif path == MAIN and key in OPTIONS:
            value = _option(key, value)
        elif key == "comment":
            if not isinstance(value, str) or not value.isprintable() or len(value) > 255:
                raise ValueError("Invalid comment")
        elif key in ("memory-max", "size"):
            low, high = (32, MAX_MEMORY) if key == "memory-max" else (1, 64)
            if not re.fullmatch("[0-9]{1,3}", str(value)) or not low <= int(value) <= high:
                raise ValueError(f"Expected {low} to {high} MiB")
            value = int(value)
        else:
            if str(value).lower() not in ("true", "false", "yes", "no", "1", "0"):
                raise ValueError("Expected a boolean")
            value = str(value).lower() in ("true", "yes", "1")
        clean[key] = value
    return clean


def _selected(row, tables, path):
    names = row[LISTS[path]].split(",") if row[LISTS[path]] else []
    # A list nobody made has no items. An export names the lists of a container before it makes them.
    items = [v for v in tables[path] if v["list"] in names and not v["disabled"]]
    field = "key" if path == ENV else "dst"
    if len({v[field] for v in items}) != len(items):
        raise ValueError("Duplicate environment keys or mount destinations in selected lists")
    return items


def validate_settings(data):
    if (not isinstance(data, dict) or data.keys() - {"totals"} != {"schema", "tables"}
            or type(data["schema"]) is not int or data["schema"] != 1
            or not isinstance(data["tables"], dict) or data["tables"].keys() != DEFAULTS.keys()):
        raise ValueError("Invalid container configuration")
    totals = data.get("totals", {})
    if (not isinstance(totals, dict) or totals.keys() - TOTALS.keys()
            or any(type(value) is not int or not 0 <= value < 1 << 24 for value in totals.values())):
        raise ValueError("Invalid memory limits for the containers")
    ids = set()
    tables = data["tables"]
    for path, rows in tables.items():
        if not isinstance(rows, list) or len(rows) > LIMITS[path]:
            raise ValueError("Invalid container table size")
        required = {s[1:] for s in SCHEMAS[path][1].split() if s.startswith("*")}
        names = set()
        for row in rows:
            if (not isinstance(row, dict) or not (required | DEFAULTS[path].keys()) <= row.keys()
                    or not isinstance(row.get(".id"), str) or not re.fullmatch(r"\*[0-9A-F]{16}", row[".id"])
                    or row[".id"] in ids):
                raise ValueError("Invalid or incomplete container record")
            ids.add(row[".id"])
            values = {k: v for k, v in row.items() if k != ".id"}
            if path==MOUNTS:
                snapshot = row.get("src","tmpfs")!="tmpfs"
                if snapshot and (row.get("mode")!="ro" or not row.get("sha256")):
                    raise ValueError("File mounts require ro mode and SHA-256")
                if not snapshot and (row.get("mode","rw")!="rw" or row.get("sha256")):
                    raise ValueError("Select rw and clear SHA-256 for a tmpfs mount")
            clean = _normalize(path, values)
            if clean != values or any(type(clean[k]) is not type(v) for k, v in values.items()):
                raise ValueError("Noncanonical container record")
            key = row["name"] if path == MAIN else (row["list"], row["key" if path == ENV else "dst"])
            if key in names:
                raise ValueError("Duplicate container name, environment key or mount")
            names.add(key)
    for row in tables[MAIN]:
        if not row.get("image") or {"file", "remote-image"} & row.keys():
            raise ValueError("Select an image")
        values = _selected(row, tables, ENV)
        keys = {line.partition("=")[0] for line in row.get("env", "").split("\n") if line}
        if len(values) + len(keys) > 32 or keys & {v["key"] for v in values}:
            raise ValueError("Select at most 32 environment values with distinct keys per container")
        mounts = _selected(row, tables, MOUNTS) + _tmpfs(row)
        if len({m["dst"] for m in mounts}) != len(mounts):
            raise ValueError("Two mounts use the same destination")
        if (len(mounts) > 8 or sum(m["size"] for m in mounts) > row["memory-max"] // 2
                or any(m["dst"].startswith(other["dst"] + "/") for m in mounts for other in mounts)):
            raise ValueError("Use at most eight nonoverlapping mounts totaling up to half the memory limit")
    if sum(row["start-on-boot"] for row in tables[MAIN]) > MAX_ACTIVE:
        raise ValueError("Too many containers selected for startup")


def _load():
    if not STATE.exists():
        return {"schema": 1, "tables": {path: [] for path in DEFAULTS}}
    data = json.loads(storage._read(STATE))
    validate_settings(data)
    return data


def _tmpfs(row):
    parts = [part.split(":") for part in row.get("tmpfs", "").split(",") if part]
    return [{"dst": dst, "size": int(size), "mode": mode} for dst, size, mode in parts]


def _public(path, row):
    if path == MAIN and row.get("env"):
        return {**row, "env": "\n".join(line.partition("=")[0] + "=" for line in row["env"].split("\n"))}
    if path == ENV:
        return {**{k: v for k, v in row.items() if k != "value"}, "value-set": True}
    if path == MOUNTS:
        return {"mode":"rw","src":"tmpfs",**row}
    return dict(row)


def _events():
    return json.loads(storage._read(EVENTS)) if EVENTS.exists() else []


def _event(row, message):
    # Fixed control-plane messages only. Never retain application output.
    with suppress(OSError, ValueError):
        entry = {".id": "*" + secrets.token_hex(8).upper(), "time": datetime.now(timezone.utc).isoformat(),
                 "container": row["name"], "message": message}
        storage._write(EVENTS, json.dumps((_events() + [entry])[-256:]).encode())


def _podman(*args, timeout=None):
    command = ("podman", "--remote=false", "--cgroup-manager=cgroupfs", "--events-backend=file", *args)
    if timeout is None:
        return extras._run(*command).strip()
    try:
        done = subprocess.run(["/usr/bin/podman", *command[1:]], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=timeout, check=True, env={"PATH": extras._PATH, "HOME": "/root", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        raise ValueError("Local podman operation failed") from None
    return done.stdout.decode(errors="replace").strip()


def _approved():
    ids = _podman("images", "--no-trunc", "--filter", "label=io.openros.run=true", "--format", "{{.ID}}")
    return {_digest(line) for line in ids.splitlines() if line}


def _images(tables):
    allowed = _approved()
    rows = {}
    for item in json.loads(_podman("images", "--no-trunc", "--format", "json") or "[]"):
        ident, size = _digest(item["Id"]), int(item.get("Size") or 0)
        rows[ident] = extras._row(LAYERS, ident, name=ident, size=_size(size), type="image", bytes=size,
                                  tag=extras._clean((item.get("Names") or [""])[0]), approved=ident in allowed,
                                  containers=sum(r["image"] == ident for r in tables[MAIN]))
    return list(rows.values())


def _size(size):
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{size} B"
        size /= 1024


def _archive(name):
    """Load an archive that a local administrator placed in the images folder and return the image it holds."""
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}", name):
        raise ValueError("Use the name of an archive in " + str(IMAGES))
    try:
        for entry, kind in ((IMAGES, stat.S_ISDIR), (IMAGES / name, stat.S_ISREG)):
            info = entry.lstat()
            if not kind(info.st_mode) or info.st_uid or info.st_mode & 0o022:
                raise ValueError("Image archives must be regular files of root that others cannot change")
    except FileNotFoundError:
        raise ValueError(f"There is no archive {name} in {IMAGES}") from None
    found = re.findall(r"sha256:[a-f0-9]{64}", _podman("load", "--quiet", "--input", str(IMAGES / name), timeout=300))
    if len(found) != 1:
        # An image with a tag is reported by name.
        found = [r["Id"] for r in json.loads(_podman("images", "--no-trunc", "--format", "json") or "[]")][:1]
    if not found:
        raise ValueError("The archive holds no image")
    return _digest(found[0])


def _export(row, name):
    """Write the image of a container as an archive that file= of a container takes."""
    name = name.rsplit("/", 1)[-1]
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}", name):
        raise ValueError("Use a simple name for the archive in " + str(IMAGES))
    size = _podman("image", "inspect", "--format", "{{.Size}}", row["image"])
    IMAGES.mkdir(mode=0o700, exist_ok=True)
    if IMAGES.is_symlink() or (IMAGES / name).exists():
        raise ValueError(f"There is an archive {name} already")
    space = os.statvfs(IMAGES)
    if not size.isdecimal() or space.f_bavail * space.f_frsize < int(size) + (64 << 20):
        raise ValueError("Not enough space for the archive")
    part = IMAGES / ("." + name + ".part")
    try:
        # With its tag, if it has one, so that it can be selected by name again.
        tag = _podman("image", "inspect", "--format", "{{if .RepoTags}}{{index .RepoTags 0}}{{end}}", row["image"])
        _podman("save", "--quiet", "--format=docker-archive", "--output=" + str(part), tag or row["image"], timeout=300)
        part.chmod(0o600)
        part.rename(IMAGES / name)
    finally:
        part.unlink(missing_ok=True)
    _event(row, "Image saved")
    return {".id": row[".id"], "name": row["name"], "operation": "save"}


def _image(values):
    """Replace a tag or an archive by the ID of an approved local image."""
    chosen = [key for key in ("image", "file", "remote-image") if values.get(key)]
    if len(chosen) > 1:
        raise ValueError("Select one image, file or remote-image")
    name = values.pop("remote-image", "")
    archive = values.pop("file", "")
    if archive:
        values["image"] = _archive(archive.rsplit("/", 1)[-1])
        if values["image"] not in _approved():
            raise ValueError("The image in this archive lacks the label io.openros.run=true")
    elif name:
        if re.fullmatch("(?:sha256:)?[a-f0-9]{64}", name):
            values["image"] = name
            return
        wanted = name if re.search(r":[^/]+$", name) else name + ":latest"
        for item in json.loads(_podman("images", "--no-trunc", "--filter", "label=io.openros.run=true", "--format", "json") or "[]"):
            if any(wanted == tag or tag.endswith("/" + wanted) for tag in item.get("Names") or []):
                values["image"] = _digest(item["Id"])
                return
        raise ValueError("This image is not on the router and OpenROS does not download images. "
                         f"Put an archive of it in {IMAGES} and select it as file")


def _logfile(row):
    return RUN / ("log-" + row[".id"][1:])


def _output(tables):
    """Recent output of the containers that have logging enabled."""
    for row in tables[MAIN]:
        try:
            with _logfile(row).open("rb") as stream:
                stream.seek(max(0, os.fstat(stream.fileno()).st_size - 32768))
                lines = stream.read().decode("utf-8", "replace").splitlines()
        except OSError:
            continue
        for index, line in enumerate(lines[-128:]):
            stamp, _, text = line.partition(" ")
            if not re.match(r"\d{4}-\d\d-\d\dT", stamp):
                continue
            message = "".join(c if c.isprintable() else " " for c in text.split(" ", 2)[-1])[:512]
            yield extras._row(LOG, (row[".id"], stamp, index), time=stamp, container=row["name"], message=message)


def _seconds(value):
    return datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", value)).timestamp()


def _facts(tables, live):
    """What the images and the running instances of the definitions report."""
    import openros_apps as apps
    if not tables[MAIN]:
        return {}
    images, facts = {}, {}
    wanted = sorted({row["image"] for row in tables[MAIN]} & {r["name"] for r in _images(tables)})
    sizes = {r["name"]: r for r in _images(tables)} if wanted else {}
    if wanted:
        template = ("{{.ID}}\t{{.Os}}\t{{.Architecture}}\t{{json .Config.Entrypoint}}\t{{json .Config.Cmd}}\t"
                    "{{json .Config.WorkingDir}}\t{{json .Config.User}}\t{{json .Config.StopSignal}}")
        for line in _podman("image", "inspect", "--format", template, *wanted).splitlines():
            fields = line.split("\t")
            if len(fields) != 8:
                continue
            values = [json.loads(field or "null") for field in fields[3:]]
            shown = [extras._clean(" ".join(v) if isinstance(v, list) else v or "") for v in values]
            images[_digest(fields[0])] = {"os": extras._clean(fields[1]), "arch": extras._clean(fields[2]), **{
                key: text for key, text in zip(("default-entrypoint", "default-cmd", "default-workdir", "default-user",
                                                "default-stop-signal"), shown) if text}}
    try:
        cache = json.loads(storage._read(RUN / "cpu.json", 4096))
    except (OSError, ValueError):
        cache = {}
    cache = {cid: cache[cid] for cid, _ in live.values() if cid in cache}
    for row in tables[MAIN]:
        fact = facts[row[".id"]] = dict(images.get(row["image"], {}))
        if row["image"] in sizes:
            fact.update({"app-size": sizes[row["image"]]["bytes"], "tag": sizes[row["image"]]["tag"]})
        if row[".id"] in live:
            cid = live[row[".id"]][0]
            _, metrics = apps._instance(live[row[".id"]])
            apps._usage(cache, cid, metrics)
            fact.update({k: metrics[k] for k in ("cpu-usage", "memory-current", "swap-current", "data-size") if k in metrics})
            count, _, health = _podman("container", "inspect", "--format",
                                       "{{.RestartCount}} {{if .State.Health}}{{.State.Health.Status}}{{end}}", cid).partition(" ")
            if count.isdecimal():
                fact["restart-count"] = int(count) + _watch_state().get(cid, {}).get("restarts", 0)
            if health in ("starting", "healthy", "unhealthy") and live[row[".id"]][1] == "running":
                fact["healthcheck-status"] = health
    with suppress(OSError):
        storage._write(RUN / "cpu.json", json.dumps(cache).encode())
    return facts


def _engine_name(row):
    return "openros-" + row[".id"][1:].lower()


def _instances(tables):
    """Classify by generated name, immutable image ID and instance label."""
    managed, external = {}, []
    names = {_engine_name(row): row for row in tables[MAIN]}
    # Never include free-form labels in a delimited record. A newline in a
    # third-party label must not inject a new row or redirect an operation.
    permitted = set(_podman("ps", "--all", "--no-trunc", "--filter", "label=io.openros.pause=true",
                            "--format", "{{.ID}}").splitlines())
    fmt = '{{.ID}}\t{{.Names}}\t{{.ImageID}}\t{{.State}}'
    for line in _podman("ps", "--all", "--no-trunc", "--format", fmt).splitlines():
        fields = line.split("\t")
        if len(fields) != 4 or not re.fullmatch("[a-f0-9]{64}", fields[0]):
            continue
        cid, name, image, state = fields
        current = names.get(name)
        state = extras._clean(state).lower()
        if current:
            field = '{{.Image}} {{index .Config.Labels "io.openros.instance"}}'
            image, _, instance = _podman("container", "inspect", "--format", field, cid).partition(" ")
            if (instance != current[".id"][1:] or _digest(image) != current["image"]
                    or current[".id"] in managed):
                raise ValueError("A container name is occupied by an unmanaged instance")
            managed[current[".id"]] = (cid, state)
        else:
            external.append(extras._row(MAIN, cid, name=extras._clean(name), image=extras._clean(image),
                                        state=state, status=state, managed=cid in permitted,
                                        disabled=state == "paused", owner="external", _cid=cid))
    return managed, external


def _controllers():
    return set(extras._text("/sys/fs/cgroup/cgroup.controllers").split())


def read(path):
    packages.require("container")
    if path not in SCHEMAS:
        raise ValueError("Unknown container view")
    with _locked():
        if path == LOG:
            rows = _events() + list(_output(_load()["tables"]))
            return sorted(rows, key=lambda row: _seconds(row["time"]))[-512:]
        if path == CONFIG:
            return [{".id": "*1", "provider": "Podman", "network": "none", "privileged": False,
                     "user": "65534:65534", "mounts": "tmpfs,verified read-only files", "pull-policy": "never",
                     "controllers": ",".join(sorted(_controllers())), "memory-max": MAX_MEMORY,
                     "max-containers": MAX_ACTIVE, **dict.fromkeys(TOTALS, ""), **_load().get("totals", {}), **_used()}]
        tables = _load()["tables"]
        if path == LAYERS:
            return _images(tables)
        if path != MAIN:
            return [_public(path, row) for row in tables[path]]
        managed, outside = _instances(tables)
        facts, rows = _facts(tables, managed), []
        for row in tables[MAIN]:
            status = managed.get(row[".id"], ("", "stopped"))[1]
            rows.append({**_public(path, row), **facts.get(row[".id"], {}), "state": status, "status": status, "owner": "OpenROS",
                         "managed": True, "disabled": status == "paused"})
        return rows + [{k: v for k, v in item.items() if k != "_cid"} for item in outside]


def allowance(total=None):
    """MiB that all running containers together may be given: half of the memory, within the limits of each."""
    if total is None:
        total = next(int(line.split()[1]) // 1024 for line in extras._text("/proc/meminfo").splitlines() if line.startswith("MemTotal:"))
    return min(total // 2, MAX_ACTIVE * MAX_MEMORY)


def _preflight(row, tables, live):
    if row["image"] not in _approved():
        raise ValueError("A locally approved image with this exact ID is required")
    if not CONTROLLERS <= _controllers():
        raise ValueError("Container launch requires cgroup v2 memory, cpu and pids controllers")
    if packages._state()["pending"].get("container") in ("disable", "uninstall"):
        raise ValueError("Cancel scheduled container deactivation first")
    consumers = [r for r in tables[MAIN] if r[".id"] != row[".id"] and r[".id"] in live]
    memory = {field: int(value.split()[0]) // 1024 for field, _, value in
              (line.partition(":") for line in extras._text("/proc/meminfo").splitlines())
              if field in ("MemTotal", "MemAvailable")}
    if (len(consumers) >= MAX_ACTIVE
            or sum(v["memory-max"] for v in consumers) + row["memory-max"] > allowance(memory.get("MemTotal", 0))
            or memory.get("MemAvailable", 0) < row["memory-max"] + 128):
        raise ValueError("Container count or router memory reserve would be exceeded")
    # Reject administrator-configured implicit host mounts. Never rely on an
    # implicit host-secret directory being absent from a particular image.
    for root in ("/usr/share/containers", "/etc/containers", "/root/.config/containers"):
        file = Path(root) / "mounts.conf"
        if file.exists() and any(line.split("#", 1)[0].strip() for line in file.read_text().splitlines()):
            raise ValueError("Podman default host mounts must be disabled for managed containers")
    hooks = RUN / "hooks"
    hooks.mkdir(mode=0o700, exist_ok=True)
    if hooks.is_symlink() or any(hooks.iterdir()):
        raise ValueError("External OCI hooks are not permitted")


def _share(totals):
    """Give the group all containers run in its limits."""
    if not GROUP.is_dir():
        if not totals:
            return
        GROUP.mkdir()
    for key, file in TOTALS.items():
        (GROUP / file).write_text(str(totals[key] << 20) if key in totals else "max")


def _used():
    return {key: int(extras._text(GROUP / file) or 0) if GROUP.is_dir() else 0
            for key, file in (("memory-current", "memory.current"), ("swap-current", "memory.swap.current"))}


def _configure(attrs, data):
    totals = data.setdefault("totals", {})
    if not attrs or attrs.keys() - TOTALS.keys():
        raise ValueError("Unknown or read-only container attribute")
    for key, value in attrs.items():
        if value == "":
            totals.pop(key, None)
        else:
            totals[key] = int(value)
    if not totals:
        del data["totals"]
    validate_settings(data)
    storage._write(STATE, (json.dumps(data, sort_keys=True) + "\n").encode())
    _share(totals)
    return dict(totals)


def _net(*args):
    return extras._run("ip", *args)


def _space(row):
    return "ct-" + row[".id"][1:].lower()


def _unwire(row):
    """Bring the interfaces of a container that ended back to the router. The pair would go away with its namespace."""
    space = _space(row)
    if not (Path("/run/netns") / space).exists():
        return
    import openros_network as net
    links = net.load()["links"]
    for at, name in enumerate(row["interface"].split(",") if row.get("interface") else ()):
        link = links.get(name)
        if link and link["kind"] == "veth" and not (Path("/sys/class/net") / link["peer"]).exists():
            with suppress(ValueError):
                _net("-n", space, "addr", "flush", "dev", f"eth{at}")
                _net("-n", space, "link", "set", "dev", f"eth{at}", "down")
                _net("-n", space, "link", "set", "dev", f"eth{at}", "netns", "1", "name", link["peer"])
                if not link.get("disabled"):
                    _net("link", "set", "dev", link["peer"], "up")
    _net("netns", "del", space)


def _wire(row):
    """A network of its own for a container: the far ends of its veth interfaces, with the addresses set on them."""
    import openros_interfaces as devices
    import openros_network as net
    config, space = net.load(), _space(row)
    names = row["interface"].split(",")
    for name in names:
        link = config["links"].get(name)
        if not link or link["kind"] != "veth":
            raise ValueError(f"There is no veth interface {name}")
        if not (Path("/sys/class/net") / link["peer"]).exists():
            raise ValueError(f"Another container uses the interface {name}")
        if config["ports"].get(link["peer"]):
            raise ValueError(f"The far end of {name} is a port of a bridge")
    _net("netns", "add", space)
    try:
        _net("-n", space, "link", "set", "dev", "lo", "up")
        for at, name in enumerate(names):
            values, dev = devices.saved(config, name), f"eth{at}"
            _net("link", "set", "dev", config["links"][name]["peer"], "netns", space, "name", dev)
            for address in filter(None, values.get("address", "").split(",")):
                _net("-n", space, "addr", "add", str(ipaddress.ip_interface(address)), "dev", dev,
                     *(["nodad"] if ":" in address else []))
            _net("-n", space, "link", "set", "dev", dev, "up")
            for key, version in (("gateway", "-4"), ("gateway6", "-6")):
                if values.get(key):
                    _net("-n", space, version, "route", "add", "default", "via", str(ipaddress.ip_address(values[key])), "dev", dev,
                         "metric", str(100 + at), "onlink")
    except Exception:
        _unwire(row)
        raise
    return "ns:/run/netns/" + space


def _snapshot_file(row,mount,folder):
    from openros_exchange_store import filename
    if not storage.status()["persistent"]:
        raise ValueError("Public file snapshots require an installed data volume")
    volume = storage.RW.stat().st_dev
    for parent in (storage.RW,folder.parent,folder):
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & 0o022 or st.st_dev!=volume:
            raise ValueError("Use a protected root-owned application directory")
    source = folder/filename(mount["src"])
    with os.fdopen(os.open(source,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),"rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_dev!=volume or info.st_uid
                or info.st_mode & 0o022 or info.st_size>mount["size"]<<20):
            raise ValueError("Choose a protected public regular file within the configured size")
        target = RUN/("snapshot-"+row[".id"][1:]+"-"+mount[".id"][1:])
        digest = hashlib.sha256()
        remaining = info.st_size
        target.unlink(missing_ok=True)
        try:
            with target.open("xb") as out:
                while remaining:
                    block = stream.read(min(remaining,131072))
                    if not block:
                        raise ValueError("Short source file")
                    out.write(block)
                    digest.update(block)
                    remaining -= len(block)
            if stream.read(1) or digest.hexdigest()!=mount["sha256"]:
                raise ValueError("Public file differs from the approved digest")
            target.chmod(0o444)
            return target
        except Exception:
            target.unlink(missing_ok=True)
            raise


def _approve_file(values, row):
    """Pin a file mount to the content the file has now, unless the caller gave a digest."""
    source = values.get("src", row.get("src", "tmpfs"))
    if source == "tmpfs":
        if "src" in values:
            values.update({"mode": "rw", "sha256": ""})
        return
    if values.get("sha256") or "src" not in values and not values.keys() & {"mode"}:
        return
    from openros_apps import DB, SETTINGS, _download
    from openros_exchange_store import filename
    path = _download(DB.load()[SETTINGS][0].get("download-path")) / filename(source)
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 64 << 20:
                raise ValueError("Mount a regular file of up to 64 MiB")
            values["sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError:
        raise ValueError(f"There is no file {source} in {path.parent}") from None
    values["mode"] = "ro"
    values.setdefault("size", max(1, -(-info.st_size >> 20), row.get("size", 1)))


def _clear_snapshots(row):
    for file in RUN.glob("snapshot-"+row[".id"][1:]+"-*"):
        file.unlink(missing_ok=True)


def _switches(row):
    """Podman arguments of the optional settings. Every value was validated by _option."""
    result = []
    names = [row[key] for key in ("hostname", "domain-name") if row.get(key)]
    if row.get("hostname"):
        result.append("--hostname=" + ".".join(names))
    if row.get("hosts"):
        result += ["--hosts-file=none", *("--add-host=" + entry for entry in row["hosts"].split(","))]
    else:
        result.append("--no-hosts")
    if row.get("dns") or row.get("domain-name"):
        if not (row.get("allow-outgoing-access") or row.get("interface")):
            if row.get("dns"):
                raise ValueError("DNS servers need outgoing access")
        else:
            result += ["--dns=" + server for server in row.get("dns", "").split(",") if server]
            result += ["--dns-search=" + row["domain-name"]] if row.get("domain-name") else []
    if row.get("memory-high"):
        result.append(f"--cgroup-conf=memory.high={row['memory-high'] << 20}")
    if row.get("cpu-list"):
        result.append("--cpuset-cpus=" + row["cpu-list"])
    if row.get("workdir"):
        result.append("--workdir=" + row["workdir"])
    if row.get("stop-signal"):
        result.append("--stop-signal=" + row["stop-signal"])
    if row.get("logging"):
        result += ["--log-driver=k8s-file", "--log-opt=max-size=256kb", "--log-opt=path=" + str(_logfile(row))]
    else:
        result.append("--log-driver=none")
    if row.get("healthcheck-cmd") and _test(row["healthcheck-cmd"]):
        # The router has no systemd, so _watch runs the check when it is due.
        result += ["--health-cmd=" + _test(row["healthcheck-cmd"]), "--health-interval=disable",
                   f"--health-timeout={row.get('healthcheck-timeout', 30)}s", f"--health-retries={row.get('healthcheck-retries', 3)}",
                   f"--health-start-period={row.get('healthcheck-start-period', 0)}s"]
    else:
        result.append("--no-healthcheck")
    policy = row.get("restart-policy", "no")
    if policy != "no" and not _delayed(row):
        limit = ":" + str(row["restart-max-count"]) if policy == "on-failure" and row.get("restart-max-count") else ""
        result.append("--restart=" + policy + limit)
    return result


def _delayed(row):
    """True when OpenROS starts the container again itself, after its restart interval."""
    return bool(row.get("restart-interval")) and row.get("restart-policy", "no") != "no"


def _watched(row):
    return _delayed(row) or bool(row.get("healthcheck-cmd") and _test(row["healthcheck-cmd"]))


def _watch_state():
    try:
        return json.loads(storage._read(RUN / "watch.json", 16384))
    except (OSError, ValueError):
        return {}


def _user(row):
    user = row.get("user", "65534")
    return user if ":" in user else user + ":65534"


def _create(row, tables):
    # Every argument is generated here. In particular, no image-supplied
    # volumes, host devices, sockets, pulls or host network. A command of the user's
    # own runs what the approved image holds, as the same user and as confined.
    args = ["--hooks-dir=" + str(RUN / "hooks"), "--runtime=crun", "create", "--pull=never",
            "--name=" + _engine_name(row), "--label=io.openros.instance=" + row[".id"][1:],
            "--label=io.openros.pause=false", "--http-proxy=false",
            "--user=" + _user(row), "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--read-only", "--read-only-tmpfs=false", "--image-volume=ignore",
            "--ipc=private", "--pid=private", "--uts=private", "--cgroupns=private",
            "--pids-limit=64", "--cpus=0.5", "--ulimit=nofile=256:256", f"--shm-size={row.get('shm-size', 4)}m",
            f"--memory={row['memory-max']}m", f"--memory-swap={row['memory-max'] + row.get('swap-max', 0)}m",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=4m,mode=1777"]
    args += _switches(row)
    if row.get("entrypoint"):
        args.append("--entrypoint=" + json.dumps(_words(row["entrypoint"])))
    mode = "ns" if row.get("interface") else "slirp4netns" if row.get("allow-outgoing-access") else "none"
    args.append("--network=" + _wire(row) if mode == "ns" else "--network=" + mode + (":allow_host_loopback=false,enable_ipv6=false" if mode == "slirp4netns" else ""))
    allowed = {"/tmp", "/dev/shm"}
    snapshots = {}
    folder = None
    for mount in _selected(row, tables, MOUNTS) + _tmpfs(row):
        if mount.get("src","tmpfs")!="tmpfs":
            if folder is None:
                # Read one atomic settings generation for all files in this launch.
                from openros_apps import DB, SETTINGS, _download
                folder = _download(DB.load()[SETTINGS][0].get("download-path"))
            target = _snapshot_file(row,mount,folder)
            snapshots[mount["dst"]] = str(target)
            args.append(f"--volume={target}:{mount['dst']}:ro,noexec,nosuid,nodev")
            continue
        allowed.add(mount["dst"])
        bits = "1777" if mount.get("mode", "rw") == "rw" else mount["mode"]
        args.append(f"--tmpfs={mount['dst']}:rw,noexec,nosuid,nodev,size={mount['size']}m,mode={bits}")
    values = _selected(row, tables, ENV) + [dict(zip(("key", "value"), line.split("=", 1)))
                                            for line in row.get("env", "").split("\n") if line]
    envfile = RUN / (secrets.token_hex(16) + ".env")
    try:
        if values:
            storage._write(envfile, "".join(v["key"] + "=" + v["value"] + "\n" for v in values).encode())
            args.append("--env-file=" + str(envfile))
        cid = _podman(*args, row["image"], *(_words(row["cmd"]) if row.get("cmd") else ()))
    finally:
        envfile.unlink(missing_ok=True)
    if not re.fullmatch("[0-9a-f]{64}", cid):
        raise ValueError("Podman did not return a valid container ID")
    try:
        # Validate the actual generated mounts before the image entrypoint
        # runs. Do not request inspect JSON containing the environment.
        fields = '{{range .Mounts}}{{.Type}} {{.Destination}} {{.Source}} {{.RW}}{{"\\n"}}{{end}}'
        mounts = _podman("container", "inspect", "--format", fields, cid)
        for line in mounts.splitlines():
            kind,dest,source,rw = line.split(" ",3)
            if kind=="bind" and snapshots.get(dest)==source and rw=="false":
                del snapshots[dest]
                continue
            if kind != "tmpfs" or dest not in allowed:
                raise ValueError("Refusing an implicit or unapproved container mount")
        if snapshots:
            raise ValueError("A requested file snapshot was not mounted")
        actual = _podman("container", "inspect", "--format", "{{.Image}}", cid)
        if _digest(actual) != row["image"]:
            raise ValueError("Podman resolved an unexpected image")
        actual_mode = _podman("container", "inspect", "--format", "{{.HostConfig.NetworkMode}}", cid)
        if actual_mode.partition(":")[0] != mode:
            raise ValueError("Podman did not select the approved application network")
        _podman("start", cid)
    except Exception:
        # A non-forced rm cannot kill a process that actually started if a
        # delayed engine response caused a timeout.
        with suppress(ValueError):
            _podman("rm", cid)
        raise


def _stop(instance, wait=4):
    cid, state = instance
    if state == "paused":
        _podman("unpause", cid)
    if state not in ENDED:
        _podman("stop", f"--time={wait}", cid, timeout=wait + 30)
    # The immutable definition remains. Drop the stopped instance and its
    # copied environment so no stale configuration is reused on the next run.
    _podman("rm", cid)


def _lifecycle(row, verb, tables, live):
    instance = live.get(row[".id"])
    if verb in ("start", "restart"):
        if instance and verb == "start" and instance[1] not in ENDED:
            raise ValueError("Container is already active")
        _preflight(row, tables, live)
        if instance:
            _stop(instance, row.get("stop-time", 4))
        _unwire(row)
        _clear_snapshots(row)
        _logfile(row).unlink(missing_ok=True)
        try:
            _share(_load().get("totals", {}))
            _create(row, tables)
        except Exception:
            _clear_snapshots(row)
            _unwire(row)
            raise
        if _watched(row):
            import openros_provider as provider
            provider.worker(__file__, "containers")
    elif verb == "stop":
        if instance:
            _stop(instance, row.get("stop-time", 4))
        _unwire(row)
        _clear_snapshots(row)
    else:
        if not instance or instance[1] not in ("running", "paused"):
            raise ValueError("Pause and resume require an active container")
        if (instance[1] == "paused") != (verb == "disable"):
            _podman("pause" if verb == "disable" else "unpause", instance[0])
    _event(row, {"start": "Started", "stop": "Stopped", "restart": "Restarted",
                 "enable": "Resumed", "disable": "Paused"}[verb])
    return {".id": row[".id"], "name": row["name"], "operation": verb}


def _edit(path, verb, attrs, data):
    tables = data["tables"]
    rows = tables[path]
    values = dict(attrs)
    if "old-src" in values:
        raise ValueError("The previous source is assigned automatically")
    ref = values.pop(".id", None)
    image = {}
    if path == MAIN and verb == "kill":
        number = _option("stop-signal", str(values.pop("signal", None) or "9"))
        row = next((r for r in rows if r[".id"] == ref), None)
        running = _instances(tables)[0].get(ref) if row and not values else None
        if not running or running[1] != "running":
            raise ValueError("Select a running container")
        # A process that ends on this signal leaves the container stopped, as on the reference.
        _podman("kill", "--signal=" + number, running[0])
        if _delayed(row) and number in ("9", "15", row.get("stop-signal")):
            storage._write(RUN / "watch.json", json.dumps({**_watch_state(), running[0]: {"held": True}}).encode())
        _event(row, "Signaled")
        return {".id": ref, "name": row["name"], "operation": verb}
    if path == MAIN and verb == "save":
        row = next((r for r in rows if r[".id"] == ref), None)
        if not row or values.keys() != {"file"}:
            raise ValueError("Select a container and a file")
        return _export(row, values["file"])
    changed = {}
    if path == MAIN and verb == "run":
        # What the command gives holds for this one start.
        changed, values, verb = _normalize(MAIN, values), {}, "start"
    if path == MAIN and verb == "repull":
        if values.keys() - {"file", "remote-image"}:
            raise ValueError("Select a file or an image")
        image, values = values, {}
    if verb not in ("set", "add") and values:
        raise ValueError("Select one container record by ID")
    row = next((r for r in rows if r[".id"] == ref), None)
    if verb == "add":
        if ref is not None:
            raise ValueError("IDs are assigned on creation")
    elif not row:
        if path == MAIN and verb in ("enable", "disable") and ref:
            _, outside = _instances(tables)
            found = [r for r in outside if r[".id"] == ref]
            if len(found) == 1 and found[0]["managed"] and found[0]["state"] in ("running", "paused"):
                # Keep the existing opt-in pause behavior for externally
                # created containers. No other action accepts external IDs.
                target = found[0]
                if target["disabled"] != (verb == "disable"):
                    _podman("pause" if verb == "disable" else "unpause", target["_cid"])
                return {".id": ref, "name": target["name"], "operation": verb}
        raise ValueError("Select an OpenROS-managed record")
    live = _instances(tables)[0] if tables[MAIN] else {}
    if path == MAIN and verb in ("set", "remove", "repull") and live.get(ref, ("", ""))[1] in ENDED:
        # Its program ended by itself. What is left of it does not stand in the way of a change.
        _stop(live.pop(ref))
        _unwire(row)
        _clear_snapshots(row)
    if path == MAIN and verb == "repull":
        if ref in live:
            raise ValueError("Stop the container before replacing its image")
        if not {"file", "remote-image"} & {k for k, v in image.items() if v}:
            image["remote-image"] = row["image"]
        _image(image)
        verb, values = "set", {"image": image["image"]}
    if path == MAIN and verb not in ("add", "set", "remove"):
        return _lifecycle({**row, **changed}, verb, tables, live)
    if path == MAIN and ref in live:
        raise ValueError("Stop the container before editing or removing its definition")
    old_list = row.get("list") if row else None
    if path == MOUNTS and verb in ("add", "set"):
        _approve_file(values, row or {})
    if path == MAIN and verb == "add":
        _image(values)
        if not values.get("image"):
            raise ValueError("Select an image")
    empty = [key for key in values if path == MAIN and key in OPTIONS and values[key] == ""]
    for key in empty:
        del values[key]
    if verb == "add":
        row = {".id": "*" + secrets.token_hex(8).upper(), **DEFAULTS[path], **_normalize(path, values)}
        rows.append(row)
    elif verb == "set":
        if not values and not empty:
            raise ValueError("Missing configuration")
        if path==MOUNTS and "src" in values and values["src"]!=row.get("src","tmpfs"):
            row["old-src"] = row.get("src","tmpfs")
        if path == MAIN and {"file", "remote-image"} & values.keys():
            raise ValueError("Use repull to replace the image")
        if path == MAIN and values.get("env"):
            # A key without a value keeps the value it has.
            known = dict(line.split("=", 1) for line in row.get("env", "").split("\n") if line)
            values["env"] = "\n".join(line + known.get(line[:-1], "") if line.endswith("=") else line
                                      for line in values["env"].replace("\r", "").split("\n") if line)
        for key in empty:
            row.pop(key, None)
        row.update(_normalize(path, values))
    elif verb == "remove":
        rows.remove(row)
    else:
        row["disabled"] = verb == "disable"
    validate_settings(data)
    if path in LISTS:
        for container in tables[MAIN]:
            if (container[".id"] in live and live[container[".id"]][1] not in ENDED and
                    {old_list, row["list"]}.intersection(container[LISTS[path]].split(","))):
                raise ValueError("Stop containers using this list before changing it")
    elif verb != "remove" and (verb == "add" or "image" in values or row["start-on-boot"]):
        if row["image"] not in _approved():
            raise ValueError("Select an approved local image from Layers")
    storage._write(STATE, (json.dumps(data, sort_keys=True) + "\n").encode())
    if path == MAIN:
        _event(row, {"add": "Defined", "set": "Updated", "remove": "Removed"}[verb])
    return {".id": ref, "removed": True} if verb == "remove" else _public(path, row)


def change(path, verb, attrs):
    packages.require("container")
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported container operation")
    with _locked():
        data = _load()
        return _configure(attrs, data) if path == CONFIG else _edit(path, verb, attrs, data)


def _check(row, cid):
    """Run the health check of one container and return its state afterwards."""
    limit = row.get("healthcheck-timeout", 30)
    with suppress(OSError, subprocess.SubprocessError):
        subprocess.run(["/usr/bin/podman", "--remote=false", "--cgroup-manager=cgroupfs", "--events-backend=file", "healthcheck", "run", cid],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=limit + 20,
                       env={"PATH": extras._PATH, "HOME": "/root", "LC_ALL": "C"})
    with suppress(ValueError):
        return _podman("container", "inspect", "--format", "{{if .State.Health}}{{.State.Health.Status}}{{end}}", cid)
    return ""


def _again(row, cid, state):
    """Start a container that ended by itself again. False when it is not to run any more."""
    policy, count = row.get("restart-policy", "no"), state.get("restarts", 0)
    code = _podman("container", "inspect", "--format", "{{.State.ExitCode}}", cid)
    if state.get("held") or policy == "on-failure" and (code == "0" or count >= row.get("restart-max-count", 1 << 30)):
        return False
    _podman("start", cid)
    _event(row, "Restarted")
    return True


def _watch():
    """Run the health checks that are due, and start containers again after their restart interval.

    It ends when no running container needs it. The next start of one that does begins it again."""
    checks, ended, began = {}, {}, {}

    def seen():
        # Every start and stop writes an event.
        return EVENTS.stat().st_mtime_ns if EVENTS.exists() else 0

    while True:
        before, due = seen(), [time.monotonic() + 30]
        with _locked():
            tables = _load()["tables"]
            live = _instances(tables)[0] if any(map(_watched, tables[MAIN])) else {}
            rows = [(row, *live[row[".id"]]) for row in tables[MAIN] if _watched(row) and row[".id"] in live]
            state = {cid: value for cid, value in _watch_state().items() if any(cid == other for _, other, _ in rows)}
            now = time.monotonic()
            for row, cid, status in rows:
                if status != "exited" or not _delayed(row):
                    ended.pop(cid, None)
                elif now - ended.setdefault(cid, now) >= row["restart-interval"]:
                    entry = state.setdefault(cid, {})
                    try:
                        started = _again(row, cid, entry)
                    except ValueError:
                        _event(row, "Restart failed")
                        started = False
                    if started:
                        entry["restarts"] = entry.get("restarts", 0) + 1
                        ended.pop(cid)
                        began.pop(cid, None)
                    else:
                        entry["held"] = True
            storage._write(RUN / "watch.json", json.dumps(state).encode())
            waiting = [row for row, cid, status in rows if status in ("running", "paused") or cid in ended and not state.get(cid, {}).get("held")]
            if not waiting:
                # The lock goes with the process, so a container that starts next finds no worker and begins one.
                workers.leave()
        for row, cid, status in rows:
            if status != "running" or not (row.get("healthcheck-cmd") and _test(row["healthcheck-cmd"])):
                continue
            now = time.monotonic()
            early = now - began.setdefault(cid, now) < row.get("healthcheck-start-period", 0)
            every = row.get("healthcheck-start-interval", 5) if early else row.get("healthcheck-interval", 30)
            if now - checks.get(cid, began[cid]) < every:
                due.append(checks.get(cid, began[cid]) + every)
                continue
            checks[cid] = now
            due.append(now + every)
            if _check(row, cid) == "unhealthy" and row.get("stop-on-unhealthy"):
                with _locked():
                    tables = _load()["tables"]
                    current = _instances(tables)[0]
                    if row in tables[MAIN] and current.get(row[".id"], ("",))[0] == cid:
                        _event(row, "Unhealthy")
                        _lifecycle(row, "stop", tables, current)
        # The kernel's group of a container goes when it ends, which costs nothing to see.
        groups = [GROUP / ("libpod-" + cid) for _, cid, status in rows if status == "running"]
        if any(not state.get(cid, {}).get("held") for cid in ended):
            due.append(0)
        while True:
            time.sleep(1)
            if time.monotonic() >= min(due) or seen() != before or not all(group.exists() for group in groups):
                break


def shell(ref, cmd, direct=False, workdir="", timeout=10):
    """Run a program inside a running container as its own user, and return what it prints. It gets nothing to read."""
    packages.require("container")
    with _locked():
        row = next((r for r in _load()["tables"][MAIN] if r[".id"] == ref), None)
        instance = _instances({**_load()["tables"]})[0].get(ref) if row else None
    if not instance or instance[1] != "running":
        raise ValueError("Select a running container")
    options = ["--workdir=" + _option("workdir", workdir)] if workdir else []
    words = _words(cmd) if direct else [*_words(row.get("shell") or "/bin/sh"), "-c", cmd]
    # The program is bound to the container and its limits. The timeout ends the wait and closes its output.
    done = subprocess.run(["/usr/bin/timeout", "--kill-after=2", str(timeout), "/usr/bin/podman", "--remote=false",
                           "--cgroup-manager=cgroupfs", "--events-backend=file", "exec", *options, instance[0], *words],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout + 10,
                          env={"PATH": extras._PATH, "HOME": "/root", "LC_ALL": "C"})
    if done.returncode == 124:
        raise ValueError(f"The program did not end within {timeout} seconds")
    return done.stdout[-(256 << 10):].decode(errors="replace")


def boot():
    if not STATE.exists() or not packages.enabled("container"):
        return
    failures = 0
    with _locked():
        tables = _load()["tables"]
        for row in tables[MAIN]:
            if not row["start-on-boot"]:
                continue
            try:
                live, _ = _instances(tables)
                if live.get(row[".id"], ("", ""))[1] in ("running", "paused"):
                    continue
                _lifecycle(row, "start", tables, live)
            except (OSError, ValueError):
                _event(row, "Startup unavailable")
                failures += 1
    if failures:
        raise ValueError(f"{failures} optional container startup(s) unavailable")


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["--worker"]:
        workers.begin()
        _watch()
    if sys.argv[1:] != ["replay"]:
        raise SystemExit("Expected replay")
    boot()
