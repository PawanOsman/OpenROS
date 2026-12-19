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
import stat
import json
import os
from pathlib import Path
import re
import secrets

import openros_extras as extras
import openros_packages as packages
import openros_storage as storage

MAIN = "container"
ENV = "container/envs"
MOUNTS = "container/mounts"
CONFIG = "container/config"
LAYERS = "container/layers"
LOG = "container/log"
EDIT = "add set remove enable disable"
SCHEMAS = {
    MAIN: (EDIT + " start stop restart",
           "*name *image envlists mountlists #memory-max ?start-on-boot ?allow-outgoing-access comment !state !status !disabled !managed !owner"),
    ENV: (EDIT, "*list *key *value ?disabled comment !value-set"),
    MOUNTS: (EDIT, "*list *dst #size ?disabled comment mode src sha256 !old-src"),
    CONFIG: ("", "!provider !network !privileged !user !mounts !pull-policy !controllers !memory-max !max-containers"),
    LAYERS: ("", "!name !size !type !approved !containers"),
    LOG: ("", "!time !container !message"),
}
SINGLE = {CONFIG}
SECRET_FIELDS = {ENV: {"value"}}
HINTS = {
    MAIN: "Use an approved local image ID from Layers. Add creates a stopped definition. Start runs the image defaults. Disable pauses, Enable resumes. Memory in MiB.",
    ENV: "Named environment lists. Values are private. Stop every consuming instance before editing a list.",
    MOUNTS: "Choose tmpfs for temporary storage. To mount a public file from App Settings / Download Path, "
            "set src to its basename, a full SHA-256, mode ro and a /data/name destination. Size is the MiB limit.",
    CONFIG: "Local, non-root image processes. Network access is off by default. Outgoing access permits IPv4 connections including private destinations. No host directories, pulls, privileged mode or executable overrides.",
    LAYERS: "Build a trusted image offline with LABEL io.openros.run=true. A local administrator loads the archive into rootful Podman. Use its full approved ID. Backups contain definitions only.",
    LOG: "Local lifecycle events since boot. Application output and environment values are excluded.",
}
STATE = Path("/etc/openros/containers.json")
RUN = Path("/run/openros-containers")
EVENTS = RUN / "events.json"
DEFAULTS = {MAIN: {"memory-max": 64, "envlists": "", "mountlists": "", "start-on-boot": False},
            ENV: {"disabled": False}, MOUNTS: {"disabled": False, "size": 8}}
LIMITS = {MAIN: 16, ENV: 128, MOUNTS: 64}
LISTS = {ENV: "envlists", MOUNTS: "mountlists"}
MAX_ACTIVE = 4
MAX_MEMORY = 256
CONTROLLERS = {"pids", "memory", "cpu"}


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


def _normalize(path, values):
    allowed = {k.lstrip("*?#") for k in SCHEMAS[path][1].split() if not k.startswith("!")}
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
            if (not isinstance(value, str) or not re.fullmatch("[A-Z][A-Z0-9_]{0,63}", value)
                    or value.startswith(("LD_", "DYLD_", "BASH_", "CONTAINERS_", "OCI_", "XDG_"))
                    or value in ("PATH", "HOME", "SHELL", "IFS", "ENV", "HOSTNAME", "GCONV_PATH")):
                raise ValueError("Expected an uppercase application environment key")
        elif key == "value":
            if (not isinstance(value, str) or not value or not value.isprintable()
                    or value != value.strip() or len(value.encode()) > 1024):
                raise ValueError("Use a nonempty single-line environment value without surrounding whitespace")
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
            if not isinstance(value, str) or not re.fullmatch(r"/data(?:/[A-Za-z0-9_][A-Za-z0-9_-]{0,31})?", value):
                raise ValueError("Temporary mounts are limited to /data or /data/name")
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
    if set(names) - {v["list"] for v in tables[path]}:
        raise ValueError("Referenced list does not exist or is still in use")
    items = [v for v in tables[path] if v["list"] in names and not v["disabled"]]
    field = "key" if path == ENV else "dst"
    if len({v[field] for v in items}) != len(items):
        raise ValueError("Duplicate environment keys or mount destinations in selected lists")
    return items


def validate_settings(data):
    if (not isinstance(data, dict) or data.keys() != {"schema", "tables"}
            or type(data["schema"]) is not int or data["schema"] != 1
            or not isinstance(data["tables"], dict) or data["tables"].keys() != DEFAULTS.keys()):
        raise ValueError("Invalid container configuration")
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
                if snapshot and (row.get("mode")!="ro" or not row.get("sha256") or row["dst"]=="/data"):
                    raise ValueError("File mounts require ro mode, SHA-256 and a /data/name destination")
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
        if len(_selected(row, tables, ENV)) > 32:
            raise ValueError("Select at most 32 environment values per container")
        mounts = _selected(row, tables, MOUNTS)
        if (len(mounts) > 8 or sum(m["size"] for m in mounts) > row["memory-max"] // 2
                or len(mounts) > 1 and any(m["dst"] == "/data" for m in mounts)):
            raise ValueError("Use at most eight nonoverlapping mounts totaling up to half the memory limit")
    if sum(row["start-on-boot"] for row in tables[MAIN]) > MAX_ACTIVE:
        raise ValueError("Too many containers selected for startup")


def _load():
    if not STATE.exists():
        return {"schema": 1, "tables": {path: [] for path in DEFAULTS}}
    data = json.loads(storage._read(STATE))
    validate_settings(data)
    return data


def _public(path, row):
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


def _podman(*args):
    return extras._run("podman", "--remote=false", "--cgroup-manager=cgroupfs", "--events-backend=file", *args).strip()


def _approved():
    ids = _podman("images", "--no-trunc", "--filter", "label=io.openros.run=true", "--format", "{{.ID}}")
    return {_digest(line) for line in ids.splitlines() if line}


def _images(tables):
    allowed = _approved()
    rows = {}
    for line in _podman("images", "--no-trunc", "--format", "{{.ID}}\t{{.Size}}").splitlines():
        value, _, size = line.partition("\t")
        ident = _digest(value)
        rows[ident] = extras._row(LAYERS, ident, name=ident, size=extras._clean(size), type="image",
                                  approved=ident in allowed,
                                  containers=sum(r["image"] == ident for r in tables[MAIN]))
    return list(rows.values())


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
            return _events()
        if path == CONFIG:
            return [{".id": "*1", "provider": "Podman", "network": "none", "privileged": False,
                     "user": "65534:65534", "mounts": "tmpfs,verified read-only files", "pull-policy": "never",
                     "controllers": ",".join(sorted(_controllers())), "memory-max": MAX_MEMORY,
                     "max-containers": MAX_ACTIVE}]
        tables = _load()["tables"]
        if path == LAYERS:
            return _images(tables)
        if path != MAIN:
            return [_public(path, row) for row in tables[path]]
        managed, outside = _instances(tables)
        rows = []
        for row in tables[MAIN]:
            status = managed.get(row[".id"], ("", "stopped"))[1]
            rows.append({**row, "state": status, "status": status, "owner": "OpenROS",
                         "managed": True, "disabled": status == "paused"})
        return rows + [{k: v for k, v in item.items() if k != "_cid"} for item in outside]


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
            or sum(v["memory-max"] for v in consumers) + row["memory-max"] > memory.get("MemTotal", 0) // 2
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


def _clear_snapshots(row):
    for file in RUN.glob("snapshot-"+row[".id"][1:]+"-*"):
        file.unlink(missing_ok=True)


def _create(row, tables):
    # Every argument is generated here. In particular, no image-supplied
    # volumes, command overrides, host devices, sockets, pulls or host network.
    args = ["--hooks-dir=" + str(RUN / "hooks"), "--runtime=crun", "create", "--pull=never",
            "--name=" + _engine_name(row), "--label=io.openros.instance=" + row[".id"][1:],
            "--label=io.openros.pause=false", "--no-hosts", "--http-proxy=false",
            "--user=65534:65534", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--read-only", "--read-only-tmpfs=false", "--image-volume=ignore", "--log-driver=none",
            "--no-healthcheck", "--ipc=private", "--pid=private", "--uts=private", "--cgroupns=private",
            "--pids-limit=64", "--cpus=0.5", "--ulimit=nofile=256:256", "--shm-size=4m",
            f"--memory={row['memory-max']}m", f"--memory-swap={row['memory-max']}m",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=4m,mode=1777"]
    mode = "slirp4netns" if row.get("allow-outgoing-access") else "none"
    args.append("--network=" + mode + (":allow_host_loopback=false,enable_ipv6=false" if mode == "slirp4netns" else ""))
    allowed = {"/tmp", "/dev/shm"}
    snapshots = {}
    folder = None
    for mount in _selected(row, tables, MOUNTS):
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
        args.append(f"--tmpfs={mount['dst']}:rw,noexec,nosuid,nodev,size={mount['size']}m,mode=1777")
    values = _selected(row, tables, ENV)
    envfile = RUN / (secrets.token_hex(16) + ".env")
    try:
        if values:
            storage._write(envfile, "".join(v["key"] + "=" + v["value"] + "\n" for v in values).encode())
            args.append("--env-file=" + str(envfile))
        cid = _podman(*args, row["image"])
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


def _stop(instance):
    cid, state = instance
    if state == "paused":
        _podman("unpause", cid)
    if state not in ("created", "configured", "stopped", "exited"):
        _podman("stop", "--time=4", cid)
    # The immutable definition remains. Drop the stopped instance and its
    # copied environment so no stale configuration is reused on the next run.
    _podman("rm", cid)


def _lifecycle(row, verb, tables, live):
    instance = live.get(row[".id"])
    if verb in ("start", "restart"):
        if instance and verb == "start" and instance[1] not in ("created", "configured", "stopped", "exited"):
            raise ValueError("Container is already active")
        _preflight(row, tables, live)
        if instance:
            _stop(instance)
        _clear_snapshots(row)
        try:
            _create(row, tables)
        except Exception:
            _clear_snapshots(row)
            raise
    elif verb == "stop":
        if instance:
            _stop(instance)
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
    if path == MAIN and verb not in ("add", "set", "remove"):
        return _lifecycle(row, verb, tables, live)
    if path == MAIN and ref in live:
        raise ValueError("Stop the container before editing or removing its definition")
    old_list = row.get("list") if row else None
    if verb == "add":
        row = {".id": "*" + secrets.token_hex(8).upper(), **DEFAULTS[path], **_normalize(path, values)}
        rows.append(row)
    elif verb == "set":
        if not values:
            raise ValueError("Missing configuration")
        if path==MOUNTS and "src" in values and values["src"]!=row.get("src","tmpfs"):
            row["old-src"] = row.get("src","tmpfs")
        row.update(_normalize(path, values))
    elif verb == "remove":
        rows.remove(row)
    else:
        row["disabled"] = verb == "disable"
    validate_settings(data)
    if path in LISTS:
        for container in tables[MAIN]:
            if (container[".id"] in live and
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
        return _edit(path, verb, attrs, _load())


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
    if sys.argv[1:] != ["replay"]:
        raise SystemExit("Expected replay")
    boot()
