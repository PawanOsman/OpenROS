#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""OpenROS data volume, local accounts and authenticated configuration backups.

The live root stays in RAM. Only managed data crosses a reboot. The designated
ext4 disk must be trusted like an installed system disk. Backups are encrypted
even on a machine without a user-supplied export password.
"""
from __future__ import annotations

import base64
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from openros_ports import migrate

ETC = Path("/etc")
RW = Path("/rw")
IMAGE = Path("/run/openros-image")
DEFAULTS = Path("/run/openros-image-defaults")
LIMIT = 16 << 20
FILE_LIMIT = 4 << 20
MAGIC = b"OpenROS-backup\x01"
VOLUME = b"OpenROS configuration volume v1\n"
# Only these files may enter the backup or survive image upgrades. Never
# restore shell startup files, system service scripts or arbitrary ZIP paths.
MANAGED = {
    "openros": r"(?:access|config|ports|dhcp6|engine|network|firewall|ipsec|ipv6|openflow|scripts|scheduler|packages|sections|time|wifi|winbox-users|dhcp-edge|redundancy|hotspot|cwmp|qos|mqtt|containers|snmp|logging|peripherals|dude|pppoe|eoip|mpls|mpls-mangle|hardware|switch-chip|switch-dcb|switch-mirror|discovery|capsman|l2tp|disks|ptp|rsvp|board-peer|capsman-routeros|bgp-vpls|capsman-enrollment|capsman-ap|script-events|site|policy|observer|iot|lines|detect-internet|apps|flow|switch-rules|lte|exchange|fabric|shares|display|ovpn|crl|reverse|gateway|media|mail|figman|home|fans|presentation|link-measure|scep|routing-sstp|webcache|webproxy|routing-switch|routing-l2tp|iot-lora|iot-wiliot|apptraffic|serial-access|radio-observations|keymat|traces|lab|socks|sms|ppp-tunnels|note|listeners)\.json|management\.conf|note\.txt|authorized_keys",
    "openros/certs": r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}\.(?:crt|key|pem)",
    "openros/client-keys": r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}\.key",
    "wireguard": r"[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,14}\.(?:key|psk|conf)",
    "ssh": r"ssh_host_(?:rsa|ecdsa|ed25519)_key(?:\.pub)?",
    "dnsmasq.d": r"(?:openros|dhcp-[a-zA-Z0-9_.:-]+)\.conf",
    "frr": r"(?:frr|vtysh)\.conf",
    "snmp": r"snmpd\.conf",
}
ACCOUNT_FIELDS = {"passwd": 7, "shadow": 9, "group": 4, "gshadow": 4}


def status():
    # The tmpfs overlay also has a /rw directory. Require a separate writable
    # ext4 mount, not just a successful write or the existence of a marker.
    device = None
    for line in Path("/proc/self/mounts").read_text().splitlines():
        source, target, fs, options, *_ = line.split()
        if target == str(RW):
            if fs != "ext4" or not {"rw", "nosuid", "nodev", "noexec"}.issubset(options.split(",")):
                raise ValueError("expected a writable ext4 volume with nosuid,nodev,noexec at /rw")
            device = source
    return {"persistent": bool(device), "device": device, "directory": str(RW),
            "restore_pending": (RW / ".restore").exists()}


def _read(path, limit=FILE_LIMIT):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as fp:
        if not stat.S_ISREG(os.fstat(fp.fileno()).st_mode):
            raise ValueError(f"not a regular file: {path}")
        data = fp.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"file too large: {path}")
    return data


def _flush(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write(path, data, mode=0o600):
    """Atomic replacement with no plaintext temporary file outside its directory."""
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fp:
            os.fchmod(fd, mode)
            fp.write(data)
            fp.flush()
            os.fsync(fd)
        os.replace(tmp, path)
        _flush(path.parent)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _accounts():
    # Retain local accounts and the root password. Preserve the new image's
    # package accounts, root shell and default groups during an upgrade.
    data = {f: (ETC / f).read_text().splitlines() for f in ACCOUNT_FIELDS}
    for primary, secondary in (("passwd", "shadow"), ("group", "gshadow")):
        data[primary] = [row for row in data[primary] if 1000 <= int(row.split(":")[2]) < 65534]
        names = {row.split(":")[0] for row in data[primary]}
        if secondary == "shadow":
            names.add("root")
        data[secondary] = [row for row in data[secondary] if row.split(":")[0] in names]
    return json.dumps(data).encode()


def _account_changes(raw):
    data = json.loads(raw)
    if not isinstance(data, dict) or data.keys() != ACCOUNT_FIELDS.keys():
        raise ValueError("invalid local account snapshot")
    merged = {}
    existing = json.loads(_accounts())
    for file, width in ACCOUNT_FIELDS.items():
        rows = data[file]
        if not isinstance(rows, list):
            raise ValueError("invalid account table")
        names = set()
        for row in rows:
            if not isinstance(row, str) or any(c in row for c in "\n\r\0"):
                raise ValueError("invalid account record")
            fields = row.split(":")
            name = fields[0]
            if len(fields) != width or not name or name in names:
                raise ValueError("malformed or duplicate account")
            if file in ("passwd", "group") and not 1000 <= int(fields[2]) < 65534:
                raise ValueError("invalid local user or group id")
            if file == "shadow" and not fields[1]:
                raise ValueError("empty password field")
            names.add(name)
        if file == "shadow" and "root" not in names:
            raise ValueError("root password hash missing")
        current = (ETC / file).read_text().splitlines()
        base = [row for row in current if row not in existing[file]]
        if names.intersection(row.split(":")[0] for row in base):
            raise ValueError("account conflicts with an image account")
        updated = base + rows
        updated.sort(key=lambda row: not row.startswith("root:"))
        merged[file] = ("\n".join(updated) + "\n").encode()
    return merged


def sync_auth():
    """Call after successful password and user changes, including first boot."""
    if status()["persistent"]:
        data = _accounts()
        _account_changes(data)
        _write(RW / ".state/auth.json", data)


def _managed(name):
    parent, _, filename = name.rpartition("/")
    return parent in MANAGED and re.fullmatch(MANAGED[parent], filename)


def _collect(root):
    files = {}
    total = 0
    for directory, pattern in MANAGED.items():
        path = root / directory
        if path.is_symlink():
            raise ValueError(f"invalid configuration directory: {path}")
        if not path.exists():
            continue
        for file in path.iterdir():
            if re.fullmatch(pattern, file.name):
                data = _read(file)
                total += len(data)
                if total > LIMIT or len(files) >= 1024:
                    raise ValueError("configuration exceeds backup limits")
                files[f"{directory}/{file.name}"] = data
    return files


def _validate(files):
    from openros_services import PROVIDERS
    if "auth.json" not in files:
        raise ValueError("missing account snapshot")
    _account_changes(files["auth.json"])
    for name, data in files.items():
        if name == "auth.json":
            continue
        if not _managed(name):
            raise ValueError("unrecognized configuration file")
        if name.startswith("openros/client-keys/"):
            from openros_client_keys import inspect_identity
            inspect_identity(Path(name).stem, data)
        if name.endswith(".json") and not isinstance(json.loads(data), dict):
            raise ValueError(f"invalid JSON object in {name}")
        if name == "openros/packages.json":
            from openros_packages import validate_settings
            validate_settings(json.loads(data))
        elif name == "openros/sections.json":
            from openros_sections import validate_settings
            validate_settings(json.loads(data))
        elif name == "openros/ipv6.json":
            from openros_ipv6 import validate_settings
            validate_settings(json.loads(data))
        elif name == "openros/dhcp6.json":
            from openros_dhcp6 import validate_settings
            validate_settings(json.loads(data))
        elif name in PROVIDERS:
            from openros_services import validate
            validate(name, json.loads(data))
        elif name == "openros/access.json":
            from openros_access import validate_settings
            validate_settings(json.loads(data))
        elif name == "openros/ipsec.json":
            from openros_ipsec import validate_settings
            validate_settings(json.loads(data))
        elif name == "openros/wifi.json":
            from openros_wifi import validate_settings
            validate_settings(json.loads(data))
        elif name == "openros/listeners.json":
            from openros_listeners import validate_settings
            validate_settings(json.loads(data))
        elif name == "openros/time.json":
            from openros_time import validate_settings
            validate_settings(json.loads(data))
        elif name == "openros/openflow.json":
            from openros_extras import validate_openflow
            validate_openflow(json.loads(data))
        if name.startswith("wireguard/") and name.endswith((".key", ".psk")):
            if len(base64.b64decode(data.strip(), validate=True)) != 32:
                raise ValueError("invalid WireGuard key")
    if "openros/openflow.json" in files and "openros/packages.json" in files:
        package = json.loads(files["openros/packages.json"])
        if (json.loads(files["openros/openflow.json"])["switches"]
                and ("openflow" in package["disabled"] + package["uninstalled"]
                     or package["pending"].get("openflow") in ("disable", "uninstall"))):
            raise ValueError("Saved switches require the openflow package")
    network = json.loads(files.get("openros/network.json", b"{}"))
    from openros_network import validate_routes
    validate_routes(network)
    if "dns-policies" in network or network.get("dns-static") or network.get("dns"):
        from openros_resolver import options
        options(network)
    from openros_crl import validate_archive as validate_revocations
    validate_revocations(files)
    if "openros/ovpn.json" in files:
        from openros_ovpn import validate_archive as validate_vpn
        validate_vpn(files)
    if "openros/media.json" in files and "openros/gateway.json" in files:
        media = json.loads(files["openros/media.json"])["tables"]["ip/media"]
        gateway = json.loads(files["openros/gateway.json"])["tables"]["ip/upnp"][0]
        if gateway["enabled"] and any(not row["disabled"] for row in media):
            raise ValueError("Media and UPnP cannot both own the SSDP listener")
    links = network.get("links", {})
    if not isinstance(links, dict):
        raise ValueError("invalid network links")
    for name, link in links.items():
        if not isinstance(link, dict):
            raise ValueError("invalid network link")
        if link.get("kind") == "wireguard" and f"wireguard/{name}.key" not in files:
            raise ValueError(f"missing WireGuard key for {name}")


def _frr_permissions(root):
    # SquashFS images use a root-owned base. Allow the unprivileged FRR user
    # to update just the daemon config, leaving startup scripts protected.
    directory = root / "frr"
    if not directory.is_dir():
        return
    for row in (ETC / "passwd").read_text().splitlines():
        if row.startswith("frr:"):
            uid, gid = map(int, row.split(":")[2:4])
            os.chown(directory, 0, gid)
            directory.chmod(0o750)
            for file in ("frr.conf", "vtysh.conf"):
                path = directory / file
                if path.is_file() and not path.is_symlink():
                    os.chown(path, uid, gid)
                    path.chmod(0o640)
            break


def _apply(root, files):
    """The destination is a private staging tree or the live RAM filesystem."""
    accounts = _account_changes(files["auth.json"])
    current = _collect(root)
    for name, data in files.items():
        if name == "auth.json":
            continue
        path = root / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        mode = 0o644 if name.endswith((".crt", ".pub")) else 0o600
        _write(path, data, mode)
    for stale in current.keys() - files.keys():
        (root / stale).unlink()
    _frr_permissions(root)
    if root != ETC:
        _write(root / "auth.json", files["auth.json"])
    for name, raw in accounts.items():
        _write(ETC / name, raw, 0o644 if name in ("passwd", "group") else 0o600)


def _device_key(create):
    path = RW / ".backup-key"
    if create and not path.exists():
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "wb") as fp:
                fp.write(os.urandom(32))
                fp.flush()
                os.fsync(fp.fileno())
            _flush(RW)
        except FileExistsError:
            pass
    if not path.exists():
        raise ValueError("this backup requires its original device key")
    key = _read(path, 32)
    if len(key) != 32 or path.stat().st_mode & 0o077:
        raise ValueError("invalid or unprotected device backup key")
    return key


def _key(password, salt, create):
    if password is None:
        return _device_key(create)
    if not password:
        raise ValueError("empty export password")
    return Scrypt(salt=salt, length=32, n=1 << 16, r=8, p=1).derive(password.encode())


def _seal(files, password):
    _validate(files)
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    if archive.tell() > LIMIT:
        raise ValueError("backup too large")
    salt, nonce = os.urandom(16), os.urandom(12)
    header = MAGIC + (b"D" if password is None else b"P") + salt + nonce
    cipher = AESGCM(_key(password, salt, True))
    return header + cipher.encrypt(nonce, archive.getvalue(), header)


def _open(data, password):
    offset = len(MAGIC)
    header = data[:offset + 29]
    if not header.startswith(MAGIC) or len(data) < offset + 45:
        raise ValueError("unsupported or truncated OpenROS backup")
    if header[offset:offset + 1] != (b"D" if password is None else b"P"):
        raise ValueError("wrong protection mode, check whether this backup needs a password")
    key = _key(password, header[-28:-12], False)
    try:
        archive = AESGCM(key).decrypt(header[-12:], data[len(header):], header)
    except InvalidTag:
        raise ValueError("backup authentication failed (wrong password, wrong device or damaged file)") from None
    files = {}
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as z:
            if len(z.infolist()) > 1025:
                raise ValueError("too many archive entries")
            for item in z.infolist():
                name = item.filename
                if (name in files or item.orig_filename != name or item.file_size > FILE_LIMIT
                        or item.compress_type != zipfile.ZIP_STORED or item.flag_bits & 1
                        or stat.S_IFMT(item.external_attr >> 16) not in (0, stat.S_IFREG)):
                    raise ValueError("unexpected archive entry")
                if name != "auth.json" and not _managed(name):
                    if re.fullmatch(r"openros/[a-z0-9-]{1,40}\.json", name):
                        raise ValueError(f"the backup comes from a newer OpenROS, {name} is not known here")
                    raise ValueError("unexpected archive entry")
                # Never extract filesystem paths or permissions from the archive.
                files[name] = z.read(item)
    except zipfile.BadZipFile:
        raise ValueError("damaged backup archive") from None
    _validate(files)
    return files


def backup(action, name=None, password=None):
    """CLI adapter. A password makes the backup portable across appliances."""
    persistent = status()["persistent"]
    if action == "print":
        return [{"name": p.name, "size": p.stat().st_size, "modified": int(p.stat().st_mtime)}
                for p in sorted(RW.glob("*.backup")) if not p.is_symlink() and p.is_file()]
    if action not in ("save", "verify", "load"):
        raise ValueError("expected backup print, save, verify or load")
    if action == "load" and (RW / ".safe-mode").exists():
        raise ValueError("finish Safe Mode before restoring a backup")
    if not name and action != "save":
        raise ValueError("specify the backup filename")
    stem = str(name or "backup").removeprefix("/rw/").removesuffix(".backup")
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}", stem):
        raise ValueError("specify a simple backup filename in /rw")
    path = RW / f"{stem}.backup"
    info = {"path": str(path), "persistent": persistent,
            "protection": "device" if password is None else "password"}
    if action == "save":
        files = _collect(ETC)
        files["auth.json"] = _accounts()
        _write(path, _seal(files, password))
        return dict(info, saved=True, files=len(files))
    files = migrate(_open(_read(path, LIMIT + 128), password))
    if action == "verify":
        return dict(info, verified=True, files=len(files))
    if "openros/listeners.json" in files:
        from openros_listeners import restored
        files["openros/listeners.json"] = restored(files["openros/listeners.json"])
    if persistent:
        # Keep the currently active state intact. Never store the passphrase.
        _write(RW / ".restore", _seal(files, None))
        return dict(info, restore="staged for next boot", reboot_required=True)
    previous = _collect(ETC)
    previous["auth.json"] = _accounts()
    try:
        _apply(ETC, files)
    except (OSError, ValueError):
        _apply(ETC, previous)
        raise
    return dict(info, restore="files restored in RAM, reapply network and restart services before use",
                reboot_required=False)


def _prepare(stage):
    """Start each generation from this ISO's defaults, including service code."""
    for directory in MANAGED:
        if "/" in directory:
            continue
        source = ETC / directory
        target = stage / directory
        if directory == "openros":
            # /rw is noexec. Keep boot code in RAM and regenerate links only
            # from the current image, never from a backup or previous disk.
            shutil.copytree(source, IMAGE, symlinks=True)
            target.mkdir(mode=0o700)
            for child in IMAGE.iterdir():
                if child.name not in ("certs", "client-keys") and not _managed(f"openros/{child.name}"):
                    (target / child.name).symlink_to(child)
        else:
            source.mkdir(mode=0o700, exist_ok=True)
            shutil.copytree(source, target, symlinks=True)


def _check_volume():
    """Do not reuse unrelated files on an accidentally selected ext4 disk."""
    marker = RW / ".openros-volume"
    if marker.exists() or marker.is_symlink():
        if _read(marker, 128) != VOLUME:
            raise ValueError("invalid OpenROS volume marker")
        return
    for item in RW.iterdir():
        if not item.is_symlink():
            if item.name == "lost+found" and item.is_dir():
                continue
            if item.suffix == ".backup" and item.is_file():
                continue
        raise ValueError("refusing to initialize a nonempty, unmarked data volume")
    _write(marker, VOLUME)


def boot():
    if not status()["persistent"]:
        _frr_permissions(ETC)
        return
    _check_volume()
    # Capture only the allowlisted defaults from this boot's immutable image,
    # before the data volume replaces /etc. Never take defaults from a backup.
    if not DEFAULTS.exists():
        DEFAULTS.mkdir(mode=0o700)
        for name, raw in _collect(ETC).items():
            dest = DEFAULTS / name
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            _write(dest, raw)
    active, previous = RW / ".state", RW / ".previous"
    stage, pending = RW / ".staging", RW / ".restore"
    for directory in (active, previous, stage):
        if directory.is_symlink():
            raise ValueError("invalid state directory")
    if previous.exists() and not active.exists():
        previous.rename(active)
    safe = RW / ".safe-mode"
    if safe.exists() and (pending.exists() or not active.exists()):
        raise ValueError("inconsistent Safe Mode and backup state")
    files = None
    if pending.exists():
        try:
            files = migrate(_open(_read(pending, LIMIT + 128), None))
        except (OSError, ValueError) as exc:
            if not active.exists():
                raise
            # It would fail at every boot. The router keeps what it has, and stays reachable.
            print(f"OpenROS storage: the backup was not restored, {exc}. The configuration is unchanged.", file=sys.stderr)
            pending.unlink()
    if files is not None:
        pass
    elif active.exists():
        files = _collect(active)
        files["auth.json"] = _read(active / "auth.json")
        if safe.exists():
            from openros_safemode import boot_files
            files = boot_files(files)
        files = migrate(files)
        _validate(files)
    else:
        files = _collect(ETC)
        files["auth.json"] = _accounts()
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(mode=0o700)
    _prepare(stage)
    _apply(stage, files)
    os.sync()
    if previous.exists():
        shutil.rmtree(previous)
    if active.exists():
        active.rename(previous)
    stage.rename(active)
    _flush(RW)
    for directory in MANAGED:
        if "/" not in directory:
            subprocess.run(["mount", "--bind", str(active / directory), str(ETC / directory)], check=True)
    pending.unlink(missing_ok=True)
    safe.unlink(missing_ok=True)
    if previous.exists():
        shutil.rmtree(previous)
    _flush(RW)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["boot"]:
            boot()
        elif sys.argv[1:] == ["sync-auth"]:
            sync_auth()
        else:
            raise ValueError("expected boot or sync-auth")
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f"OpenROS storage: {exc}")
