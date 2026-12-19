# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Private, flat publication workspace. Never enter the router's Files directory."""
from contextlib import contextmanager
import hashlib
import base64
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
from tempfile import TemporaryDirectory

import openros_storage as storage

ROOT = storage.RW / "exchange"
STAGING = ROOT / "staging"
PUBLISHED = ROOT / "published"
INBOX = ROOT / "received"
MAX = 1 << 20
LIMIT = 16 << 20


def filename(value):
    if (not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,95}", value) or ".." in value or value.endswith(".")
            or value.lower().endswith((".key", ".pem", ".p12", ".pfx", ".rif", ".backup", ".env"))):
        raise ValueError("Expected one public basename, with no secret or support suffix")
    return value


def account():
    try:
        user = pwd.getpwnam("nobody")
    except KeyError:
        raise ValueError("An unprivileged local account is required") from None
    if user.pw_uid <= 0 or user.pw_gid <= 0:
        raise ValueError("Invalid unprivileged account")
    return user


def _directory(folder, create=False):
    if folder not in (STAGING, PUBLISHED, INBOX):
        raise ValueError("Invalid exchange folder")
    for path in (ROOT, folder):
        if create:
            path.mkdir(mode=0o700, exist_ok=True)
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077
                or info.st_dev != storage.RW.stat().st_dev):
            raise ValueError("Expected private, root-owned publication directories")
    return folder


def _regular(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0
            or info.st_mode & 0o077 or info.st_size > MAX):
        raise ValueError("Expected a private regular exchange file up to one MiB")


@contextmanager
def opened(folder, name):
    path = _directory(folder) / filename(name)
    _regular(path.lstat())
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        _regular(os.fstat(source.fileno()))
        yield source


def _read(folder, name):
    with opened(folder, name) as source:
        data = source.read(MAX + 1)
        if len(data) > MAX or len(data) != os.fstat(source.fileno()).st_size:
            raise ValueError("Exchange file changed during transfer")
        return data


def _save(folder, name, data):
    dest = _directory(folder, create=True) / filename(name)
    if len(data) > MAX:
        raise ValueError("Maximum exchange file size is one MiB")
    total = len(data)
    count = 1
    for item in folder.iterdir():
        info = item.lstat()
        _regular(info)
        if item != dest:
            total += info.st_size
            count += 1
        if total > LIMIT or count > 64:
            raise ValueError("Exchange folder quota reached")
    space = os.statvfs(folder)
    if space.f_bavail * space.f_frsize < len(data) + (4 << 20):
        raise ValueError("Insufficient space on the data volume")
    storage._write(dest, data)


def stage(row, contents, *, binary=False):
    if not row["disabled"] or row["mode"] != "push":
        raise ValueError("Only a disabled push job accepts staging data")
    if not binary and any(ord(c) < 32 and c not in "\r\n\t" for c in contents):
        raise ValueError("Use plain UTF-8 text")
    data = base64.b64decode(contents, validate=True) if binary else contents.encode()
    if not data or len(data) > 32768:
        raise ValueError("Use 1–32768 bytes of public data")
    _save(STAGING, row["local-path"], data)
    return {".id": row[".id"], "status": "staged", "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def received_name(pin, tag):
    return filename(hashlib.sha256(pin.encode()).hexdigest()[:24] + "-" + filename(tag))


def incoming():
    listing = []
    try:
        folder = _directory(INBOX)
    except FileNotFoundError:
        return ""
    for name in sorted(p.name for p in folder.iterdir())[:64]:
        data = _read(INBOX, name)
        listing.append(f"{name} {len(data)} {hashlib.sha256(data).hexdigest()}")
    return "\n".join(listing)


def quotas():
    result = {"quota-per-folder": LIMIT, "file-limit": MAX}
    for key, folder in (("staging", STAGING), ("published", PUBLISHED), ("received", INBOX)):
        sizes = []
        try:
            root = _directory(folder)
        except FileNotFoundError:
            root = None
        if root:
            for path in root.iterdir():
                info = path.lstat()
                _regular(info)
                sizes.append(info.st_size)
        result[key + "-bytes"] = sum(sizes)
        result[key + "-files"] = len(sizes)
    return result


def pair(row):
    if row["mode"] == "publish":
        return (INBOX, row["local-path"]), (PUBLISHED, row["remote-path"])
    if row.get("connection"):
        if row["mode"] == "push":
            return (STAGING, row["local-path"]), (row["peer-id"], row["remote-path"])
        return (row["peer-id"], row["remote-path"]), (INBOX, received_name(row["peer-id"], row["local-path"]))
    first = (STAGING, row["local-path"])
    second = (PUBLISHED, row["remote-path"])
    return (first, second) if row["mode"] == "push" else (second, first)


def transfer(row):
    src, dst = pair(row)
    if row.get("connection"):
        import openros_figman as peer
        if row["mode"] == "push":
            original = _read(*src)
            _require_hash(row, original)
            return peer.send_file(row, _verified(original))
        original = peer.receive_file(row)
    else:
        original = _read(*src)
    _require_hash(row, original)
    return deposit(dst, original, row.get("destination-sha256", ""))


def verify(row):
    src, dst = pair(row)
    import openros_figman as peer
    original = peer.receive_file(row) if row.get("connection") and row["mode"] == "pull" else _read(*src)
    _require_hash(row, original)
    if row.get("connection") and row["mode"] == "push":
        matches = peer.verify_file(row, original)
    else:
        matches = _read(*dst) == original
    if not matches:
        raise ValueError("The destination and approved source differ")
    return {"status": "verified", "sha256": hashlib.sha256(original).hexdigest(), "size": len(original)}


def _require_hash(row, data):
    if row.get("source-sha256") and hashlib.sha256(data).hexdigest() != row["source-sha256"]:
        raise ValueError("The selected file has changed since approval")


def deposit(dst, original, expected=""):
    digest = hashlib.sha256(original).hexdigest()
    try:
        prior = _read(*dst)
        if prior == original:
            return {"status": "unchanged", "size": len(original), "sha256": digest}
        actual = hashlib.sha256(prior).hexdigest()
    except FileNotFoundError:
        actual = "missing"
    if expected and actual != expected:
        raise ValueError("Destination changed. Approve its new digest before replacing it")
    verified = _verified(original)
    if dst[0]==INBOX:
        import openros_provider as provider
        with provider.locked("exchange-inbox"):
            _save(*dst,verified)
    else:
        _save(*dst,verified)
    return {"status": "copied", "size": len(original), "sha256": digest}


def _verified(original):
    # Only constant, simple local names reach rsync. Its working directory is
    # owned by nobody below a root-only temporary directory. No service,
    # remote transport, host shell, recursion or deletion is permitted.
    if len(original) > MAX:
        raise ValueError("File too large")
    account_info = account()
    with TemporaryDirectory(prefix="openros-sync-", dir="/run") as root:
        work = Path(root) / "local"
        work.mkdir(mode=0o700)
        storage._write(work / "source", original)
        os.chown(work / "source", account_info.pw_uid, account_info.pw_gid)
        os.chown(work, account_info.pw_uid, account_info.pw_gid)
        try:
            cp = subprocess.run(["/usr/bin/rsync", "--no-links", "--no-devices", "--no-specials",
                                 "--max-size=1m", "--", "source", "destination"],
                                cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/"}, timeout=5,
                                user=account_info.pw_uid, group=account_info.pw_gid, extra_groups=(), umask=0o077)
        except (OSError, subprocess.SubprocessError):
            raise ValueError("Local rsync unavailable or timed out") from None
        if cp.returncode:
            raise ValueError("Local rsync failed to create the publication copy")
        verified = storage._read(work / "destination", MAX)
        if verified != original:
            raise ValueError("Local rsync did not produce a verified copy")
    return verified
