# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The names of the DNS block lists, one file for each list and outside the configuration.

A file can always be made again from the source of its list, so no backup and no export has it. It holds a sorted 64 bit hash
of each name: a name takes eight bytes, and the DNS cache maps the file instead of reading it into its own memory.
"""
from array import array
from bisect import bisect_left
import hashlib
from itertools import groupby
import mmap
import os
import re
import struct
import tempfile
import time

import openros_storage as storage

DIRECTORY = storage.RW / ".dns-lists"
MAGIC = b"ORnames1"
# Names, lines without a name, time of the source, hash of the source, hash of the names.
HEAD = struct.Struct("=8sQQQ32s32s")
MOST, TOTAL = 1_000_000, 2_000_000
BODY = 32 << 20
SINKS = (b"0.0.0.0", b"127.0.0.1", b"::", b"::1")
LOCAL = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
NAME = re.compile(rf"(?:{LABEL}\.)+(?![0-9]+\Z){LABEL}")


def source(row):
    """Tells for which address or file the names of a list are. Names of another source do not count."""
    kind = "url" if row.get("url") else "file"
    return hashlib.sha256(f"{kind}={row.get(kind) or ''}".encode()).digest()


def hashed(name):
    return int.from_bytes(hashlib.blake2b(name.encode(), digest_size=8).digest(), "little")


def parse(lines):
    """The hashes of the names in a list, and how many lines have none that can be blocked."""
    found, skipped = array("Q"), 0
    for line in lines:
        words = line.removeprefix(b"\xef\xbb\xbf").partition(b"#")[0].split()
        if not words:
            continue
        # A line is one name, or the names after an address that leads nowhere.
        words = words[1:] if words[0] in SINKS else words if len(words) == 1 else []
        names = [word.decode("ascii", "replace").lower().removesuffix(".") for word in words]
        good = [name for name in names if len(name) <= 253 and NAME.fullmatch(name)]
        found.extend(map(hashed, good))
        skipped += not good and not LOCAL.intersection(names)
    names = array("Q", (number for number, _ in groupby(sorted(found))))
    if not names:
        raise ValueError("the list has no names that can be blocked")
    if len(names) > MOST:
        raise ValueError(f"the list has {len(names)} names, more than {MOST}")
    return names, skipped


def path(row):
    return DIRECTORY / row[".id"].removeprefix("*")


def prepare(row, names, skipped, at=None):
    """Writes the names next to the file of the list. publish() puts them into use."""
    others = sum((head({".id": item.name}) or {"names": 0})["names"] for item in _files() if item != path(row))
    if others + len(names) > TOTAL:
        raise ValueError(f"all block lists together would have more than {TOTAL} names")
    DIRECTORY.mkdir(mode=0o755, parents=True, exist_ok=True)
    data = names.tobytes()
    fd, temporary = tempfile.mkstemp(dir=DIRECTORY, prefix=".")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(HEAD.pack(MAGIC, len(names), skipped, int(time.time() if at is None else at), source(row),
                                   hashlib.sha256(data).digest()))
            stream.write(data)
            stream.flush()
            # The DNS cache has no rights of its own. What it may read here is only hashes.
            os.fchmod(fd, 0o644)
            os.fsync(fd)
    except BaseException:
        os.unlink(temporary)
        raise
    return temporary


def publish(temporary, row):
    os.replace(temporary, path(row))
    storage._flush(DIRECTORY)


def forget(row):
    path(row).unlink(missing_ok=True)


def _files():
    return [item for item in DIRECTORY.iterdir() if not item.name.startswith(".")] if DIRECTORY.is_dir() else []


def tidy(rows):
    """Removes what belongs to no list."""
    kept = {path(row).name for row in rows}
    for item in DIRECTORY.iterdir() if DIRECTORY.is_dir() else ():
        if item.name not in kept:
            item.unlink(missing_ok=True)


def _head(fd):
    magic, names, skipped, at, origin, digest = HEAD.unpack(os.pread(fd, HEAD.size, 0).ljust(HEAD.size, b"\0"))
    if magic != MAGIC or not names or os.fstat(fd).st_size != HEAD.size + 8 * names:
        raise ValueError("not a list of names")
    return {"names": names, "skipped": skipped, "updated": at, "source": origin, "digest": digest.hex()}


def _open(row):
    return os.open(path(row), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)


def head(row):
    """What the file of a list says about its names, or None. A row without a source fits every file."""
    try:
        fd = _open(row)
    except OSError:
        return None
    try:
        found = _head(fd)
    except (OSError, ValueError):
        return None
    finally:
        os.close(fd)
    return found if not (row.get("url") or row.get("file")) or found["source"] == source(row) else None


class Names:
    """The names of one list for the DNS cache."""

    def __init__(self, key, origin):
        fd = _open({".id": key})
        try:
            self.stamp = _stamp(os.fstat(fd))
            self.origin = origin
            if _head(fd)["source"].hex() != origin:
                raise ValueError("names of another source")
            self.view = memoryview(mmap.mmap(fd, 0, prot=mmap.PROT_READ))[HEAD.size:].cast("Q")
        finally:
            os.close(fd)

    def current(self, key, origin):
        return origin == self.origin and _stamp(os.stat(path({".id": key}))) == self.stamp

    def __contains__(self, number):
        at = bisect_left(self.view, number)
        return at < len(self.view) and self.view[at] == number


def _stamp(info):
    return info.st_ino, info.st_mtime_ns, info.st_size
