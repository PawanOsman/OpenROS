# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The menu files a WinBox client downloads. They are made here, and no file name from a client reaches the disk."""
from functools import lru_cache
import gzip
import hashlib
import json
import zlib


def menus():
    from openros_winbox_sections import windows
    return windows()


def files():
    from openros_presentation import revision
    return _files(revision())


@lru_cache(maxsize=1)
def _files(revision):
    """Build a menu-file list for the currently active package set.

    Keep all tabs of a shared window together. Local additions belong to the
    module that owns the window. Content hashes invalidate a stale client cache.
    """
    from openros_sections import registry
    owners = {}
    for p in registry().values():
        module = p["module"]
        if module == "openros" or not module.isascii() or not module.isalnum():
            continue
        key = p["group"], p["menu"]
        if key not in owners or module == "roteros":
            owners[key] = module
    groups = {"roteros": []}
    for window in menus():
        key = window.get("group", ""), window.get("name")
        groups.setdefault(owners.get(key, "roteros"), []).append(window)
    result, listing = {"skins/.json": b"{}"}, []
    for module, windows in groups.items():
        if not windows:
            continue
        raw = json.dumps(windows, separators=(",", ":")).encode("ascii")
        data = gzip.compress(raw, mtime=0)
        token = hashlib.sha256(data).hexdigest()[:12]
        name, unique = module + ".jg", f"{module}-{token}.jg"
        listing.append('{ crc: %d, size: %d, name: "%s", unique: "%s", version: "7.24.8" },\n'
                       % (zlib.crc32(data), len(data), name, unique))
        for alias in (name, unique, name + ".gz", unique + ".gz"):
            result[alias] = data
    result["list"] = "".join(listing).encode("ascii")
    return result


def transfer(session, cmd, path, handle, size):
    """Bound open file count and retire each handle on the final read."""
    if not hasattr(session, "_downloads"):
        session._downloads = {}
        session._next_download = 1
    active = session._downloads
    if cmd == 7:
        if isinstance(path, bytes):
            path = path.decode("ascii", "replace")
        if not isinstance(path, str) or len(active) >= 16:
            raise ValueError("cannot open source file")
        data = files().get(path.removeprefix("/"))
        if data is None:
            raise ValueError("cannot open source file")
        key = session._next_download
        session._next_download += 1
        active[key] = (data, 0)
        return key, len(data)
    if type(handle) is not int or handle not in active:
        raise KeyError("unknown session id")
    if cmd == 5:
        del active[handle]
        return None
    if type(size) is not int or size <= 0:
        raise ValueError("invalid read length")
    data, pos = active[handle]
    chunk = data[pos:pos + min(size, 32768)]
    pos += len(chunk)
    if pos == len(data):
        del active[handle]
    else:
        active[handle] = (data, pos)
    return chunk, pos == len(data)
