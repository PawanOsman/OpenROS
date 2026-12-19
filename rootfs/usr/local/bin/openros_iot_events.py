# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bounded volatile history and reload coordination for opt-in IoT providers."""
from collections import deque
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import time

import openros_packages as packages
import openros_provider as provider
import openros_storage as storage


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _revision(db):
    try:
        st = db.path.stat()
        return [st.st_ino, st.st_mtime_ns, st.st_size]
    except FileNotFoundError:
        return []


def _path(db, suffix):
    return Path("/run/openros-" + db.name + "-" + suffix)


def _load(db, suffix):
    try:
        result = json.loads(storage._read(_path(db, suffix), 5 << 20))
        return result if isinstance(result, dict) else {}
    except (OSError, ValueError):
        return {}


def clear(db, stream=None, *, approve=None):
    with provider.locked(db.name):
        if approve is not None:
            approve(db.load())
        marks = _load(db, "marks")
        marks[stream or "generation"] = secrets.token_hex(16)
        storage._write(_path(db, "marks"), json.dumps(marks).encode())
        state = _load(db, "state") if stream else {}
        state.pop(stream, None)
        storage._write(_path(db, "state"), json.dumps(state).encode())
    return {"cleared": True}


def snapshot(db):
    """Caller holds the database lock. Ignore stale sessions and pending clears."""
    state = _load(db, "state")
    marks = _load(db, "marks")
    old = state.pop("marks", {})
    if state.get("revision") != _revision(db) or marks.get("generation") != old.get("generation"):
        return {}
    for key in marks:
        if marks[key] != old.get(key):
            state.pop(key, None)
    if time.monotonic() - state.get("updated", 0) > 15:
        state["status"] = "stale"
    return state


def discard(db):
    """Purge old traffic while the configuration lock excludes state writers."""
    _path(db, "state").unlink(missing_ok=True)


class Session:
    def __init__(self, db, options, limits):
        self.db = db
        with provider.locked(db.name):
            self.tables = db.load()
            self.revision = _revision(db)
            self.marks = _load(db, "marks")
        settings = self.tables[options][0]
        self.streams = {path: deque(maxlen=settings[field]) for path, field in limits.items()}
        self.state = {}
        self.serial = 0
        self.due = 0

    def current(self):
        if not packages.enabled("iot") or _revision(self.db) != self.revision:
            return False
        marks = _load(self.db, "marks")
        if self.marks.get("generation") != marks.get("generation"):
            return False
        for path, rows in self.streams.items():
            if marks.get(path) != self.marks.get(path):
                rows.clear()
                self.due = 0
        self.marks = marks
        return True

    def record(self, path, row):
        self.serial += 1
        self.streams[path].appendleft({".id": "*" + format(self.serial, "X"), **row})

    def save(self, status):
        now = time.monotonic()
        if self.due > now and self.state.get("status") == status:
            return
        self.state["status"] = status
        with provider.locked(self.db.name):
            if not self.current():
                return
            obj = {**self.state, "marks": self.marks, "revision": self.revision, "updated": now,
                   **{path: list(rows) for path, rows in self.streams.items()}}
            storage._write(_path(self.db, "state"), json.dumps(obj, separators=(",", ":")).encode())
        self.due = now + 1


def run(db, options, limits, active, serve):
    while packages.enabled("iot"):
        session = None
        try:
            session = Session(db, options, limits)
            if not active(session.tables):
                with provider.locked(db.name):
                    if session.revision == _revision(db):
                        discard(db)
                time.sleep(1)
                continue
            serve(session)
        except (OSError, ValueError, KeyError, ImportError, RuntimeError, TimeoutError):
            if session:
                try:
                    session.save("service unavailable")
                except (OSError, ValueError):
                    pass
            time.sleep(3)
