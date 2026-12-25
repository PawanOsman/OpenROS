# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bounded process-independent script slots. Cancellation never signals a PID."""
from contextlib import contextmanager
from contextvars import ContextVar
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time

from openros_network import atomic


FOREGROUND = range(32)
BACKGROUND = range(32, 48)
# The tasks of terminals, which openros_tasks looks after.
TASKS = range(48, 56)
# The scripts of events, each in a process of its own.
EVENTS = range(56, 120)
# How many jobs one script starts at most, and the memory another process must leave, in KiB.
LAUNCHES, SPARE = 32, 48 << 10
EVERY = (*FOREGROUND, *BACKGROUND, *TASKS, *EVENTS)
# What a job says about who started it, and how.
ORIGIN = ("owner", "trace", "session")
CURRENT = ContextVar("openros_execution_slot", default=None)


def identifier():
    """An ID that /execute answers with and the list of jobs shows. The list knows 30 bits of a number."""
    return f"*{0x10000000 + secrets.randbelow(0x30000000):X}"


def spare():
    """The memory that is still free, in KiB."""
    try:
        return int(re.search(r"^MemAvailable: *(\d+)", Path("/proc/meminfo").read_text(), re.M)[1])
    except (OSError, TypeError):
        return SPARE


class Full(ValueError):
    """No place, or no memory, for one more script now."""


class Slot:
    def __init__(self, root, number, ident):
        self.number = number
        self.ident = ident
        self.records = root / f"job-{number}.json"
        self.stop = root / f"job-{number}.cancel"
        self.background = number not in FOREGROUND
        self.next_check = 0
        self.launches = 0

    def publish(self, stack):
        if not stack:
            return  # The job goes on until active() ends: what the script printed may not be in its file yet.
        rows = [{**{k: v for k, v in record.items() if k != "allow_edits"},
                 "background": self.background, "depth": depth, "status": "running"}
                for depth, record in enumerate(stack)]
        atomic(self.records, json.dumps(rows))

    def cancelled(self, force=False):
        now = time.monotonic()
        if not force and now < self.next_check:
            return False
        self.next_check = now + .05
        try:
            return self.stop.read_text() == self.ident
        except FileNotFoundError:
            return False

    @contextmanager
    def active(self):
        token = CURRENT.set(self)
        try:
            yield self
        finally:
            CURRENT.reset(token)
            self.records.unlink(missing_ok=True)
            self.stop.unlink(missing_ok=True)


def _lock(root, number):
    path = root / f"job-{number}.lock"
    return os.open(path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)


@contextmanager
def _reserve(root, numbers):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    for number in numbers:
        fd = _lock(root, number)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                continue
            slot = Slot(root, number, identifier())
            slot.records.unlink(missing_ok=True)
            slot.stop.unlink(missing_ok=True)
            yield slot, fd
            return
        finally:
            # Close without LOCK_UN. A detached worker inherits the same open
            # file description and keeps the slot until that process exits.
            os.close(fd)
    raise Full("All script execution slots are in use")


@contextmanager
def foreground(root):
    with _reserve(root, FOREGROUND) as (slot, _), slot.active():
        yield slot


def _snapshot(root, number):
    slot = Slot(root, number, "")
    fd = _lock(root, number)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return []  # An unheld slot can only have stale metadata.
        except BlockingIOError:
            try:
                rows = json.loads(slot.records.read_text())
            except FileNotFoundError:
                return []
            if rows:
                slot.ident = rows[0][".id"]
                if slot.cancelled(True):
                    for row in rows:
                        row["status"] = "stopping"
            return rows
    finally:
        os.close(fd)


def snapshot(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    return [entry for number in EVERY for entry in _snapshot(root, number)]


def cancel(root, ref):
    for number in EVERY:
        rows = _snapshot(root, number)
        if any(r[".id"] == ref for r in rows):
            slot = Slot(root, number, rows[0][".id"])
            # Bind cancellation to the execution, never to a reusable slot or PID.
            atomic(slot.stop, slot.ident)
            return {".id": ref, "status": "stopping"}
    raise ValueError("Script job has already finished")


def launch(root, worker, source, output_file, caller):
    parent = CURRENT.get()
    if not parent or parent.launches >= LAUNCHES:
        raise ValueError(f"A script cannot start more than {LAUNCHES} others")
    parent.launches += 1
    return detach(root, BACKGROUND, worker, {"source": source, "output": output_file}, caller)


def detach(root, numbers, worker, data, caller):
    """Start the worker in a process of its own, in the first of these slots that is free."""
    from openros_system_accounts import account
    if spare() < SPARE:
        raise Full("Not enough memory to start another script")
    with _reserve(root, numbers) as (slot, fd), tempfile.TemporaryFile(mode="w+", dir=root) as payload:
        # Pass source only through a private unlinked descriptor. No source,
        # device command, credentials or file destinations enter the command line.
        origin = {key: caller.get(key) for key in ORIGIN}
        stored = bool(caller.get("named"))
        policy, whole = caller["policy"] + (",reboot" if caller.get("reboot") else ""), {key: caller[key] for key in ("all", "event") if key in caller}
        json.dump({**data, "policy": policy, "all": policy, "event": "", **whole, "name": caller["script"], "stored": stored, "ident": slot.ident,
                   "origin": origin}, payload)
        payload.seek(0)
        slot.publish([{**origin, ".id": slot.ident, "script": caller["script"], "stored": stored, "started": int(time.time()),
                       "policy": caller["policy"], **whole}])
        command = [sys.executable, "-B", str(Path(worker).resolve()), "--background", str(slot.number), str(fd)]
        child = subprocess.Popen(command, stdin=payload, pass_fds=(fd,), start_new_session=True,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 env={"PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", **account()})
        threading.Thread(target=child.wait, daemon=True).start()
        return slot.ident


def event(root, data, ready):
    """Start the process of an event, in which openros_scripts.event_worker() is. ready: the end of a pipe that is closed
    as soon as others need not wait for it."""
    import openros_spawn
    if spare() < SPARE:
        raise Full("Not enough memory to start another script")
    with _reserve(root, EVENTS) as (slot, fd), tempfile.TemporaryFile(mode="w+", dir=root) as payload:
        json.dump({**data, "number": slot.number, "ident": slot.ident}, payload)
        payload.seek(0)
        slot.publish([{**{key: data[key] for key in ("owner", "trace", "policy", "all", "stored")}, "session": None, ".id": slot.ident,
                       "script": data["name"], "event": data["kind"], "started": int(time.time())}])
        openros_spawn.leave(["script-event"], {"PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
                            (payload.fileno(), ready, fd))


@contextmanager
def alone(root):
    """A slot for an event that runs in the process that heard of it."""
    with _reserve(root, EVENTS) as (slot, _):
        yield slot


def inherited(root, number, fd, ident):
    if number not in (*BACKGROUND, *TASKS, *EVENTS) or fd < 3 or not re.fullmatch(r"\*[A-F0-9]{8}", ident):
        raise ValueError("Invalid background job")
    if not os.path.samestat(os.fstat(fd), (root / f"job-{number}.lock").stat()):
        raise ValueError("Missing background execution slot")
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    os.set_inheritable(fd, False)
    return Slot(root, number, ident)
