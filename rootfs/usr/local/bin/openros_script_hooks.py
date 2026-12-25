# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What the script of an event may do, who the job list and the history name for it, and how it is started.

Every event starts its script at once, in a process and with variables of its own. The scripts of one hook begin in the
order of their events: the next one has its turn as soon as the one before ended or waits for something. A process that
is not the scheduler hands its events over with tell(), so one helper forks for all of them.
"""
from collections import deque
import json
import os
from pathlib import Path
import select
import subprocess
import syslog
import threading
import time
from typing import NamedTuple

import openros_script_jobs as execution
import openros_spawn
import openros_scripts as scripts
import openros_system_accounts as accounts

QUEUE = Path("/run/openros-script-queue")
COMMON, WATCH = "ftp,reboot,read,write,test,romon", "reboot,read,write,test"
WHOLE = ",".join(accounts.POLICIES)
# A script that stands in the hook itself never gets these. Who may change a hook need not have them, and the router does
# not know who did. A stored script has them when its own policy does, and nobody can store more than he has.
KEPT = {"policy", "password", "sensitive"}
# How long the next event of a hook waits for a script that neither ends nor waits, and how many events may wait.
TURN, MOST = 10, 4096
# When the process that starts the scripts ends, in seconds after the last event.
IDLE = 600


class Hook(NamedTuple):
    # What the log calls the program, how the job list and the history name the hook, and the policies it has.
    program: str
    trace: str
    policies: str
    owner: str = ""


HOOKS = {
    "traffic": Hook("net", "traffic-monitor:{}", COMMON),
    **{f"netwatch-{way}": Hook("netwatch", "netwatch:{}", WATCH, "*sys") for way in ("up", "down", "test")},
    **{f"vrrp-{way}": Hook("vrrp", "vrrp:{}-on-" + way, COMMON) for way in ("master", "backup", "fail")},
    # A session of a server here, and a link that this router dialed.
    **{f"ppp-{way}": Hook("", "ppp:{}", COMMON) for way in ("up", "down")},
    **{f"dial-{way}": Hook("ppp", "ppp:{}", COMMON) for way in ("up", "down")},
    **{f"guest-{way}": Hook("hotspot", "hotspot", COMMON) for way in ("login", "logout")},
    "lease": Hook("dhcp", "dhcp-lease", WHOLE), "alert": Hook("dhcp", "dhcp-alert", WHOLE), "binding6": Hook("dhcp", "dhcp-binding", WHOLE),
    "client4": Hook("dhcpclient", "dhcp-client", WHOLE), "client6": Hook("dhcpclient", "dhcp-ia", WHOLE),
    "log": Hook("log", "logging:{}", COMMON), "mqtt": Hook("mqtt", "mqtt:{}", COMMON),
}


# ---- the log ----
def logged(lines):
    """Write what is wrong with a script to the log, as (topics, level, text)."""
    try:
        from openros_logging import note
        from openros_presentation import setting
        if setting("log-script-errors"):
            for topics, level, text in lines:
                note(topics, level, " ".join(str(text).split())[:700])
    except (OSError, ValueError):
        pass


def _called(kind, name):
    return "scheduler:" + name if kind == "schedule" else HOOKS[kind].trace.replace("{}", name)


def failed(kind, name, script, error=None):
    """Tell that a script of this hook ended with an error. script: the name of a stored one. Without an error, that it
    was not started because it asks for more than the hook has."""
    program = "" if kind == "schedule" else HOOKS[kind].program
    refused = " (not enough permissions)" if error is None else ""
    text = f"executing script{' ' * bool(script)}{script}"
    if program:
        text += f" from {program} failed, please check it manually"
    logged([("script", "error", text + refused), *([] if error is None else [
        ("script,error", "debug", f"({_called(kind, name)}) {str(error) or 'not enough memory'}")])])


# ---- one event ----
def chosen(kind, name, action):
    """The script of a hook with the permissions, the owner and the trace that it runs with, or None for a stored one that
    asks for more than the hook has."""
    hook = HOOKS[kind]
    theirs = set(hook.policies.split(","))
    held, owner = theirs - KEPT, hook.owner
    row = next((row for row in scripts.repository(["print"]) if row["name"] == action), None)
    if row:
        own = set(scripts.policy(row["policy"]).split(",")) - {""}
        if row["dont-require-permissions"] is True:
            held, owner = own, row.get("owner") or accounts.ADMIN
        elif own - theirs:
            failed(kind, name, action)
            return None
        else:
            held, owner = held | own, ""
        action = str(scripts.repository(["run", "numbers=" + action]))
    source = scripts.Source({"name": row["name"] if row else "", "source": action, **({".id": ""} if row else {})})
    source.all = ",".join(policy for policy in accounts.POLICIES if policy in held)
    source.policy, source.owner, source.trace = scripts.rights(source.all), owner, _called(kind, name)
    return source


def run(kind, name, action, fields):
    """Run the script of an event in this process."""
    source = chosen(kind, name, action)
    if source is not None:
        with execution.alone(scripts.RUNTIME) as slot:
            scripts.event(kind, name, source, fields, slot)


def start(kind, name, action, fields):
    """Start a process with the script of an event. Returns the end of a pipe that closes when the script ended or waits,
    or None when there is nothing to wait for."""
    if execution.spare() < execution.SPARE:
        raise execution.Full("Not enough memory to start another script")
    source = chosen(kind, name, action)
    if source is None:
        return None
    ready, theirs = os.pipe()
    try:
        execution.event(scripts.RUNTIME, {
            "kind": kind, "event": name, "source": str(source), "name": source.name, "stored": source.stored, "policy": source.policy,
            "all": source.all, "owner": source.owner, "trace": source.trace, "fields": scripts.packed(fields)}, theirs)
    except BaseException:
        os.close(ready)
        raise
    finally:
        os.close(theirs)
    return ready


# ---- all events ----
def tell(kind, name, action, fields, key=None):
    """Hand an event over to the scheduler, which starts its script."""
    if not action:
        return
    QUEUE.mkdir(mode=0o700, exist_ok=True)
    # The names keep the order.
    path = QUEUE / f"{time.monotonic_ns():020}-{os.getpid()}"
    data = json.dumps([kind, name, action, scripts.packed(fields), list(key or (kind, name))])
    with open(os.open(path.with_name("." + path.name), os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "w") as file:
        file.write(data)
    path.with_name("." + path.name).rename(path)


def _told():
    """The events that other processes handed over."""
    try:
        names = sorted(name for name in os.listdir(QUEUE) if name[0] != ".")
    except FileNotFoundError:
        return
    for name in names:
        path = QUEUE / name
        try:
            kind, title, action, fields, key = json.loads(path.read_text())
            if kind in HOOKS:
                yield kind, title, action, scripts.unpacked(fields), tuple(key)
        except (OSError, ValueError, TypeError):
            pass
        finally:
            path.unlink(missing_ok=True)


class Runner:
    """Starts the scripts of all events, each when it is its turn."""

    def __init__(self):
        self.lock = threading.Lock()
        # What waits for its turn, by hook, and the pipe of the script that has it, with the end of its time.
        self.waiting, self.busy, self.count, self.last = {}, {}, 0, 0
        self.woken, self.wake = os.pipe()
        os.set_blocking(self.woken, False)
        os.set_blocking(self.wake, False)
        threading.Thread(target=self._work, name="events", daemon=True).start()

    def add(self, kind, name, action, fields, key=None):
        """key: what the order of the events is kept for. Without one that is the hook."""
        if not action:
            return
        with self.lock:
            full = self.count >= MOST
            if not full:
                self.waiting.setdefault(key or (kind, name), deque()).append((kind, name, action, fields))
                self.count += 1
        if full:
            failed(kind, name, "", "too many events wait for their scripts")
            return
        try:
            os.write(self.wake, b"x")
        except BlockingIOError:
            pass

    def _work(self):
        while True:
            try:
                self._turn()
            except Exception as exc:  # The events of all hooks go through here.
                syslog.syslog(syslog.LOG_ERR, f"Events are not started: {type(exc).__name__}")
                time.sleep(1)

    def _turn(self, wait=.25):
        for item in _told():
            self.add(*item)
        if self.waiting:
            self._begin()
            self.last = time.monotonic()
        elif self.last and time.monotonic() - self.last > IDLE:
            # Nobody needs its memory any more.
            openros_spawn.rest()
            self.last = 0
        look = select.poll()
        for end in (self.woken, *(ready for ready, _ in self.busy.values())):
            look.register(end, select.POLLIN)
        found = {end for end, _ in look.poll(wait * 1000)}
        if self.woken in found:
            os.read(self.woken, 4096)
        now = time.monotonic()
        for key, (ready, until) in list(self.busy.items()):
            if ready in found or now >= until:
                os.close(ready)
                del self.busy[key]

    def _begin(self):
        with self.lock:
            turns = [(key, events[0]) for key, events in self.waiting.items() if key not in self.busy]
        for key, (kind, name, action, fields) in turns:
            try:
                ready = start(kind, name, action, fields)
            except execution.Full:
                return  # A script has to end first.
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                failed(kind, name, "", exc)
                ready = None
            if ready is not None:
                self.busy[key] = ready, time.monotonic() + TURN
            with self.lock:
                self.waiting[key].popleft()
                self.count -= 1
                if not self.waiting[key]:
                    del self.waiting[key]
