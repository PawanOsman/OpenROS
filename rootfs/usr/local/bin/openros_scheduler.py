# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Persistent RouterOS-style scheduling. No event is evaluated by a shell."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import date, datetime, time as clock, timedelta
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

from openros_network import atomic
from openros_scripts import DEFAULT_POLICY, policy, query, check_source, selection

STATE = Path("/etc/openros/scheduler.json")
RUN = Path("/run/openros-scheduler.json")
LOCK = Path("/run/openros-scheduler.lock")
CLI = "/usr/local/bin/openros"
NAME = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}"
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
TIMEOUT = 60
LIMIT = 128
FIELDS = {".id", "name", "on-event", "start-date", "start-time", "interval", "days", "comment", "disabled", "policy"}


def seconds(value):
    match = re.fullmatch(r"(?:(\d+)w)?(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s?)?", value)
    if match and value:
        n = sum(int(v or 0) * k for v, k in zip(match.groups(), (604800, 86400, 3600, 60, 1)))
    elif re.fullmatch(r"\d+:[0-5]\d:[0-5]\d", value):
        h, m, s = map(int, value.split(":"))
        n = h * 3600 + m * 60 + s
    else:
        raise ValueError("invalid interval, use 1h30m, 00:30:00 or 0s")
    if n > 315360000:
        raise ValueError("interval exceeds ten years")
    return n


def validate(row):
    if isinstance(row, dict):
        row.setdefault("policy", DEFAULT_POLICY)
    if (not isinstance(row, dict) or row.keys() != FIELDS or
            any(not isinstance(row[k], str) for k in FIELDS - {"disabled"}) or
            not re.fullmatch(r"\*[0-9A-F]+", row[".id"])):
        raise ValueError("malformed scheduler entry")
    if not re.fullmatch(NAME, row["name"]):
        raise ValueError("invalid scheduler name")
    row["policy"] = policy(row["policy"])
    event = row["on-event"].strip()
    if not event or "\0" in event or len(event.encode()) > 65536 or len(row["comment"]) > 1024:
        raise ValueError("empty or oversized scheduler event or comment")
    if not re.fullmatch(NAME, event) and not event.startswith(("/", ":", "{", "#")):
        raise ValueError("on-event must be a script name or RouterOS source")
    disabled = row["disabled"]
    if disabled not in (True, False, "yes", "no", "true", "false", "1", "0"):
        raise ValueError("expected disabled=yes or no")
    row["disabled"] = disabled in (True, "yes", "true", "1")
    start = row["start-date"]
    if "/" in start:
        start = datetime.strptime(start, "%b/%d/%Y").date().isoformat()
    if not 1970 <= date.fromisoformat(start).year <= 9998:
        raise ValueError("invalid start date")
    row["start-date"] = start
    if row["start-time"] != "startup":
        row["start-time"] = datetime.strptime(row["start-time"], "%H:%M:%S").time().isoformat()
    interval = seconds(row["interval"])
    days = row["days"]
    if days:
        if days not in ("always", "never") and not set(days.split(",")) <= set(DAYS):
            raise ValueError("invalid days, use mon,wed,fri or always or never")
        if interval >= 86400 or row["start-time"] == "startup":
            raise ValueError("days requires a calendar start time and interval below 1d")


def occurrence(row, now, boot, startup=False):
    """Next timestamp at or after now. Skip missed intervals without drifting."""
    if row["disabled"] or row["days"] == "never":
        return None
    step = seconds(row["interval"])
    if row["start-time"] == "startup":
        if not step:
            return boot + 3 if startup else None
        base = boot + step
    else:
        start = datetime.fromisoformat(row["start-date"] + "T" + row["start-time"])
        base = int(start.timestamp())
    if row["days"]:
        day = max(start.date(), datetime.fromtimestamp(now).date())
        for offset in range(8):
            d = day + timedelta(days=offset)
            if row["days"] != "always" and DAYS[d.weekday()] not in row["days"].split(","):
                continue
            base = int(datetime.combine(d, start.time()).timestamp())
            if base >= now:
                return base
            if step:
                value = base + ((now - base + step - 1) // step) * step
                if value < datetime.combine(d + timedelta(days=1), clock()).timestamp():
                    return value
        return None
    if base >= now:
        return base
    return base + ((now - base + step - 1) // step) * step if step else None


def _timezone_key():
    # Calendar schedules follow the clock menu even when a long-lived
    # scheduler process has already cached libc's local-time settings.
    try:
        info = Path("/etc/localtime").stat()
        return [info.st_dev, info.st_ino, info.st_mtime_ns]
    except FileNotFoundError:
        return []


@contextmanager
def transaction():
    # Only persistent edits reach the disk. Run counters and due times are
    # stored in tmpfs so they reset on a real reboot and survive CLI exits.
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        now = int(time.time())
        state = json.loads(STATE.read_text()) if STATE.exists() else {"next_id": 1, "jobs": []}
        runtime = json.loads(RUN.read_text()) if RUN.exists() else {"boot": now, "jobs": {}}
        if (not isinstance(state, dict) or not isinstance(state.get("jobs"), list)
                or not isinstance(state.get("next_id"), int) or state["next_id"] < 1):
            raise ValueError("invalid scheduler configuration")
        jobs = state["jobs"]
        if len(jobs) > LIMIT:
            raise ValueError("too many scheduler entries")
        before = json.dumps(state)
        old = json.dumps(runtime)
        zone = _timezone_key()
        moved = "zone" in runtime and runtime["zone"] != zone
        runtime["zone"] = zone
        if hasattr(time, "tzset"):
            time.tzset()
        names, ids = set(), set()
        for row in jobs:
            validate(row)
            if row["name"] in names or row[".id"] in ids or int(row[".id"][1:], 16) >= state["next_id"]:
                raise ValueError("invalid scheduler identifier or duplicate name")
            ids.add(row[".id"])
            names.add(row["name"])
            if row[".id"] not in runtime["jobs"]:
                runtime["jobs"][row[".id"]] = {
                    "run-count": 0, "next": occurrence(row, now, runtime["boot"], startup=True)}
            else:
                stats = runtime["jobs"][row[".id"]]
                if moved and row["start-time"] != "startup" and stats.get("next") is not None:
                    stats["next"] = occurrence(row, now, runtime["boot"])
                if stats.get("last-status") == "running" and now > stats["started"] + TIMEOUT + 5:
                    stats["last-status"] = "timeout"
        for removed in runtime["jobs"].keys() - ids:
            del runtime["jobs"][removed]
        yield state, runtime, now
        encoded = json.dumps(state)
        if encoded != before:
            if len(encoded) > 2 << 20:
                raise ValueError("scheduler configuration exceeds 2 MiB")
            atomic(STATE, encoded + "\n")
        if json.dumps(runtime) != old or not RUN.exists():
            atomic(RUN, json.dumps(runtime) + "\n")


def public(row, stats):
    result = {**row, **stats}
    result["owner"] = "admin"
    result["running"] = result.get("last-status") == "running"
    if "started" in result:
        result["last-started"] = datetime.fromtimestamp(result.pop("started")).isoformat(" ")
    due = result.pop("next")
    result["next-run"] = datetime.fromtimestamp(due).isoformat(" ") if due is not None else ""
    return result


def select_job(jobs, ref):
    matches = [row for i, row in enumerate(jobs) if ref in (row["name"], row[".id"], str(i))]
    if len(matches) == 1:
        return matches[0]
    if matches:
        raise ValueError("ambiguous scheduler selector, use an item ID")
    raise ValueError("scheduler entry not found")


def execute(event, permissions=DEFAULT_POLICY, name=""):
    event = event.strip()
    if re.fullmatch(NAME, event):
        # A bare script name requires the named script's full policy. The
        # repository checks the scheduler ceiling under the same read lock.
        args, source = [CLI, "system", "script", "run", "numbers=" + event,
                        "use-script-permissions=yes"], None
    else:
        if event.startswith("{") and event.endswith("}"):
            event = event[1:-1]
        args, source = [CLI, "script-eval", "--stdin"], event.encode()
    # Bound both runtime and output. Never send script source in argv or logs.
    with subprocess.Popen(args, stdin=subprocess.PIPE if source is not None else subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
                          env=dict(os.environ, OPENROS_SCHEDULER_JOB="1",
                                   OPENROS_SCHEDULER_POLICY=policy(permissions),
                                   OPENROS_SCHEDULER_NAME=name)) as child:
        try:
            child.communicate(source, timeout=TIMEOUT)
            return "ok" if child.returncode == 0 else "failed"
        except subprocess.TimeoutExpired:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()
            return "timeout"


def run(ref, automatic=False):
    if os.environ.get("OPENROS_SCHEDULER_JOB"):
        raise ValueError("recursive scheduler run is not allowed")
    with transaction() as (state, runtime, now):
        row = select_job(state["jobs"], ref)
        key = row[".id"]
        stats = runtime["jobs"][key]
        if automatic and (stats["next"] is None or stats["next"] > now):
            return
        if row["disabled"]:
            raise ValueError("scheduler entry is disabled")
        if stats.get("last-status") == "running" and now < stats["started"] + TIMEOUT + 5:
            raise ValueError("scheduler entry is already running")
        if automatic:
            stats["next"] = occurrence(row, now + 1, runtime["boot"])
        stats.update({"run-count": stats["run-count"] + 1, "last-status": "running", "started": now})
    # Release the table lock before launching a script, which may edit its schedule.
    try:
        status = execute(row["on-event"], row["policy"], row["name"])
    except OSError:
        status = "failed"
    with transaction() as (state, runtime, now):
        if key in runtime["jobs"]:
            stats = runtime["jobs"][key]
        stats["last-status"] = status
    if status != "ok":
        raise ValueError(f"scheduler {key} {status}")
    return public(row, stats)


def command(argv):
    args = [s for s in argv if s not in ("--json", "--as-value")]
    action = args.pop(0) if args else "print"
    if action == "comment":
        if len(args) != 2:
            raise ValueError("expected comment <entry> <text>")
        action, args = "set", [args[0], "comment=" + args[1].removeprefix("comment=")]
    if action == "set":
        args = ["comment=" if arg == "!comment" else arg for arg in args]
    if action in ("print", "getall", "get", "find"):
        with transaction() as (state, runtime, now):
            rows = [public(r, runtime["jobs"][r[".id"]]) for r in state["jobs"]]
            return query(rows, "print" if action == "getall" else action, args)
    kv, pos = {}, []
    for arg in args:
        key, eq, value = arg.partition("=")
        if eq:
            if key in kv:
                raise ValueError("duplicate scheduler parameter")
            kv[key] = value
        else:
            pos.append(arg)
    if len(pos) > 1:
        raise ValueError("expected one scheduler entry")
    ref = kv.pop("numbers", None) or kv.pop(".id", None) or (pos[0] if pos else None)
    if not ref and action != "add":
        ref = kv.pop("name", None)
    if action == "run":
        if kv:
            raise ValueError("unexpected run parameters")
        return run(ref)
    with transaction() as (state, runtime, now):
        jobs, counters = state["jobs"], runtime["jobs"]
        if action in ("set", "enable", "disable", "remove") and ref and "," in ref:
            if ((action != "set" and kv) or
                    (action == "set" and (not kv or kv.keys() - {"disabled", "comment"}))):
                raise ValueError("bulk scheduler edits support disabled and comment only")
            chosen = selection(jobs, ref, select_job)
            result = []
            for row in chosen:
                key = row[".id"]
                if action == "remove":
                    jobs.remove(row)
                    del counters[key]
                    result.append({"removed": row["name"]})
                    continue
                row.update(kv if action == "set" else {"disabled": action == "disable"})
                validate(row)
                if action != "set" or "disabled" in kv:
                    counters[key]["next"] = occurrence(row, now, runtime["boot"])
                result.append(public(row, counters[key]))
            return result
        if action == "add":
            if len(jobs) >= LIMIT:
                raise ValueError("too many scheduler entries")
            number = state["next_id"]
            state["next_id"] += 1
            local = datetime.fromtimestamp(now)
            name = kv.pop("name", ref or f"schedule{number}")
            row = {".id": f"*{number:X}", "name": name, "on-event": name,
                   "start-date": local.date().isoformat(), "start-time": local.time().isoformat(),
                   "interval": "0s", "days": "", "comment": "", "disabled": False, "policy": DEFAULT_POLICY}
            if "copy-from" in kv:
                template = select_job(jobs, kv.pop("copy-from"))
                row.update({key: value for key, value in template.items() if key not in (".id", "name")})
            jobs.append(row)
            counters[row[".id"]] = {"run-count": 0}
        elif action in ("set", "enable", "disable", "remove"):
            row = select_job(jobs, ref)
            if action != "set" and kv:
                raise ValueError("unexpected scheduler parameters")
            if action == "remove":
                jobs.remove(row)
                del counters[row[".id"]]
                return {"removed": row["name"]}
            if action != "set":
                kv["disabled"] = action == "disable"
        else:
            raise ValueError("expected scheduler add, set, print, remove, enable, disable or run")
        if kv.keys() - row.keys() or ".id" in kv:
            raise ValueError("unsupported scheduler property")
        row.update(kv)
        validate(row)
        if "on-event" in kv and not re.fullmatch(NAME, row["on-event"].strip()):
            check_source(row["on-event"])
        if any(j is not row and j["name"] == row["name"] for j in jobs):
            raise ValueError("scheduler name already exists")
        stats = counters[row[".id"]]
        if action == "add" or kv.keys() & {"disabled", "start-date", "start-time", "interval", "days"}:
            stats["next"] = occurrence(row, now, runtime["boot"])
        return public(row, stats)


def dispatch(argv):
    if argv[:1] == ["export"]:
        from openros_scripts import export_menu
        args = [arg for arg in argv[1:] if arg not in ("--json", "--as-value")]
        source = export_menu("scheduler", args)
        structured = len(args) != len(argv) - 1
        if structured or source:
            print(json.dumps(source) if structured else source)
        return source
    result = command(argv)
    print(json.dumps(result, indent=2))
    return result


def daemon():
    import openros_safemode
    from openros_script_events import Watcher
    events = Watcher()
    pending = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        while True:
            try:
                for key, task in list(pending.items()):
                    if task.done():
                        del pending[key]
                        task.result()
                if openros_safemode.status()["active"]:
                    events.reset()
                    time.sleep(1)
                    continue
                events.poll()
                with transaction() as (_, runtime, now):
                    due = sorted((s["next"], key) for key, s in runtime["jobs"].items()
                                 if s["next"] is not None and s["next"] <= now and key not in pending)
                for _, key in due[:4 - len(pending)]:
                    pending[key] = pool.submit(run, key, True)
            except (OSError, ValueError, TypeError, KeyError, OverflowError) as exc:
                # Only log status, since source and configuration may be sensitive.
                print(f"Scheduler error ({type(exc).__name__})", file=sys.stderr, flush=True)
                time.sleep(1)
            time.sleep(0.25)


if __name__ == "__main__":
    daemon()
