# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bounded FreeRADIUS admission data derived from the authenticated NAS ledger.

Only the root accounting worker writes the runtime SQLite projection. The
unprivileged RADIUS process looks up a numeric ID assigned by the files module.
No request value, account name, credential or raw accounting packet enters SQL.
"""
import datetime as dt
import os
from pathlib import Path
import sqlite3
import time

import openros_subscriber as policy

DB = Path("/run/openros-radius/admission.sqlite3")
USER = "user-manager/user"
TTL = 12


def quota(limit):
    """Whether a limitation has a time or a number of bytes to count."""
    return bool(limit["session-limit"] or policy.byte_replies(limit))


class Policies:
    """counted: the router reports what its users do. Without reports a time or byte limit holds for each session alone."""

    def __init__(self, tables, counted=False):
        self.counted = counted
        self.assignments = {r["user"]: r for r in tables[policy.ASSIGN] if not r.get("_queue")}
        self.queued = {r["user"] for r in tables[policy.ASSIGN] if r.get("_queue") == "waiting"}
        self.plans = {r["name"]: r for r in tables[policy.PLAN]}
        self.limits = {r["name"]: r for r in tables[policy.LIMIT]}
        self.ranges = {}
        self.cache = {}
        for binding in tables[policy.BIND]:
            entries = self.ranges.setdefault(binding["profile"], {})
            entries.setdefault(binding["limitation"], []).extend(policy.spans(binding))

    def resolve(self, user):
        assignment = self.assignments.get(user["name"], {})
        plan = self.plans.get(assignment.get("profile"), {})
        return assignment, plan, self.ranges.get(plan.get("name"), {})

    def current(self, plan, now):
        key = plan.get("name"), now
        if key not in self.cache:
            active, edge = [], None
            for name, ranges in self.ranges.get(plan.get("name"), {}).items():
                applies, boundary = policy.active(ranges, now)
                if applies:
                    active.append(self.limits[name])
                if boundary and (edge is None or boundary < edge):
                    edge = boundary
            self.cache[key] = active, edge
        return self.cache[key]

    def guarded(self, user):
        _, plan, choices = self.resolve(user)
        return (user["name"] in self.queued or shared(user, plan) > 0
                or plan.get("starts-when") == "first-accounting" or len(choices) > 1
                or any(quota(self.limits[k]) and (self.counted or self.limits[k].get("reset-counters-interval", "disabled") != "disabled")
                       for k in choices))

    def required(self, tables):
        return any(not r["disabled"] and self.guarded(r) for r in tables[USER])


def shared(user, plan):
    override = plan.get("override-shared-users", "off")
    if override == "unlimited":
        return 0
    return user.get("shared-users", 0) if override == "off" else int(override)


def _key(assignment, limit):
    return assignment[".id"] + "/" + limit[".id"]


def _usage(rows, assignment, limit, now):
    # Counters that are never reset run from the start of the profile.
    window = policy.period(limit, now) or (assignment["_since"], None)
    # Accept the pre-multiple-limit format only when its complete identity
    # matches. An old counter must never migrate to a different profile.
    current = rows.quota.get(_key(assignment, limit), rows.quota.get(assignment[".id"], {}))
    identity = [assignment["user"], assignment["profile"], assignment["_since"], limit[".id"], window[0]]
    if current.get("identity") != identity:
        current = {"identity": identity, "upload": 0, "download": 0, "uptime": 0}
    return current, window


def charge(data, rows, user, row, event, seconds, uploaded, downloaded, now):
    config = policies(data)
    assignment, plan, choices = config.resolve(user)
    if not assignment:
        return
    if not assignment["_since"] and "_event" not in row:
        # A verified Start anchors the plan to NAS event time. Retransmits
        # cannot move this timestamp and extend a subscriber's validity.
        import openros_access as access
        assignment["_since"] = min(event, now)
        access.validate_settings(data)
        access._save(data, {})
    identity = [assignment[".id"], assignment["_since"]]
    if "_event" not in row:
        active, _ = config.current(plan, event)
        row["_binding"] = [*identity, [r[".id"] for r in active]]
        row["profile"] = plan["name"]
        row["limitations"] = ",".join(r["name"] for r in active)
    binding = row.get("_binding", [])
    if len(binding) != 3 or binding[:2] != identity:
        return
    bound = binding[2] if isinstance(binding[2], list) else [binding[2]]
    for name in choices:
        limit = config.limits[name]
        if limit[".id"] not in bound:
            continue
        counters, window = _usage(rows, assignment, limit, now)
        if event < window[0] or window[1] and event >= window[1]:
            continue
        if event == window[0] and row.get("_event", event) < event:
            # The NAS was told to terminate at the boundary. The delta
            # ending exactly there belongs to the previous window.
            continue
        for key, value in (("uptime", seconds), ("upload", uploaded), ("download", downloaded)):
            counters[key] += value - row.get(key, 0)
        rows.quota[_key(assignment, limit)] = counters


def _remaining(limit, counters):
    used = counters.get("upload", 0) + counters.get("download", 0)
    down, up = (limit.get("download-upload-limit") or "0/0").split("/")
    for field, value, consumed in (("Xmit", down, counters.get("download", 0)),
                                   ("Recv", up, counters.get("upload", 0)),
                                   ("Total", limit.get("transfer-limit") or 0, used)):
        if int(value):
            yield field, int(value) - consumed, int(value)


def details(config, user, rows, now):
    assignment, plan, choices = config.resolve(user)
    active, _ = config.current(plan, now)
    count = user.get("active-sessions", 0)
    result = {"effective-shared-users": shared(user, plan) or "unlimited",
              "active-limitations": ",".join(r["name"] for r in active),
              "admission": "disabled" if user["disabled"] else
                           "blocked" if _admission(config, rows, user, count, now) is None else "eligible"}
    resets, usage, remaining = [], [], []
    for name in choices:
        limit = config.limits[name]
        if not quota(limit) or not config.guarded(user):
            continue
        counters, window = _usage(rows, assignment, limit, now)
        if window[1]:
            resets.append(window[1])
        prefix = name + " " if len(choices) > 1 else ""
        usage.append(prefix + ",".join(k + "=" + str(counters[k]) for k in ("uptime", "download", "upload")))
        left = []
        if limit["session-limit"]:
            left.append("uptime=" + str(max(0, limit["session-limit"] - counters["uptime"])))
        for field, value, _ in _remaining(limit, counters):
            label = {"Xmit": "download", "Recv": "upload", "Total": "transfer"}[field]
            left.append(label + "=" + str(max(0, value)))
        remaining.append(prefix + ",".join(left))
    if resets:
        result["quota-reset-time"] = dt.datetime.fromtimestamp(min(resets), dt.timezone.utc).isoformat()
    if usage:
        result.update({"quota-usage": " | ".join(usage), "quota-remaining": " | ".join(remaining)})
    return result


def _admission(config, rows, user, active, now):
    assignment, plan, choices = config.resolve(user)
    maximum = shared(user, plan)
    if maximum and active >= maximum:
        return None
    selected, edge = config.current(plan, now)
    if choices and not selected:
        return None
    caps = [user.get("session-timeout", 0)]
    if edge:
        caps.append(edge - now)
    if plan.get("validity"):
        remaining = plan["validity"] - (now - (assignment["_since"] or now))
        if remaining <= 0:
            return None
        caps.append(remaining)
    replies, byte_caps, wide = {}, {}, set()
    for limit in selected:
        counters, window = _usage(rows, assignment, limit, now)
        if window[1]:
            caps.append(window[1] - now)
        if limit["session-limit"]:
            remaining = limit["session-limit"] - counters.get("uptime", 0)
            if remaining <= 0:
                return None
            caps.append(remaining)
        for field, remaining, original in _remaining(limit, counters):
            if remaining <= 0:
                return None
            byte_caps[field] = min(remaining, byte_caps.get(field, remaining))
            if original >= 1 << 32:
                wide.add(field)
    for field, value in byte_caps.items():
        high, low = divmod(value, 1 << 32)
        name = "Mikrotik-" + field + "-Limit"
        replies[name] = low
        if high or field in wide:
            replies[name + "-Gigawords"] = high
    if len(choices) > 1:
        idle = [r["idle-timeout"] for r in selected if r["idle-timeout"]]
        if idle:
            replies["Idle-Timeout"] = min(idle)
        rate = policy.combined_rate(selected)
        if rate:
            replies["Mikrotik-Rate-Limit"] = rate
    if any(caps):
        # Store an absolute deadline for the live SQL query to convert. A
        # periodic refresh never extends an already granted NAS session.
        replies["Session-Timeout"] = now + min(value for value in caps if value)
    return replies


def policies(data):
    return Policies(data["tables"], data.get("server", {}).get("accounting-enabled", False))


def publish(data, rows, group=None, *, ready=True):
    config = policies(data)
    if not config.required(data["tables"]):
        return
    if group is not None:
        fd = os.open(DB, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.fchown(fd, 0, group)
            os.fchmod(fd, 0o640)
        finally:
            os.close(fd)
    if DB.is_symlink() or not DB.is_file() or DB.stat().st_uid != 0 or DB.stat().st_mode & 0o037:
        raise ValueError("Unsafe or missing RADIUS admission database")
    active = {}
    for row in rows:
        if not row["ended"]:
            key = row["_user"], row["user"]
            active[key] = active.get(key, 0) + 1
    now = int(time.time())
    users, values = [], []
    for user in data["tables"][USER]:
        if not ready or user["disabled"] or not config.guarded(user):
            continue
        replies = _admission(config, rows, user, active.get((user[".id"], user["name"]), 0), now)
        if replies is not None:
            uid = int(user[".id"][1:], 16)
            users.append((uid, now, min(now + TTL, replies.get("Session-Timeout", now + TTL))))
            values.extend((uid, field, str(value)) for field, value in replies.items())
    try:
        db = sqlite3.connect("file:" + str(DB) + "?mode=rw", timeout=1, uri=True)
        try:
            with db:
                if group is not None:
                    db.execute("CREATE TABLE admission (uid INTEGER PRIMARY KEY, issued INTEGER, deadline INTEGER)")
                    db.execute("CREATE TABLE replies (uid INTEGER, name TEXT, value TEXT, PRIMARY KEY(uid,name))")
                db.execute("DELETE FROM admission")
                db.execute("DELETE FROM replies")
                db.executemany("INSERT INTO admission VALUES (?,?,?)", users)
                db.executemany("INSERT INTO replies VALUES (?,?,?)", values)
        finally:
            db.close()
    except sqlite3.Error:
        raise ValueError("Could not update RADIUS admission data") from None


def sql():
    """Return the only queries installed in the isolated FreeRADIUS service."""
    return f"""    sql openros_usage {{
        driver = "rlm_sql_sqlite"
        dialect = "sqlite"
        sqlite {{
            filename = "{DB}"
        }}
        read_clients = no
        read_groups = no
        read_profiles = no
        sql_user_name = "%{{control:Tmp-Integer-0}}"
        authorize_check_query = "SELECT uid,uid,'Tmp-Integer-1','1',':=' FROM admission WHERE uid=%{{control:Tmp-Integer-0}} AND unixepoch()>=issued AND unixepoch()<deadline"
        authorize_reply_query = "SELECT rowid,uid,name,CASE WHEN name='Session-Timeout' THEN MAX(1,CAST(value AS INT)-unixepoch()) ELSE value END,':=' FROM replies WHERE uid=%{{control:Tmp-Integer-0}}"
        pool {{
            start = 1
            min = 1
            max = 3
            spare = 1
        }}
    }}"""


def authorize():
    return """        if (&control:Tmp-Integer-0) {
            openros_usage
            if (!&control:Tmp-Integer-1 || &control:Tmp-Integer-1 != 1) {
                reject
            }
        }"""
