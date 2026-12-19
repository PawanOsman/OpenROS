# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox bindings for the administrative script repository and scheduler."""
from datetime import datetime, timezone
from openros_scripts import repository, evaluate
from openros_scheduler import command as scheduler, seconds

PATHS = {(48, 101): "system/script", (48, 3): "system/scheduler"}
SCRIPT = {0x66: "name", 0x65: "source", 0x136: "policy", 0xFE0009: "comment"}
SCHEDULE = {0x66: "name", 0x12D: "on-event", 0x12F: "start-date", 0x12E: "start-time",
            0x131: "interval", 0x133: "days", 0x136: "policy", 0xFE0009: "comment"}
MAX_EDIT = 32768
DAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")
CALENDAR = {0x12e, 0x12f, 0x131, 0x133}


def _calendar(obj, row):
    from openros_winbox_objects import U, B
    start = datetime.fromisoformat(row["start-date"]).replace(tzinfo=timezone.utc)
    if 0 <= start.timestamp() <= 0xffffffff:
        obj.add(U, 0x12f, int(start.timestamp()))
    obj.add(U, 0x12e, 0xffffffff if row["start-time"] == "startup" else seconds(row["start-time"]))
    obj.add(U, 0x131, seconds(row["interval"]))
    days = row["days"]
    obj.add(B, 0x134, bool(days))
    if days:
        obj.add(U, 0x133, 127 if days == "always" else
                sum(1 << i for i, day in enumerate(DAYS) if day in days.split(",")))
    if row.get("next-run"):
        due = int(datetime.fromisoformat(row["next-run"]).timestamp())
        if 0 <= due <= 0xffffffff:
            obj.add(U, 0x132, due)


def _calendar_value(key, value):
    if key == 0x12f:
        return datetime.fromtimestamp(value, timezone.utc).date().isoformat()
    if key == 0x12e:
        if value == 0xffffffff:
            return "startup"
        if value >= 86400:
            raise ValueError("Invalid scheduler start time")
        return f"{value // 3600:02}:{value // 60 % 60:02}:{value % 60:02}"
    if key == 0x131:
        return f"{value}s"
    if value > 127:
        raise ValueError("Invalid day mask")
    return ",".join(d for i, d in enumerate(DAYS) if value & (1 << i)) or "never"


def menus():
    from openros_winbox_gui import page, field
    return [
        page("Scripts", [48, 101], [
            field("Name", "string", "s66", width=156), field("Owner", "string", "s67", width=100, ro=1),
            field("Run Count", "number", "u6d", width=104, ro=1),
            field("Last Time Started", "dateandtime", "u6c", width=148, ro=1),
            field("Policy", "string", "s136", width=186),
            field("Source", "script", "s65"), {"type": "comment"},
            {"name": "Run Script", "type": "doit", "cmd": 1}],
            group="System", nameval="Name", refetchonchange=1),
        page("Scheduler", [48, 3], [
            field("Name", "string", "s66", width=140), field("Start Date", "clockdate", "u12f", width=98),
            field("Start Time", "enm", "u12e", width=105,
                  values={"type": "static", "map": {0xffffffff: "startup"}},
                  c=[{"type": "clocktime", "nowdef": 1}]),
            field("Interval", "interval", "u131", width=93),
            field("Days", "opt", "b134", c=[{"type": "set", "id": "u133", "def": 127,
                  "values": {"type": "static", "map": dict(enumerate(DAYS))}}]),
            field("Run Count", "number", "u6d", width=82, ro=1),
            field("Owner", "string", "s67", width=100, ro=1),
            field("Next Run", "dateandtime", "u132", width=148, ro=1),
            field("Last status", "string", "s135", width=90, ro=1),
            field("Policy", "string", "s136", width=186),
            field("On Event", "script", "s12d"), {"type": "enable"}, {"type": "comment"}],
            group="System", nameval="Name", refetchonchange=1),
    ]


def records(base):
    from openros_winbox_objects import Record, M2, U, S, B, NAME, STD_ID, DISABLED, number
    script = base == "system/script"
    fields = SCRIPT if script else SCHEDULE
    result = []
    for row in (repository if script else scheduler)(["print"]):
        obj = M2().add(U, STD_ID, number(row[".id"])).add(S, NAME, row["name"])
        for key, attribute in fields.items():
            if key in CALENDAR:
                continue
            value = row[attribute]
            if len(value.encode()) > MAX_EDIT:
                raise ValueError("Script exceeds the WinBox editor limit. Use the local console.")
            if value:
                obj.add(S, key, value)
        obj.add(U, 0x6D, row["run-count"])
        obj.add(S, 0x67, row["owner"])
        if script and row.get("last-started"):
            obj.add(U, 0x6c, int(row["last-started"]))
        if not script:
            _calendar(obj, row)
            obj.add(B, DISABLED, row["disabled"]).add(S, 0x135, row.get("last-status", ""))
        result.append(Record(obj, row))
    return result


def change(base, cmd, req):
    from openros_winbox_objects import U, S, B, ADD, SET, REMOVE, STD_ID, DISABLED, validate_fields, number
    script = base == "system/script"
    backend = repository if script else scheduler
    fields = SCRIPT if script else SCHEDULE
    ident = req.one(U, STD_ID)
    if cmd == ADD:
        if ident not in (None, 0, 0xFFFFFFFF):
            raise ValueError("New job cannot specify an identifier")
        args = ["add"]
    else:
        if not ident or ident == 0xFFFFFFFF:
            raise ValueError("Missing job ID")
        ref = f"*{ident:X}"
        if cmd in (REMOVE, 1):
            validate_fields(req, set())
            if cmd == 1 and script:
                evaluate(repository(["run", ref]), output=lambda line: None)
            elif cmd == REMOVE:
                backend(["remove", ref])
            else:
                raise ValueError("Unsupported job operation")
            return ident
        if cmd != SET:
            raise ValueError("Expected job update")
        args = ["set", ref]
    validate_fields(req, set(fields) | (set() if script else {DISABLED, 0x134}))
    days_enabled = None if script else req.one(B, 0x134)
    for key, attribute in fields.items():
        if attribute == "days" and days_enabled is not None and (not days_enabled or not req.has(key)):
            args.append("days=always" if days_enabled else "days=")
            continue
        if req.has(key):
            if key in CALENDAR and any(t == U and k == key for t, k, _ in req.items):
                args.append(attribute + "=" + _calendar_value(key, req.one(U, key)))
                continue
            value = req.one(S, key)
            value = value.decode() if isinstance(value, bytes) else value
            if not isinstance(value, str) or len(value.encode()) > MAX_EDIT or "\0" in value:
                raise ValueError("Invalid job property")
            if attribute == "policy" and not value:
                if cmd == SET:
                    raise ValueError("Select a policy that includes read")
                continue
            if value or attribute not in ("start-time", "start-date", "interval"):
                args.append(attribute + "=" + value)
    if not script and req.has(DISABLED):
        args.append("disabled=" + ("yes" if req.one(B, DISABLED) else "no"))
    if cmd == ADD and not any(a.startswith("name=") for a in args):
        raise ValueError("Missing job name")
    return number(backend(args)[".id"])
