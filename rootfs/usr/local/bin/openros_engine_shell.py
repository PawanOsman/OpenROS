# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Live stores of the command engine for users, the log, scripts and what belongs to a console session.

The windows of WinBox and these menus share their functions, so both show the same users, sessions, jobs and variables.
"""
from contextvars import ContextVar
import datetime
from pathlib import Path
import re
import time
import zlib

from openros_engine import EngineError, menus
from openros_engine_menus import management
from openros_engine_sections import Absent
from openros_engine_system import Menu, chosen, seconds, span, yes

# The global variables of the script that asks. A script sees its own changes before they are kept.
VARIABLES = ContextVar("openros_engine_variables", default=None)


def sheet(name, verbs, fields, secret=()):
    """The page of a menu whose backend is a module and no section. fields: in the registry's notation."""
    found = management().sections.fields(fields)
    for field in found:
        if field["key"] in secret:
            field["secret"] = True
    return {"path": name, "actions": ["print", *verbs.split()], "fields": found}


def pick(rows, attrs):
    row = next((row for row in rows if str(row[".id"]) == attrs.get(".id")), None)
    if row is None:
        raise EngineError("no such item")
    return row


def remembered(name, rows, work):
    """A change through a function of (verb, attributes, row), with its entry in the history."""
    def change(verb, attrs):
        from openros_admin import record
        row = None if verb == "add" else pick(rows(), attrs)
        result = work(verb, {key: value for key, value in attrs.items() if key != ".id"}, row)
        record(name, verb, "console")
        return result
    return change


# ---- the console itself ----
# What empties the lines that the console of this command recalls.
RECALLED = ContextVar("openros_engine_recalled", default=None)
COLUMNS = ("type", "name", "node-type", "symbol", "symbol-type", "nested", "nonorm", "completion", "style", "offset", "preference",
           "show", "text", "highlight")


def inspect(values, rows):
    """/console inspect: what is in a place of the console, and what a text that is typed there means."""
    from openros_inspect import answer
    from openros_interfaces_monitor import shaped
    from openros_tools_commands import chosen, table
    names = chosen(values, COLUMNS)
    found = [{key: value for key, value in row.items() if key in names}
             for row in answer(values.get("request", ""), values.get("path", ""), values.get("input", ""))]
    if "as-value" in values:
        return found
    if not found:
        return None
    lines = []
    for row in found:
        # Every style of a highlight has a line of its own.
        first = {key: ("no", "yes")[value] if isinstance(value, bool) else str(value) for key, value in row.items() if key != "highlight"}
        styles = row.get("highlight") or [""]
        lines += [{**first, "highlight": styles[0]}, *({"highlight": style} for style in styles[1:])]
    keys = [key for key in names if any(line.get(key) for line in lines)]
    return shaped(table([{key: line.get(key, "") for key in keys} for line in lines], keys), found)


def clear_history(values, rows):
    """/console clear-history: the console forgets the lines that were typed in it."""
    forget = RECALLED.get()
    if forget:
        forget()


COMMANDS = {"console": {
    "inspect": (inspect, (), ("as-value", "input", "path", "proplist", "request", "without-paging")),
    "clear-history": (clear_history, (), ())}}


class Records(Menu):
    """A menu whose backend is a function that names the item it made."""

    def add(self, values):
        self.known()
        values = self.complete(values)
        return str(self.call("add", self.attributes(values, list(values)))[".id"])


# ---- users ----
def accounts():
    import openros_system_accounts
    return openros_system_accounts


def account(attrs, verb):
    if verb == "set" and attrs.get("password") == "":
        raise EngineError("an account of OpenROS needs a password of at least 12 characters")
    if "disabled" in attrs:
        attrs["disabled"] = "true" if yes(attrs["disabled"]) else "false"
    if "inactivity-timeout" in attrs:
        try:
            attrs["inactivity-timeout"] = span(seconds(attrs["inactivity-timeout"] or "10m"))
        except ValueError:
            raise EngineError("invalid time value for argument inactivity-timeout") from None
    if not attrs.get("inactivity-policy", "none"):
        attrs["inactivity-policy"] = "none"
    return attrs


def policy_words(row):
    names = accounts().POLICIES
    return {"policy": ",".join([name for name in names if name in row["policy"]] + ["!" + name for name in names if name not in row["policy"]]),
            "skin": "default"}


def policy_bits(attrs, verb):
    if "policy" in attrs:
        given = [name for name in attrs.pop("policy").split(",") if name]
        unknown = [name for name in given if name.removeprefix("!") not in accounts().POLICIES]
        if unknown:
            raise EngineError(f"input does not match any value of policy ({unknown[0]})")
        attrs["policies"] = str(accounts().bits({name for name in given if name[0] != "!"}))
    return attrs


def expire(values, rows):
    from openros_admin import record
    for row in chosen(rows):
        accounts().expire(row["name"])
        record("user", "expire-password", "console")


def session_row(row):
    return {"radius": False, "by-romon": None, "address": row["address"] or None}


def key_import(work, file):
    """The import command of a key menu. file: the name of its argument for the file."""
    def run(values, rows):
        if not values.get(file):
            raise EngineError(f"missing value(s) of argument(s) {file}")
        work(values.get("user", ""), values[file], values.get("passphrase", ""), values.get("info", ""))
    return run


def private_keys():
    return management().rows_for("user/ssh-keys/private")


def private_key(row):
    return {"user": accounts().ADMIN, "info": row["name"],
            "key-type": {"ssh-rsa": "rsa", "ssh-ed25519": "ed25519"}.get(row["key-type"], row["key-type"])}


def interim(row):
    return {"interim-update": span(row["interim-update"])}


def interim_seconds(attrs, verb):
    if "interim-update" in attrs:
        attrs["interim-update"] = str(seconds(attrs["interim-update"] or "0s"))
    return attrs


# ---- log ----
def log_rows():
    seen, result = {}, []
    for row in management().rows_for("log"):
        time, text = str(row.get("time", ""))[:19], str(row["message"])
        # The same text can be there twice in a second.
        base = f"{time} {row['topics']} {text}"
        seen[base] = count = seen.get(base, 0) + 1
        number = zlib.crc32(f"{base} {count}".encode()) & 0x3FFFFFFF
        result.append({".id": f"*{number:X}", "time": time, "topics": row["topics"], "message": text})
    return result


def note(level):
    def run(values, rows):
        import openros_logging as logs
        if "message" not in values:
            raise EngineError("missing value(s) of argument(s) message")
        if not Path("/dev/log").exists():
            raise EngineError("the system log is not running")
        text = "".join(char if char.isprintable() else " " for char in values["message"])
        logs.note("script", level, "script: " + text)
    return run


# ---- logging ----
FACILITIES = {name: str(number) for number, name in enumerate((
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp"))}
FACILITIES.update({f"local{number}": str(16 + number) for number in range(8)})
SEVERITIES = {name: str(number) for number, name in enumerate((
    "emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"))}
FORMATS = {"default": "default", "syslog": "bsd-syslog", "cef": "cef"}
# What an action of each target has, and the value of what is not set.
TARGETS = {
    "memory": {"memory-lines": 1000, "memory-stop-on-full": False},
    "disk": {"disk-file-name": "log", "disk-lines-per-file": 1000, "disk-file-count": 2, "disk-stop-on-full": False},
    "echo": {"remember": True},
    "remote": {"remote": "0.0.0.0", "remote-port": None, "src-address": "0.0.0.0", "remote-log-format": "default", "remote-protocol": "tls",
               "vrf": "main"},
    "email": {"email-to": "", "email-cc": "", "email-start-tls": False}, "script": {"script": ""}}


def logging_action(row):
    import openros_logging as logs
    found = {name: usual if row.get(name, "") == "" else row[name] for name, usual in TARGETS[row["type"]].items()}
    if row["type"] == "remote":
        form = {value: word for word, value in FORMATS.items()}[found["remote-log-format"]]
        found.update({"remote-log-format": form, "remote-port": found["remote-port"] or (6514 if found["remote-protocol"] == "tls" else 514)})
        if form == "cef":
            found["cef-event-delimiter"] = logs.delimiter(row)
        if form != "default":
            found["syslog-time-format"] = row.get("syslog-time-format", "bsd-syslog")
        if form == "syslog":
            facility, severity = str(row.get("syslog-facility", 3)), str(row.get("syslog-severity", logs.AUTOMATIC))
            found.update({"syslog-facility": {value: word for word, value in FACILITIES.items()}.get(facility, facility),
                          "syslog-severity": {value: word for word, value in SEVERITIES.items()}.get(severity, "auto"),
                          "add-topics-string": row.get("syslog-topics", False)})
        if found["remote-protocol"] == "tls":
            found["check-certificate"] = row.get("check-certificate", True)
    hidden = {name: None for own in TARGETS.values() for name in own}
    hidden.update(dict.fromkeys(("check-certificate", "cef-event-delimiter", "syslog-time-format", "syslog-facility", "syslog-severity", "add-topics-string")))
    return {**hidden, **found, "default": row[".id"] in logs.BUILT_IN, "managed": False}


def logging_note(row):
    if row.get("check-certificate") == "false":
        row[".about"] = "the server is not checked, anybody can take its place and read the log"


def logging_words(attrs, verb):
    for key, table in (("remote-log-format", FORMATS), ("syslog-facility", FACILITIES), ("syslog-severity", SEVERITIES)):
        if attrs.get(key) in table:
            attrs[key] = table[attrs[key]]
    if attrs.get("syslog-severity") == "auto":
        import openros_logging as logs
        attrs["syslog-severity"] = str(logs.AUTOMATIC)
    for key in ("remote", "src-address"):
        if attrs.get(key) in ("0.0.0.0", "::"):
            attrs[key] = ""
    if "cef-event-delimiter" in attrs:
        attrs["cef-event-delimiter"] = attrs["cef-event-delimiter"].replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    return attrs


class Actions(Menu):
    """The targets of the log. An action lists what its target has, and keeps what it was given for another one."""

    def prepare(self, wanted, row, given):
        if not wanted.get("target"):
            raise EngineError("missing value(s) of argument(s) target")
        return wanted

    def set(self, key, values, changed):
        if "target" in changed:
            # An action that gets another target starts there with the usual values, where it has none from before.
            held = pick(self.raw(), {".id": key})
            missing = {name: value for name, value in self.complete({"target": values["target"]}).items()
                       if name not in values and held.get(self.names[name], "") == ""}
            values, changed = {**values, **missing}, {*changed, *missing}
        return super().set(key, values, changed)

    def complete(self, values):
        """Of the usual values a new action takes those of its target."""
        props = self.spec["props"]
        return {**{name: props[name]["d"] for name in TARGETS.get(values["target"], ()) if props[name].get("d")}, **values}


def rule(row):
    import openros_logging as logs
    return {"default": row[".id"] in logs.BUILT_IN, "invalid": False, "managed": False, "topics": row.get("topics", ""),
            "prefix": row.get("prefix", ""), "regex": row.get("regex", "")}


def clear_log(values, rows):
    import openros_logging as logs
    if not values.get("action"):
        raise EngineError("missing value(s) of argument(s) action")
    row = next((row for row in management().rows_for(logs.ACTIONS) if row["name"] == values["action"]), None)
    if row is None:
        raise EngineError(f"input does not match any value of action ({values['action']})")
    if row["type"] != "memory":
        raise EngineError("only an action that keeps its messages in memory can be cleared")
    STORES["system/logging/action"].act(logs.clear, row[".id"])


# ---- history ----
def history():
    from openros_winbox_shell_windows import _history
    # A console window writes one command under the other.
    return [{**row, "_id": row[".id"], "trace": row.get("trace") or f"{row['via']}:{row['by'] or accounts().ADMIN}",
             "by": row["by"] or ("" if row.get("trace") else accounts().ADMIN),
             "undo": "\n".join(row["undo"]), "redo": "\n".join(row["redo"])} for row in _history()]


# ---- scripts ----
def moment(when):
    return f"{datetime.datetime.fromtimestamp(when):%Y-%m-%d %H:%M:%S}"


def job_rows():
    from openros_scripts import running
    import openros_system_accounts as own
    rows, here = running(), own.origin()
    session = next((row for row in rows if "session" in row and here["session"] is not None and row["session"]["_session"] == here["session"]), None)
    if session and not any(row["parent"] == session["number"] for row in rows):
        # The command that asks is a job of its session as well. A script stands there already.
        rows = [*rows, {**session, "number": max(row["number"] for row in rows) + 1, "parent": session["number"], "type": "command",
                        "started": moment(time.time()), "asks": True}]
    return [{**row, ".id": f"*{row['number']:X}", "_id": f"*{row['number']:X}",
             "parent": None if row["parent"] is None else f"*{row['parent']:X}"} for row in rows]


def stop_job(verb, attrs, row):
    from openros_scripts import stop
    if row.get("asks"):
        raise EngineError("no such item")
    return stop(row)


class Jobs(Menu):
    """Nothing of a job can be set. The reference has the command, and it fails there."""

    def __init__(self, *args, **options):
        super().__init__(*args, **options)
        self.owned |= {"comment"}


# ---- tasks ----
def task_rows():
    import openros_tasks as tasks
    return [{".id": row[".id"], "_id": row[".id"], "term-pid": str(row["pid"]), "task-id": str(row["task"]), "user": row["user"],
             "name": row["source"], "source": row["source"], "file-name": row["file-name"], "save-interval": span(row["save-interval"]),
             # As on the reference, only a flag that is on is listed.
             **{flag: True for flag, on in (("terminated", row["terminated"]), ("current", row["current"]),
                                            ("autosave", row["save-interval"])) if on}}
            for row in tasks.rows()]


def change_task(verb, attrs):
    import openros_tasks as tasks
    if verb == "add":
        try:
            interval = seconds(attrs.get("save-interval") or "0s")
        except ValueError:
            raise EngineError("invalid time value for argument save-interval") from None
        size = attrs.get("max-size", str(tasks.USUAL_SIZE))
        if not size.isdecimal():
            raise EngineError("max-size takes a number of bytes")
        return tasks.add(attrs.get("source", ""), attrs.get("file-name", ""), interval, yes(attrs.get("append", "no")),
                         yes(attrs.get("save-timestamp", "no")), int(attrs.get("max-lines", tasks.USUAL_LINES)), int(size),
                         yes(attrs.get("switch-to", "no")))
    row = pick(tasks.rows(), attrs)
    tasks.remove(row)
    say_task("Removed the task " + row["source"])


def say_task(text):
    import openros_tasks as tasks
    if tasks.here():
        tasks.here().say(text)


def next_task(values, rows):
    import openros_tasks as tasks
    tasks.want()


def terminate_task(values, rows):
    import openros_tasks as tasks
    from openros_engine import live
    engine = live()
    with engine.state() as data:
        found = engine.select("task", engine.rows("task", data), values.get("id", ""))
    if not found:
        raise EngineError("missing value for argument id")
    for row in found:
        row = pick(tasks.rows(), {".id": row[".id"]})
        tasks.terminate(row)
        say_task("Stopped the task " + row["source"])


def literal(value):
    """A value as it would stand in a script."""
    import openros_script as language
    from openros_editor import quoted
    if isinstance(value, (dict, list)):
        return "{" + "; ".join(("" if isinstance(key, int) else f"{key}=") + literal(item) for key, item in language.items(value)) + "}"
    if isinstance(value, language.Function):
        return "{" + value.source + "}"
    return quoted(value) if type(value) is str else language.text(value)


def held():
    """The global variables: those of the script that asks, or the kept ones."""
    import openros_script as language
    values = VARIABLES.get()
    if values is None:
        import openros_scripts as scripts
        with scripts.locked("execution"):
            values = scripts.load_globals(scripts.variables_file())
    return {name: values[name] for name in sorted(values) if values[name] is not language.NOTHING}


def variable_rows():
    import openros_script as language
    return [{".id": f"*{zlib.crc32(name.encode()) & 0x3FFFFFFF:X}", "name": name, "value": language.text(value)}
            for name, value in held().items()]


def change_variable(verb, attrs, row):
    import openros_script as language
    import openros_scripts as scripts
    name, values = row["name"], VARIABLES.get()
    if values is None:
        scripts.environment([verb, name, *([attrs["value"]] if verb == "set" else [])])
    elif verb == "remove":
        del values[name]
    else:
        # The new value has the type that it would have in a script.
        values[name] = language.literal(attrs["value"])
        language.bounded(values)


def variables(command, values):
    """Run a command on the global variables for a script that has them in values."""
    from openros_engine import live, split
    token = VARIABLES.set(values)
    try:
        if (split(command) or [""])[0] == "environment":
            return "\n".join(f"{name}={literal(value)}" for name, value in held().items())
        return live().command(command)
    finally:
        VARIABLES.reset(token)


# ---- the console ----
def safe_mode():
    import openros_safemode as safe
    found, who = safe.status(), safe.holder()
    return [{"enabled": found["active"], "current": found["owned"], **({"user": who["user"], "owner": who["owner"]} if who else {})}]


def safe_command(verb):
    """Take or give back Safe Mode for the session that runs the command. A script that belongs to none is one."""
    def run(values, rows):
        import openros_safemode as safe
        from openros_scripts import HELD
        if let_go := HELD.get():
            # The script around this command keeps Safe Mode as it is, until the first command about it.
            let_go()
        token = safe.own()
        if token is None:
            token = safe.new_owner()
            safe.join(token)
        done = safe.command(verb, token, otherwise=values.get("on-error") or "abort")
        return None if done is None else "true" if done else "false"
    return run


def console_settings(verb, attrs):
    from openros_admin import record
    from openros_presentation import SETTINGS, change
    result = change(SETTINGS, verb, {key: yes(value) if key != "tab-width" else int(value) for key, value in attrs.items()})
    record(SETTINGS, verb, "console")
    return result


def preferences():
    from openros_presentation import SETTINGS, read
    return read(SETTINGS)


def stores():
    global STORES
    own = accounts()
    users = sheet("user", "add set remove enable disable", "name group address ~password comment ?disabled inactivity-timeout "
                  "inactivity-policy !expired !last-logged-in", {"password"})
    groups = sheet("user/group", "add set remove", "name policy skin comment")
    keys = sheet("user/ssh-keys", "add remove", "user ~key !info !key-type !bits !fingerprint", {"key"})
    actions = {"names": {"target": "type", "add-topics-string": "syslog-topics"}}
    menu = [
        Records("user", users, write=account, source=own.users, change=remembered("user", own.users, own.change_user),
             commands={"expire-password": expire}),
        Records("user/group", groups, read=policy_words, write=policy_bits, source=own.groups,
             change=remembered("user/group", own.groups, own.change_group)),
        Menu("user/active", sheet("user/active", "remove", "!name !address !group !via !when !radius !by-romon"), read=session_row,
             source=own.active, change=remembered("user/active", own.active, own.end_session)),
        Menu("user/settings", names={"minimum-password-length": "minimum-length"}),
        Menu("user/aaa", read=interim, write=interim_seconds),
        Records("user/ssh-keys", keys, source=own.ssh_keys, change=remembered("user/ssh-keys", own.ssh_keys, own.change_ssh_key),
             commands={"import": (key_import(own.import_key, "public-key-file"), ())}),
        Menu("user/ssh-keys/private", sheet("user/ssh-keys/private", "remove", "!user !info !key-type !bits"), read=private_key,
             source=private_keys, change=lambda verb, attrs: management().change("user/ssh-keys/private", verb, attrs),
             commands={"import": (key_import(own.import_private_key, "private-key-file"), ())}),
        Menu("log", sheet("log", "", "!time !topics !message"), source=log_rows,
             commands={level: (note(level), ("message",)) for level in ("info", "warning", "error", "debug")}),
        Menu("console/settings", sheet("console/settings", "set", "?sanitize-names ?log-script-errors #tab-width"),
             source=preferences, change=console_settings),
        Menu("system/history", sheet("system/history", "", "!action !by !policy !time !trace !undoable !redoable !floating-undo !undo !redo"), source=history),
        Jobs("system/script/job", sheet("system/script/job", "remove", "comment !owner !policy !started !trace !type !script !parent"),
             source=job_rows, change=remembered("system/script/job", job_rows, stop_job)),
        Menu("system/script/environment", sheet("system/script/environment", "set remove", "!name value"), source=variable_rows,
             change=remembered("system/script/environment", variable_rows, change_variable)),
        Menu("system/logging", read=rule),
        Actions("system/logging/action", read=logging_action, write=logging_words, derive=logging_note, **actions, commands={"clear": (clear_log, ("action",))}),
        Menu("safe-mode", sheet("safe-mode", "", "!enabled !user !current !owner"), source=safe_mode,
             commands={"take": (safe_command("take"), (), ("on-error",)),
                       **{verb: (safe_command(verb), ()) for verb in ("release", "toggle", "unroll")}}),
    ]
    # A task that runs is no setting, so the history leaves it out.
    menu.append(Records("task", sheet("task", "add remove", "~source file-name save-interval #max-lines max-size ?append "
                                      "?save-timestamp ?no-header-paging ?switch-to !term-pid !task-id !user !name !terminated "
                                      "!current !autosave"), read=lambda row: {"_id": row["_id"]}, source=task_rows, change=change_task,
                        commands={"next": (next_task, ()), "terminate": (terminate_task, ("id",), ("id",))}))
    STORES = {store.name: store for store in menu}
    return {**STORES, "environment": Absent("environment", menus()["environment"])}
