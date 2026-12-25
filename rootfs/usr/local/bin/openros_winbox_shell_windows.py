# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox windows of the shell: log, files, terminals, packages, license, history, note, password and reset."""
import contextvars
import os
import threading
import time

import openros_note as note
from openros_system_accounts import POLICIES, SENSITIVE
import openros_winbox_shell_files as files
from openros_winbox_forms import (
    ABOUT, AUTOMATIC, BROKEN, ENABLE, F, LINE, REMARK, T, W, command, default, dynamic, static,
)

NEVER = 0xFFFFFFFF
NEW_FILES = {"type": "supportmsgid"}
OLD_FILES = {"type": "not", "pred": NEW_FILES}
PC = {"type": "board", "re": 0, "value": "x86"}
CHR = {"type": "board", "re": 0, "value": "CHR"}


def _is(field, *numbers):
    return {"on": field, "pred": {"type": "number", "value": list(numbers)}}


def _not(field, *numbers):
    return {"on": field, "pred": {"type": "not", "pred": {"type": "number", "value": list(numbers)}}}


def _when(name, *tests, **attrs):
    """A condition other fields name with on="...". It is not a value of its own."""
    return {"name": name, "type": "cond", **attrs, "c": list(tests)}


def _by_client():
    """Older clients take files from the numbered table, newer ones from the named one."""
    return [_when("newfileman", {"pred": NEW_FILES}, hide=1), _when("oldfileman", {"pred": OLD_FILES}, hide=1)]


def _file_names(*path, kind=None):
    source = dynamic(*path)
    if kind is not None:
        source["pred"] = {"type": "slot", "pred": {"type": "number", "value": [kind]}, "slot": "type"}
    return source


def _text(request, number):
    value = request.get(number, "")
    return value.decode("utf-8") if isinstance(value, bytes) else value


def _refuse(reason):
    """A button for something this router does not have. It says so instead of doing nothing."""
    def run(request, reply, row):
        raise ValueError(reason)
    return run


def _cannot(reason):
    def work(task):
        raise ValueError(reason)
    return work


def _nothing():
    return []


def _restart():
    """Restart after the answer has reached the client."""
    from openros_management import cli
    timer = threading.Timer(1.5, contextvars.copy_context().run, (cli, "system", "reboot"))
    timer.daemon = True
    timer.start()


# ---- log ----
def _log():
    from openros_logging import messages
    return [{**row, "time": str(row["time"])[:19], "buffer": row["action"]} for row in messages()]


def _topics():
    from openros_logging import TOPICS
    return [{".id": f"*{number:X}", "name": name} for name, number in TOPICS.items()]


def _buffers():
    from openros_logging import ACTIONS, read
    return [{".id": row[".id"], "name": row["name"]} for row in read(ACTIONS) if row["type"] == "memory"]


# ---- files ----
def _file_tabs(path, word, client):
    """The file list and the forms of each kind of file, for one of the two file tables."""
    old = client is OLD_FILES
    absent = {"type": "number", "value": [NEVER]} if old else {"type": "message", "value": ""}
    here, new = {"on": "id", "pred": {"type": "not", "pred": absent}}, {"on": "id", "pred": absent}
    link = [{"conv": "id_str", "dst": "Old Backup File" if old else "Backup File"}]
    share = [{"conv": "id_str", "dst": "Old Path" if old else "Path"}]
    ident = ([F("id", "number", "ufe0001", **{"def": NEVER}, nonpublic=1, ro=1),
              F("container", "number", "u5", read=files.container, **{"def": NEVER}, nonpublic=1, on="valid",
                ro=1)] if old else
             [F("id", "message", "mfe0026", nonpublic=1, ro=1),
              F("containerMsgId", "message", "m33", nonpublic=1, on="valid", ro=1)])
    listing = T("File", "map", path, None, name="File", rows=files.rows, change=files.change, generic=word,
                icons={"0": 79}, nameval="File Name", nonaddable=1, pred=client, removable=1,
                treeon="container" if old else "containerMsgId", typeon="type", **({} if old else {"nonrectree": "isdir"}), c=[
        *ident,
        F("type", "number", "u3", "type-number", nonpublic=1),
        F("family", "number", "uf", "family", nonpublic=1, ro=1),
        F("basename", "string", "s6", "base", nonpublic=1, ro=1),
        F("File Name", "string", "s1", "name", title="Name", width=200),
        F("Type", "string", "s7", "type", on="valid", ro=1, width=100),
        F("Size", "bigbytes", "qe", "size", on="nondir", ro=1, width=90),
        F("Last Modified", "dateandtime", "u4", "last-modified", on="valid", ro=1, width=125),
        F("File Share URL", "string", "s18", on="hasvpn", ro=1, url=1, width=200),
        F("Directory", "string", "s35", "directory", on="invalid", values=_file_names(*path, kind=files.DIRECTORY),
          width=NEVER),
        # Written only. The list never carries the text of a file.
        F("Contents", "multilinestring", "sd", "contents", read=lambda row: None, lines=10, max=files.store.MAX_FILE,
          on="invalidfile", opt=1, width=NEVER),
        {"type": "statusbar", "path": [24, 2], "autorefresh": 2000, "c": [
            F("", "tuple", postfix=" used", ro=1, sep=" of ", c=[F("", "kbytes", "u1c"), F("", "kbytes", "ua")]),
            F("", "number", "u1d", postfix="% free", ro=1)]},
        F("Backup", "contextmenu", globalbutton=1, link=[], open="Files", tab="Backup Config"),
        F("Restore", "contextmenu", globalbutton=1, link=link, on="backup", open="Files", tab="Restore"),
        F("Share", "contextmenu", globalbutton=1, link=share, on="hasvpn", open="Files", tab="Share"),
        F("Unshare", "contextmenu", globalbutton=1, link=share, on="hasvpn", open="Files", tab="Unshare"),
        {"type": "file"}, ABOUT,
        F("shared", "flag", "b16", hint="S"),
        _when("backup", _is("type", files.BACKUP), hide=1),
        _when("nondir", here, _not("type", files.DIRECTORY, files.SHELF), hide=1),
        *([] if old else [_when("isdir", _is("type", files.DIRECTORY))]),
        _when("valid", here, hide=1), _when("invalid", new, hide=1),
        _when("invalidfile", new, _is("type", files.TEXT), hide=1),
        _when("hasvpn", here, {"pred": {"type": "syscap", "value": 68}}, hide=1),
    ])

    def form(title, number, fields=(), **attrs):
        return T(title, "map", None, None, fields, inherit=word, typevalue=number, pred=client, hide=1, nonpublic=1,
                 removable=1, **attrs)
    return [listing,
            form("Text File", files.TEXT),
            form("Directory", files.DIRECTORY, icons={"0": 80}, change=files.change_directory),
            form("Store", files.SHELF, icons={"0": 80}, change=files.change_directory, ro=1),
            form("Package", files.PACKAGE, [F("Package Name", "string", "s64", ro=1), F("Package Version", "string", "s65", ro=1),
                                            F("Package Build Time", "dateandtime", "u66", ro=1)],
                 icons={"0": 78}, nonaddable=1, ro=1),
            form("Backup", files.BACKUP, nonaddable=1, ro=1),
            form("Script", files.SCRIPT, nonaddable=1),
            form("Support Info", files.REPORT, nonaddable=1),
            form("SSH Key", files.KEY, nonaddable=1)]


def _make_backup(request, reply, row):
    from openros_storage import backup
    if request.get(3):
        raise ValueError("OpenROS always encrypts a backup. Without a password only this router can read it")
    if request.get(5):
        raise ValueError("RC4 is not supported, choose aes-sha256")
    name = _text(request, 1) or f"{os.uname().nodename}-{time.strftime('%Y%m%d-%H%M')}"
    backup("save", name, _text(request, 2) or None)


def _load_backup(request, reply, row):
    from openros_storage import backup, status
    name, password = _text(request, 1), _text(request, 2) or None
    if not name:
        raise ValueError("Choose a backup file")
    if not status()["persistent"]:
        raise ValueError("A restore needs a data disk. Without one the restart would undo it")
    try:
        backup("load", name, password)
    except FileNotFoundError:
        raise ValueError("No such backup file") from None
    _restart()


NO_CLOUD = "OpenROS shares no files over a vendor's cloud. Use IP/SMB or the web server"


def _fetch_back(task):
    if files.fetch_back(task):
        _restart()


HIDDEN_SHARE = {"type": "not", "pred": {"type": "or", "pred": [
    {"type": "not", "pred": {"type": "syscap", "value": 68}}, PC, CHR]}}


def _paths(name="Path"):
    return [F("Old " + name, "string", "sfe0010", title=name, min=1, on="oldfileman", values=_file_names(72)),
            F(name, "string", "sfe0010", min=1, on="newfileman", values=_file_names(72, 5))]


def _backup_choice(name, wire, **attrs):
    return [F("Old " + name, "string", wire, title=name, values=_file_names(72, kind=files.BACKUP),
              on=attrs.get("old", "oldfileman")),
            F(name, "string", wire, values=_file_names(72, 5, kind=files.BACKUP), on=attrs.get("new", "newfileman"))]


FILES = W("Files", [
    *_file_tabs((72,), "file", OLD_FILES), *_file_tabs((72, 5), "file2", NEW_FILES),
    T("Backup Config", "doit", (67,), run={1: _make_backup}, cmd=1, errorprefix="Cannot make the backup", hide=1, c=[
        F("Name", "string", "s1", opt=1),
        F("Password", "secret", "s2", on="encrypt", opt=1),
        F("Encryption", "enm", "u5", on="encrypt", values=static("aes-sha256", "rc4")),
        F("Don't Encrypt", "bool", "b3"),
        _when("encrypt", {"on": "Don't Encrypt", "pred": {"type": "bool", "value": 0}}),
    ]),
    T("Restore", "doit", (67,), run={2: _load_backup}, cmd=2, errorprefix="Cannot load the backup", hide=1,
      confirm="Load this backup and restart the router?", c=[
        *_backup_choice("Backup File", "s1"), F("Password", "secret", "s2", opt=1), *_by_client(),
    ]),
    command("Share", "action", (72,), _cannot(NO_CLOUD), start=1, poll=3, cancel=5, hide=1, pred=HIDDEN_SHARE, request=[
        *_paths(), F("Remove on reboot", "bool", "bfe0007", **{"def": 1}), F("Allow upload", "bool", "b17"), *_by_client(),
    ], c=[F("URL", "string", "s18", "url")]),
    T("Unshare", "doit", (72,), run={2: _refuse(NO_CLOUD)}, cmd=2, errorprefix="Cannot unshare", hide=1, pred=HIDDEN_SHARE,
      c=[*_paths(), *_by_client()]),
    T("Cloud Backup", "map", (123, 2), files.AWAY, name="Cloud Backup", rows=files.away, nameval="Name", ro=1, c=[
        F("Name", "string", "sfe0010", "name", width=140),
        F("Size", "bytes", "u2", "size", width=60),
        F("RouterOS Version", "string", "s3", "format-version", title="OpenROS Version", width=60),
        F("Date", "dateandtime", "u4", "date", tz=1, width=130),
        F("Status", "string", "s5", "status", width=80),
        # The key opens the backup. It is never sent to a list.
        F("Secret Download Key", "string", "s6"),
        F("Download", "contextmenu", link=[{"dst": "id"}], open="Files", tab="Download Backup"),
        F("Remove", "contextmenu", autostart=1, link=[{"dst": "id"}], open="Files", tab="Remove Backup"),
    ]),
    command("Upload Backup", "action", (123, 2), files.send_away, start=101, request=[
        F("Action", "enm", "u3ea", **{"def": 2}, values=static("", "upload", "create and upload"), key="action"),
        F("Name", "opt", c=[F("", "string", "sfe0010")], key="name"),
        F("Replace", "opt", c=[F("Replace", "enm", "ufe0001", values=dynamic(123, 2))], key="replace"),
        {"type": "deck", "panes": [
            {"on": "oldfileman", "c": [F("Old File", "string", "s3e8", title="File", on="upload", key="file",
                                         values=_file_names(72, kind=files.BACKUP))]},
            {"on": "newfileman", "c": [F("File", "string", "s3e8", on="upload", key="file",
                                         values=_file_names(72, 5, kind=files.BACKUP))]}]},
        F("Password", "secret", "s3ec", "password", on="create"),
        *_by_client(), _when("upload", _is("Action", 1), hidedynamicly=1), _when("create", _is("Action", 2), hidedynamicly=1),
    ], c=[LINE, F("Status", "string", "s7d0", "status")]),
    command("Download Backup", "action", (123, 2), _fetch_back, start=102, autoclose=1, hide=1, nonpublic=1, request=[
        F("id", "number", "ufe0001", "id", nonpublic=1),
        F("Action", "enm", "u3eb", "action", **{"def": 1}, values=static("", "download", "download and apply")),
        F("Dst. File", "string", "sfe0010", "file", opt=1),
        F("Password", "secret", "s3ec", "password", on="apply"),
        _when("apply", _is("Action", 2), hidedynamicly=1),
    ], c=[LINE, F("Status", "string", "s7d0", "status")]),
    command("Remove Backup", "action", (123, 2), files.drop_away, start=103, autoclose=1, hide=1, nonpublic=1, request=[
        F("id", "number", "ufe0001", "id", nonpublic=1),
    ], c=[F("Status", "string", "s7d0", "status")]),
    T("Sync", "map", (145, 1), "file/sync", name="Sync", autorefresh=1000, nameval="Remote Address",
      pred={"type": "addon", "value": "storage"}, refreshfilter=18, c=[
        F("Remote Address", "multistring", "S3", "remote-address", width=100, c=[F("", "string", min=1)]),
        F("Mode", "enm", "u2", "mode", alias={"push": "Upload", "pull": "Download"}, values=static("Upload", "Download"),
          width=100),
        F("Status", "string", "s8", "status", ro=1, width=100),
        F("Local Path", "string", "s4", "local-path", width=100),
        F("Remote Path", "string", "s5", "remote-path", width=100),
        F("User", "string", "s6", "user", width=100),
        F("Password", "password", "s7"),
        ENABLE, REMARK, AUTOMATIC, BROKEN, ABOUT,
    ]),
    T("Rsync Daemon", "item", (145, 2), "file/rsync", name="Sync", pred={"type": "addon", "value": "storage"}, c=[
        F("Enabled", "bool", "ba", "enabled"),
    ]),
])


# ---- support report ----
def _report(task):
    from openros_files import change
    name = task.attrs.get("name") or "supout.rif"
    task.answer = {"created": 0}
    change("system/sup-output", "add", {"name": name})
    task.answer = {"created": 100}


# ---- password ----
def _password_fields():
    # The Users window has the command itself.
    return [F("Old Password", "password", "s1b"), F("New Password", "password", "s3"),
            F("Confirm Password", "password", "s16")]


# ---- reset ----
RESET = "system/reset-configuration/settings"


def _reset(request, reply, row):
    from openros_management import execute
    for number, reason in ((9, "Apps are part of the configuration and are reset with it"),
                           (6, "CAPS mode is set up in Quick Set, not by a reset"),
                           (4, "OpenROS always keeps a backup from before the reset")):
        if request.get(number):
            raise ValueError(reason)
    if request.has(1) and not request.get(1):
        raise ValueError("OpenROS always keeps its users, so that the router stays reachable")
    if _text(request, 5):
        raise ValueError("A script cannot run after a reset. Add it to the scheduler afterwards")
    # There is no default configuration beyond an empty one, so b3 changes nothing.
    plan = execute(RESET + "/print", {}, encrypted=True)[0][0]
    if not plan.get("required-confirmation"):
        raise ValueError("A reset is not possible now: " + str(plan.get("status", "unknown state")))
    execute(RESET + "/set", {"confirmation": plan["required-confirmation"]}, encrypted=True)
    _restart()


def _defaults():
    from openros_management import execute
    plan = execute(RESET + "/print", {}, encrypted=True)[0][0]
    return [{"text": "What a reset does with the saved settings:\n\n"
                     + str(plan.get("preview") or plan.get("status", ""))}]


def _script_choice():
    return [F("Old Run After Reset", "string", "s5", title="Run After Reset", on="oldfileman", opt=1, strict=1,
              values=_file_names(72, kind=files.SCRIPT)),
            F("Run After Reset", "string", "s5", on="newfileman", opt=1, values=_file_names(72, 5, kind=files.SCRIPT))]


# ---- license ----
LEVELS_CHR = default(0, "free", static("", "P1", "P10", "P unlimited"))
FREE = "OpenROS is free software under the MIT license. It needs no license key"


def _license():
    return [{"status": FREE, "software-id": "", "serial-number": ""}]


# ---- packages ----
SCHEDULED = {"uninstall": "scheduled for uninstall", "disable": "scheduled for disable", "enable": "scheduled for enable",
             "install": "waiting for Apply Changes to install", "none": ""}
NO_FEED = "OpenROS has no update server. Start the router from a newer OpenROS ISO to upgrade it"
NO_SOURCE = "OpenROS takes no packages from other routers. All of them are in the image"


def _packages():
    from openros_packages import rows
    return rows()


def _package(verb):
    def run(request, reply, row):
        from openros_packages import command as schedule
        if row is None:
            raise ValueError("Select a package")
        schedule(["install" if verb == "enable" and not row["installed"] else verb, row["name"]])
    return run


def _apply_packages(request, reply, row):
    if not any(item["scheduled"] for item in _packages()):
        raise ValueError("No changes are scheduled")
    _restart()


def _check_packages(task):
    from openros_packages import command as packages
    names, damaged = [row["name"] for row in _packages() if row["available"]], []
    for at, name in enumerate(names):
        task.answer = {"status": f"checked {100 * at // len(names)}%"}
        if packages(["verify", name])["integrity"] != "matched":
            damaged.append(name)
        if task.stopped.is_set():
            return
    task.answer = {"status": "damaged: " + ", ".join(damaged) if damaged else "installation is ok"}


def _versions():
    from openros_packages import command as packages
    return [{"installed": packages(["update"])["installed-version"], "state": 0, "status": NO_FEED}]


def _no_source(verb, attrs, row):
    raise ValueError(NO_SOURCE)


def _mirror():
    """The mirror of a router that has none: off, with the interval it would start from."""
    return [{"enabled": False, "primary": "::", "secondary": "::", "interval": "1d", "user": "", "software-id": ""}]


BREAK = {"name": "", "type": "doit", "cmd": NEVER}


def _button(name, cmd, **attrs):
    return F(name, "doit", cmd=cmd, **attrs)


def _tab_link(name):
    return F(name, "contextmenu", autostart=1, group="System", link=[], open="Packages", tab=name)


def _no_feed(value, attrs):
    raise ValueError(NO_FEED)


def _saved(name, wire, values):
    """A choice about the update server. Nothing is shown and nothing can be chosen while there is none."""
    return {"type": "autoset", "c": [F(name, "enm", wire, values=values, read=lambda row: None, write=_no_feed,
                                       **({"sortbyvalue": 1} if name == "Channel" else {}))]}


# ---- history and note ----
def _history():
    from openros_admin import read
    from openros_winbox_forms import tables
    from openros_winbox_shell_session import place
    private = {place(path) for path in tables() if path[:1] in SENSITIVE}
    result = []
    for row in read("system/history"):
        result.append({**row, "policy": "write,policy" if row["menu"] in private else "write"})
    return result


def history_entry(word, reply):
    """What the buttons for undo and redo would do next, as the row of the history's table."""
    from openros_journal import following
    from openros_winbox_codec import STD_ID, T_DWORD
    from openros_winbox_forms import Names, fill, tables
    from openros_winbox_objects import number
    entry = following(word)
    row = entry and next((row for row in _history() if row[".id"] == f"*{entry['id']:X}"), None)
    if not row:
        raise ValueError(f"nothing to {word}")
    fill(tables()[17,][0], row, reply.add(T_DWORD, STD_ID, number(row[".id"])), Names())


WINDOWS = [
    # Lists that other windows take names from.
    W("Log Lists", [
        T("Topics", "map", (3, 3), rows=_topics, ro=1, c=[F("Name", "string", "sfe0010", "name")]),
        T("Buffers", "map", (3, 5), rows=_buffers, ro=1, c=[F("Name", "string", "s1", "name")]),
    ], _internal=1),
    W("Log", [T("Log", "map", (3, 4), rows=_log, name="Log Entry", autostart=1, logstyle=1, nameval="Time", ordered=1, ro=1,
                colors=[{"color": "#ff0000", "on": "error"}, {"color": "#0000ff", "on": "warning"}], c=[
        F("Time", "dateandtime", "u1", "time", width=120),
        F("Buffer", "string", "s2", "buffer", width=60),
        F("Topics", "multinumber", "U4", "topics", width=115, c=[F("", "enm", values=dynamic(3, 3))]),
        F("Message", "multilinestring", "s3", "message", lines=6, width=350),
        {"type": "filter", "filteron": "Buffer", "values": dynamic(3, 5)},
        _when("error", {"on": "Topics", "pred": {"type": "numarrayany", "value": 3}}),
        _when("warning", {"on": "Topics", "pred": {"type": "numarrayany", "value": 2}}),
    ])]),
    FILES,
    W("New Terminal", [{"title": "Terminal", "type": "alias", "autostart": 1, "group": "Tools", "open": "Telnet",
                        "tab": "Telnet", "link": [{"conv": "put", "dst": "Type", "val": 0}], "c": []}], title="Terminal"),
    W("Telnet", [{"title": "Telnet", "type": "termopen", "c": [
        F("Type", "enm", "u1", **{"def": 1}, radio=1, values=static("", "Telnet", "SSH", "MAC Telnet")),
        {"type": "deck", "selon": "Type", "panes": [
            {"vals": [1, 2], "c": [F("Address", "union", single=1, c=[
                F("", "ipaddr", "u2", zeroinvalid=1), F("", "ip6addr", "a3", ifaceid="u4")])]},
            {"vals": [3], "c": [F("MAC Address", "macaddr", "r5", values=dynamic(10, 1))]}]},
        {"type": "deck", "selon": "Type", "panes": [
            {"vals": [1], "c": [F("Port", "number", "u8", **{"def": 23}, min=1, max=65535)]},
            {"vals": [2], "c": [
                F("User", "string", "s6", defuser=1), F("Port", "number", "u9", **{"def": 22}, min=1, max=65535),
                F("Src. Address", "union", opt=1, single=1, c=[F("", "ipaddr", "ua"), F("", "ip6addr", "ab")])]}]},
        {"type": "deck", "selon": "Type", "panes": [
            {"vals": [1, 2], "c": [F("VRF", "enm", "uc", values=dynamic(20, 101))]}]},
    ]}], group="Tools"),
    W("Make Supout.rif", [command("Make it!", "action", (24, 25), _report, autoclose=1, request=[
        F("File Name", "string", "s1", "name", **{"def": "supout.rif"}, min=1),
    ], c=[F("Created", "number", "u1", "created", postfix="%")])]),
    W("About", [T("About", "item", (24, 2), ro=1, c=[
        F("Architecture Name", "string", "s1a"), F("Board Name", "string", "s2c"), F("Installed Version", "version", "s16"),
        F("Build Time", "string", "s27"), F("Factory Software", "string", "s2d", on="n386"),
        _when("n386", {"pred": {"type": "not", "pred": PC}}, hide=1),
    ])]),
    W("Password", [
        T("Change", "doit", (13, 1), name="Change Password", autoreset=1, cmd=3, c=_password_fields()),
        T("Change Now", "doit", (13, 1), name="Change Password Now", autoreset=1, cmd=3, hide=1,
          nonpublic=1, c=[F("This password is too old,", "label"), F("choose a new one now.", "label"), *_password_fields()]),
    ], group="System"),
    W("Reset Configuration", [
        T("Reset Configuration", "doit", (24,), cmd=7, errorprefix="Cannot reset",
          # The Downgrade button of Packages uses the same path.
          run={7: _reset, 9: _refuse("No older version is stored on this router")},
          confirm="Reset the configuration and restart the router?", c=[
            F("Keep users", "bool", "b1", **{"def": 1}), F("Keep apps", "bool", "b9"), F("CAPS Mode", "bool", "b6"),
            F("No Default Configuration", "bool", "b3"), F("Do Not Backup", "bool", "b4"),
            *_script_choice(), *_by_client(),
        ]),
        T("Default Configuration", "item", (24, 8), rows=_defaults, hide=1, c=[
            F("", "multilinestring", "s2", "text", cols=40, hold=1, lines=25, ro=1)]),
    ], group="System"),
    W("License", [
        T("License", "item", (65,), rows=_license, pred={"type": "not", "pred": CHR}, ro=1, c=[
            F("Software ID", "string", "s1", "software-id", cols=10, ro=1),
            F("Old Software ID", "string", "sa", cols=10, on="oldsoft", ro=1),
            F("Challenge", "string", "sb", nonpublic=1, ro=1), F("Serial Number", "string", "sc", "serial-number", ro=1),
            F("Key", "string", "s8", nonpublic=1), F("Level", "number", "u4", ro=1),
            F("Features", "set", "u7", ro=1, values=static("", "", "", "", "extra-channels", "", "", "")),
            F("Expires In", "age", "u6", on="ticking", opt=1, ro=1),
            {"type": "statusbar", "withouttitle": 1, "c": [F("Status", "string", "sffffff", "status", opt=1, ro=1)]},
            _when("oldsoft", {"on": "Old Software ID", "pred": {"type": "not", "pred": {"type": "string", "value": ""}}},
                  hidedynamicly=1),
            _when("ticking", _is("Expires In", 0), hidedynamicly=1),
            _when("winbox", {"pred": {"type": "winbox"}}, hide=1),
        ]),
        T("License", "item", (65,), rows=_nothing, run={4: _refuse(FREE)}, pred=CHR, ro=1, c=[
            F("System ID", "string", "sd"), F("Level", "enm", "uc", values=LEVELS_CHR), LINE,
            F("Next Renewal At", "dateandtime", "uf", opt=1, ro=1), F("Deadline At", "dateandtime", "ue", opt=1, ro=1),
            F("Limited Upgrades", "bool", "b12", opt=1, ro=1), _button("Generate New ID", 4, confirm="Make a new system ID?"),
        ]),
        command("Renew License", "action", (65,), _cannot(FREE), start=5, poll=6, cancel=NEVER, pred=CHR, request=[
            F("Account", "string", "s10", "account"), F("Password", "secret", "s11", "password"),
            F("Level", "enm", "u13", "level", **{"def": 1}, values=static("", "P1", "P10", "P unlimited")), LINE,
        ], c=[{"type": "statusbar", "c": [F("", "string", "s1", "status", ro=1)]}]),
    ], group="System"),
    W("Packages", [
        T("Packages", "map", (24, 23), rows=_packages, name="Package", icons={"0": 78}, nameval="Name", ro=1, treeon="bundle",
          run={4: _package("enable"), 3: _package("disable"), 2: _package("uninstall"), 1: _package("unschedule")}, c=[
            F("Name", "string", "s1", "name", width=100), F("Installed", "bool", "bb", "installed", width=60),
            F("Version", "string", "s2", "version", width=80), F("Build Time", "dateandtime", "u3", "build-time", opt=1, width=125),
            F("bundle", "number", "u6", nonpublic=1),
            F("Scheduled", "enm", "u7", opt=1, read=lambda row: row["scheduled"] or "none", alias=SCHEDULED,
              values=static("", *(label for label in SCHEDULED.values() if label)), width=150),
            F("Size", "bytes", "ua", "size", width=60), ENABLE,
            F("available", "flag", "bb", hint="A", inv=1), _tab_link("Check For Updates"), BREAK,
            _button("Enable", 4), _button("Disable", 3), BREAK, _button("Uninstall", 2), _button("Unschedule", 1), BREAK,
            _button("Apply Changes", 5, title="Confirm Reboot", path=[24, 24], confirm="Restart to apply the scheduled changes?",
                    **{"global": 1}),
            _button("Downgrade", 9, title="Confirm Reboot", path=[24], confirm="Restart with the older version?",
                    **{"global": 1}),
            BREAK, _tab_link("Check Installation"),
        ]),
        command("Check Installation", "action", (24, 23), _check_packages, hide=1, _needs=("read",), c=[
            F("Status", "string", "s1", "status", cols=10)]),
        T("Check For Updates", "item", (24, 24), rows=_versions, hide=1,
          run={5: _apply_packages, **{cmd: _refuse(NO_FEED) for cmd in (1, 2, 3, 4)}}, c=[
            _saved("Channel", "ua", static("long term", "stable", "testing", "development")),
            _saved("Mode", "uc", static("HTTPS", "HTTP")),
            _saved("Check Certificate", "ud", static("No", "Yes", "Yes Without CRL")),
            _saved("IP Version", "ue", static("Auto", "IPv4", "IPv6")), LINE,
            F("Installed Version", "string", "s1", "installed", ro=1), F("Latest Version", "string", "s2", ro=1),
            F("state", "number", "u5", "state", nonpublic=1, ro=1), LINE,
            F("", "multilinestring", "s4", read=lambda row: "", cols=40, hold=1, lines=25, ro=1),
            {"type": "statusbar", "c": [F("", "string", "s3", "status", ro=1)]},
            _button("Download", 1, on="newver", **{"global": 1}), _button("Download&Install", 3, on="newver", **{"global": 1}),
            _button("Cancel", 2, on="downloading", **{"global": 1}), _button("Check For Updates", 4, on="latest", **{"global": 1}),
            _when("downloading", _is("state", 2), hidedynamicly=1), _when("newver", _is("state", 1), hidedynamicly=1),
            _when("latest", _is("state", 0), hidedynamicly=1),
        ]),
        T("Local Update Packages", "map", (72, 3), rows=_nothing, autorefresh=2000, icons={"0": 78}, ro=1,
          run={cmd: _refuse(NO_SOURCE) for cmd in (1, 2, 6)}, c=[
            F("Address", "union", width=100, c=[F("", "ipaddr", "ua"), F("", "ip6addr", "ad")]),
            F("Name", "string", "s64", width=100), F("Version", "string", "s65", width=80),
            F("Status", "enm", "u68", values=static("installed", "downloaded", "downloading", "schedule", "available"), width=70),
            F("Completed", "number", "u69", opt=1, ro=1, width=60),
            _button("Refresh", 1, **{"global": 1}), _button("Download", 6, errorprefix="Cannot download"),
            _button("Download All...", 2, ok="Download", **{"global": 1}, c=[
                F("Download Beta Versions", "bool", "b1"), F("Reboot After Download", "bool", "b2")]),
        ]),
        T("Local Package Sources", "map", (72, 2), rows=_nothing, change=_no_source, name="Package Source", nameval="Address", c=[
            F("Address", "union", key="address", width=100, c=[
                F("", "ipaddr", "ua", zeroinvalid=1), F("", "ip6addr", "ad", zeroinvalid=1)]),
            F("User", "string", "sb", "user", width=100), F("Password", "password", "sc", "password"),
            _button("Force Check", 1, path=[72, 4], **{"global": 1}),
        ]),
        T("Mirror", "item", (72, 4), rows=_mirror, change=_no_source, name="Upgrade Mirror", run={1: _refuse(NO_SOURCE)}, c=[
            F("Enabled", "bool", "bc8", "enabled"),
            F("Primary Server", "union", key="primary", c=[F("", "ipaddr", "uc9"), F("", "ip6addr", "acf")]),
            F("Secondary Server", "union", key="secondary", opt=1, c=[F("", "ipaddr", "uca"), F("", "ip6addr", "ad0")]),
            F("Check Interval", "interval", "ucb", "interval", min=300), LINE,
            F("User", "string", "scc", "user"), F("Password", "password", "scd", "password"), LINE,
            F("Software ID", "string", "sce", "software-id", ro=1),
        ]),
    ], group="System"),
    W("History", [T("History", "map", (17,), rows=_history, ro=1, c=[
        F("Time", "dateandtime", "u7", "time", width=120), F("Action", "string", "s3", "action", width=200),
        F("By", "string", "s6", "by", width=70), F("Policy", "set", "u5", "policy", values=dynamic(13, 3), width=120,
                                         alias={name: label for name, (_, label) in POLICIES.items()}),
        F("Trace", "string", "s8", read=lambda row: row["trace"] or row["via"], width=120),
        {"type": "numflag", "id": "u4", "_read": lambda row: row["undoable"] | row["redoable"] << 1 | row["floating-undo"] << 2,
         "c": {"0": ["undoable", "U"], "1": ["redoable", "R"], "2": ["floating undo", "F"]}},
        F("Undo Cmds", "multistring", "Sa", read=lambda row: row["undo"], ro=1, width=300, c=[F("Cmd", "script")]),
        F("Redo Cmds", "multistring", "S9", read=lambda row: row["redo"], ro=1, width=300, c=[F("Cmd", "script")]),
    ])], group="System"),
    W("Note", [T("System Note", "item", (24, 33), rows=lambda: [note.read()], change=lambda verb, attrs, row: note.change(attrs), c=[
        F("Show At Login", "bool", "b1f6", "show-at-login"), F("Show At CLI Login", "bool", "b1f7", "show-at-cli-login"),
        F("Note", "multilinestring", "s1f5", "note", lines=20),
    ])], group="System"),
]
