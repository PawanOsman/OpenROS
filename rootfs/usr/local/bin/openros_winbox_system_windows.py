# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox windows of the System menu."""
import contextvars
from pathlib import Path
import threading
import time
import zlib

from openros_management import cli, execute
import openros_disks as disks
import openros_keymat as keymat
import openros_logging as logs
from openros_rights import grantable
import openros_script as language
import openros_scripts as scripts
import openros_system_accounts as accounts
import openros_system_disks as volumes
import openros_system_resources as resources
import openros_system_views as views
from openros_winbox_forms import (
    ABOUT, AUTOMATIC, BROKEN, CANCEL, ENABLE, F, INTERFACES, LINE, NONE, POLL, R, REMARK, S, STD_ID, T, U, W, command, default, dynamic,
    holds, pair, seconds, static, tab,
)


def _power(verb):
    def run(request, reply, row):
        cli("system", verb)
    return run


def saved(action, *arguments):
    """Run a button that changes the configuration, in turn with all other changes."""
    from openros_winbox_objects import WRITE_LOCK
    import openros_safemode as safe
    with safe.consistent(), WRITE_LOCK:
        return action(*arguments)


def rows(path):
    return execute(path + "/print", {}, encrypted=True)[0]


def table(name, path, c, **attrs):
    """A tab with a name of its own and no title."""
    page = T(name, "map", path, None, c, **attrs)
    page["name"] = page.pop("title")
    return page


def sent(msg, id):
    """A string in a request that no field of the table holds, such as a password."""
    value = msg.one(S, id, "")
    return value.decode("utf-8") if isinstance(value, bytes) else value


def hidden(id, type, read, **attrs):
    """A value the client gets but does not show in a column of its own."""
    return F("", type, id, read=read, nonpublic=1, ro=1, **attrs)


def when(name, on, pred, **attrs):
    return F(name, "cond", c=[{"on": on, "pred": pred}], **attrs)


def among(name, on, *values, **attrs):
    return when(name, on, {"type": "number", "value": list(values)}, hidedynamicly=1, **attrs)


def other(pred):
    return {"type": "not", "pred": pred}


def fixed(name, type, id, value, reason, **attrs):
    """A choice of which OpenROS offers one value only."""
    def write(sent, attrs):
        if sent != value:
            raise ValueError(reason)
    return F(name, type, id, read=lambda row: value, write=write, **attrs)


# ---- clock ----
def _offset_seconds(value):
    sign, hours, minutes = -1 if value.startswith("-") else 1, *value.lstrip("+-").split(":")
    return sign * (int(hours) * 3600 + int(minutes) * 60)


def _offset_text(value):
    number = int(value)
    number -= (number >> 31) << 32
    return "%s%02d:%02d" % ("-" if number < 0 else "+", *divmod(abs(number) // 60, 60))


def offset(name, id, key, **attrs):
    """An offset from UTC. It travels as seconds, and the client writes it as hours and minutes."""
    def write(value, attrs):
        attrs[key] = _offset_text(value)
    return [F(name, "timezone", id, read=lambda row: None, write=write, **attrs),
            hidden(id, "number", lambda row: _offset_seconds(row[key]))]


CLOCK = W("Clock", [
    T("Clock", "item", (24, 0), "system/clock", autorefresh=1000, c=[
        tab("Time"),
        F("Time", "clocktime", "u1e", "time"),
        F("Date", "clockdate", "u1f", "date"),
        fixed("Time Zone Autodetect", "bool", "b11", "false",
              "OpenROS asks no outside service for your time zone. Choose its name"),
        F("Time Zone Name", "string", "s1a", "time-zone-name", values=dynamic(24, 7)),
        LINE,
        *offset("GMT Offset", "u1b", "gmt-offset", ro=1),
        F("DST Active", "bool", "b16", "dst-active", ro=1),
        tab("Manual Time Zone"),
        *offset("Time Zone", "u12", "time-zone"),
        LINE,
        *offset("DST Delta", "u17", "dst-delta"),
        F("DST Start", "dateandtime", "u18", "dst-start"),
        F("DST End", "dateandtime", "u19", "dst-end"),
    ]),
    table("Timezone", (24, 7), [F("Name", "string", "sfe0010", "name")], hide=1, nameval="Name", nonpublic=1, ro=1,
          rows=lambda: [{**row, ".id": f"*{n:X}"} for n, row in enumerate(rows("system/clock/time-zone"), 1)]),
], group="System")


# ---- resources ----
def load(name, id, key):
    return F(name, "number", id, key, postfix="%", width=55)


RESOURCES = W("Resources", [
    # The values of the first tab come from the common resource reply.
    T("Resources", "item", (24, 2), "system/resource", autorefresh=1000, ro=1, c=[
        F("badblocks", "number", "u17", **{"def": NONE}, nonpublic=1, opt=1, ro=1),
        F("Uptime", "interval", "u1", ro=1),
        F("jiffies", "number", "u2e", nonpublic=1),
        F("freq", "number", "u5", nonpublic=1),
        LINE,
        F("Free Memory", "kbytes", "u3", ro=1),
        F("Total Memory", "kbytes", "u2", ro=1),
        LINE,
        F("CPU", "string", "s4", ro=1),
        F("CPU Count", "number", "u18", ro=1),
        F("CPU Frequency", "number", "u5", on="freq", postfix="MHz", ro=1),
        F("CPU Load", "number", "u9", postfix="%", ro=1),
        LINE,
        F("Free HDD Space", "kbytes", "ub", ro=1),
        F("Total HDD Size", "kbytes", "ua", ro=1),
        LINE,
        F("Sector Writes Since Reboot", "bigdecimal", "q14", ro=1),
        F("Total Sector Writes", "bigdecimal", "q13", ro=1),
        F("Bad Blocks", "fixedpoint", "u17", on="badblocks", postfix="%", scale=10, ro=1),
        LINE,
        F("Architecture Name", "string", "s1a", ro=1),
        F("Board Name", "string", "s2c", ro=1),
        F("Version", "version", "s16", ro=1),
        F("Build Time", "string", "s27", ro=1),
        F("Minimum Version", "string", "s2d", on="n386", ro=1),
        when("freq", "freq", other({"type": "number", "value": [0]}), hidedynamicly=1),
        F("n386", "cond", hide=1, c=[{"pred": other({"type": "board", "re": 0, "value": "x86"})}]),
        when("badblocks", "badblocks", other({"type": "number", "value": [NONE]}), hidedynamicly=1),
    ]),
    T("Hardware", "map", (6, 2), name="Hardware", rows=resources.inventory, nameval="std_descr", ro=1,
      treeon="Parent", pred=other({"type": "arch", "value": "smips"}), c=[
          F("Location", "string", "s1", "location", width=100),
          F("std_descr", "string", "sfe0009", "description", nonpublic=1),
          F("Type", "enm", "ud", "type", values=static("USB", "PCI", "SCSI", "Serial"), width=40),
          F("Vendor", "string", "s2", "vendor", width=100),
          F("Name", "string", "s3", "name", cols=10, width=130),
          F("Category", "string", "se", "category", on="pci"),
          F("Serial Number", "string", "s4", "serial-number", width=75),
          LINE,
          F("Vendor ID", "string", "s8", "vendor-id"),
          F("Device ID", "string", "s9", "device-id"),
          LINE,
          F("Speed", "string", "s5", "speed", width=50),
          F("USB Version", "string", "s7", "usb-version", on="usb"),
          F("Manufacturer Reported Max Power", "string", "s13", "manufacturer-reported-max-power", on="usb", width=55),
          F("IRQ", "number", "uf", "irq", on="pci", opt=1),
          F("Memory", "numberrangelist", "U10", "memory", postfix="hex", radix=16),
          F("IO", "numberrangelist", "U11", "io", postfix="hex", radix=16),
          F("Ports", "number", "u6", "ports"),
          F("Parent", "number", "ub", "parent", **{"def": NONE}, nonpublic=1),
          F("Owner", "string", "sc", "owner", width=80),
          F("Devices", "multistring", "Sa", "devices", [F("", "string")]),
          among("pci", "Type", 1),
          among("usb", "Type", 0),
      ]),
    T("CPU", "map", (24, 2), name="CPU", rows=resources.processors, autorefresh=1000, nameval="CPU", ro=1, c=[
        F("CPU", "string", "sfe0010", "cpu", width=55),
        load("Load", "u9", "load"),
        load("IRQ", "u1f", "irq"),
        load("Disk", "u20", "disk"),
        F("Profile", "contextmenu", autostart=1, group="Tools", link=[{"dst": "CPU"}], open="Profile", tab="Profile"),
    ]),
    T("IRQ", "map", (20, 57), name="IRQ", rows=resources.interrupts, change=resources.place, autorefresh=1000,
      nameval="IRQ", nonaddable=1, refreshfilter=2, c=[
          F("IRQ", "number", "ud", "irq", ro=1, width=40),
          F("Users", "multi", "Mf", "users", [F("", "union", c=[
              F("", "enm", "u1", values=INTERFACES), F("", "string", "s2")], single=1)], ro=1, width=120),
          F("CPU", "enm", "u12", "cpu", [F("", "number")], values=static(n4294967295="auto"), width=65),
          LINE,
          F("Active CPU", "number", "u11", "active-cpu", ro=1, width=55),
          F("Count", "number", "u10", "count", ro=1, width=80),
          F("read only", "flag", "b14", "read-only", ro=1, hint="o"),
      ]),
    T("RPS", "map", (20, 58), name="RPS", rows=resources.steering, change=resources.steer, nameval="Interface",
      nonaddable=1, pred={"type": "syscap", "value": 108}, c=[
          F("Interface", "enm", "ufe0001", "interface", values=INTERFACES, width=120),
          ENABLE,
      ]),
], group="System")


# ---- users ----
def _policy_rows():
    return [{".id": f"*{bit:X}", "name": label, "alias": name, "kind": int(name not in accounts.SCRIPTS)}
            for name, (bit, label) in accounts.POLICIES.items()]


def _group_rows():
    return [{**row, "allowed": accounts.bits(row["policy"]), "denied": accounts.bits(accounts.EVERY - row["policy"]),
             "skin": "default"} for row in accounts.groups()]


def _bits(value, attrs):
    attrs["policies"] = value


def _new_password(msg, reply, row):
    saved(accounts.set_password, row["name"] if row else accounts.acting(), sent(msg, 3), sent(msg, 0x16),
          None if row else sent(msg, 0x1B))


def _expire(msg, reply, row):
    saved(accounts.expire, row["name"])


def _import(work):
    def run(msg, reply, row):
        saved(work, sent(msg, 3), sent(msg, 0xC), sent(msg, 0xD), sent(msg, 4))
    return run


def _aaa(verb, attrs, row):
    if "interim-update" in attrs:
        attrs["interim-update"] = round(seconds(attrs["interim-update"] or "0"))
    return execute("user/aaa/set", attrs, encrypted=True)[1]


def key_file(title, secret):
    """The fields of the two import buttons. The client picks the file list that it can show."""
    files = [F(name, "string", "sc", title=title, on=on, values=dynamic(*path))
             for name, on, path in (("Old " + title, "oldfileman", (72,)), (title, "newfileman", (72, 5)))]
    modern = {"type": "supportmsgid"}
    return [F("User", "string", "s3", defuser=1, min=1, values=dynamic(13, 1)), *files,
            F("Passphrase", secret, "sd", **({"opt": 1} if secret == "password" else {})), F("Info", "string", "s4"),
            F("newfileman", "cond", hide=1, c=[{"pred": modern}]),
            F("oldfileman", "cond", hide=1, c=[{"pred": other(modern)}])]


KEY_TYPE = static(n1="RSA", n2="Ed25519", n3="Ed25519-sk")
USERS = W("Users", [
    table("", (13, 3), [F("Name", "string", "s1", "name", tag=4), F("Alias", "string", "s2", "alias"),
                        F("Type", "number", "u3", "kind")], rows=_policy_rows, autostart=1, nameval="Alias"),
    T("Users", "map", (13, 1), name="User", rows=accounts.users, change=accounts.change_user, autostart=1, iconon="Type",
      nameval="Name", prefix="user", refetchonchange=1, writeperm=384, run={3: _new_password, 10: _expire}, c=[
          F("id", "number", "ufe0001", nonpublic=1, ro=1),
          F("Name", "string", "s1", "name", on="newe", width=70),
          F("Group", "enm", "u2", "group", values=dynamic(13, 2), width=50),
          F("Allowed Address", "multi", "M10", "address", [F("", "union", c=[
              F("", "network", "u1", maskid="u2"), F("", "network6", "a3", maskid="u4", deflen=0)], single=1)], width=160,
            read=lambda row: row["address"] or ","),
          F("Last Logged In", "dateandtime", "u1f", "last-logged-in", on="exist", opt=1, ro=1, width=200),
          F("", "separator", on="new"),
          F("Password", "password", "s1d", "password", on="new"),
          F("Confirm Password", "password", "s1e", "confirm-password", on="new"),
          ENABLE,
          REMARK,
          F("Password...", "contextmenu", autostart=1, group="System", link=[{"dst": "User"}], on="exist", open="Users",
            tab="Change Password"),
          F("Type", "number", "u12", read=lambda row: 2, nonpublic=1, ro=1),
          F("expired", "flag", "b26", "expired", hint="E", ro=1),
          F("Expire Password", "doit", cmd=10, nonglobal=1, on="exist"),
          F("Inactivity Timeout", "interval", "u29", "inactivity-timeout", min=60000, max=86400000, scale=1000),
          F("Inactivity Policy", "enm", "u2a", "inactivity-policy", values=static("none", "logout", "lockscreen")),
          when("exist", "id", other({"type": "number", "value": [0]}), hidedynamicly=1),
          among("new", "id", 0),
          when("newe", "id", {"type": "number", "value": [0]}, makero=1),
      ]),
    T("Change Password", "item", (13, 1), hide=1, setcmd=3, c=[
        F("User", "enm", "ufe0001", nonpublic=1, values=dynamic(13, 1)),
        F("New Password", "password", "s3"),
        F("Confirm Password", "password", "s16"),
    ]),
    T("Settings", "item", (13, 9), "user/settings", name="User Settings", c=[
        F("Minimum Password Length", "number", "u1", "minimum-length"),
        F("Minimum Categories", "number", "u2", "minimum-categories", max=4),
    ]),
    T("AAA", "item", (13, 5), "user/aaa", name="Login Authentication&Accounting", change=_aaa, c=[
        F("Use RADIUS", "bool", "b1", "use-radius"),
        F("Accounting", "bool", "b2", "accounting"),
        F("Interim Update", "interval", "u3", "interim-update", opt=1),
        F("Default Group", "enm", "u4", "default-group", values=dynamic(13, 2)),
        F("Exclude Groups", "multinumber", "U5", "exclude-groups", [F("", "enm", values=dynamic(13, 2))],
          read=lambda row: row.get("exclude-groups") or ","),
    ]),
    T("Groups", "map", (13, 2), name="Group", rows=_group_rows, change=accounts.change_group, autostart=1, nameval="Name",
      prefix="group", c=[
          F("Name", "string", "s1", "name", width=80),
          F("Policies", "set", "u2", read=lambda row: None, write=lambda value, attrs: None, columns=3, maskid="u3",
            values=dynamic(13, 3), width=300),
          # The number itself shows a policy that this router does not have.
          F("", "number", "u2", read=lambda row: row["allowed"], write=_bits, nonpublic=1),
          hidden("u3", "number", lambda row: row["denied"]),
          LINE,
          F("Skin", "enm", "u5", "skin", values=dynamic(13, 8), width=80),
          F("System", "flag", "b4", "system", ro=1, hint="S"),
          REMARK,
      ]),
    T("Skins", "map", (13, 8), name="Skin", rows=lambda: [{".id": "*0", "name": "default"}], hide=1, nameval="Name",
      prefix="skin", c=[F("Name", "string", "sfe0010", "name", width=100)]),
    T("SSH Keys", "map", (8, 1), name="SSH Keys", rows=accounts.ssh_keys, change=accounts.change_ssh_key,
      run={6: _import(accounts.import_key)}, c=[
          F("id", "number", "ufe0001", nonpublic=1, ro=1),
          F("User", "string", "s3", "user", on="oldk", ro=1, values=dynamic(13, 1), width=100),
          F("User", "string", "s3", "user", on="newk", values=dynamic(13, 1), width=NONE),
          F("Key", "string", "s8", "key", min=1, on="newk", width=NONE),
          F("Info", "string", "s4", "info", on="oldk", ro=1, width=100),
          F("Key Type", "enm", "u9", "key-type", on="oldk", ro=1, values=KEY_TYPE, width=100),
          F("Bits", "number", "u6", "bits", on="oldk", ro=1, width=100),
          F("Fingerprint", "string", "sa", "fingerprint", on="oldk", ro=1, width=100),
          F("Import SSH Key", "doit", cmd=6, c=key_file("Key File", "password"), **{"global": 1}),
          F("newk", "cond", hide=1, c=[{"on": "id", "pred": {"type": "number", "value": [0]}}]),
          F("oldk", "cond", hide=1, c=[{"on": "id", "pred": other({"type": "number", "value": [0]})}]),
      ]),
    T("SSH Private Keys", "map", (8, 3), "user/ssh-keys/private", ro=1, removable=1,
      run={6: _import(accounts.import_private_key)}, c=[
          F("User", "string", "s3", read=lambda row: accounts.ADMIN, width=100),
          F("Info", "string", "s4", "name", width=100),
          F("Key Type", "enm", "u9", ro=1, values=KEY_TYPE, width=100,
            read=lambda row: {"ssh-rsa": "rsa", "ssh-ed25519": "ed25519"}.get(row["key-type"], "")),
          F("Bits", "number", "u6", "bits", ro=1),
          F("Import SSH Private Key", "doit", cmd=6, c=key_file("Private Key File", "secret"), **{"global": 1}),
      ]),
    T("Active Users", "map", (13, 4), name="Active User", rows=accounts.active, change=accounts.end_session,
      iconon="Type", nameval="Name", removable=1, ro=1, c=[
          F("Name", "string", "s2", "name", width=80),
          F("At", "dateandtime", "u1", "when", width=150),
          F("From", "union", None, "address", [F("", "ipaddr", "u3"), F("", "ip6addr", "a7"), F("", "macaddr", "r9")],
            single=1, width=160),
          F("By RoMON", "macaddr", "rb", opt=1, ro=1),
          F("Via", "enm", "u4", read=lambda row: {"console": "local"}.get(row["via"], row["via"]), values=static("unknown", "winbox", "local", "telnet", "ftp", "web", "ssh", "mac-telnet",
                                                     "bandwidth-test", "api", "romon", "", "", "rest-api"), width=80),
          F("Group", "enm", "u8", "group", values=dynamic(13, 2), width=80),
          F("Type", "number", "u6", read=lambda row: 2, nonpublic=1),
          F("radius", "flag", "b5", read=lambda row: False, hint="R"),
          F("by romon", "flag", "ba", hint="M"),
      ]),
], group="System")


# ---- scripts and the scheduler ----
# The largest text that fits into one message with the rest of its row.
EDITOR_LIMIT = 50000
DAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")


def _local(when):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(when))


def _script_bits(row):
    return accounts.bits(accounts.SCRIPTS & set(row["policy"].split(",")))


def _policy(value, attrs):
    names = accounts.policies(int(value))
    if names - accounts.SCRIPTS:
        raise ValueError("A script can have the policies " + scripts.POLICY.replace(",", ", "))
    attrs["policy"] = ",".join(name for name in scripts.POLICY.split(",") if name in names)


def script_policy(**attrs):
    """The set the client shows, and the number it sends, which can hold policies that OpenROS refuses."""
    basic = {"type": "slot", "pred": {"type": "number", "value": [0]}, "slot": "Type"}
    return [F("Policy", "set", "u71", read=lambda row: None, write=lambda value, attrs: None,
              values=dynamic(13, 3, pred=basic), **attrs),
            F("", "number", "u71", read=_script_bits, write=_policy, nonpublic=1)]


def _script_rows():
    changed = scripts.modified()
    return [{**_long("source")(row), "_changed": changed.get(row[".id"])} for row in rows("system/script")]


# The original always sends the comment of a script or schedule, an empty one too.
NOTE = hidden("sfe0009", "string", lambda row: row.get("comment") or "")


def _long(key):
    """Records whose text is too long for a message get a note in its place. Without it the whole list would fail."""
    def shorten(row):
        size = len(str(row.get(key, "")).encode())
        text = {key: f"# This text has {size} bytes. WinBox can show {EDITOR_LIMIT}. Edit it in the console."}
        return {**row, "_size": size, **(text if size > EDITOR_LIMIT else {})}
    return shorten


def _code(key, attrs, row):
    if len(attrs.get(key, "").encode()) > EDITOR_LIMIT:
        raise ValueError(f"WinBox can send up to {EDITOR_LIMIT} bytes. Import a longer script from a file")
    if key in attrs and row and row["_size"] > EDITOR_LIMIT:
        raise ValueError("Edit this text in the console. WinBox does not have all of it")


def _within(verb, attrs, row):
    """A script or schedule never holds more than the group of the user who writes it. One that is named is refused,
    and a new one that names none gets what the group has."""
    mine = grantable()
    if verb == "remove" or mine == accounts.SCRIPTS:
        return
    if verb == "add":
        attrs.setdefault("policy", ",".join(name for name in scripts.POLICY.split(",") if name in mine))
    more = {name for source in (attrs, row or {}) for name in source.get("policy", "").split(",") if name} - mine
    if more or str(attrs.get("dont-require-permissions", "no")) in ("yes", "true", "True"):
        raise ValueError("Your group lacks the policy " + ", ".join(sorted(more or accounts.SCRIPTS - mine)))


def _script(verb, attrs, row):
    _code("source", attrs, row)
    _within(verb, attrs, row)
    if len(attrs.get("source", "").encode()) > 32768:
        # The script store takes longer texts than a console command.
        return scripts.repository([verb, *([row[".id"]] if row else []), *(f"{key}={value}" for key, value in attrs.items())])
    return execute("system/script/" + verb, {**({".id": row[".id"]} if row else {}), **attrs}, encrypted=True)[1]


def _run_script(msg, reply, row):
    from openros_logging import note
    if not row.get("dont-require-permissions"):
        _within("run", {}, row)
    source, failed = scripts.repository(["run", row[".id"]]), []

    def work():
        try:
            scripts.evaluate(source, output=lambda line: note("script", "info", str(line)))
        except Exception as exc:
            failed.append(str(exc) if isinstance(exc, ValueError) else "The script failed")
            note("script", "error", f"{row['name']}: {failed[0]}")
    # The commands of the script have the rights of the user who starts it.
    worker = threading.Thread(target=contextvars.copy_context().run, args=(work,), daemon=True)
    worker.start()
    # A mistake that shows at once is the answer. A longer script goes on by itself, as a job.
    worker.join(1)
    if failed:
        raise ValueError(failed[0])


def _job_rows():
    kinds = {"command": 1, "login": 3, "api-login": 4}
    return [{**row, ".id": f"*{row['number']:X}", "_parent": NONE if row["parent"] is None else row["parent"], "_kind": kinds[row["type"]]}
            for row in scripts.running()]


def _stop_job(verb, attrs, row):
    if verb != "remove":
        raise ValueError("A job can only be stopped")
    return scripts.stop(row)


def _globals():
    with scripts.locked("execution"):
        values = scripts.load_globals(scripts.variables_file())
    return [{".id": f"*{zlib.crc32(name.encode()) & 0x7FFFFFFF:X}", "name": name, "user": accounts.ADMIN,
             "value": language.text(value)} for name, value in sorted(values.items()) if value is not language.NOTHING]


def _variable(verb, attrs, row):
    if verb == "set" and attrs.keys() == {"value"}:
        return scripts.environment(["set", row["name"], attrs["value"]])
    if verb != "remove":
        raise ValueError("Only the value of a variable can change")
    return scripts.environment(["remove", row["name"]])


def _schedule(verb, attrs, row):
    _code("on-event", attrs, row)
    _within(verb, attrs, row)
    return execute("system/scheduler/" + verb, {**({".id": row[".id"]} if row else {}), **attrs}, encrypted=True)[1]


def _chosen_days(value, attrs):
    # The client leaves the set out when it holds the default, which is every day.
    if value == "true":
        attrs.setdefault("days", ",".join(DAYS))


SCRIPTS = W("Scripts", [
    T("Scripts", "map", (48, 101), name="Script", rows=_script_rows,
      change=_script, autorefresh=2000, autostart=1, nameval="Name", prefix="script", run={1: _run_script}, c=[
          F("Name", "string", "s66", "name", width=80),
          LINE,
          F("Owner", "string", "s67", "owner", ro=1, width=80),
          fixed("Don't Require Permissions", "bool", "b74", "false", "OpenROS always checks the policies of a script"),
          *script_policy(policydef=1),
          LINE,
          F("Last Time Started", "dateandtime", "u6c", "last-started", opt=1, ro=1, width=120),
          F("Run Count", "number", "u6d", "run-count", ro=1, width=60),
          LINE,
          F("Source", "script", "s65", "source"),
          BROKEN,
          NOTE,
          REMARK,
          hidden("b7b", "bool", lambda row: True),
          hidden("u6b", "dateandtime", lambda row: _local(row["_changed"]) if row["_changed"] else None),
          F("Run Script", "doit", cmd=1),
      ]),
    T("Jobs", "map", (48, 102), name="Job", rows=_job_rows, change=_stop_job, autorefresh=2020, nameval="Started",
      removable=1, ro=1, treeon="parent", c=[
          F("parent", "enm", "u6a", read=lambda row: None, nonpublic=1),
          hidden("u6a", "number", lambda row: row["_parent"]),
          F("Started", "dateandtime", "u6f", "started", width=120),
          F("Owner", "string", "s67", "owner", width=80),
          *script_policy(ro=1),
          F("Script", "enm", "u6e", "script", opt=1, values=dynamic(48, 101), width=80),
          {**F("", "numflag", "u74", "_kind"),
           "c": {"1": ["command", "C"], "3": ["login", "L"], "4": ["api-login", "A"]}},
      ]),
    T("Environment", "map", (48, 8), name="Variable", rows=_globals, change=_variable, autorefresh=1000, nameval="Name",
      nonaddable=1, removable=1, c=[
          F("User", "string", "s1", "user", ro=1, width=80),
          F("Name", "string", "sfe0010", "name", ro=1, width=100),
          F("Value", "string", "s5", "value", width=150),
          F("A changed value can get another type", "label"),
      ]),
], group="System")

SCHEDULER = W("Scheduler", [
    T("Scheduler", "map", (48, 3), name="Schedule", rows=lambda: list(map(_long("on-event"), rows("system/scheduler"))),
      change=_schedule, autorefresh=2000, nameval="Name", prefix="schedule", c=[
          F("Name", "string", "s66", "name", min=1, width=80),
          F("Start Date", "clockdate", "u12f", "start-date", todaydef=1, width=80),
          F("Start Time", "enm", "u12e", "start-time", [F("", "clocktime", nowdef=1)], values=static(n4294967295="startup"),
            width=80),
          F("Days", "opt", "b134", "days", [F("Days", "set", "u133", small=1, values=static(*DAYS), **{"def": 127})], width=60),
          F("", "bool", "b134", read=lambda row: bool(row.get("days")), write=_chosen_days, nonpublic=1),
          F("Interval", "interval", "u131", "interval", width=80),
          LINE,
          F("Owner", "string", "s67", "owner", ro=1, width=80),
          *script_policy(policydef=1),
          LINE,
          F("Run Count", "number", "u6d", "run-count", ro=1, width=60),
          F("Next Run", "dateandtime", "u132", "next-run", opt=1, ro=1, width=80),
          LINE,
          F("On Event", "script", "s12d", "on-event", width=80),
          ENABLE,
          NOTE,
          REMARK,
          ABOUT,
      ]),
], group="System")


# ---- logging ----
FACILITIES = ("kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp",
              "", "", "", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7")
SEVERITIES = ("emergency", "alert", "critical", "error", "warning", "notice", "info", "debug")
# What an action does as long as nothing else is set.
LOG_DEFAULTS = {
    "memory-lines": 1000, "memory-stop-on-full": False, "disk-file-name": "log", "disk-lines-per-file": 1000,
    "disk-file-count": 2, "disk-stop-on-full": False, "remember": True, "remote-port": 514, "remote-log-format": "default",
    "remote-protocol": "udp", "syslog-facility": 3, "syslog-severity": logs.AUTOMATIC, "syslog-topics": False,
    "syslog-time-format": "bsd-syslog", "vrf": "main", "check-certificate": True, "email-to": "", "email-cc": "",
    "email-start-tls": False}


def _log_change(path, verb, attrs, row):
    from openros_sections import _validate, fields
    clean = _validate({"fields": fields(logs.SCHEMAS[path][1])}, attrs)
    return logs.change(path, verb, {**({".id": row["_id"]} if row else {}), **clean})


def _log_actions():
    # The numbers start at 0, where the client expects the memory action.
    result = []
    for row in logs.read(logs.ACTIONS):
        known = {**LOG_DEFAULTS, **({"remote-protocol": "tls", "remote-port": 6514} if row["type"] == "remote" else {})}
        result.append({**known, **row, ".id": f"*{int(row['.id'][1:], 16) - 1:X}", "_id": row[".id"],
                       "default": row[".id"] in logs.BUILT_IN, "_delimiter": logs.delimiter(row)})
    return result


def _log_action(verb, attrs, row):
    kind = row["type"] if row else attrs.get("type", "")
    defaults = {**LOG_DEFAULTS, "cef-event-delimiter": "\\r\\n"}
    if "_delimiter" in attrs:
        attrs["cef-event-delimiter"] = attrs.pop("_delimiter").replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    if verb == "add":
        # What the client shows as a default is written down. Settings of the other targets stay out of the entry.
        owned = {key: str(LOG_DEFAULTS[key]) for key in ("memory-lines", "remote-port", "remote-protocol")
                 if key in logs.OWNED.get(kind, ())}
        attrs = {**owned, **{key: value for key, value in attrs.items()
                             if key in logs.OWNED.get(kind, ()) or value.lower() != str(defaults.get(key, "")).lower()}}
    if verb == "set" and not attrs:
        return None
    added = _log_change(logs.ACTIONS, verb, attrs, row)
    return {".id": f"*{int(added['.id'][1:], 16) - 1:X}"} if verb == "add" else None


def _log_rules():
    rows = []
    for row in logs.read(logs.RULES):
        # A rule without topics is for every message.
        topics = [topic for topic in row.get("topics", "").split(",") if topic]
        rows.append({**row, "_id": row[".id"], "_with": ",".join(t for t in topics if t[0] != "!"),
                     "_without": ",".join(t[1:] for t in topics if t[0] == "!"), "invalid": row["state"] == "inactive",
                     "default": row[".id"] in logs.BUILT_IN and row.get("topics") in ("info", "error", "warning", "critical")})
    return rows


def _log_rule(verb, attrs, row):
    if "_with" in attrs or "_without" in attrs:
        chosen, avoided = (attrs.pop(key, (row or {}).get(key, "")) for key in ("_with", "_without"))
        attrs["topics"] = ",".join([*filter(None, chosen.split(",")), *("!" + topic for topic in avoided.split(",") if topic)])
        if not attrs["topics"]:
            raise ValueError("Choose a topic")
    return _log_change(logs.RULES, verb, attrs, row)


def _clear_log(msg, reply, row):
    if row["type"] != "memory":
        raise ValueError("Only messages in memory can be cleared")
    logs.clear(row["_id"])


def _facility(value, attrs):
    if value not in FACILITIES or not value:
        raise ValueError("Choose a facility with a name")
    attrs["syslog-facility"] = str(FACILITIES.index(value))


LOGGING = W("Logging", [
    T("Rules", "map", (3, 2), name="Log Rule", rows=_log_rules, change=_log_rule, nameval="Topics", c=[
        F("Topics", "multitristatearray", "U1", read=lambda row: None, write=lambda value, attrs: None, oid="U2", max=16, width=120,
          c=[F("", "tristate", values=dynamic(3, 3))]),
        F("", "multinumber", "U1", "_with", [F("", "enm", values=dynamic(3, 3))], nonpublic=1),
        F("", "multinumber", "U2", "_without", [F("", "enm", values=dynamic(3, 3))], nonpublic=1),
        F("Prefix", "string", "s3", "prefix", read=lambda row: row.get("prefix") or "", opt=1, width=80),
        F("Action", "enm", "u4", "action", values=dynamic(3, 1), width=80),
        F("Regex", "string", "s5", "regex", read=lambda row: row.get("regex") or "", opt=1, width=100),
        ENABLE,
        BROKEN,
        {"type": "preset"},
        F("", "bool", "bfe000d", "default", nonpublic=1, ro=1),
        REMARK,
    ]),
    T("Actions", "map", (3, 1), name="Log Action", rows=_log_actions, change=_log_action, nameval="Name", prefix="action",
      run={4: _clear_log}, c=[
        F("Name", "string", "s1", "name", on="sys", width=80),
        F("Type", "enm", "u2", "type", title="Target", values=static("memory", "disk", "echo", "remote", "email", "script"), width=60),
        LINE,
        {"type": "deck", "selon": "Type", "panes": [
            {"vals": [0], "c": [
                F("Lines", "number", "u3", "memory-lines", **{"def": 1000}, max=65535, min=1),
                F("Stop on Full", "bool", "b4", "memory-stop-on-full"),
            ]},
            {"vals": [1], "c": [
                F("File Name", "string", "s10", "disk-file-name"),
                F("Lines Per File", "number", "u5", "disk-lines-per-file", **{"def": 1000}, max=65535, min=1),
                F("File Count", "number", "u11", "disk-file-count", **{"def": 2}, max=65535, min=1),
                F("Stop on Full", "bool", "b6", "disk-stop-on-full"),
            ]},
            {"vals": [3], "c": [
                F("Remote Address", "union", None, "remote", [F("", "ipaddr", "u7", zeroinvalid=1), F("", "ip6addr", "a1e", zeroinvalid=1),
                                                              F("", "string", "s20")], opt=1, single=1),
                F("Remote Port", "number", "u8", "remote-port", **{"def": 514}, max=65535, min=1),
                F("Src. Address", "union", None, "src-address", [F("", "ipaddr", "uf"), F("", "ip6addr", "a1f")], opt=1, single=1),
                F("Remote Log Format", "enm", "u14", "remote-log-format", values=static("default", "BSD syslog", "CEF")),
                F("Remote Log Protocol", "enm", "u15", "remote-protocol", values=static(n0="UDP", n1="TCP", n2="TLS")),
                LINE,
                F("Syslog Facility", "number", "ud", read=lambda row: FACILITIES[row["syslog-facility"]] or None, write=_facility,
                  **{"def": 3}, on="bsd", values=static(*FACILITIES)),
                F("Syslog Severity", "number", "ue", "syslog-severity", alias={str(n): name for n, name in enumerate(SEVERITIES)},
                  **{"def": NONE}, max=7, on="bsd", opt=1, values=static(*SEVERITIES)),
                F("Add Topics", "bool", "b23", "syslog-topics", on="bsd"),
                F("Timestamp Format", "enm", "u13", "syslog-time-format", alias={"bsd-syslog": "BSD"}, on="timestamp",
                  values=static("BSD", "ISO8601")),
                F("CEF Event Delimiter", "string", "s16", "_delimiter", on="cef", opt=1),
                LINE,
                F("VRF", "enm", "u21", "vrf", values=dynamic(20, 101)),
                F("Check certificate", "bool", "b24", "check-certificate", on="tls", **{"def": 1}),
                F("Anybody can take the place of an unchecked server", "label", on="tls"),
            ]},
            {"vals": [4], "c": [
                F("Email", "string", "s9", "email-to"),
                F("CC", "multistring", "S25", "email-cc", [F("", "string")]),
                F("Start TLS", "bool", "b12", "email-start-tls"),
            ]},
            {"vals": [2], "c": [F("Save", "bool", "bb", "remember")]},
            {"vals": [5], "c": [F("Script", "enm", "u22", "script", values=dynamic(48, 101))]},
        ]},
        {"type": "preset"},
        F("", "bool", "bfe000d", "default", nonpublic=1, ro=1),
        REMARK,
        F("Clear", "doit", cmd=4, confirm="Forget the messages of this action?", nonglobal=1, on="memtarget"),
        when("sys", "default", {"type": "bool", "value": 0}, makero=1),
        when("bsd", "Remote Log Format", {"type": "number", "value": [1]}),
        when("cef", "Remote Log Format", {"type": "number", "value": [2]}),
        when("timestamp", "Remote Log Format", {"type": "or", "pred": [{"type": "number", "value": [1]}, {"type": "number", "value": [2]}]}),
        among("memtarget", "Type", 0),
        when("tls", "Remote Log Protocol", {"type": "number", "value": [2]}),
    ]),
], group="System")


# ---- time servers ----
# Networks that may ask the server for the time when it is turned on here and none are set.
NO_KEY = {"type": "defenum", "defid": 0, "defname": "none", "values": dynamic(47, 3)}


def _key_choice(id):
    return F("Auth. Key", "enm", id, read=lambda row: str(row.get("key-id") or "none"),
             write=lambda value, attrs: attrs.update({"key-id": "0" if value == "none" else value}), values=NO_KEY)


def _thousandths(value):
    """Milliseconds of a number of seconds, as the reference shows them."""
    return None if value in (None, "") else str(round(float(value) * 1000))


def _reset_drift(msg, reply, row):
    import openros_time as clock
    saved(clock.change, clock.CLIENT, "reset-drift", {})


def _ntp_peers(task):
    while True:
        found = {int(row[".id"][1:], 16) & 0x7FFFFFFF: row for row in rows("system/ntp/client/peers")}
        for number in task.rows.keys() - found.keys():
            task.rows.pop(number)
        for number, row in found.items():
            task.row(row, number)
        if task.wait(2):
            return


def _span(name, id, key):
    return F(name, "integer", id, read=lambda row: _thousandths(row.get(key)), postfix="ms", width=60)


NTP_CLIENT = W("NTP Client", [
    T("NTP Client", "item", (47, 1), "system/ntp/client", autorefresh=1000, run={1: _reset_drift}, c=[
        F("Enabled", "bool", "b4", "enabled"),
        fixed("Mode", "enm", "u1", "unicast", "The time comes from servers that are asked one by one. Choose unicast",
              values=static(n0="unicast", n1="broadcast", n2="multicast", n3="manycast")),
        F("NTP Servers", "multi", "Md", "ntp-servers", [F("", "addr", allow="46D", req=1)],
          read=lambda row: row["ntp-servers"] or ","),
        F("VRF", "enm", "u14", "vrf", values=dynamic(20, 101)),
        LINE,
        F("Status", "enm", "u3", read=views.ntp_state, ro=1, values=static(n0="stopped", n1="waiting", n2="synchronized", n3="using local clock")),
        F("Freq. Drift", "fixedpoint", "ue", read=lambda row: views.direction(row["freq-drift"], 1) or "0", opt=1, postfix="PPM", ro=1, scale=1000),
        F("Synced Server", "addr", "m64", "synced-server", allow="46D", opt=1, req=1, ro=1),
        F("Synced Stratum", "number", "u65", "synced-stratum", opt=1, ro=1),
        F("System Offset", "integer", "u67", read=lambda row: str(round(float(views.direction(row["system-offset"], 1000) or 0))) if row["synchronized"] else None,
          opt=1, postfix="ms", ro=1),
        F("Reset Drift", "doit", cmd=1),
    ]),
    T("Servers", "map", (47, 2), "system/ntp/client/servers", name="NTP Client Server", nameval="Address", c=[
        F("Address", "addr", "m1", "address", allow="46D", req=1, width=100),
        F("Resolved Address", "addr", "m5", "resolved-address", allow="46", req=1, ro=1, width=100),
        F("Min Poll", "number", "u2", "min-poll", **{"def": 6}, max=17, min=3, width=80),
        F("Max Poll", "number", "u3", "max-poll", **{"def": 10}, max=17, min=3, width=80),
        F("IBurst", "bool", "b4", "iburst", **{"def": 1}, width=60),
        LINE,
        {**_key_choice("u7"), "width": 60},
        ENABLE,
        {"type": "dynamic"},
        REMARK,
        F("Keys", "contextmenu", autostart=1, group="System", link=[], open="NTP Server", tab="Keys"),
    ]),
    command("Peers", "query", (47, 1), _ntp_peers, rows=POLL, _needs=("read",), c=[
        F("Type", "string", "s1f5", "type", width=80),
        F("Address", "addr", "m1f4", "address", allow="46", req=1, width=100),
        F("Reference ID", "string", "s1fb", "reference-id", width=60),
        F("Stratum", "number", "u1f6", "stratum", width=45),
        F("HPoll", "number", "u1f7", "hpoll", width=60),
        F("PPoll", "number", "u1f8", "ppoll", width=60),
        _span("Root Delay", "u200", "root-delay"),
        _span("Root Dispersion", "u201", "root-dispersion"),
        _span("Offset", "u202", "offset"),
        _span("Delay", "u203", "delay"),
        _span("Dispersion", "u204", "dispersion"),
        _span("Jitter", "u205", "jitter"),
    ]),
], group="System")

NTP_SERVER = W("NTP Server", [
    T("NTP Server", "item", (47, 1), "system/ntp/server", autorefresh=1000, c=[
        F("Enabled", "bool", "b6", "enabled"),
        F("Broadcast", "bool", "b7", "broadcast"),
        F("Multicast", "bool", "b8", "multicast"),
        fixed("Manycast", "bool", "b9", "false", "OpenROS has no manycast time server"),
        F("Broadcast Addresses", "multiipaddr", "Ua", "broadcast-addresses", [F("", "ipaddr")], on="broadcast",
          read=lambda row: row["broadcast-addresses"] or ","),
        F("VRF", "enm", "u15", "vrf", values=dynamic(20, 101)),
        LINE,
        F("Use Local Clock", "bool", "bf", "use-local-clock"),
        F("Local Clock Stratum", "number", "u10", "local-clock-stratum", max=16, min=1, on="local"),
        LINE,
        _key_choice("u12"),
        F("Peers", "contextmenu", autostart=1, group="System", link=[], open="NTP Client", tab="Peers"),
        when("local", "Use Local Clock", {"type": "bool", "value": 1}),
        when("broadcast", "Broadcast", {"type": "bool", "value": 1}),
    ]),
    T("Keys", "map", (47, 3), "system/ntp/server/key", name="NTP Key", fulltitle="NTP Keys", nameval="Key ID",
      rows=lambda: [{**row, "name": str(row["key-id"])} for row in rows("system/ntp/server/key")], c=[
        F("Key ID", "number", "u1", "key-id", max=65535, min=1, width=80),
        F("Key Value", "string", "s2", read=lambda row: None, write=lambda value, attrs: attrs.update({"key-value": value}), width=160),
    ]),
], group="System")


# ---- disks ----
# The number of each file system in the format form and in the list of disks.
FORMATS = {0: "fat32", 1: "ext4", 2: "btrfs", 15: "xfs", 5: "wipe", 9: "wipe-quick", 7: "exfat", 13: "discard", 14: "discard-secure"}
SYSTEMS = {0: "vfat", 1: "ext4", 2: "btrfs", 3: "nfs", 4: "smb", 6: "tmpfs", 7: "exfat", 8: "ntfs", 10: "sshfs", 11: "squashfs", 12: "iso9660",
           15: "xfs"}
KINDS = {0: "raid", 1: "nvme-tcp", 2: "iscsi", 3: "nfs", 4: "smb", 5: "partition", 6: "tmpfs", 7: "ramdisk", 8: "crypted",
         9: "sshfs", 10: "file", NONE: "hardware"}
# The client offers these only with the storage package.
STORAGE = {"type": "addon", "value": "storage"}
DISKS_ = dynamic(79, 1)
BLOCKS = {**DISKS_, "pred": {"type": "slot", "pred": {"type": "bool", "value": 1}, "slot": "block device"}}


def choices(names, storage):
    """A list whose entries for the storage package show only when the client knows that package."""
    return {"type": "enumfilter", "filters": [{"id": number, **({"pred": STORAGE} if number in storage else {})} for number in names],
            "values": static(**{f"n{number}": name for number, name in names.items()})}


def _disk_rows():
    result = disks.table()
    numbers = {row["name"]: int(row[".id"][1:], 16) for row in result}
    for row in result:
        row["parent-id"] = numbers.get(row.get("parent"), NONE)
        row["temperatures"] = str(row.get("temperature", ""))
        for key in ("read-rate", "write-rate"):
            if key in row:
                row[key] = round(8 * row[key])
        for key in ("warning-temperature-time", "critical-temperature-time"):
            if row.get(key) not in ("", None):
                row[key] = f"{row[key]}m"
    return result


def _disk_change(verb, attrs, row):
    if "kind" in attrs:
        attrs["type"] = attrs.pop("kind")
    return saved(disks.change, "disk", verb, {**attrs, **({".id": row[".id"]} if row else {})})


def _disk_action(verb):
    def run(msg, reply, row):
        saved(disks.change, "disk", verb, {".id": row[".id"]} if row else {})
    return run


def _disk(name):
    row = next((row for row in disks.table() if row["name"] == name), None)
    if row is None:
        raise ValueError("Choose a disk")
    return row


def _each(task, work):
    """Do the same to every chosen disk and show the lines that come up."""
    chosen = [name for name in task.attrs.get("slot", "").split(",") if name]
    if not chosen:
        raise ValueError("Choose a disk")
    for name in chosen:
        row = _disk(name)
        try:
            work(row, lambda line, slot=row["slot"]: task.row({"output": f"{slot}: {line}"}))
        except ValueError as exc:
            task.row({"output": f"{row['slot']}: {exc}"})
            if task.stopped.is_set():
                return


def _format(task):
    kind, table_ = task.attrs.get("file-system", "ext4"), task.attrs.get("mbr-partition-table") == "true"
    _each(task, lambda row, say: volumes.format(row, kind, task.attrs.get("label", ""), table_, say, task.stopped))


def _inspect(repair):
    def work(task):
        _each(task, lambda row, say: volumes.inspect(row, repair, say, task.stopped))
    return work


def _smart(task):
    row = _disk(task.attrs.get("slot", ""))
    if not row["_device"] or row.get("partition"):
        raise ValueError("Choose a whole disk")
    report = saved(disks.change, disks.SMART, "refresh", {".id": row[".id"]})
    for line in report["output"].splitlines():
        task.row({"output": line})


def _copy(task):
    get = lambda key: int(task.attrs.get(key) or 0)
    source, target = _disk(task.attrs.get("src", "")), _disk(task.attrs.get("dst", ""))
    volumes.copy(source, target, (get("src-offset"), get("dst-offset")), get("size"),
                 lambda line: task.row({"status": line}, 0), task.stopped)


def _discover(task):
    for name in volumes.discover(task.attrs.get("address", ""), task.attrs.get("port"), task.attrs.get("host-name", ""), task.stopped):
        task.row({"nqn": name})


def _component(row):
    limit = row.get("raid-max-component-size")
    return "0" if limit in (None, "", "none") else str(volumes.size(limit))


def _component_words(value, attrs):
    attrs["raid-max-component-size"] = "none" if value == "0" else value


def count(name, id, key, type="bigdecimal", **attrs):
    return F(name, type, id, key, opt=1, ro=1, **attrs)


def chosen(type="multinumber"):
    if type == "enm":
        return F("Slot", "enm", "ufe0001", "slot", values=BLOCKS)
    return F("Slot", "multinumber", "Ufe0001", "slot", [F("", "enm", values=BLOCKS)])


OUTPUT = [F("Output", "string", "sfe0010", "output", width=500)]
SHOWN = {"type": "syscap", "value": 21}
NOBODY = {"type": "defenum", "defid": NONE, "defname": "none"}
DISKS = W("Disks", [
    T("Disks", "map", (79, 1), name="Disk", rows=_disk_rows, change=_disk_change, autorefresh=1000, nameval="Slot", refreshfilter=2,
      treeon="Parent ID", run={
          0xFE0016: _disk_action("reset-counters"), 1: _disk_action("eject-drive"), 18: _disk_action("trim"),
          14: _disk_action("scan"), 5: _disk_action("scrub"), 29: _disk_action("scrub-cancel")}, c=[
        ABOUT,
        tab("General"),
        F("Parent ID", "number", "u19", read=lambda row: str(row["parent-id"]), write=lambda value, attrs: None, **{"def": NONE}, nonpublic=1),
        F("Slot", "string", "s16", "slot", max=32, width=60),
        F("Default Slot", "string", "s18", "default-slot", ro=1),
        F("Type", "enm", "u1d", "kind", **{"def": 6}, values=choices(KINDS, {0, 1, 2, 3, 7, 8})),
        F("State", "string", "s65", "state", ro=1, width=150),
        F("Last Seen", "string", "s66", "last-seen", ro=1),
        F("", "deck", selon="Type", panes=[
            {"vals": [0], "c": [
                F("RAID Type", "enm", "u20", "raid-type", values=static(n0="0", n1="1", n4="4", n5="5", n6="6", n4294967295="linear")),
                F("RAID Max Component Size", "bignumber", "q25", read=_component, write=_component_words, values=static("none")),
                F("RAID Chunk Size", "enm", "u28", "raid-chunk-size", on="raid_and_type", values=static(
                    n64="64K", n128="128K", n256="256K", n512="512K", n1024="1M", n2048="2M", n4096="4M")),
                F("RAID Member State", "string", "s64", "raid-member-state", ro=1, width=80),
                F("RAID Device Count", "number", "u21", "raid-device-count")]},
            {"vals": [1], "c": [
                F("NVMe TCP Address", "ipaddr", "u3c", "nvme-tcp-address"), F("NVMe TCP NQN", "string", "s3d", "nvme-tcp-nqn"),
                F("NVMe TCP Host Name", "string", "s3e", "nvme-tcp-host-name"),
                F("NVMe TCP Password", "secret", "s3f"), F("NVMe TCP Secret", "secret", "s40", ro=1),
                F("NVMe TCP Port", "number", "u41", "nvme-tcp-port", max=65535, ro=1)]},
            {"vals": [2], "c": [
                F("iSCSI Address", "ipaddr", "u49", "iscsi-address"), F("iSCSI Port", "number", "u47", "iscsi-port", max=65535),
                F("iSCSI IQN", "string", "s48", "iscsi-iqn")]},
            {"vals": [4], "c": [
                F("SMB Address", "ipaddr", "u5b", "smb-address"), F("SMB Share", "string", "s5c", "smb-share"), F("SMB User", "string", "s5d", "smb-user"),
                F("SMB Password", "secret", "s5e", "smb-password"), F("SMB Encryption", "bool", "b60", "smb-encryption")]},
            {"vals": [3], "c": [F("NFS Address", "ipaddr", "u51", "nfs-address"), F("NFS Share", "string", "s52", "nfs-share")]},
            {"vals": [7], "c": [F("RAM Disk Size", "bignumber", "q6e", "ramdisk-size")]},
            {"vals": [8], "c": [
                F("Crypted Backend", "enm", "u78", "crypted-backend", values={**NOBODY, "values": BLOCKS}),
                F("Encryption Key", "secret", "s79", "encryption-key")]},
            {"vals": [9], "c": [
                F("SSHFS Address", "string", "sa0", "sshfs-address"), F("SSHFS Port", "number", "ua1", "sshfs-port", max=65535),
                F("SSHFS User", "string", "sa2", "sshfs-user"),
                F("SSHFS Password", "secret", "sa3", "sshfs-password"), F("SSHFS Path", "string", "sa4", "sshfs-path"), F("SSHFS Local User", "string", "sa6", ro=1)]},
            {"vals": [10], "c": [
                F("Old File Path", "string", "sbe", "file-path", title="File Path", on="oldfileman", values=dynamic(72)),
                F("File Path", "string", "sbe", "file-path", on="newfileman", values=dynamic(72, 5)),
                F("File Size", "bigbytes", "qbf", "file-size", opt=1, precise=1),
                F("File Offset", "bigbytes", "qc0", "file-offset", precise=1)]},
        ]),
        LINE,
        F("NVMe TCP Export", "bool", "b32", "nvme-tcp-export", on="rose"),
        F("NVMe TCP Server Port", "number", "u33", "nvme-tcp-server-port", max=65535, on="nvme_tcp_export"),
        F("NVMe TCP Server NQN", "string", "s39", "nvme-tcp-server-nqn", on="nvme_tcp_export"),
        F("NVMe TCP Server Allow Host Name", "string", "s36", "nvme-tcp-server-allow-host-name", on="nvme_tcp_export"),
        F("NVMe TCP Server Password", "secret", "s37", on="nvme_tcp_export"),
        F("NVMe TCP Server Secret", "string", "s38", on="nvme_tcp_export", ro=1),
        F("iSCSI Export", "bool", "b46", "iscsi-export", on="rose"),
        F("iSCSI Server Port", "number", "u4b", "iscsi-server-port", max=65535, on="iscsi_sharing"),
        F("iSCSI Server IQN", "string", "s4c", "iscsi-server-iqn", on="iscsi_sharing"),
        F("NFS Sharing", "bool", "b50", on="rose"),
        F("SMB Sharing", "bool", "b5a"),
        F("SMB Server User", "string", "s61", on="smb_sharing", values=dynamic(79, 4)),
        F("SMB Server Password", "secret", "s62", on="smb_sharing"),
        F("SMB Server Encryption", "bool", "b63", on="smb_sharing"),
        LINE,
        F("Self Encryption Password", "opt", "b83", c=[F("", "secret", "s84")]),
        F("RAID Master", "enm", "u23", "raid-master", **{"def": NONE}, on="rose", values={**NOBODY, "values": DISKS_}, width=80),
        F("RAID Role", "enm", "u22", read=lambda row: {"spare": str(NONE)}.get(row.get("raid-role"), row.get("raid-role")),
          write=lambda value, attrs: attrs.update({"raid-role": "spare" if value == str(NONE) else value}), c=[F("", "number")], on="raid_and_master", values=static(n4294967295="spare"), width=80),
        F("RAID Member Failed", "bool", "b26", "raid-member-failed", on="raid_and_master"),
        {**LINE, "on": "rose"},
        F("Parent", "enm", "u19", "parent", **{"def": NONE}, on="part", values={**NOBODY, "defname": "", "values": DISKS_}),
        F("Partition Offset", "bignumber", "q12", "partition-offset", **{"def": 65536}, on="part"),
        F("Partition Size", "bigunit", "q1a", "partition-size", on="part"),
        F("Tmpfs Max Size", "bigunit", "q64", "tmpfs-max-size", on="tmpfs"),
        LINE,
        F("Label", "string", "s1", "label", ro=1, width=100),
        F("UUID", "string", "s9", "uuid", ro=1),
        F("FS", "enm", "u3", read=lambda row: next((str(n) for n, name in SYSTEMS.items() if name == row["fs"]), str(NONE)),
          **{"def": NONE}, ro=1, width=60, values=static(
              n0="fat32", n1="ext4", n2="btrfs", n3="nfs", n4="smb", n5="wipe", n6="tmpfs", n7="exfat", n8="ntfs", n9="wipe quck",
              n10="sshfs", n11="squashfs", n12="iso", n13="discard", n14="discard secure", n15="xfs", n4294967295="-")),
        F("Model", "string", "s2", "model", ro=1, width=120),
        F("Serial", "string", "s8", "serial", ro=1, width=100),
        F("FW. Version", "string", "sf", "fw-version", ro=1),
        F("Interface", "string", "s14", read=lambda row: row["type"] if row["kind"] == "hardware" else "", ro=1, width=80),
        F("Interface Speed", "bigbitrate", "q15", opt=1, ro=1),
        F("Free", "bigbytes", "q5", "free", opt=1, ro=1, width=80),
        F("Use", "number", "u6", "use", opt=1, postfix="%", ro=1, width=80),
        F("Mount Point Template", "opt", "b9c", "mount-point-template", [F("", "string", "s97")]),
        F("Mount Point", "string", "s98", "mount-point", ro=1, width=80),
        F("Mount Filesystem", "bool", "b99", "mount-filesystem", **{"def": 1}),
        F("Mount Read Only", "bool", "b9a", "mount-read-only"),
        F("Mount Compress", "bool", "b9b", "mount-compress"),
        F("Media Sharing", "bool", "b8c"),
        F("Media Interface", "enm", "u8d", values={**NOBODY, "values": dynamic(20, 90)}),
        F("Swap", "bool", "bb4", "swap"),
        F("Size", "bigbytes", "q4", "size", opt=1, ro=1, width=80),
        F("Partition Number", "number", "u13", "partition-number", opt=1, ro=1),
        tab("Statistics"),
        count("IO Ops", "q41a", "io-ops"), count("IO Errors", "q41b", "io-errors"),
        count("Temperature", "u4b0", "temperature", "number", postfix="C"),
        F("Temperatures", "multinumber", "U4b1", "temperatures", [F("", "number", postfix="C")], opt=1, ro=1),
        F("Critical Warning", "set", "u514", read=lambda row: None, ro=1, values=static(
            "Spare Space", "Temperature", "Reliability Degraded", "Read Only", "Volatile Backup Failed")),
        hidden("u514", "number", lambda row: row.get("critical-warning") or 0),
        count("Available Spare", "u515", "available-spare", "number", postfix="%"),
        count("Available Spare Threshold", "u516", "available-spare-threshold", "number", postfix="%"),
        count("Percentage Used", "u517", "percentage-used", "number", postfix="%"),
        count("Host Read Bytes", "q518", "host-read-bytes", "bigbytes"),
        count("Host Write Bytes", "q519", "host-write-bytes", "bigbytes"),
        count("Host Read Commands", "q51a", "host-read-commands", "bignumber"),
        count("Host Write Commands", "q51b", "host-write-commands", "bignumber"),
        F("Controller Burst Time", "interval", "u51c", opt=1, ro=1),
        count("Power Cycles", "u51d", "power-cycles", "number"),
        count("Power On Time", "u51e", "power-on-time", "interval"),
        count("Unsafe Shutdown", "u51f", "unsafe-shutdown", "number"),
        count("Unrecovered Integrity Errors", "u520", "unrecovered-integrity-errors", "number"),
        F("Warning Temperature", "number", "u521", opt=1, postfix="C", ro=1),
        count("Warning Temperature Time", "u522", "warning-temperature-time", "interval"),
        F("Critical Temperature", "number", "u523", opt=1, postfix="C", ro=1),
        count("Critical Temperature Time", "u524", "critical-temperature-time", "interval"),
        LINE,
        count("Read Ops", "q3e8", "read-ops"), count("Read Ops Per Second", "q44c", "read-ops-per-second"),
        count("Read Bytes", "q3ea", "read-bytes", "bigbytes"), count("Read Rate", "q44d", "read-rate", "bigbitrate"),
        count("Read Merges", "q3e9", "read-merges"), count("Read Time", "q3eb", "read-time", postfix="ms"),
        LINE,
        count("Write Ops", "q3ec", "write-ops"), count("Write Ops Per Second", "q44e", "write-ops-per-second"),
        count("Write Bytes", "q3ee", "write-bytes", "bigbytes"), count("Write Rate", "q44f", "write-rate", "bigbitrate"),
        count("Write Merges", "q3ed", "write-merges"), count("Write Time", "q3ef", "write-time", postfix="ms"),
        LINE,
        count("In Flight Ops", "q3f0", "in-flight-ops"), count("Active Time", "q3f1", "active-time", postfix="ms"),
        count("Wait Time", "q3f2", "wait-time", postfix="ms"),
        LINE,
        count("Discard Ops", "q3f3", "discard-ops"), count("Discard Bytes", "q3f5", "discard-bytes"),
        count("Discard Merges", "q3f4", "discard-merges"), count("Discard Time", "q3f6", "discard-time", postfix="ms"),
        LINE,
        count("Flush Ops", "q3f7", "flush-ops"), count("Flush Time", "q3f8", "flush-time", postfix="ms"),
        F("Reset Counters", "doit", cmd=0xFE0016),
        F("Eject Drive", "doit", cmd=1),
        F("Trim", "doit", cmd=18),
        F("Scan", "doit", cmd=14, **{"global": 1}),
        F("RAID Scrub", "doit", cmd=5, on="raid"),
        F("RAID Scrub Cancel", "doit", cmd=29, on="raid"),
        REMARK, ENABLE,
        F("acquired", "flag", "bca", read=lambda row: "false", band=1, hint="A"),
        F("empty", "flag", "be", "empty", band=1, hint="E"),
        F("mounted", "flag", "bc", "mounted", band=1, hint="M"),
        F("formatting", "flag", "bd", read=lambda row: "false", band=1, hint="F"),
        F("swap enabled", "flag", "bb5", "swap-enabled", band=1, hint="S"),
        F("raid member failed", "flag", "b26", "raid-member-failed", hint="f"),
        F("raid member", "flag", "b1f", "raid-member", hint="r"),
        F("encrypted", "flag", "b7a", "encrypted", band=1, hint="c"),
        F("guid partition table", "flag", "b1b", "guid-partition-table", hint="g"),
        F("block device", "flag", "b1c", "block-device", hint="B"),
        F("partition", "flag", "bb", "partition", band=1, hint="p"),
        F("nvme tcp export", "flag", "b32", "nvme-tcp-export", hint="t"),
        F("iscsi export", "flag", "b46", "iscsi-export", band=1, hint="i"),
        F("smb sharing", "flag", "b5a", band=1, hint="s"),
        F("nfs sharing", "flag", "b50", hint="n"),
        F("media sharing", "flag", "b8c", hint="m"),
        F("self encryption enabled", "flag", "b83", hint="O"),
        F("self encrypted and locked", "flag", "b85", band=1, hint="L"),
        F("self encryption supported", "flag", "b82", band=1, hint="o"),
        F("read only", "flag", "b10", "read-only", hint="o"),
        F("BTRFS", "contextmenu", autostart=1, globalbutton=1, link=[], on="rose", open="BTRFS", tab="BTRFS"),
        F("newfileman", "cond", hide=1, c=[{"pred": {"type": "supportmsgid"}}]),
        F("oldfileman", "cond", hide=1, c=[{"pred": other({"type": "supportmsgid"})}]),
        among("part", "Type", 5), among("tmpfs", "Type", 6), among("raid", "Type", 0), among("nvme", "Type", 1),
        F("rose", "cond", hide=1, c=[{"pred": SHOWN}]),
        among("raid_and_type", "RAID Type", 0, 4, 5, 6),
        when("raid_and_master", "RAID Master", other({"type": "number", "value": [NONE]}), hidedynamicly=1),
        *(when(name, on, {"type": "bool", "value": 1}, hidedynamicly=1) for name, on in (
            ("smb_sharing", "SMB Sharing"), ("iscsi_sharing", "iSCSI Export"), ("nvme_tcp_export", "NVMe TCP Export"))),
    ]),
    T("Settings", "item", (79, 5), "disk/settings", c=[
        F("Default Mount Point Template", "string", "sc", "default-mount-point-template"),
        fixed("Auto SMB Share", "bool", "b7", "false", "A new disk is not shared until you choose what to share"),
        fixed("Auto SMB User", "string", "s8", "guest", "A new disk is not shared until you choose what to share", values=dynamic(79, 4)),
        fixed("Auto Media Share", "bool", "b9", "false", "OpenROS has no media server"),
        F("Auto Media Interface", "enm", "ua", values=INTERFACES),
        hidden("ua", "number", lambda row: NONE),
    ]),
    command("Format Drive", "query", (79, 1), _format, rows=13, ordered=1, confirm="This erases the chosen disks. Continue?", request=[
        chosen(),
        F("File System", "enm", "u3", "file-system", values=choices(FORMATS, {2, 15})),
        F("Label", "string", "s1", "label", opt=1, width=50),
        F("MBR Partition Table", "bool", "bf", "mbr-partition-table"),
    ], c=[F("Output", "string", "s2", "output", width=500)]),
    command("Check File System", "query", (79, 1), _inspect(False), start=23, rows=25, cancel=24, ordered=1, pred=SHOWN,
            request=[chosen()], c=OUTPUT),
    command("Repair File System", "query", (79, 1), _inspect(True), start=26, rows=28, cancel=27, ordered=1, pred=SHOWN,
            confirm="A repair can discard damaged files. Continue?", request=[chosen()], c=OUTPUT),
    command("Smart Info", "query", (79, 1), _smart, start=20, rows=22, cancel=21, ordered=1, request=[chosen("enm")], c=OUTPUT),
    command("Copy", "query", (79, 1), _copy, start=10, rows=12, cancel=11, request=[
        F("Src", "enm", "u1", "src", values=DISKS_), F("Dst", "enm", "u2", "dst", values=DISKS_),
        F("Src Offset", "bignumber", "q3", "src-offset", opt=1), F("Dst Offset", "bignumber", "q4", "dst-offset", opt=1),
        F("Size", "bignumber", "q5", "size", opt=1),
    ], c=[F("Status", "string", "s6", "status")]),
    command("NVMe Discover", "query", (79, 1), _discover, start=2, rows=4, cancel=3, request=[
        F("Address", "ipaddr", "u3c", "address"), F("Port", "number", "u41", "port"), F("Host Name", "string", "s3e", "host-name"),
    ], c=[F("NQN", "string", "s3d", "nqn")]),
], group="System", pred=other({"type": "arch", "value": "smips"}))


# ---- menus with values the original names differently ----
def through(menu, adjust=None):
    """Changes that go to a menu after adjust(attrs, row) has put them into its words."""
    def change(verb, attrs, row):
        attrs = adjust(dict(attrs), row) if adjust and verb in ("add", "set") else dict(attrs)
        if not attrs and verb == "set":
            return None
        return execute(menu + "/" + verb, {**({".id": row[".id"]} if row and ".id" in row else {}), **attrs}, encrypted=True)[1]
    return change


def refused(reason):
    """A command of hardware that a PC does not have."""
    def run(request, reply, row):
        raise ValueError(reason)
    return run


def packed(name, id, key, **attrs):
    """Text that travels as raw bytes."""
    def write(value, attrs):
        try:
            attrs[key] = bytes.fromhex(value).decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError(name + " holds text only") from None
    return F(name, "raw", id, read=lambda row: str(row.get(key) or "").encode().hex(), write=None if attrs.get("ro") else write, **attrs)


SERIAL_PORTS = dynamic(52, 1)
X86 = {"type": "board", "re": 0, "value": "x86"}
BOARD = other(X86)


# ---- watchdog ----
def no_host(key):
    """An address or name that may be missing. The client gets and sends 0.0.0.0 for none."""
    def write(value, attrs):
        attrs[key] = "" if value == "0.0.0.0" else value
    return {"read": lambda row: row[key] or "0.0.0.0", "write": write}


WATCHDOG = W("Watchdog", [T("Watchdog", "item", (129, 1), "system/watchdog", c=[
    tab("Watchdog"),
    F("Watchdog Timer", "bool", "b1", "watchdog-timer"),
    tab("Ping Watchdog"),
    F("Watch Address", "union", None, "watch-address", [F("", "ipaddr", "u2", opt=1), F("", "ip6addr", "aa", ifaceid="ub")],
      opt=1, single=1, **no_host("watch-address")),
    F("Ping Start After Boot", "interval", "u4", "ping-start-after-boot", scale=100),
    F("Ping Timeout", "number", "uc", "ping-timeout", max=600, min=10, postfix="s"),
    tab("Supout Settings"),
    F("Automatic Supout", "bool", "b5", "automatic-supout"),
    F("Auto Send Supout", "bool", "b6", "auto-send-supout"),
    F("Send Email To", "string", "s7", "send-email-to", on="auto"),
    F("Send Email From", "string", "s8", "send-email-from", on="auto"),
    F("Send SMTP Server", "union", None, "send-smtp-server", [F("", "ipaddr", "u9", opt=1), F("", "string", "sd", min=1)],
      on="auto", single=1, **no_host("send-smtp-server")),
    when("auto", "Auto Send Supout", {"type": "bool", "value": 1}),
])], group="System")


# ---- health ----
def _reading(*kinds):
    return lambda row: f"{row['value']:g}" if row["type"] in kinds else ""


def _sensors():
    """The one page of a PC: the voltages, temperatures and fans of the kernel's sensors as three lists."""
    found = rows("system/health")
    return [{"caps": 64 if found else 0, "enabled": "enabled" if found else "disabled",
             **{key: ",".join(f"{row['value']:g}" for row in found if row["type"] == kind)
                for key, kind in (("voltages", "V"), ("temperatures", "C"), ("fans", "rpm"))}}]


def volts(name, id, unit="V"):
    return F(name, "fixedpoint", id, on="lm87", opt=1, postfix=unit, ro=1, scale=1000)


def measured(name, id, key, unit):
    return F(name, "multinumber", id, key, [F("", "fixedpoint", opt=1, postfix=unit, ro=1, scale=1000)], on="it87", ro=1)


def fan(name, type, id, **attrs):
    return F(name, type, id, on="fancontrolenabled", **attrs)


HEALTH = W("Health", [
    T("System Health", "map", (24, 29), "system/health", autorefresh=1000, nameval="Name", pred=BOARD, ro=1, name="Health", c=[
        F("Name", "string", "sfe0010", "name", width=150),
        F("Value", "union", single=1, width=60, c=[
            F("", "integer", "u1", read=lambda row: round(row["value"]) if row["type"] == "C" else ""),
            F("", "number", "u2", read=lambda row: round(row["value"]) if row["type"] == "rpm" else ""),
            *(F("", "fixedpoint", id, read=_reading(kind), scale=10) for id, kind in (("u3", "V"), ("u4", "A"), ("u5", "W"))),
            F("", "enm", "u6", values=static("ok", "fail", "not-present", "idle", "no-input")), F("", "string", "s7")]),
        F("Type", "enm", "u14", "type", values=static(n1="C", n2="RPM", n3="V", n4="A", n5="W", n6=" ", n7=" "), width=40),
    ]),
    T("Settings", "item", (24, 14), autorefresh=3000, pred=BOARD, c=[
        F("fancontrolenabled", "bool", "b208", nonpublic=1, ro=1),
        fan("Fan Full Speed Temp", "integer", "u209", max=65, min=0xFFFFFEEF),
        fan("Fan Target Temp", "integer", "u20a", max=65, min=0xFFFFFEEF),
        fan("Fan Min Speed Percent", "number", "u20b", max=100),
        fan("Fan Control Interval", "interval", "u20c", max=30, min=5),
        *(F(name, "number", id, **{"def": NONE}, nonpublic=1) for name, id in (("usefan", "u1f5"), ("usefan2", "u1ff"), ("fanswitch", "u259"))),
        F("Fan Switch", "enm", "u259", on="sfan", values=static("auto", "on", "off")),
        F("Fan On Threshold", "number", "u25a", on="sfan", postfix="C"),
        {**LINE, "on": "sfan"},
        F("Fan Mode", "enm", "ub", on="multifan", values=static("manual", "auto")),
        F("Use Fan", "enm", "u1f5", on="multifan", values=static("auxiliary", "main")),
        F("Use Fan2", "enm", "u1ff", on="multifan2", values=static("auxiliary", "main")),
        {**LINE, "on": "multifan"},
        when("fancontrolenabled", "fancontrolenabled", {"type": "bool", "value": 1}, hidedynamicly=1),
        *(when(name, on, other({"type": "number", "value": [NONE]}), hidedynamicly=1)
          for name, on in (("multifan", "usefan"), ("multifan2", "usefan2"), ("sfan", "fanswitch"))),
    ]),
    T("System Health", "item", (24, 14), autorefresh=3000, pred=X86, rows=_sensors, c=[
        F("caps", "number", "uf", "caps", nonpublic=1),
        volts("Core", "u1"), volts("3.3V", "u2"), volts("5V", "u3"), volts("12V", "u4"),
        {**LINE, "on": "lm87"},
        volts("LM87 Temp.", "u5", "C"), volts("CPU Temp.", "u6", "C"), volts("Board Temp.", "u7", "C"),
        measured("Voltages", "U26", "voltages", "V"), measured("Temperatures", "U27", "temperatures", "C"),
        measured("Fan Speeds", "U28", "fans", "RPM"),
        {"type": "statusbar", "c": [F("", "enm", "b8", "enabled", ro=1, values=static("disabled", "enabled"))]},
        when("lm87", "caps", {"type": "bitmap", "mask": 1, "value": 1}, hidedynamicly=1),
        when("it87", "caps", {"type": "bitmap", "mask": 64, "value": 64}, hidedynamicly=1),
    ]),
], group="System")


# ---- serial ports ----
SPEEDS = (50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 500000,
          576000, 921600, 1000000, 1152000, 1500000, 2000000, 2500000, 3000000, 3500000, 4000000)


def _keep_port(verb, attrs, row):
    if verb == "remove":
        raise ValueError("A port leaves the list when its device is taken out")
    if "name" in attrs:
        raise ValueError("The kernel names the ports")
    return through("port")(verb, attrs, row)


PORTS = W("Ports", [
    T("Ports", "map", (52, 1), "port", autostart=1, nameval="Name", nonaddable=1, refetchonchange=1, removable=1, name="Port",
      rows=lambda: [{**row, "name": resources.serial_name(row["name"])} for row in rows("port")], change=_keep_port, c=[
          F("Name", "string", "s1", "name", min=1, width=100),
          F("Used By", "string", "s2", "used-by", ro=1, width=100),
          F("Channels", "number", "u17", "channels", ro=1, width=50),
          F("Baud Rate", "enm", "u3", "baud-rate", sortbyvalue=1, width=70,
            values=static(n0="auto", **{f"n{speed}": str(speed) for speed in SPEEDS})),
          F("Data Bits", "enm", "u4", "data-bits", values=static("7 bits", "8 bits"), alias={"7": "7 bits", "8": "8 bits"}),
          F("Parity", "enm", "u5", "parity", values=static("none", "odd", "even")),
          F("Stop Bits", "enm", "u6", "stop-bits", values=static("", "1 bit", "2 bits"), alias={"1": "1 bit", "2": "2 bits"}),
          F("Flow Control", "enm", "u7", "flow-control", values=static("xon/xoff", "hardware", "none"), alias={"software": "xon/xoff"},
            width=80),
          BROKEN, F("i386", "cond", hide=1, c=[{"pred": X86}]), F("n386", "cond", hide=1, c=[{"pred": BOARD}]),
      ]),
    T("Remote Access", "map", (83, 1), "port/remote-access", autorefresh=1000, nameval="Port", name="Remote Port",
      change=through("port/remote-access", views.wireguard_side), c=[
          F("Port", "enm", "u1", "port", values=SERIAL_PORTS, alias=resources.SERIAL_NAMES, width=80),
          F("Channel", "number", "ue", "channel", width=50),
          LINE,
          F("Local Address", "opt", "b13", "local-address", [F("", "union", c=[F("", "ipaddr", "u2"), F("", "ip6addr", "a11")], single=1)]),
          F("IP Port", "number", "u5", "ip-port", **{"def": 0}, max=65535, min=1, opt=1),
          F("Protocol", "enm", "u6", "protocol", **{"def": 1}, values=static("raw", "rfc2217"), width=50),
          LINE,
          F("Log File", "string", "sd", "log-file", opt=1),
          LINE,
          F("Remote Address", "ip6addr", "aa", "remote-address", allowipv4=1, opt=1, ro=1, width=100),
          F("Remote Port", "number", "ub", "remote-port", opt=1, ro=1, width=50),
          ENABLE, BROKEN, REMARK,
          F("active", "flag", "b8", "active", band=1, hint="A"),
          F("busy", "flag", "b9", "busy", band=1, hint="B"),
          F("logging active", "flag", "bc", "logging-active", hint="L"),
          ABOUT,
      ]),
], group="System")


# ---- consoles ----
def _console_port(row):
    return row.get("port", "")


def _same_lines(value, attrs):
    raise ValueError("The kernel sets the lines of the screen. Pages of a listing are set in the console with line-count")


def terminal_fields():
    return [
        F("Term", "string", "s3", "term", opt=1, width=65), ENABLE, {"type": "preset"},
    ]


CONSOLE = W("Console", [
    T("Console", "map", (24, 15), "system/console", iconon="VC#", nameval="Port", name="Console", pred=X86, c=[
        F("Port", "enm", "u1", read=_console_port, write=lambda value, attrs: attrs.update(port=value) if value else None, on="port", values=SERIAL_PORTS, alias=resources.SERIAL_NAMES, width=100),
        F("VC#", "number", "u2", "vcno", **{"def": NONE}, on="vc", ro=1, width=45),
        *terminal_fields(),
        hidden("u7", "number", lambda row: 0),
        F("wedged", "flag", "b6", "wedged", band=1, hint="W"),
        F("used", "flag", "b5", "used", band=1, hint="U"),
        F("free", "flag", "b4", "free", band=1, hint="F"),
        when("port", "VC#", {"type": "number", "value": [NONE]}, hide=1),
        when("vc", "VC#", other({"type": "number", "value": [NONE]}), hide=1),
    ]),
    T("Screen", "item", (24, 16), "system/console/screen", name="Screen Settings", pred=X86, c=[
        F("Line Count", "enm", "u1", read=views.screen_lines, write=_same_lines, values=static("50", "40", "25")),
        F("Blank Interval", "enm", "u2", "blank-interval", values=static(n0="never", n1="1 min", n10="10 min", n60="60 min"),
          alias={"0": "never", "1": "1 min", "10": "10 min", "60": "60 min"}),
    ]),
    T("Console", "map", (24, 15), nameval="Port", name="Console", pred=BOARD, owns=lambda row: False, c=[
        F("Port", "enm", "u1", values=SERIAL_PORTS, alias=resources.SERIAL_NAMES, width=100), F("Channel", "number", "u7", width=80),
        F("Term", "string", "s3", opt=1, width=65), ENABLE, {"type": "preset"},
        F("used", "flag", "b5", band=1, hint="U"), F("free", "flag", "b4", band=1, hint="F"),
    ]),
], group="System")


SPECIAL_LOGIN = W("Special Login", [
    T("Special Login", "map", (48, 4), "special-login", nameval="User", name="Special Login", c=[
        F("User", "string", "sd1", "user", values=dynamic(13, 1), width=100),
        F("Port", "enm", "ucc", "port", values=SERIAL_PORTS, alias=resources.SERIAL_NAMES, width=100),
        ENABLE,
    ]),
], group="System")


# ---- LEDs ----
LED_TYPES = static(
    n1="interface status", n2="interface receive", n3="interface transmit", n4="interface activity", n5="wireless signal strength",
    n6="modem signal", n7="flash access", n8="wireless status", n9="interface speed 10G", n10="poe out", n11="ap cap", n12="on", n13="off",
    n14="interface speed 1G", n15="modem access technology", n16="fan fault", n17="poe fault", n18="gps valid", n19="align left",
    n20="align right", n21="align up", n22="align down", n23="interface speed 25G", n24="interface speed 100G", n25="interface speed 2.5G")
LED_COLORS = static(n0="none", n255="blue", n32767="blue-cyan", n65280="green", n65407="green-cyan", n65535="cyan", n8323327="blue-magenta",
                    n8388352="green-yellow", n16711680="red", n16711807="red-magenta", n16711935="magenta", n16744192="orange", n16776960="yellow")


def _led(verb, attrs, row):
    if verb not in ("set", "enable"):
        raise ValueError("Each LED of the router has one entry. Choose the type off to darken it")
    return through("system/leds", views.led)(verb, attrs, row) if verb == "set" else None


def _leds_off(value, attrs):
    if value not in ("never", "immediate"):
        raise ValueError("OpenROS turns the LEDs off at once or never")
    attrs["all-leds-off"] = "true" if value == "immediate" else "false"


LEDS = W("LEDs", [
    T("Triggers", "map", (118, 2), "system/leds", nameval="Type", name="LED Trigger", change=_led, c=[
        F("Type", "enm", "u2", "type", values=LED_TYPES, width=120),
        F("Interface", "multi", "Mc", "interface", [F("", "enm", "u4", values=INTERFACES)], on="iface", width=80),
        F("Modem Signal Threshold", "integer", "u5", **{"def": 0xFFFFFFA5}, max=0xFFFFFFCD, min=0xFFFFFF8F, on="modem"),
        F("LEDs", "multi", "M7", "leds", [F("", "enm", "u3", values=dynamic(118, 1))], width=200),
        F("Color", "number", "ub", radix=16, values=LED_COLORS, width=60),
        ENABLE, {"type": "preset"},
        F("iface", "cond", c=[{"on": "Type", "pred": {"type": "or", "pred": [
            {"type": "number", "value": [1, 2, 3, 4, 14, 9]}, {"type": "number", "value": [5, 8, 15, 6, 23, 24]}]}}]),
        when("modem", "Type", {"type": "number", "value": [6]}),
    ]),
    T("Settings", "item", (118, 3), "system/leds/settings", name="LED Settings", c=[
        F("All LEDs Off", "enm", "u1", read=lambda row: "immediate" if row["all-leds-off"] else "never", write=_leds_off,
          values=static(n0="never", n1="immediate", n60="after 1min", n3600="after 1h")),
    ]),
    T("LEDs", "map", (118, 1), hide=1, nameval="Name", nonpublic=1, name="LED",
      rows=lambda: [{".id": row[".id"], "name": row["leds"]} for row in rows("system/leds")], c=[F("Name", "string", "s1", "name")]),
], group="System")


# ---- UPS ----
def _ups_ports():
    names = {row["port"] for row in rows("system/ups")}
    return [{".id": f"*{zlib.crc32(name.encode()) | 1:X}", "name": name} for name in sorted(names)]


def state(name, type, id, key, **attrs):
    return F(name, type, id, key, opt=1, ro=1, **attrs)


def volt(name, id, key, unit="V"):
    return state(name, "fixedpoint", id, key, postfix=unit, scale=100)


UPS = W("UPS", [
    T("UPS", "map", (54, 1), "system/ups", autorefresh=2000, nameval="Name", prefix="ups", refreshfilter=2, name="UPS", run={1: "beep"},
      rows=lambda: [row for row in rows("system/ups") if not row.get("dynamic")], change=through("system/ups"), c=[
          tab("General"),
          F("Name", "string", "s2", "name", width=100),
          F("Port", "enm", "u1a", "port", values=pair(SERIAL_PORTS, dynamic(54, 2)), alias=resources.SERIAL_NAMES, width=70),
          F("Off Line Time", "interval", "u13", "off-line-time", **{"def": 300}),
          F("Min Run Time", "interval", "u21", "min-run-time", **{"def": 300}, values=static(n4294967295="never")),
          F("Alarm Setting", "enm", "u18", "alarm-setting", values=static("immediate", "delayed", "low battery", "none")),
          tab("Model"),
          state("Model", "string", "s8", "model", width=150), state("Version", "string", "s9", "version"),
          state("Serial Number", "string", "sa", "serial-number"), state("Manufacture Date", "string", "sb", "manufacture-date"),
          state("Nominal Battery Voltage", "number", "u12", "nominal-battery-voltage", postfix="V"),
          tab("Status"),
          state("Transfer Cause", "string", "s14", "transfer-cause"), state("Run Time Left", "interval", "u17", "run-time-left"),
          state("Offline After", "interval", "u20", "offline-after", width=75),
          LINE,
          state("Battery Charge", "number", "uc", "battery-charge", postfix="%"), volt("Battery Voltage", "ud", "battery-voltage"),
          volt("Line Voltage", "ue", "line-voltage"), volt("Ouput Voltage", "uf", "output-voltage"),
          state("Load", "number", "u10", "load", postfix="%", width=50), volt("Temperature", "u15", "temperature", "C"),
          state("Frequency", "number", "u11", "frequency", postfix="Hz"),
          LINE,
          state("On Line", "bool", "b4", "on-line", width=40), state("On Battery", "bool", "b3", "on-battery"),
          LINE,
          state("Replace Battery", "bool", "b1b", "replace-battery"), state("Smart Boost", "bool", "b1c", "smart-boost"),
          state("Smart Trim", "bool", "b1d", "smart-trim"), state("Overload", "bool", "b1e", "overload"),
          state("Low Battery", "bool", "b1f", "low-battery"),
          ENABLE, BROKEN,
          F("Beep", "doit", cmd=1),
      ]),
    table("USB Port", (54, 2), [F("Name", "string", "sfe0010", "name")], hide=1, nameval="Name", nonpublic=1, ro=1, rows=_ups_ports),
], group="System")


# ---- GPS ----
def _receiver(attrs, row):
    if attrs.get("enabled") == "true":
        # The window shows the position, which the menu keeps back until it is asked for.
        attrs["show-coordinates"] = "true"
    return attrs


def _gps_port(value, attrs):
    attrs["port"] = "" if value == "none" else resources.device(value) if value.startswith(("serial", "usb", "acm")) else value


def seen(name, type, id, key=None, **attrs):
    return F(name, type, id, key, ro=1, **attrs)


GPS = W("GPS", [T("GPS", "item", (58, 1), "system/gps", change=through("system/gps", _receiver), c=[
    F("antenna", "number", "u14", **{"def": NONE}, nonpublic=1, ro=1),
    F("Enabled", "bool", "b1", "enabled"),
    F("Port", "union", None, "port", [
        F("", "enm", "u2", values=default(NONE, "none", SERIAL_PORTS)),
        F("", "enm", "u8", values=dynamic(20, 0, pred={"type": "slot", "pred": {"type": "number", "value": [58]}, "slot": "type"}))], single=1, read=lambda row: resources.serial_name(row["port"]) or "none", write=_gps_port),
    F("Channel", "number", "u4", "channel", read=lambda row: row.get("channel") or 0),
    F("Init Channel", "number", "u5", **{"def": 0}, opt=1, optval=NONE),
    hidden("u5", "number", lambda row: NONE),
    F("Init String", "multistring", "S7", c=[F("", "string", min=1)]),
    hidden("S7", "multistring", lambda row: ",", c=[F("", "string")]),
    LINE,
    F("GPS Antenna", "enm", "u14", on="antenna", values=static("internal", "external")),
    fixed("Set System Time", "bool", "b3", "false", "OpenROS sets its clock from NTP servers only"),
    LINE,
    F("Coordinate Format", "enm", "u17", "coordinate-format", values=static(n0="dms", n1="dd", n2="ddmm")),
    LINE,
    {"type": "status", "c": [
        seen("Date And Time", "dateandtime", "ua", "date-and-time"), seen("Latitude", "string", "sc", "latitude"),
        seen("Longitude", "string", "sb", "longitude"), seen("Altitude", "string", "sd", "altitude"),
        LINE,
        seen("Speed", "string", "se", "speed"), seen("Destination Bearing", "string", "s11"),
        seen("True Bearing", "string", "s12", "course"), seen("Magnetic Bearing", "string", "s13"),
        LINE,
        F("Valid", "bool", "bf", read=lambda row: (row.get("mode") or 0) >= 2, ro=1), seen("Satellites", "number", "u10", "satellites"),
        seen("Fix Quality", "number", "u15", opt=1), seen("Horizontal Dilution", "fixedpoint", "u16", "hdop", opt=1, scale=100),
        seen("Data Age", "age", "u1a", values=static("never")),
    ]},
    when("antenna", "antenna", other({"type": "number", "value": [NONE]}), hidedynamicly=1),
])], group="System")


# ---- regulatory ----
REGULATORY = W("Regulatory", [T("Regulatory", "item", (24, 38), rows=views.regulatory, ro=1, c=[F("FCC", "script", "s1", "text")])],
               group="System")


# ---- key managers ----
KEYMAT_ID = F("Dummy ID", "number", "ufe0001", nonpublic=1)
KEYS = F("Keys", "multi", "M10", c=[F("", "tuple", c=[F("", "string", "s11"), F("", "raw", "r12")], sep=":", separate=1)])


def _key_status(request, reply, row):
    if not holds(request, U, STD_ID):
        raise ValueError("Select one key manager")
    number = request.one(U, STD_ID)
    provider = next((row for row in rows("system/keymat-provider") if int(row[".id"][1:], 16) == number), None)
    if provider is None:
        raise ValueError("Select one key manager")
    answer = keymat.status(provider[".id"], sent(request, 1))
    for id, key in (("s5", "source-kme-id"), ("s6", "target-kme-id"), ("s7", "master-sae-id"), ("s8", "slave-sae-id"), ("u9", "key-size"),
                    ("ua", "stored-key-count"), ("ub", "max-key-count"), ("uc", "max-key-per-request"), ("ud", "max-key-size"),
                    ("uf", "max-sae-id-count")):
        if key in answer:
            reply.add(S if id[0] == "s" else U, int(id[1:], 16), answer[key])
    reply.add(U, STD_ID, number)


def _fill_keys(number):
    try:
        execute("system/keymat-provider/refresh", {".id": number}, encrypted=True)
    except (OSError, ValueError):
        # The empty cache shows it. Get Status tells whether the manager answers.
        pass


def _manager(verb, attrs, row):
    """The original trusts its own CAs and fills the key cache by itself."""
    if verb in ("add", "set") and attrs.get("certificate") and not (row or {}).get("ca-certificate"):
        attrs = {**attrs, "ca-certificate": keymat.issuer(attrs["certificate"])}
    result = through("system/keymat-provider")(verb, attrs, row)
    provider = next((item for item in rows("system/keymat-provider") if item[".id"] == (row or result or {}).get(".id")), None)
    if provider and not provider["disabled"] and keymat.complete(provider) and provider["cache-state"] < keymat.room(provider):
        threading.Thread(target=contextvars.copy_context().run, args=(_fill_keys, provider[".id"]), daemon=True).start()
    return result


def reach(name):
    """An entry of the right-click menu that opens a hidden tab for the chosen key manager."""
    return F(name, "contextmenu", autostart=1, group="System", link=[{"dst": "Dummy ID"}], open="Keymat Provider", tab=name)


KEYMAT = W("Keymat Provider", [
    T("Keymat Provider", "map", (85, 16), "system/keymat-provider", nameval="Name", name="Keymat Provider", change=_manager, c=[
        F("Name", "string", "sfe0010", "name", min=1, width=100),
        F("Type", "enm", "u5", "type", values=static(n0="QKD", n1="HKDF")),
        F("Key Size", "number", "u7", "key-size", width=60),
        LINE,
        F("Address", "string", "s6", read=views.manager_address, write=views.manager_place, width=60),
        F("KME ID", "string", "sa", "kme-id", width=60),
        F("Certificate", "enm", "u8", "certificate", values=default(NONE, "none", dynamic(
            19, 1, pred={"type": "slot", "pred": {"type": "number", "value": [1]}, "slot": "type"})), width=60),
        F("Peer SAE ID", "string", "s9", "peer-sae-id", width=40),
        F("Cache Size", "number", "ub", "cache-size", width=40),
        F("Cache State", "number", "u3e9", "cache-state", ro=1, width=40),
        F("Total Keys Received", "number", "u3ea", "total-keys-received", ro=1, width=40),
        LINE,
        F("HKDF Secret", "raw", "rc"),
        F("HKDF Hash", "enm", "ud", "hkdf-hash", values=static(n0="SHA256", n1="SHA512")),
        ENABLE,
        reach("Get Status"), reach("Get Key"), reach("Get Key With IDs"),
    ]),
    T("Get Status", "action", (85, 16), autorefresh=1000, cancelcmd=4, pollcmd=4, startcmd=4, hide=1, nonpublic=1, run={4: _key_status},
      request=[KEYMAT_ID, F("SAE ID", "string", "s1")], c=[
          F("Source KME ID", "string", "s5"), F("Target KME ID", "string", "s6"), F("Master SAE ID", "string", "s7"),
          F("Slave SAE ID", "string", "s8"), F("Key Size", "number", "u9"), F("Stored Key Count", "number", "ua"),
          F("Max Key Count", "number", "ub"), F("Max Key Per Request", "number", "uc"), F("Max Key Size", "number", "ud"),
          F("Min Key Size", "number", "ud"), F("Max SAE ID Count", "number", "uf")]),
    T("Get Key", "doit", (85, 16), cmd=5, hide=1, nonpublic=1, run={5: refused("Keys stay in the router. Refresh fills its cache")}, c=[
        KEYMAT_ID, F("Additional SAE IDs", "multistring", "S3", c=[F("", "string")]), F("Number Of Keys", "number", "u2"), KEYS]),
    T("Get Key With IDs", "doit", (85, 16), cmd=6, hide=1, nonpublic=1,
      run={6: refused("Keys stay in the router. Refresh with the requested key ID fills its cache")}, c=[
          KEYMAT_ID, F("Additional SAE IDs", "multistring", "S4", c=[F("", "string")]), KEYS]),
], group="System")


# ---- hardware of MikroTik boards, which a client hides on a PC ----
NO_BOARD = "This router is not a RouterBOARD"
BAUDS = static("115200", "57600", "38400", "19200", "9600", "4800", "2400", "1200", "off")


def names(title, path, menu=None, name=None):
    """A hidden list that other fields choose from."""
    found = (lambda: rows(menu)) if menu else (lambda: [])
    return T(title, "map", path, None, name=name or title, autostart=1, hide=1, nameval="Name", rows=found,
             c=[F("Name", "string", "sfe0010", "name")])


def held(path, **attrs):
    """The settings of a button on the case."""
    return T(attrs.pop("title"), "item", path, c=[
        F("Enabled", "bool", "b1"), F("Hold Time", "tuple", c=[F("", "number", "u3", max=60), F("", "number", "u4", max=60)], sep="..", **attrs.pop("unit", {})),
        F("On Event", "script", "s2"),
    ], **attrs)


ROUTERBOARD = W("RouterBOARD", [
    T("RouterBOARD", "item", (24, 17), "system/routerboard", autorefresh=3000, pred=BOARD, ro=1, run={1: refused(NO_BOARD)}, c=[
        F("RouterBOARD", "bool", "b10", "routerboard", ro=1), F("Model", "string", "sa", "model", ro=1),
        F("revision", "string", "s21", read=lambda row: row.get("revision", ""), nonpublic=1, ro=1),
        F("Revision", "string", "s21", "revision", on="revision", ro=1), F("Serial Number", "string", "sd", "serial-number", ro=1),
        LINE,
        F("Firmware Type", "string", "s18", "firmware-type", ro=1), F("Minimum Version", "string", "s9", "factory-firmware", cols=10, ro=1),
        F("Current Firmware", "string", "s7", "current-firmware", cols=10, ro=1), F("Upgrade Firmware", "string", "sf", cols=10, ro=1),
        F("Upgrade", "doit", cmd=1, confirm="Write the new firmware now?"),
        ABOUT,
        when("revision", "revision", other({"type": "string", "value": ""}), hidedynamicly=1),
    ]),
    T("Settings", "item", (24, 17), pred=BOARD, run={2: refused(NO_BOARD)}, c=[
        F("hasuart", "bool", "b1a", nonpublic=1), F("hasinitdelay", "bool", "b1b", nonpublic=1),
        F("cpufreq", "number", "u8", **{"def": NONE}, nonpublic=1), F("bootos", "number", "u1c", **{"def": NONE}, nonpublic=1),
        F("Auto Upgrade", "bool", "b22"), F("Baud Rate", "enm", "u1", on="hasuart", values=BAUDS),
        F("Boot Delay", "number", "u2", max=9, min=1, on="hasuart", postfix="s"),
        F("Init Delay", "number", "u19", max=9, on="hasinitdelay", postfix="s"),
        F("Enter Setup On", "enm", "u4", on="hasuart", values=static("any key", "delete key")),
        F("Boot Device", "enm", "u3", values=dynamic(24, 18)),
        F("Preboot Etherboot", "number", "u25", max=30, min=1, values=static("disabled")),
        F("Preboot Server", "ipaddr", "u26", opt=1, values=static("any")),
        F("Etherboot Port", "enm", "u27", on="hasBootPorts", values=static("ether1", "ether2")),
        F("Boot OS", "enm", "u1c", on="hasbootos", values=static("RouterOS", "SwOS")),
        F("CPU Mode", "enm", "u5", on="mipsel", values=static("power save", "regular")),
        F("CPU Frequency", "enm", "u8", on="hascpufreq", values=dynamic(24, 20)),
        F("Preferred Architecture", "enm", "u29", on="prefarch", values=static("ARM32", "ARM64")),
        F("Memory Data Rate", "enm", "u13", on="ppcmem", values=dynamic(24, 19)),
        F("Safe CPU Frequency", "enm", "uc", on="mipsel", values=dynamic(24, 20)),
        F("Boot Protocol", "enm", "ub", values=static("bootp", "dhcp")),
        F("Enable Jumper Reset", "bool", "be", on="hasuart"), F("Force Backup Booter", "bool", "b12"), F("Silent Boot", "bool", "b14"),
        ABOUT,
        F("Keep Frequency", "doit", cmd=2, on="mipsel"),
        when("hasuart", "hasuart", {"type": "bool", "value": 1}, hidedynamicly=1),
        when("hasinitdelay", "hasinitdelay", {"type": "bool", "value": 1}, hidedynamicly=1),
        when("hasbootos", "bootos", other({"type": "number", "value": [NONE]}), hidedynamicly=1),
        when("hascpufreq", "cpufreq", other({"type": "number", "value": [NONE]}), hidedynamicly=1),
        *(F(name, "cond", hide=1, c=[{"pred": {"type": "or", "pred": [{"type": "board", "re": 0, "value": value} for value in boards]}}])
          for name, boards in (("mipsel", ("RB500", "RB100")), ("ppcmem", ("RB800", "RB1100")),
                               ("hasBootPorts", ("CRS804-4DDQ", "CRS812-8DS-2DQ-2DDQ")), ("prefarch", ("L009UiGS-2HaxD", "L009UiGS")))),
    ]),
    T("PoE Settings", "item", (24, 21), run={1: refused(NO_BOARD)}, c=[
        F("Version", "string", "s3", ro=1), F("Ether1 PoE In Long Cable", "bool", "b1"),
        F("Upgrade", "doit", cmd=1, confirm="Write the new PoE firmware now?"),
    ], pred={"type": "or", "pred": [{"type": "board", "re": 0, "value": name} for name in ("RB2011UiAS", "RB951Ui-2HnD")]}),
    T("USB", "item", (24, 22), pred=BOARD, c=[
        F("Type", "enm", "u1", on="type", values=static("USB Type A", "Mini PCIe", "auto")),
        F("Mode", "enm", "u2", on="RB2011", values=static("automatic", "force host")),
        F("Bootstrap", "enm", "u3", on="RB2011", ro=1, values=static("Host Mode", "Device Mode")),
        F("RB2011", "cond", hide=1, c=[{"pred": {"type": "or", "pred": [
            {"type": "board", "re": 0, "value": "RB2011"}, {"type": "board", "re": 1, "value": "CRS1(09|25).*"}]}}]),
        F("type", "cond", hide=1, c=[{"pred": {"type": "or", "pred": [
            {"type": "board", "re": 0, "value": "RB700"}, {"type": "board", "re": 1, "value": "(RB)?LtAP-.*"}]}}]),
    ]),
    T("USB Power Reset", "doit", (24, 22), cmd=1, pred=other({"type": "arch", "value": "smips"}), run={
        1: refused("The USB ports of a PC have no power switch")}, c=[
        F("Duration", "number", "u1", **{"def": 5}, postfix="s"),
        F("Bus", "enm", "u2", **{"def": 1}, on="bus", values=static("0", "1", "2", "3")),
        F("bus", "cond", hide=1, c=[{"pred": {"type": "board", "re": 0, "value": "RBM33G"}}]),
    ]),
    held((24, 26), title="Mode Button", pred={"type": "syscap", "value": 104}),
    held((24, 30), title="Reset Button", unit={"postfix": "s"}),
    names("CPU Frequency", (24, 20), "system/routerboard/cpu-frequency"),
    names("Mem Data Rate", (24, 19)),
    names("Boot Devices", (24, 18), name="Boot Device"),
    names("SIM Slots", (20, 108), name="SIM Slot"),
    names("SIM Links", (20, 131), name="SIM Link"),
], group="System", pred=BOARD)


SWITCH_FILE = {"type": "slot", "pred": {"type": "number", "value": [1]}, "slot": "family"}


def switch_file(**attrs):
    return [F("Old File Name", "string", "s3", title="File Name", min=1, on="oldfileman", values=dynamic(72, pred=SWITCH_FILE), **attrs),
            F("File Name", "string", "s3", min=1, on="newfileman", values=dynamic(72, 5, pred=SWITCH_FILE), **attrs),
            F("newfileman", "cond", hide=1, c=[{"pred": {"type": "supportmsgid"}}]),
            F("oldfileman", "cond", hide=1, c=[{"pred": other({"type": "supportmsgid"})}])]


NO_SWITCH = "This router has no SwOS"
SWOS = W("SwOS", [
    T("SwOS", "item", (24, 27), run={number: refused(NO_SWITCH) for number in (2, 3, 4)}, c=[
        F("Address Acquisition Mode", "enm", "u6", values=static("DHCP with fallback", "static", "DHCP only")),
        F("Static IP Address", "ipaddr", "u7"), F("Identity", "string", "s8"),
        F("Allow From", "tuple", c=[F("", "ipaddr", "u9"), F("", "number", "ua", max=32, opt=1)], sep="/", separate=1),
        F("Allow From Ports", "set", "ub", columns=8, values=static(*(f"p{number}" for number in range(1, 33)))),
        LINE,
        F("Allow From VLAN", "number", "uc", max=4094, opt=1),
        F("Reset Config", "doit", cmd=2, confirm="This erases the settings of SwOS. Continue?"),
        F("Save Config", "doit", c=switch_file(**{"def": "backup.swb"}), cmd=3, **{"global": 1}),
        F("Load Config", "doit", c=switch_file(), cmd=4, **{"global": 1}),
        {"type": "buttonsep"},
    ]),
    T("Upgrade", "action", (24, 27), autorefresh=1000, startcmd=1, pollcmd=POLL, cancelcmd=CANCEL, run={1: refused(NO_SWITCH)}, c=[
        F("Version", "string", "s1", cols=10, ro=1), {"type": "statusbar", "c": [F("", "string", "s2")]}]),
], group="System", pred={"type": "syscap", "value": 54})


# ---- PTP ----
PTP_AUTO = {"priority1": "128", "priority2": "128", "delay-mode": "e2e", "transport": "ipv4", "domain": "0", "profile": "default"}


def _clock(attrs, row):
    """The original lets the profile choose where a field says auto. The values are those of the default profile."""
    return {key: PTP_AUTO[key] if key in PTP_AUTO and value in ("auto", "") else value for key, value in attrs.items()}


def number(name, id, key, **attrs):
    return F(name, "enm", id, key, [F("", "number")], **attrs)


def pace(name, flag, id, key):
    return F(name, "opt", flag, key, [F("", "integer", id, **{"def": 0}, max=1, min=0xFFFFFFFA)])


PTP = W("PTP", [
    T("PTP", "map", (137, 1), "system/ptp", autorefresh=1000, nameval="Name", prefix="ptp", refreshfilter=2, name="PTP",
      change=through("system/ptp", _clock), c=[
          tab("General"),
          F("Name", "string", "sfe0010", "name", width=100),
          F("Profile", "enm", "u6", "profile", values=static("", "default", "802.1as", "g8275.1", "aes67", "smpte-2059"), width=60),
          number("Priority1", "u2", "priority1", values=static("auto"), width=60),
          number("Priority2", "u3", "priority2", values=static(n4294967295="auto")),
          F("Delay Mode", "enm", "u4", "delay-mode", values=static("auto", "e2e", "p2p"), width=60),
          F("Transport", "enm", "u5", "transport", values=static(n0="auto", n1="ipv4", n3="l2-non-forwardable", n4="l2-forwardable"),
            alias={"l2": "l2-forwardable"}, width=60),
          number("Domain", "u7", "domain", values=static(n4294967295="auto")),
          tab("Status"),
          F("Clock ID", "string", "s3e9", "clock-id", ro=1, width=60),
          F("Priority1", "number", "u3ea", read=lambda row: row["priority1"], opt=1, ro=1),
          F("Priority2", "number", "u3eb", read=lambda row: row["priority2"], opt=1, ro=1),
          F("GM", "bool", "b406", "gm", ro=1, width=45), state("GM Clock ID", "string", "s407", "gm-clock-id", width=60),
          state("GM Priority1", "number", "u408", "gm-priority1"), state("GM Priority2", "number", "u409", "gm-priority2"),
          state("Master Clock ID", "string", "s424", "master-clock-id"), state("Slave Port", "enm", "u425", "slave-port", values=INTERFACES),
          F("Freq. Drift", "integer", "u426", postfix=" ppb", ro=1, width=80),
          state("Offset", "integer", "u427", "offset", **{"def": 0x80000000}, postfix=" ns", width=80),
          state("Slave Port Delay", "integer", "u428", "slave-port-delay", postfix=" ns"),
          REMARK, BROKEN, ENABLE, ABOUT,
      ]),
    T("Port", "map", (137, 2), "system/ptp/port", nameval="Interface", name="PTP Port", c=[
        F("PTP", "enm", "u1", "ptp", values=dynamic(137, 1), width=100),
        F("Interface", "enm", "u2", "interface", values=pair(dynamic(20, 0, pred={
            "type": "slot", "pred": {"type": "number", "value": [1]}, "slot": "type"}), dynamic(20, 90)), width=100),
        pace("Anno interval", "b8", "u9", "anno-interval"), pace("Sync interval", "ba", "ub", "sync-interval"),
        pace("Delay interval", "bc", "ud", "delay-interval"), pace("PDelay interval", "be", "uf", "pdelay-interval"),
        REMARK, BROKEN, ABOUT,
    ]),
    T("Status", "map", (137, 3), "system/ptp/status", autorefresh=1000, nameval="Interface", ro=1, name="PTP Status", c=[
        F("Interface", "enm", "u3e8", "interface", values=INTERFACES, width=100), F("State", "string", "s3e9", "state", width=80),
        F("Delay", "integer", "u3ea", "delay", postfix=" ns", width=60), F("Port Nr.", "number", "u3eb", "port-nr", width=80),
        F("Neighor Freq. Drift", "integer", "u3ed", postfix=" ppb", width=80), F("AS Capable", "bool", "b3ec", "as-capable", width=50),
    ]),
], group="System", pred={"type": "syscap", "value": 57})


# ---- links between routers ----
LINKED = {"type": "syscap", "value": 18}
OFF_FLAG = F("Disabled", "flag", "bfe000a", "disabled", hint="X")
BUNDLE = F("Sys Bundle ID", "number", "uff001e", "sys-bundle-id", ro=1)


def _pair(request, reply, row):
    if sent(request, 0x2401) or sent(request, 0x2402):
        raise ValueError("Routers are paired by their certificates. Leave the user name and the password empty")
    cli("system", "cmr-client", "pair")


def _controller(value, attrs):
    """The menu wants the connection that leads to an address."""
    link = next((link for link in rows("system/figman/connect") if link.get("connect-to") == value), None)
    if value and link is None:
        raise ValueError("Add a Figman connection to this address first")
    attrs["connection"] = link["name"] if link else ""


def node(name, id, key=None, **attrs):
    return F(name, "raw", id, key, width=100, **attrs)


CMR_CLIENT = W("CMR Client", [
    T("CMR Client", "item", (153, 7), "system/cmr-client", autorefresh=3000, run={1: _pair, 2: "forget"}, c=[
        ENABLE,
        F("Status", "string", "s2243", "status", ro=1),
        F("Paired Controller", "addr", "m2240", read=lambda row: str(row.get("saved-addresses") or "").split(",")[0], allow="46", req=1, ro=1),
        F("Pairing Requirement", "enm", "u2212", **{"def": 1}, values=static("none", "password")),
        F("Controller Addresses", "multi", "M2213", read=lambda row: row.get("controller-addresses"), write=_controller, c=[F("", "addr", allow="46D", req=1)]),
        F("NFC Pairing", "opt", on="NFC", c=[F("", "bool", "b2214")]),
        F("Peer ID", "opt", c=[F("", "raw", "r2210", "peer-id", ro=1)]), F("Local ID", "opt", c=[F("", "raw", "r2211", "local-id", ro=1)], hide=1),
        F("Controller Identity", "string", "s2223", "controller-identity", ro=1),
        F("Saved Addresses", "multi", "M2221", "saved-addresses", [F("", "addr", allow="46", req=1)], ro=1),
        F("Pair", "doit", c=[F("Username", "string", "s2401", opt=1), F("Password", "secret", "s2402", opt=1)], cmd=1, **{"global": 1}),
        F("Forget", "doit", cmd=2),
        F("Push Button", "contextmenu", group="System", link=[], open="CMR Client", tab="Push Button"),
        F("NFC", "cond", hide=1, c=[{"pred": {"type": "syscap", "value": 114}}]),
    ]),
    T("Push Button", "action", (153, 7), autorefresh=1000, startcmd=6144, pollcmd=6146, cancelcmd=6145, hide=1, nonpublic=1,
      run={6144: refused("Routers are paired by their certificates. Use Pair")},
      request=[F("Interface", "multinumber", "U27a1", c=[F("Interface", "enm", values=pair(INTERFACES, dynamic(20, 90)))], opt=1)], c=[
          F("State", "string", "s2700"), F("Error", "string", "s2701", opt=1),
          F("Peer", "multiraw", "R27a0", c=[F("", "macaddr")], opt=1), F("Peer ID", "raw", "r2702", opt=1)]),
], group="System", pred=LINKED)


def _new_id(request, reply, row):
    """The identity of this router. It is made once and kept."""
    current = rows("system/figman/generate-id")[0].get("id")
    if not current:
        cli("system", "figman", "generate-id", "generate-id")
        current = rows("system/figman/generate-id")[0]["id"]
    reply.add(R, 0x1108, bytes.fromhex(current.replace(":", "")))


def _traffic(request, reply, row):
    skipped = {item["peer"] for item in rows("system/figman/local") if item["tag"] == sent(request, 0x1601)} if sent(request, 0x1601) else set()
    peers = [peer for peer in rows("system/figman/peer") if peer["name"] not in skipped]
    up, down = (sum(int(peer.get(key) or 0) for peer in peers) for key in ("tx-bytes", "rx-bytes"))
    reply.add(U, 0x1605, sum(1 for peer in peers if int(peer.get("connection-count") or 0)))
    for id, value in ((0x1602, up), (0x1603, down), (0x1604, up + down)):
        reply.add(U, id, value & 0xFFFFFFFF)


def _allowed(value, attrs):
    if value != "accept":
        raise ValueError("What no entry accepts is rejected. Disable the entry")
    attrs["action"] = "read"


PEERS_ = default(NONE, "none", dynamic(153, 3))
STORES = default(NONE, "none", dynamic(153, 1))


def outcome(name, letter, type, id, key=None):
    return F(letter + name, type, id, key, opt=1, ro=1)


FIGMAN = W("Figman", [
    T("Connect", "map", (153, 2), "system/figman/connect", c=[
        F("Name", "string", "sfe0010", "name", width=100), OFF_FLAG, AUTOMATIC,
        F("Connect To", "addr", "m1102", "connect-to", allow="46v", opt=1, req=1, width=100),
        F("Listen", "addr", "m1101", "listen", allow="46v/", opt=1, req=1, width=100),
        node("Peer ID", "r1107", "peer-id", opt=1), node("Local ID", "r1108", "local-id", opt=1),
        F("Request", "multistring", "S1103", c=[F("", "string")], opt=1), F("State", "string", "s1121", "state", opt=1, ro=1),
        node("Redundant ID", "r1122", "redundant-id", opt=1, ro=1),
        F("Generate ID", "contextmenu", autostart=1, group="Controller", link=[], open="Figman", tab="Generate ID"),
    ]),
    T("Generate ID", "item", (153, 2), getcmd=1, hide=1, ro=1, run={1: _new_id}, c=[F("Id", "raw", "r1108")]),
    T("Peer", "map", (153, 3), "system/figman/peer", nameval="Name", name="Peer", c=[
        OFF_FLAG, F("Transient", "flag", "b1204", read=lambda row: row.get("transient"), write=lambda value, attrs: None, hint="T"),
        F("Name", "string", "sfe0010", "name", width=100), F("Transient", "bool", "b1204", "transient", opt=1),
        node("Our Cookie", "r1202", ro=1), node("His Cookie", "r1203", ro=1),
        F("Address", "addr", "m1205", "address", allow="46", req=1, ro=1, width=100),
        F("Connection Count", "number", "u1206", "connection-count", ro=1, width=100),
        F("Rx Bytes", "number", "u1207", "rx-bytes", ro=1, width=100), F("Tx Bytes", "number", "u1208", "tx-bytes", ro=1, width=100),
        F("Stats", "contextmenu", group="Controller", link=[], open="Figman", tab="Stats"),
    ]),
    T("Stats", "action", (153, 3), autorefresh=1000, startcmd=1, pollcmd=1, cancelcmd=1, hide=1, nonpublic=1, run={1: _traffic},
      request=[F("Exclude Local Tag", "string", "s1601", opt=1)], c=[
          F("Connected Peers", "number", "u1605"), F("Tx", "bytes", "u1602"), F("Rx", "bytes", "u1603"), F("Total", "bytes", "u1604")]),
    T("Store", "map", (153, 1), "system/figman/store", nameval="Name", name="Store", c=[
        OFF_FLAG, AUTOMATIC, F("Name", "string", "sfe0010", "name", width=100), packed("Blob", "r1001", "blob", opt=1)]),
    T("Local", "map", (153, 4), "system/figman/local", c=[
        OFF_FLAG, AUTOMATIC, F("Peer", "enm", "u1301", "peer", values=PEERS_, width=100), F("Tag", "string", "s1300", "tag", width=100),
        F("Store", "enm", "u1303", "store", values=STORES, opt=1, width=100),
        packed("Blob", "r1304", "blob", opt=1, ro=1), packed("Params", "r1305", "params", opt=1),
        packed("Peer Blob", "r1306", "peer-blob", ro=1), packed("Peer Params", "r1307", "peer-params", ro=1),
        outcome("Code", "L", "number", "u130c"), outcome("Description", "L", "string", "s130d", "ldescription"),
        outcome("Code", "R", "number", "u130a"), outcome("Description", "R", "string", "s130b", "rdescription"),
        BUNDLE, F("Local Bundle ID", "number", "u1308", "local-bundle-id", ro=1),
    ]),
    T("Remote", "map", (153, 5), "system/figman/remote", c=[
        OFF_FLAG, AUTOMATIC, F("Inactive", "flag", "bfe0008", hint="I"), F("Failed", "flag", "b1420", hint="F"),
        F("Tag", "string", "s1400", "tag", width=100), F("Peer", "enm", "u1401", "peer", values=PEERS_, width=100),
        F("Store", "enm", "u1402", "store", values=STORES, opt=1, width=100),
        packed("Blob", "r1403", "blob", opt=1, ro=1), packed("Params", "r1404", "expected-params", opt=1),
        packed("Peer Blob", "r1411", "peer-blob", opt=1, ro=1), packed("Peer Params", "r1412", "peer-params", opt=1, ro=1),
        outcome("Code", "L", "number", "u1413"), outcome("Description", "L", "string", "s1414", "ldescription"),
        outcome("Code", "R", "number", "u1415"), outcome("Description", "R", "string", "s1416", "rdescription"), BUNDLE,
    ]),
    T("Accept", "map", (153, 6), "system/figman/accept", c=[
        OFF_FLAG, AUTOMATIC, F("Tag", "string", "s1501", "tag", opt=1, width=100),
        F("Peer ID", "raw", "r1502", "peer-id"), F("Local ID", "raw", "r1503", "local-id"),
        F("Action", "enm", "u1511", read=lambda row: "accept", write=_allowed, values=static("Reject", "Accept"), width=100),
        F("Store", "enm", "u1303", "store", values=STORES, opt=1, width=100), F("Blob", "raw", "r1304", opt=1),
        packed("Params", "r1305", "params", opt=1), F("Sys Bundle ID", "number", "uff001e", ro=1),
    ]),
], group="System", pred=LINKED)


WINDOWS = [
    W("Identity", [T("Identity", "item", (24, 1), "system/identity", autostart=1, c=[
        F("Identity", "string", "sc", "name"),
        F("Version", "string", "sd", read=lambda row: Path("/etc/openros/version").read_text().strip(), nonpublic=1, ro=1),
    ])], group="System"),
    W("Reboot", [T("Reboot", "doit", (24,), run={5: _power("reboot")}, cmd=5, confirm="Reboot the router now?")],
      group="System"),
    W("Shutdown", [T("Shutdown", "doit", (24,), run={6: _power("shutdown")}, cmd=6, confirm="Shut the router down now?")],
      group="System"),
    CLOCK,
    RESOURCES,
    USERS,
    SCRIPTS,
    SCHEDULER,
    LOGGING,
    NTP_CLIENT,
    NTP_SERVER,
    DISKS,
    WATCHDOG,
    HEALTH,
    PORTS,
    CONSOLE,
    SPECIAL_LOGIN,
    LEDS,
    UPS,
    GPS,
    REGULATORY,
    KEYMAT,
    ROUTERBOARD,
    SWOS,
    PTP,
    CMR_CLIENT,
    FIGMAN,
]
