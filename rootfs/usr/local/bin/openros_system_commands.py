# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The commands of the System menu besides the usual verbs, for the console, scripts, REST and the API."""
import os
from pathlib import Path
import re
import sys
import time
from types import SimpleNamespace

from openros_dialogue import ASKS, TYPED
from openros_engine import EngineError, compact, unsupported
from openros_engine_menus import management
from openros_interfaces_monitor import monitor
from openros_script import Running, nanoseconds
from openros_tools_commands import failed, missing, refuses, table, truth, whole

# What a command takes besides its own arguments when it goes on for a while.
GOING = ("append", "as-value", "do", "duration", "file", "freeze-frame-interval", "interval", "once", "without-paging")
TABLE = ("as-value", "duration", "freeze-frame-interval", "proplist", "without-paging")
USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}")


# ---- helpers ----
def need(values, *names):
    lacking = [name for name in names if not values.get(name)]
    if lacking:
        raise missing(*lacking)


def plain(values, *names):
    """Refuse an argument that would change nothing here."""
    for key in names:
        if key in values:
            raise unsupported(key, values[key])


def job():
    from openros_scripts import CURRENT
    return CURRENT.get()


def powerful():
    """A script restarts, resets or replaces the router only when its policy says so."""
    stack = job()
    if not (stack[-1].get("reboot") if stack else "reboot" in os.environ.get("OPENROS_SCHEDULER_POLICY", "reboot").split(",")):
        raise EngineError("not enough permissions: the policy of the script has no reboot")


def typed():
    """Whether somebody typed the line that runs. A stored script, a schedule and :execute get no questions."""
    stack = job()
    return ((ASKS.get() is not None or TYPED in os.environ or sys.stdout.isatty()) and len(stack) < 2
            and not any(entry["stored"] for entry in stack) and not os.environ.get("OPENROS_SCHEDULER_JOB"))


# What a command says that talks to a person, where there is none.
UNSEEN = "Script Error: action cancelled. Terminal is not prompting."
ALONE = "action cancelled, serial-terminal cannot be scripted in interactive mode"


def terminal(put, text=UNSEEN):
    if put is not print or not sys.stdout.isatty():
        raise EngineError(text)
    return os.open(os.ttyname(1), os.O_RDWR | os.O_NOCTTY)


def agreed(question, work):
    """The answer to a question. Where nobody can answer now, the command does not go on."""
    if ask := ASKS.get():
        ask(question, work)
    elif sys.stdout.isatty():
        # The command came through the standard input, so the answer comes from the terminal itself.
        try:
            with open(os.ttyname(1), encoding="utf-8", errors="replace") as source:
                print(question + " [y/N]: ", end="", flush=True)
                return source.readline().strip().lower() in ("y", "yes")
        except KeyboardInterrupt:
            return False
    raise EngineError("this command asks before it goes on, so it needs a line of its own")


class Sure(Running):
    """A command that says one line on a console. One that stops the router or replaces its settings asks there first."""

    def __init__(self, work, question=""):
        self.work, self.question = work, question

    def rows(self, alive):
        self.work()
        yield from ()

    def show(self, put, alive):
        if self.question and typed():
            if not agreed(self.question, self.work):
                return
            alive()
        text = self.work()
        if text:
            put(text)


class Steps(Running):
    """A command that says how far it is. work(): a generator of {name: value}."""

    def __init__(self, work, values):
        plain(values, "append", "do", "file")
        self.work, self.silent = work, "as-value" in values

    def rows(self, alive):
        for at, row in enumerate(self.work()):
            alive()
            yield {".section": str(at), **row}

    def show(self, put, alive):
        height, row, again = 0, {}, put is print and sys.stdout.isatty()
        for row in self.work():
            alive()
            if self.silent:
                continue
            width = max(map(len, row), default=0) + 2
            text = "\n".join(f"{name.rjust(width)}: {value}" for name, value in row.items())
            put((f"\x1b[{height}A\x1b[J" if again and height else "\n" if height else "") + text)
            height = text.count("\n") + 1
        return row if self.silent else None


# ---- power ----
def power(action):
    def run(values, rows):
        powerful()
        return Sure(lambda: switch(action), {"reboot": "Restart the router now?", "shutdown": "Shut the router down now?"}[action])
    return run


def switch(action):
    management().cli("system", action)
    return "The router restarts" if action == "reboot" else "The router shuts down"


def reset(values, rows):
    """The staged reset of OpenROS with its confirmation. It keeps a backup, the users and their keys."""
    powerful()
    if "keep-users" in values and not truth(values, "keep-users"):
        raise unsupported("keep-users", "no", ": the router has to stay reachable")
    for key in ("caps-mode", "keep-apps", "skip-backup", "force-v6-to-v7-configuration-upgrade"):
        if key in values and truth(values, key):
            raise unsupported(key, "yes")
    if values.get("run-after-reset"):
        raise unsupported("run-after-reset", values["run-after-reset"])
    if "no-defaults" in values:
        # The configuration a reset leaves is an empty one either way.
        truth(values, "no-defaults")
    off = "shutdown" in values and truth(values, "shutdown")

    def work():
        base = "system/reset-configuration/settings"
        plan = management().rows_for(base)[0]
        if not plan.get("required-confirmation"):
            raise failed("a reset is not possible now: " + str(plan.get("status", "unknown state")))
        management().change(base, "set", {"confirmation": plan["required-confirmation"]})
        return switch("shutdown" if off else "reboot")
    return Sure(work, "This removes the configuration and keeps the users. Reset the router?")


# ---- backups ----
def save(values, rows):
    from openros_storage import backup
    if "dont-encrypt" in values and truth(values, "dont-encrypt"):
        raise unsupported("dont-encrypt", "yes", ": without a password only this router can read a backup")
    if values.get("encryption", "aes-sha256") != "aes-sha256":
        raise unsupported("encryption", values["encryption"])
    name = values.get("name") or f"{os.uname().nodename}-{time.strftime('%Y%m%d-%H%M')}"
    path = Path(backup("save", name, values.get("password") or None)["path"])
    return Sure(lambda: "Saved as " + path.name)


def load(values, rows):
    from openros_storage import backup, status
    powerful()
    need(values, "name")
    if "force-v6-to-v7-configuration-upgrade" in values and truth(values, "force-v6-to-v7-configuration-upgrade"):
        raise unsupported("force-v6-to-v7-configuration-upgrade", "yes")
    if not status()["persistent"]:
        raise failed("a restore needs a data disk, without one the restart would undo it")
    name, password = values["name"], values.get("password") or None
    try:
        backup("verify", name, password)
    except FileNotFoundError:
        raise failed("no such backup file") from None

    def work():
        backup("load", name, password)
        return switch("reboot")
    return Sure(work, "Replace the configuration by this backup and restart?")


# ---- backups on another router ----
def clouds():
    import openros_winbox_shell_files as files
    return files


def cloud(work):
    """One of the functions of the backup windows. They say how far they are in task.answer."""
    def run(values, rows):
        task = SimpleNamespace(attrs=work(values, rows), answer={})

        def steps():
            files = clouds()
            again = getattr(files, work.__name__)(task)
            yield {"status": task.answer.get("status", "finished")}
            if again:
                switch("reboot")
        return Steps(steps, values)
    return run


def one(rows):
    if not rows:
        raise missing("number")
    # The windows know a backup by the number of its ID.
    return str(int(rows[0]["_key"][1:], 16))


def send_away(values, rows):
    need(values, "action")
    if values["action"] not in ("create-and-upload", "upload"):
        raise EngineError("input does not match any value of action")
    if values["action"] == "upload":
        need(values, "src-file")
    return {"action": values["action"], "file": values.get("src-file", ""), "name": values.get("name", ""),
            "replace": values.get("replace"), "password": values.get("password")}


def fetch_back(values, rows):
    need(values, "action")
    if values["action"] not in ("download", "download-and-apply"):
        raise EngineError("input does not match any value of action")
    if values["action"] == "download-and-apply":
        powerful()
    if "secret-download-key" in values:
        # The key of a backup is the password it was made with.
        values.setdefault("password", values["secret-download-key"])
    return {"id": one(rows), "action": values["action"], "file": values.get("dst-file", ""), "password": values.get("password")}


def drop_away(values, rows):
    return {"id": one(rows)}


# ---- the installation ----
def check(values, rows):
    from openros_packages import command, rows as packages

    def steps():
        names, damaged = [row["name"] for row in packages() if row["available"]], []
        for at, name in enumerate(names):
            yield {"status": f"checked {100 * at // len(names)}%"}
            if command(["verify", name])["integrity"] != "matched":
                damaged.append(name)
        yield {"status": "damaged: " + ", ".join(damaged) if damaged else "installation is ok"}
    return Steps(steps, values)


def support(values, rows):
    plain(values, "output-width")
    name = (values.get("name") or "supout").removesuffix(".rif") + ".rif"

    def steps():
        yield {"created": "0%"}
        management().change("system/sup-output", "add", {"name": name})
        yield {"created": "100%"}
    return Steps(steps, values)


# ---- terminals ----
def target(values, key="address"):
    """The address with its interface, checked. Nothing of it reaches a shell."""
    import ipaddress
    need(values, key)
    address, _, scope = values[key].partition("%")
    try:
        found = ipaddress.ip_address(address)
    except ValueError:
        raise EngineError(f"invalid value for argument {key}") from None
    if found.is_unspecified or found.is_multicast or scope and (found.version != 6 or not re.fullmatch(r"[\w.-]{1,15}", scope)):
        raise EngineError(f"invalid value for argument {key}")
    return str(found) + ("%" + scope if scope else "")


def through(values):
    """The start of the command line that puts a program into a VRF."""
    name = values.get("vrf", "main")
    if name == "main":
        return []
    if not any(row["name"] == name for row in management().rows_for("ip/vrf")):
        raise EngineError("input does not match any value of vrf")
    return ["ip", "vrf", "exec", name]


class Session(Running):
    """A program that talks to the terminal the command was typed on."""

    def __init__(self, command):
        self.command = command

    def rows(self, alive):
        raise EngineError(UNSEEN)

    def show(self, put, alive):
        import subprocess
        handle = terminal(put)
        try:
            subprocess.run(self.command, stdin=handle, stdout=handle, stderr=handle, check=False,
                           env={"TERM": os.environ.get("TERM", "vt102"), "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/run"})
        except KeyboardInterrupt:
            pass
        finally:
            os.close(handle)


def telnet(values, rows):
    return Session([*through(values), "busybox", "telnet", target(values), whole(values, "port", 1, 65535) or "23"])


KNOWN_HOSTS = "/run/openros-known-hosts"


def ssh_options(values, *more):
    import ipaddress
    user = values.get("user") or "admin"
    if not USER.fullmatch(user):
        raise EngineError("invalid value for argument user")
    # No escape character: it would open a command line on this router.
    options = ("EscapeChar=none", "PermitLocalCommand=no", "ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes",
               "UserKnownHostsFile=" + KNOWN_HOSTS, "ConnectTimeout=20", "PubkeyAuthentication=no", *more)
    source = []
    if values.get("src-address"):
        try:
            source = ["-b", str(ipaddress.ip_address(values["src-address"]))]
        except ValueError:
            raise EngineError("invalid value for argument src-address") from None
    return ["-F", "none", *(part for option in options for part in ("-o", option)), *source, "-l", user,
            "-p", whole(values, "port", 1, 65535) or "22", "--", target(values)]


def ssh(values, rows):
    if values.get("command"):
        # A command and its output, as ssh-exec, with the password asked on the terminal.
        if values.get("output-to-file"):
            raise unsupported("output-to-file", values["output-to-file"], ": use ssh-exec")
        return Session([*through(values), "ssh", *ssh_options(values, "StrictHostKeyChecking=ask"), values["command"]])
    plain(values, "output-to-file")
    return Session([*through(values), "ssh", "-tt", *ssh_options(values, "StrictHostKeyChecking=ask")])


def ssh_exec(values, rows):
    """Run a command on another router. The key of the router is learnt at the first connection, and has to stay the same."""
    import subprocess
    need(values, "address", "command")
    if not values.get("password"):
        raise unsupported("password", "", ": OpenROS signs in to other routers with a password only")
    command = [*through(values), "sshpass", "-d", "{pipe}", "ssh", *ssh_options(
        values, "StrictHostKeyChecking=accept-new", "NumberOfPasswordPrompts=1", "LogLevel=ERROR"), values["command"]]
    # The password goes through a pipe, so that it is in no list of processes.
    reading, writing = os.pipe()
    try:
        command[command.index("{pipe}")] = str(reading)
        os.write(writing, values["password"].encode()[:4096] + b"\n")
        os.close(writing)
        done = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, pass_fds=(reading,),
                              timeout=60, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/run", "LC_ALL": "C"})
    except subprocess.TimeoutExpired:
        raise failed("the other router did not finish in a minute") from None
    finally:
        os.close(reading)
    complaint = done.stderr.decode("utf-8", "replace")
    if done.returncode == 5 or "Permission denied" in complaint:
        raise failed("the other router refuses the user or the password")
    if done.returncode == 6 or "HOST IDENTIFICATION HAS CHANGED" in complaint or "Host key verification failed" in complaint:
        raise failed("the other router has another key than at the first connection")
    if done.returncode == 255:
        raise failed("no connection to the other router")
    output = done.stdout[:65536].decode("utf-8", "replace").replace("\r\n", "\n").rstrip("\n")
    result = {"exit-code": str(done.returncode)}
    if values.get("output-to-file"):
        management().change("file", "add", {"name": values["output-to-file"], "contents": output + "\n"})
    else:
        result["output"] = output
    if "as-value" in values:
        return result
    return Steps(lambda: iter([result]), values)


class Serial(Running):
    """The terminal on a serial port, until Ctrl-A and Q."""

    def __init__(self, name):
        self.name = name

    def rows(self, alive):
        raise EngineError(ALONE)

    def show(self, put, alive):
        import select
        import termios
        import tty
        from openros_hardware import _serial, _busy
        import serial
        handle = terminal(put, ALONE)
        try:
            if self.name in _busy():
                raise failed("the port is in use")
            mode = _serial(Path("/dev", self.name))
            put("Ctrl-A and Q end the session")
            before = termios.tcgetattr(handle)
            with serial.Serial("/dev/" + self.name, baudrate=mode["baud-rate"] or 9600, bytesize=mode["data-bits"], parity=mode["parity"][0].upper(),
                               stopbits=mode["stop-bits"], rtscts=mode["flow-control"] == "hardware", xonxoff=mode["flow-control"] == "software",
                               timeout=0, write_timeout=2, exclusive=True) as port:
                tty.setraw(handle)
                prefix = False
                try:
                    while True:
                        alive()
                        ready = select.select([handle, port], [], [], 0.5)[0]
                        if port in ready:
                            data = port.read(4096)
                            if not data:
                                return
                            os.write(handle, data)
                        if handle in ready:
                            data = os.read(handle, 1024)
                            if not data:
                                return
                            for byte in data:
                                if prefix and byte in b"qQxX":
                                    return
                                # The prefix typed twice sends it once.
                                if byte == 1 and not prefix:
                                    prefix = True
                                else:
                                    prefix = False
                                    port.write(bytes([byte]))
                finally:
                    termios.tcsetattr(handle, termios.TCSADRAIN, before)
                    put("")
        except (OSError, termios.error, serial.SerialException):
            raise failed("the port cannot be opened") from None
        finally:
            os.close(handle)


def serial_terminal(values, rows):
    need(values, "port")
    plain(values, "write")
    if whole(values, "channel", 0, 4294967295) not in (None, "0"):
        raise unsupported("channel", values["channel"])
    from openros_system_resources import serial_name
    name = next((row["name"] for row in management().rows_for("port") if serial_name(row["name"]) == values["port"]), None)
    if name is None:
        raise EngineError("input does not match any value of port")
    return Serial(name)


# ---- time servers ----
class Peers(Running):
    """The servers that the time comes from, asked again every second."""
    columns = ("type", "address", "refid", "stratum", "hpoll", "ppoll", "root-delay", "root-disp", "offset", "delay", "disp", "jitter")
    KEYS = {"refid": "reference-id", "root-disp": "root-dispersion", "disp": "dispersion"}
    SECONDS = ("root-delay", "root-disp", "offset", "delay", "disp", "jitter")

    def __init__(self, values):
        self.names = [name for name in values.get("proplist", "").split(",") if name] or self.columns
        self.silent = "as-value" in values
        self.until = time.monotonic() + nanoseconds(values["duration"]) / 10**9 if "duration" in values else None

    def read(self):
        def value(row, name):
            found = row.get(self.KEYS.get(name, name), "")
            if name in self.SECONDS and found != "":
                return f"{float(found) * 1000:.3f}"
            return str(found)
        return [{name: value(row, name) for name in self.columns if name in self.names}
                for row in management().rows_for("system/ntp/client/peers")]

    def readings(self, alive):
        while alive() and (self.until is None or time.monotonic() < self.until):
            yield self.read()
            after = time.monotonic() + 1
            while alive() and time.monotonic() < after:
                time.sleep(.05)

    def rows(self, alive):
        for at, found in enumerate(self.readings(alive)):
            yield from ({".section": str(at), **row} for row in found)

    def show(self, put, alive):
        height, found, again = 0, [], put is print and sys.stdout.isatty()
        try:
            for found in self.readings(alive):
                if self.silent or not found and not height:
                    continue
                text = table(found, [name for name in self.columns if name in self.names]) if found else ""
                put((f"\x1b[{height}A\x1b[J" if again and height else "") + text)
                height = text.count("\n") + 1
        except KeyboardInterrupt:
            pass
        return found if self.silent else None


# ---- power supplies ----
UPS = {"battery-charge": "battery-charge", "battery-voltage": "battery-voltage", "frequency": "frequency", "line-voltage": "line-voltage",
       "load": "load", "low-battery": "low-battery", "offline-after": "offline-after", "on-battery": "on-battery", "on-line": "on-line",
       "output-voltage": "output-voltage", "overload": "overload", "replace-battery": "replace-battery", "runtime-left": "battery-runtime",
       "smart-boost": "smart-boost", "smart-trim": "smart-trim", "temperature": "temperature", "transfer-cause": "transfer-cause"}


def supply(values, rows):
    result = []
    for item in rows:
        row, found = next((row for row in management().rows_for("system/ups") if row[".id"] == item["_key"]), {}), {}
        for name, key in UPS.items():
            value = row.get(key)
            if value in (None, ""):
                continue
            if name == "runtime-left" and str(value).isdigit():
                value = compact(int(value) * 10**9)
            found[name] = {True: "yes", False: "no"}.get(value, value) if isinstance(value, bool) else str(value)
        result.append(found)
    return result


def beep(values, rows):
    if not rows:
        raise missing("number")
    management().change("system/ups", "beep", {".id": rows[0]["_key"]})


def hold(text, *names):
    """A command that OpenROS has not, for an item or a value that is looked for first."""
    def run(values, rows):
        if names in (("number",), ("numbers",)):
            if not rows:
                raise missing(*names)
        else:
            need(values, *names)
        raise failed(text)
    return run


# ---- key managers ----
def manager(rows):
    from openros_keymat import BASE, DB
    if not rows:
        raise missing("numbers")
    found = next((row for row in DB.read(BASE) if row[".id"] == rows[0]["_key"]), None)
    if found is None:
        raise failed("the key manager still lacks a value")
    return found


def key_status(values, rows):
    from openros_keymat import status
    try:
        found = status(manager(rows)[".id"], values.get("sae-id", ""))
    except ValueError as exc:
        raise failed(str(exc)[:1].lower() + str(exc)[1:]) from None
    return found if "as-value" in values else Steps(lambda: iter([found]), values)


def key_order(values, rows):
    from openros_keymat import keys
    row = manager(rows)
    count = int(whole(values, "number", 1, 128) or 1)
    return keys(row, count, [name for name in values.get("additional-sae-ids", "").split(",") if name])


def key_again(values, rows):
    from openros_keymat import keys
    row = manager(rows)
    need(values, "key-ids")
    return keys(row, 0, [], values["key-ids"].split(","))


def answered(work):
    def run(values, rows):
        try:
            found = work(values, rows)
        except EngineError:
            raise
        except ValueError as exc:
            raise failed(str(exc)[:1].lower() + str(exc)[1:]) from None
        return Steps(lambda: iter(found), values)
    return run


# ---- hardware ----
USB = Path("/sys/bus/usb/devices")


def authorize(values, rows):
    """Let the kernel use a device that waits for it, or stop using one. It lasts until the device is plugged in again."""
    if not rows:
        raise missing("numbers")
    allow = truth(values, "allow") if "allow" in values else True
    for row in rows:
        place = row.get("location") or ""
        file = USB / place / "authorized"
        if not re.fullmatch(r"[0-9a-z][0-9a-z.-]*", place) or not file.is_file():
            raise failed("this device needs no permission")
        file.write_text("1" if allow else "0")


def usb_power(values, rows):
    """Take the power from a port for some seconds."""
    need(values, "bus", "slot")
    bus, slot = whole(values, "bus", 0, 4294967295), whole(values, "slot", 0, 4294967295)
    lasts = nanoseconds(values.get("duration", "5s")) / 10**9
    if not 0 < lasts <= 60:
        raise EngineError("value of duration out of range (1..60s)")
    file = USB / f"{bus}-0:1.0" / f"usb{bus}-port{slot}" / "disable"
    if not file.is_file():
        raise failed("there is no such port, or its power cannot be switched")
    if (USB / f"usb{bus}").resolve().parent.joinpath("driver").resolve().name.startswith("xhci"):
        # Linux 6.12 can wait without an end for the next device on such a port, and every look at the hardware with it.
        raise failed("the power of a port of an xHCI controller cannot be switched")
    file.write_text("1")
    try:
        time.sleep(lasts)
    finally:
        file.write_text("0")


# ---- shell ----
def shell(values, rows):
    from openros_safemode import status
    if status()["active"]:
        # Nothing that happens in a shell could be taken back.
        raise failed("finish Safe Mode first")
    return Session(["/bin/sh", "-l"])


NO_SERVER = "no update server is set up, OpenROS is upgraded with its image"
FREE = "OpenROS is free software and has no license key"
SYSTEM = {
    "reboot": (power("reboot"), (), ()), "shutdown": (power("shutdown"), (), ()),
    "reset-configuration": (reset, (), ("caps-mode", "force-v6-to-v7-configuration-upgrade", "keep-apps", "keep-users", "no-defaults",
                                        "run-after-reset", "shutdown", "skip-backup")),
    "check-installation": (check, (), GOING), "sup-output": (support, ("name",), (*GOING, "name", "output-width")),
    "check-disk": (refuses("the router cannot check the disk it runs from, use /disk check for the others"), (), ()),
    "telnet": (telnet, ("address",), ("address", "port", "vrf")),
    "ssh": (ssh, ("address",), ("address", "command", "output-to-file", "port", "src-address", "user", "vrf")),
    "ssh-exec": (ssh_exec, ("address", "command"), ("address", "as-value", "command", "output-to-file", "password", "port", "src-address",
                                                    "user", "vrf")),
    "serial-terminal": (serial_terminal, ("port",), ("channel", "port", "write")), "shell": (shell, (), ()),
}
COMMANDS = {
    "system": SYSTEM,
    "system/backup": {"save": (save, ("name",), ("dont-encrypt", "encryption", "name", "password")),
                      "load": (load, ("name",), ("force-v6-to-v7-configuration-upgrade", "name", "password"))},
    "system/backup/cloud": {"upload-file": (cloud(send_away), ("action",)), "download-file": (cloud(fetch_back), ("action",)),
                            "remove-file": (cloud(drop_away), ("number",))},
    "system/keymat-provider": {"qkd-get-status": (key_status, ("numbers",)), "qkd-get-key": (answered(key_order), ("numbers",)),
                               "qkd-get-key-with-ids": (answered(key_again), ("numbers", "key-ids"))},
    "system/license": {"import": (refuses(FREE), ("file-name",), ("file-name",)), "output": (refuses(FREE), (), ("as-value",))},
    "system/ntp": {"monitor-peers": (lambda values, rows: Peers(values), (), TABLE)},
    "system/package/local-update": {"download": (hold(NO_SERVER, "numbers"), ("numbers",)), "download-all": (refuses(NO_SERVER), ()),
                                    "refresh": (refuses(NO_SERVER), ())},
    "system/package/local-update/mirror": {"force-check": (refuses(NO_SERVER), ())},
    "system/resource/hardware": {"authorize": (authorize, ("numbers",)), "usb-power-reset": (usb_power, ("bus", "slot"))},
    "system/rtrace": {"start": (refuses("this router keeps no trace of its programs"), ()),
                      "stop": (refuses("this router keeps no trace of its programs"), ())},
    "system/ups": {"beep": (beep, ("number",)), "monitor": monitor(supply),
                   "rtc": (hold("OpenROS does not set the clock of a power supply", "number"), ("number",)),
                   "self-test": (hold("OpenROS starts no tests of a power supply", "number"), ("number",))},
}
