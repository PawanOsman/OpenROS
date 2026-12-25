# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The login prompts that init starts on the serial console and on the screen, and which of them are switched off."""
import os
from pathlib import Path
import re
import signal
import time

CONSOLE = "system/console"
SCHEMA = ("set enable disable", "!name !type !port !vcno term ?disabled !used !free !wedged !enabled")
STORED = ("add set remove enable disable", "*+port term ?disabled")
HINT = ("The prompts on the serial console and on the screen. A disabled one ends its session and asks for no login. "
        "Keep another way in before the last one is disabled.")
RUN = Path("/run")
ACTIVE = Path("/sys/class/tty/console/active")
# Init serves these screens. All but the first wait for somebody before they start a console.
SCREENS = range(1, 9)
TERM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,31}")


def check(rows):
    for row in rows:
        if not re.fullmatch(r"tty[A-Za-z]{0,8}[0-9]{1,3}|hvc[0-9]{1,2}", row["port"]):
            raise ValueError("Unknown console")
        if row.get("term") and not TERM.fullmatch(row["term"]):
            raise ValueError("Give a terminal type such as vt102 or linux")


def device(argument):
    """The terminal behind the name init uses. /dev/console is the last console of the kernel's command line."""
    name = argument.removeprefix("/dev/")
    if name == "console":
        name = (ACTIVE.read_text().split() or [""])[-1]
    return name


def _state(name):
    return RUN / ("openros-console-" + name)


def _switch(name, off):
    """Tell init, which starts no console on a screen that is switched off."""
    flag = RUN / ("openros-console-off-" + name)
    if off:
        flag.touch()
    else:
        flag.unlink(missing_ok=True)


def boot(stored):
    for row in stored:
        _switch(row["port"], row["disabled"])


def _session(name):
    """The process that owns a prompt, and whether somebody is logged in."""
    try:
        pid, used = _state(name).read_text().split()
        command = Path("/proc", pid, "cmdline").read_bytes()
        return (int(pid), used == "1") if b"openros-console" in command else (None, False)
    except (OSError, ValueError):
        return None, False


def _term(pid):
    """The terminal type a prompt was started with."""
    try:
        entries = Path("/proc", str(pid), "environ").read_bytes().split(b"\0")
    except OSError:
        return ""
    return next((entry[5:].decode("ascii", "replace") for entry in entries if entry.startswith(b"TERM=")), "")


def rows(stored):
    saved = {row["port"]: row for row in stored}
    found = [device("console"), *(f"tty{number}" for number in SCREENS if Path(f"/dev/tty{number}").exists())]
    result = []
    for name in dict.fromkeys(name for name in found if name and name != "tty0"):
        number = re.fullmatch(r"tty([0-9]+)", name)
        settings = saved.get(name, {})
        pid, used = _session(name)
        off = settings.get("disabled", False)
        result.append({".id": f"*{int(number[1]) + 1 if number else 1:X}", "name": name, "type": "screen" if number else "serial",
                       "port": "" if number else name, "vcno": int(number[1]) if number else "", "term": settings.get("term") or _term(pid),
                       "disabled": off, "used": used, "free": not used and not off, "wedged": pid is None and not off,
                       "enabled": not off})
    return result


def change(database, verb, attrs):
    row = next((row for row in rows(database.load()[CONSOLE]) if row[".id"] == attrs.get(".id")), None)
    if row is None:
        raise ValueError("No such console")
    values = {key: value for key, value in attrs.items() if key != ".id"}
    if verb in ("enable", "disable"):
        values = {"disabled": verb == "disable"}
    old = next((item for item in database.load()[CONSOLE] if item["port"] == row["name"]), None)
    database.change(CONSOLE, "set" if old else "add", {".id": old[".id"], **values} if old else {"port": row["name"], **values})
    pid, used = _session(row["name"])
    if "disabled" in values:
        _switch(row["name"], values["disabled"] in (True, "true", "yes"))
    if pid and (values.get("disabled") or "term" in values and not used):
        # init starts the prompt again, and it reads its settings then.
        os.kill(pid, signal.SIGHUP)
    return next(item for item in rows(database.load()[CONSOLE]) if item["name"] == row["name"])


def _saved(name):
    from openros_presentation import DB
    try:
        return next((row for row in DB.load()[CONSOLE] if row["port"] == name), {})
    except (OSError, ValueError):
        return {}


def prepare(argument):
    """Called by a console before its first word. Returns once the console may ask for a login."""
    name = device(argument)
    while name == "tty0" and Path("/dev/tty1").exists():
        # Without a serial console both prompts of init would share the first screen.
        time.sleep(3600)
    while _saved(name).get("disabled"):
        time.sleep(2)
    if _saved(name).get("term"):
        os.environ["TERM"] = _saved(name)["term"]
    entered(argument, False)


def entered(argument, used=True):
    _state(device(argument)).write_text(f"{os.getpid()} {int(used)}")
