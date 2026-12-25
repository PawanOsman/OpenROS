# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The tasks of a terminal: scripts that go on in the background, with what they print kept to look at later.

Every task is a process in one of the script slots of openros_script_jobs, so the job menus show and stop it like any
other script. It keeps the last lines in a file in memory for the screen of a terminal, and saves all of them to a file
of the /file menu when it was told to. A task ends with its terminal. Nothing here outlives a reboot.
"""
from collections import deque
from contextlib import contextmanager, suppress
from contextvars import ContextVar
import fcntl
import json
import os
from pathlib import Path
import re
import resource
import signal
import sys
import threading
import time

ROOT = Path("/run/openros-tasks")
# How many tasks a router lists, running or not. The slots limit how many run.
KEPT = 32
LINES, USUAL_LINES = (64, 4096), 1000
SIZES, USUAL_SIZE = (16 << 10, 2 << 20), 1 << 20
INTERVALS = (10, 3600)
# What one task may keep for the screen, the memory of its process, and what has to be free to start one.
SCREEN, MEMORY, FREE = 1 << 20, 384 << 20, 64 << 20
# A command that takes no notice of a stop is ended with its process after this many seconds.
GRACE = 5
TERMINAL = ContextVar("openros_terminal", default=None)
_console = None


# ---- terminals ----
class Place:
    """A terminal: its key, the process it lives in, and the task whose screen a command of it asked for. window: tells the
    terminals of one process apart. number: what the list shows as its process."""

    def __init__(self, process, window="", say=print, screens=True, number=None):
        from openros_system_accounts import _process
        self.process, self.started = str(process), _process(process)[2]
        self.key = f"{self.process}-{self.started}" + (f"-{window}" if window else "")
        self.number, self.say, self.screens, self.wanted = number or int(self.process), say, screens, None

    def open(self):
        """Let its tasks see that it is there."""
        _write(ROOT / f"{self.key}.terminal", {"process": self.process, "started": self.started})


def here():
    """The terminal a command was given at. None for a program, such as one that uses the API."""
    global _console
    if TERMINAL.get():
        return TERMINAL.get()
    try:
        os.close(os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY))
        if _console is None or _console.number != os.getsid(0):
            _console = Place(os.getsid(0), screens=os.environ.get("TERM", "dumb") not in ("dumb", ""))
        return _console
    except (OSError, ValueError, IndexError):
        return None


def _alive(key):
    from openros_system_accounts import _process
    row = _read(ROOT / f"{key}.terminal")
    try:
        return bool(row) and _process(row["process"])[2] == row["started"]
    except (OSError, ValueError, IndexError):
        return False


@contextmanager
def declared():
    """The global variables that the lines of this console declared so far, a set that a line adds to. The lines of a
    console are processes of their own, so the names are kept here."""
    place = here()
    path = place and ROOT / f"{place.key}.globals"
    before = set(path and _read(path) or ())
    names = set(before)
    try:
        yield names
    finally:
        if path and names != before:
            with suppress(PermissionError), _locked():
                _closed()
                place.open()
                _write(path, json.dumps(sorted(names)))


def left():
    """Someone signed off at this console. What the next one types knows no global variable."""
    place = here()
    if place:
        (ROOT / f"{place.key}.globals").unlink(missing_ok=True)


def hang_up(place):
    """The terminal closed. Its running tasks end by themselves."""
    for kind in ("terminal", "notes", "globals"):
        (ROOT / f"{getattr(place, 'key', place)}.{kind}").unlink(missing_ok=True)


def mark(place=None):
    """What a prompt says about the tasks of its terminal: their number in brackets, or nothing."""
    if not ROOT.is_dir():
        return ""
    place = place or here()
    count = sum(row["terminal"] == place.key for row in _records()) if place else 0
    return f"[{count}]" if count else ""


def notes(place=None):
    """What the tasks of a terminal have to say to it since the last prompt."""
    place = place or here() if ROOT.is_dir() else None
    path = place and ROOT / f"{place.key}.notes"
    if not path or not path.exists():
        return []
    with _locked():
        found = path.read_text().splitlines()
        path.unlink()
    return found


# ---- the list ----
def _read(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def _write(path, data):
    text = data if isinstance(data, str) else json.dumps(data)
    temporary = path.with_name(f".{path.name}.{os.getpid()}-{threading.get_ident()}")
    temporary.write_text(text)
    temporary.replace(path)


@contextmanager
def _locked():
    ROOT.mkdir(mode=0o700, exist_ok=True)
    with (ROOT / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _records():
    found = [_read(path) for path in ROOT.glob("[0-9]*.json")]
    return sorted((row for row in found if row), key=lambda row: row["number"])


def _running():
    import openros_script_jobs as execution
    from openros_scripts import RUNTIME
    return {row[".id"] for row in execution.snapshot(RUNTIME)}


def rows():
    """Every task, of all terminals."""
    records, place = _records(), here()
    running = _running() if records else ()
    return [{**row, ".id": f"*{row['number']:X}", "terminated": row["ident"] not in running,
             "current": bool(place) and row["terminal"] == place.key} for row in records]


def _file_name(name):
    from openros_files import _path, sanitized
    name = "/".join(_path(sanitized(name)))
    return name if name.lower().endswith(".txt") else name + ".txt"


def _free():
    try:
        found = re.search(r"(?m)^MemAvailable:\s+(\d+) kB", Path("/proc/meminfo").read_text())
        return int(found[1]) << 10 if found else FREE
    except OSError:
        return FREE


def add(source, name="", interval=0, append=False, stamp=False, lines=USUAL_LINES, size=USUAL_SIZE, show=False):
    """Start a script as a task of this terminal, under the account and policy of who asks. Return its row."""
    import openros_script_jobs as execution
    import openros_scripts as scripts
    place, stack = here(), scripts.CURRENT.get()
    if place is None or not stack:
        raise ValueError("a task belongs to a terminal: add it on the console or in a terminal of WinBox")
    if stack[-1]["policy"] != scripts.DEFAULT_POLICY or not stack[-1]["allow_edits"]:
        raise ValueError("script policy denies tasks")
    if not source.strip():
        raise ValueError("missing value for argument source")
    if len(source.encode()) > scripts.MAX_SOURCE or "\0" in source:
        raise ValueError("a task takes a script of up to 64 KiB")
    if interval and not INTERVALS[0] <= interval <= INTERVALS[1]:
        raise ValueError("save-interval takes 10s to 1h")
    if not SIZES[0] <= size <= SIZES[1]:
        raise ValueError("max-size takes 16384 to 2097152 bytes, which is as large as a file can be here")
    if interval and not name:
        raise ValueError("missing value for argument file-name, which save-interval saves to")
    if show and not place.screens:
        raise ValueError("this terminal cannot show the screen of a task")
    if _free() < FREE:
        raise ValueError("too little memory is free for another task")
    file = _file_name(name) if name else ""
    with _locked():
        records = _vacate(_records())
        if len(records) >= KEPT:
            raise ValueError("too many tasks are listed: remove those that ended")
        if file and any(row["file"] == file for row in records):
            raise ValueError(f"another task has the file {file}")
        used, last = {row["number"] for row in records}, _read(ROOT / "last") or 0
        row = {"number": next(number for number in range(KEPT) if number not in used), "task": last + 1, "terminal": place.key,
               "pid": place.number, "user": stack[-1].get("owner") or "admin", "source": source, "file-name": name, "file": file,
               "save-interval": interval, "append": append, "stamp": stamp, "lines": lines, "size": size}
        place.open()
        (ROOT / f"{row['number']}.out").unlink(missing_ok=True)
        columns = os.environ.get("OPENROS_COLUMNS", "")
        row["ident"] = execution.detach(scripts.RUNTIME, execution.TASKS, __file__, {"task": row, "columns": columns},
                                        {**stack[-1], "script": ""})
        _write(ROOT / f"{row['number']}.json", row)
        _write(ROOT / "last", str(row["task"]))
    if show:
        place.wanted = row["number"]
    else:
        place.say("Running in the background: " + source)
    return {**row, ".id": f"*{row['number']:X}"}


def _closed():
    """Forget the terminals that are gone."""
    for path in ROOT.glob("*.terminal"):
        if not _alive(path.stem):
            hang_up(path.stem)


def _vacate(records):
    """Forget the terminals that are gone, and of a full list the ended tasks they left, the oldest first."""
    _closed()
    if len(records) >= KEPT:
        running = _running()
        left = [row for row in records if row["ident"] not in running and not _alive(row["terminal"])]
        for row in sorted(left, key=lambda row: row["task"])[:len(records) - KEPT + 1]:
            _forget(row)
        records = _records()
    return records


def terminate(row):
    """Stop a task. It stays on the list with what it printed."""
    import openros_script_jobs as execution
    from openros_scripts import RUNTIME
    if row["ident"] not in _running():
        raise ValueError("the task has ended already")
    execution.cancel(RUNTIME, row["ident"])


def remove(row):
    """Take a task off the list, and stop it first when it still runs."""
    until = time.monotonic() + GRACE + 5
    while row["ident"] in _running():
        try:
            terminate(row)
        except ValueError:
            break  # It ended meanwhile.
        if time.monotonic() > until:
            raise ValueError("the task does not end yet, try again later")
        time.sleep(.1)
    with _locked():
        _forget(row)


def _forget(row):
    held = _read(ROOT / f"{row['number']}.json")
    if held and held["ident"] == row["ident"]:
        for kind in ("json", "out"):
            (ROOT / f"{row['number']}.{kind}").unlink(missing_ok=True)


def own(place):
    return [row for row in rows() if place and row["terminal"] == place.key]


def want(number=None):
    """Ask for the screen of a task of this terminal: this one, or the one after the last that was shown."""
    place = here()
    if place is None:
        raise ValueError("only a terminal can show a task")
    if not place.screens:
        raise ValueError("this terminal cannot show the screen of a task")
    found = [row["number"] for row in own(place)]
    if not found:
        raise ValueError("this terminal has no tasks")
    if number is None:
        last = (_read(ROOT / f"{place.key}.terminal") or {}).get("shown", -1)
        number = next((other for other in found if other > last), found[0])
    place.wanted = number


# ---- the task itself ----
def printable(text):
    return "".join(char if char.isprintable() or char == "\t" else "" for char in text)


class Output:
    """What a task prints: the last lines for a screen, and everything for its file."""

    def __init__(self, task):
        self.task, self.lines, self.held, self.fresh = task, deque(), 0, True
        self.lock, self.waiting, self.saving = threading.Lock(), [], bool(task["save-interval"])
        self.saved, self.due = "", 0
        if self.saving:
            self._start()

    def _start(self):
        from openros_files import load
        if self.task["append"]:
            try:
                self.saved = load(self.task["file"]).decode("utf-8", "replace")
            except (OSError, KeyError):
                pass  # There is no such file yet.
        self._stamp()
        self.save(True)

    def put(self, text):
        with self.lock:
            for line in str(text).split("\n"):
                line = printable(line)[:65536]
                self.lines.append(line)
                self.held += len(line) + 1
                if self.saving:
                    self.waiting.append(line + "\r\n")
            while len(self.lines) > self.task["lines"] or self.held > SCREEN:
                self.held -= len(self.lines.popleft()) + 1
            self.fresh = True

    def show(self):
        """Give the screens what is new."""
        with self.lock:
            if not self.fresh:
                return
            self.fresh, text = False, "\n".join(self.lines)
        _write(ROOT / f"{self.task['number']}.out", text)

    def _stamp(self):
        if self.task["stamp"]:
            self.waiting.append(time.strftime("# %Y-%m-%d %H:%M:%S\r\n"))

    def save(self, first=False):
        """Write the file. It is complete after each time, and stays as it is once it has its full size."""
        from openros_files import save
        self.due = time.monotonic() + self.task["save-interval"]
        with self.lock:
            waiting, self.waiting = self.waiting, []
        if not self.saving or not waiting and not first:
            return
        room, full = self.task["size"] - len(self.saved.encode()), False
        for line in waiting:
            room -= len(line.encode())
            if room < 0:
                full = True
                break
            self.saved += line
        try:
            save(self.task["file"], self.saved.encode())
        except (OSError, ValueError) as exc:
            self._stop(str(exc) if isinstance(exc, ValueError) else "the file cannot be written")
            return
        if full:
            self._stop("it has its full size")
        elif not first:
            with self.lock:
                self._stamp()

    def _stop(self, reason):
        self.saving, self.saved, self.waiting = False, "", []
        with _locked(), (ROOT / f"{self.task['terminal']}.notes").open("a") as out:
            out.write(f"No more is saved to {self.task['file']}: {printable(reason)}\n")


def _attend(slot, output, ended):
    """Beside the script: its screen, its file, its terminal, and an end for a command that does not stop."""
    import openros_scripts as scripts
    from openros_network import atomic
    stopping = None
    while not ended.wait(.25):
        output.show()
        if output.saving and time.monotonic() >= output.due:
            output.save()
        if not _alive(output.task["terminal"]):
            output.gone = True
            atomic(slot.stop, slot.ident)
        if slot.cancelled(True):
            stopping = stopping or time.monotonic()
            if time.monotonic() - stopping > GRACE:
                engine = sys.modules.get("openros_engine")
                if engine:
                    # Not in the middle of a change.
                    engine.WRITE_LOCK.acquire(timeout=20)
                _finish(output)
                slot.records.unlink(missing_ok=True)
                slot.stop.unlink(missing_ok=True)
                os.killpg(os.getpgid(0), signal.SIGKILL)


def _finish(output):
    if output.gone:
        with _locked():
            _forget(output.task)
    output.show()
    output.save()
    if output.gone:
        (ROOT / f"{output.task['number']}.out").unlink(missing_ok=True)
        (ROOT / f"{output.task['terminal']}.terminal").unlink(missing_ok=True)


def _work(number, fd):
    import openros_script as language
    import openros_script_jobs as execution
    import openros_scripts as scripts
    data = json.loads(sys.stdin.buffer.read(1 << 20))
    slot, task = execution.inherited(scripts.RUNTIME, number, fd, data["ident"]), data["task"]
    if number not in execution.TASKS or os.getpgid(0) != os.getpid():
        raise ValueError("Invalid task")
    task["ident"] = data["ident"]
    resource.setrlimit(resource.RLIMIT_DATA, (MEMORY, MEMORY))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.nice(5)
    if re.fullmatch(r"[0-9]{1,4}", data["columns"]):
        os.environ["OPENROS_COLUMNS"] = data["columns"]
    scripts.ORIGIN.set(data["origin"])
    source = scripts.Source({"name": data["name"], "source": task["source"], "policy": data["policy"]})
    output, ended = Output(task), threading.Event()
    output.gone = False
    keeper = threading.Thread(target=_attend, args=(slot, output, ended), daemon=True)
    with slot.active():
        keeper.start()
        try:
            scripts._evaluate(slot, source, output.put, True, lasting=True)
        except language.LimitError as exc:
            if not slot.cancelled(True):
                output.put(exc)
        except (ValueError, OSError) as exc:
            output.put(exc)
        except MemoryError:
            output.put("The task needs more memory than it may have")
        finally:
            ended.set()
            keeper.join(30)
            _finish(output)


# ---- the screen ----
class View:
    """What a task printed, on a whole screen. Like the editor it holds no terminal: a caller gives it keys and writes what
    draw() returns, so the console and the terminal of WinBox share it."""

    def __init__(self, place, number, width=80, height=24, tab=4):
        self.place, self.number, self.tab = place, number, tab
        self.top = self.seen = self.shown = self.asked = None
        self.lines, self.message = [], ""
        self.resize(width, height)
        self.choose(number)

    def choose(self, number):
        self.number, self.top, self.seen, self.shown = number, None, None, None
        self.row = next((row for row in rows() if row["number"] == number), None)
        path = ROOT / f"{self.place.key}.terminal"
        _write(path, {**(_read(path) or {}), "shown": number})

    def resize(self, width, height):
        self.width, self.height, self.seen = max(20, width), max(3, height), None

    def load(self):
        """Read what is new. Return whether there was anything."""
        path = ROOT / f"{self.number}.out"
        try:
            now = path.stat().st_mtime_ns
        except OSError:
            now = 0
        if now == self.seen:
            return False
        self.seen, text = now, path.read_text() if now else ""
        self.lines = [part[at:at + self.width] for line in text.split("\n") for part in (line.expandtabs(self.tab),)
                      for at in range(0, max(1, len(part)), self.width)]
        return True

    def move(self, count):
        room = self.height - 1
        last = max(0, len(self.lines) - room)
        top = max(0, min((last if self.top is None else self.top) + count, last))
        # At its end the screen goes on with the task.
        self.top = None if top >= last and count > 0 else top

    def key(self, key):
        """Take one key. Return "back", "quit" or "stop" when the screen is left, else None."""
        self.message = ""
        if self.asked is not None:
            if key in ("\r", "\n"):
                name, self.asked = self.asked, None
                self.dump(name)
            elif key in ("\x03", "\x1b"):
                self.asked = None
            elif key in ("\x7f", "\b"):
                self.asked = self.asked[:-1]
            elif key == "\x15":
                self.asked = ""
            elif len(key) == 1 and key.isprintable() and len(self.asked) < 120:
                self.asked += key
        elif key in ("b", "B"):
            return "back"
        elif key in ("q", "Q"):
            return "quit"
        elif key == "\x03":
            return "back" if self.row is None or self.row["terminated"] else "stop"
        elif key in ("d", "D"):
            if self.row and self.row["file"]:
                self.dump(self.row["file"])
            else:
                self.asked = "background.txt"
        elif key in ("t", "T"):
            found = [row["number"] for row in own(self.place)]
            if found:
                self.choose(next((number for number in found if number > self.number), found[0]))
        elif key in ("\x1b[5~", "\x1b[6~"):
            self.move((self.height - 2) * (-1 if key == "\x1b[5~" else 1))
        elif key in ("\x1b[A", "\x1bOA", "\x1b[B", "\x1bOB"):
            self.move(-1 if key[-1] == "A" else 1)
        elif key == "\x0c":
            self.shown = None
        return None

    def dump(self, name):
        from openros_files import save
        try:
            path, file = ROOT / f"{self.number}.out", _file_name(name)
            save(file, "".join(line + "\r\n" for line in path.read_text().split("\n")).encode() if path.exists() else b"")
            self.message = f"Saved to {file}"
        except (OSError, ValueError) as exc:
            self.message = str(exc) if isinstance(exc, ValueError) else "The file cannot be written"

    def draw(self):
        """The whole screen, or nothing when it is as it was."""
        self.load()
        if self.row and not self.row["terminated"]:
            self.row = next((row for row in rows() if row["number"] == self.number and row["ident"] == self.row["ident"]), None)
        room = self.height - 1
        top = max(0, len(self.lines) - room) if self.top is None else min(self.top, max(0, len(self.lines) - 1))
        running = self.row is not None and not self.row["terminated"]
        legend = self.message or (f"File name: {self.asked}" if self.asked is not None else "  ".join(
            [*["Ended"] * (not running), "B back", "Q close", *["Ctrl-C stop"] * running,
             *["T next"] * (len(own(self.place)) > 1), "PgUp/PgDn scroll", "D save to a file"]))
        screen = "\x1b[?25l\x1b[H\x1b[J" + "".join(line + "\r\n" for line in self.lines[top:top + room]) + (
            f"\x1b[{self.height};1H{legend[:self.width - 1]}\x1b[?25h")
        if screen == self.shown:
            return ""
        self.shown = screen
        return screen

    def close(self, end):
        """What the way the screen was left means for the task. Return what the terminal says about it."""
        try:
            if end == "quit" and self.row:
                remove(self.row)
                return "Removed the task " + self.row["source"]
            if end == "stop" and self.row:
                terminate(self.row)
                return "Stopped the task " + self.row["source"]
        except ValueError as exc:
            return str(exc)
        return ""


def show():
    """Open the screen that the line the console just ran asked for. It takes the place of the line on this terminal."""
    if _console is None or _console.wanted is None:
        return
    import codecs
    import select
    import termios
    import tty
    from openros_editor import ENTER, LEAVE, keys
    from openros_lineedit import Idle, waited
    from openros_presentation import setting
    number, _console.wanted = _console.wanted, None
    fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    saved, said = termios.tcgetattr(fd), ""
    try:
        size = os.get_terminal_size(fd)
        view, pending = View(_console, number, size.columns or 80, size.lines or 24, setting("tab-width")), ""
        decoder, end, touched = codecs.getincrementaldecoder("utf-8")("replace"), None, time.monotonic()
        tty.setraw(fd)
        os.write(fd, ENTER.encode())
        while end is None:
            size = os.get_terminal_size(fd)
            if size.columns and (size.columns, size.lines) != (view.width, view.height):
                view.resize(size.columns, size.lines)
            _all(fd, view.draw().encode("utf-8", "replace"))
            if not select.select([fd], [], [], .3)[0]:
                try:
                    if waited(fd, touched):
                        touched, view.shown = time.monotonic(), None
                        os.write(fd, ENTER.encode())
                except Idle:
                    end = "back"
                continue
            data, touched = os.read(fd, 1024), time.monotonic()
            if not data:
                break
            found, pending = keys(decoder.decode(data), pending)
            for key in found:
                end = end or view.key(key)
        said = view.close(end)
    finally:
        os.write(fd, LEAVE.encode())
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)
        os.close(fd)
    if said:
        print(said)


def _all(fd, data):
    while data:
        data = data[os.write(fd, data):]


if __name__ == "__main__":
    # The module under its own name is what the engine and the scripts import.
    import openros_tasks as own_module
    if len(sys.argv) != 4 or sys.argv[1] != "--background":
        raise SystemExit("Use the task menu")
    try:
        own_module._work(int(sys.argv[2]), int(sys.argv[3]))
    except (ValueError, OSError, KeyError, TypeError):
        raise SystemExit("The task failed") from None
