# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The line that a console reads key by key: editing, history, colours, Tab completion and F1 help. The terminals of WinBox
and the web interface share the first part, the rest is the local console.

Off a terminal, or on one that takes no cursor movement, the line is read as plain input.
"""
import codecs
import json
import os
from pathlib import Path
import re
import select
import signal
import sys
import threading
import time

from openros_editor import ENTER, LEAVE, keys as split_keys, quoted

MAX_LINE = 4096
HELP = ("\x1bOP", "\x1b[11~", "\x1b[[A")
SEARCH = ("\x12", "\x1bOR", "\x1b[13~", "\x1b[[C")
SAFE = ("\x18", "\x1bOS", "\x1b[14~", "\x1b[[D")
REDRAW = ("\x0c", "\x1b[15~", "\x1b[[E")
HOT = ("\x1b[18~",)
UP, DOWN = ("\x1b[A", "\x1bOA", "\x10"), ("\x1b[B", "\x1bOB", "\x0e")
HOME, END = ("\x01", "\x1b[H", "\x1b[1~", "\x1bOH"), ("\x05", "\x1b[F", "\x1b[4~", "\x1bOF")
RIGHT, LEFT = ("\x06", "\x1b[C", "\x1bOC"), ("\x02", "\x1b[D", "\x1bOD")
NEXT, LAST = ("\x1bf", "\x1b[1;5C"), ("\x1bb", "\x1b[1;5D")
# A word of letters and digits, from the cursor on and up to it.
WORD, WORD_BEFORE = re.compile(r"[^A-Za-z0-9]*[A-Za-z0-9]*"), re.compile(r"[A-Za-z0-9]*[^A-Za-z0-9]*\Z")
# A name that needs no quotes.
PLAIN = re.compile(r"[^\s;()\[\]{}\"$?\\'`=]+")
# Terminals that show no colours.
GREY = re.compile(r"(vt\d+.*|.*-(m|mono))?")
SERIAL = re.compile(r"/dev/(console|tty[A-Z]|hvc)")
_decoder = codecs.getincrementaldecoder("utf-8")("replace")
_pending = ""
_after_cr = False


# ---- a terminal nobody uses ----
class Idle(EOFError):
    """Nobody used the terminal for as long as the account allows, and its policy ends the session."""


def _limit():
    """What the account of the consoles says about this: (policy, seconds), or None."""
    from openros_accounts import configured
    from openros_system_accounts import acting, idle
    try:
        found = idle(acting())
        # Without a password there is nothing to open a locked terminal with.
        return found if found and (found[0] == "logout" or configured()) else None
    except (OSError, ValueError, StopIteration):
        return None


def _ended():
    """Where a command that has the terminal tells the console of it that the session is over."""
    return Path(f"/run/openros-idle-{os.getsid(0)}")


def leave():
    _ended().touch(0o600)


def waited(fd, touched, within=True):
    """Nobody typed since this time. Return True after the terminal was locked and opened again, and raise Idle when the
    session is over. within: a command has the terminal, and its console is to hear of it. The terminal is in raw mode."""
    limit = _limit()
    if limit is None or time.monotonic() - touched < limit[1]:
        return False
    if limit[0] == "logout":
        if within:
            leave()
        raise Idle
    lock(fd)
    return True


def cover(why="Nobody used this terminal for a while, so it is locked."):
    """lock() for a terminal that is not in raw mode."""
    import termios
    import tty
    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    tty.setraw(fd)
    try:
        lock(fd, os.environ.get("TERM", "dumb") not in ("dumb", ""), why)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def lock(fd, screens=True, why="Nobody used this terminal for a while, so it is locked."):
    """Cover the terminal until somebody gives the password. In raw mode no key gets past this."""
    from openros_management import verify_password
    from openros_system_accounts import ADMIN, acting, matches
    user = acting()
    os.write(fd, ((ENTER + "\x1b[H\x1b[J" if screens else "\r\n") + why + "\r\n").encode())
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    while True:
        os.write(fd, b"Password: ")
        text, done = "", False
        while not done:
            data = os.read(fd, 1)
            if not data:
                raise EOFError
            for char in decoder.decode(data):
                if char in "\r\n":
                    done = True
                elif char in "\x7f\b":
                    text = text[:-1]
                elif char in "\x15\x03":
                    text = ""
                elif char.isprintable() and len(text) < 256:
                    text += char
        os.write(fd, b"\r\n")
        if text and (verify_password("root", text) if user == ADMIN else matches(user, text)):
            break
        time.sleep(2)
        os.write(fd, b"Login failed.\r\n")
    if screens:
        os.write(fd, LEAVE.encode())


def answer(prompt):
    """input() for a console, which also ends or locks one that nobody uses."""
    limit = _limit() if sys.stdin.isatty() else None
    if limit is None:
        return input(prompt)

    def over(*_):
        raise TimeoutError
    before = signal.signal(signal.SIGALRM, over)
    try:
        while True:
            signal.setitimer(signal.ITIMER_REAL, limit[1])
            try:
                return input(prompt)
            except TimeoutError:
                signal.setitimer(signal.ITIMER_REAL, 0)
                if limit[0] == "logout":
                    raise Idle from None
                cover()
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
    finally:
        signal.signal(signal.SIGALRM, before)


def plain():
    return not (sys.stdin.isatty() and sys.stdout.isatty()) or os.environ.get("TERM", "dumb") in ("dumb", "")


# ---- what every console does with a line ----
def unfinished(text):
    """What a text still waits for: the bracket or the quote that is open, or the backslash at its end. "" when it is whole."""
    waits, at, begins = [], 0, True
    while at < len(text):
        c = text[at]
        if c == "\\":
            if at + 1 == len(text):
                return c
            at += 1
        elif waits and waits[-1] == '"':
            if c == '"':
                waits.pop()
            elif c == "$" and text[at + 1:at + 2] in ("(", "["):
                at += 1
                waits.append(text[at])
        elif c == "#" and begins:
            at = text.find("\n", at)
            if at < 0:
                break
        elif c in '"([{':
            waits.append(c)
        elif c in ")]}" and waits:
            waits.pop()
        begins = c in "\n;{[" or begins and c in " \t\r"
        at += 1
    return waits[-1] if waits else ""


def painted(parts):
    """The text of [(text, style)] with the colours of the styles."""
    from openros_inspect import COLOURS
    return "".join(f"\x1b[{COLOURS[style]}m{text}\x1b[m" if style in COLOURS and text else text for text, style in parts)


def laid_out(names, width):
    """[(name, style)] in columns that are read downwards."""
    names = sorted(names, key=lambda name: ("dir", "cmd", "arg").index(name[1]) if name[1] in ("dir", "cmd", "arg") else -1)
    for height in range(1, len(names) + 1):
        columns = [names[at:at + height] for at in range(0, len(names), height)]
        widths = [max(len(name) for name, _ in column) + 5 for column in columns]
        if sum(widths) - 2 <= width or height == len(names):
            return [[(name + " " * (room - len(name)), style) for column, room in zip(columns, widths) for name, style in column[at:at + 1]]
                    for at in range(height)]
    return []


class Typed:
    """The line that is typed, with its history. A console says how it writes (emit), what stands in front of the line (lead)
    and what it knows about a text (words, styles)."""
    colours = False

    def __init__(self):
        self.line, self.cursor, self.history, self.index, self.draft = "", 0, [], 0, ""
        # The text that is looked for in the history. Whether a name completes itself as soon as it is clear (F7).
        self.sought, self.hot = None, False
        # The styles on the screen, the line whose names Tab listed last and what came of them, and whether the line on
        # the screen is old because more keys are waiting.
        self.on_screen, self.listed, self.waits, self.old = None, ("", 0), False, False

    def words(self, text):
        """(what can stand at the end of a text, as the rows of openros_inspect, what a value takes that is typed there)"""
        return [], ""

    def styles(self):
        """The style of every character of the line, or None."""
        return None

    def recall(self, delta):
        """Go to another line of the history. The line that was typed is behind the last one."""
        if self.index == len(self.history):
            self.draft = self.line
        self.index = max(0, min(self.index + delta, len(self.history)))
        self.line = self.draft if self.index == len(self.history) else self.history[self.index]
        self.cursor = len(self.line)

    def remember(self, line, most=100):
        if self.history[-1:] != [line]:
            self.history.append(line)
        del self.history[:-most]
        self.index = len(self.history)

    def move(self, key):
        """Move the cursor or take something away. False when the key does neither."""
        line, at = self.line, self.cursor
        if key in HOME:
            at = 0
        elif key in END:
            at = len(line)
        elif key in RIGHT:
            at = min(len(line), at + 1)
        elif key in LEFT:
            at = max(0, at - 1)
        elif key in NEXT:
            at = WORD.match(line, at).end()
        elif key in LAST:
            at = WORD_BEFORE.search(line[:at]).start()
        elif key == "\x15":
            line, at = line[at:], 0
        elif key == "\x0b":
            line = line[:at]
        elif key == "\x17":
            start = WORD_BEFORE.search(line[:at]).start()
            line, at = line[:start] + line[at:], start
        elif key in ("\x04", "\x1b[3~"):
            line = line[:at] + line[at + 1:]
        elif key in ("\x7f", "\b"):
            line, at = line[:max(0, at - 1)] + line[at:], max(0, at - 1)
        else:
            return False
        self.line, self.cursor = line, at
        return True

    def seek(self, key):
        """Look for a line of the history. False when the key ends that, and then means what it always does."""
        if key in SEARCH:
            start = len(self.history) if self.sought is None else self.index
            self.sought = self.sought or ""
        elif self.sought is None:
            return False
        elif len(key) == 1 and key.isprintable():
            self.sought += key
            start = self.index + 1
        elif key in ("\x7f", "\b"):
            self.sought, start = self.sought[:-1], len(self.history)
        else:
            self.sought = None
            return False
        if self.sought:
            found = next((at for at in range(min(start, len(self.history)) - 1, -1, -1) if self.sought in self.history[at]), None)
            if found is not None:
                self.index, self.line = found, self.history[found]
        self.cursor = len(self.line)
        self.paint()
        return True

    def insert(self, text):
        self.line = self.line[:self.cursor] + text + self.line[self.cursor:]
        self.cursor += len(text)

    def type(self, text):
        """A character that is typed."""
        self.insert(text)
        if self.waits and self.colours:
            return self.paint()
        if self.hot and self.cursor == len(self.line) and self.sharpen():
            return self.paint()
        before, styles = self.on_screen, self.styles()
        if self.cursor < len(self.line) or styles is not None and (
                before is None or styles[:-1] != before or len(self.line) >= self.room()):
            return self.paint(styles)
        # Typing at the end only adds the character. The prompt is drawn once, as a terminal that echoes would leave it, and
        # without colours a long line wraps as the terminal wraps it.
        self.on_screen = styles
        self.emit(painted([(text, styles[-1])]) if styles else text)

    def room(self):
        """How much of the line fits behind the prompt."""
        return max(8, self.width - len(self.front()) - 1)

    def front(self):
        """What stands in front of the line now."""
        lead = self.lead()
        if self.sought is not None:
            return f"{lead.removesuffix('> ')}[{self.sought}]> "
        return lead[:-1] + "> " if self.hot and lead.endswith("> ") else lead

    def shown_front(self):
        """The same with its colours."""
        front = self.front()
        if self.colours and self.sought is not None:
            head = front.removesuffix(f"[{self.sought}]> ")
            return self.tinted(head) + f"\x1b[33;1m[{self.sought}]\x1b[m> "
        if self.colours and self.hot and front.endswith(">> "):
            return self.tinted(front[:-2]) + "\x1b[33;1m>\x1b[m "
        return self.tinted(front) if self.colours else front

    def tinted(self, front):
        return front

    def paint(self, styles=None):
        """Draw the prompt and the line again. A line longer than the terminal shows the part around the cursor."""
        if self.waits and self.colours:
            self.old = True
            return
        self.old = False
        styles = self.on_screen = styles or self.styles()
        room = self.room()
        start = max(0, self.cursor - room + 1)
        shown = self.visible()[start:start + room]
        text = shown
        if styles:
            parts, begun = [], 0
            for at in range(1, len(shown) + 1):
                if at == len(shown) or styles[start + at] != styles[start + begun]:
                    parts.append((shown[begun:at], styles[start + begun]))
                    begun = at
            text = painted(parts)
        back = len(shown) - (self.cursor - start)
        self.emit("\r\x1b[K" + self.shown_front() + text + (f"\x1b[{back}D" if back else ""))

    def visible(self):
        return self.line

    def settle(self):
        """Draw the line that the last keys left, now that no more are waiting or that it ends."""
        self.waits = False
        if self.old:
            self.paint()

    # Names.

    def tail(self):
        """What follows the name in front of the cursor, which is whole."""
        rows, _ = self.words(self.line[:self.cursor])
        if self.line[:self.cursor].endswith("/"):
            return ""
        return next((row["completion"] for row in rows if row["completion"] in ("/", "=") and row["show"] and row["preference"] == 95
                     and row["offset"] == self.cursor), " ")

    def sharpen(self):
        """Complete the name at the cursor when only one fits. For the mode of F7."""
        begun = {row["completion"]: row for row in self.words(self.line)[0] if row["show"] and row["offset"] < self.cursor}
        if len(begun) != 1 or next(iter(begun.values()))["style"] not in ("dir", "cmd", "arg"):
            return False
        name, row = next(iter(begun.items()))
        self.insert(name[self.cursor - row["offset"]:])
        self.insert(self.tail())
        return True

    def tab(self):
        """Complete the name at the cursor as far as it is clear, or tell what fits. The next Tab tells what is less usual."""
        rows, _ = self.words(self.line[:self.cursor])
        shown = [row for row in rows if row["show"] and row["preference"] >= 95 and row["completion"].isprintable()]
        begun = [row for row in shown if row["offset"] < self.cursor]
        if begun:
            start = begun[0]["offset"]
            typed, names = self.line[start:self.cursor], list(dict.fromkeys(row["completion"] for row in begun))
            clear = os.path.commonprefix(names)
            if len(names) > 1:
                self.insert(clear[len(typed):])
                return None if len(clear) > len(typed) else self.list(begun)
            if len(self.line) + len(clear) > MAX_LINE:
                return None
            if begun[0]["style"] in ("dir", "cmd", "arg") or PLAIN.fullmatch(clear):
                self.insert(clear[len(typed):])
                self.insert(self.tail())
            else:
                # The name of an item with a blank in it.
                self.line = self.line[:start] + self.line[self.cursor:]
                self.cursor = start
                self.insert(quoted(clear) + " ")
            if clear != typed:
                return None
            rows, _ = self.words(self.line[:self.cursor])
            shown = [row for row in rows if row["show"] and row["preference"] >= 95 and row["offset"] == self.cursor]
        elif not shown:
            if self.line[:self.cursor].strip() and self.line[self.cursor - 1] not in " =,/" and any(
                    row["completion"] == " " and row["preference"] == 80 for row in rows):
                self.insert(" ")
            return None
        ranks = sorted({row["preference"] for row in shown}, reverse=True)
        if not ranks:
            return None
        before, turn = self.listed
        self.listed = self.line[:self.cursor], (turn + 1) % len(ranks) if before == self.line[:self.cursor] else 0
        group = [row for row in shown if row["preference"] == ranks[self.listed[1]]]
        if len(shown) == 1 and not begun and len(self.line) < MAX_LINE:
            self.insert(group[0]["completion"])
            self.insert(self.tail())
            return None
        return self.list(group)

    def list(self, rows):
        names = dict.fromkeys((row["completion"], row["style"]) for row in rows)
        lines = laid_out(names, self.width)
        self.tell("\n".join((painted(line) if self.colours else "".join(name for name, _ in line)).rstrip() for line in lines))

    def explain(self):
        """What can stand at the cursor, with a word on each name."""
        text = self.line[:self.cursor]
        rows, takes = self.words(text)
        begun = [row["offset"] for row in rows if row["show"] and row["offset"] < self.cursor and row["preference"] >= 95]
        if begun:
            rows, takes = self.words(text[:begun[0]])
        found = {}
        for row in rows:
            if row["show"] and row["preference"] >= 95 and row["completion"].strip() and row["completion"].isprintable():
                found.setdefault(row["completion"], row)
        lines = [(painted([(name, row["style"])]) if self.colours else name) + (" -- " + "".join(filter(str.isprintable, row["text"])) if row["text"] else "")
                 for name, row in found.items() if row["preference"] == 96 or row["style"] != "syntax-meta"]
        self.tell("\n".join([*([takes] if takes else []), *lines]) or "No completion")

    def tell(self, text):
        """Lines under the one that is typed."""
        self.emit("\r\n" + text.replace("\n", "\r\n") + "\r\n")


# ---- the local console ----
class Line(Typed):
    """The line being typed. key() returns the finished line, and None while it is still typed. known: what tells words and
    styles, see Known."""

    def __init__(self, prompt, history, known=None, width=80):
        super().__init__()
        self.prompt, self.known, self.width = prompt, known, max(20, width)
        self.history, self.index = history, len(history)
        self.colours = bool(known and known.colours)
        self.out = []

    def emit(self, text):
        self.out.append(text)

    def lead(self):
        return self.prompt

    def words(self, text):
        return self.known.words(text) if self.known else ([], "")

    def styles(self):
        return self.known.styles(self.line) if self.colours else None

    def key(self, key):
        if self.seek(key):
            return None
        if key in ("\r", "\n"):
            self.settle()
            self.emit("\r\n")
            return self.line
        if key == "\x03":
            self.settle()
            self.emit("\r\n")
            raise KeyboardInterrupt
        if key == "\x04" and not self.line:
            self.emit("\r\n")
            raise EOFError
        if key in SAFE:
            # The console takes or releases Safe Mode on this key, and drops the line.
            self.emit("\r\n")
            return "\x18"
        if key in UP or key in DOWN:
            self.recall(-1 if key in UP else 1)
        elif key == "\t" and self.known:
            self.tab()
        elif key in HELP and self.known:
            self.explain()
        elif key in HOT:
            self.hot = not self.hot
        elif key in REDRAW:
            self.emit("\x1b[H\x1b[J")
        elif len(key) == 1 and key.isprintable():
            if len(self.line) < MAX_LINE:
                self.type(key)
            return None
        elif not self.move(key):
            return None
        self.paint()
        return None


class Known:
    """What the local console knows about its lines. ask(text) sends a question to openros_inspect.told() in another process:
    this one has none of the modules that would answer it, and would need seconds and much memory for them. warm() has that
    process load them."""

    def __init__(self, ask, colours=True, warm=lambda: None):
        self.ask, self.colours, self.warm, self.variables, self.ready, self.asked = ask, colours, warm, set(), False, False

    def used(self):
        """Somebody types."""
        self.warm()
        if self.colours and not self.asked:
            self.asked = True
            threading.Thread(target=self.prepare, daemon=True).start()

    def prepare(self):
        """Get the names of the menus. The console goes on without colours until they are here."""
        import openros_inspect
        try:
            found = json.loads(self.ask("null"))
            self.variables.update(found.pop("known"))
            openros_inspect.given(found)
            self.ready = True
        except (OSError, ValueError, KeyError):
            self.colours = False

    def words(self, text):
        try:
            rows, takes = json.loads(self.ask(json.dumps(text)))
            return rows, takes
        except (OSError, ValueError):
            return [], ""

    def styles(self, line):
        if not self.ready:
            return ["none"] * len(line)
        from openros_inspect import styles
        return styles(line, "", self.variables)

    def ran(self, line):
        """The line declares these variables for the ones after it."""
        self.variables.update(re.findall(r"\bglobal\s+\"?([A-Za-z0-9]+)", line))


def coloured():
    """Whether the terminal shows colours. A serial one stays plain: every change of a colour draws the prompt again, and
    programs that use it wait for the prompt."""
    return not (plain() or GREY.fullmatch(os.environ.get("TERM", "")) or "NO_COLOR" in os.environ or SERIAL.match(os.ttyname(0)))


def read(prompt, history, known=None, text=""):
    """Read one line, which starts with text. Raises EOFError and KeyboardInterrupt as input() does."""
    global _pending, _after_cr
    if sys.stdin.isatty() and _ended().exists():
        # The command before this line had the terminal when the time was up.
        _ended().unlink(missing_ok=True)
        raise Idle
    if plain():
        return answer(prompt + (f"[{text}] " if text else "")) or text
    import shutil
    import termios
    import tty
    fd = sys.stdin.fileno()
    try:
        saved = termios.tcgetattr(fd)
    except termios.error:
        return input(prompt)
    line, first = Line(prompt, history, known, shutil.get_terminal_size((80, 24)).columns), True
    line.line, line.cursor = text, len(text)
    try:
        # What was typed while the last command ran is kept: nothing waiting is thrown away.
        tty.setraw(fd, termios.TCSADRAIN)
        os.write(1, (prompt + text).encode())
        touched = time.monotonic()
        while True:
            while not select.select([fd], [], [], 5)[0]:
                if waited(fd, touched, False):
                    touched = time.monotonic()
                    line.paint()
                    os.write(1, "".join(line.out).encode("utf-8", "replace"))
                    line.out.clear()
            touched = time.monotonic()
            # One byte at a time. What follows the end of the line stays with the terminal, for the
            # command this line starts or for the next line, as it does when a line is read whole.
            data = os.read(fd, 1)
            if not data:
                raise EOFError
            if first and known:
                known.used()
            first = False
            found, _pending = split_keys(_decoder.decode(data), _pending)
            done = None
            # Of a line that comes at once only the end is drawn.
            line.waits = line.colours and bool(select.select([fd], [], [], 0)[0])
            for key in found:
                # A terminal may send both characters at the end of a line.
                skip, _after_cr = _after_cr and key == "\n", key == "\r"
                if skip or done is not None:
                    continue
                try:
                    done = line.key(key)
                finally:
                    os.write(1, "".join(line.out).encode("utf-8", "replace"))
                    line.out.clear()
            if done is not None:
                return done
            if line.old and not line.waits:
                line.settle()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)
