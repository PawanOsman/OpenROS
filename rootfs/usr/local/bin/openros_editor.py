# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The editor of the edit command: one value on a whole screen.

The editor holds no terminal. A caller gives it keys and writes what draw() returns, so the local console
and the WinBox terminal share it. The keys are the ones of the RouterOS editor.
"""

LEGEND = "Ctrl-O keep  Ctrl-C leave  Ctrl-U undo  Ctrl-K cut  Ctrl-Y paste  F5 redraw"
ENTER, LEAVE = "\x1b[?1049h", "\x1b[H\x1b[J\x1b[?1049l"
MAX_TEXT = 65536
UNDO = 64
MOVES = {"\x1b[A": (-1, 0), "\x1b[B": (1, 0), "\x1b[C": (0, 1), "\x1b[D": (0, -1),
         "\x1bOA": (-1, 0), "\x1bOB": (1, 0), "\x1bOC": (0, 1), "\x1bOD": (0, -1)}
HOME, END = ("\x1b[H", "\x1b[1~", "\x1bOH", "\x01"), ("\x1b[F", "\x1b[4~", "\x1bOF", "\x05")


def keys(data, pending=""):
    """Split typed text into keys: one character, or one escape sequence. Return (keys, the unfinished rest)."""
    out, at, data = [], 0, pending + data
    while at < len(data):
        if data[at] != "\x1b":
            out.append(data[at])
            at += 1
            continue
        end = at + 1
        if end < len(data) and data[end] in "[O":
            end += 1
            if data[end:end + 1] == "[":
                # The Linux console sends its first function keys as ESC [ [ and a letter.
                end += 1
            while end < len(data) and data[end] in "0123456789;":
                end += 1
            if end >= len(data):
                return out, data[at:]
            end += 1
        elif end >= len(data):
            return out, data[at:]
        elif data[end] in "bf":
            # Alt with a letter moves by words.
            end += 1
        out.append(data[at:end])
        at = end
    return out, ""


class Editor:
    def __init__(self, text, width=80, height=24, tab=4):
        self.tab = tab
        self.lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        self.row = self.col = self.top = 0
        self.cut, self.past = None, []
        self.resize(width, height)

    def resize(self, width, height):
        self.width, self.height = max(20, width), max(3, height)

    def text(self):
        return "\n".join(self.lines)

    def remember(self):
        self.past = (self.past + [(list(self.lines), self.row, self.col)])[-UNDO:]

    def key(self, key):
        """Take one key. Return "keep" or "leave" when the editor ends, else None."""
        if key == "\x0f":
            return "keep"
        if key == "\x03":
            return "leave"
        line = self.lines[self.row]
        if key in MOVES:
            down, right = MOVES[key]
            self.row = max(0, min(len(self.lines) - 1, self.row + down))
            self.col = max(0, min(len(self.lines[self.row]), self.col + right))
        elif key in HOME:
            self.col = 0
        elif key in END:
            self.col = len(line)
        elif key == "\x15":
            if self.past:
                self.lines, self.row, self.col = self.past.pop()
        elif key == "\x0b":
            self.remember()
            self.cut = self.lines.pop(self.row)
            self.lines = self.lines or [""]
            self.row, self.col = min(self.row, len(self.lines) - 1), 0
        elif key == "\x19":
            if self.cut is not None and len(self.text()) + len(self.cut) < MAX_TEXT:
                self.remember()
                self.lines.insert(self.row, self.cut)
                self.row, self.col = self.row + 1, 0
        elif key in ("\r", "\n"):
            self.remember()
            self.lines[self.row:self.row + 1] = [line[:self.col], line[self.col:]]
            self.row, self.col = self.row + 1, 0
        elif key in ("\x7f", "\b"):
            if self.col:
                self.remember()
                self.lines[self.row] = line[:self.col - 1] + line[self.col:]
                self.col -= 1
            elif self.row:
                self.remember()
                self.col = len(self.lines[self.row - 1])
                self.lines[self.row - 1:self.row + 1] = [self.lines[self.row - 1] + line]
                self.row -= 1
        elif key in ("\x1b[3~", "\x04"):
            if self.col < len(line):
                self.remember()
                self.lines[self.row] = line[:self.col] + line[self.col + 1:]
            elif self.row < len(self.lines) - 1:
                self.remember()
                self.lines[self.row:self.row + 2] = [line + self.lines[self.row + 1]]
        elif len(key) == 1 and (key.isprintable() or key == "\t") and len(self.text()) < MAX_TEXT:
            self.remember()
            self.lines[self.row] = line[:self.col] + key + line[self.col:]
            self.col += 1
        return None

    def draw(self):
        """The whole screen: the text, the keys on the last line, and the cursor where typing goes."""
        room = self.height - 1
        self.top = max(min(self.top, self.row), self.row - room + 1)
        column = len(self.lines[self.row][:self.col].expandtabs(self.tab))
        left = max(0, column - self.width + 1)
        out = ["\x1b[?25l\x1b[H\x1b[J"]
        for line in self.lines[self.top:self.top + room]:
            out.append(line.expandtabs(self.tab)[left:left + self.width] + "\r\n")
        out.append(f"\x1b[{self.height};1H{LEGEND[:self.width - 1]}")
        out.append(f"\x1b[{self.row - self.top + 1};{column - left + 1}H\x1b[?25h")
        return "".join(out)


def quoted(text):
    """A text as a word of a command: in quotes, with what the console would read as something else escaped."""
    marks = {"\\": "\\\\", '"': '\\"', "$": "\\$", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    return '"' + "".join(marks.get(char, char) for char in text) + '"'


def screen(text):
    """Run the editor on this process's terminal. Return the new text, or None when it was left."""
    import codecs
    import os
    import select
    import shutil
    import sys
    import termios
    import time
    import tty
    from openros_lineedit import Idle, waited
    from openros_presentation import setting
    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    size = shutil.get_terminal_size((80, 24))
    editor, pending = Editor(text, size.columns, size.lines, setting("tab-width")), ""
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    try:
        tty.setraw(fd)
        os.write(1, (ENTER + editor.draw()).encode())
        touched = time.monotonic()
        while True:
            while not select.select([fd], [], [], 5)[0]:
                if waited(fd, touched):
                    touched = time.monotonic()
                    os.write(1, (ENTER + editor.draw()).encode())
            data, touched = os.read(fd, 1024), time.monotonic()
            if not data:
                return None
            found, pending = keys(decoder.decode(data), pending)
            for key in found:
                end = editor.key(key)
                if end:
                    return editor.text() if end == "keep" else None
            size = shutil.get_terminal_size((80, 24))
            editor.resize(size.columns, size.lines)
            os.write(1, editor.draw().encode())
    except Idle:
        return None
    finally:
        os.write(1, LEAVE.encode())
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def run(line):
    """The edit command of a console line, on this process's terminal. Return the exit status."""
    import os
    import shlex
    import sys
    import openros_engine as engine
    from openros_rights import check
    from openros_safemode import consistent
    try:
        target = engine.editing(shlex.split(line))
        if target is None:
            raise ValueError("expected edit on a menu of the command engine")
        menu, selector, key = target
        check(menu, "edit")
        live = engine.live()
        ident, text = live.value(menu, selector, key)
        if not (sys.stdin.isatty() and sys.stdout.isatty()) or os.environ.get("TERM", "dumb") == "dumb":
            raise ValueError("this terminal cannot show the editor")
        changed = screen(text)
        if changed is not None and changed != text:
            with consistent():
                live.command(menu.split("/") + ["set"] + ([ident] if ident else []) + [f"{key}={changed}"])
    except (ValueError, OSError) as exc:
        print(exc)
        return 1
    return 0
