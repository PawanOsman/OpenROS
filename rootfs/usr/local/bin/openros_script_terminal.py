# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""/terminal ask, inkey, cuu and el for a script that somebody runs on a terminal of its own."""
import codecs
from contextlib import contextmanager
import os
import select
import sys
import termios

# The numbers of the keys that are no character, by what a terminal sends for them.
KEYS = {"\x1b[D": 60929, "\x02": 60929, "\x1b[C": 60930, "\x06": 60930, "\x1b[A": 60931, "\x10": 60931, "\x1b[B": 60932,
        "\x0e": 60932, "\x1b[5~": 60933, "\x1b[6~": 60934, "\x1b[H": 60935, "\x1b[1~": 60935, "\x1bOH": 60935, "\x01": 60935,
        "\x1b[F": 60936, "\x1b[4~": 60936, "\x1bOF": 60936, "\x05": 60936, "\x1bOP": 60939, "\x1b[11~": 60939,
        "\x1b[17~": 60942, "\x1bOS": 60943, "\x1b[14~": 60943, "\x18": 60943, "\x1b[2~": 60944, "\x1b[3~": 60945,
        "\x1bOR": 60947, "\x1b[13~": 60947, "\x1b[15~": 60949, "\x0c": 60949, "\x1bOQ": 61154, "\x1b[12~": 61154,
        "\x1b[24~": 61164, "\x7f": 8}
# What inkey gives when nobody presses a key in time.
NONE = 65535


def present():
    """Whether there is a terminal to draw on."""
    return sys.stdout.isatty()


def write(text):
    sys.stdout.write(text)
    sys.stdout.flush()


@contextmanager
def _keys():
    """The terminal, giving each key as it is pressed. Ctrl-C still ends the script."""
    sys.stdout.flush()
    # The script itself can come from the standard input.
    fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    try:
        before = termios.tcgetattr(fd)
        raw = termios.tcgetattr(fd)
        raw[0] &= ~(termios.ICRNL | termios.INLCR | termios.IXON)
        raw[3] &= ~(termios.ICANON | termios.ECHO | termios.IEXTEN)
        raw[6][termios.VMIN], raw[6][termios.VTIME] = 1, 0
        termios.tcsetattr(fd, termios.TCSADRAIN, raw)
        try:
            yield fd
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, before)
    finally:
        os.close(fd)


def _pressed(fd, seconds):
    """One byte of what is typed, or nothing after some time."""
    return os.read(fd, 1) if select.select([fd], [], [], seconds)[0] else b""


def _key(fd, wait):
    """The next key as the bytes a terminal sends. wait() is asked for how long to go on, and nothing ends it."""
    while (left := wait()) is not None:
        typed = _pressed(fd, left)
        if typed != b"\x1b":
            if typed:
                return typed
            continue
        while more := _pressed(fd, .05):
            typed += more
            if len(typed) == 2 and more in b"[O":
                continue
            if len(typed) > 8 or b"@" <= more <= b"~":
                break
        if typed.decode("latin-1") in KEYS:
            return typed
    return b""


def key(wait):
    """The number of the next key."""
    with _keys() as fd:
        typed = _key(fd, wait).decode("latin-1")
    if not typed:
        return NONE
    # A character beyond ASCII comes as its bytes, which have a sign.
    return KEYS[typed] if typed in KEYS else ord(typed) - (256 if typed > "\x7f" else 0)


def line(wait, prompt="", name="", text="", hidden=False):
    """The line somebody types. text is there already and can be changed."""
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    with _keys() as fd:
        write((prompt + "\n" if prompt else "") + name + ("" if hidden else text))
        while True:
            typed = _key(fd, wait).decode("latin-1")
            if typed in ("\r", "\n", ""):
                write("\n")
                return text
            if typed in ("\x7f", "\b", "\x15"):
                gone = len(text) if typed == "\x15" else min(1, len(text))
                text = text[:len(text) - gone]
                write("" if hidden else "\b \b" * gone)
            elif typed not in KEYS:
                more = "".join(c for c in decoder.decode(typed.encode("latin-1")) if c.isprintable())
                if len(text) + len(more) <= 4096:
                    text += more
                    write("" if hidden else more)
