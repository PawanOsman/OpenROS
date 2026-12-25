#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Type keys at the serial console of the reference router and print what it draws.

The API runs whole command lines, so it cannot show what a key does: Tab, F1, the editor of the edit command.
This program logs in at the serial console of the lab guest and sends each step's keys as they are.

    python3 tools/reference_keys.py steps.txt

The steps file is a Python list of (label, keys) or (label, keys, seconds to wait for the screen to settle):

    [("complete", b"/ip pool pr\\t"),
     ("drop the line", b"\\x03"),
     ("help", b"/ip pool \\x1bOP", 1.5)]

What the router draws goes to standard output and nowhere else. The sentences of its help are MikroTik's writing:
read them to learn the layout, and keep none of them in this tree.
"""
import argparse
import ast
import os
import select
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reference_lab as lab


def settle(router, idle=1.0, limit=20):
    """Read until nothing has come for idle seconds."""
    out, end = router.buffer, time.monotonic() + limit
    router.buffer = b""
    while time.monotonic() < end and select.select([router.process.stdout], [], [], idle)[0]:
        chunk = os.read(router.process.stdout.fileno(), 65536)
        if not chunk:
            break
        out += chunk
    return out


def login(router, name):
    """Log in with the factory account, which has no password, and answer what a first login asks."""
    router.expect(b"Login: ", timeout=180)
    router.send(name + b"\r")
    router.expect(b"Password: ")
    router.send(b"\r")
    while True:
        found, _ = router.expect(b"software license? [Y/n]: ", b'"Enter" to continue!', b"new password> ", lab.PROMPT)
        if found == 3:
            break
        router.send((b"n", b"\r", b"\x03")[found])
    settle(router)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("steps", type=Path, help="a Python list of (label, keys[, seconds])")
    parser.add_argument("--lab", type=Path, default=lab.LAB)
    # The words after + set the terminal: c no colors, t no terminal detection, 80w and 24h its size.
    parser.add_argument("--user", default="admin+ct80w24h", help="console login name, with terminal options")
    args = parser.parse_args()
    steps = ast.literal_eval(args.steps.read_text(encoding="utf-8"))
    with lab.running(args.lab) as router:
        login(router, args.user.encode())
        for step in steps:
            router.send(step[1])
            drawn = settle(router, step[2] if len(step) > 2 else 1.0)
            print("=====", step[0], repr(step[1]))
            print(repr(drawn.decode("latin-1")), flush=True)


if __name__ == "__main__":
    main()
