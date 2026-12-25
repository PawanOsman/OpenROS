# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The system note and where it is shown: to WinBox clients, and at the start of a console session."""
import json
from pathlib import Path

TEXT, OPTIONS = Path("/etc/openros/note.txt"), Path("/etc/openros/note.json")
SHOWN = {"show-at-login": True, "show-at-cli-login": False}


def read():
    try:
        text = TEXT.read_text().removesuffix("\n")
    except OSError:
        text = ""
    options = dict(SHOWN)
    try:
        saved = json.loads(OPTIONS.read_text())
        options.update({key: saved[key] for key in options if type(saved.get(key)) is bool})
    except (OSError, ValueError, AttributeError):
        pass
    return {"note": text, **options}


def save(attrs):
    from openros_network import atomic
    if not attrs or attrs.keys() - {"note", *SHOWN}:
        raise ValueError("Expected note, show-at-login or show-at-cli-login")
    held = read()
    options = {key: attrs.get(key, held[key]) for key in SHOWN}
    if options != {key: held[key] for key in SHOWN}:
        atomic(OPTIONS, json.dumps(options))
    if "note" in attrs:
        atomic(TEXT, attrs["note"] + "\n")


def change(attrs):
    from openros_management import execute
    execute("system/note/set", attrs, encrypted=True)


def greeting():
    """What a console session shows first, or nothing."""
    held = read()
    # The note goes to a terminal: no control characters, which could move the cursor or change the screen.
    return "".join(c if c.isprintable() or c == "\n" else " " for c in held["note"]) if held["show-at-cli-login"] else ""
