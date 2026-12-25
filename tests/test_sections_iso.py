#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Read every registered section on a VM booted from the ISO, and add an item to every menu that lacks its values.
No provider may fail on a fresh router, and no menu may answer with an internal error or stop listing."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from test_iso import default_iso, boot, passed, CheckFailed
from test_management_iso import upload

SHAPES = Path(__file__).resolve().parents[1] / "docs/reference/shapes-7.24.8.json"
GUEST = r'''
import json
import signal
import sys
import traceback
sys.path.insert(0, "/usr/local/bin")
import openros_sections as sections


class Timeout(Exception):
    pass


def expire(*_):
    raise Timeout()


signal.signal(signal.SIGALRM, expire)
registry = sections.registry()
counts = {"read": 0, "command-line": 0, "reserved": 0}
faults = []
for path in sorted(registry):
    if path in sections.NATIVE:
        counts["command-line"] += 1
        continue
    signal.alarm(20)
    try:
        rows = sections.read(path)
        rows = [rows] if isinstance(rows, dict) else rows
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise TypeError("expected rows")
        json.dumps(rows)
        reserved = len(rows) == 1 and rows[0].keys() == {"status", "reason"} and rows[0]["status"] == "Unavailable"
        counts["reserved" if reserved else "read"] += 1
    except Exception as exc:
        # Report the place only. A message could carry configuration values.
        where = traceback.extract_tb(exc.__traceback__)[-1]
        faults.append(f"{path}: {type(exc).__name__} at {where.filename.rsplit('/', 1)[-1]}:{where.lineno}")
    finally:
        signal.alarm(0)
print("RESULT", json.dumps({"sections": len(registry), **counts, "faults": faults[:20], "fault-count": len(faults)}))
'''

LACKING = r'''
import json
from pathlib import Path
import signal
import sys
import traceback
sys.path.insert(0, "/usr/local/bin")
import openros_engine as engine
import openros_journal as journal

given = json.loads(Path("/run/given.json").read_text())
router, faults, tried = engine.live(), set(), 0
USUAL = {"add", "set", "remove", "print", "find", "get", "export", "enable", "disable", "comment", "move", "unset", "reset", "edit"}
# These end the test or the configuration.
APART = {"reboot", "shutdown", "reset-configuration", "format", "format-drive", "eject-drive", "quit", "upgrade", "downgrade", "install", "import"}


class Late(BaseException):
    pass


def expire(*_):
    raise Late()


signal.signal(signal.SIGALRM, expire)


def run(menu, *words):
    signal.alarm(8)
    try:
        return router.command([*menu.split("/"), *words])
    except Late:
        pass  # A command such as monitor runs until somebody stops it.
    except Exception as exc:
        note(menu, exc)
    finally:
        signal.alarm(0)


def note(menu, exc):
    if not isinstance(exc, (ValueError, OSError)):
        where = traceback.extract_tb(exc.__traceback__)[-1]
        faults.add(f"{menu}: {type(exc).__name__} at {where.filename.rsplit('/', 1)[-1]}:{where.lineno}")


journal._failed = note
for menu, spec in engine.menus().items():
    # An item of these is a program, a volume or a modem.
    if spec["single"] or not spec["add"] or menu not in router.stores or menu.startswith(("container", "app", "disk", "interface/lte", "system/package")):
        continue
    usual = given.get(menu, {})
    # Nothing at all, everything the menu usually needs, and that without one value.
    for lacks in (set(usual), set(), *({key} for key in usual)):
        tried += 1
        number = run(menu, "add", *(f"{key}={value}" for key, value in usual.items() if key not in lacks))
        if number:
            run(menu, "print")
            for verb in spec["verbs"]:
                if verb not in USUAL | APART:
                    run(menu, verb, str(number))
            run(menu, "remove", str(number))
print("RESULT", json.dumps({"tried": tried, "faults": sorted(faults)}))
'''


def answer(guest, what, name, script):
    """The result that a script prints in the guest."""
    upload(guest, name, script.encode())
    output = guest.check(what, f"python3 -B /run/{name} 2>/dev/null", timeout=600)
    line = next((line for line in output.splitlines() if line.startswith("RESULT ")), None)
    if line is None:
        raise CheckFailed(f"{what} returned no result")
    return json.loads(line[7:])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=default_iso(), help="defaults to the configured release")
    parser.add_argument("--uefi", action="store_true")
    args = parser.parse_args()
    if not args.iso.is_file():
        parser.error("Provide a built OpenROS ISO")
    try:
        with boot(args.iso.resolve(), args.uefi) as guest:
            result = answer(guest, "section read", "sections_test.py", GUEST)
            for fault in result["faults"]:
                print("FAULT", fault, file=sys.stderr)
            if result["fault-count"]:
                raise CheckFailed(f"{result['fault-count']} of {result['sections']} sections failed to read")
            if not result["read"]:
                raise CheckFailed("no section returned data")
            passed(f"{result['sections']} sections: {result['read']} read, {result['command-line']} served by the "
                   f"command line, {result['reserved']} reserved")
            shapes = json.loads(SHAPES.read_text(encoding="utf-8"))["menus"]
            upload(guest, "given.json", json.dumps({menu: shape["given"] for menu, shape in shapes.items() if shape.get("given")}).encode())
            result = answer(guest, "items without their values", "lacking_test.py", LACKING)
            for fault in result["faults"]:
                print("FAULT", fault, file=sys.stderr)
            if result["faults"] or not result["tried"]:
                raise CheckFailed(f"{len(result['faults'])} menus answered an item without its values with an internal error")
            passed(f"{result['tried']} items without one of their values: refused in words, or kept, listed and asked for their state")
    except (CheckFailed, OSError, subprocess.CalledProcessError) as exc:
        print("FAIL", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
