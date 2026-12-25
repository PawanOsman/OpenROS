# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Add the items that were added on the reference router to an OpenROS router, and compare what becomes of them.

reference_shapes.py added an item to every menu of the reference that takes one, with as little as it accepts, read
the row and the export, and then set every property. PROGRAM does the same on an OpenROS router: with the very same
values and in the same order. compare() scores the answers. reference_compare.py uses both.
"""
import json
import re

import reference_shapes as shapes

# Made for one item or counted while it exists. The recorded value is not the one another router has.
MADE = re.compile(r"\..*|private-key|public-key|.*(?:mac-address|cookie|secret|password|passphrase)|uptime|.*-time|last-.*"
                  r"|.*(?:byte|packet)s?.*")
MASKED = re.compile(r"<[a-z-]+~*>")

PROGRAM = r'''
import json
import signal
import sys
import time

sys.path.insert(0, "/usr/local/bin")
import openros_engine as engine

job = json.load(open("/run/reference_items.json"))
router, answers = engine.live(), {"setup": {}, "menus": {}, "left": {}}


class Late(BaseException):
    pass


def ring(*_):
    raise Late()


def run(name, *words, limit=40):
    """Run one command. Return its result and why it failed."""
    signal.alarm(limit)
    try:
        return router.command([*name.split("/"), *words]), None
    except Late:
        return None, f"no answer in {limit} s"
    except Exception as exc:
        return None, (str(exc) if isinstance(exc, ValueError) else f"{type(exc).__name__}: {exc}")[:200]
    finally:
        signal.alarm(0)


def pairs(given):
    return [f"{key}={value}" for key, value in given.items()]


def rows(name):
    signal.alarm(40)
    try:
        return {row.get(".id"): row for row in router.table(name, True)}
    except (Exception, Late):
        return {}
    finally:
        signal.alarm(0)


signal.signal(signal.SIGALRM, ring)
made = []
for name, given in job["setup"]:
    number, error = run(name, "add", *pairs(given))
    if error:
        answers["setup"][f"{name} {given.get('name', '')}"] = error
    else:
        made.append((name, str(number)))
for name, shape in job["menus"].items():
    entry, started = answers["menus"].setdefault(name, {}), time.monotonic()
    number, error = run(name, "add", *pairs(shape["given"]))
    if error:
        entry["add"] = error
        continue
    number = str(number)
    entry["row"] = rows(name).get(number, {})
    for kind, words in (("export", ["export"]), ("verbose", ["export", "verbose"]), ("print", ["print"])):
        if kind == "print" or kind in shape:
            value, error = run(name, *words)
            entry[kind] = None if error else str(value)
    if shape.get("comment"):
        run(name, "set", number, "comment=lab")
    entry["refused"] = {}
    for key, value in shape.get("set", {}).items():
        _, error = run(name, "set", number, f"{key}={value}") if time.monotonic() - started < 120 else (None, "too late")
        if error:
            entry["refused"][key] = error
    entry["full"] = rows(name).get(number, {})
    _, error = run(name, "remove", number)
    if error:
        entry["remove"] = error
for name, number in reversed(made):
    _, error = run(name, "remove", number)
    if error:
        answers["left"][name] = error
print(json.dumps(answers))
'''


def job(recorded, only=None):
    """What PROGRAM reads: the items to add, and before them the ones they refer to."""
    menus = {name: {key: shape[key] for key in ("given", "set", "export", "verbose", "comment") if key in shape}
             for name, shape in recorded.items() if "row" in shape
             and (not only or (name + "/").startswith(only.strip("/") + "/"))}
    named, setup = json.dumps(menus), []
    for name, given in reversed(shapes.SETUP):
        if re.search(rf"\b{re.escape(given['name'])}\b", named):
            setup.insert(0, (name, given))
            named += json.dumps(given)
    return {"setup": setup, "menus": menus}


def same(prefix, wanted, got):
    """(check, passed) for every property of a row or an export that either side has."""
    wanted, got = wanted or {}, got or {}
    return [(f"{prefix}: {key}={wanted.get(key)}, not {got.get(key)}", wanted.get(key) == got.get(key))
            for key in sorted({*wanted, *got}) if not MADE.fullmatch(key) and not MASKED.fullmatch(str(wanted.get(key)))]


def compare(name, shape, entry):
    """Score one menu. Return [(check, passed), ...]."""
    if entry is None:
        return [("item: no answer", False)]
    checks = [("item is added: " + entry.get("add", ""), "add" not in entry)]
    if "add" in entry:
        return checks + [(f"item sets {key}", False) for key in shape.get("set", ())]
    line = "/" + name.replace("/", " ")
    checks += same("item", {key: value for key, value in shape["row"].items()}, entry["row"])
    for kind in ("export", "verbose"):
        if kind in shape:
            checks += same(f"item {kind}", shape[kind], shapes.exported(entry[kind], line) if entry.get(kind) else {})
    shown, _ = shapes.columns(entry.get("print") or "")
    if shown:
        # A column no row has a value for is left out, on both sides.
        checks.append((f"item columns {shown}", [key for key in shape.get("columns") or () if key in shown] == shown))
    checks += [(f"item sets {key}: {entry['refused'].get(key, '')}", key not in entry["refused"]) for key in shape.get("set", ())]
    left = {key: value for key, value in shape["row"].items() if key not in shape.get("gone", ())}
    checks += same("item after that", {**left, **shape["full"]}, entry["full"])
    checks.append(("item is removed: " + entry.get("remove", ""), "remove" not in entry))
    return checks
