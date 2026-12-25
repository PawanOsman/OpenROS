#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Record what the reference calls the changes of each menu in /system history.

    python3 tools/reference_history.py [--only ip/dns] [--shift 9000]

It adds, changes and removes one item in every menu that takes items, and changes one value of every
settings menu, on a lab router whose changes are discarded. After each step it reads the newest entry
of the history. The words go to docs/reference/history-<version>.json, with {name} for the item's name.
"""
import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reference_shapes as shapes

lab, inventory = shapes.lab, shapes.inventory
# Changes that would end the session, or that need a physical part.
LEFT = ("ip/service", "system/device-mode", "system/reset-configuration", "system/routerboard", "system/watchdog", "special-login",
        "system/console", "port", "tool/mac-server", "partitions", "system/package", "tool/calea")
VERBS = {"add": "added", "set": "changed", "remove": "removed"}


class History:
    def __init__(self, source):
        self.source, self.last = source, None

    def newest(self):
        # The newest entry comes first.
        rows = self.source.api.call("/system/history/print")
        return rows[0] if rows else {}

    def said(self):
        """The words of the entry that came since the last call."""
        row = self.newest()
        if row.get(".id") == self.last:
            return None
        self.last = row.get(".id")
        return row.get("action", "")


def attempt(api, line, **values):
    try:
        api.call(line, **values)
        return True
    except lab.ApiError:
        return False


def items(source, history, name, node, types):
    """The words for one item from its start to its end, and what the item was called."""
    menu, said = shapes.Menu(source.api, name, node, types), {}
    number, given, _ = menu.add()
    if not number:
        return said
    row = menu.row(number)
    said["add"] = history.said()
    for key, value in (("comment", "x"), ("disabled", "yes")):
        if "set" not in said and key in menu.sets and attempt(source.api, f"/{name}/set", **{".id": number, key: value}):
            said["set"] = history.said()
    if "remove" in node and attempt(source.api, f"/{name}/remove", **{".id": number}):
        said["remove"] = history.said()
    for key in ("name", "dst-address", "interface"):
        value = given.get(key) or row.get(key)
        if value:
            said = {verb: text and text.replace(value, "{" + key + "}") for verb, text in said.items()}
    # A menu whose items have no name counts them, as in "filter-rule-1 added".
    return {verb: text and re.sub(r"(?<=[a-z-])1(?= \w+$)", "{n}", text) for verb, text in said.items()}


def settings(source, history, name, node, types):
    rows, sets = source.api.call(f"/{name}/print"), inventory.arguments(node, "set")
    ident = {".id": rows[0][".id"]} if rows and ".id" in rows[0] else {}
    for key in sets:
        if key in shapes.SELECTORS or key in ("disabled", "enabled"):
            continue
        for value in shapes.candidates(key, types[sets[key]])[:4]:
            if attempt(source.api, f"/{name}/set", **ident, **{key: value}) and (text := history.said()):
                return {"set": text}
    return {}


def short(said):
    """One word group for all three when only the verb differs."""
    said = {verb: text for verb, text in said.items() if text}
    names = {text.removesuffix(" " + VERBS[verb]) if text.endswith(" " + VERBS[verb]) else None for verb, text in said.items()}
    return names.pop() if len(names) == 1 and None not in names else said


def record(tree, types, source, only=None):
    history, found = History(source), {}
    for path, node in inventory.menus(tree):
        name = "/".join(path)
        if "print" not in node or shapes.closed(name) or inventory.skipped(name) or name.startswith(LEFT):
            continue
        if only and not any((name + "/").startswith(path.strip("/") + "/") for path in only):
            continue
        try:
            history.last = history.newest().get(".id")
            said = (items if "add" in node else settings)(source, history, name, node, types) if {"add", "set"} & node.keys() else {}
            if said:
                found[name] = short(said)
        except lab.ApiError as exc:
            print(f"{name}: {str(exc).splitlines()[0]}", file=sys.stderr)
        except (OSError, lab.LabError):
            print(f"{name}: no answer", file=sys.stderr, flush=True)
            source.again()
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lab", type=Path, default=lab.LAB)
    parser.add_argument("--reference", default="7.24.8", help="the recorded reference version")
    parser.add_argument("--shift", type=int, default=0, help="add this to the lab's ports, to run beside a lab router")
    parser.add_argument("--only", action="append", help="record this menu and the ones under it again, and keep the rest. May be repeated")
    parser.add_argument("--out", type=Path, default=shapes.OUT)
    args = parser.parse_args()
    console = json.loads((shapes.OUT / f"console-{args.reference}.json").read_text(encoding="utf-8"))
    lab.PORTS.update({name: (host + args.shift, guest) for name, (host, guest) in lab.PORTS.items()})
    file, source = args.out / f"history-{args.reference}.json", shapes.Source(args.lab)
    before = json.loads(file.read_text(encoding="utf-8"))["menus"] if args.only and file.exists() else {}
    try:
        source.start()
        found = {**before, **record(console["tree"], console["types"], source, args.only)}
    except (lab.LabError, OSError) as exc:
        print("FAIL", exc, file=sys.stderr)
        return 1
    finally:
        source.stop()
    file.write_text(json.dumps({"format": 1, "source": {"version": args.reference}, "menus": dict(sorted(found.items()))}, indent=1) + "\n",
                    encoding="utf-8", newline="\n")
    print(f"{len(found)} menus -> {file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
