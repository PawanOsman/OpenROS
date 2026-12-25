#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Record how the reference refuses a wrong value of each property.

    python3 tools/reference_refusals.py [--shift 9000] [--port 18728] [--taken]

Every property of the add and set commands gets a name that nothing has, an empty text, a number that is too large
and a name with a dash in it, which some take for a range. An argument that does not exist follows, so each command fails on any router and changes nothing. The error
says whether the value was taken: then it is about that argument. The console refuses some values before it runs a
command, so it is asked for the first value as well.

The texts go to docs/reference/refusals-<version>.json, each once and with {} for the name of the property. An
entry has the numbers of the texts for the four values and for the console, and null for a value that was taken.
The last number is where the console's error is, counted from the start of the value. After it come words that are
taken and that the console does not offer.
With --port it asks a lab router that runs already.

With --taken it records what a menu says when the name of a new item is taken. That adds an item to each menu whose
items have names, with what reference_shapes.py found that it needs, adds it again and removes it. The first name is
the one of a port, so that no interface is made.
"""
import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reference_shapes as shapes

lab, inventory = shapes.lab, shapes.inventory
VALUES = ("zznosuch", "", "99999999999999999999", "zz-nosuch")
GUARD = "zz-no-such-argument"
# What often stands for no value or for the usual one.
USUAL = ("none", "auto", "any", "all", "default", "disabled", "unlimited", "yes", "no", "static", "dynamic", "manual", "never", "main", "self", "inherit")
# Accounts, and what the router writes down.
APART = re.compile(r"ppp|radius|disk|container|app|special-login|tr069|iot|port|system/(console|ups)|tool/calea|.*user")
LEFT = re.compile(r"user|user/.*|log|system/logging(/.*)?|ip/smb/users|ip/ssh|password")


def answer(api, line, **values):
    """The text of the error about the first value, or None when the reference took it."""
    try:
        api.call(line, **values, **{GUARD: "1"})
    except lab.ApiError as exc:
        text = str(exc).replace("\r\n", "\n")
        return None if GUARD in text else text
    raise SystemExit(f"{line} took an argument that does not exist. Stopped, so that nothing is changed")


def typed(api, name, verb, key, several):
    """What the console says about the value before it runs the command, and where in the value. several: the API gives an
    error for each kind of value. Then only whether the console names the command in each of them."""
    line = f"/{name.replace('/', ' ')} {verb} {key}="
    try:
        text = "".join(row.get("ret", "") for row in api.call(
            "/execute", script=line + VALUES[0] + ("" if several else f" {GUARD}=1"), **{"as-string": ""}))
    except lab.ApiError as exc:
        text = str(exc)
    if several and "\n" in text:
        return None, int(text.endswith("; line 1)"))
    found = re.fullmatch(r"(.*) \(line 1 column (\d+)\)\s*", text, re.S)
    return (found[1], int(found[2]) - len(line) - 1) if found and GUARD not in text else (None, 0)


def record(console, api):
    texts, found = [], {}

    def number(text, key):
        if text is None:
            return None
        text = re.sub(rf"(?<![\w.-]){re.escape(key)}(?![\w.-])", "{}", text)
        if text not in texts:
            texts.append(text)
        return texts.index(text)

    for path, node in inventory.menus(console["tree"]):
        name = "/".join(path)
        verb = next((verb for verb in ("add", "set") if verb in node), None)
        if not verb or "print" not in node or LEFT.fullmatch(name) or inventory.skipped(name):
            continue
        for key in inventory.arguments(node, verb):
            if key not in shapes.SELECTORS and key != "_":
                line, offered = f"/{name}/{verb}", console["types"][node[verb][key]].get("w", ())
                said = [answer(api, line, **{key: value}) for value in VALUES]
                text, at = typed(api, name, verb, key, "\n" in (said[0] or ""))
                more = [word for word in USUAL if word not in offered and answer(api, line, **{key: word}) is None] if (
                    said[0] and "yes or no" not in said[0]) else []
                found.setdefault(name, {})[key] = [*(number(text, key) for text in said), number(text, key), at, *more]
    return {"format": 1, "values": VALUES, "texts": texts, "menus": dict(sorted(found.items()))}


def taken(console, api):
    """{menu: the text for a name that another item has, with {} for the name}."""
    layout, found = json.loads((shapes.OUT / "shapes-7.24.8.json").read_text(encoding="utf-8"))["menus"], {}
    for path, node in inventory.menus(console["tree"]):
        name, given = "/".join(path), dict(layout.get("/".join(path), {}).get("given", {}))
        if "name" not in node.get("add", {}) or LEFT.fullmatch(name) or APART.match(name):
            continue
        for title in ("ether1", VALUES[0]):
            given = {key: "ether1" if key == "interface" else value for key, value in given.items()} | {"name": title}
            numbers = []
            try:
                for _ in range(2):
                    numbers.append(api.call(f"/{name}/add", **given)[0]["ret"])
            except lab.ApiError as exc:
                if numbers or str(exc).endswith("with name ether1"):
                    found[name] = str(exc).replace(title, "{}")
            for number in numbers:
                try:
                    api.call(f"/{name}/remove", **{".id": number})
                except lab.ApiError as exc:
                    print(f"{name}: {exc}", file=sys.stderr)
            if name in found or len(numbers) == 2:
                break
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lab", type=Path, default=lab.LAB)
    parser.add_argument("--reference", default="7.24.8", help="the recorded reference version")
    parser.add_argument("--shift", type=int, default=0, help="add this to the lab's ports, to run beside a lab router")
    parser.add_argument("--port", type=int, help="the API port of a lab router that runs already")
    parser.add_argument("--taken", action="store_true", help="record the texts for a name that is taken, and keep the rest")
    parser.add_argument("--out", type=Path, default=shapes.OUT)
    args = parser.parse_args()
    console = json.loads((shapes.OUT / f"console-{args.reference}.json").read_text(encoding="utf-8"))
    file = args.out / f"refusals-{args.reference}.json"
    before = json.loads(file.read_text(encoding="utf-8")) if file.exists() else {}

    def ask(api):
        return {**before, "taken": taken(console, api)} if args.taken else {**record(console, api), "taken": before.get("taken", {})}

    if args.port:
        found = ask(lab.Api(args.port))
    else:
        lab.PORTS.update({name: (host + args.shift, guest) for name, (host, guest) in lab.PORTS.items()})
        source = shapes.Source(args.lab)
        try:
            source.start()
            found = ask(source.api)
        except (lab.LabError, OSError) as exc:
            print("FAIL", exc, file=sys.stderr)
            return 1
        finally:
            source.stop()
    lines = ",\n".join(f" {json.dumps(name)}: {json.dumps(entry, separators=(',', ':'))}" for name, entry in found["menus"].items())
    head = json.dumps({key: value for key, value in found.items() if key != "menus"}, indent=1)
    file.write_text(head[:-2] + ',\n "menus": {\n' + lines + "\n }\n}\n", encoding="utf-8", newline="\n")
    print(f"{sum(map(len, found['menus'].values()))} properties, {len(found['texts'])} texts -> {file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
