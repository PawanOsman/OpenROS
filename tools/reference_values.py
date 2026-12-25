#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Record what a script reads from each property of the reference router.

A listing writes mtu=auto and loop-protect-send-interval=5s, while a script reads the number 0 and the time 00:00:05.
This tool adds an item to every menu that takes one, gives its properties value after value, and keeps for each the
value a listing writes and the type and text a script reads. Other menus are read as they are. The item is removed
again, and the lab router forgets everything when it stops. See docs/REFERENCE-LAB.md.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reference_inventory as inventory
import reference_lab as lab
import reference_shapes as shapes

END, NEXT = "\x02", "\x01"
# Interfaces the lab is reached over, and values that would lock the recording out.
NEVER = {"ether1", "all"}
READ = ':foreach k,v in=[%s] do={:local t [:typeof $v]; :if ($t="array") do={:set t ("array:" . [:typeof ($v->0)])}; :put ("$k\\01$t\\01" . [:tostr $v] . "\\02")}'


def samples(api, name, number=None):
    """[(property, what a listing writes, type, text)] of an item, or of a menu with settings."""
    line = "/" + name.replace("/", " ")
    rows = api.call(f"/{name}/print")
    row = next((row for row in rows if number is None or row.get(".id") == number), {})
    said = shapes.listing(api, READ % (f"{line} get" + (f" {number}" if number else ""))) or ""
    found = []
    for part in said.split(END):
        fields = part.strip("\n").split(NEXT)
        if len(fields) == 3 and fields[0] not in (".id", ".nextid"):
            found.append((fields[0], row.get(fields[0]), fields[1], fields[2]))
    return found


def keep(values, found):
    for key, written, kind, text in found:
        if key in inventory.PRIVATE or len(text) > 200:
            continue
        entry = [written, kind, text]
        known = values.setdefault(key, [])
        if kind == "str" and written == text and any(kind == "str" and written == text for written, kind, text in known):
            # One plain text says as much as twenty.
            continue
        if entry not in known and len(known) < 24:
            known.append(entry)


def fill(menu, number, values):
    """Give every property one value after the other. All properties change in one round, and then the item is read."""
    wanted = {}
    for key in menu.sets:
        if key in shapes.SELECTORS or key in ("disabled", "comment"):
            continue
        record = menu.types[menu.sets[key]]
        words = [word for word in record.get("w", ()) if word and not word.startswith("!")][:10]
        given = list(dict.fromkeys(words + shapes.candidates(key, record)[:6]))
        wanted[key] = [value for value in given if value not in NEVER]
    for turn in range(max(map(len, wanted.values()), default=0)):
        taken = False
        for key, given in wanted.items():
            if turn < len(given):
                try:
                    menu.api.call(f"/{menu.name}/set", **{".id": number, key: given[turn]})
                    taken = True
                except lab.ApiError:
                    continue
        if taken:
            keep(values, samples(menu.api, menu.name, number))


def record(tree, types, source, names):
    menus = {}
    for path, node in inventory.menus(tree):
        name = "/".join(path)
        if name not in names or "print" not in node:
            continue
        values = {}
        try:
            rows = source.api.call(f"/{name}/print")
            for row in rows[:6]:
                keep(values, samples(source.api, name, row.get(".id")))
            if "add" in node and not shapes.closed(name) and not inventory.skipped(name):
                menu = shapes.Menu(source.api, name, node, types)
                number, given, _ = menu.add(shapes.GIVEN.get(name))
                if number is None and name in shapes.GIVEN:
                    number, given, _ = menu.add()
                if number is not None:
                    try:
                        keep(values, samples(source.api, name, number))
                        fill(menu, number, values)
                    finally:
                        try:
                            source.api.call(f"/{name}/remove", **{".id": number})
                        except lab.ApiError:
                            pass
        except lab.ApiError as exc:
            print(f"{name}: {str(exc).splitlines()[0]}", file=sys.stderr)
        except (OSError, lab.LabError):
            print(f"{name}: no answer", file=sys.stderr, flush=True)
            source.again()
        if values:
            menus[name] = values
    return menus


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lab", type=Path, default=lab.LAB)
    parser.add_argument("--reference", default="7.24.8", help="the recorded reference version")
    parser.add_argument("--shift", type=int, default=0, help="add this to the lab's ports, to run beside a lab router")
    parser.add_argument("--jobs", type=int, default=6, help="lab routers to run at the same time")
    parser.add_argument("--part", help=argparse.SUPPRESS)
    parser.add_argument("--only", action="append", help="record this menu and the ones under it again, and keep the rest. May be repeated")
    parser.add_argument("--out", type=Path, default=shapes.OUT)
    args = parser.parse_args()
    console = json.loads((shapes.OUT / f"console-{args.reference}.json").read_text(encoding="utf-8"))
    names = ["/".join(path) for path, node in inventory.menus(console["tree"]) if "print" in node]
    if args.only:
        names = [name for name in names if any((name + "/").startswith(only.strip("/") + "/") for only in args.only)]
    if args.part:
        at, count = map(int, args.part.split("/"))
        lab.PORTS.update({name: (host + args.shift, guest) for name, (host, guest) in lab.PORTS.items()})
        source = shapes.Source(args.lab)
        try:
            source.start()
            print(json.dumps(record(console["tree"], console["types"], source, set(names[at::count]))))
        finally:
            source.stop()
        return 0

    started, jobs = time.monotonic(), min(args.jobs, len(names))

    def run(at):
        command = [sys.executable, __file__, "--lab", args.lab, "--reference", args.reference, "--shift", str(args.shift + at * 40), "--part", f"{at}/{jobs}"]
        for only in args.only or ():
            command += ["--only", only]
        return json.loads(subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout.splitlines()[-1])

    file = args.out / f"values-{args.reference}.json"
    menus = json.loads(file.read_text(encoding="utf-8"))["menus"] if args.only and file.exists() else {}
    with ThreadPoolExecutor(jobs) as pool:
        for part in pool.map(run, range(jobs)):
            menus.update(part)
    file.write_text(json.dumps({"format": 1, "source": console["source"], "menus": menus}, indent=0, sort_keys=True) + "\n")
    print(f"{len(menus)} menus, {sum(map(len, menus.values()))} properties in {time.monotonic() - started:.0f}s -> {file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
