#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Record the reference router's command tree and factory state as data.

The command tree comes from /console/inspect: every menu, command and argument with a
value kind, range and list of accepted words. Help prose is never stored. The factory
state is what each menu prints on a freshly installed router. See docs/REFERENCE-LAB.md.
"""
import argparse
import base64
import json
from pathlib import Path
import re
import socket
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reference_lab as lab

OUT = Path(__file__).resolve().parents[1] / "docs/reference"
# The inspector labels a value with one of these phrases. Each maps to our own kind name.
LABELS = {
    "integer number": "integer", "integer value": "integer", "decimal number": "decimal",
    "time interval": "time", "string value": "string", "filename": "file", "script": "script",
    "ip address": "ip", "ipv4 address": "ip", "ipv6 address": "ip6", "ip prefix": "ip-prefix",
    "ipv4 prefix": "ip-prefix", "ipv6 prefix": "ip6-prefix", "mac address": "mac",
    "date": "date", "time": "clock",
}
# Menus whose rows are text written by the vendor, by users or by the clock, not settings.
SKIP_STATE = ("log", "file", "console", "app", "certificate/builtin", "routing/stats", "system/default-configuration",
              "system/history", "system/script/job")
NODE = {"dir": "d", "path": "p", "cmd": "c"}
PRIVATE = {"software-id", "serial-number", "system-id"}
FAILED = "__reference_line_failed__"
SYNTAX = re.compile(r"\(line \d+ column \d+\)\s*$")
# A definition is kept only when it reads as a grammar. Sentences and elided lists are not.
PROSE = re.compile(r"[a-z]{3,} [a-z]{2,} [a-z]{2,}|\.\.\.$|^see documentation$")


def classify(syntax, completions):
    """Reduce inspector replies for one argument to a kind, ranges, type names and words."""
    symbols, grammar, labels = [], [], []
    for row in syntax:
        text = row.get("text", "").replace("\0", "").strip()
        if row.get("symbol-type") != "definition":
            # Explanations are prose except for a few fixed type phrases.
            if text.lower() in LABELS:
                labels.append(text.lower())
            continue
        if row.get("symbol") and row["symbol"] not in symbols:
            symbols.append(row["symbol"])
        note = re.search(r"\s{2,}\(([^()]*)\)$", text)
        if note:
            labels.append(note[1].lower())
            text = text[:note.start()].rstrip()
        if text.lower() in LABELS:
            labels.append(text.lower())
        elif text and len(text) <= 160 and text not in grammar and not PROSE.search(text):
            grammar.append(text)
    words = []
    for row in completions:
        if row.get("show") == "true" and row.get("style") != "syntax-meta" and row.get("completion", "").strip():
            if row["completion"] not in words:
                words.append(row["completion"])
    kind = next((LABELS[label] for label in labels if label in LABELS), None)
    if kind is None and words:
        kind = "bool" if set(words) <= {"yes", "no"} else "words"
    record = {"k": kind or "any"}
    ranges = [g for g in grammar if re.fullmatch(r"-?[\w:.]*\.\.-?[\w:.]*", g)]
    if ranges:
        record["r"] = ranges
    rest = [g for g in grammar if g not in ranges]
    if rest:
        record["g"] = rest[:6]
    if symbols:
        record["s"] = symbols[:6]
    if words and kind != "bool":
        record["w"] = words[:1000]
    return record


def walk(api):
    """Return {path tuple: node type} for the whole tree, in breadth-first order."""
    nodes, queue = {}, [()]
    for path in queue:
        try:
            rows = api.call("/console/inspect", request="child", **({"path": ",".join(path)} if path else {}))
        except lab.ApiError:
            continue
        for row in rows:
            child = path + (row.get("name", ""),)
            if row.get("type") != "child" or not child[-1] or child in nodes or len(child) > 12:
                continue
            nodes[child] = row["node-type"]
            if row["node-type"] != "arg":
                queue.append(child)
    return nodes


def inventory(api):
    nodes = walk(api)
    types, index, tree = [], {}, {}
    counts = {"dir": 0, "path": 0, "cmd": 0, "arg": 0}
    for path, kind in nodes.items():
        counts[kind] = counts.get(kind, 0) + 1
        parent = tree
        for part in path[:-1]:
            parent = parent[part]
        if kind != "arg":
            parent[path[-1]] = {"_": NODE.get(kind, kind)}
            continue
        try:
            syntax = api.call("/console/inspect", request="syntax", path=",".join(path))
        except lab.ApiError:
            syntax = []
        try:
            line = "/" + " ".join(path[:-1]) + " " + path[-1] + "="
            completions = api.call("/console/inspect", request="completion", input=line)
        except lab.ApiError:
            completions = []
        record = classify(syntax, completions)
        key = json.dumps(record, sort_keys=True)
        if key not in index:
            index[key] = len(types)
            types.append(record)
        parent[path[-1]] = index[key]
    return {"counts": counts, "types": types, "tree": tree}


def menus(tree, prefix=()):
    """Yield (path, node) for every menu that has commands."""
    for name, node in tree.items():
        if name == "_" or not isinstance(node, dict) or node.get("_") == "c":
            continue
        path = prefix + (name,)
        if any(isinstance(child, dict) and child.get("_") == "c" for child in node.values()):
            yield path, node
        yield from menus(node, path)


def commands(node):
    return sorted(name for name, child in node.items() if isinstance(child, dict) and child.get("_") == "c")


def arguments(node, command):
    """Return {argument: type index} of one command of a menu node."""
    return {name: value for name, value in node.get(command, {}).items() if name != "_"}


def skipped(name):
    return any(name == menu or name.startswith(menu + "/") for menu in SKIP_STATE)


def _rows(rows):
    """Bound a listing. A value that names this one installation is not recorded."""
    return [{key: "<varies>" if key in PRIVATE else value if len(value) <= 200 else f"<{len(value)} characters>"
             for key, value in row.items()} for row in rows[:64]]


def execute(api, line):
    """Run one console line through the API. Return its output and whether it failed."""
    script = ":do {" + line + "} on-error={:put " + FAILED + "}"
    text = api.call("/execute", script=script, **{"as-string": ""})[0].get("ret", "")
    text = "\n".join(part.rstrip() for part in text.replace("\r", "").split("\n"))
    # An export starts with the time and an installation identifier.
    text = "\n".join(part for part in text.split("\n") if not part.startswith("#")).strip("\n")
    failed = FAILED in text or bool(SYNTAX.search(text))
    return text.replace(FAILED, "").strip("\n")[:20000], failed


def rest(name, port=lab.PORTS["www"][0]):
    """GET one menu over REST. Return the status, the JSON shape and the rows."""
    request = urllib.request.Request(f"http://127.0.0.1:{port}/rest/{name}",
                                     headers={"Authorization": "Basic " + base64.b64encode(b"admin:").decode()})
    try:
        with urllib.request.urlopen(request, timeout=8) as reply:
            body = json.loads(reply.read(4 << 20))
            status = reply.status
    except urllib.error.HTTPError as exc:
        return {"status": exc.code}
    except (OSError, ValueError):
        return {"status": 0}
    kind = "list" if isinstance(body, list) else "object"
    rows = body if isinstance(body, list) else [body]
    return {"status": status, "kind": kind, "rows": _rows([row for row in rows if isinstance(row, dict)])}


def state(tree, connect):
    """Ask every menu for its rows, its console listing, its export and its REST reply."""
    api, result = connect(), {}
    for path, node in menus(tree):
        name = "/".join(path)
        if "print" not in node or skipped(name):
            continue
        entry = result[name] = {"rows": None, "table": "add" in node or "remove" in node}
        line = "/" + " ".join(path)
        try:
            entry["rows"] = _rows(api.call("/" + name + "/print"))
            text, failed = execute(api, line + " print")
            entry["print"] = None if failed else text
            if "export" in node:
                text, failed = execute(api, line + " export verbose")
                entry["export"] = None if failed else text
        except lab.ApiError:
            pass
        except (OSError, lab.LabError):
            # A listing that never ends. Start a new session and move on.
            api.close()
            api = connect()
        answer = rest(name)
        if "rows" in answer and answer["rows"] == entry["rows"]:
            del answer["rows"]
        entry["rest"] = answer
    api.close()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lab", type=Path, default=lab.LAB)
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    try:
        record = json.loads((args.lab / "lab.json").read_text())
        with lab.running(args.lab) as router:
            api = router.api()
            started = time.monotonic()
            data = inventory(api)
            api.close()

            def connect():
                session = router.api()
                session.sock.settimeout(8)
                return session
            rows = state(data["tree"], connect)
    except (lab.LabError, FileNotFoundError, socket.timeout) as exc:
        print("FAIL", exc, file=sys.stderr)
        return 1
    version = record["version"].split()[0]
    source = {"product": "RouterOS", "version": record["version"], "architecture": record["architecture"],
              "packages": record["active-packages"], "iso-sha256": record["iso-sha256"],
              "captured": time.strftime("%Y-%m-%d"), "added-configuration": record["added-configuration"]}
    args.out.mkdir(parents=True, exist_ok=True)
    tree_file = args.out / f"console-{version}.json"
    tree_file.write_text(json.dumps({"format": 1, "source": source, **data}, separators=(",", ":"), sort_keys=True) + "\n")
    state_file = args.out / f"state-{version}.json"
    state_file.write_text(json.dumps({"format": 1, "source": source, "menus": rows}, indent=0, sort_keys=True) + "\n")
    listed = sum(value["rows"] is not None for value in rows.values())
    print(f"{data['counts']} in {time.monotonic() - started:.0f}s")
    print(f"{len(data['types'])} distinct argument types -> {tree_file} ({tree_file.stat().st_size // 1024} KiB)")
    print(f"{listed} of {len(rows)} menus listed -> {state_file} ({state_file.stat().st_size // 1024} KiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
