#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Compare what a WinBox client is given by the reference router and by OpenROS.

WinBox draws its menu, windows, tabs and fields from descriptions the router serves, and then
asks the router for the data of each tab. This tool fetches both from the two routers over the
WinBox protocol and scores where they differ. Nothing the reference serves is written to the
repository: the score holds names and counts. See docs/REFERENCE-LAB.md.

The reference is the lab router. One that is already running is used, otherwise it is started
for the run. OpenROS must be running with its WinBox port reachable, as the README describes
under "Connect with WinBox".
"""
import argparse
from collections import Counter, OrderedDict, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from functools import lru_cache
import gzip
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "rootfs/usr/local/bin")]
import reference_lab as lab
from openros_winbox_codec import M2, T_BOOL, T_DWORD, T_DWORD_ARRAY, T_STRING

REFERENCE = ROOT / "docs/reference"
LIST, ITEM_GET, ROWS, ERRNO, ERRSTR, REQID = 0xFE0004, 0xFE000D, 0xFE0002, 0xFF0008, 0xFF0009, 0xFF0006
START = (("login", [13, 4], 7), ("session", [120], 5), ("resource", [24, 2], ITEM_GET))
COLUMNS = ("enable", "comment", "dynamic", "invalid", "default", "builtin")
COMMANDS = ("doit", "action", "query", "setup")


@lru_cache(maxsize=None)
def _module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def literals(text):
    """Read a window description as data. It is never evaluated."""
    return _module("iso_catalog", ROOT / "tools/iso-catalog.py").literals(text)


class Session:
    """One WinBox session. The client is the test client of the WinBox image suite."""

    def __init__(self, host, port, password):
        client = _module("wb_client2", ROOT.parent / "wb_client2.py")
        self.client = client.Client(host, port, "admin", password)
        self.client.s.settimeout(20)
        self.client.handshake()
        self.count = 0

    def ask(self, to, command, *extra):
        self.count += 1
        message = M2()
        message.add(T_DWORD, 0xFF0007, command).add(T_DWORD_ARRAY, 0xFF0001, list(to))
        message.add(T_DWORD_ARRAY, 0xFF0002, [0, 1]).add(T_DWORD, REQID, self.count).add(T_BOOL, 0xFF0005, True)
        for item in extra:
            message.add(*item)
        self.client.s.sendall(self.client.encrypt(message.serialize()))
        while True:
            reply = M2.parse(self.client.decrypt(self.client.read_frame()))
            if reply.get(REQID) == self.count:
                return reply

    def fetch(self, name):
        reply = self.ask([2, 2], 7, (T_STRING, 1, name))
        size, handle = reply.get(2), reply.get(0xFE0001)
        if reply.get(ERRNO) or size is None:
            return None
        data = b""
        while len(data) < size:
            chunk = self.ask([2, 2], 4, (T_DWORD, 0xFE0001, handle or 0), (T_DWORD, 2, 32768)).get(3)
            if not chunk:
                break
            data += chunk
        return data


def plain(value):
    if isinstance(value, M2):
        return {f"{kind >> 24:02x}:{name:06x}": plain(item) for kind, name, item in value.items}
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    if isinstance(value, list):
        return [plain(item) for item in value]
    return value


def flat(values, prefix=""):
    """The values of a reply by identifier, without the routing fields every reply carries."""
    found = {}
    for key, value in values.items():
        if key[3:5] == "ff":
            continue
        if isinstance(value, dict):
            found.update(flat(value, prefix + key + "/"))
        else:
            found[prefix + key] = value
    return found


def capture(session):
    """What WinBox fetches when it connects: the first replies, the file list and each window file."""
    start = {label: plain(session.ask(to, command)) for label, to, command in START}
    listing = (session.fetch("list") or b"").decode("ascii", "replace")
    files, windows = {}, []
    for name, unique in re.findall(r'name: "([^"]+)", unique: "([^"]+)"', listing):
        data = next((found for found in map(session.fetch, (unique + ".gz", unique, name + ".gz", name)) if found), None)
        if data is None:
            continue
        try:
            data = gzip.decompress(data)
        except OSError:
            pass
        files[name] = data
        for entry in literals(data.decode("utf-8", "replace")):
            windows.append({**entry, "file": name})
    return {"start": start, "files": files, "windows": windows}


def title(node):
    return str(node.get("name", node.get("title", "")))


def window_key(entry):
    return "/".join(part for part in (str(entry.get("group", "")), title(entry)) if part)


def caption(tab):
    """The caption WinBox shows on a tab."""
    return str(tab.get("title") or tab.get("name") or "")


def tabs(entry):
    found = OrderedDict()
    for tab in entry.get("c") or []:
        if not isinstance(tab, dict):
            continue
        name = caption(tab) or "(unnamed %s)" % "/".join(str(part) for part in tab.get("path") or [])
        while name in found:
            name += " (again)"
        found[name] = tab
    return found


def fields(node, found=None):
    """Every field below a tab by its wire identifier, and the standard columns it has."""
    found = OrderedDict() if found is None else found
    for child in node.get("c") or []:
        if not isinstance(child, dict):
            continue
        kind = str(child.get("type", ""))
        if "id" in child:
            found.setdefault(str(child["id"]), child)
        elif kind in COLUMNS:
            found.setdefault("<" + kind + ">", child)
        fields(child, found)
    return found


def holds(condition, capabilities):
    """Whether a menu condition is true on an x86 router. None when the condition is of an unknown kind."""
    kind = condition.get("type")
    if kind == "not":
        inner = holds(condition["pred"], capabilities)
        return None if inner is None else not inner
    if kind == "or":
        answers = [holds(inner, capabilities) for inner in condition["pred"]]
        return True if True in answers else None if None in answers else False
    if kind == "syscap":
        bit = int(condition["value"])
        return bit // 32 < len(capabilities) and bool(capabilities[bit // 32] >> (bit % 32) & 1)
    if kind == "arch":
        return condition["value"] in ("i386", "x86", "x86_64")
    if kind == "board":
        return condition["value"] == "x86"
    return None


def hidden(entry, capabilities):
    """Why WinBox leaves an entry out of the menu, or None when it lists it."""
    if "name" not in entry:
        return "no menu name"
    if entry.get("nonpublic"):
        return "not public"
    if "pred" in entry and holds(entry["pred"], capabilities) is False:
        return "not on x86"
    return None


def keyed(value):
    """The same value with text for keys: the reference numbers a map's keys, JSON writes them as text."""
    if isinstance(value, dict):
        return {str(key): keyed(item) for key, item in value.items()}
    return [keyed(item) for item in value] if isinstance(value, list) else value


def bare(node):
    return {key: keyed(value) for key, value in node.items() if key != "c"}


def compare(reference, ours):
    """Score the window descriptions. Returns the windows by name and the totals."""
    capabilities = (reference["start"]["login"].get("28:000028") or {}).get("88:00006d") or []
    theirs = OrderedDict((window_key(entry), entry) for entry in reference["windows"])
    mine = OrderedDict((window_key(entry), entry) for entry in ours["windows"])
    total, windows = Counter(), {}
    menu = {"missing": [], "openros-only": sorted(set(mine) - set(theirs)), "hidden-on-reference": []}
    for name, entry in theirs.items():
        reason = hidden(entry, capabilities)
        total["windows"] += 1
        total["menu entries the reference lists"] += reason is None
        other = mine.get(name)
        if other is None:
            menu["missing"].append(name)
        elif reason and "name" in other and not other.get("nonpublic") and "pred" not in other:
            menu["hidden-on-reference"].append([name, reason])
        row = windows[name] = {"tabs": [0, 0, 0], "fields": [0, 0, 0], "missing-tabs": [], "extra-tabs": [],
                               "other-kind": [], "details": {}}
        their_tabs, my_tabs = tabs(entry), tabs(other) if other else {}
        row["extra-tabs"] = [tab for tab in my_tabs if tab not in their_tabs]
        for tab, node in their_tabs.items():
            kind = str(node.get("type"))
            total["tabs"] += 1
            total["commands"] += kind in COMMANDS
            row["tabs"][0] += 1
            if tab not in my_tabs:
                row["missing-tabs"].append([tab, kind])
                total["fields in missing tabs"] += len(fields(node))
                continue
            match = my_tabs[tab]
            wanted, got = fields(node), fields(match)
            both = [ident for ident in wanted if ident in got]
            same = [ident for ident in both if bare(wanted[ident]) == bare(got[ident])]
            row["tabs"][1] += 1
            row["fields"] = [row["fields"][0] + len(wanted), row["fields"][1] + len(both), row["fields"][2] + len(same)]
            if kind != str(match.get("type")):
                row["other-kind"].append([tab, kind, str(match.get("type"))])
            elif kind in COMMANDS:
                total["commands of the same kind"] += 1
            total["tabs with another data path"] += node.get("path") != match.get("path")
            equal = len(both) == len(wanted) == len(got) and kind == str(match.get("type")) and node.get("path") == match.get("path")
            row["tabs"][2] += equal
            total["tabs identical"] += equal and len(same) == len(wanted) and bare(node) == bare(match)
            row["details"][tab] = {
                "kind": [kind, str(match.get("type"))], "path": [node.get("path"), match.get("path")],
                "missing": [[ident, title(wanted[ident]), str(wanted[ident].get("type"))] for ident in wanted if ident not in got],
                "extra": [[ident, title(got[ident])] for ident in got if ident not in wanted],
                "relabelled": [[ident, title(wanted[ident]), title(got[ident])] for ident in both
                               if title(wanted[ident]) != title(got[ident])],
                "attributes": sorted(key for key in set(node) | set(match) if key != "c" and node.get(key) != match.get(key))}
        for key, index in (("tabs on both", 1), ("tabs with the same fields", 2)):
            total[key] += row["tabs"][index]
        total["tabs missing"] += len(row["missing-tabs"])
        total["tabs only OpenROS has"] += len(row["extra-tabs"])
        total["tabs of another kind"] += len(row["other-kind"])
        for key, index in (("fields", 0), ("fields with the same identifier", 1), ("fields identical", 2)):
            total[key] += row["fields"][index]
    total["windows on both"] = total["windows"] - len(menu["missing"])
    return {"menu": menu, "windows": windows, "totals": dict(total)}


def answer(session, path, kind):
    """A tab's data as WinBox asks for it when the tab opens."""
    reply = session.ask(path, LIST if kind == "map" else ITEM_GET)
    if reply.get(ERRNO):
        return None
    if kind == "map":
        rows = reply.get(ROWS) or []
        return {"rows": len(rows), "ids": {f"{k >> 24:02x}:{n:06x}" for row in rows for k, n, _ in row.items}, "values": {}}
    values = {key: value for key, value in plain(reply).items() if key[3:5] not in ("ff", "fe")}
    return {"rows": 1, "ids": set(values), "values": values}


def answers(connect, questions):
    """{(side, path, kind): answer}, asked over a few sessions of each side at a time. Each path is asked once.

    The reference never answers some paths. That ends the session, not the comparison."""
    queues = {side: deque(sorted({q for q in questions if q[0] == side})) for side in {q[0] for q in questions}}
    found = {}

    def work(side):
        session, again = None, set()
        while True:
            try:
                question = queues[side].popleft()
            except IndexError:
                return
            try:
                if session is None:
                    session = connect(side)
                    session.client.s.settimeout(8)
                found[question] = answer(session, question[1], question[2])
            except TimeoutError:
                session = None
            except (OSError, EOFError, ValueError, AssertionError):
                session = None
                if question not in again:
                    again.add(question)
                    queues[side].append(question)
    with ThreadPoolExecutor(8) as pool:
        for task in [pool.submit(work, side) for side in queues for _ in range(4)]:
            task.result()
    return found


def probe(connect, reference, ours):
    """Ask both routers for the data of every table and settings tab the reference describes."""
    mine = {window_key(entry): tabs(entry) for entry in ours["windows"]}
    total, asked = Counter(), []
    # A window described twice counts once, as in the comparison of the descriptions.
    for entry in OrderedDict((window_key(entry), entry) for entry in reference["windows"]).values():
        for name, tab in tabs(entry).items():
            kind, path = str(tab.get("type")), tab.get("path")
            if kind not in ("map", "item") or not isinstance(path, list) or not path:
                continue
            match = mine.get(window_key(entry), {}).get(name) or {}
            other_kind = str(match.get("type")) if str(match.get("type")) in ("map", "item") else kind
            asked.append((("reference", tuple(path), kind), ("openros", tuple(match.get("path") or path), other_kind)))
    found = answers(connect, [question for pair in asked for question in pair])
    for theirs, own in asked:
        wanted, got = found.get(theirs), found.get(own)
        if wanted is None:
            continue
        total["tabs the reference has data for"] += 1
        if got is None:
            continue
        total["tabs OpenROS answers"] += 1
        total["tabs with the same number of rows"] += wanted["rows"] == got["rows"]
        if wanted["rows"] and got["rows"]:
            total["value identifiers"] += len(wanted["ids"])
            total["value identifiers OpenROS sends"] += len(wanted["ids"] & got["ids"])
            total["settings values"] += len(wanted["values"])
            total["settings values equal"] += sum(1 for key, value in wanted["values"].items()
                                                  if got["values"].get(key, wanted) == value)
    return dict(total)


def session_score(reference, ours):
    score = {}
    for label, _, _ in START:
        wanted, got = flat(reference["start"][label]), flat(ours["start"][label])
        score[label] = [sum(1 for key, value in wanted.items() if got.get(key, wanted) == value), len(wanted)]
    return score


def markdown(result):
    total, data = result["totals"], result["data"]
    lines = [f"# WinBox: OpenROS {result['openros']} against RouterOS {result['reference']}", "",
             "Generated by `tools/reference_winbox.py`. The checks are described in [the lab guide](../REFERENCE-LAB.md).", "",
             "| Check | Reference | OpenROS |", "| --- | ---: | ---: |",
             f"| Windows | {total['windows']} | {total['windows on both']} |",
             f"| Tabs with the same caption | {total['tabs']} | {total['tabs on both']} |",
             f"| Tabs with the same kind, data path and fields | {total['tabs']} | {total.get('tabs with the same fields', 0)} |",
             f"| Commands (run, action, query and setup tabs) of the same kind | {total.get('commands', 0)} | {total.get('commands of the same kind', 0)} |",
             f"| Fields with the same identifier, in tabs both have | {total['fields']} | {total['fields with the same identifier']} |",
             f"| Fields equal in every attribute | {total['fields']} | {total.get('fields identical', 0)} |",
             f"| Tabs whose data request is answered | {data.get('tabs the reference has data for', 0)} | {data.get('tabs OpenROS answers', 0)} |",
             f"| Value identifiers in rows both routers have | {data.get('value identifiers', 0)} | {data.get('value identifiers OpenROS sends', 0)} |",
             f"| Settings values that are equal | {data.get('settings values', 0)} | {data.get('settings values equal', 0)} |"]
    for label, (equal, count) in result["session"].items():
        lines.append(f"| Values of the {label} reply | {count} | {equal} |")
    menu = result["menu"]
    lines += ["", f"Tabs only OpenROS has: {total.get('tabs only OpenROS has', 0)}. "
              f"Tabs of another kind: {total.get('tabs of another kind', 0)}. "
              f"Tabs with another data path: {total.get('tabs with another data path', 0)}. "
              f"Fields in tabs OpenROS lacks: {total.get('fields in missing tabs', 0)}.", "",
              "Windows OpenROS lacks: " + (", ".join(menu["missing"]) or "none") + ".", "",
              "Windows only OpenROS has: " + (", ".join(menu["openros-only"]) or "none") + ".", "",
              "Menu entries OpenROS lists and the reference leaves out on x86: "
              + (", ".join(name for name, _ in menu["hidden-on-reference"]) or "none") + ".", "",
              "| Menu | Windows | Tabs | On both | Same fields | Fields | Same identifier | Identical |",
              "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    groups = defaultdict(lambda: [0] * 7)
    for name, row in result["windows"].items():
        group = groups[name.split("/")[0]]
        for index, value in enumerate([1, *row["tabs"], *row["fields"]]):
            group[index] += value
    for name, group in sorted(groups.items(), key=lambda item: -item[1][4]):
        lines.append(f"| {name} | " + " | ".join(str(value) for value in group) + " |")
    return "\n".join(lines)


def address(text):
    host, _, port = text.rpartition(":")
    return host or "127.0.0.1", int(port)


@contextmanager
def reference_router(where, folder):
    """Use the lab router that is running, or run it for the length of the block."""
    try:
        socket.create_connection(where, 2).close()
    except OSError:
        with lab.running(folder) as router:
            router.api().close()
            yield
        return
    yield


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--openros", type=address, default=("127.0.0.1", 18291), help="host:port of OpenROS's WinBox service")
    parser.add_argument("--password-file", type=Path, required=True, help="a file with the OpenROS admin password")
    parser.add_argument("--reference", type=address, default=("127.0.0.1", lab.PORTS["winbox"][0]))
    parser.add_argument("--lab", type=Path, default=lab.LAB)
    parser.add_argument("--only", help="print every difference of one window, such as IP/Firewall, and write nothing")
    parser.add_argument("--keep", type=Path, help="keep the fetched files in this folder, outside the repository")
    parser.add_argument("--out", type=Path, default=REFERENCE)
    args = parser.parse_args()
    if args.keep and ROOT.parent in args.keep.resolve().parents:
        parser.error("Keep the fetched files outside the repository.")
    sides = {"reference": (*args.reference, ""), "openros": (*args.openros, args.password_file.read_text().strip())}

    def connect(side):
        session = Session(*sides[side])
        for _, to, command in START[:2]:
            session.ask(to, command)
        return session

    try:
        with reference_router(args.reference, args.lab):
            reference, ours = capture(Session(*sides["reference"])), capture(Session(*sides["openros"]))
            result = compare(reference, ours)
            result["data"] = {} if args.only else probe(connect, reference, ours)
    except (lab.LabError, OSError, EOFError, AssertionError, ImportError) as exc:
        print("FAIL", exc, file=sys.stderr)
        return 1
    for side, taken in (("reference", reference), ("openros", ours)):
        for name, data in (taken["files"] if args.keep else {}).items():
            (args.keep / side).mkdir(parents=True, exist_ok=True)
            (args.keep / side / name).write_bytes(data)
    if args.only:
        row = result["windows"].get(args.only)
        if row is None:
            parser.error("No such window. Windows: " + ", ".join(result["windows"]))
        print(f"{args.only}: tabs {row['tabs']}, fields {row['fields']}")
        print("  tabs OpenROS lacks:", row["missing-tabs"], "\n  tabs only OpenROS has:", row["extra-tabs"])
        for tab, detail in row["details"].items():
            print(f"\n  {tab}: kind {detail['kind']}, data path {detail['path']}, attributes that differ {detail['attributes']}")
            for key in ("missing", "extra", "relabelled"):
                for item in detail[key]:
                    print(f"    {key}:", *item)
        return 0
    version = str(ours["start"]["resource"].get("20:000016", "")).split(" ")[0] or "unknown"
    for row in result["windows"].values():
        del row["details"]
    result.update({"reference": "7.24.8", "openros": version, "session": session_score(reference, ours)})
    table = markdown(result)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / f"winbox-openros-{version}.json").write_text(
        json.dumps(result, indent=0, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    (args.out / f"winbox-openros-{version}.md").write_text(table + "\n", encoding="utf-8")
    print(table)
    return 0


if __name__ == "__main__":
    sys.exit(main())
