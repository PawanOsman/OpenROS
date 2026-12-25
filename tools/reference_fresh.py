#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Record the values a new item starts with in the windows of WinBox and WebFig.

Both clients ask the router for them when somebody opens a "New" window: a list that is asked
for with bit 0x20000000 carries one message with the usual value of each field. This tool asks
the reference for every table OpenROS has a window for and writes openros_fresh.json, which
OpenROS answers from. Numbers of items, such as the profile "default", become names, because
an item has another number on each router. See docs/REFERENCE-LAB.md.

--review lists the values that differ from what the console of OpenROS gives a new item.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "rootfs/usr/local/bin")]
import openros_webfig as webfig
import openros_winbox_forms as forms
from openros_winbox_codec import T_DWORD
import reference_lab as lab
import reference_winbox as client

OUT = ROOT / "rootfs/usr/local/bin/openros_fresh.json"
MODEL = ROOT / "rootfs/usr/local/bin/openros_model.json"
NONE, ASKS, FRESH = 0xFFFFFFFF, 0x20000000, "mfe001d"
# Texts that say something. Any other text of the reference is its own.
TEXTS = ("log", "vt102", "lan", "0x")
# Other fields of the message that one field of a window fills.
DISABLED = "bfe000a"
COMPANIONS = ("maskid", "highid", "idhigh", "portid", "id2")
# Fields OpenROS starts with another value on purpose, and fields where the reference sends what its memory held.
OWN = {
    "ip/hotspot/profile": ("u7a",),  # Guests of a new hotspot sign in over HTTPS only.
    "ip/smb/shares": ("bbba",),  # A new share is encrypted.
    "ip/socksify": ("u68",),
    "ip/neighbor": ("u3",),
    "ipv6/nd/prefix": ("u2",),  # The length of a prefix that is not there.
}
# The reference sends nothing here, or a number that is no choice. This is what its windows show then.
ALONE = {
    (13, 1): {"u2": {"in": (13, 2), "name": "full"}},
    (44, 18): {"ua": {"in": (44, 20), "name": "main"}},
}


def nodes(page):
    """The fields somebody can fill in, with the wrapper that names each."""
    for child in forms.children(page):
        if child["type"] == "enable":
            yield {"type": "enable", "id": DISABLED}
        if child["type"] in ("doit", "contextmenu", "table", "flag") or child.get("nonpublic") or child.get("ro"):
            continue
        for key in ("id", *COMPANIONS):
            if key in child:
                yield dict(child, id=child[key]) if key == "id" else {"type": "part", "id": child[key]}
        yield from nodes(child)


def dynamic(values):
    """The table a list of choices comes from. None for a list the window itself holds."""
    while isinstance(values, dict) and values.get("type") not in ("dynamic", "static"):
        values = values.get("values") or next((v for v in values.get("c") or () if v.get("type") == "dynamic"), None)
    return tuple(values["path"]) if isinstance(values, dict) and values["type"] == "dynamic" else None


class Reference:
    def __init__(self, where):
        self.session = client.Session(*where, "")
        for _, to, command in client.START[:2]:
            self.session.ask(to, command)
        self.session.client.s.settimeout(3)
        self.where, self.rows = where, {}

    def ask(self, path, *more):
        try:
            return webfig.plain(self.session.ask(path, client.LIST, *more))
        except (OSError, EOFError, AssertionError):
            # The reference never answers some tables, and closes the session on others.
            self.__init__(self.where)
            return {}

    def fresh(self, path):
        return self.ask(path, (T_DWORD, 0xFE0018, 0), (T_DWORD, 0xFE000C, ASKS)).get(FRESH) or {}

    def name(self, path, number):
        if path not in self.rows:
            self.rows[path] = {row.get("ufe0001"): row.get("sfe0010") for row in self.ask(path).get("Mfe0002") or ()}
        return self.rows[path].get(number)


def kept(node, value, reference):
    """What a new item of OpenROS starts with, None when the window already says so or the value means nothing here."""
    if node["type"] == "enable":
        return value or None
    usual = node.get("def")
    if value == usual or isinstance(usual, bool) and value is usual:
        return None
    if isinstance(value, str) and node["id"][0] == "s" and value not in ("", *TEXTS):
        return None
    if node["type"] in ("enm", "multinumber"):
        table = dynamic(node.get("values") or next((child["values"] for child in node.get("c") or () if child.get("values")), None))
        if table and isinstance(value, list):
            names = [reference.name(table, item) for item in value]
            return None if None in names else {"in": table, "names": names} if names else []
        if node["type"] == "enm" and table and value != NONE:
            name = reference.name(table, value)
            return None if name is None else {"in": table, "name": name}
        if node["type"] == "enm" and not table and value != NONE and NoNames().name(node["values"], value) is None:
            return NONE  # No choice at all. Both clients then offer the first word of the list, and for no value the one with zero.
    low, high = node.get("min"), node.get("max")
    if type(value) is int and value != NONE and node["type"] == "number" and high is not None and value > high:
        return None
    if type(low) is int and type(value) is int and value < low and usual is not None:
        return None  # Both clients then take the value of the window.
    return value


def record(reference):
    found = {}
    for path, pages in sorted(forms.tables().items()):
        pages = [page for page in pages if page["type"] == "map" and not page.get("nonaddable") and not page.get("ro")]
        given = reference.fresh(path) if pages else {}
        mine = {}
        for page in pages:
            for node in nodes(page):
                code = node["id"]
                if code in given and code not in mine and code not in OWN.get(page["_menu"], ()):
                    value = kept(node, given[code], reference)
                    if value is not None:
                        mine[code] = value
        mine = usable(pages, {**mine, **ALONE.get(tuple(path), {})})
        if mine:
            found[",".join(map(str, path))] = mine
    return found


class NoNames(forms.Names):
    """The window without a router behind it: no table has items."""

    def table(self, path):
        return {}, {}


def attributes(page, code, value):
    """What the console would set for one value of a message."""
    return {} if isinstance(value, dict) or value == NONE else forms.request_attrs(page, webfig.received({code: value}), NoNames())


def usable(pages, values):
    """Without the values OpenROS cannot take. A new item with them would be refused."""
    parts = {node["id"] for page in pages for node in nodes(page) if node["type"] == "part"}
    for page in pages:
        for code in [code for code in values if code not in parts]:
            try:
                attributes(page, code, values[code])
            except (ValueError, KeyError, TypeError, IndexError):
                del values[code]
    return values


def review(found):
    menus = json.loads(MODEL.read_text(encoding="utf-8"))["menus"]
    for path, pages in sorted(forms.tables().items()):
        values = found.get(",".join(map(str, path)), {})
        for page in pages if values else ():
            props = menus.get(page["_menu"], {}).get("props", {})
            for code, value in values.items() if page["type"] == "map" else ():
                try:
                    attrs = attributes(page, code, value)
                except (ValueError, KeyError, TypeError, IndexError) as exc:
                    print(f"{page['_menu']} {page.get('title')} {code}={value}: {type(exc).__name__} {exc}")
                    continue
                for key, text in attrs.items():
                    usual = props.get(key, {}).get("d")
                    if usual is not None and str(usual) != text and text not in ("", "0"):
                        print(f"{page['_menu']} {key} ({code}): window {text!r}, console {usual!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reference", type=client.address, default=("127.0.0.1", lab.PORTS["winbox"][0]))
    parser.add_argument("--lab", type=Path, default=lab.LAB)
    parser.add_argument("--review", action="store_true")
    args = parser.parse_args()
    if args.review:
        review(json.loads(OUT.read_text(encoding="utf-8")))
        return 0
    try:
        with client.reference_router(args.reference, args.lab):
            found = record(Reference(args.reference))
    except (lab.LabError, OSError, EOFError, AssertionError, ImportError) as exc:
        print("FAIL", exc, file=sys.stderr)
        return 1
    lines = ",\n".join(f"{json.dumps(path)}:{json.dumps(values, separators=(',', ':'), sort_keys=True)}" for path, values in found.items())
    OUT.write_text("{\n" + lines + "\n}\n", encoding="utf-8", newline="\n")
    print(len(found), "tables,", sum(map(len, found.values())), "values")
    return 0


if __name__ == "__main__":
    sys.exit(main())
