#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Write the command engine's model from the recorded reference.

Property names, kinds, ranges and accepted words come from docs/reference/console-<version>.json.
Defaults and the order of a settings menu come from docs/reference/state-<version>.json. What the
inventory cannot hold (columns, flag letters, defaults of new rows) is in reference_layout.json for the
menus with rules of their own. For every other menu it is derived from docs/reference/shapes-<version>.json,
the recorded listings of an added item, and from docs/reference/live-<version>.json, the listings of two routers
at work, for what nobody can add. The files in tools/layout correct what was derived, one file for each
group of menus: an entry holds the same parts as one of reference_layout.json, and replaces or adds to them.
"backend" there names the OpenROS menu that keeps the rows, and the backend's names of properties.
tools/openros_defaults.json has the usual values of the settings only OpenROS has.
The result is rootfs/usr/local/bin/openros_model.json. See docs/REFERENCE-LAB.md.

openros_refusals.json next to it says which values the reference refuses and with which words. It is made of
docs/reference/refusals-<version>.json, the words of the inventory and tools/reference_links.json.
"""
import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reference_shapes as shapes
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_engine as engine
import openros_script as script

VERBOSE = "--types" in sys.argv

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "docs/reference"
LAYOUT = Path(__file__).with_name("reference_layout.json")
DEFAULTS = LAYOUT.with_name("openros_defaults.json")
MODEL = ROOT / "rootfs/usr/local/bin/openros_model.json"
REFUSALS = MODEL.with_name("openros_refusals.json")
LINKS = LAYOUT.with_name("reference_links.json")
# Words that say little about what else a property takes. One that knows no others may name an item of another menu.
SPECIAL = {"none", "all", "default", "main", "any", "auto", "self", "dynamic", "static", "local", "unlimited", "disabled"}
# What the recorded router had. Another one has its own.
RECORDED = {"ether1", "lo"}
SELECTORS = {"numbers", "copy-from", "place-before"}
# Kinds of values that are never an empty text.
FILLED = {"num", "time", "clock", "date", "ip", "prefix", "mac", "ports", "bool", "hex"}
# The kinds of interfaces. The reference lists and exports each by name, whatever order they were made in.
NAMED = {"interface/" + kind for kind in (
    "6to4", "amt", "bonding", "bridge", "eoip", "eoipv6", "gre", "gre6", "ipip", "ipipv6", "l2tp-client", "l2tp-ether", "l2tp-server", "lte",
    "macsec", "macvlan", "mesh", "ovpn-client", "ovpn-server", "ppp-client", "ppp-server", "pppoe-client", "pppoe-server", "pptp-client",
    "pptp-server", "sstp-client", "sstp-server", "veth", "vlan", "vpls", "vrrp", "vxlan", "wifi", "wireguard", "wireless")}
PRESENTATION = ("sorted", "on-only", "unsaid", "older", "views", "loose", "backend", "heads", "factory", "empty", "as-listed", "pad", "own", "style", "gap", "columns", "cut", "wrap", "block", "long", "required", "any", "auto", "quiet", "unnumbered", "numbered", "line", "breaks", "ordered", "builtin",
                "auto-by-id", "explicit", "own-dynamic", "export", "volatile", "stored", "ids", "nextid", "reset")


def recorded(inventory):
    """Turn one recorded argument type into a property of the model."""
    kind = inventory.get("k")
    words = inventory.get("w")
    if kind == "bool":
        return {"k": "bool"}
    if kind == "time":
        return {"k": "time", **({"w": words} if words else {})}
    if kind == "integer":
        spec = {"k": "num"}
        limits = re.fullmatch(r"(-?\d+)\.\.(-?\d+)", (inventory.get("r") or [""])[0])
        if limits:
            spec["r"] = [int(limits[1]), int(limits[2])]
        unit = re.fullmatch(r"Num\[(\w+)\]", (inventory.get("g") or [""])[0])
        if unit:
            spec["u"] = unit[1]
        if words:
            spec["w"] = words
        return spec
    if kind == "words":
        return {"k": "enum", "w": words or []}
    if kind in ("ip", "mac"):
        return {"k": kind}
    # A free string is shown in quotes. A value with its own syntax is shown as typed.
    return {"k": "str"} if kind == "string" else {"k": "str", "raw": True}


def written(short, inventory=None):
    """Read a kind from the layout, such as list:ref:interface. The inventory supplies its words and range."""
    base = recorded(inventory) if inventory else {}
    head, _, rest = short.partition(":")
    if head == "list":
        spec = {"k": "list"}
        if rest:
            inner = written(rest)
            spec["of"] = inner["k"]
            spec.update({key: value for key, value in inner.items() if key != "k"})
        elif base.get("w"):
            spec["w"] = base["w"]
        return spec
    if head == "ref":
        return {"k": "ref", "to": rest}
    if head == "prefix":
        return {"k": "prefix", **({"as": rest} if rest else {})}
    if head == "raw":
        # rest: the words of the inventory stay, for completion and for words that are cut short.
        return {"k": "str", "raw": True, **({"w": base["w"]} if rest == "words" and base.get("w") else {})}
    if head in ("num", "enum", "time"):
        spec = {**{key: value for key, value in base.items() if key in ("r", "u", "w")}, "k": head}
        if rest == "not":
            # A firewall matcher takes the value with ! in front as well.
            spec["not"] = True
        return spec
    return {"k": head}


def merged(listings):
    """The flag columns of a menu from those of single listings, which show only the letters in use."""
    result = []
    for groups in sorted(listings, key=lambda groups: (-len(groups), -sum(map(len, groups)))):
        for group in groups:
            known = next((other for other in result if set(other) & set(group)), None)
            if known is None:
                result.append(list(group))
            else:
                known += [pair for pair in group if pair not in known]
    return result


# A value the recording left out, because it differs between two routers.
MASKED = re.compile(r"<[a-z-]+~*>")
# Yes/no properties of any menu. A recorded item need not have shown one.
MARKS = {"disabled", "invalid", "dynamic", "running", "inactive", "active", "slave", "builtin", "default"}
# What the router makes up for each item. The value of the recorded item is not the usual one.
MADE = re.compile(r"private-key|public-key|.*(?:mac-address|-id|cookie|secret|password|passphrase|key)")


def section(text, name):
    """The commands an export has for one menu, each on a line of its own."""
    result, here = [], False
    for line in re.sub(r"\\\n *", "", text or "").split("\n"):
        if line.startswith("/"):
            here = line == "/" + name.replace("/", " ")
        elif here:
            result.append(line)
    return "\n".join(result)


def heads(state, name):
    """How the export of a menu names an item it does not add: by one of these properties, or by its number."""
    here = False
    for line in (state.get("export") or "").split("\n"):
        if line.startswith("/"):
            here = line == "/" + name.replace("/", " ")
        match = re.match(r"set (?:\[ find (default|default-name)=|([^= ]+) [a-z!])", line)
        if here and match:
            row = (state.get("rows") or [{}])[0]
            return match[1] or ("number" if match[2].isdecimal() else "id" if match[2].startswith("*") else next(
                (key for key in ("name", "interface") if row.get(key) == match[2]), "number"))
    return None


FORMS = (("size", engine.size), ("grouped", engine.grouped), ("rate", engine.bitrate), ("speed", engine.speed),
         *((unit, lambda n, unit=unit: f"{n}{unit}") for unit in ("%", "MHz", "us", "ms", "s", " PPM")))


def indent(text):
    """The letter columns a detail listing uses, and how wide they are together."""
    groups = shapes.flags(text)
    letters = re.escape("".join(pair[0] for group in groups for pair in group))
    found = groups and re.search(rf"(?m)^( *\d+ |)([ {letters}]+?) (?=[a-z.][a-z0-9./-]+(?:=| |$)|;;;)", text)
    return (groups, len(found[2]), True) if found and found[1] else None


def widths(groups, seen):
    """How wide each letter column is. seen: the width listings with some of them had, the surest first."""
    known, places = {}, []
    for columns, total, sure in seen:
        used = frozenset(at for at, group in enumerate(groups) if any(
            {pair.lower() for pair in group} & {pair.lower() for pair in column} for column in columns))
        places.append((not sure, len(used), -total, used))
    for _, _, total, used in sorted(places, key=lambda place: place[:3]):
        total = -total
        open_ = sorted(used - known.keys())
        if open_:
            # What is more than one for each belongs to the first of them.
            known[open_[0]] = max(1, total - sum(known.get(at, 1) for at in used - {open_[0]}))
            known.update({at: 1 for at in open_[1:]})
    return [known.get(at, 1) for at in range(len(groups))]


# A first line that breaks behind a letter, without the comma or the semicolon that belongs there.
BROKEN = re.compile(r"Flags: (?:.|,\n|;\n)*[^,;\n]\n {7}")


def apart(groups, rows):
    """The letter columns of a listing. Where its first line breaks between two of them, it does not say whether they
    share one. Two letters that an item has at a time do not."""
    result = []
    for group in groups:
        result.append([])
        for pair in group:
            if any(row.get(pair[2:]) == "true" and row.get(other[2:]) == "true" for other in result[-1] for row in rows):
                result.append([])
            result[-1].append(pair)
    return result


def lively(shape, live):
    """The shape of a menu together with what two routers at work listed there."""
    shape = {**shape, "live": [row for found in live.values() for row in found["rows"]]}
    texts = [found[part] for found in live.values() for part in ("print", "detail")]
    items = [block for found in live.values() for block in re.split(r"\n ?\n", found["detail"])]
    keys = {key for row in shape["live"] for key in row}
    shape["names"] = sorted({*shape.get("names", ()), *keys, *(key for item in items for key in shapes.words(item))} - {".about"})
    # The listing writes every state in capitals. Two of them have such a name.
    capital = {key.lower(): key for key in keys if key.isupper()}
    shape["flags"] = [*shape.get("flags", ()), *(apart([[re.sub("[^:]+$", lambda found: capital.get(found[0], found[0]), pair) for pair in group]
                                                        for group in shapes.flags(text)], shape["live"] if BROKEN.match(text) else []) for text in texts)]
    shape["quoted"] = sorted({*shape.get("quoted", ()), *(key for item in items for key in shapes.quoted(item))})
    orders, shape["bare"] = [], set()
    for item in items:
        # A state may stand between the properties, as its name alone.
        alone = {key for key in keys if re.search(rf"[a-z0-9.\"]=?[^ ]* (?:\n *)?{re.escape(key)}(?=\s|$)", re.sub(";;;.*", "", item))}
        found = re.sub(rf"(?<=\s)({'|'.join(map(re.escape, sorted(alone, key=len, reverse=True)))})(?=\s|$)", r"\1=", item) if alone else item
        shape["bare"] |= alone
        orders.append([key for key, value in shapes.pairs(found) if value is not None])
    shape["order"] = shapes.settle([*(list(dict.fromkeys(order)) for order in orders), list(shape.get("order", ()))])
    tables = [shapes.columns(found["print"]) for found in live.values()]
    if any(names for names, _ in tables):
        shape["columns"] = shapes.settle([*(names for names, _ in tables if names), list(shape.get("columns", ()))])
        shape["edges"] = {key: value for _, edges in tables for key, value in edges.items()} | shape.get("edges", {})
    shape["style"] = "brief" if any(names for names, _ in tables) else shape.get("style") or "detail"
    shape["indents"] = [*filter(None, (indent(found["detail"]) for found in live.values()))]
    shape["written"] = {}
    for item in items:
        flat = re.sub(r"\n\s*", " ", item)
        for key in keys:
            if found := re.search(rf"(?:^|(?<=\s)){re.escape(key)}=(.*?)(?=\s!?\.?[a-z0-9][a-z0-9./-]*=|\s*$)", flat):
                shape["written"].setdefault(key, set()).add(found[1])
    shape["shown"] = [found["print"] for found in live.values()]
    shape["tables"] = [text for text in shape["shown"] if re.search("(?m)^Columns:", text)]
    shape["clear"] = sorted({key for item in items for key, value in shapes.pairs(item) if value == '""'})
    return shape


def derived(name, node, types, state, shape):
    """The layout of a menu as far as the recorded listings show it."""
    text, commands = state.get("print") or "", {key for key, value in node.items() if isinstance(value, dict) and value.get("_") == "c"}
    single = not state["table"] and (state["rest"] or {}).get("kind") != "list"
    source = {key: types[at] for command in ("set", "add") if command in commands
              for key, at in node[command].items() if key != "_" and key not in SELECTORS}
    live = shape.get("live", [])
    seen = [*(state.get("rows") or [])[:8], shape.get("row", {}), shape.get("full", {}), *live]
    values = {}
    for row in seen:
        for key, value in row.items():
            if value and not MASKED.fullmatch(value):
                values.setdefault(key, []).append(value)
    listings = [*shape.get("flags", ()), *([shapes.flags(text)] if text else [])]
    groups = merged([groups for groups in listings if groups])
    everything = set(shape.get("names", ())) | set(shape.get("seen", ())) | source.keys()
    if state["table"] or shape:
        # The states no recorded item was in, with the letters every menu has for them.
        shown = {pair.partition(":")[2] for group in groups for pair in group}
        lacking = [f"{letter}:{mark}" for letter, mark in (("X", "disabled"), ("I", "invalid"), ("D", "dynamic"))
                   if mark in everything - shown]
        if lacking:
            groups = [[*groups[0], *lacking], *groups[1:]] if groups else [lacking]
    marks = {pair.partition(":")[2] for group in groups for pair in group}
    quotes = set(shape.get("quoted", ())) | set(shapes.quoted(text))
    listed = set(shape.get("order", ())) | set(shapes.words(text))

    def boolean(key):
        return key in values and set(values[key]) <= {"true", "false"} or key in marks or key in MARKS and key not in values

    rows = state.get("rows") or []
    # What a value of several parts looks like: a line for each part, in a settings listing and in a column.
    several = set()
    for key in values:
        whole = [value for value in values[key] if "," in value]
        if whole and text and not any(value in text for value in whole) and all(part in text for part in whole[0].split(",")):
            several.add(key)
        elif whole and not any(value in table for table in shape.get("tables", ()) for value in whole) and any(
                re.search(rf"(?m)^ .*(?<!\S){re.escape(part)}(?!\S)", table) for table in shape.get("tables", ()) for part in whole[0].split(",")[1:]):
            several.add(key)
    # Numbers a listing writes with a unit, as a size or in groups of three digits.
    forms, bare = {}, set(re.findall(r"(?<= )([a-z][a-z0-9.-]*)(?=[ \n]|$)", text)) if "=" in text else set()
    cells = re.split(r"\s\s+", re.sub(r"(?m)^ *\d+ ", "  ", text).replace("\n", "   "))
    for key in values.keys() - {".id", ".nextid"}:
        line = re.search(rf"(?m)^ *{re.escape(key)}:(.*)$", text) if single else None
        numbers = [value for value in values[key][:1 if single else None] if value.isdecimal()]
        shown_as = [line[1].strip()] if line else [] if single else cells
        if not shown_as or not numbers or all(value in shown_as for value in numbers):
            continue
        for form, write in FORMS:
            if all(write(int(value)) in shown_as for value in numbers):
                forms[key] = form
                break
    for key, shown_as in shape.get("written", {}).items():
        # A pair of numbers, such as the bytes of a queue, is written half by half.
        numbers = {value for row in live if re.fullmatch(r"\d+(?:[/-]\d+)?", value := row.get(key, ""))}
        if key not in forms and numbers and not numbers <= shown_as:
            for form, write in FORMS:
                if {re.sub(r"\d+", lambda half: write(int(half[0])), value) for value in numbers} <= shown_as:
                    forms[key] = form
                    break
        whole = {value for row in live if (value := row.get(key, ""))}
        if key not in forms and whole and {value + "%" for value in whole} <= shown_as:
            forms[key] = "%"
    # The words of the verbose export of a new router, and the ones it shows as not set.
    export = section(state.get("export"), name)
    full, clear = set(re.findall(r"(?<= )([a-z0-9.-]+)=", export)), set(re.findall(r"(?<= )!([a-z0-9.-]+)", export))

    kinds, readonly = {}, {}
    for key, inventory in source.items():
        kind = inventory["k"]
        if boolean(key):
            kinds[key] = "bool"
        elif key in bare and key not in values and any(row.get(key) == "" for row in seen):
            kinds[key] = "flag"
        elif key in several:
            kinds[key] = "list"
        elif key in forms and all(value.isdecimal() for value in values.get(key, ())):
            kinds[key] = "num"
        elif kind == "bool" and set(values.get(key, ())) <= {"yes", "no"} and key in values:
            kinds[key] = "raw:words"
        elif kind == "integer" and any(not re.fullmatch(r"-?\d+", value) for value in values.get(key, ())):
            kinds[key] = "raw:words"
        elif kind == "words":
            kinds[key] = "raw:words"
        elif kind in ("string", "any", "file", "script"):
            kinds[key] = "str" if key in quotes or key not in listed and kind != "any" else "raw"
    for key in sorted({*shape.get("names", ()), *shape.get("seen", ()), *values, *marks} - source.keys() - {".id", ".nextid", "comment"}):
        found = values.get(key, ())
        readonly[key] = ("flag" if key in shape.get("bare", ()) else "bool" if boolean(key) else "list" if key in several else "str" if key in quotes
                         else "num" if found and all(re.fullmatch(r"\d{1,20}", value) for value in found) else "raw")
    layout = {"loose": True, "kinds": kinds, "readonly": readonly, "forms": forms}
    if single:
        # A property the factory listing leaves out has no place of its own there. It goes after the others.
        shown = [line.split(":")[0].strip() for line in text.split("\n") if re.match(r"\s*[a-z0-9.-]+:", line)] or [
            key for key in shape.get("order", ()) if key in everything]
        readonly.update({key: "raw" for key in shown if key not in source and key not in readonly})
        # A name the listing has and the REST interface has not.
        layout["empty"] = sorted(set(shown) - {key for row in rows[:1] for key in row})
        hidden = {key for row in rows[:1] for key in row} - set(shown) if shown else set()
        layout["order"] = [key for key in dict.fromkeys([*shown, *sorted(source), *sorted(readonly)])
                           if (key in source or key in readonly) and key not in hidden]
        held = {key for row in rows[:1] for key in row if key in source}
        layout["export"] = {"verbose": "*" if held <= full else sorted(full & source.keys()),
                            "never": sorted(held - full) if full else [], "unset": sorted(clear & source.keys())}
        if not export:
            # A new router has nothing to say here, not even in a verbose export.
            layout["export"] = {}
        layout["export"] = {key: value for key, value in layout["export"].items() if value}
        return layout
    columns, edges = shape.get("columns"), shape.get("edges", {})
    # A column no item has a value for is left out, so the two listings may each have some of their own.
    others, more = shapes.columns(text)
    if others:
        columns, edges = shapes.merge([columns or [], others]), {**more, **edges}
    known = source.keys() | readonly.keys()
    order = list(dict.fromkeys(key for key in [*shape.get("order", ()), *shapes.words(text)] if key in known))
    # What every item of a new router has, and no listing shows, is a secret or a detail of the reference.
    hidden = {key for key in known if rows and all(key in row for row in rows) and key not in order and key not in bare
              and (shape.get("style") or "detail") == "detail" and "=" in text}
    hidden |= {key for key in known - set(order) if any(row.get(key) for row in live)}
    # What a further word of print lists, such as stats. The plain listing leaves out what only that shows.
    layout["views"] = views(shape)
    if layout["views"]:
        counters = {key for seen in layout["views"].values() for key in seen.get("columns") or seen["order"]}
        readonly.update({key: "raw" for key in counters - known})
        known = source.keys() | readonly.keys()
        if shape.get("order") or "=" in text:
            hidden |= counters - set(order) - set(columns or ())
    layout["order"] = order + sorted(key for key in known - hidden if key not in order and key not in marks and key != "comment")
    layout["empty"] = sorted(key for key in {*re.findall(r'(?<= )([a-z0-9.-]+)=""', text),
                                             *shape.get("clear", ()),
                                             *(key for key in shape.get("order", ()) if shape.get("row", {}).get(key) == "")} & known)
    layout["style"] = shape.get("style") or ("brief" if columns or not text else "detail")
    if columns:
        layout["columns"] = [key for key in columns if key in known]
    # The heading of a table of several items without letters tells how far they stand from their numbers.
    apart_ = {len(found) for table in shape.get("tables", ()) if table.startswith("Columns:") for found in re.findall(r"(?m)^ *#( +)\S", table)}
    if len(apart_) == 1:
        layout["gap"] = apart_.pop()
    elif shape.get("gap") and not shape["gap"][0]:
        layout["gap"] = shape["gap"][1]
    elif columns and (bare_tables := [table for table in (text if rows else "", *shape.get("tables", ()))
                                      if table and not table.startswith("Flags:")]):
        gaps = [len(found) for table in bare_tables for found in re.findall(r"(?m)^ *\d+( +)\S", table)]
        if gaps:
            layout["gap"] = min(gaps)
    plain = text if rows else "\n".join(shape.get("shown", ()))
    # The recording of a new router has no line that starts with a #.
    headed = re.search(r"(?m)^ *#", plain) if shape.get("tables") and not rows else re.search(r"(?m)^ *\d+ ", plain)
    if (rows or live) and plain and "add" not in commands and not headed:
        # What the router alone makes, such as its next hops, has no numbers.
        layout["numbered"] = False
    if any(row.get("dynamic") == "true" for row in rows) and len(re.findall(r"(?m)^ *\d+ ", text)) == sum(
            row.get("dynamic") != "true" for row in rows) and "dynamic" in marks:
        layout["unnumbered"] = "dynamic"
    for found in (rows, *shape.get("turns", ())):
        ids = [int(row[".id"][1:], 16) for row in found if row.get(".id", "").startswith("*")]
        if ids != sorted(ids):
            layout["as-listed"] = True
    # How far the listings of added items were indented, with the columns they used.
    seen = list(shape.get("indents", ()))
    for count, total in shape.get("gutters", ()):
        looks = {tuple(map(tuple, columns_)) for columns_ in shape.get("flags", ()) if len(columns_) == count}
        if count and total >= count + 2 and len(looks) == 1:
            seen.append((looks.pop(), total - 2, False))
        elif count == 1 and total > 2:
            seen += [(look, total - 2, False) for look in looks]
    used = [groups_ for groups_ in groups if any(row.get(pair.partition(":")[2]) == "true" for pair in groups_ for row in rows)]
    first = re.search(r"(?m)^ *\d+( +\S{0,3}? +)(?=\S\S)", text)
    if used and first and layout["style"] == "brief" and columns:
        layout["pad"] = max(0, len(first[1]) - 2 - len(used))
    elif used and first and not seen:
        seen = [(used, len(first[1]) - 2, True)]
    layout["flags"] = [[width, *group] for width, group in zip(widths(groups, seen), groups)]
    if "move" in commands:
        layout["ordered"] = True
    head = heads(state, name)
    if head:
        # The items of a new router are exported as changes to them, and only for what is not as it was.
        layout["heads"] = head
        title = head if head in ("default-name", "interface") else "name" if "name" in known else None
        layout["factory"] = {row[title] if title and title in row else str(at): {
            key: value for key, value in row.items() if key in source and not MASKED.fullmatch(value)}
            for at, row in enumerate(rows)}
    given, row = shape.get("given", {}), shape.get("row", {})
    # What the router fills in by itself is the usual value, except where it is made for this one item.
    layout["defaults"] = {key: value for key, value in row.items() if key in source and key not in given
                          and key not in ("name", "comment") and not MADE.fullmatch(key) and value != "" and not MASKED.fullmatch(value)}
    # A property some items of a new router lack belongs to a kind of item. It is listed only where it is set.
    layout["sparse"] = sorted(key for key in layout["defaults"] if any(key not in row for row in [*rows, *live]))
    if shape.get("required"):
        layout["required"] = [key for key in shape["required"] if key in source]
    if "name" in source and "name" not in given and re.fullmatch(r"[A-Za-z-]+\d+", row.get("name", "")):
        layout["auto"] = row["name"].rstrip("0123456789")
    compact, verbose = shape.get("export", {}), shape.get("verbose", {})
    rules = {"always": sorted(key for key, value in compact.items() if key in layout["defaults"] and value is not None)}
    if export and (not verbose or not full <= {key for key, value in verbose.items() if value is not None}):
        held = {key for row in rows for key in row if key in source}
        rules["verbose"] = "*" if held <= full else sorted((full | {
            key for key, value in verbose.items() if value is not None}) & source.keys())
        rules["never"] = sorted(key for key in held - full if all(row.get(key, "") == "" for row in rows))
        rules["unset"] = sorted((clear | {key for key, value in verbose.items() if value is None}) & source.keys())
    elif verbose:
        full = sorted(key for key, value in verbose.items() if value is not None and key in source)
        shown = {key for key, value in row.items() if key in source and value != ""}
        rules["verbose"] = "*" if shown <= set(full) else full
        rules["unset"] = sorted(key for key, value in verbose.items() if value is None and key in source)
    else:
        rules["verbose"] = "*"
    if verbose:
        # A secret that was given and is not written.
        rules["never"] = sorted({*rules.get("never", ()), *(key for key in given if key in source and key not in verbose)})
    layout["export"] = {key: value for key, value in rules.items() if value}
    return layout


def views(shape):
    """What each further word of print lists, as recorded: a table, or a listing in the detail or the value-list form."""
    return {word: {"columns": seen["columns"]} if "columns" in seen
            else {"order": [key for key in seen["order"] if key != "comment"], **({"style": "value-list"} if seen.get("single") else {})}
            for word, seen in shape.get("views", {}).items() if "columns" in seen or "order" in seen}


def menu_model(name, layout, tree, types, state):
    node = tree
    for part in name.split("/"):
        node = node[part]
    commands = {key: value for key, value in node.items() if isinstance(value, dict) and value.get("_") == "c"}
    # A menu whose items are all fixed was recorded as no table, and answers REST with a list all the same.
    single = not state[name]["table"] and (state[name]["rest"] or {}).get("kind") != "list"

    def arguments(command):
        return [key for key in commands.get(command, {}) if key != "_" and key not in SELECTORS]

    settable = list(dict.fromkeys(arguments("add") + arguments("set")))
    source = {**commands.get("set", {}), **commands.get("add", {})}
    kinds, props = layout.get("kinds", {}), {}
    for key in settable:
        inventory = types[source[key]]
        props[key] = written(kinds[key], inventory) if key in kinds else recorded(inventory)
    for key, short in layout.get("readonly", {}).items():
        props[key] = {**written(short), "ro": True}
    for key in layout.get("plain", []):
        props[key]["raw"] = True
    for key, words in layout.get("words", {}).items():
        props[key]["w"] = words
    for key, unit in layout.get("units", {}).items():
        props[key]["u"] = unit
    for key, mapping in layout.get("script", {}).items():
        props[key]["sv"] = mapping
    # What a value is to a script, where that is not what its kind says.
    for key, kind in layout.get("reads", {}).items():
        props[key]["is"] = kind
    for key, condition in layout.get("when", {}).items():
        props[key]["when"] = condition
    for key, limits in layout.get("ranges", {}).items():
        props[key]["r"] = limits
    defaults = dict(layout.get("defaults", {}))
    order = layout.get("order")
    if single:
        # The settings listing of the factory router gives both the order and the default values.
        row = (state[name]["rows"] or [{}])[0]
        listed = [line.split(":")[0].strip() for line in (state[name].get("print") or "").split("\n")
                  if re.match(r"\s*[a-z0-9.-]+:", line)]
        order = order or [key for key in listed if key in props] or sorted(props)
        for key, value in row.items():
            # What only the router says, such as its memory, was true of the recorded one. A backend reports it or nobody.
            if key in props and key not in defaults and not MASKED.fullmatch(value) and not (
                    layout.get("loose") and props[key].get("ro")):
                defaults[key] = value
    for key, value in defaults.items():
        props[key]["d"] = value
    for key, form in layout.get("forms", {}).items():
        props[key].update({"f": form} if form in engine.FORMS else {"u": form})
    for key, times in layout.get("scaled", {}).items():
        props[key]["get"] = times
    for key in layout.get("sparse", ()):
        props[key]["sparse"] = True
    missing = [key for key in (order or []) if key not in props]
    if missing:
        raise SystemExit(f"{name}: the layout orders properties the menu does not have: {missing}")
    entry = {"single": single, "props": props, "order": order or sorted(props), "verbs": sorted(commands),
             "menus": sorted(key for key, value in node.items() if isinstance(value, dict) and value.get("_") in ("d", "p")),
             # Every word a command takes, for a name that is cut short and for completion.
             "args": {command: sorted(key for key in words if key != "_") for command, words in commands.items()}}
    if not single:
        entry["add"], entry["set"] = arguments("add"), arguments("set")
        entry["name"] = layout.get("name", "name" if "name" in props else None)
    else:
        entry["set"] = arguments("set")
    if name in NAMED and not single:
        layout = {**layout, "sorted": "name"}
    entry.update({key: layout[key] for key in PRESENTATION if layout.get(key) or key in layout and key != "views"})
    entry["flags"] = [{"w": group[0], "f": [pair.split(":") for pair in group[1:]]} for group in layout.get("flags", [])]
    return entry


# The types of the script language, the ones that fit the fewest values first.
TYPES = ("nil", "bool", "num", "time", "ip-prefix", "ip6-prefix", "ip", "ip6", "nothing", "str")


def said(value):
    """The type and the text of a value the engine gives a script, as tools/reference_values.py writes them."""
    kind = script.kind(value)
    if kind == "array":
        kind += ":" + (script.kind(value[0]) if value else "nothing")
    return kind, script.text(value)


def read_types(prop, samples):
    """Tell a property the types a script reads from it on the recorded router, where its kind says something else.
    Return the samples that still differ."""
    samples = [(written, kind, text) for written, kind, text in samples if written is not None and not written.startswith("*")]

    def differ():
        return [sample for sample in samples if said(engine.typed(prop, sample[0])) != sample[1:]]
    if prop["k"] == "time" and prop.get("w") and {kind for _, kind, _ in samples} == {"str"}:
        # Where a time can also be a word it is a text to a script, whichever of the two it is.
        prop.pop("is", None)
        prop["t"] = ["str"]
    if prop["k"] == "flag" or not differ():
        return []
    before = {key: prop.pop(key) for key in ("is", "get") if key in prop}
    words = prop.pop("sv", {})
    kinds = {kind for _, kind, _ in samples}
    prop["t"] = sorted(kinds, key=lambda kind: TYPES.index(kind.removeprefix("array:")))
    # A share of a hundred counts in tenths, a frequency in kHz.
    ratios = {int(text) / float(written) for written, kind, text in samples if kind.endswith("num") and re.fullmatch(r"[1-9][0-9]*(\.[0-9]+)?", written)
              and re.fullmatch("[1-9][0-9]*", text)}
    if len(ratios) == 1 and ratios <= {10, 100, 1000}:
        prop["get"] = int(ratios.pop())
    prop["sv"] = {**words, **{written: int(text) if re.fullmatch("-?[0-9]+", text) and "num" in kind else text
                              for written, kind, text in differ() if re.fullmatch("[a-z][a-z-]*", written) and not kind.startswith("array")}}
    if not prop["sv"]:
        del prop["sv"]
    left = differ()
    if len(left) == len(samples) and before:
        del prop["t"]
        prop.update(before)
    return left


def build(version, layout):
    console = json.loads((REFERENCE / f"console-{version}.json").read_text(encoding="utf-8"))
    state = json.loads((REFERENCE / f"state-{version}.json").read_text(encoding="utf-8"))["menus"]
    # Menus with the vendor's or a user's text have an outline and no rows.
    outlines = {}
    shapes_file = json.loads((REFERENCE / f"shapes-{version}.json").read_text(encoding="utf-8"))
    recorded_shapes = shapes_file["menus"]
    live = json.loads((REFERENCE / f"live-{version}.json").read_text(encoding="utf-8"))["menus"]
    for name, shape in recorded_shapes.items():
        if name not in state:
            outlines[name] = {"rows": [], "table": not shape["single"], "rest": {"kind": "object" if shape["single"] else "list"}}
    state = {**state, **outlines}
    for path, node in shapes.inventory.menus(console["tree"]):
        # A menu whose get asks for an item is a list, also when the recorded router had none and answered nothing.
        name = "/".join(path)
        if name in state and "number" in node.get("get", {}):
            state[name] = {**state[name], "table": True}
    entries = {name: {"views": views(recorded_shapes.get(name, {})), **entry} for name, entry in layout.items() if name != "_"}
    corrections = {}
    for file in sorted(LAYOUT.with_name("layout").glob("*.json")):
        found = json.loads(file.read_text(encoding="utf-8"))
        if found.keys() & corrections.keys():
            raise SystemExit(f"{file.name} corrects a menu that another file of tools/layout corrects")
        corrections.update(found)
    own = json.loads(DEFAULTS.read_text(encoding="utf-8"))
    for name in state:
        if name not in entries:
            node = console["tree"]
            for part in name.split("/"):
                node = node[part]
            shape = recorded_shapes.get(name, {})
            if name in live:
                shape = {**lively(shape, live[name]), "turns": [found["rows"] for found in live[name].values()]}
            entry = derived(name, node, console["types"], state[name], shape)
            corrected = corrections.pop(name, {})
            for key, value in corrected.items():
                entry[key] = {**entry[key], **value} if isinstance(value, dict) and isinstance(entry.get(key), dict) else value
            if "flags" in corrected and "order" not in corrected and "order" in entry:
                # What only the router sets and has a letter is no property of the listing as well, unless the recorded one had both.
                marks = {pair.partition(":")[2] for group in entry["flags"] for pair in group[1:]} & entry["readonly"].keys()
                kept = {*shape.get("order", ()), *shapes.words(state[name].get("print") or "")}
                entry["order"] = [key for key in entry["order"] if key not in marks or key in kept]
            if name in own:
                entry["own"] = own[name]
            entries[name] = entry
    if corrections:
        raise SystemExit(f"tools/layout corrects menus that are not derived: {', '.join(corrections)}")
    menus = {name: menu_model(name, entry, console["tree"], console["types"], state) for name, entry in entries.items()}
    for name, menu in menus.items():
        # Values that are left out when they are not set. A text or a list the reference often lists empty.
        shape = recorded_shapes.get(name, {})
        seen = {key for row in (shape.get("row") or {}, shape.get("full") or {}, *(state[name].get("rows") or ())) for key, value in row.items() if value == ""}
        if filled := sorted(key for key, prop in menu["props"].items() if prop["k"] in FILLED and "d" not in prop and key not in seen):
            menu["filled"] = filled
    values = REFERENCE / f"values-{version}.json"
    for name, props in (json.loads(values.read_text(encoding="utf-8"))["menus"] if values.exists() else {}).items():
        for key, samples in props.items():
            if name in menus and key in menus[name]["props"]:
                for written, kind, text in read_types(menus[name]["props"][key], samples):
                    if VERBOSE:
                        print(f"  {name} {key}: {written!r} is {kind} {text!r}, here {said(engine.typed(menus[name]['props'][key], written))}")
    # The names in every menu on the way to one of these, so that a path can be followed and cut short.
    above, bare = {}, set()
    for path, node in shapes.inventory.menus(console["tree"]):
        # A menu without a listing that has commands, such as /interface/wireless/info. The console answers /terminal itself.
        if path and "/".join(path) not in menus and path[0] != "terminal" and any(
                isinstance(value, dict) and value.get("_") == "c" for value in node.values()):
            bare.add("/".join(path) + "/")
    for name in [*menus, *sorted(bare)]:
        parts = name.split("/")
        for cut in range(len(parts)):
            path = "/".join(parts[:cut])
            if path in menus or path in above:
                continue
            node = console["tree"]
            for part in parts[:cut]:
                node = node[part]
            kinds = {key: value["_"] for key, value in node.items() if isinstance(value, dict) and "_" in value}
            above[path] = {"menus": sorted(key for key, kind in kinds.items() if kind in ("d", "p")),
                           "verbs": sorted(key for key, kind in kinds.items() if kind == "c")}
    # The order of the menus in an export, from exports of a router with an item in each menu. An import needs it: a pool comes
    # before the server that uses it. A menu no export showed follows the one before it in the alphabet.
    order = shapes.merge([sorted(menus)], shapes.merge(shapes_file["exports"]))
    # Two exports of the whole router come first. What only an export of its own menu names, such as the users, is left out of those.
    whole, own = (set().union(*map(set, part)) for part in (shapes_file["exports"][:2], shapes_file["exports"][2:]))
    return {"reference": version, "menus": menus, "above": above, "exported": [name for name in order if name in menus],
            "apart": sorted((own - whole) & menus.keys()),
            "history": json.loads((REFERENCE / f"history-{version}.json").read_text(encoding="utf-8"))["menus"]}


def refusals(version, menus):
    """What a property refuses. An entry has the texts for a word, for nothing, for a number and for a word with a dash, the
    text of the console and its place, which words are refused (0 none, 1 those of letters only, 2 all that look like a name, 3 all), the known
    words, and the menus whose items are known as well."""
    found = json.loads((REFERENCE / f"refusals-{version}.json").read_text(encoding="utf-8"))
    console = json.loads((REFERENCE / f"console-{version}.json").read_text(encoding="utf-8"))
    rules = json.loads(LINKS.read_text(encoding="utf-8"))
    links = [(re.compile(pattern), menu and menu.split()) for pattern, menu in rules["links"]]
    words, result = [[]], {}
    for name, keys in found["menus"].items():
        node = console["tree"]
        for part in name.split("/"):
            node = node[part]
        for key, (word, empty, number, dash, typed, at, *more) in keys.items() if name in menus else ():
            if word is empty is number is None:
                continue
            kind = console["types"][{**node.get("set", {}), **node.get("add", {})}[key]]
            text = found["texts"][word] if word is not None else ""
            known = {w for w in kind.get("w", ()) if not w.startswith("<")}
            # The reference also took these where they begin a word, as static does static-only.
            known |= {*(w for w in more if not any(word.startswith(w) for word in known)), *rules["words"].get(f"{name}:{key}", ())}
            known |= set((re.search(r"must be either ([\w-]+) or ([\w-]+)$", text) or re.match("()()", text)).groups()) - {""}
            prop = menus[name]["props"].get(key, {})
            # What OpenROS takes or has by itself besides that.
            known |= set(prop.get("w") or ()) | ({prop["d"]} if re.fullmatch("[a-z-]+", prop.get("d", "")) else set())
            if known & {"yes", "no"}:
                known |= {"yes", "no", "true", "false"}
            to = next((items for pattern, items in links if pattern.fullmatch(f"{name}:{key}")), None)
            single = text.startswith("input does not match any value of") and "\n" not in text
            if to is not None:
                known -= RECORDED
                to = [menu.replace("*", key.rpartition(".")[2]) for menu in to]
                rule = 0 if not to else 3 if single else 2
            elif single:
                rule = 0 if known <= SPECIAL | RECORDED else 3
            else:
                rule = 1 if text else 0
            known = sorted(known)
            if known not in words:
                words.append(known)
            result.setdefault(name, {})[key] = [word, empty, number, dash, typed if at >= 0 else None, at, rule, words.index(known), *(to or ())]
    # What a menu says when another item has the name. Some menus speak of more than the name there.
    taken = {name: text for name, text in found["taken"].items() if name in menus and re.search(r"(?i)\bname\b|^item already exists", text)}
    for name, menu in menus.items():
        if re.fullmatch("interface/[^/]+", name) and name != "interface/list" and "name" in menu.get("add", ()):
            taken.setdefault(name, taken["interface/vlan"])
    return {"texts": found["texts"], "words": words, "menus": result, "taken": taken}


def written_out(model):
    """The model with a line for each menu: small enough to load for every command, and a change shows where it is."""
    def line(value):
        return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))

    return "{" + ",\n".join(
        f"{line(part)}:" + ("{\n" + ",\n".join(f"{line(name)}:{line(entry)}" for name, entry in sorted(value.items())) + "\n}"
                            if isinstance(value, dict) else line(value)) for part, value in sorted(model.items())) + "}\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reference", default="7.24.8", help="the recorded reference version")
    parser.add_argument("--check", action="store_true", help="fail when the model in the tree is out of date")
    parser.add_argument("--types", action="store_true", help="show the recorded script values the engine still reads another way")
    args = parser.parse_args()
    if not (REFERENCE / f"console-{args.reference}.json").exists():
        parser.error(f"No recorded reference {args.reference} in {REFERENCE}. Run reference_inventory.py first.")
    model = build(args.reference, json.loads(LAYOUT.read_text(encoding="utf-8")))
    files = {MODEL: written_out(model), REFUSALS: written_out(refusals(args.reference, model["menus"]))}
    if args.check:
        late = [file.name for file, text in files.items() if not file.exists() or file.read_text(encoding="utf-8") != text]
        if late:
            print(f"{', '.join(late)}: out of date. Run tools/reference_model.py.", file=sys.stderr)
        return 1 if late else 0
    for file, text in files.items():
        fresh = file.with_suffix(".new")
        fresh.write_text(text, encoding="utf-8", newline="\n")
        fresh.replace(file)
    counts = {name: len(entry["props"]) for name, entry in model["menus"].items()}
    print(f"{len(counts)} menus, {sum(counts.values())} properties -> {MODEL.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
