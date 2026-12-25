# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Typed WinBox windows, written for OpenROS and bound to its own menus.

A window module lists W(...) windows made of T(...) tabs made of F(...) fields. A field
names the property it shows (key) and how the value travels (type and wire id). One
definition gives the client its description and gives this module the encoding of rows and
the decoding of edits, so a window cannot show a field that nothing reads or writes.

Attributes that start with an underscore stay on the router. All others go to the client.
"""
from __future__ import annotations

import calendar
import contextvars
import ipaddress
import re
import socket
import sys
import threading
import time
import traceback
from functools import lru_cache
from importlib import import_module
from itertools import zip_longest

import openros_winbox_waiting as waiting
from openros_winbox_codec import (
    M2, T_BOOL as B, T_DWORD as U, T_QWORD as Q, T_RAW as R, T_STRING as S, T_IP6 as IP6,
    T_BOOL_ARRAY as BOOLS, T_DWORD_ARRAY as UINTS, T_QWORD_ARRAY as QUADS, T_STRING_ARRAY as TEXTS,
    T_RAW_ARRAY as RAWS, T_IP6_ARRAY as SIXES, T_MESSAGE as MSG, T_MESSAGE_ARRAY as ARRAY, STD_ID,
)

# Window modules, one per menu group. A module that is not there yet is skipped.
MODULES = ("shell", "interfaces", "ip", "firewall", "services", "vpn", "routing", "system", "tools", "wireless", "extra")

GET, SET, LIST, ADD, REMOVE, MOVE = 0xFE0002, 0xFE0003, 0xFE0004, 0xFE0005, 0xFE0006, 0xFE0007
ITEM_GET, ITEM_SET, START, POLL, CANCEL = 0xFE000D, 0xFE000E, 0xFE000F, 0xFE0010, 0xFE0011
CURSOR, NEXT, DYNAMIC, INVALID, COMMENT, DISABLED, NAME = 0xFE0003, 0xFE0005, 0xFE0007, 0xFE0008, 0xFE0009, 0xFE000A, 0xFE0010
# What the router itself says about a row, a list of texts.
NOTES = 0xFE001C
NONE = 0xFFFFFFFF
# Fields the client cleared: the wire type in the top byte, the number of the field below it.
CLEARED = 0xFF0014
# The family an address message states: IPv4, IPv6, or an interface alone.
FAMILY, IPV4, IPV6, LINK, VRF = 0xFEFF1F, 1, 2, 9, 0xFEFF23
# What else an address message can hold: a host name or a MAC address.
HOST, TARGET, MAC = 0xFEFF26, 0xFEFF27, 0xFEFF2F
# Set in the last answer of a command that ended by itself.
ENDED = 0xFE000B
WIRE = {"b": B, "u": U, "q": Q, "s": S, "r": R, "a": IP6, "m": MSG,
        "B": BOOLS, "U": UINTS, "Q": QUADS, "S": TEXTS, "R": RAWS, "M": ARRAY, "A": SIXES}
LAYOUT = {"tab", "separator", "about", "columnalias", "cond", "label", "toolbar", "contextmenu", "gridcell", "statusbar",
          "status", "graph", "graphbox", "filter", "preset", "buttonsep", "autoset", "doit", "table", "lookup", "active",
          "changerate", "bigchangerate", "bigbitchangerate", "toggle", "file", "hyperlink", "networkmap", "kindof"}
MARKS = {"enable": ("disabled", DISABLED), "comment": ("comment", COMMENT),
         "dynamic": ("dynamic", DYNAMIC), "invalid": ("invalid", INVALID)}
TRUE = {"true", "yes", "1", "on"}


# ---- definitions ----
def F(name="", type="string", id=None, key=None, c=None, *, read=None, write=None, alias=None, **attrs):
    """One field. key is the property of the menu it is bound to. read(row) and write(text, attrs) replace the
    codec for a value whose console form is not the plain form of its wire type."""
    node = {"name": name} if name else {}
    node.update(type=type, **attrs)
    if id is not None:
        node["id"] = id
    if c is not None:
        node["c"] = list(c)
    for private, value in (("_key", key), ("_read", read), ("_write", write), ("_alias", alias)):
        if value is not None:
            node[private] = value
    return node


def T(title, type, path, menu=None, c=(), *, name=None, rows=None, change=None, ident=None, run=None, owns=None, **attrs):
    """One tab. menu is the console menu behind it. rows() and change(verb, attrs, row) replace that menu.

    ident="interface" numbers rows by kernel interface, as every reference to an interface does. run maps a command
    number to a console verb or to a function run(request, reply, row). owns(row) limits a tab to its rows.

    A tab with inherit=<word> extends the tab with generic=<word>. It takes None for a path and gets the path and the
    fields of that tab. The generic tab names its type field with typeon, and typevalue is the number this tab stands
    for there: rows of the tab's own menu get it, and rows and new items that carry it belong to the tab."""
    node = {"title": title, "type": type, **({"path": list(path)} if path else {}), **({"name": name} if name else {}),
            **attrs, "c": list(c)}
    for private, value in (("_menu", menu), ("_rows", rows), ("_change", change), ("_ident", ident), ("_run", run or {}),
                           ("_owns", owns)):
        node[private] = value
    return node


def W(name, tabs, group="", **attrs):
    return {"name": name, "title": attrs.pop("title", name), **({"group": group} if group else {}), **attrs, "c": list(tabs)}


ENABLE, REMARK, AUTOMATIC, BROKEN = ({"type": kind} for kind in ("enable", "comment", "dynamic", "invalid"))
LINE, ABOUT = {"type": "separator"}, {"type": "about"}


def tab(name, **attrs):
    return {"name": name, "type": "tab", **attrs}


def static(*names, **numbered):
    """A fixed list of choices. Pass names in order, or n12="name" for the numbers the protocol uses."""
    return {"type": "static", "map": {k[1:]: v for k, v in numbered.items()} if numbered else list(names)}


def dynamic(*path, **attrs):
    return {"type": "dynamic", "path": list(path), **attrs}


def pair(*sources):
    return {"type": "pair", "c": list(sources)}


def default(number, name, values):
    return {"type": "defenum", "defid": number, "defname": name, "values": values}


INTERFACES = dynamic(20, 0)


def optional(name, flag, child, key=None, **attrs):
    """A value that is shown only when it is set. flag is the wire id of the "is set" bit."""
    return F(name, "opt", flag, key, [child], **attrs)


def negated(flag, child):
    """A value that a leading ! inverts."""
    return F("", "not", flag, None, [child])


def public(node):
    """The description a client gets: everything but the private attributes."""
    if isinstance(node, list):
        return [public(value) for value in node]
    if isinstance(node, dict):
        return {key: public(value) for key, value in node.items() if not str(key).startswith("_")}
    return node


# ---- the installed windows ----
def failed(name):
    """A fault in one group of windows must not take the login and every other window away. The service log has it."""
    print("OpenROS WinBox: the windows of", name, "are left out:", file=sys.stderr)
    traceback.print_exc()


@lru_cache(maxsize=1)
def windows():
    result = []
    for name in MODULES:
        full = "openros_winbox_" + name + "_windows"
        try:
            module = import_module(full)
        except ModuleNotFoundError as exc:
            if exc.name != full:
                failed(full)
            continue
        except Exception:
            failed(full)
            continue
        result.extend(module.WINDOWS)
    return result


@lru_cache(maxsize=1)
def tables():
    """Tabs by data path. Several tabs can show parts of one table."""
    result, pages = {}, [page for window in windows() for page in window["c"] if "_menu" in page]
    parents = {page["generic"]: page for page in pages if "generic" in page}
    for page in pages:
        page = inherited(page, parents)
        if "path" in page:
            result.setdefault(tuple(page["path"]), []).append(page)
    return result


def inherited(page, parents):
    """A tab with the path and the fields of the tab it extends. Its own fields come first and win."""
    parent = parents.get(page.get("inherit"))
    if parent is None:
        return page
    parent = inherited(parent, parents)
    page = {**page, "path": page.get("path") or parent.get("path"), "c": [*page["c"], *parent["c"]]}
    page["_typeon"] = page.get("typeon") or parent.get("_typeon") or parent.get("typeon")
    page["_outer"] = [*parent.get("_outer", ()), *([parent["_type"]] if "_type" in parent else [])]
    field = next((node for node in children(parent) if node.get("name") == parent.get("typeon") and wire(node)), None)
    if field and page.get("typevalue", NONE) != NONE:
        page["_type"] = wire(field)[1], page["typevalue"]
    if not page["_menu"] and not page["_rows"]:
        # It shows rows its parent lists, and changes them the parent's way unless it has one of its own.
        page["_shares"] = True
        for key in ("_menu", "_change", "_ident") if not page["_change"] else ("_ident",):
            page[key] = page[key] or parent[key]
    return page


def fits(page, fields):
    """Whether a row or a request is of the type a tab stands for. A tab that extends one with a type of its own needs
    that type too, since the number of its type field can mean something else in other rows."""
    return all(sent(fields, U, number) == value for number, value in [*page.get("_outer", ()), page["_type"]])


@lru_cache(maxsize=1)
def bound():
    """Data path of each console menu a typed table shows, for references from other windows."""
    result = {}
    for path, pages in tables().items():
        for page in pages:
            if page["_menu"] and page["type"] == "map":
                result.setdefault(page["_menu"], path)
    return result


PREFIX = "form:"


def base(path):
    return PREFIX + ".".join(map(str, path))


def path(name):
    return tuple(int(part) for part in name.removeprefix(PREFIX).split("."))


def items():
    """Tables a client reads as one settings object."""
    return {base(path) for path, pages in tables().items() if all(page["type"] != "map" for page in pages)}


def ordered(path):
    return any(page.get("ordered") for page in tables().get(tuple(path), ()))


def verbs(path):
    """Command numbers that change something, for a client that asks what a table can do."""
    result = set()
    for page in tables()[tuple(path)]:
        result.update(page["_run"])
        if page["type"] == "item" and not page.get("ro"):
            result.add(ITEM_SET)
        elif page["type"] == "map" and not page.get("ro"):
            result.update((ADD, SET, REMOVE), (MOVE,) if page.get("ordered") else ())
    return sorted(result)


# ---- commands ----
class Task:
    """One running command of one client. work(task) fills rows or answer until it ends or is stopped.

    A query collects rows with task.row({...}). An action replaces task.answer. Raise ValueError to report a
    failure to the client. Long loops test task.stopped, which stop() sets, or use task.wait(seconds)."""

    LIMIT = 2000

    def __init__(self, page, attrs, work):
        self.page, self.attrs, self.work = page, attrs, work
        self.rows, self.answer, self.status, self.error = {}, {}, {}, None
        self.stopped, self.done, self.seen, self.on_stop = threading.Event(), False, time.monotonic(), None
        self.count = 0
        # A new thread knows nothing of the account that asked, and would work as admin.
        self.thread = threading.Thread(target=contextvars.copy_context().run, args=(self._run,), daemon=True)
        self.thread.start()

    def _run(self):
        try:
            self.work(self)
        except Exception as exc:  # A command must never end the session that started it.
            self.error = str(exc) if isinstance(exc, ValueError) else "The command failed"
        self.done = True

    def row(self, values, key=None):
        self.rows[self.count if key is None else key] = values
        self.count += 1
        while len(self.rows) > self.LIMIT:
            del self.rows[next(iter(self.rows))]

    def wait(self, delay):
        """Sleep, and tell whether the command was stopped meanwhile."""
        return self.stopped.wait(delay)

    def stop(self):
        self.stopped.set()
        if self.on_stop:
            self.on_stop()


class Tasks:
    """The commands one client has running."""

    def __init__(self):
        self.active, self.next = {}, 1

    def start(self, page, attrs, work):
        for ident, task in list(self.active.items()):
            if time.monotonic() - task.seen > 60:
                task.stop()
                del self.active[ident]
        if len(self.active) >= 16:
            raise ValueError("Too many commands are running")
        ident, self.next = self.next, self.next + 1
        self.active[ident] = Task(page, attrs, work)
        return ident

    def close(self):
        for task in self.active.values():
            task.stop()
        self.active.clear()


def command(title, type, path, work, request=(), c=(), *, start=START, rows=LIST, poll=POLL, cancel=CANCEL, **attrs):
    """A tab that starts a command and shows what it returns. work(task) runs in its own thread, with the
    values of the request fields in task.attrs. type is "query" for a growing table or "action" for one answer."""
    page = T(title, type, path, None, c, startcmd=start, cancelcmd=cancel, request=list(request), **attrs)
    page["_work"], page["_live"] = work, {start: "start", rows if type == "query" else poll: "read", cancel: "cancel"}
    if type == "action":
        page["pollcmd"] = poll
    elif rows != LIST:
        page["getallcmd"] = rows
    page.setdefault("autorefresh", 1000)
    return page


def runs(path, cmd, msg):
    """Whether a request is for a command. A settings tab on the same path can use the same numbers for its
    buttons: a button sends neither the number of a running command nor a field of the command's form."""
    pages = tables().get(tuple(path), ())
    page = next((page for page in pages if cmd in page.get("_live", ())), None)
    if page is None or msg.has(STD_ID) or not any(cmd in other["_run"] for other in pages):
        return page is not None
    return page["_live"][cmd] == "start" and any(holds(msg, *spot) for spot in identifiers(page["request"]))


def identifiers(nodes):
    for node in nodes:
        if wire(node):
            yield wire(node)
        yield from identifiers(children(node))


def run(tasks, path, cmd, msg, reply):
    from openros_winbox_objects import NO_ITEM, ObjectError
    names = Names()
    page = next(page for page in tables()[tuple(path)] if cmd in page.get("_live", ()))
    what, ident_ = page["_live"][cmd], msg.one(U, STD_ID) if holds(msg, U, STD_ID) else None
    if what == "start":
        form = {"type": "item", "c": page["request"]}
        attrs = request_attrs(form, msg, names)
        return reply.add(U, STD_ID, tasks.start(page, attrs, page["_work"]))
    if ident_ is None and what == "read" and page["startcmd"] == NONE:
        # A command without a start runs while the client waits for the one list it asks for.
        task = Task(page, request_attrs({"type": "item", "c": page["request"]}, msg, names), page["_work"])
        task.thread.join(10)
        task.stop()
        if task.error:
            raise ValueError(task.error)
        return reply.add(ARRAY, 0xFE0002, [fill(page, values, M2().add(U, STD_ID, key), names)
                                           for key, values in list(task.rows.items())])
    task = tasks.active.get(ident_)
    if what == "cancel":
        if task:
            task.stop()
            tasks.active.pop(ident_, None)
        return reply
    if task is None:
        raise ObjectError("The command is not running", NO_ITEM)
    task.seen = time.monotonic()
    # Read before the rows, so that a row added meanwhile is not lost with the command.
    ended = task.done
    if ended:
        tasks.active.pop(ident_, None)
        if task.error:
            raise ValueError(task.error)
        reply.add(B, ENDED, True)
    page = task.page
    if page["type"] == "action":
        fill(page, task.answer, reply, names)
        return reply.add(U, STD_ID, ident_) if not reply.has(STD_ID) else reply
    found, after = [], msg.one(U, CURSOR, 0) if page.get("autoscroll") else 0
    for key, values in list(task.rows.items()):
        if page.get("autoscroll") and key < after:
            continue
        found.append(fill(page, values, M2().add(U, STD_ID, key), names))
    if found and page.get("status"):
        fill({"type": "item", "c": page["status"]}, task.status, found[-1], names)
    if page.get("autoscroll") and not ended:
        # A scrolling client asks only for the rows after the last one it has.
        reply.add(U, CURSOR, max([after, *(row.one(U, STD_ID) + 1 for row in found)]))
    return reply.add(ARRAY, 0xFE0002, found)


# ---- values ----
def text(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return ",".join(text(v) for v in value)
    return "" if value is None else str(value)


def slug(label):
    return re.sub(r"[\s_]+", "-", str(label).strip().lower())


def wire(node):
    """(wire type, number) of a field that has an identifier."""
    code = node.get("id")
    if not isinstance(code, str) or code[0] not in WIRE:
        return None
    return WIRE[code[0]], int(code[1:], 16)


def low(address):
    return int.from_bytes(ipaddress.IPv4Address(address).packed, "little")


def dotted(value):
    return str(ipaddress.IPv4Address(int(value).to_bytes(4, "little")))


UNITS = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1, "ms": 0.001, "us": 0.000001}


def seconds(value):
    """5m30s, 1d02:03:04, 00:00:10 or a plain number of seconds."""
    value = value.strip().lower()
    total, rest = 0.0, value
    clock = re.search(r"(\d+):(\d\d)(?::(\d\d)(\.\d+)?)?$", value)
    if clock:
        hours, minutes, secs, part = clock.groups()
        total += int(hours) * 3600 + int(minutes) * 60 + int(secs or 0) + float(part or 0)
        rest = value[:clock.start()]
    elif re.fullmatch(r"\d+(\.\d+)?", value):
        return float(value)
    if re.sub(r"\d+(?:\.\d+)?(?:ms|us|[wdhms])", "", rest):
        raise ValueError("Invalid time value")
    return total + sum(float(n) * UNITS[unit] for n, unit in re.findall(r"(\d+(?:\.\d+)?)(ms|us|[wdhms])", rest))


def duration(value):
    whole, result = int(value), ""
    for unit in "wdhms":
        count, whole = divmod(whole, UNITS[unit])
        result += f"{count}{unit}" if count else ""
    part = round((value - int(value)) * 1000)
    return (result + (f"{part}ms" if part else "")) or "0s"


SCALE = {"": 1, "k": 1000, "m": 10 ** 6, "g": 10 ** 9, "ki": 1024, "mi": 1024 ** 2, "gi": 1024 ** 3, "ti": 1024 ** 4}


def count(value, node):
    """A number as the console writes it: 1500, 0x1f, 10M, 64.0KiB."""
    value = value.strip().lower()
    if node.get("radix") == 16:
        return int(value.removeprefix("0x"), 16)
    if value.startswith("0x"):
        return int(value, 16)
    match = re.fullmatch(r"(-?\d+(?:\.\d+)?)\s*(?:([kmgt]i?)?(?:b|bps|%|c|w|v|a|mhz|dbm|db)?)", value)
    if not match:
        raise ValueError("Expected a number")
    return round(float(match[1]) * SCALE[match[2] or ""])


def choices(values):
    """{number: label} of a fixed list, or None for a list that comes from a table."""
    if values.get("type") == "static":
        table = values["map"]
        return {int(k): v for k, v in table.items()} if isinstance(table, dict) else dict(enumerate(table))
    return None


_told = set()


def interfaces():
    """{name: number} of every interface. The kernel numbers a PPP link anew at each connection and not at all
    while it is down, so such a link has the number of its entry instead."""
    numbers, aliases = {}, {}
    try:
        from openros_winbox_vpn_data import entries
        numbers, aliases = entries()
    except Exception as exc:
        # The other interfaces keep their numbers. The service log gets each cause once.
        if repr(exc) not in _told:
            _told.add(repr(exc))
            failed("the PPP links")
    return {**{name: number for number, name in socket.if_nameindex() if name not in aliases}, **numbers}


class Names:
    """Names and numbers of the tables a reply refers to, read once per request."""

    def __init__(self):
        self.cache = {}

    def table(self, path):
        path = tuple(path)
        if path not in self.cache:
            if path == (20, 0):
                pairs = [(number, name) for name, number in interfaces().items()]
            else:
                pairs = [(row.id, text(row.data.get("name"))) for row in lookup(path) if row.data.get("name")]
            self.cache[path] = dict(pairs), {name: number for number, name in pairs}
        return self.cache[path]

    def number(self, values, name, alias=None):
        name = (alias or {}).get(name, name)
        kind = values.get("type")
        if kind == "static":
            found = choices(values)
            return next((n for n, label in found.items() if name == str(label)),
                        next((n for n, label in found.items() if slug(name) == slug(label)), None))
        if kind == "dynamic":
            return self.table(values["path"])[1].get(name)
        if kind == "pair":
            return next((n for n in (self.number(v, name) for v in values["c"]) if n is not None), None)
        if kind == "defenum":
            if name in ("", values["defname"]) or slug(name) == slug(values["defname"]):
                return values["defid"]
            return self.number(values["values"], name)
        if kind in ("enumfilter", "offsetenum", "slotenum", "remapenum") and isinstance(values.get("values"), dict):
            return self.number(values["values"], name)
        return None

    def name(self, values, number, alias=None):
        kind, result = values.get("type"), None
        if kind == "static":
            label = choices(values).get(number)
            exact = next((console for console, said in (alias or {}).items() if said == label), None)
            if exact is not None:
                return exact
            result = None if label is None else slug(label)
        elif kind == "dynamic":
            result = self.table(values["path"])[0].get(number)
        elif kind == "pair":
            result = next((n for n in (self.name(v, number) for v in values["c"]) if n is not None), None)
        elif kind == "defenum":
            result = slug(values["defname"]) if number == values["defid"] else self.name(values["values"], number)
        elif isinstance(values.get("values"), dict):
            result = self.name(values["values"], number)
        if result is None:
            return None
        for console, label in (alias or {}).items():
            if slug(label) == slug(result):
                return console
        return result


def lookup(path):
    """Rows of any table, typed or not, for a reference. It needs numbers and names only. Reading the fields as
    well would never end for two tables that name each other."""
    from openros_winbox_objects import TABLES, records as every
    if path in tables():
        return records(path, filled=False)
    return every(TABLES[path]) if path in TABLES else []


def sent(msg, kind, number, default=None):
    """The value of one field. The protocol tells fields apart by type and number together: one number can serve
    a text and a flag of the same form."""
    found = [value for wire_type, name, value in msg.items if (wire_type, name) == (kind, number)]
    if len(found) > 1:
        raise ValueError(f"Duplicate field {number:#x}")
    return found[0] if found else default


def holds(msg, kind, number):
    return any((wire_type, name) == (kind, number) for wire_type, name, _ in msg.items)


# ---- encode ----
NUMBERS = {"number", "integer", "unit", "bytes", "bitrate", "as", "numbar", "bigunit", "bignumber", "bigbytes", "bigbitrate", "numflag",
           "timezone", "kbytes"}
SCALED = {"fixedpoint", "decimal", "bigdecimal"}
WORDS = {"string", "multilinestring", "script", "version", "secret", "password", "packet"}


def plain(node, value, names):
    """Wire value of one plain field, or None when it cannot be told."""
    kind = node["type"]
    if kind in WORDS:
        return value.encode("utf-8")[:60000].decode("utf-8", "ignore")
    if kind == "flag" and node["id"][0] == "u":
        # A mark that shows while a number has one value.
        return node.get("val", 1) if value.lower() in TRUE else 0
    if kind in ("bool", "flag") or node["id"][0] == "b" and kind in ("number", "opt", "not", "group"):
        return (value.lower() in TRUE) != bool(node.get("inv"))
    if "values" in node and kind in ("enm", "number", "integer", "interval", "age", "string", "numflag", "dateandtime"):
        number = names.number(node["values"], value, node.get("_alias"))
        if number is None and kind == "enm" and children(node):
            return plain(dict(children(node)[0], id=node["id"]), value, names)
        if number is None and kind == "enm" and value == "none" and node["id"][0] == "u":
            return NONE
        if number is not None or kind == "enm":
            return number
    if kind in NUMBERS:
        return count(value, node)
    if kind in SCALED:
        return round(count_float(value) * (node.get("scale", 1) if kind != "decimal" else node.get("scale", 10)))
    if kind == "age":
        return max(0, round((uptime() + (-1 if node.get("_past") else 1) * seconds(value)) * node.get("scale", 1)))
    if kind == "interval":
        return round(seconds(value) * node.get("scale", 1))
    if kind == "clocktime":
        return round(seconds(value))
    if kind == "dateandtime":
        return calendar.timegm(time.strptime(value.replace("T", " ")[:19], "%Y-%m-%d %H:%M:%S"))
    if kind == "clockdate":
        return calendar.timegm(time.strptime(value[:10], "%Y-%m-%d"))
    if kind == "ipaddr":
        return low(value.split("/")[0].split("%")[0])
    if kind == "netmask":
        return low(ipaddress.IPv4Network("0.0.0.0/" + value).netmask) if "." in value else low(
            ipaddress.IPv4Network("0.0.0.0/" + value.removeprefix("/")).netmask)
    if kind == "ip6addr":
        return ipaddress.IPv6Address(value.split("/")[0].split("%")[0]).packed
    if kind == "hyperlink" and node.get("path"):
        return names.number(dynamic(*node["path"]), value)
    if kind == "macaddr":
        raw = bytes.fromhex(re.sub(r"[:.-]", "", value))
        if len(raw) != 6:
            raise ValueError("Expected a MAC address")
        return raw
    if kind == "raw":
        return bytes.fromhex(re.sub(r"[:\s]", "", value.removeprefix("0x")))
    if kind == "set":
        table = node["values"]
        parts = [part for part in value.split(",") if part]
        numbers = [names.number(table, part, node.get("_alias")) for part in parts]
        if None in numbers:
            raise ValueError("Unknown choice in list")
        return numbers if node["id"][0] == "U" else sum(1 << n for n in set(numbers))
    return None


def count_float(value):
    match = re.match(r"-?\d+(?:\.\d+)?", value.strip())
    if not match:
        raise ValueError("Expected a number")
    return float(match[0])


def address(value, names, allow=""):
    """An address of either family, with an optional prefix, interface scope or VRF. A field that allows "R" also
    takes a BGP route target, such as 65000:1."""
    msg = M2()
    if "R" in allow and re.fullmatch(r"([0-9]{1,10}|([0-9]{1,3}\.){3}[0-9]{1,3}):[0-9]{1,10}", value):
        return msg.add(S, TARGET, value)
    value, _, scope = value.partition("%")
    value, _, table = value.partition("@")
    value, _, prefix = value.partition("/")
    if value:
        try:
            parsed = ipaddress.ip_address(value)
        except ValueError:
            number = names.table((20, 0))[1].get(value)
            if number is None and re.fullmatch(r"[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}", value):
                return msg.add(R, MAC, bytes.fromhex(re.sub("[:-]", "", value)))
            if number is None:
                return msg.add(S, HOST, value)
            return msg.add(U, FAMILY, LINK).add(U, 0xFEFF22, number)
        msg.add(U, FAMILY, IPV4 if parsed.version == 4 else IPV6)
        if parsed.version == 4:
            msg.add(U, 0xFEFF20, low(parsed))
        else:
            msg.add(IP6, 0xFEFF21, parsed.packed)
    if prefix:
        msg.add(U, 0xFEFF25, int(prefix))
    if scope and names.table((20, 0))[1].get(scope) is not None:
        msg.add(U, 0xFEFF22, names.table((20, 0))[1][scope])
    if table not in ("", "main") and names.table((20, 101))[1].get(table) is not None:
        msg.add(U, VRF, names.table((20, 101))[1][table])
    return msg


def span(value):
    first, sep, last = value.partition("-")
    return first, last if sep else first


def bounds(value):
    """The first and the last address of a range, a network or one address."""
    if "/" in value:
        net = ipaddress.IPv4Network(value, strict=False)
        return net[0], net[-1]
    return tuple(ipaddress.IPv4Address(edge.strip()) for edge in span(value))


def between(first, last):
    """The console form of a range of addresses: one address, a network where it is one, or both ends."""
    if first == last:
        return str(first)
    nets = list(ipaddress.summarize_address_range(first, last)) if first < last else []
    return str(nets[0]) if len(nets) == 1 else f"{first}-{last}"


def uptime():
    """An "age" travels as the uptime at which it began or ends, and the client counts from there. One that began
    in the past, such as the time since a neighbor was seen, is marked _past=1."""
    return int(time.clock_gettime(time.CLOCK_BOOTTIME) if hasattr(time, "CLOCK_BOOTTIME") else time.monotonic())


def children(node):
    # A condition holds bare predicates beside its fields. They have no type.
    result = [child for child in node.get("c") or () if isinstance(child, dict) and "type" in child]
    for pane in node.get("panes") or ():
        result.extend(child for child in pane.get("c") or () if isinstance(child, dict) and "type" in child)
    # What a graph draws.
    if isinstance(node.get("model"), dict):
        result.append(node["model"])
    return result


def leaves(node, sep):
    if node["type"] == "tuple" and node.get("sep", ",") == sep:
        return sum(leaves(child, sep) for child in children(node))
    return 1


def encode(node, value, msg, names):
    """Add one property to a message. True when something was added."""
    kind, spot = node["type"], wire(node)
    if spot and holds(msg, *spot) and kind not in ("opt", "not"):
        return False
    if kind == "opt":
        inner = children(node)
        if not inner or not encode(inner[0], value, msg, names):
            return False
        if spot:
            # The flag of an inverted one says that the value is not set.
            msg.add(B, spot[1], not node.get("inv"))
        return True
    if kind == "not":
        inner = children(node)
        if not inner:
            msg.add(B, spot[1], value.lower() not in TRUE)
            return True
        if inner[0]["type"] == "multitristate":
            # Each flag of such a set has its own "!". The set as a whole is never turned around.
            if not encode(inner[0], value, msg, names):
                return False
            if spot:
                msg.add(B, spot[1], False)
            return True
        if not encode(inner[0], value.removeprefix("!"), msg, names):
            return False
        if spot and not holds(msg, *spot):
            msg.add(B, spot[1], value.startswith("!"))
        return True
    if kind == "union":
        for child in children(node):
            try:
                if encode(child, value, msg, names):
                    return True
            except ValueError:
                continue
        return False
    if kind == "tuple":
        # A tuple inside a tuple can share its separator, so each child takes as many parts as it has fields.
        sep, inner, done = node.get("sep", ","), children(node), []
        parts = value.split(sep)
        for child in inner:
            size = len(parts) if child is inner[-1] else leaves(child, sep)
            piece, parts = parts[:size], parts[size:]
            if piece:
                done.append(encode(child, sep.join(piece), msg, names))
        return any(done)
    if kind in ("network", "network6", "macnetwork"):
        return _network(node, kind, spot, value, msg)
    if kind == "addr":
        msg.add(MSG, spot[1], address(value, names, node.get("allow", "")))
        return True
    if kind == "numberrange" or kind == "integerrange":
        first, last = span(value)
        msg.add(U, spot[1], count(first, node)).add(U, int(node.get("highid", node.get("idhigh"))[1:], 16), count(last, node))
        return True
    if kind == "numberrangelist":
        numbers = []
        for part in value.split(","):
            edges = [count(edge, node) for edge in span(part)]
            if max(edges) <= 0xffffffff:
                # The client has 32 bits for a number. The memory of a card can be above that.
                numbers += edges
        msg.add(UINTS, spot[1], numbers)
        return True
    if kind == "multitristate":
        bits = names_of(children(node)[0]["values"])
        for number, off in ((spot[1], False), (int(node["maskid"][1:], 16), True)):
            chosen = sum(1 << bits[p.removeprefix("!")] for p in value.split(",") if p and p.startswith("!") == off)
            if chosen:
                msg.add(U, number, chosen)
        return True
    if kind == "ipaddrandport":
        host, _, port = value.rpartition(":")
        msg.add(U, spot[1], low(host)).add(U, int(node["portid"][1:], 16), int(port))
        return True
    if kind == "stringarray" or kind.startswith("multi") and kind != "multilinestring":
        return _several(node, kind, spot, value, msg, names)
    if not spot:
        return any([encode(child, value, msg, names) for child in children(node)[:1]])
    result = plain(node, value, names)
    if result is None:
        return False
    if spot[0] == U:
        result = int(result) & 0xFFFFFFFF
    elif spot[0] == Q:
        result = int(result) & 0xFFFFFFFFFFFFFFFF
    msg.add(*spot, result)
    return True


def names_of(values):
    return {slug(label): number for number, label in choices(values).items()}


def _network(node, kind, spot, value, msg):
    mask = int(node["maskid"][1:], 16)
    if kind == "network":
        if node.get("range"):
            # A range field holds its first and last address, for a network too.
            first, last = span(value)
            if first == last:
                net = ipaddress.IPv4Network(value, strict=False)
                first, last = net[0], net[-1]
            msg.add(U, spot[1], low(first)).add(U, mask, low(last))
        else:
            net = ipaddress.IPv4Interface(value)
            msg.add(U, spot[1], low(net.ip)).add(U, mask, low(net.netmask))
    elif kind == "network6":
        net = ipaddress.IPv6Interface(value)
        msg.add(IP6, spot[1], net.ip.packed)
        if node["maskid"][0] == "u":
            msg.add(U, mask, net.network.prefixlen)
        else:
            msg.add(IP6, mask, net.netmask.packed)
    else:
        mac, _, bits = value.partition("/")
        msg.add(R, spot[1], bytes.fromhex(mac.replace(":", ""))).add(R, mask, bytes.fromhex((bits or "FF:FF:FF:FF:FF:FF").replace(":", "")))
    return True


def _pairs(node, other, spot, pairs, msg):
    """A list of ranges: every first and last value in one list, or the last ones in a list of their own."""
    if other in node:
        msg.add(UINTS, spot[1], [first for first, _ in pairs]).add(UINTS, int(node[other][1:], 16), [last for _, last in pairs])
    else:
        msg.add(UINTS, spot[1], [edge for pair in pairs for edge in pair])


def _edges(node, other, value, msg):
    if other in node:
        last = sent(msg, UINTS, int(node[other][1:], 16), [])
    else:
        value, last = value[::2], value[1::2]
    if len(value) != len(last):
        raise ValueError("Expected the first and the last value of each range")
    return list(zip(value, last))


def _several(node, kind, spot, value, msg, names):
    parts = [part for part in value.split(node.get("_sep", ",")) if part != ""]
    if kind == "multibits":
        bits = plain(dict(children(node)[0], id=node["id"], type="set"), value, names)
        msg.add(*spot, bits)
    elif kind == "multinumberrange":
        _pairs(node, "id2", spot, [[count(edge, node) for edge in span(part)] for part in parts], msg)
    elif kind == "multimacnetwork":
        pairs = [part.partition("/")[::2] for part in parts]
        msg.add(RAWS, spot[1], [bytes.fromhex(mac.replace(":", "")) for mac, _ in pairs])
        msg.add(RAWS, int(node["maskid"][1:], 16), [bytes.fromhex((mask or "FF:FF:FF:FF:FF:FF").replace(":", "")) for _, mask in pairs])
    elif kind == "multinetwork6":
        nets = [ipaddress.IPv6Interface(part) for part in parts]
        msg.add(SIXES, spot[1], [net.ip.packed for net in nets])
        msg.add(UINTS, int(node["maskid"][1:], 16), [net.network.prefixlen for net in nets])
    elif kind == "multinetwork" and any(child.get("range") for child in children(node)):
        _pairs(node, "maskid", spot, [[low(edge) for edge in bounds(part)] for part in parts], msg)
    elif kind == "multinetwork":
        nets = [ipaddress.IPv4Interface(part) for part in parts]
        msg.add(UINTS, spot[1], [low(net.ip) for net in nets])
        if "maskid" in node:
            msg.add(UINTS, int(node["maskid"][1:], 16), [low(net.netmask) for net in nets])
    elif spot[0] == ARRAY:
        items = []
        for part in parts:
            item = M2()
            for child in children(node)[:1]:
                if child["type"] == "addr" and "id" not in child:
                    item = address(part, names, child.get("allow", ""))
                else:
                    encode(child, part, item, names)
            items.append(item)
        msg.add(ARRAY, spot[1], items)
    else:
        child = dict((children(node) or [{"type": kind.removeprefix("multi").removesuffix("array")}])[0])
        child["id"] = node["id"][0].lower() + node["id"][1:]
        values = [plain(child, part, names) for part in parts]
        if None in values:
            return False
        msg.add(*spot, values)
    if "optid" in node:
        msg.add(B, int(node["optid"][1:], 16), bool(parts))
    return True


# ---- decode ----
def decode(node, msg, names):
    """The console form of one property in a request, "" when it was cleared, None when it was not sent."""
    kind, spot = node["type"], wire(node)
    if kind == "opt":
        if spot and sent(msg, *spot) is bool(node.get("inv")):
            return ""
        inner = children(node)
        value = decode(inner[0], msg, names) if inner else None
        # An empty secret was never shown, so it is no change.
        return None if value == "" and inner[0]["type"] == "secret" else value
    if kind == "not":
        inner = children(node)
        if not inner:
            return text(not sent(msg, *spot)) if holds(msg, *spot) else None
        value = decode(inner[0], msg, names)
        if not value or not spot or not sent(msg, *spot, False):
            return value
        if inner[0]["type"] == "multitristate":
            raise ValueError("Turn single flags around, not the whole set")
        return "!" + value
    if kind == "union":
        return next((v for v in (decode(child, msg, names) for child in children(node)) if v not in (None, "")), None)
    if kind == "tuple":
        parts = [decode(child, msg, names) for child in children(node)]
        if all(part is None for part in parts):
            return None
        return node.get("sep", ",").join(part for part in parts if part)
    if not spot:
        inner = children(node)
        return decode(inner[0], msg, names) if inner else None
    if kind == "multitristate":
        off = int(node["maskid"][1:], 16)
        if not holds(msg, *spot) and not holds(msg, U, off):
            return None
        bits, on, off = names_of(children(node)[0]["values"]), sent(msg, *spot, 0), sent(msg, U, off, 0)
        if (on | off) & ~sum(1 << n for n in bits.values()):
            # Leaving out a flag would let a rule match more than it says.
            raise ValueError("Unknown flag")
        return ",".join(("!" if off >> n & 1 else "") + name for name, n in bits.items() if (on | off) >> n & 1)
    if not holds(msg, *spot):
        return None
    value = sent(msg, *spot)
    if kind in ("network", "network6", "macnetwork"):
        return _network_text(node, kind, value, msg)
    if kind == "addr":
        return address_text(value, names)
    if kind in ("numberrange", "integerrange"):
        high = sent(msg, U, int(node.get("highid", node.get("idhigh"))[1:], 16), value)
        return str(value) if high == value else f"{value}-{high}"
    if kind in ("numberrangelist", "multinumberrange"):
        return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in _edges(node, "id2", value, msg))
    if kind == "multimacnetwork":
        cares = sent(msg, RAWS, int(node["maskid"][1:], 16), [])
        return ",".join(_mac_text(*pair) for pair in zip_longest(value, cares[:len(value)], fillvalue=b"\xff" * 6))
    if kind == "multinetwork6":
        sizes = sent(msg, UINTS, int(node["maskid"][1:], 16), [])
        return ",".join(f"{ipaddress.IPv6Address(bytes(ip))}/{size}" for ip, size in zip_longest(value, sizes[:len(value)], fillvalue=128))
    if kind == "ipaddrandport":
        return f"{dotted(value)}:{sent(msg, U, int(node['portid'][1:], 16), 0)}"
    if kind == "multibits":
        return shown(dict(children(node)[0], id=node["id"], type="set"), value, names)
    if kind == "multinetwork" and any(child.get("range") for child in children(node)):
        return ",".join(between(*(ipaddress.IPv4Address(dotted(edge)) for edge in pair))
                        for pair in _edges(node, "maskid", value, msg))
    if kind == "multinetwork":
        masks = sent(msg, UINTS, int(node["maskid"][1:], 16), []) if "maskid" in node else []
        return ",".join(str(ipaddress.IPv4Interface((dotted(a), dotted(m)))) if m is not None else dotted(a)
                        for a, m in zip(value, list(masks) + [None] * (len(value) - len(masks))))
    if spot[0] == ARRAY:
        child = (children(node) or [{"type": "string"}])[0]
        parts = [address_text(item, names) if child["type"] == "addr" and "id" not in child else decode(child, item, names)
                 for item in value]
        return node.get("_sep", ",").join(part for part in parts if part)
    if isinstance(value, list):
        if kind == "set":
            return ",".join(names.name(node["values"], n, node.get("_alias")) or str(n) for n in value)
        child = dict((children(node) or [{"type": kind.removeprefix("multi").removesuffix("array")}])[0])
        child["id"] = node["id"][0].lower() + node["id"][1:]
        return node.get("_sep", ",").join(shown(child, item, names) for item in value)
    return shown(node, value, names)


def shown(node, value, names):
    kind = node["type"]
    if isinstance(value, bytes) and kind in WORDS:
        value = value.decode("utf-8")
    if kind in WORDS:
        return value
    if isinstance(value, bool):
        return text(value != bool(node.get("inv")))
    if "values" in node and kind != "set":
        name = names.name(node["values"], value, node.get("_alias"))
        if name is not None:
            return name
        if kind == "enm":
            if children(node):
                # A list of words that also takes a value of its own, such as a number.
                return shown(dict(children(node)[0], id=node["id"]), value, names)
            if value == NONE or node["values"].get("type") != "static" and value == node.get("def"):
                # Nothing is chosen, or a new form still names an entry that only the reference has built in,
                # such as its second PPP profile. The menu's own default applies.
                return ""
            raise ValueError("Unknown choice for " + str(node.get("name", "this field")))
    if kind == "set":
        found = [names.name(node["values"], bit, node.get("_alias")) for bit in range(32) if value >> bit & 1]
        return ",".join(name for name in found if name)
    if kind in SCALED:
        return f"{value / node.get('scale', 10 if kind == 'decimal' else 1):.12g}"
    if kind == "age":
        return duration(abs(round(value / node.get("scale", 1) - uptime())))
    if kind == "interval":
        return duration(value / node.get("scale", 1))
    if kind == "clocktime":
        return "%02d:%02d:%02d" % (value // 3600, value // 60 % 60, value % 60)
    if kind == "clockdate":
        return time.strftime("%Y-%m-%d", time.gmtime(value))
    if kind == "dateandtime":
        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(value))
    if kind == "ipaddr" or kind == "netmask":
        return dotted(value)
    if kind == "ip6addr":
        return str(ipaddress.IPv6Address(bytes(value)))
    if kind == "macaddr":
        if len(value) != 6:
            raise ValueError("Expected a six-byte MAC address")
        return value.hex(":").upper()
    if kind == "raw":
        return value.hex()
    if node.get("radix") == 16:
        return hex(value)
    if kind == "integer" and value >> 31 == 1:
        # The only number with a sign, such as the strength of a signal.
        value -= 1 << 32
    return str(value)


def _network_text(node, kind, value, msg):
    mask = int(node["maskid"][1:], 16)
    if kind == "network":
        other = sent(msg, U, mask, value if node.get("range") else 0xFFFFFFFF)
        if node.get("range"):
            return between(ipaddress.IPv4Address(dotted(value)), ipaddress.IPv4Address(dotted(other)))
        return str(ipaddress.IPv4Interface((dotted(value), dotted(other))))
    if kind == "network6":
        size = sent(msg, U, mask, sent(msg, IP6, mask, 128))
        if not isinstance(size, int):
            size = bin(int.from_bytes(size, "big")).count("1")
        return f"{ipaddress.IPv6Address(bytes(value))}/{size}"
    return _mac_text(value, sent(msg, R, mask, b"\xff" * 6))


def _mac_text(value, care):
    return value.hex(":").upper() + ("" if care == b"\xff" * 6 else "/" + care.hex(":").upper())


def address_text(msg, names):
    if msg.has(0xFEFF20):
        value = dotted(msg.one(U, 0xFEFF20))
    elif msg.has(0xFEFF21):
        value = str(ipaddress.IPv6Address(bytes(msg.one(IP6, 0xFEFF21))))
    elif msg.has(HOST) or msg.has(TARGET):
        value = msg.one(S, HOST if msg.has(HOST) else TARGET)
        value = value.decode() if isinstance(value, bytes) else value
    elif msg.has(MAC):
        value = bytes(msg.one(R, MAC)).hex(":").upper()
    else:
        value = ""
    if msg.has(0xFEFF25):
        value += "/" + str(msg.one(U, 0xFEFF25))
    link = names.table((20, 0))[0].get(msg.one(U, 0xFEFF22, NONE))
    if link:
        value += "%" + link if value else link
    table = msg.one(U, VRF, NONE)
    if table != NONE and value and names.table((20, 101))[0].get(table) not in (None, "main"):
        value += "@" + names.table((20, 101))[0][table]
    return value


# ---- rows ----
def bindings(node):
    """Every field with a property, wherever it sits in the layout."""
    for child in children(node):
        if child["type"] in MARKS and "id" not in child:
            yield dict(child, _key=MARKS[child["type"]][0], _mark=MARKS[child["type"]][1])
        elif "_key" in child or "_read" in child:
            yield child
        if child["type"] not in ("doit", "contextmenu") and "_key" not in child:
            yield from bindings(child)


def printed(page):
    if page["_rows"]:
        return page["_rows"]()
    from openros_management import execute
    # The server takes commands in encrypted, authenticated frames only.
    return execute(page["_menu"] + "/print", {}, encrypted=True)[0]


def ident(page, row):
    from openros_winbox_objects import number
    if page["type"] == "item":
        return 1
    if page["_ident"] == "interface":
        found = interfaces().get(text(row.get("name") or row.get("interface")))
        if found:
            return found
    return number(row.get(".id") or row.get("name", ""))


def value_of(node, row):
    if "_read" not in node:
        return row.get(node["_key"])
    try:
        return node["_read"](row)
    except (KeyError, ValueError, TypeError, AttributeError, IndexError):
        if "_waits" not in row:
            raise
        # What the router does not use yet has only the values it was given.
        return row.get(node.get("_key"))


def fill(page, row, msg, names):
    for node in bindings(page):
        if "_mark" in node:
            value = row.get(node["_key"])
            if node["type"] == "comment":
                # The original sends an empty one as well, except for the tables of the routing process.
                if (value or page.get("path", (0,))[0] != 44) and not msg.has(COMMENT):
                    msg.add(S, COMMENT, text(value or ""))
            elif not msg.has(node["_mark"]):
                msg.add(B, node["_mark"], text(value).lower() in TRUE)
            continue
        value = value_of(node, row)
        if node["type"] == "opt" and value in (None, "") and wire(node) and wire(node)[0] == B and not holds(msg, *wire(node)):
            # A part that is not set says so, or the client shows the value it had before.
            msg.add(B, wire(node)[1], bool(node.get("inv")))
            continue
        if value is None or node["type"] in ("secret", "password"):
            continue
        if node["type"] == "opt" and node["c"][0]["type"] == "secret":
            # That there is one shows. What it is does not.
            msg.add(B, wire(node)[1], True)
            continue
        if isinstance(value, list) and wire(node) and wire(node)[0] == TEXTS:
            # Texts with commas in them, such as commands.
            msg.add(TEXTS, wire(node)[1], value)
            continue
        value = text(value)
        if value == "" and node["type"] not in WORDS:
            continue
        try:
            encode(node, value, msg, names)
        except (ValueError, KeyError, OverflowError):
            # A value the client's field cannot hold is left out. The console still shows it.
            continue
    if row.get(".about") and not msg.has(NOTES) and any(node.get("type") == "about" for node in page.get("c", ())):
        # What the router says about the item stands above it, like its comment.
        msg.add(TEXTS, NOTES, row[".about"].splitlines())
    return msg


UNTYPED = None, NONE


def records(path, settings=False, filled=True):
    """The rows of a table. A path can serve a settings tab too, whose one row is read apart from the table's."""
    from openros_winbox_objects import Record
    names, found, pages = Names(), {}, tables()[tuple(path)]
    if any(page["type"] == "map" for page in pages):
        pages = [page for page in pages if (page["type"] != "map") == settings]
    for page in pages:
        rows = printed(page) if (page["_rows"] or page["_menu"]) and not page.get("_shares") else []
        if page["type"] == "item" and not page.get("_shares"):
            rows = (rows or [{}])[:1]
        elif page["type"] == "map":
            rows = [*rows, *waiting.rows(page)]
        for row in rows:
            if page["_owns"] and "_waits" not in row and not page["_owns"](row):
                continue
            number = ident(page, row)
            if number not in found:
                found[number] = Record(M2().add(U, STD_ID, number), dict(row))
            else:
                found[number].data.update({k: v for k, v in row.items() if k not in found[number].data})
            fields = found[number].fields
            if page.get("_type", UNTYPED)[1] != NONE and not holds(fields, U, page["_type"][0]):
                fields.add(U, *page["_type"])
            # What this tab's own menu says about the row. An edit through the tab goes to that menu.
            found[number].data.setdefault("_from", {})[id(page)] = row
            if filled:
                fill(page, row, fields, names)
    for page in pages:
        # A tab for interfaces of any kind gives its number only to those that no tab has named.
        if page.get("_type", UNTYPED)[1] == NONE and "_type" in page:
            for record in found.values():
                if id(page) in record.data.get("_from", {}) and not holds(record.fields, U, page["_type"][0]):
                    record.fields.add(U, *page["_type"])
    for page in pages if filled else ():
        if page.get("_shares") and "_type" in page:
            for record in found.values():
                if "_waits" not in record.data and fits(page, record.fields):
                    fill(page, record.data, record.fields, names)
    return list(found.values())


def request_attrs(page, msg, names, *, creating=False):
    """Properties a request changes, in console form."""
    attrs, known = {}, {STD_ID, 0xFE000C, 0xFE0026, NEXT, DYNAMIC, INVALID}
    cleared = set(msg.one(UINTS, CLEARED, None) or ())
    for node in bindings(page):
        if "_mark" in node:
            known.add(node["_mark"])
            if msg.has(node["_mark"]) and node["type"] in ("enable", "comment"):
                value = msg.get(node["_mark"])
                attrs[node["_key"]] = text(value.decode() if isinstance(value, bytes) else value)
            elif node["type"] == "comment" and S | COMMENT in cleared:
                attrs[node["_key"]] = ""
            continue
        if node.get("ro") or node.get("_key") in attrs or "_type" in page and wire(node) == (U, page["_type"][0]):
            continue
        value, gone = decode(node, msg, names), bool(cleared and cleared & marks(node))
        if value is None and gone:
            value = ""
        if value is None or value == "" and node["type"] in ("secret", "password") and not gone:
            # An empty secret was never shown, so it is no change. One that the client lists as cleared is removed.
            continue
        if "_write" in node:
            node["_write"](value, attrs)
        else:
            attrs[node["_key"]] = value
    for node in unbound(page):
        # The client shows this field but nothing on the router uses it. Never accept a value and drop it.
        turned_off = creating and unbound_default(node) == "true" and decode(node, msg, names) == "false"
        if wire(node) and sent(msg, *wire(node)) in ((0, NONE) if node["type"] == "enm" else (0,)) and not turned_off:
            # Nothing is set, or nothing is chosen from a list that has no such item here.
            continue
        value = decode(node, msg, names)
        if turned_off or (value not in (None, "", "0", "false", "0s", "0.0.0.0", "::")
                          and value != unbound_default(node)):
            raise ValueError(f"{node.get('name') or 'This field'} is not available on OpenROS yet")
    return attrs


def kept(attrs):
    """Settings that are about to be saved. Refuse an interface that is there only until a user goes."""
    from openros_ppp_names import why_not
    for key, value in attrs.items():
        if isinstance(value, str) and (why := why_not(key, value)):
            raise ValueError(f"{value} cannot be used here. {why}")
    return attrs


def parts(node):
    """The wire fields that make up one value. A union gives one set of fields for each of its forms."""
    own = {wire(node)} - {None}
    for companion in ("maskid", "highid", "idhigh", "portid", "id2"):
        if companion in node:
            own.add((WIRE[node[companion][0]], int(node[companion][1:], 16)))
    if node["type"] == "union":
        return [part for child in children(node) for part in parts(child)]
    found = [own]
    if node["type"] in ("opt", "not", "tuple") or not own:
        for child in children(node):
            inside = parts(child)
            found = [part | more for part in found for more in inside] or found
    return found


def whole(page, msg, saved):
    """A change with the rest of every value it touches. The client sends the fields that changed, such as an address
    without its netmask, and what it leaves out stays as it is. saved() gives the fields of the row as they are now."""
    cleared, now, result = set(msg.one(UINTS, CLEARED, None) or ()), None, msg
    for node in bindings(page):
        if node.get("ro") or "_mark" in node:
            continue
        for part in parts(node):
            missing = {spot for spot in part if not holds(msg, *spot)}
            if not missing or missing == part:
                continue
            if now is None:
                now = saved()
                result = M2()
                result.items = list(msg.items)
            for spot in sorted(missing):
                if spot[0] | spot[1] not in cleared and holds(now, *spot) and not holds(result, *spot):
                    result.add(*spot, sent(now, *spot))
    return result


def marks(node):
    """How the client names a field that it cleared: by its own identifier or by the one inside it."""
    found = {spot[0] | spot[1] for spot in [wire(node)] if spot}
    if node["type"] in ("opt", "not", "union", "tuple") or not found:
        for child in children(node):
            found |= marks(child)
    return found


def unbound(node):
    """Editable fields with an identifier and no property behind them."""
    for child in children(node):
        if child["type"] in MARKS or child["type"] in ("doit", "contextmenu") or "_key" in child or "_read" in child:
            continue
        if child.get("ro") or child.get("nonpublic"):
            continue
        if "id" in child or child["type"] in ("opt", "union", "tuple"):
            # A wrapper around a field with a property is served by that field. Its other fields are not.
            if next(bindings(child), None) is None:
                yield child
                continue
            if child["type"] == "not":
                # The property holds the value alone, so a request to invert it must not pass as the plain value.
                name = child.get("name") or next(bindings(child)).get("name") or "This field"
                yield {"type": "bool", "id": child["id"], "name": "Inverting " + name}
        yield from unbound(child)


def unbound_default(node):
    while "def" not in node and children(node):
        node = children(node)[0]
    if "def" not in node or "id" not in node:
        return None
    try:
        # The definition of a switch says 1, the client sends a boolean.
        return shown(node, bool(node["def"]) if node["id"][0] == "b" else node["def"], Names())
    except (ValueError, TypeError, KeyError, AttributeError):
        return None


def claims(page, record):
    if page["type"] != "map" or page["_owns"] and not page["_owns"](record.data):
        return False
    if "_type" in page:
        return fits(page, record.fields)
    # A tab between the generic one and the ones that extend it, such as every PPP interface, edits nothing itself.
    return bool(page["_owns"]) or page.get("typevalue") != NONE


def owner(pages, record):
    """The tab that edits a row, and the row as its menu lists it. The last tab that claims the row wins, since
    later tabs are the more specific ones."""
    if "_waits" in record.data:
        page = next(page for page in pages if id(page) in record.data["_from"])
    else:
        page = next((page for page in reversed(pages) if claims(page, record)), None)
    return page, {**record.data, **record.data.get("_from", {}).get(id(page), {})}


def apply(page, verb, attrs, row):
    if row is not None and "_waits" in row:
        return waiting.change(verb, attrs, row)
    import openros_safemode as safe
    from openros_management import execute
    from openros_winbox_objects import WRITE_LOCK
    with safe.consistent(), WRITE_LOCK:
        if page["_change"]:
            return page["_change"](verb, attrs, row)
        if not page["_menu"]:
            raise ValueError("This window only shows what the router has")
        if row is not None and page["type"] != "item":
            attrs = {".id": row[".id"], **attrs}
        return execute(page["_menu"] + "/" + verb, attrs, encrypted=True)[1]


def switched(menu):
    """Whether items of a menu can be enabled and disabled. Some start disabled, so "enabled" has to be said."""
    import openros_sections as sections
    return any(field["key"] == "disabled" and not field["ro"] for field in sections.registry()[menu]["fields"])


def handle(path, cmd, msg, reply):
    """Serve a change or a command on a typed table. Reads go through the common object service."""
    from openros_management import ApiError
    from openros_winbox_objects import DENIED, ObjectError, UNSUPPORTED, number, selected
    pages, names = tables()[tuple(path)], Names()
    able = [page for page in pages if cmd in page["_run"]]
    if cmd == ADD:
        able = [page for page in able if "_type" not in page or fits(page, msg)]
    if able and cmd in (SET, REMOVE) and (msg.one(U, STD_ID) or 0) >= waiting.FIRST and "_waits" in selected(records(path), msg.one(U, STD_ID)).data:
        able = []
    if able:
        page, row = able[0], None
        chosen = msg.one(U, STD_ID) if holds(msg, U, STD_ID) else None
        if chosen not in (None, NONE) and any(page["type"] == "map" for page in able):
            # The tab the row belongs to comes first, then any tab that has the command.
            record = selected(records(path), chosen)
            if "_waits" in record.data:
                raise ValueError("This item is not in use yet")
            page, row = owner(able, record)
            page = page or able[0]
        target = page["_run"][cmd]
        if callable(target):
            return target(msg, reply, row) or reply
        apply(page, target, {}, row)
        return reply
    if cmd == ITEM_SET:
        def settings():
            found = records(path, settings=True) or records(path)
            return found[0].fields if found else M2()
        for page in pages:
            attrs = kept(request_attrs(page, whole(page, msg, settings), names)) if page["type"] == "item" else {}
            if attrs:
                apply(page, "set", attrs, None)
        return reply
    if cmd == ADD:
        fit = [p for p in pages if p["type"] == "map" and not p.get("nonaddable") and (p["_menu"] or p["_change"])
               and ("_type" not in p or fits(p, msg))]
        # The tab of a type inside a type comes before the one it extends.
        page = max((p for p in fit if "_type" in p), key=lambda p: len(p.get("_outer", ())), default=fit[0] if fit else None)
        if page is None:
            raise ObjectError("This table takes no new items", UNSUPPORTED)
        attrs = {key: value for key, value in kept(request_attrs(page, msg, names, creating=True)).items()
                 if value != ""}
        if attrs.get("disabled") == "false" and page["_menu"] and not switched(page["_menu"]):
            del attrs["disabled"]
        try:
            result = apply(page, "add", attrs, None)
        except (ApiError, ObjectError, ValueError):
            kept_ = waiting.add(page, attrs)
            if kept_ is None:
                raise
            return reply.add(U, STD_ID, kept_) if kept_ else reply
        ident_ = result.get(".id") if isinstance(result, dict) else result
        if ident_:
            reply.add(U, STD_ID, ident(page, result) if page["_ident"] and isinstance(result, dict) else number(ident_))
        return reply
    record = selected(records(path), msg.one(U, STD_ID))
    page, row = owner(pages, record)
    if page is None:
        raise ObjectError("This item cannot be changed here", DENIED)
    if cmd == REMOVE:
        apply(page, "remove", {}, row)
    elif cmd == MOVE:
        before = msg.one(U, NEXT)
        target = "end" if before in (None, NONE) else selected(records(path), before).data[".id"]
        apply(page, "move", {"destination": target}, row)
    elif cmd == SET:
        attrs = request_attrs(page, whole(page, msg, lambda: record.fields), names)
        if set(attrs) == {"disabled"}:
            apply(page, "disable" if attrs["disabled"] == "true" else "enable", {}, row)
        elif attrs:
            same = {key for key, value in attrs.items() if key in row and text(row[key]) == value}
            attrs = {key: value for key, value in attrs.items() if key not in same}
            if attrs:
                apply(page, "set", kept(attrs), row)
    else:
        raise ObjectError("Unsupported object operation", UNSUPPORTED)
    return reply.add(U, STD_ID, msg.one(U, STD_ID))
