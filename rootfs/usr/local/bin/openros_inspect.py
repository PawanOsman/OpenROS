# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What the console knows about a text that is being typed, for its terminals and for /console inspect.

The tree of menus, commands and arguments is the one the command engine, the script language and the pages of OpenROS
have. A Reader goes through a text from a place in it and does not stop where the grammar of a script does: it gives every
character a style, and at the end of the text it knows what can stand there. The names of the styles, the order of the
rows and their preferences are those of the reference. The sentences are OpenROS's own.
"""
from contextvars import ContextVar
from functools import lru_cache
import json
import re
from typing import NamedTuple

import openros_engine as engine
import openros_script_parse as language
from openros_script import typed_word

# Set while the connection of the caller is not encrypted. Some menus tell nothing to such a caller.
PLAIN = ContextVar("openros_inspect_plain", default=False)

NONE, DIR, CMD, ARG, META = "none", "dir", "cmd", "arg", "syntax-meta"
UNKNOWN, WRONG, SPARE, NOTE, ESCAPED = "obj-inactive", "error", "syntax-obsolete", "comment", "escaped"
LOCAL, GLOBAL, COUNTER, GIVEN, UNDEFINED = ("variable-local", "variable-global", "variable-auto", "variable-parameter",
                                            "variable-undefined")
# The colours a terminal shows the styles in.
COLOURS = {DIR: "36", CMD: "35", ARG: "32", META: "33", UNKNOWN: "31", GIVEN: "31", UNDEFINED: "31", "ambiguous": "31",
           WRONG: "37;41;1", NOTE: "37;44", LOCAL: "32;1", GLOBAL: "36;1", COUNTER: "35;1", ESCAPED: "34;1",
           "obj-disabled": "34", SPARE: "7", "flag-title": "32;1"}

# Arguments that a completion offers after the others, for each command, and those that it does not offer.
LATER = {"print": frozenset("append as-value brief comments follow follow-only group-by show-ids terse value-list oid".split()),
         "export": {"hide-sensitive"}, "ping": {"interface", "vrf"}, "convert": {"from-scheme", "to-scheme", "transform-scheme"}}
SILENT = engine.PRINT_UNUSED | {"as-string", "as-string-value", "on-event"}
# Arguments of a listing that take a value. The others stand alone.
VALUED = engine.VALUED | {"on-event", "path"}
ITEMS = frozenset("numbers number from copy-from place-before".split())
PROPERTIES = frozenset("value-name proplist order-by group-by".split())
# The arguments the usual commands take without a name.
UNNAMED = {"get": ("number", "value-name"), "edit": ("number", "value-name"), "unset": ("numbers", "value-name"),
           "move": ("numbers", "destination"), "comment": ("numbers", "comment"), "find": ("where",),
           **{verb: ("numbers",) for verb in ("set", "remove", "enable", "disable", "reset")}}
# Commands of a script that belong to no menu of the model, and what the model names and nothing serves.
OWN = {"system/script": ("import", "run-file"), "environment": ("get", "find")}
ABSENT = frozenset({"recursive-print", "interface/bridge/calea/reset-counters", "interface/bridge/calea/reset-counters-all",
                    "routing/nexthop/check-gateway"})
SCRIPTS = re.compile(r"source$|script$|^on-")
ROOT_KINDS = {"a": "any", "t": "text", "d": "time", "c": "condition", "b": "block", "n": "new", "l": "loop", "k": "known",
              "s": "script", "f": "flag"}
# The chains that are always there, and what other commands of the tools take.
CHAINS = {"ip/firewall/filter": "forward input output", "ip/firewall/nat": "dstnat input output srcnat",
          "ip/firewall/mangle": "forward input output postrouting prerouting", "ip/firewall/raw": "output prerouting",
          "interface/bridge/filter": "forward input output", "interface/bridge/nat": "dstnat srcnat"}
LINKED = {("ip/route", "gateway"): "interface", ("ipv6/route", "gateway"): "interface"}
SEVERAL = {"tcp-flags", "time"}
REQUESTS = ("self", "child", "completion", "highlight", "syntax", "error")

BLANKS = re.compile(r"[ \t\r]+")
NAME = re.compile(r"[A-Za-z0-9]+")
WORD = re.compile(r"[!#%&*+,\-./0-9:<>=@A-Z^_a-z|~]+")
VALUE = re.compile(r"[^\s;()\[\]{}\"$?\\'`]+")
KEYED = re.compile(r"(\"[^\"\\$]*\"|[A-Za-z0-9_.\-]+)=")
ENDS = "\n;)]}"
OPENERS = ("(", "$", "[", "{", '"', "!", "-", "~", ">")
OPERATORS = ("<=", ">=", "!=", "&&", "||", "<<", ">>", "->", ".", "+", "-", "*", "/", "%", "<", ">", "=", "&", "|", "^", ",",
             "~")


class Arg(NamedTuple):
    """An argument of a command. kind: what it takes. about: the words, or (menu, property), or the menu of its items."""
    name: str
    kind: str
    about: object = None
    many: bool = False
    late: bool = False


FREE = Arg("", "free")
# What another process found out about the tree. This one then needs neither the pages nor the modules of the engine.
_given = None


# ---- the tree ----
def tree():
    """What given() takes: every menu, and the arguments that the model of the menus does not have."""
    places, takes, todo = {}, {}, [""]
    while todo:
        path = todo.pop()
        places[path] = menus, commands = menu(path)
        todo += [f"{path}/{name}" if path else name for name in menus]
        takes.update((f"{path}/{name}", (list(known.values()), first)) for name in commands
                     if not plain(path, name) for known, first in (arguments(path, name),))
    return {"menus": places, "commands": takes}


def given(found):
    global _given
    _given = found
    menu.cache_clear()
    arguments.cache_clear()


def plain(path, command):
    """Whether the model or the script language tells the arguments of a command."""
    spec = engine.menus().get(path)
    return path in ("", "terminal") and language.signature(f"{path}/{command}" if path else command) or bool(
        spec and command in engine.VERBS and command in spec["args"])


@lru_cache(maxsize=None)
def menu(path):
    """The names in a menu such as "ip/pool": (menus, commands). None when there is no such menu."""
    if _given:
        found = _given["menus"].get(path)
        return found and (tuple(found[0]), tuple(found[1]))
    spec = engine.menus().get(path)
    node = spec or engine.above().get(path)
    if path == "terminal":
        return (), tuple(sorted(language.TERMINAL))
    commands = set(node["verbs"]) if node else set()
    commands.update(OWN.get(path, ()), () if path else language.ROOT)
    menus = set(node["menus"]) if node else set()
    if node is None or spec is None or spec.get("loose"):
        # What only OpenROS has.
        from openros_script_commands import EXTRA, LINKS
        from openros_sections import registry
        pages, front = registry(), path + "/" if path else ""
        for place in (*pages, *LINKS, *EXTRA):
            if place.startswith(front) and place != path and served(place):
                menus.add(place[len(front):].partition("/")[0])
        page = pages.get(path)
        if page and served(path):
            commands.update(page["actions"], ("find", "get") if "print" in page["actions"] and not node else ())
        elif node is None and path in (*LINKS, *EXTRA):
            commands.update(("print", "find", "get"), EXTRA[path][0].split() if path in EXTRA else ("add", "set", "remove"))
    commands -= {name for name in commands if name in ABSENT or f"{path}/{name}" in ABSENT}
    if not commands and not menus:
        return None
    return tuple(sorted(menus - commands)), tuple(sorted(commands))


def served(path):
    """Whether a menu that only OpenROS has is there."""
    from openros_sections import registry
    page = registry().get(path)
    return page is None or bool(page["actions"]) and page["status"] != "unavailable"


@lru_cache(maxsize=512)
def arguments(path, command):
    """What a command takes: ({name: Arg}, the names of those that can stand without one, in their order)."""
    root = language.signature(command if not path else f"{path}/{command}") if path in ("", "terminal") else None
    if root:
        first, kinds = root
        late = LATER.get(command, ())
        return {name: Arg(name, "file" if name == "file-name" else ROOT_KINDS[kind], late=name in late) if kind in ROOT_KINDS else
                Arg(name, "words", tuple(kind.split(",")), name == "options", name in late)
                for name, kind in sorted(kinds.items())}, tuple(first)
    if (path, command) == ("", "export"):
        path = "ip/pool"
    if _given and not plain(path, command):
        known, first = _given["commands"].get(f"{path}/{command}", ((), ()))
        return {arg[0]: Arg(arg[0], arg[1], tuple(arg[2]) if isinstance(arg[2], list) else arg[2], *arg[3:]) for arg in known}, tuple(first)
    spec, told = engine.menus().get(path), {}
    if spec and command in engine.VERBS and command in spec["args"]:
        first, names = UNNAMED.get(command, ()), spec["args"][command]
    else:
        found = engine.commands(path).get(command) if spec or path in engine.above() else None
        if found:
            first, names = found[1], found[2] if len(found) > 2 else spec["args"].get(command, ())
            told = getattr(found[0], "WORDS", {})
        elif spec and command in spec["args"]:
            first, names = ("number",) if "number" in spec["args"][command] else (), spec["args"][command]
        else:
            return foreign(path, command)
    late, found = LATER.get(command, ()), {
        name: Arg(name, "words", told[name]) if name in told else argument(path, spec, command, name) for name in sorted(names)}
    return ({name: arg._replace(late=name in late) for name, arg in found.items()},
            tuple(name for name in first if name in found and found[name].kind != "flag"))


def argument(path, spec, command, name):
    """One argument of a command of the engine."""
    if command in ("print", "export", "find"):
        if name == "where":
            return Arg(name, "where", path)
        if name not in VALUED:
            return Arg(name, "flag")
        if name in ("path", "on-event", "interval"):
            return Arg(name, "text")
    if spec and (name in ITEMS or name == "destination" and command == "move"):
        return Arg(name, "items", path, name in ("numbers", "from"))
    if spec and name in PROPERTIES:
        return Arg(name, "names", (path, command == "edit"), name != "value-name")
    if name in engine.FLAGS:
        return Arg(name, "flag")
    if name in ("file", "file-name"):
        return Arg(name, "file")
    if name == "interface" and not (spec and name in spec["props"]):
        return Arg(name, "items", "interface", command.startswith("monitor"))
    if (path, command) == ("console", "inspect"):
        return Arg(name, "words", REQUESTS, True) if name == "request" else Arg(name, "text", None, name != "input")
    prop = spec["props"].get(name) if spec else None
    if prop is None or command == "reset":
        return Arg(name, "flag" if command == "reset" else "text")
    if prop["k"] == "flag" and command == "add":
        return Arg(name, "flag")
    if SCRIPTS.search(name) and prop["k"] == "str":
        return Arg(name, "script")
    return Arg(name, "prop", (path, name), several(path, name, prop))


def several(path, name, prop):
    """Whether a property takes more than one value, with commas between them."""
    rule = engine.refusals(path).get(name)
    return name in SEVERAL and "firewall" in path or prop["k"] in ("list", "ports") or any(kind.startswith("array") for kind in prop.get("t", ())) or bool(
        prop.get("w") and prop["k"] == "str" and rule and rule[6] in (1, 2))


def foreign(path, command):
    """The arguments of a command in a menu that only OpenROS has."""
    from openros_script_commands import EXTRA, LINK_FIELDS, LINKS
    from openros_sections import registry
    page = registry().get(path)
    fields = ({field["key"]: field for field in page["fields"]} if page else
              {name: {} for name in (EXTRA[path][1] if path in EXTRA else LINK_FIELDS.get(LINKS.get(path), "")).split()})
    single = bool(page and page["single"])
    first = () if single or command in ("print", "find", "add") else ("numbers",)
    if command == "find":
        return {"where": Arg("where", "where", path)}, ("where",)
    if command == "print":
        return {name: Arg(name, "flag") if name in ("as-value", "count-only", "detail") else Arg(name, "where", path)
                for name in ("as-value", "count-only", "detail", "where")}, ()
    if command == "get":
        first, names = (*first, "value-name"), ()
    else:
        names = [name for name, field in fields.items() if not field.get("ro")] if command not in (
            "remove", "enable", "disable", "comment", "move", "start", "stop", "export") else ()
    found = {name: Arg(name, "text") for name in (*names, *first)}
    for name, field in fields.items():
        if name in found and (field.get("choices") or field.get("type") == "bool"):
            choices = ("no", "yes") if field.get("type") == "bool" else tuple(map(str, field["choices"]))
            found[name] = Arg(name, "words", choices)
    return dict(sorted(found.items())), first


def properties(path):
    """The names that a condition on a menu can use."""
    spec = engine.menus().get(path)
    if spec or _given:
        return {".id", *(spec or {"props": ()})["props"]}
    from openros_sections import registry
    page = registry().get(path)
    return {".id", *(field["key"] for field in page["fields"] if not field.get("secret"))} if page else {".id"}


def words(arg):
    """The words an argument can be completed to, and whether it takes no other."""
    if arg.kind == "words":
        return arg.about, True
    if arg.kind != "prop":
        return (), False
    prop = engine.menus()[arg.about[0]]["props"][arg.about[1]]
    if prop["k"] == "bool":
        return ("no", "yes"), True
    if arg.about[1] in ("chain", "jump-target"):
        return tuple(CHAINS.get(arg.about[0].replace("ipv6", "ip"), "").split()), False
    rule = engine.refusals(arg.about[0]).get(arg.about[1])
    return tuple(prop.get("w") or ()), prop["k"] == "enum" or bool(rule and rule[4] is not None and rule[5] == 0 and rule[6])


def wrong(arg, part):
    """Whether the console refuses a word before it runs the command."""
    known, closed = words(arg)
    if not closed or not part:
        return False
    if arg.kind == "prop":
        path, name = arg.about
        rule = engine.refusals(path).get(name)
        if rule:
            if len(rule) > 8 or part.isdecimal() and rule[2] is None or part[:1] == "*":
                return False
            known = (*known, *engine._refusals["words"][rule[7]])
        if engine.menus()[path]["props"][name]["k"] != "bool" and not arg.many:
            part = part.removeprefix("!")
    elif arg.many:
        part = part.removeprefix("!")
    return not any(word.startswith(part) for word in known)


def said(arg):
    """What an argument is for, in the words that F1 has for it."""
    if arg.name in engine.WORD_HELP:
        return engine.WORD_HELP[arg.name]
    if arg.kind == "prop":
        return engine.takes(engine.menus()[arg.about[0]], arg.about[1])
    if arg.kind == "words":
        return "one of: " + ", ".join(arg.about)
    return {"time": "a time, such as 30s or 1h30m", "block": "commands between { and }", "flag": ""}.get(arg.kind, "")


def items(path):
    """The items of a menu that have a name: [(name, style, comment)]. Nothing for a caller that may not list them, and for
    names that are secrets."""
    import openros_rights as rights
    spec = engine.menus().get(path)
    if spec is None or not spec.get("name") or path == "snmp/community":
        return []
    try:
        rights.check(path, "print")
        if PLAIN.get():
            # Some menus tell their items to an encrypted connection only.
            from openros_management import ApiError, execute
            try:
                execute(path + "/print", {"count-only": ""}, reference=True)
            except ApiError:
                return []
        with engine.live().state() as data:
            rows = engine.live().rows(path, data)
    except (OSError, ValueError, KeyError):
        return []
    if path == "file":
        return [(row["name"] + "/", DIR, "") if row.get("type") == "directory" else (row["name"], "flag-title", "") for row in rows]
    return [(row[spec["name"]], "obj-disabled" if row.get("disabled") == "true" else UNKNOWN if row.get("inactive") == "true"
             or row.get("invalid") == "true" else NONE, row.get("comment", "")) for row in rows if row.get(spec["name"])]


class Stop(Exception):
    """A mistake after which nothing in the text can be told."""


class Reader:
    """One pass through a text. path: the menu it is typed in. known: the global variables that it can use. ending: whether
    what can stand at the end is wanted as well. full: give the names of items the style of their item, which takes long."""

    def __init__(self, text, path="", known=(), *, ending=False, full=False, names=None):
        self.text, self.end, self.at, self.menu = text, len(text), 0, path
        self.styles, self.scopes = [NONE] * len(text), [dict.fromkeys(known, GLOBAL)]
        self.ending, self.full, self.names = ending, full, lru_cache(maxsize=None)(names or items)
        # What can stand at the end of the text (first: the row in front of a condition without its word), and the place it belongs to.
        self.rows, self.place, self.frame, self.typed, self.first = [], None, ("menu", path), None, None
        try:
            self.program("")
        except (Stop, RecursionError):
            pass

    # What the terminals and the command ask for.

    def highlight(self):
        """The style of every byte of the text."""
        if self.text.isascii():
            return list(self.styles)
        return [style if style != WRONG or not at else NONE for char, style in zip(self.text, self.styles)
                for at, _ in enumerate(char.encode("utf-8", "replace"))]

    def completion(self):
        rows = self.rows
        if not self.text.isascii():
            for row in rows:
                row["offset"] = len(self.text[:row["offset"]].encode("utf-8", "replace"))
        return rows

    # Steps through the text.

    def mark(self, start, end, style):
        self.styles[start:end] = [style] * (end - start)

    def char(self):
        return self.text[self.at] if self.at < self.end else ""

    def ended(self):
        return self.at >= self.end or self.text[self.at] in ENDS

    def take(self, style, size=1):
        self.mark(self.at, self.at + size, style)
        self.at += size

    def blanks(self):
        """Pass the blanks, also those behind a backslash at the end of a line."""
        while True:
            found = BLANKS.match(self.text, self.at)
            if found:
                self.at = found.end()
            elif self.text.startswith("\\\n", self.at):
                self.take(ESCAPED, 2)
            else:
                return

    def fail(self):
        if self.at < self.end:
            self.mark(self.at, self.at + 1, WRONG)
        raise Stop

    def here(self, rows, *place):
        """The text ends here. The innermost one that says so knows best."""
        if self.place is None and self.at >= self.end:
            self.place = place
            if self.ending:
                self.rows = rows()

    # Commands.

    def program(self, closing):
        """Commands up to the closing bracket, which stays."""
        while True:
            self.blanks()
            c = self.char()
            if not c:
                self.here(lambda: self.begin(fresh=self.text.rstrip(" \t")[-1:] in ("", "\n") or self.text[-1] not in " \t"), "menu", self.menu)
                return
            if c == "\n":
                self.at += 1
            elif c == ";":
                self.take(META)
            elif c == "#":
                end = self.text.find("\n", self.at) + 1 or self.end
                self.take(NOTE, end - self.at)
                if end == self.end and self.text[-1] != "\n":
                    self.here(lambda: self.begin(fresh=False), "menu", self.menu)
            elif c == closing:
                return
            elif c in "]}":
                raise Stop
            else:
                self.command(closing)

    def inside(self, closing):
        """The commands in a pair of brackets, with the names they declare."""
        self.take(META)
        kept = self.menu
        self.scopes.append({})
        self.program(closing)
        self.scopes.pop()
        self.menu = kept
        self.close(closing)

    def close(self, closing):
        if self.at < self.end:
            if self.char() != closing:
                self.fail()
            self.take(META)
            self.here(self.behind, *self.frame)

    def command(self, closing):
        c, path = self.char(), self.menu
        if c == "{":
            self.inside("}")
            before = self.at
            self.blanks()
            if not self.ended():
                self.at = before
                self.fail()
            self.here(self.behind, "menu", self.menu)
            return
        if c in "[($":
            self.frame = "menu", self.menu
            self.value(FREE)
            self.free()
            return
        if c in "/:":
            self.take(DIR)
            path = ""
            self.here(lambda: self.begin(path, sign=False), "menu", "")
            self.blanks()
            self.here(lambda: self.begin(path, sign=False, fresh=False), "menu", "")
            if self.ended():
                return
        while True:
            found = language.STEP.match(self.text, self.at)
            if not found:
                self.fail()
            word, start, at = found[0], self.at, path
            self.at = found.end()
            if word == ".." and path:
                self.mark(start, self.at, DIR)
                path = path.rpartition("/")[0]
                above = path
                self.here(lambda: self.begin(above, sign=False, up=True), "menu", above)
            else:
                menus, commands = menu(path) or ((), ())
                name = engine.named(word, menus + commands) if word != ".." else None
                self.here(lambda: self.names_typed(at, start), "menu", at)
                if name is None:
                    self.mark(start, self.at, UNKNOWN)
                    self.frame = "menu", at
                    self.free()
                    return
                if name in commands:
                    self.mark(start, self.at, CMD)
                    self.arguments(path, name)
                    return
                self.mark(start, self.at, DIR)
                path = f"{path}/{name}" if path else name
            inner = path
            if self.char() == "/":
                self.take(DIR)
                self.here(lambda: self.begin(inner, sign=False), "menu", inner)
                self.blanks()
                spaced = True
            else:
                before = self.at
                self.blanks()
                spaced = before < self.at
            if self.ended():
                self.here(lambda: self.begin(inner, sign=False, fresh=False), "menu", inner)
                self.menu = path
                return
            if not spaced:
                self.fail()
            if self.char() == "{":
                kept, self.menu = self.menu, path
                self.inside("}")
                self.menu = kept
                return

    def free(self):
        """The arguments of something that is not known, such as a function."""
        frame = self.frame
        while True:
            before = self.at
            self.blanks()
            if self.at >= self.end and before < self.at:
                self.here(self.anything, *frame)
            if self.ended():
                return
            if before == self.at:
                self.fail()
            key = language.KEY.match(self.text, self.at)
            if key and self.text.startswith("=", key.end()):
                self.at = key.end()
                self.take(META)
                self.here(self.anything, *frame)
                if self.ended() or self.char() in " \t":
                    continue
            self.value(FREE)

    def arguments(self, path, command):
        """The arguments of a command."""
        known, first = arguments(path, command)
        left, waiting = dict(known), list(first)
        declares = GLOBAL if command == "global" else LOCAL if command == "local" else COUNTER if command in ("for", "foreach") else LOCAL
        frame = self.frame = "command", path, command
        kept, self.menu = self.menu, path or self.menu
        if command not in ("local", "global") or path:
            self.scopes.append({})
        depth = len(self.scopes)
        while True:
            before = self.at
            self.blanks()
            if self.at >= self.end and before < self.at:
                self.here(lambda: self.expected(left, waiting), *frame)
            if self.ended():
                break
            if before == self.at:
                self.fail()
            c, start = self.char(), self.at
            found = language.GIVEN.match(self.text, start)
            word = found[0] if found else ""
            if waiting and left[waiting[0]].kind == "where" and word != "where":
                self.condition(path, True)
                break
            if c == "!":
                self.negated(path, left)
                continue
            if found and self.text.startswith("=", found.end()):
                name = engine.named(word, left)
                if name and left[name].kind in ("flag", "where"):
                    name = None
                self.mark(start, found.end(), ARG if name else UNKNOWN)
                self.at = found.end()
                self.take(META)
                arg = left.pop(name) if name else FREE
                if name in waiting:
                    waiting.remove(name)
                self.here(lambda: self.value_rows(arg, self.at) if name else self.anything(True), *(("argument", arg) if name else frame))
                self.blanks()
                if not self.ended():
                    self.value(arg, declares)
                    self.frame = frame
                continue
            if waiting and left[waiting[0]].kind != "where":
                name = waiting.pop(0)
                arg = left.pop(name)
                if found and found.end() == self.end or arg.kind in ("items", "prop", "names"):
                    around = {**left, name: arg}
                    self.here_typed(lambda at=start: self.value_rows(arg, at, around), *frame)
                self.value(arg, declares, unnamed=True)
                self.frame = frame
                continue
            if not found:
                self.fail()
            name = engine.named(word, left)
            self.at = found.end()
            if name is None:
                self.mark(start, self.at, UNKNOWN)
                self.here(lambda: self.argument_typed(left, start), *frame)
                continue
            arg = left[name]
            self.here(lambda: self.argument_typed(left, start), *frame)
            self.mark(start, self.at, ARG)
            if self.at >= self.end:
                if arg.kind != "flag":
                    self.mark(start, start + 1, WRONG)
                break
            left = {key: value for key, value in left.items() if key != name}
            if arg.kind == "flag":
                continue
            before = self.at
            self.blanks()
            if arg.kind == "where":
                self.mark(before, self.at, META)
                self.condition(path)
                break
            self.mark(before, self.at, SPARE)
            self.here(lambda: self.value_rows(arg, self.at), "argument", arg)
            if self.ended():
                break
            if before == self.at or self.char() == "=":
                self.fail()
            self.value(arg, declares)
            self.frame = frame
        del self.scopes[depth - 1 if command not in ("local", "global") or path else depth:]
        self.menu = kept

    def here_typed(self, rows, *place):
        """What can stand at the end when the value that comes now is the last word."""
        self.typed = rows, place

    def negated(self, path, left):
        """An argument with ! in front, which takes back what it holds."""
        start = self.at
        can = [name for name, arg in left.items() if arg.kind == "prop" and negatable(arg)]
        found = language.GIVEN.match(self.text, start + 1)
        if not found:
            self.at = min(self.end, start + 1)
            self.here(lambda: [self.arg_row(left[name], start + 1) for name in can], *self.frame)
            self.at = start
            self.fail()
        begun = [name for name in can if name.startswith(found[0])]
        self.at = found.end()
        self.here(lambda: [self.arg_row(left[name], start + 1) for name in begun], *self.frame)
        name = engine.named(found[0], can)
        if name is None:
            if begun:
                self.mark(start, self.at, "ambiguous")
                return
            self.at = start
            self.fail()
        self.mark(start + 1, self.at, ARG)
        left.pop(name)

    # Values.

    def value(self, arg, declares=LOCAL, unnamed=False):
        """One value of a command. What follows it must be a blank or the end of the command."""
        c, start, kind = self.char(), self.at, arg.kind
        typed, self.typed = self.typed, None
        rows, place = typed or ((lambda: self.value_rows(arg, start)), self.frame if unnamed or kind == "free" else ("argument", arg))
        if kind in ("new", "loop"):
            self.declare(arg, declares)
        elif kind == "known" and c not in "$([":
            found = NAME.match(self.text, self.at)
            self.at = found.end() if found else self.at
            self.here(lambda: self.value_rows(arg, start), *place)
            style = self.known(found[0]) if found else GIVEN
            if style == GIVEN:
                self.at = start
                self.fail()
            self.mark(start, self.at, style)
        elif c == '"':
            self.quoted(True)
        elif c == "$":
            self.variable()
        elif c == "(":
            self.brackets()
        elif c == "[":
            self.inside("]")
        elif c == "{" and kind in ("block", "script", "free"):
            self.inside("}")
        elif c == "{" and kind == "any":
            self.array()
        elif kind == "block":
            self.at = self.end
            self.here(rows, *place)
            raise Stop
        elif kind == "condition":
            found = VALUE.match(self.text, self.at)
            if not found:
                self.fail()
            self.mark(start, found.end(), UNKNOWN)
            self.fail()
        else:
            self.word(arg, rows, place)
        if not self.ended() and self.char() not in " \t\r" and not self.text.startswith("\\\n", self.at):
            self.fail()

    def word(self, arg, rows, place):
        """A value that is written without quotes."""
        found, start = WORD.match(self.text, self.at), self.at
        if not found or self.char() == "!" and arg.kind not in ("prop", "free"):
            self.fail()
        parts = found[0].split(",") if arg.many else [found[0]]
        source = self.full and (arg.about if arg.kind == "items" else self.linked(arg))
        styles = {name: style for name, style, _ in self.names(source)} if source else {}
        for part in parts:
            if self.at > start:
                self.take(META)
            if part[:1] == "!" and arg.kind == "prop" and words(arg)[0] != ("no", "yes"):
                self.take(META)
                part = part[1:]
            if wrong(arg, part):
                self.fail()
            if part in styles:
                self.mark(self.at, self.at + len(part), styles[part])
            sign = part.find("-" if arg.name == "time" else "/") if arg.name == "time" or self.pair(arg) else 0
            if sign > 0:
                self.mark(self.at + sign, self.at + sign + 1, META)
            self.at += len(part)
        self.here(rows, *place)

    @staticmethod
    def pair(arg):
        """Whether a property has two halves with a stroke between them."""
        if arg.kind != "prop":
            return False
        prop = engine.menus()[arg.about[0]]["props"][arg.about[1]]
        return arg.about == ("ip/address", "address") or prop.get("f") in ("speed", "rate") and "/" in prop.get("d", "")

    def declare(self, arg, style):
        """The name of a new variable, or several with commas between them."""
        style, rows = LOCAL if arg.name == "error" else style, self.behind
        while True:
            start = self.at
            if self.char() == '"':
                end = self.text.find('"', start + 1)
                if end < 0:
                    self.at = self.end
                    self.here(rows, *self.frame)
                    raise Stop
                name, self.at = self.text[start + 1:end], end + 1
            else:
                found = NAME.match(self.text, start)
                if not found:
                    if self.at >= self.end:
                        return
                    self.fail()
                name, self.at = found[0], found.end()
            self.mark(start, self.at, style)
            self.scopes[-1].setdefault(name, style)
            self.here(rows, *self.frame)
            if arg.kind != "loop" or self.char() != ",":
                return
            self.take(META)

    def known(self, name):
        """The style of a variable."""
        return next((scope[name] for scope in reversed(self.scopes) if name in scope), GIVEN)

    def variable(self, inside=False, closing=None):
        """A variable, or the brackets behind a dollar sign. inside: in a text. closing: in an expression up to there."""
        self.take(META)
        start, c = self.at, self.char()
        if not c:
            self.here(lambda: self.variables(start, inside), "value")
            return
        if c == "(":
            self.brackets()
        elif c == "[":
            self.inside("]")
        elif c == '"' and (not inside or self.text.find('"', start + 1) < 0):
            end = self.text.find('"', start + 1)
            if end < 0:
                self.take(META)
                raise Stop
            self.mark(start, end + 1, self.known(self.text[start + 1:end]))
            self.at = end + 1
        else:
            found = NAME.match(self.text, start)
            if not found:
                if inside and c == '"':
                    return
                self.fail()
            self.at = found.end()
            self.mark(start, self.at, self.known(found[0]))
            if not inside:
                self.here(lambda: self.variables(start)[:-2] + self.after_operand(closing) if closing is not None
                          else self.variables(start), "value")

    def quoted(self, alone):
        """A text in quotes. alone: it is no part of an expression."""
        start, plain, frame = self.at, True, self.frame
        self.take(META)
        self.here(self.behind, *frame)
        while self.at < self.end:
            c = self.char()
            if c == '"':
                self.take(META)
                self.here(self.behind, *frame)
                return
            if c == "$":
                plain = False
                self.variable(True)
            elif c == "\\":
                after = self.text[self.at + 1:self.at + 2]
                if after == "\n":
                    self.take(ESCAPED)
                    self.at += 1
                    continue
                size = 2 if after in language.ESCAPES else 3 if after in "0123456789ABCDEF" else 0
                if after and (not size or size == 3 and self.text[self.at + 2:self.at + 3] not in "0123456789ABCDEF"):
                    self.at += 1 if not size else 2
                    self.mark(start, self.at, NONE)
                    self.fail()
                self.take(ESCAPED, min(size, self.end - self.at) if after else 1)
            else:
                self.at += 1
        if plain and alone:
            self.mark(start, self.end, NONE)
        self.here(lambda: [row("<string>", NONE, start + 1, -1), *self.behind()], *frame)
        raise Stop

    # Expressions.

    def brackets(self, path=None):
        self.take(META)
        self.expression(")", path)
        self.close(")")

    def array(self):
        """{1;2;"a"=3}"""
        self.take(META)
        first = True
        while True:
            self.gaps()
            start = self.at
            self.here(lambda: self.element(first), "value")
            if self.char() in ("}", ""):
                break
            key = KEYED.match(self.text, self.at)
            if key:
                self.at = key.end() - 1
                self.take(META)
                self.here(lambda: self.operand_rows("}", ()), "value")
            self.expression("}")
            if self.char() == ";":
                if start == self.at:
                    self.fail()
                self.take(META)
            first = False
        self.close("}")

    def gaps(self):
        """Blanks and ends of lines."""
        while True:
            self.blanks()
            if self.char() != "\n":
                return
            self.at += 1

    def condition(self, path, bare=False):
        """What follows where. bare: the word itself was left out."""
        start = self.at
        at = self.end
        if not self.char():
            self.here(lambda: [row(" ", NONE, at, 64), *self.operand_rows("", properties(path))], "argument", Arg("where", "where", path))
        elif bare and language.STEP.fullmatch(self.text, start):
            self.first = row("", UNKNOWN, start, -20)
        self.expression("", path)

    def expression(self, closing, path=None):
        """Operands and operators up to the closing bracket, or to the end of the command. path: the menu whose
        properties a condition names."""
        props, wants, last = properties(path) if path is not None else (), True, None
        while True:
            before = self.at
            self.blanks()
            c, start, typed = self.char(), self.at, before == self.at and not wants
            if not c:
                if not typed:
                    self.here((lambda: self.operand_rows(closing, props)) if wants else
                              (lambda: self.operator_rows(closing, props)), *(("argument", Arg("", "words", ())) if props else ("value",)))
                return
            if c == closing or not closing and c in ENDS or closing == "}" and c == ";":
                return
            if not wants:
                sign = language.SIGNS.match(self.text, start)
                if sign:
                    word = sign[0].isalpha()
                    if word or last in props and path is not None:
                        self.mark(before, start, META)
                    self.take(META, len(sign[0]))
                    if last in props and not word and path is not None and self.char() in (" ", "\t"):
                        self.fail()
                    wants = True
                    if last in props and sign[0] in ("=", "!=") and path is not None:
                        wants = self.compared(path, last, closing)
                    last = None
                    self.here(lambda: self.operand_rows(closing, props), "value")
                    continue
                if before == start and c not in '"$([{!':
                    self.fail()
            last = None
            if c in "!-~>":
                self.take(META)
                wants = True
                self.here(lambda: self.operand_rows(closing, props), "value")
                continue
            if c == '"':
                self.quoted(False)
            elif c == "$":
                self.variable(closing=closing)
            elif c == "(":
                self.brackets(path)
            elif c == "[":
                self.inside("]")
            elif c == "{":
                self.array()
            else:
                found = language.STEP.match(self.text, start) if props else None
                if not found or found[0] not in props:
                    found = language.ATOM.match(self.text, start)
                if not found:
                    self.fail()
                self.at, last = found.end(), found[0]
                self.mark(start, self.at, LOCAL if last in props else NONE if constant(last) else UNDEFINED)
                self.here(lambda: self.operand_typed(closing, props, start), "value")
            wants = False

    def compared(self, path, name, closing):
        """The value a property is compared with. False once it was read."""
        spec = engine.menus().get(path)
        arg = argument(path, spec, "set", name) if spec and name in spec["props"] else Arg(name, "text")
        if arg.kind in ("script", "items", "file"):
            arg = Arg(name, "text")
        start = self.at
        self.here(lambda: self.value_rows(arg, start, inside=True), "argument", arg)
        if self.char() == '"':
            self.quoted(True)
            return False
        if self.ended() or self.char() in "$([":
            return True
        found = VALUE.match(self.text, start)
        if not found:
            self.fail()
        if any(wrong(arg, part) for part in (found[0].split(",") if arg.many else [found[0]])):
            self.fail()
        self.at = found.end()
        self.here(lambda: self.value_rows(arg, start, inside=True) + self.after_operand(closing), "argument", arg)
        return False

    # What can stand at the end.

    def begin(self, path=None, sign=True, fresh=True, up=False):
        """The start of a command. sign: a new command may start here. fresh: no blank is in front."""
        path, at = self.menu if path is None else path, self.end
        rows = [row("/", DIR, at, 95, True)] if up else []
        rows += [row(" ", NONE, at, -1)] if fresh else []
        if sign:
            rows += [row("/", DIR, at, 95, True), row(":", DIR, at, 95, True), *(row(c, META, at, 75) for c in "[($")]
        rows += [row("{", META, at, 40), row(";", META, at, 40)]
        if path and not up:
            rows.append(row("..", DIR, at, 95, True, "go up"))
        return rows + self.menu_rows(path, "", at)

    @staticmethod
    def menu_rows(path, begun, at):
        menus, commands = menu(path) or ((), ())
        # A menu that only holds other menus has its export at the end.
        late = {"export"} if path in engine.above() or path == "interface" else set()
        rows = []
        for name in sorted({*menus, *commands}, key=lambda name: (name in late, name)):
            if name.startswith(begun):
                second = not path and (name in language.ROOT or name in ("environment", "terminal")) and name not in FIRST or name == "get"
                rows.append(row(name, CMD if name in commands else DIR, at, 95 if second else 96, True, explained(path, name)))
        return rows

    def names_typed(self, path, start):
        """The name of a menu or a command that is being typed."""
        begun, at = self.text[start:self.end], self.end
        rows = self.menu_rows(path, begun, start)
        menus, commands = menu(path) or ((), ())
        name = engine.named(begun, menus + commands)
        if name is None:
            return rows + [row("", UNKNOWN, start, -20), row(" ", NONE, at, 64), row(" ", NONE, at, 80), row(" ", NONE, at, 80)]
        if name in commands:
            return rows + [row(" ", NONE, at, 80), row(";", META, at, 40)]
        return rows + [row("/", DIR, at, 95, True), row(" ", NONE, at, -1), row("{", META, at, 40), row(";", META, at, 40)]

    def behind(self):
        """Behind something that is whole."""
        return [row(" ", NONE, self.end, 80), row(";", META, self.end, 40)]

    def anything(self, named=False):
        at = self.end
        return [row("<value>", NONE, at, -1)] * (1 if named else 2) + opened(at)

    @staticmethod
    def arg_row(arg, at):
        return row(arg.name, ARG, at, 95 if arg.late else 96, True, said(arg))

    def expected(self, left, waiting):
        """The next argument of a command."""
        at = self.end
        rows = [row("!", NONE, at, 80)] + [self.arg_row(arg, at) for name, arg in left.items() if name not in SILENT]
        only = next(iter(left.values())) if len(rows) == 2 and len(left) == 1 or waiting and len(rows) == 2 else None
        if only is None or only.kind == "flag":
            rows.append(row("", UNKNOWN, at, -20))
        else:
            rows.append(row(" ", META, at, 95, True) if only.kind == "where" else row("=", META, at, 95, True))
        if waiting:
            arg = left[waiting[0]]
            if arg.kind in ("new", "loop"):
                return rows + [row(" ", NONE, at, 64)]
            rows.append(row(" ", NONE, at, 64))
            if arg.kind == "where":
                return rows + self.operand_rows("", properties(arg.about))
            return rows + self.value_rows(arg, at)[2:] + (self.behind() if arg.kind == "names" and single(arg.about[0]) else [])
        if only and only.kind not in ("flag", "where"):
            rows.append(row(" ", SPARE, at, -10))
        return rows + [row(";", META, at, 40)]

    def argument_typed(self, left, start):
        """The name of an argument that is being typed."""
        begun, at = self.text[start:self.end], self.end
        found = [arg for name, arg in left.items() if name.startswith(begun) and name not in SILENT]
        found = [left[begun]] if begun in left else found
        rows = [self.arg_row(arg, start) for arg in found]
        if len(found) == 1 and found[0].kind == "where":
            return rows + [row(" ", META, at, 95)]
        if len(found) == 1 and found[0].kind != "flag":
            return rows + [row("=", META, at, 95, True), row(" ", SPARE, at, -10)]
        return rows + ([] if len(found) == 1 else [row("", UNKNOWN, start, -20)]) + self.behind()

    def value_rows(self, arg, start, around=None, inside=False):
        """The value of an argument, from its first character on. around: the arguments that could stand here as well."""
        typed, at, kind = self.text[start:self.end], self.end, arg.kind
        known, closed = words(arg)
        if arg.many and kind != "words" or kind == "words" and arg.many:
            cut = typed.rfind(",") + 1
        else:
            cut = 0
        part, start = typed[cut:], start + cut
        bang = part[:1] == "!" and kind == "prop" and known != ("no", "yes")
        part, start = part[bang:], start + bang
        found = []
        if kind in ("items", "prop") and (kind == "items" or self.linked(arg)):
            found = self.item_rows(arg.about if kind == "items" else self.linked(arg), part, start)
        elif kind == "file":
            found = [row(name, style, start, 96, True) for name, style, _ in self.names("file")
                     if name.startswith(part) and (arg.name != "file-name" or name.endswith((".rsc", "/")))]
        elif kind == "names":
            menu_, settable = arg.about
            hidden = {".id"} | ({name for name, prop in engine.menus()[menu_]["props"].items() if prop.get("ro")} if settable else set())
            found = [row(name, NONE, start, 96, True) for name in sorted(properties(menu_) - hidden) if name.startswith(part)]
        elif kind == "known":
            found = [found for found in self.variables(start) if found["preference"] == 96]
            return [row("", UNKNOWN, start, -20)] + found if part else (
                [] if around else [row(" ", NONE, at, -1), row(" ", NONE, at, 64)]) + found + self.opening(arg, at)
        if known:
            style = ARG if known == ("no", "yes") else NONE
            found = [row(word, style, start, 96, True) for word in known if word.startswith(part)]
        if not part:
            rows = [] if cut or bang else ([] if inside else [row(" ", NONE, at, -1), row(" ", NONE, at, 64)]) + self.opening(arg, at)
            if not cut and not bang and not inside and kind == "prop" and negatable(arg):
                rows.append(row("!", META, at, 96, True))
            if kind == "names" and arg.name == "order-by" and not cut:
                rows.append(row("-", META, at, 96, True))
            if kind == "items":
                rows += [row("*", NONE, at, -1), row("<number>", NONE, at, -1)]
            rows += found
            linked = arg.about if kind == "items" else self.linked(arg)
            called = bool(linked and (engine.menus().get(linked) or {}).get("name"))
            if kind == "names" or called and (kind == "items" or engine.menus()[arg.about[0]]["props"][arg.about[1]]["k"] == "ref"):
                rows.append(row("*", NONE, at, -1))
            if known and closed and kind == "prop" and self.numbered(arg):
                rows.append(row("<number>", NONE, at, -1))
            if not closed and kind not in ("new", "loop", "known", "script", "condition") and (kind != "items" or called) and not (
                    kind == "names" and single(arg.about[0]) and arg.name == "value-name"):
                rows.append(row("<value>", NONE, at, -1))
            return rows
        if closed and not found:
            return []
        rows = []
        if around is not None and not cut:
            rows = [self.arg_row(other, start) for name, other in around.items() if name.startswith(typed)]
            rows += [row("", UNKNOWN, start, -20)]
        rows += found
        if around is not None and kind == "names":
            return rows + self.behind()
        if not found or kind == "items" or known and not closed or inside and not known:
            rows.append(row("<value>", NONE, start, -1))
        if arg.many and not inside:
            rows.append(row(",", META, at, 75 if kind == "items" else 0, bool(known) or kind == "names"))
        return rows if inside else rows + self.behind()

    def item_rows(self, path, part, start):
        return [row(name, style, start, 96, True, comment) for name, style, comment in sorted(self.names(path))
                if name.startswith(part)]

    @staticmethod
    def numbered(arg):
        """Whether a property that takes certain words takes their numbers too."""
        rule = engine.refusals(arg.about[0]).get(arg.about[1])
        return bool(rule and rule[4] is not None and rule[2] is None)

    @staticmethod
    def linked(arg):
        """The menu whose items a property names."""
        prop = engine.menus()[arg.about[0]]["props"][arg.about[1]] if arg.kind == "prop" else {}
        return prop.get("to") or LINKED.get(arg.about)

    @staticmethod
    def opening(arg, at):
        """What a value can start with besides its own characters."""
        if arg.kind == "block":
            return [row("{", META, at, 40), row("[", SPARE, at, -10)]
        if arg.kind in ("new", "loop"):
            return []
        return opened(at) + ([row("{", META, at, 75)] if arg.kind == "any" else [row("{", META, at, 95)] if arg.kind == "script" else [])

    def variables(self, start, inside=False):
        """A variable that is being typed."""
        begun, at, found = self.text[start:self.end], self.end, {}
        for scope in self.scopes:
            found.update(scope)
        rows = [row(name, style, start, 96, True) for name, style in sorted(found.items()) if name.startswith(begun)]
        if begun:
            return rows + self.behind()
        return ([row('"', META, at, 75)] if inside else rows) + opened(at)

    def element(self, first):
        """The start of an element of an array."""
        at, rank = self.end, 64 if first else 80
        return [row(" ", NONE, at, rank), row("\r", NONE, at, rank), row("\n", NONE, at, rank), row("<value>", NONE, at, -1),
                *self.operand_rows("}", ())]

    def named_rows(self, props, begun, at):
        """The properties and the variables that an operand can name."""
        found = {}
        for scope in self.scopes:
            found.update(scope)
        found = dict(sorted(found.items())) | dict.fromkeys(sorted(props), LOCAL)
        return [row(name, style, at, 96, True) for name, style in found.items() if name.startswith(begun)]

    @staticmethod
    def closers(closing, at):
        return [row(" ", META, at, 75), row(closing, META, at, 75)] if closing else []

    def operand_rows(self, closing, props):
        at = self.end
        return [row(" ", NONE, at, 80), *(row(c, META, at, 75) for c in OPENERS), row("", META, at, 75),
                *self.named_rows(props, "", at), row("<value>", NONE, at, -1), *self.closers(closing, at)]

    def operand_typed(self, closing, props, start):
        typed, first = self.text[start:self.end], [self.first] if self.first and self.first["offset"] == start else []
        element = [row("=", META, self.end, 95, True), row(";", META, self.end, 75)] if closing == "}" else []
        return [*first, row("", META, start, 75), *self.named_rows(props, typed, start),
                *([] if typed in props else [row("<value>", NONE, start, -1)]), *self.after_operand(closing), *element]

    def after_operand(self, closing):
        at = self.end
        return [*(row(sign, META, at, 75) for sign in OPERATORS), row(" ", NONE, at, 80), *(row(c, META, at, 75) for c in OPENERS),
                *(self.closers(closing, at) if closing else self.behind())]

    def operator_rows(self, closing, props):
        at = self.end
        return [*(row(sign, META, at, 75) for sign in OPERATORS), row("", META, at, 75), *(row(c, META, at, 75) for c in OPENERS),
                row("", META, at, 75), *self.named_rows(props, "", at), row("<value>", NONE, at, -1),
                *(self.closers(closing, at) if closing else self.behind())]


# Commands of the root that a completion offers first.
FIRST = frozenset("beep import password quit redo undo export ping".split())


def row(completion, style, offset, preference, show=False, text=""):
    return {"type": "completion", "completion": completion, "style": style, "offset": offset, "preference": preference,
            "show": show, "text": text}


def opened(at):
    return [row(c, META, at, 75) for c in ("[", "(", "$", '"')]


def constant(word):
    """Whether a word in an expression is a value by itself."""
    try:
        return typed_word(word, False) is not None or bool(re.fullmatch(r"[a-z]{3}/\d{1,2}/\d{4}", word))
    except ValueError:
        return False


def single(path):
    """Whether a menu has no items."""
    return bool(engine.menus()[path]["single"])


def negatable(arg):
    """Whether a value can have ! in front, as the matchers of a firewall do."""
    path, name = arg.about
    prop = engine.menus()[path]["props"][name]
    return bool(prop.get("not")) or path.endswith(("/filter", "/nat", "/mangle", "/raw")) and "firewall" in path and name not in (
        "action", "chain", "comment", "disabled", "log", "log-prefix", "jump-target", "place-before") and prop["k"] != "bool"


def explained(path, name):
    """The words of F1 for a menu or a command."""
    inside = f"{path}/{name}" if path else name
    return engine.MENU_HELP.get(inside) or (engine.VERB_HELP.get(name, "") if path in engine.menus() or name == "export" else "")


# ---- what the command answers ----
def reach(path):
    """What a path such as "ip,pool,add" leads to: ("menu", path), ("command", path, name), ("argument", Arg) or None. A
    name may be cut short, and a comma at the end counts for nothing."""
    steps, here = path.split(","), ""
    if steps[-1] == "":
        steps.pop()
    for at, step in enumerate(steps):
        found = menu(here)
        name = found and engine.named(step, found[0] + found[1])
        if not name:
            return None
        if name in found[1]:
            rest = steps[at + 1:]
            if not rest:
                return "command", here, name
            known = arguments(here, name)[0]
            arg = engine.named(rest[0], known)
            return ("argument", known[arg]) if arg and len(rest) == 1 else None
        here = f"{here}/{name}" if here else name
    return "menu", here


def children(place):
    """The rows of request=child: the place itself and what is in it."""
    if place[0] == "argument":
        return [{"type": "self", "name": place[1].name, "node-type": "arg"}]
    if place[0] == "command":
        return [{"type": "self", "name": place[2], "node-type": "cmd"}] + [
            {"type": "child", "name": name, "node-type": "arg"} for name in arguments(*place[1:])[0]]
    menus, commands = menu(place[1])
    # A menu whose whole tree can be printed is a path.
    above = "recursive-print" in (engine.menus().get(place[1]) or engine.above().get(place[1]) or {"verbs": ()})["verbs"]
    rows = [{"type": "self", "name": place[1].rpartition("/")[2] or "root", "node-type": "path" if above or not place[1] else "dir"}]
    return rows + [{"type": "child", "name": name, "node-type": "cmd" if name in commands else "dir"}
                   for name in sorted({*menus, *commands})]


def syntax(place):
    """The rows of request=syntax: what the place takes."""
    def line(symbol, kind, nested, text="", plain=False):
        return {"type": "syntax", "symbol": symbol, "symbol-type": kind, "nested": nested, "nonorm": plain, "text": text}

    if place[0] == "value":
        return [line("", "definition", 0)]
    if place[0] == "argument":
        arg = place[1]
        text, known = said(arg), words(arg)[0]
        symbol = "".join(part[:1].upper() + part[1:] for part in re.split(r"[-.]", arg.name))
        if arg.kind == "where" or words(arg)[1] and arg.name != "request" and not (arg.kind == "prop" and negatable(arg)):
            symbol = ""
        plain = arg.kind in ("text", "time", "free") or arg.kind == "prop" and not known and engine.menus()[
            arg.about[0]]["props"][arg.about[1]]["k"] in ("str", "time")
        return [line("ItemName" if arg.kind == "items" else symbol, "explanation" if plain and symbol else "definition", 0, text)]
    rows = [line("", "collection", 0, plain=True)]
    if place[0] == "command":
        known, first = arguments(*place[1:])
        return rows + [line(f"<{name}>", "explanation", 1, said(known[name])) for name in first] + [
            line(name, "explanation", 1, said(arg)) for name, arg in known.items() if name not in first]
    menus, commands = menu(place[1])
    return rows + ([line("..", "explanation", 1, "go up")] if place[1] else []) + [
        line(name, "explanation", 1, explained(place[1], name)) for name in sorted({*menus, *commands})]


def known():
    """The names of the global variables of the user."""
    import openros_rights as rights
    from openros_engine_shell import VARIABLES
    try:
        rights.check("system/script/environment", "print")
        values = VARIABLES.get()
        if values is None:
            import openros_scripts as scripts
            # Without the lock of the scripts: one that lasts must not hold up a key that somebody presses.
            values = scripts.load_globals(scripts.variables_file())
        return sorted(values)
    except (OSError, ValueError):
        return ()


def answer(request, path="", text=""):
    """The rows of one request, or of several with commas between them."""
    rows = []
    wanted = []
    for word in filter(None, request.split(",")):
        name = engine.named(word, REQUESTS)
        if name is None:
            raise engine.EngineError("invalid value for argument request")
        wanted.append("child" if name == "self" else name)
    place = reach(path)
    if place is None:
        return []
    for name in dict.fromkeys(wanted):
        if name == "child":
            rows += children(place)
        elif name == "error":
            continue
        elif place[0] != "menu":
            # Inside of a command only its own place is known.
            if name == "syntax" and not text:
                rows += syntax(place)
            elif name == "completion" and not text:
                rows.append(row(" ", NONE, 0, 80))
            elif name == "highlight":
                rows.append({"type": "highlight", "highlight": [NONE] * len(text.encode("utf-8", "replace"))})
        else:
            reader = Reader(text, place[1], known(), ending=name == "completion", full=name == "highlight")
            if name == "highlight":
                rows.append({"type": "highlight", "highlight": reader.highlight()})
            elif name == "completion":
                rows += reader.completion()
            else:
                rows += syntax(reader.place) if reader.place else []
    return rows


# ---- for the consoles ----
def ask(text, path="", variables=()):
    """What can stand at the end of a line: (the rows of a completion, with offsets in characters, what the value takes that
    is typed there)."""
    reader = Reader(text, path, variables, ending=True)
    return reader.rows, said(reader.place[1]) if reader.place and reader.place[0] == "argument" else ""


def styles(text, path="", variables=()):
    """The style of every character. A fault here must not keep a line from being typed and run."""
    try:
        return Reader(text, path, variables).styles
    except Exception:
        return [NONE] * len(text)


def told(question):
    """The answer to a console that has no modules for this itself. Without a text it is the tree."""
    text = json.loads(question)
    if text is None:
        return json.dumps({**tree(), "known": list(known())}, separators=(",", ":"))
    return json.dumps(ask(text, "", known()), separators=(",", ":"))
