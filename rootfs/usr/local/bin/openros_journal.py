# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The history of changes, as /system history lists it, with undo and redo.

An entry holds the console commands that take a change back and the ones that make it again. They come from
the difference between the rows of a menu before and after the change, so it does not matter which client made
it. The entries are in memory only, like those of the reference, and hold secrets: nobody but root reads the
file, and no listing shows them.

Safe Mode uses the same entries for everything its snapshot of the network does not cover.
"""
from contextlib import contextmanager
from contextvars import ContextVar
import fcntl
import json
import os
from pathlib import Path
import re
import sys
import time

KEEP = 100
# While Safe Mode is on no entry may go, since it is the only way back.
MOST = 1000
ENV = "OPENROS_JOURNAL"
TRACE = "OPENROS_TRACE"
ETC = Path("/etc/openros")
WORDS = {"add": "added", "remove": "removed", "move": "moved"}
CHANGES = {"add", "remove", "move", "set", "enable", "disable", "comment", "unset", "reset"}
# What these hold does not come back with a command: the contents of files and disks, keys, running things.
LOST = {"file", "disk", "partitions", "certificate", "container", "container/envs", "app", "system/package", "system/script/job",
        "system/script/environment", "user/active", "tool/sms/inbox"}
LOST_BELOW = ("dude/", "system/backup/", "user/ssh-keys/")
# What runs or is signed in now is no setting. Safe Mode leaves it as it is.
PRESENT = {"user/active", "system/script/job", "system/script/environment"}
# A value that goes on by itself is no change anybody made.
MOVING = {"system/clock": {"time", "date"}}
# An interface takes these with it. They come back with it.
FOLLOW = ("interface/vlan", "interface/vrrp", "interface/macvlan", "interface/bridge/port", "interface/bridge/vlan",
          "interface/bridge/msti", "interface/bridge/port/mst-override", "interface/list/member",
          "ip/address", "ipv6/address", "ip/dhcp-client", "ip/route", "ipv6/route", "interface/wireguard/peers", "queue/simple")

_scope = ContextVar("journal", default=None)
# The owner and the trace of the script that this command was started for.
_told = ""


class Scope:
    """One change of one client, with everything it leads to."""

    def __init__(self, covers=False, quiet=False):
        # covers: every step of it can be taken back, so Safe Mode may let it pass.
        # quiet: nothing is recorded, because undo itself or another process does that.
        self.covers, self.quiet = covers, quiet
        self.steps, self.noted, self.depth = [], None, 0
        # The names of the properties that the command gave.
        self.given = set()
        # Which of the two protections of Safe Mode the change went through.
        self.snapshot = self.passed = False
        # The rows say that nothing is different. The answer to the client says that nothing was done.
        self.same = self.refused = False


def current():
    return _scope.get()


def script():
    """(owner, trace) of the script that makes a change, or None. A command that a script started knows it from the script."""
    scripts = sys.modules.get("openros_scripts")
    stack = scripts.CURRENT.get() if scripts else ()
    if stack:
        return stack[-1]["owner"], stack[-1]["trace"]
    owner, mark, trace = _told.partition(" ")
    return (owner, trace) if mark else None


def environment():
    """What a command started for a change must know: the change is recorded already, and which script it is for."""
    scope, by = _scope.get(), script()
    return {**({} if scope is None else {ENV: "covers" if scope.covers else "quiet"}), **({TRACE: " ".join(by)} if by else {})}


@contextmanager
def inherited():
    """The scope of the process that started this command. The mark must not go on to what the command starts."""
    global _told
    mark, _told = os.environ.pop(ENV, None), os.environ.pop(TRACE, "")
    if mark is None:
        yield
        return
    token = _scope.set(Scope(mark == "covers", quiet=True))
    try:
        yield
    finally:
        _scope.reset(token)


@contextmanager
def quietly(covers=True):
    token = _scope.set(Scope(covers, quiet=True))
    try:
        yield
    finally:
        _scope.reset(token)


@contextmanager
def changing(covers=False):
    """Around a change. What it did is recorded when it ends, also when it failed half way."""
    outer = _scope.get()
    if outer is not None:
        # Safe Mode opened this scope for a command, and only the change itself knows how it goes back.
        before, outer.covers = outer.covers, outer.covers or covers
        try:
            yield outer
        finally:
            outer.covers = before
        return
    scope = Scope(covers)
    token = _scope.set(scope)
    failed = True
    try:
        yield scope
        failed = False
    finally:
        _scope.reset(token)
        if scope.steps or scope.noted and not (failed or scope.same or scope.refused):
            write(scope)


@contextmanager
def watching(engine, menu, verb):
    """Around a change that a backend makes on its own, without the engine. The menu's rows tell what it was."""
    import openros_engine
    known = _scope.get() is None and menu in openros_engine.menus() and verb not in openros_engine.READS
    with changing(known and verb in CHANGES and able(engine, menu, verb)) as scope:
        before = look(engine, menu, verb) if known else None
        try:
            yield scope
        finally:
            if known and not scope.steps:
                add(engine, scope, menu, before, verb)


def look(engine, menu, verb, rows=None):
    """The rows of a menu, and of the ones that lose items with it. rows: those of the menu, where they are known.
    None when they cannot be read. The history must not keep anybody from changing the router."""
    try:
        with engine.state() as data:
            return {name: with_secrets(engine, name, engine.rows(name, data) if name != menu or rows is None else rows, data)
                    for name in (menu, *followers(engine, menu, verb))}
    except Exception as exc:
        _failed(menu, exc)
        return None


def _failed(menu, exc):
    if not isinstance(exc, (ValueError, OSError)):
        print(f"history of changes: /{menu.replace('/', ' ')}: {type(exc).__name__}: {exc}", file=sys.stderr)


def followers(engine, menu, verb):
    """The menus whose items go when an item of this one does."""
    if verb != "remove" or menu != "interface" and not menu.startswith("interface/") or menu in FOLLOW and menu.count("/") > 1:
        return ()
    return [name for name in FOLLOW if name != menu and name in engine.stores]


# ---- secrets ----
def _objects(node, path=()):
    if isinstance(node, dict):
        yield path, node
        for key, value in node.items():
            yield from _objects(value, (*path, key))
    elif isinstance(node, list):
        for value in node:
            yield from _objects(value, path)


def _stored():
    for file in sorted(ETC.glob("*.json")):
        if file.name != "engine.json":
            try:
                yield file.name, json.loads(file.read_bytes())
            except (OSError, ValueError):
                continue


def lost(menu):
    return menu in LOST or (menu + "/").startswith(LOST_BELOW)


def secrets_of(store, name, rows, files=None):
    """{number: the secrets of an item by their console names}. None for an item whose secrets are not found.

    A listing leaves them out, so they come from the file of the backend that has them, or from the store itself where
    it can tell them."""
    if hasattr(store, "secrets"):
        return {row[".id"]: store.secrets(row) for row in rows}
    from openros_engine import PRIVATE
    names = {key: getattr(store, "names", {}).get(key, key).lstrip("!") for key in store.hidden}
    # Some backends name a secret by the last part of its console name, or in their own way.
    others = {key: {field, field.rpartition(".")[2], key.rpartition(".")[2]} for key, field in names.items()}
    fields_of_any = {field for fields in others.values() for field in fields}
    # What a listing shows under another name is no secret that gets lost.
    shown = fields_of_any | {field.lstrip("!") for field in getattr(store, "names", {}).values()}
    places = {name, getattr(store, "base", name)}
    records, result = [(file, path, record) for file, data in (files or _stored()) for path, record in _objects(data)], {}
    for row in rows:
        marks = {str(value) for value in (row.get("_key"), row.get("name")) if value}
        found = {}
        for file, path, record in records:
            if (str(record.get(".id", record.get("id"))) == str(row.get("_key")) or marks & {str(record.get("name"))} and name in path
                    or not row.get("_key") and fields_of_any & record.keys()):
                held = {key: str(record[field]) for key, fields in others.items() for field in fields
                        if isinstance(record.get(field), (str, int)) and record[field] != ""}
                # The same number in another menu's table is another item, unless it has such a secret too.
                if not places & set(path) and not fields_of_any & record.keys():
                    continue
                known = shown | {key for key in row if row[key] != ""}
                if any(PRIVATE.search(field) and isinstance(value, str) and value and field not in known for field, value in record.items()):
                    # It has a secret that no console name belongs to. An undo would lose it without a word.
                    held["_lost"] = "0" * 48
                found.setdefault((file, path), {}).update(held)
        exact = {place: held for place, held in found.items() if places & set(place[1])}
        chosen = list((exact or found).values())
        if len(chosen) != 1 or any(re.search(r"[0-9a-f]{48}", value) for value in chosen[0].values()):
            # Not found, not certain, or kept only as a digest.
            result[row[".id"]] = None
        else:
            result[row[".id"]] = chosen[0]
    return result


def with_secrets(engine, name, rows, data=None):
    """The rows with what a listing leaves out. A row whose secrets are unknown says so in _lost."""
    from openros_engine import PRIVATE
    store = engine.stores[name]
    hidden = getattr(store, "hidden", ())
    if not hidden or not rows:
        # A caller may not be allowed to read a key. What it changes then has no way back.
        return [{**row, "_lost": True} if any(PRIVATE.search(key) for key in row.get("_hidden", ())) else row for row in rows]
    drafts = (data or {}).get(name, {}).get("drafts", {})
    known = secrets_of(store, name, [row for row in rows if row["_key"] not in drafts], list(_stored()))
    result = []
    for row in rows:
        held = {key: value for key, value in drafts[row["_key"]].items() if key in hidden} if row["_key"] in drafts else known[row[".id"]]
        result.append({**row, "_lost": True} if held is None else {**row, **held})
    return result


def able(engine, menu, verb, selected=None, given=None):
    """Whether the history can take such a change back. Safe Mode has to know that before the change.
    given: the words of the command, where they are known."""
    if lost(menu) or verb not in CHANGES:
        return False
    hidden = getattr(engine.stores[menu], "hidden", ())
    if verb in ("add", "move") or not hidden or verb != "remove" and given is not None and not hidden & {word.lstrip("!").partition("=")[0] for word in given}:
        return True
    with engine.state() as data:
        rows = engine.rows(menu, data)
        chosen = rows if selected is None else engine.select(menu, rows, selected) if selected else rows
        return not any("_lost" in row for row in with_secrets(engine, menu, chosen, data) if not engine.fixed(_spec(menu), row))


# ---- the difference ----
def _spec(menu):
    import openros_engine
    return openros_engine.menus()[menu]


def _secret(engine, menu):
    """The properties of a menu whose values nobody may read in the history: what its listing leaves out, and all with
    the name of a secret."""
    from openros_engine import PRIVATE
    return {*getattr(engine.stores[menu], "hidden", ()), *(key for key in _spec(menu)["props"] if PRIVATE.search(key) and key != "public-key")}


def _line(menu, verb, row=None, words=(), secret=(), before=None):
    return {"menu": menu, "verb": verb, "id": row, "words": list(words), **({"secret": sorted(secret)} if secret else {}),
            **({"next": before} if before else {})}


def _draft(row):
    """An item that waits for a value. Its backend does not have it yet, and it has no place."""
    return row["_key"].startswith("draft-")


def _add_line(engine, menu, row, rows, order):
    """The command that makes an item again, at its place."""
    from openros_engine import shown
    spec, hidden = _spec(menu), _secret(engine, menu)
    # An entry of an address list with a time is dynamic by itself.
    words = [word if value is None else f"{key}={value}" for word, key, value in engine.exported(spec, row, False) if key != "dynamic"]
    named = {word.partition("=")[0] for word in words}
    more = {key: row[key] for key in hidden if key in row and key in spec["add"] and key not in named and row[key] != ""}
    if row.get("comment") and "comment" not in named:
        more["comment"] = row["comment"]
    words += [f"{key}={shown(spec['props'][key], value)}" for key, value in more.items()]
    after = None
    if spec["ordered"] and row[".id"] in order and not _draft(row):
        left = {other[".id"] for other in rows if not _draft(other)}
        after = next((number for number in order[order.index(row[".id"]) + 1:] if number in left), None)
    return _line(menu, "add", row[".id"], sorted(words), {word.partition("=")[0] for word in words} & hidden, after)


def differences(engine, menu, before, after):
    """One step for each item that differs: (kind, row, the lines that take it back, the lines that do it again)."""
    spec, single = _spec(menu), _spec(menu)["single"]
    from openros_engine import shown
    settable = set(spec["set"] if single else spec["add"]) | {"comment"}
    settable -= {"dynamic", *spec.get("volatile", ()), *MOVING.get(menu, ())}
    props, hidden, steps = spec["props"], _secret(engine, menu), []
    apart_from_others = not followers(engine, menu, "remove")
    if single:
        before, after = ([{**row, ".id": ""} for row in rows[:1]] for rows in (before, after))
    old, new = ({row[".id"]: row for row in rows if single or not engine.fixed(spec, row)} for rows in (before, after))
    order = {id(rows): [row[".id"] for row in rows if row[".id"] in kept] for rows, kept in ((before, old), (after, new))}
    for number, row in old.items():
        if number not in new:
            back = None if "_lost" in row or lost(menu) else [_add_line(engine, menu, row, after, order[id(before)])]
            steps.append(("remove", row, back, [_line(menu, "remove", number)]))
    for number, row in new.items():
        if number not in old:
            again = None if "_lost" in row or lost(menu) else [_add_line(engine, menu, row, before, order[id(after)])]
            steps.append(("add", row, None if lost(menu) else [_line(menu, "remove", number)], again))
            continue
        was = old[number]
        apart = {*was.get("_derived", ()), *row.get("_derived", ()), *was.get("_hidden", ()), *row.get("_hidden", ())}
        keys = sorted(key for key in settable - apart if was.get(key) != row.get(key))
        if not keys:
            continue

        def words(values):
            return [f"{key}={shown(props.get(key, {'k': 'str'}), values[key])}" if key in values else "comment=" if key == "comment" else "!" + key
                    for key in keys]
        secret = set(keys) & set(hidden)
        ident = None if single else number
        back = [_line(menu, "set", ident, words(was), secret)]
        if not single and _draft(was) and not _draft(row):
            # A backend does not take a needed value away from an item, so this one is made again without it.
            back = [_line(menu, "remove", number), _add_line(engine, menu, was, before, order[id(before)])]
        elif not single and apart_from_others and any(key not in was for key in keys) and "_lost" not in was and not lost(menu):
            # The same way when the backend turns out to refuse it.
            back[0]["or"] = [_line(menu, "remove", number), _add_line(engine, menu, was, after, order[id(before)])]
        steps.append(("set", row, back, [_line(menu, "set", ident, words(row), secret)]))
    # A menu without the command sorts its rows by a value, so another place is no change.
    if spec["ordered"] and "move" in spec["verbs"]:
        old, new = ({number: row for number, row in rows.items() if not _draft(row)} for rows in (old, new))
        both = [number for number in order[id(before)] if number in old and number in new]
        now = [number for number in order[id(after)] if number in old and number in new]
        if both != now:
            steps.append(("move", {}, _moves(menu, now, both), _moves(menu, both, now)))
    return steps


def _moves(menu, now, goal):
    """The moves that bring one order into another, from the end to the start."""
    lines, now = [], list(now)
    for at in range(len(goal) - 1, -1, -1):
        number, after = goal[at], goal[at + 1] if at + 1 < len(goal) else None
        place = now.index(number)
        if (now[place + 1] if place + 1 < len(now) else None) != after:
            now.remove(number)
            now.insert(now.index(after) if after else len(now), number)
            lines.append(_line(menu, "move", number, before=after))
    return lines


def add(engine, scope, menu, before, verb, given=(), rows=None, failed=False):
    """Add what a change made different to its scope. before: what look() gave. given: the words of the command.
    rows: the menu's rows after the change, where they are known. failed: the command ended with an error."""
    after = look(engine, menu, verb, rows)
    scope.given |= {word.partition("=")[0] for word in given if "=" in word}
    try:
        if before is None or after is None:
            raise ValueError
        steps = _steps(engine, before, after, given, failed, scope.covers)
    except Exception as exc:
        # The entry then says what was changed, and that there is no way back.
        _failed(menu, exc)
        scope.noted = scope.noted or (menu, verb, "console")
    else:
        scope.steps += steps
        scope.same = not steps


def _steps(engine, before, after, given, failed=False, covers=False):
    """What differs. before and after: the rows of each menu, the changed menu first.
    given: the words of the command, which may set a secret that the rows do not tell.
    covers: the secrets of the items that it names were known before."""
    first, *others = before
    if first == "interface/list" and not {"include", "exclude"} & {word.lstrip("!").partition("=")[0] for word in given}:
        # Lists follow one that they include to its new name or number, and back again. That is no change of theirs.
        now = {row[".id"]: {key: row[key] for key in ("include", "exclude") if key in row} for row in after[first]}
        before = {**before, first: [{**row, **now.get(row[".id"], {})} for row in before[first]]}
    steps = differences(engine, first, before[first], after[first])
    if frozenset(getattr(engine.stores[first], "hidden", ())) & {word.lstrip("!").partition("=")[0] for word in given}:
        single = _spec(first)["single"]
        gone, now = ({"" if single else row[".id"] for row in rows if "_lost" in row} for rows in (before[first], after[first]))
        steps = [(kind, row, None if row[".id"] in gone else back, None if row[".id"] in now else again) if kind == "set"
                 else (kind, row, back, again) for kind, row, back, again in steps]
        if not steps and not failed and (now - gone if covers else now | gone):
            # A secret that nobody can compare. A command that failed or that Safe Mode refused did not set one.
            steps = [("set", {}, None, None)]
    if others and any(kind == "remove" for kind, *_ in steps):
        kind, row, back, again = steps[0]
        for menu in others:
            for what, gone, lines, _ in differences(engine, menu, before[menu], after[menu]):
                if what == "remove" and back is not None:
                    back = None if lines is None else back + lines
        steps[0] = kind, row, back, again
    return [(first, *step) for step in steps]


# ---- the entries ----
def _history():
    import openros_admin
    return openros_admin.HISTORY


@contextmanager
def _open(change=True):
    """The entries, the oldest first. They are saved when the block ends."""
    import openros_network as net
    file = _history()
    with file.with_name("openros-menu-history.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError
        except (OSError, ValueError):
            data = {"next": 1, "rows": []}
        before = json.dumps(data)
        yield data
        text = json.dumps(data)
        if change and text != before:
            net.atomic(file, text)


def entries():
    try:
        with _open(False) as data:
            return data["rows"]
    except OSError:
        return []


def action(menu, verb, row=()):
    """What the history calls a change. The words are the reference's, recorded in docs/reference/history-7.24.8.json."""
    from openros_engine import history_words
    words = history_words().get(menu)
    row = dict(row)
    if words is None:
        words = menu.rpartition("/")[2].replace("-", " ") if menu else ""
    text = words.get(verb) if isinstance(words, dict) else f"{words} {WORDS.get(verb, 'changed' if verb in CHANGES else verb)}"
    if text is None:
        text = f"{menu.rpartition('/')[2].replace('-', ' ')} {WORDS.get(verb, 'changed')}"
    number = str(row.get(".id") or "*0").lstrip("*")
    values = {**row, "name": row.get("name") or menu.rpartition("/")[2], "n": str(int(number or "0", 16))}
    return re.sub(r"\{([a-z-]+)\}", lambda match: str(values.get(match[1], "")), text)


def write(scope):
    """Record a change. One that comes after some were undone makes it impossible to redo those."""
    import openros_admin
    if scope.quiet:
        return
    menu, verb, via = scope.noted or ("", "", "console")
    via, by = openros_admin.ACTOR.get() or (via, "")
    if not by:
        # A command in the session of another account than the administrator's.
        from openros_system_accounts import ADMIN, acting
        by = "" if acting() == ADMIN else acting()
    # As on the reference, the change of a script names what started the script, and nobody for that of most events.
    ran = script()
    now, safe = time.strftime("%Y-%m-%d %H:%M:%S"), _safe()
    made = [{"menu": where, "action": action(where, kind, row), "undo": back, "redo": again} for where, kind, row, back, again in scope.steps]
    if not made:
        # The backend changed something no listing shows, or something no command brings back.
        made = [{"menu": menu, "action": action(menu, verb), "undo": None, "redo": None}]
    try:
        with _open() as data:
            data["rows"] = [row for row in data["rows"] if row["state"] != "undone"]
            for entry in made:
                data["rows"].append({"id": data["next"], "time": now, "via": via, "by": by, "state": "done", "safe": safe,
                                     **({"owner": ran[0], "trace": ran[1]} if ran else {}),
                                     "covered": safe and scope.snapshot and not scope.passed, **entry})
                data["next"] += 1
            if not safe:
                del data["rows"][:-KEEP]
    except OSError:
        pass
    _tell(made, ran[1] if ran else _way(via, by), scope.given)


def _way(via, by):
    """How a change came in that no script made."""
    from openros_system_accounts import ADMIN, current as session, trace
    row = session()
    return trace(row) if row else f"{via}:{by or ADMIN}"


def _tell(made, trace, given):
    """The same in the system log, with the line that makes the change once more. That of a new item has what the command
    gave, and not what the item got by itself."""
    from openros_logging import note as log
    for entry in made:
        lines = [written({**line, "words": sorted(word for word in line["words"] if line["verb"] != "add" or not given or any(
            word.partition("=")[0].startswith(name) for name in given))}) for line in entry["redo"] or ()]
        added = entry["redo"][0] if lines and entry["redo"][0]["verb"] == "add" else None
        text = "; ".join(lines)
        log("system", "info", f"{entry['action']} by {trace}" + (f" ({added['id']} = {text})" if added else f" ({text})" if text else ""))


def note(menu, verb, via):
    """A backend made a change. It is recorded as it is when nothing tells how to take it back."""
    scope = _scope.get()
    if scope is None:
        scope = Scope()
        scope.noted = menu, verb, via
        write(scope)
    else:
        scope.noted = scope.noted or (menu, verb, via)


def _safe():
    import openros_safemode as safe
    try:
        return safe.storage.RW.exists() and safe._snapshot().exists()
    except OSError:
        return False


def room():
    """False when Safe Mode has as many changes to take back as it can."""
    return sum(row["safe"] for row in entries()) < MOST


def written(line):
    """A line as a console takes it, without the secrets."""
    from openros_engine import quote
    hidden = line.get("secret", ())
    words = ["/" + line["menu"].replace("/", " "), line["verb"]]
    if line["verb"] != "add" and line["id"]:
        words.append(line["id"])
    if line.get("next"):
        words.append(line["next"] if line["verb"] == "move" else "place-before=" + line["next"])
    for word in line["words"]:
        key, equals, value = word.partition("=")
        if key.lstrip("!") not in hidden:
            words.append(f"{key}={quote(value) if value else chr(34) * 2}" if equals else word)
    return " ".join(words)


def rows():
    """The history as the menu lists it, the newest entry first."""
    return [{".id": f"*{row['id']:X}", "time": row["time"], "menu": row["menu"], "action": row["action"], "via": row["via"],
             "by": row.get("owner", row["by"]), "trace": row.get("trace", ""),
             "undoable": row["state"] == "done" and bool(row["undo"]) and not row["safe"],
             "redoable": row["state"] == "undone" and bool(row["redo"]),
             # It goes back by itself unless whoever has Safe Mode keeps it.
             "floating-undo": row["state"] == "done" and row["safe"],
             "undo": [written(line) for line in row["undo"] or ()], "redo": [written(line) for line in row["redo"] or ()]}
            for row in reversed(entries())]


# ---- undo and redo ----
def _perform(engine, line, data):
    """Run one line. An item that comes back gets the number it had, or the lines that name it get the new one."""
    words = [*line["menu"].split("/"), line["verb"]]
    if line["verb"] != "add" and line["id"]:
        words.append(line["id"])
    if line.get("next"):
        words.append(line["next"] if line["verb"] == "move" else "place-before=" + line["next"])
    result = engine.command(words + line["words"])
    if line["verb"] == "add":
        _number(engine, line, str(result), data)


def _number(engine, line, result, data):
    """The item of a line got this number. It gets the one it had, or the lines that name it get the new one."""
    if result != line["id"] and not engine.renumber(line["menu"], result, line["id"]):
        old, line["id"] = line["id"], result
        for row in data["rows"]:
            for other in (*(row["undo"] or ()), *(row["redo"] or ())):
                if other["menu"] == line["menu"]:
                    for key in ("id", "next"):
                        if other.get(key) == old:
                            other[key] = result


def _reached(engine, line, data):
    """Whether the router is already what a line makes of it, because the snapshot of Safe Mode had it too."""
    menu, verb = line["menu"], line["verb"]
    if verb not in ("add", "remove"):
        return False
    with engine.state() as state:
        rows = with_secrets(engine, menu, engine.rows(menu, state), state)
    if verb == "remove":
        return all(row[".id"] != line["id"] for row in rows)
    same = next((row for row in rows if _add_line(engine, menu, row, (), ())["words"] == line["words"]), None)
    if same is not None:
        _number(engine, line, same[".id"], data)
    return same is not None


def _run(engine, lines, data, again=False):
    """Run the lines of an entry. After a failure in the middle, the next attempt goes on where this one ended.
    again: this is the next attempt of Safe Mode, whose snapshot has done some of them."""
    with quietly():
        for at, line in enumerate(lines):
            # An interface that comes back may bring what belonged to it.
            if not line.get("done") and not ((again or at and line["verb"] == "add") and _reached(engine, line, data)):
                try:
                    _perform(engine, line, data)
                except (ValueError, OSError):
                    if "or" not in line:
                        raise
                    for other in line["or"]:
                        _perform(engine, other, data)
                line["done"] = True
    for line in lines:
        line.pop("done", None)


def _next(rows, word):
    """The entry that undo or redo is about: the newest change that stands, or the oldest that was taken back."""
    if word == "undo":
        return next((row for row in reversed(rows) if row["state"] == "done" and row["undo"]), None)
    return next((row for row in rows if row["state"] == "undone" and row["redo"]), None)


def following(word):
    """The entry that undo or redo is about, None when there is none or Safe Mode lets nobody go further back."""
    row = _next(entries(), word)
    return row if word == "redo" or not row or row["safe"] or not _safe() else None


def _step(engine, word):
    from openros_engine import EngineError
    from openros_safemode import consistent
    import openros_engine
    with consistent(), openros_engine.WRITE_LOCK:
        if engine.permit is not None:
            engine.permit()
        safe = _safe()
        with _open(False) as data:
            pass
        # Safe Mode takes back its own changes. What was there before it stays.
        rows = [row for row in data["rows"] if row["safe"] or not safe]
        row = _next(rows, word)
        if row is None:
            if word == "undo" and any(row["state"] == "done" for row in data["rows"]) and safe:
                raise EngineError("failure: cannot undo past start of safe mode")
            raise EngineError(f"failure: nothing to {word}")
        from openros_rights import check
        for line in row[word]:
            # The way back is a change like the one it undoes.
            for step in (line, *line.get("or", ())):
                check(step["menu"], step["verb"])
        # The lines run without the lock of the history, which their backends may ask for.
        try:
            _run(engine, row[word], data)
            row["state"] = "undone" if word == "undo" else "done"
        finally:
            with _open() as now:
                now["rows"] = data["rows"]


def undo(values=None, chosen=None):
    import openros_engine
    _step(openros_engine.live(), "undo")


def redo(values=None, chosen=None):
    import openros_engine
    _step(openros_engine.live(), "redo")


# ---- Safe Mode ----
def begin():
    """Safe Mode starts: what is in the history now is not its own."""
    with _open() as data:
        for row in data["rows"]:
            row["safe"] = False


def commit():
    """Safe Mode ends and its changes stay."""
    with _open() as data:
        for row in data["rows"]:
            row["safe"] = row["covered"] = False
        del data["rows"][:-KEEP]


def rollback(failed=None):
    """Take back what the snapshot of Safe Mode does not cover, the newest change first.
    Return the entries that did not go back yet, and the menus that were changed. failed: try these again."""
    import openros_engine
    engine, left, menus = openros_engine.live(), [], set()
    with _open(False) as data:
        pass
    numbers = {row["id"] for row in failed} if failed is not None else None
    for row in reversed(data["rows"]):
        if not row["safe"] or row["state"] != "done" or row["covered"] or numbers is not None and row["id"] not in numbers:
            continue
        if row["menu"] in PRESENT:
            row["state"] = "undone"
            continue
        menus.update(line["menu"] for line in row["undo"] or ())
        try:
            if not row["undo"]:
                raise ValueError("this change has no way back")
            _run(engine, row["undo"], data, failed is not None)
            row["state"] = "undone"
        except (ValueError, OSError, KeyError):
            left.append(row)
    with _open() as now:
        now["rows"] = data["rows"]
    return left, menus


def forget():
    """The changes of Safe Mode are taken back. Redo makes them again, those that a command can make."""
    with _open() as data:
        for row in data["rows"]:
            if row["safe"]:
                row["state"] = "undone"
        rows = [{**row, "safe": False, "covered": False} for row in data["rows"] if not row["safe"] or row["redo"]]
        done, undone = ([row for row in rows if row["state"] == state] for state in ("done", "undone"))
        # Redo starts with the oldest of them, so the newest are the ones to leave out.
        undone = undone[:KEEP]
        data["rows"] = [*done[len(done) - min(len(done), KEEP - len(undone)):], *undone]
