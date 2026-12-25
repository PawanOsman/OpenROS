# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Short forms the window modules of the container, Dude, IoT and switch menus share."""
from openros_winbox_codec import T_DWORD as U, STD_ID
from openros_winbox_forms import F, Names, T, count, decode, default, dynamic, records, seconds, static, text

NONE = 0xFFFFFFFF
# What a list of texts reads as when nothing is in it. An empty text alone would leave the list out.
NO_ITEMS = ","


def G(name, type, id=None, key=None, c=None, init=None, **attrs):
    """A field with a default for new items."""
    return F(name, type, id, key, c, **({} if init is None else {"def": init}), **attrs)


def label(words):
    return {"name": words, "type": "label"}


def when(name, *checks, **attrs):
    """A condition other fields name in "on". Every check must hold."""
    return {"name": name, "type": "cond", **attrs, "c": list(checks)}


def field_is(field, kind, value):
    return {"on": field, "pred": {"type": kind, "value": value}}


def none_of(pred):
    return {"type": "not", "pred": pred}


def any_of(*preds):
    return {"type": "or", "pred": list(preds)}


def number_is(*values):
    return {"type": "number", "value": list(values)}


def slot(name, pred):
    """A test of one field of the rows a list of choices offers."""
    return {"type": "slot", "slot": name, "pred": pred}


def typed(name, *numbers):
    return slot(name, number_is(*numbers))


# The file list has one shape for clients that know message identifiers and one for older clients.
NEW_FILES, OLD_FILES = {"type": "supportmsgid"}, none_of({"type": "supportmsgid"})
FILE_LISTS = [when("newfileman", {"pred": NEW_FILES}, hide=1), when("oldfileman", {"pred": OLD_FILES}, hide=1)]


def files(old, kind=None):
    limit = {} if kind is None else {"pred": typed("type", kind)}
    return dynamic(72, **limit) if old else dynamic(72, 5, **limit)


def certificates():
    return default(NONE, "none", dynamic(19, 1, pred=typed("type", 1)))


def deck(field, *panes):
    """Fields that depend on the choice made in another field: (values, fields) pairs."""
    return {"type": "deck", "selon": field, "panes": [{"vals": list(vals), "c": list(c)} for vals, c in panes]}


def group(name, *c, id=None, key=None, **attrs):
    return F(name, "group", id, key, c, **attrs)


def split(name, sep, *c, **attrs):
    return F(name, "tuple", None, None, c, sep=sep, separate=1, **attrs)


def graph(name, *curves, big=True):
    """curves are names of fields of the same tab."""
    return {"type": "graphbox", "graphs": [{"name": name, "type": "graph", "curves": [
        {"name": curve, "value": curve, **({"ll": 1} if big else {})} for curve in curves]}]}


def button(name, cmd=None, path=None, **attrs):
    return {"name": name, "type": "doit", **({"path": list(path)} if path else {}), **({} if cmd is None else {"cmd": cmd}), **attrs}


def mebibytes(name, id, key, **attrs):
    """A size that travels in bytes and is kept in MiB."""
    def read(row):
        return None if row.get(key) in (None, "") else str(int(row[key]) << 20)

    def write(value, attrs):
        attrs[key] = "" if value in ("", "0") else str(-(-count(value, {}) >> 20))
    return F(name, "bigbytes", id, key, read=read, write=write, **attrs)


def shown_only(*c):
    """Fields that the client could edit but OpenROS only reports. A changed value is refused, never dropped."""
    def refuse(name):
        def write(value, attrs):
            raise ValueError(f"{name} cannot be changed on OpenROS")
        return write
    for node in c:
        node["_write"] = refuse(node.get("title") or node["name"])
    return c


def only(allowed, sentence):
    """A choice of which OpenROS has one. Any other is refused, never dropped. Not for a secret, which has no reader."""
    def write(value, attrs):
        if value and value != allowed:
            raise ValueError(sentence)
    return {"read": lambda row: allowed, "write": write}


def period(name, id, key, **attrs):
    """A time that is kept as a whole number of seconds."""
    def write(value, attrs):
        attrs[key] = "" if value == "" else str(round(seconds(value)))
    return F(name, "interval", id, key, write=write, **attrs)


def bare(path, rows, *c, name="", **attrs):
    """A table without a tab of its own. Other fields choose from it."""
    node = T("", "map", path, None, c or [F("Name", "string", "sfe0010", "name")], rows=rows, **attrs)
    del node["title"]
    return {"name": name, **node}


def said(request, *fields):
    """Values of a command request by property."""
    names = Names()
    return {node["_key"]: value for node in fields if (value := decode(node, request, names)) not in (None, "")}


def chosen(path, request):
    """The row a command names, from the table the client shows it in."""
    from openros_winbox_objects import selected
    return selected(records(path), request.one(U, STD_ID)).data


def lines(key):
    """Read a list whose items may hold commas."""
    return lambda row: "\n".join(row[key]) if isinstance(row.get(key), list) else row.get(key)


__all__ = [name for name in dir() if not name.startswith("_")]
