# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Live stores for the menus of the command engine that have no rules of their own.

The model knows how the reference spells, lists and exports a menu. The registry of openros_sections knows what the
OpenROS backend of the same menu keeps. This module joins them by name. A property no backend has is listed with its
usual value and refuses any other, and a menu without a backend lists nothing and refuses every change.
"""
import importlib
import re

from openros_engine import EngineError, Incomplete, menus, parse
from openros_engine_menus import Live, management

# Rows the router makes are numbered by the backend, away from the numbers the engine gives.
FOREIGN = 0x40000000


def plain(prop, value):
    """A backend's value in the engine's spelling. None for one that says nothing."""
    if value is None or value == "" or isinstance(value, dict):
        return None
    if isinstance(value, bool) or prop["k"] in ("bool", "flag"):
        on = value in (True, "true", "yes", 1, "1")
        return ("true" if on else "false") if prop["k"] in ("bool", "flag") else ("yes" if on else "no")
    if isinstance(value, (list, tuple)):
        if any(isinstance(item, (dict, list)) for item in value):
            return None
        value = ",".join(map(str, value))
    text = str(value)
    try:
        return parse({key: item for key, item in prop.items() if key != "r"}, text, "value")
    except (ValueError, KeyError):
        # The backend has a word the reference does not. It is shown as it is.
        return text


def joined(console, fields, given=()):
    """{console name: backend key}. given holds the pairs a name does not tell. A key with ! in front is the
    opposite of the property."""
    pairs, taken = dict(given), set(dict(given).values())
    for name in console:
        if name not in pairs and name in fields:
            pairs[name] = name
            taken.add(name)
    if "disabled" in console and "disabled" not in fields and "enabled" in fields and "enabled" not in console:
        pairs.setdefault("disabled", "!enabled")
        taken.add("enabled")
    # The console groups properties by a prefix, such as channel.band. The backend may use the last part alone.
    tails = {}
    for name in console:
        if name not in pairs and "." in name:
            for key in (name.replace(".", "-"), name.rpartition(".")[2]):
                if key in fields and key not in taken and key not in console:
                    tails.setdefault(key, []).append(name)
                    break
    pairs.update({names[0]: key for key, names in tails.items() if len(names) == 1})
    return pairs


class Section(Live):
    """A menu whose rows an OpenROS section or another menu of the management backend keeps."""

    def __init__(self, name, spec, page):
        super().__init__()
        self.name, self.spec, self.page = name, spec, page
        self.base = page["path"]
        # A secret can be given. It is never read back, so it is not listed either.
        self.fields = {field["key"]: field for field in page["fields"]}
        self.secret = {key for key, field in self.fields.items() if field.get("secret")}
        self.names = joined(spec["props"], self.fields, spec.get("backend", {}).get("names", {}).items())
        self.verbs = set(page["actions"])
        takes = {"add", "set"} & self.verbs
        # What only OpenROS has is taken by its full name, and listed where it was set.
        own = self.fields.keys() - {name.lstrip("!") for name in self.names.values()} - spec["props"].keys()
        if spec["single"] and "set" not in spec["verbs"]:
            # Settings without a command are those of another menu: enabled of /dude settings is set with /dude set.
            own = ()
        for key in own:
            if takes and self.writable(key):
                spec["props"][key] = {"k": "str", "raw": True, "own": True, "usual": spec.get("own", {}).get(key)}
                spec["order"].append(key)
                for verb in ("set", "add"):
                    if verb in spec:
                        spec[verb].append(key)
                self.names[key] = key
        self.owned = frozenset(name for name, key in self.names.items() if takes and self.writable(key))
        # The engine keeps an item that lacks a value itself, and must not list these of it either.
        self.hidden = frozenset(name for name, key in self.names.items() if key.lstrip("!") in self.secret)
        if "disabled" in spec["props"] and {"enable", "disable"} <= self.verbs:
            self.owned |= {"disabled"}

    def writable(self, key):
        field = self.fields.get(key.lstrip("!"), {})
        return bool(field) and not field["ro"] and not field.get("actionOnly")

    def rows(self):
        props, single, result = self.spec["props"], self.spec["single"], []
        for at, row in enumerate(management().rows_for(self.base)):
            item = {"_key": "" if single else str(row.get(".id", at))}
            for name, key in self.names.items():
                if name in props and key not in self.secret:
                    value = row.get(key.lstrip("!"))
                    if key.startswith("!") and value is not None:
                        value = value not in (True, "true", "yes")
                    given = plain(props[name], value)
                    if given is not None and not (props[name].get("own") and (
                            value in (False, 0, "0", "no", "false") or given == props[name]["usual"])):
                        item[name] = given
                    elif name in self.owned and key in row and not props[name].get("own"):
                        # The backend has it, and it is not set. The usual value of the reference would be a guess.
                        item[name] = ""
            number = re.fullmatch(r"\*([0-9A-Fa-f]{1,16})", item["_key"])
            if not single and number and (row.get("dynamic") in (True, "true") or "add" not in self.verbs):
                # Next to items with a number of the engine, an item of the router needs one of another range.
                number = int(number[1], 16)
                item["_id"] = f"*{number & (FOREIGN - 1) | (FOREIGN if 'add' in self.verbs or number >= FOREIGN else 0):X}"
            result.append(item)
            if single:
                break
        return result or ([{"_key": ""}] if single else [])

    def attributes(self, values, names):
        attrs = {}
        for name in names:
            key, value = self.names.get(name, name), values.get(name)
            if value is None:
                # A value that is taken away goes back to the usual one, or to nothing.
                value = self.spec["props"][name].get("d", "false" if self.spec["props"][name]["k"] in ("bool", "flag") else "")
            if key.startswith("!"):
                key, value = key[1:], "false" if value == "true" else "true"
            attrs[key] = {"true": "yes", "false": "no"}.get(value, value)
        return attrs

    def call(self, verb, attrs):
        from openros_rename import LINKS
        if verb not in self.verbs and not (verb == "set" and "name" in attrs and self.base in LINKS):
            raise EngineError(f"{verb} is not available on this menu on OpenROS yet")
        return management().change(self.base, verb, attrs)

    def action(self, verb, *unnamed):
        """An entry of a store's commands: the backend's command of that name, once for every item that was named.
        unnamed: the arguments that need no name. With "numbers" among them the items come first, as in /container start 0."""
        def function(values, rows):
            if rows is None and "numbers" in unnamed:
                raise EngineError("missing value(s) of argument(s) numbers")
            for ident in [{}] if rows is None else [{".id": row["_key"]} for row in rows]:
                result = self.call(verb, {**ident, **values})
            return result if rows is None else None
        return function, unnamed

    def switched(self, names):
        """True when the backend turns an item on and off with commands, not with a property."""
        return "disabled" in names and not self.writable(self.names.get("disabled", "disabled"))

    def add(self, values):
        self.known()
        values = self.complete(values)
        off = self.switched(values)
        before = {row[".id"] for row in management().rows_for(self.base)}
        made = self.call("add", self.attributes(values, [name for name in values if name != "disabled" or not off]))
        ident = made.get(".id") if isinstance(made, dict) else None
        if not ident:
            added = [row[".id"] for row in management().rows_for(self.base) if row[".id"] not in before]
            if len(added) != 1:
                raise EngineError("the item was added, but it could not be found")
            ident = added[0]
        if off:
            self.call("disable" if values["disabled"] == "true" else "enable", {".id": ident})
        return str(ident)

    def complete(self, values):
        """The values of a new item with the usual ones the backend asks for. A usual value that stands for none,
        such as 0.0.0.0/0, is not one the backend can work with."""
        props, values = self.spec["props"], dict(values)
        for name, key in self.names.items():
            if self.fields.get(key.lstrip("!"), {}).get("required") and not values.get(name):
                if props[name].get("d") and not re.fullmatch(r"[0.:]+(/0)?|none|unknown", props[name]["d"]):
                    values[name] = props[name]["d"]
                elif props[name].get("own"):
                    raise EngineError(f"missing value(s) of argument(s) {name}")
                else:
                    raise Incomplete(f"missing value(s) of argument(s) {name}")
        return values

    def known(self):
        if "add" not in self.verbs:
            raise EngineError("this menu takes no new items on OpenROS yet")

    def set(self, key, values, changed):
        changed = set(changed)
        ident = {} if self.spec["single"] else {".id": key}
        before = set() if self.spec["single"] else {row[".id"] for row in management().rows_for(self.base)}
        off = self.switched(changed)
        names = changed - {"disabled"} if off else changed
        if names:
            self.call("set", {**ident, **self.attributes(values, sorted(names))})
        if off:
            self.call("disable" if values.get("disabled") == "true" else "enable", ident)
        if before:
            # Some backends name an item after what it holds.
            after = {row[".id"] for row in management().rows_for(self.base)}
            if key not in after and len(after - before) == 1:
                return (after - before).pop()
        return key

    def remove(self, key):
        self.call("remove", {".id": key})

    def move(self, key, before):
        self.call("move", {".id": key, "destination": before or "end"})


class Absent(Live):
    """A menu no part of OpenROS serves. A settings menu lists its usual values, any other nothing."""

    def __init__(self, name, spec):
        super().__init__()
        self.spec = spec

    def rows(self):
        return [{"_key": ""}] if self.spec["single"] else []

    def add(self, values):
        raise EngineError("this menu is not available on OpenROS yet")

    def set(self, key, values, changed):
        return key


# Who has the stores of a menu that needs more than the names tell. The longest path that fits counts. Each module
# has a function stores() -> {menu: store}, and is read only when one of its menus is asked for.
PARTS = {
    "interface": "interfaces", "queue": "firewall", "interface/wifi": "wireless", "interface/wireless": "wireless",
    "caps-man": "wireless", "ip/firewall": "firewall", "ipv6": "firewall",
    "routing": "routing", "mpls": "routing", "openflow": "routing", "ip/vrf": "routing", "ipv6/route": "routing",
    "ppp": "vpn", "ip/ipsec": "vpn", "interface/ppp-client": "vpn", "interface/ppp-server": "vpn", "interface/pppoe-client": "vpn",
    "interface/pppoe-server": "vpn", "interface/l2tp-client": "vpn", "interface/l2tp-server": "vpn", "interface/l2tp-ether": "vpn",
    "interface/pptp-client": "vpn", "interface/pptp-server": "vpn", "interface/sstp-client": "vpn", "interface/sstp-server": "vpn",
    "interface/ovpn-client": "vpn", "interface/ovpn-server": "vpn", "interface/vpls": "vpn", "routing/bgp/vpls": "vpn",
    "certificate": "services", "ip/hotspot": "services", "ip/dhcp-client": "services", "ip/dhcp-server": "services",
    "ip/dhcp-relay": "services",
    "ip/proxy": "services", "radius": "services", "user-manager": "services", "tr069-client": "services", "interface/dot1x": "services",
    "ip": "ip", "snmp": "ip", "system": "system", "port": "system", "special-login": "system", "disk": "system",
    "user": "shell", "log": "shell", "console": "shell", "environment": "shell", "safe-mode": "shell", "task": "shell",
    "system/history": "shell", "system/script": "shell", "system/logging": "shell", "tool": "tools", "container": "extra", "app": "extra", "dude": "extra", "iot": "extra",
    "file": "extra", "interface/lte": "extra",
}
_parts = {}


def group(name):
    """The group a menu belongs to, or None. The commands of the root menu are those of the tools."""
    path = name
    while path and path not in PARTS:
        path = path.rpartition("/")[0]
    return PARTS.get(path) if name else "tools"


def module(title):
    """The module of a group, or None."""
    try:
        return importlib.import_module("openros_engine_" + title) if title else None
    except ModuleNotFoundError as exc:
        if exc.name != f"openros_engine_{title}":
            raise
    return None


def part(name):
    """The stores of the group a menu belongs to."""
    title = group(name)
    if title not in _parts:
        found = module(title)
        _parts[title] = found.stores() if found else {}
    return _parts[title]


def actions(name):
    """The commands the group of a menu adds to it, from the table COMMANDS of its module: {menu: {command: (function,
    the arguments that need no name, the names of all arguments)}}. A menu with rows may leave the last one out."""
    return getattr(module(group(name)), "COMMANDS", {}).get(name, {})


def store(name):
    """The live store of a menu that openros_engine_menus has none for."""
    spec = menus()[name]
    if name in part(name):
        return part(name)[name]
    page = management().sections.registry().get(spec.get("backend", {}).get("menu", name))
    if page is None or page["status"] in ("configuration-only", "unavailable") or "print" not in page["actions"]:
        return Absent(name, spec)
    return Section(name, spec, page)

