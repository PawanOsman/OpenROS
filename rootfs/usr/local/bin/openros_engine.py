# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The command engine: one typed model of a menu, the generic verbs and the console output.

The script interpreter parses a line and passes its words to Engine.command(). The model in
openros_model.json names every property of a menu with its kind, range and default. A store from
openros_engine_menus.py keeps the values in the existing OpenROS backend. What a backend cannot
keep or enforce is refused, never accepted in silence. See docs/PARITY-PLAN.md, phase 2.
"""
from contextlib import contextmanager, nullcontext, suppress
import datetime
import hashlib
import ipaddress
import itertools
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time

from openros_script import Address, Counted, Duration, ItemId, Rendered, address_key, nanoseconds, safe_match

MODEL = Path(__file__).with_name("openros_model.json")
STORE = Path("/etc/openros/engine.json")
LOCK = Path("/run/openros-engine.lock")
NUMBERS = Path("/run/openros-numbers")
# Changes of one process run one after another. Whoever changes something takes this lock before any lock file, so
# two clients that save at once wait for each other in one order. A change can hold a further one inside it.
WRITE_LOCK = threading.RLock()
# The engine whose file this thread has open.
HELD = threading.local()


@contextmanager
def still():
    """What a listing asks the system for with each of its rows is read once in this block."""
    outer = getattr(HELD, "seen", None)
    HELD.seen = {} if outer is None else outer
    try:
        yield
    finally:
        HELD.seen = outer
SESSION = "OPENROS_SAFE_OWNER"
VERSION = Path("/etc/openros/version")
READS = {"print", "get", "find", "export"}
VERBS = READS | {"set", "add", "remove", "enable", "disable", "comment", "unset", "move", "reset", "edit"}
# Words that stand alone behind a command of one menu.
FLAGS = {"as-value", "once", "without-paging", "append", "do-not-fragment", "detach", "tty", "interactive", "commit"}
PRINT_WORDS = {"brief", "detail", "terse", "value-list", "count-only", "as-value", "without-paging", "show-ids",
               "append"}
# Words the reference names for print and takes on no menu of the engine, so they stand for nothing when cut short.
PRINT_UNUSED = {"timestamp"}
EXPORT_WIDTH = 77
# How little a column of wrapped text may get. A table that has less room for it leaves it out.
WRAP_WIDTH = 24


def screen():
    """The columns a listing has. An interactive console says how wide its terminal is."""
    try:
        return min(max(int(os.environ.get("OPENROS_COLUMNS", 80)), 20), 1000)
    except ValueError:
        return 80


SCALE = {"k": 1 << 10, "KiB": 1 << 10, "M": 1 << 20, "MiB": 1 << 20, "G": 1 << 30, "GiB": 1 << 30}
# A number of bytes or of bits per second counts in thousands.
THOUSANDS = {**SCALE, "k": 10 ** 3, "M": 10 ** 6, "G": 10 ** 9}
MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
_menus = _above = _exported = _refusals = None
# Menus a whole export leaves out and an export of their own does not, such as the users.
_apart = frozenset()
_history = {}


class EngineError(ValueError):
    """The request is not valid on this menu. The reference fails the same command."""


# Commands that leave nothing Safe Mode would have to put back. Any other one asks Safe Mode first.
PASSING = frozenset("""
    allowed-channels bandwidth-test beep blink cable-test cell-monitor check check-for-updates check-installation check-status clear-history
    country-info country-list debug decode-ad default-scan-list discourse discover dump-dot dump-saved-advertisements error esim-id
    filter-wizard flat-snoop flood-ping frequency-monitor frequency-scan hw-info info inspect ip-scan mac-scan monitor
    monitor-data monitor-peers monitor-slaves monitor-traffic next nvme-discover output ping ping-speed possible-channels
    profile qkd-get-status read read-holding-registers reg-info reset-counters reset-counters-all rpki-check rpki-query scan scan-list
    serial-terminal show-capabilities show-client-config smart-info sniff sniffer snmp-get snmp-walk snoop spectral-history spectral-scan
    speed-test ssh tail head telnet test-as-path-regexp torch traceroute redo undo warning""".split())
# A property whose value is a secret, by its name.
PRIVATE = re.compile(r"password$|secret(s|-\d)?$|passphrase|(^|[-.])(psk|pin|token|community)$|(^|-)key(-\d|-val)?$")


def unsupported(key, value, why=" yet"):
    """The refusal of a value no backend takes. It may end in the log of a client, so it never repeats a secret."""
    return EngineError(f"{key if PRIVATE.search(key) else f'{key}={value}'} is not supported by OpenROS{why}")


# How the texts of the reference begin that are no failure of a program behind the menu.
SAID = re.compile(r"failure\b|input does not match|ambiguous |invalid |value |missing |no such |expected |syntax error|unknown |bad |not enough ")


class Incomplete(EngineError):
    """A new item lacks a value its backend needs. The reference takes such an item and does nothing with it, so the
    engine keeps it until a later change completes it. It is listed as invalid where the menu can say so."""


def menus():
    global _menus, _above, _exported, _apart, _history
    if _menus is None:
        model = json.loads(MODEL.read_text(encoding="utf-8"))
        for name, spec in model["menus"].items():
            # A menu of fixed items has no add command. What can be set is what its items hold.
            if not spec["single"]:
                spec["add"] = spec["add"] or spec["set"]
            # The order of the items matters where they can be moved.
            spec["ordered"] = spec.get("ordered") or "move" in spec["verbs"]
            # Such an item tells which one comes after it, but for those of the newer programs of the reference.
            spec["nextid"] = spec["ordered"] and name != "ip/service" and not name.startswith(("routing/", "mpls/"))
        _menus, _above = model["menus"], model["above"]
        # The reference takes this one also outside of its menu.
        _above[""]["verbs"] = sorted({*_above[""]["verbs"], "ping"})
        _exported = {name: at for at, name in enumerate(model["exported"])}
        _apart = frozenset(model["apart"])
        _history = model["history"]
    return _menus


def refusals(menu):
    """{property: how the reference refuses a wrong value of it}. See refusals() in tools/reference_model.py. Only a change needs it."""
    global _refusals
    if _refusals is None:
        _refusals = json.loads(MODEL.with_name("openros_refusals.json").read_text(encoding="utf-8"))
    return _refusals["menus"].get(menu, {})


def refused(menu, key, value, console=False):
    """What the reference answers to a value that it does not take, or None when it was not asked.
    console: the text and the place in the value when the console finds the fault before it runs the command."""
    entry = refusals(menu).get(key)
    if entry is None:
        return None
    if console:
        return None if entry[4] is None else (_refusals["texts"][entry[4]].replace("{}", key), min(entry[5], len(value)))
    number = entry[1 if not value else 2 if value.isdecimal() else 3 if "-" in value else 0]
    if number is None:
        return None
    text = _refusals["texts"][number].replace("{}", key).replace("\n", "\r\n")
    # The one text that shows a part of the value.
    letter = None if PRIVATE.search(key) else re.search(r"[^0-9-]", value)
    return text.replace("contain 'z'", f"contain '{letter[0]}'") if letter else text


def counted(args, *names, most=0):
    """Refuse a command that lacks one of the arguments it needs, or has one too many. most: how many it takes, None for any number."""
    if len(args) < len(names):
        raise EngineError("missing value(s) of argument(s) " + " ".join(sorted(names[len(args):])))
    if most is not None and len(args) > (most or len(names)):
        raise EngineError(f"unexpected argument {args[most or len(names)]}")


def hardware(value):
    """A hardware address in the form of the reference, which also takes 02-00-00-00-00-01, 0200.0000.0001 and 2:0:0:0:0:1."""
    parts = re.split("[:.-]", value)
    size = {1: 12, 3: 4, 6: 2}.get(len(parts), 0)
    if not size or any(not re.fullmatch("[0-9A-Fa-f]{%d,%d}" % (1 if size == 2 else size, size), part) for part in parts):
        raise ValueError("expected a MAC address")
    return ":".join(re.findall("..", "".join(part.zfill(size) for part in parts))).upper()


def halves(key, value, word, number):
    """Refuse a wrong half of a pair, 5M/10M, that has a value for each direction. word, number: the texts for the first."""
    if len(value) > 1 and value.endswith("/"):
        raise EngineError(f"separator character should not be last in the value of {key}")
    limits = re.search(r"out of range \((\d+)\.\.(\d+)\)", number or "")
    for side, part in zip(("upload-", "download-"), value.split("/")):
        if not part and "trailing characters" in word:
            raise EngineError(f"invalid value  for {side}{key}, an integer required")
        if not part[:1].isdecimal() and "trailing characters" in word:
            raise EngineError(word.replace("upload-", side))
        if limits and part.isdecimal() and not int(limits[1]) <= int(part) <= int(limits[2]):
            raise EngineError(number.replace("upload-", side))


def history_words():
    """{menu: what the history of changes calls an item of it}. See openros_journal.action."""
    menus()
    return _history


def above():
    """The names in the menus on the way to a menu of the model: what a path may be followed through."""
    menus()
    return _above


def named(word, names):
    """The name a word stands for: itself, or the one name it begins. None when it begins none or several."""
    if word in names:
        return word
    found = [name for name in names if name.startswith(word)]
    return found[0] if len(found) == 1 else None


def family(name):
    """What a name with dots has before the last one: channel of channel.band. None for a name without."""
    return name.rpartition(".")[0] or None


def shortened(words):
    """The words of a detail listing or an export. After a property of the same group only the last part of a name is
    written: channel.band=2ghz-n .width=20mhz."""
    before = None
    for word in words:
        name, equals, value = word.partition("=")
        bare = name.removeprefix("!")
        group = family(bare)
        yield name[:len(name) - len(bare)] + bare[len(group):] + equals + value if group and group == before else word
        before = group


def spell(path, word):
    """The name a word of a path stands for in the menu the words before it lead to: one cut short is
    written out. The word itself where the model does not hold the menu, or has no one name for the word."""
    here = "/".join(part.strip("/") for part in path)
    node = menus().get(here) or above().get(here)
    return word if node is None else named(word, node["menus"] + node["verbs"]) or word


def follow(words):
    """Follow the words of a line down the menus. Return (menu, verb, arguments) at a command of a menu of
    the engine and None where the line is not the engine's. Raise for a word that names nothing in a menu
    of the engine, and for one that begins several names of a menu the model holds."""
    path = []
    for index, word in enumerate(words):
        if "=" in word or '"' in word:
            return None
        steps = [part for part in word.split("/") if part]
        for at, part in enumerate(steps):
            here = "/".join(path)
            spec = menus().get(here)
            node = spec or above().get(here)
            if node is None:
                return None
            names = node["menus"] + node["verbs"]
            name = named(part, names)
            if name is None:
                if (spec is not None or sum(other.startswith(part) for other in names) > 1) and not foreign(here, part):
                    raise EngineError(f"bad command name {part}")
                return None
            if name in node["verbs"]:
                rest = list(words[index + 1:])
                if spec is None and (steps[at + 1:] or rest and (rest[0] in VERBS or foreign(f"{here}/{name}", rest[0]))):
                    # OpenROS has a menu by the name of this command.
                    return None
                # A menu that only holds other menus exports those.
                return (here, name, rest) if (name in VERBS if spec else name == "export") or name in commands(here) else None
            path.append(name)
        if len(path) > 6:
            return None
    return None


def foreign(menu, word):
    """True for a menu or a command OpenROS has and the reference has not. The caller of the engine serves it."""
    if not menus().get(menu, {"loose": True}).get("loose"):
        return False
    import openros_sections as sections
    from openros_script import SAMPLE_VERBS
    pages, inside = sections.registry(), f"{menu}/{word}" if menu else word
    return (word in SAMPLE_VERBS and menu not in menus() or word in pages.get(menu, {}).get("actions", ())
            or any(path == inside or path.startswith(inside + "/") for path in pages))


def commands(menu):
    """What a menu does beyond the usual commands: {command: (function, the arguments that need no name)}. Its store
    has it, and the module of its group adds to that. A menu without rows needs a third item, the names of all arguments."""
    return live().commands(menu)


def split(words):
    """Return (menu, verb, arguments) when the words name a verb of a menu in the model."""
    try:
        return follow(words)
    except EngineError:
        return None


def routes(line):
    """True when a console line is the engine's: a verb on one of its menus, or a path it knows to be wrong."""
    words = line.split()
    if not words or words[0].startswith(":"):
        return False
    if split(words):
        return True
    try:
        navigate(words)
    except EngineError:
        return True
    return False


def alone(source):
    """True for one command on a menu of the engine with nothing in it that could run anything else."""
    line = source.strip()
    if not line or line.startswith(":") or any(mark in line for mark in "\n\r;[]{}$\\"):
        return False
    return bool(split(line.split()))


def navigate(words):
    """Refuse a path that leaves a menu of the model for a name the reference does not have there."""
    follow(words)


def editing(words):
    """(menu, item, property) when the words are the edit command of a menu of the engine, else None.
    The reference asks for a word that is left out. This engine says which one is missing."""
    found = follow(words)
    if not found or found[1] != "edit":
        return None
    menu, _, args = found
    spec = menus()[menu]
    args = [word.partition("=")[2] if word.startswith(("number=", "numbers=", "value-name=")) else word
            for word in args]
    if len(args) > 2 - spec["single"]:
        raise EngineError("expected end of command")
    if not spec["single"] and not args:
        raise EngineError("missing value(s) of argument(s) number")
    if len(args) < 2 - spec["single"]:
        raise EngineError("missing value(s) of argument(s) value-name")
    return menu, "" if spec["single"] else args[0], named(args[-1], sorted(spec["props"])) or args[-1]


def written(words):
    """The words of a line with the menu and command names in front written out, as far as the model knows
    them. A word the model has no one name for stays, and so does everything after it."""
    path, out = [], []
    for index, word in enumerate(words):
        if "=" in word or '"' in word or word.startswith(":"):
            return out + list(words[index:])
        parts = []
        for part in filter(None, word.strip("/").split("/")):
            here = "/".join(path)
            node = menus().get(here) or above().get(here)
            name = named(part, node["menus"] + node["verbs"]) if node else None
            if name is None:
                return out + list(words[index:])
            parts.append(name)
            if name in node["verbs"]:
                return out + [("/" if word.startswith("/") else "") + "/".join(parts)] + list(words[index + 1:])
            path.append(name)
        out.append(("/" if word.startswith("/") else "") + "/".join(parts))
    return out


# Completion and help. The words below are OpenROS's own: none is taken from the reference.

VERB_HELP = {
    "add": "make a new item", "set": "change properties", "remove": "delete items",
    "print": "list the items, or the values of a settings menu", "get": "read one value",
    "find": "name the items that match a condition", "export": "print the commands that make this menu again",
    "enable": "turn items on", "disable": "turn items off", "comment": "write a note on items",
    "unset": "clear a property of items", "move": "put items at another place in the list",
    "reset": "put back the values a new item has", "edit": "change one value in the editor",
}
WORD_HELP = {
    "append": "add the listing to the end of the file", "as-value": "answer with values in place of a listing",
    "brief": "one line an item", "detail": "every property of an item", "terse": "one line an item, as name=value",
    "value-list": "one line a property", "count-only": "answer with the number of items",
    "show-ids": "list the items by their fixed numbers", "without-paging": "do not stop at a full screen",
    "file": "keep the listing in a file", "from": "list these items only", "where": "list the items that match",
    "proplist": "the properties to list", "order-by": "the properties to sort by",
    "group-by": "count the items that share a value, with count-only or show-ids",
    "follow": "keep listing what changes", "follow-only": "list only what changes from now on",
    "interval": "list again after this time", "compact": "only what differs from a new router",
    "verbose": "every value", "hide-sensitive": "leave secrets out", "show-sensitive": "write secrets too",
    "numbers": "the items, by number or by name", "number": "the item, by number or by name",
    "value-name": "the property", "copy-from": "an item to copy the values of",
    "place-before": "the item the new one goes in front of", "destination": "the item to move in front of",
}
MENU_HELP = {
    "system/identity": "the name of this router", "ip/dns": "name servers and the cache",
    "ip/dns/static": "names this router answers itself", "ip/address": "addresses of the interfaces",
    "ip/service": "ports and clients of the management services", "ip/ssh": "settings of the SSH server",
    "ip/pool": "ranges of addresses to hand out", "ip/route": "where packets go",
    "ip/firewall/filter": "rules that pass or stop packets", "ip/firewall/address-list": "named sets of addresses",
    "interface/bridge": "bridges that join interfaces", "interface/bridge/settings": "settings of all bridges",
    "interface/vlan": "VLAN interfaces", "interface/list": "named groups of interfaces",
    "interface/list/member": "the interfaces in each list", "system/script": "scripts kept on the router",
    "system/scheduler": "what runs at a set time",
}
# Words of print and export that take a value.
VALUED = {"file", "from", "proplist", "order-by", "group-by", "interval"}


def takes(spec, key):
    """A line that says what a property takes."""
    prop = spec["props"][key]
    kind = prop["of"] if prop["k"] == "list" and "of" in prop else prop["k"]
    many = " (several, with commas between them)" if prop["k"] == "list" else ""
    if kind in ("bool", "flag"):
        return "yes or no"
    if kind == "ref":
        return "the name of an item of /" + prop["to"].replace("/", " ") + many
    if prop.get("w") and kind in ("enum", "list", "str"):
        return "one of: " + ", ".join(prop["w"][:12]) + (", ..." if len(prop["w"]) > 12 else "") + many
    said = {"num": "a number", "hex": "a number", "time": "a time, such as 30s or 1h30m",
            "ip": "an IP address", "mac": "a hardware address, such as 02:00:00:00:00:01",
            "prefix": "an address and its prefix length, such as 192.0.2.1/24",
            "range": "addresses, such as 10.0.0.2-10.0.0.9 or 10.0.0.0/24",
            "ports": "ports, such as 80 or 8000-8080", "date": "a day, such as 2027-01-31",
            "clock": "a time of day, such as 08:30:00, or startup"}.get(kind, "a text")
    if "r" in prop:
        said += f" from {prop['r'][0]} to {prop['r'][1]}"
    return said + many


def address(value):
    """An address. The reference also takes the short forms 1.2.3 and 1.2 of an IPv4 address."""
    parts = value.split(".")
    if 2 <= len(parts) <= 3 and all(part.isdecimal() and len(part) < 9 for part in parts):
        numbers = list(map(int, parts))
        tail = numbers.pop()
        if all(number < 256 for number in numbers) and tail < 256 ** (4 - len(numbers)):
            return ipaddress.IPv4Address(bytes(numbers) + tail.to_bytes(4 - len(numbers), "big"))
    return ipaddress.ip_address(value)


def compact(ns):
    """A time the way the reference stores it: 1d, 4m20s, 31s250ms."""
    parts = []
    for unit, size in (("w", 604800 * 10**9), ("d", 86400 * 10**9), ("h", 3600 * 10**9), ("m", 60 * 10**9),
                       ("s", 10**9), ("ms", 10**6), ("us", 1000), ("ns", 1)):
        count, ns = divmod(ns, size)
        if count:
            parts.append(f"{count}{unit}")
    return "".join(parts) or "0s"


def clock(ns):
    """A time the way a script reads it: 01:00:00, 1d00:00:00, 00:00:31.250."""
    seconds, fraction = divmod(ns, 10**9)
    weeks, seconds = divmod(seconds, 604800)
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    tail = ""
    if fraction:
        tail = f".{fraction // 10**6:03d}" if fraction % 10**6 == 0 else f".{fraction:09d}".rstrip("0")
    return Duration((f"{weeks}w" if weeks else "") + (f"{days}d" if days else "")
                    + f"{hours:02d}:{minutes:02d}:{seconds:02d}{tail}")


def parse(prop, value, key="value"):
    """Check one typed value. Return it in the spelling the reference API uses."""
    kind, words = prop["k"], prop.get("w") or ()
    if "\0" in value or len(value) > 65536:
        raise EngineError(f"invalid value for argument {key}")
    try:
        if kind == "str":
            if words:
                # A text that has names of its own, such as a protocol: one cut short is written out.
                bang = "!" if value[:1] == "!" else ""
                return bang + (value[len(bang):] and named(value[len(bang):], words) or value[len(bang):])
            return value
        value = value.strip()
        if kind in ("bool", "flag"):
            if value in ("no", "false"):
                return "false"
            # A property that is there or not takes any text for yes.
            if value in ("yes", "true") or kind == "flag":
                return "true"
            raise ValueError
        if kind in ("num", "hex"):
            if value in words:
                return value
            if prop.get("f") == "size" and (match := re.fullmatch(r"([0-9]{1,12})(\.[0-9]{1,6})?([kMG]|[KMG]iB)", value)):
                # A size comes back the way a listing writes it, 3906.2KiB.
                value = str(int(float(match[1] + (match[2] or "")) * SCALE[match[3]]))
            match = re.fullmatch(r"(0[xX][0-9a-fA-F]{1,16}|-?[0-9]{1,20})([A-Za-z%]{0,3})", value)
            if not match:
                raise ValueError
            number = int(match[1], 16) if match[1][:2].lower() == "0x" else int(match[1])
            suffix, unit = match[2], prop.get("u", "").strip()
            if suffix and suffix != unit:
                if unit in SCALE and suffix in SCALE:
                    number = number * SCALE[suffix] // SCALE[unit]
                elif unit in ("B", "bps") and suffix in THOUSANDS:
                    number *= THOUSANDS[suffix]
                else:
                    raise ValueError
            if "r" in prop and not prop["r"][0] <= number <= prop["r"][1]:
                raise EngineError(f"value of {key} out of range ({prop['r'][0]}..{prop['r'][1]})")
            return f"0x{number:04X}" if kind == "hex" else str(number)
        if kind == "time":
            return value if value in words else compact(nanoseconds(value))
        if kind == "enum":
            # One of the words, which may be cut short, and for a matcher that takes it the word with ! in front.
            bang = "!" if prop.get("not") and value[:1] == "!" else ""
            word = named(value[len(bang):], words)
            if word is None:
                raise ValueError
            return bang + word
        if kind == "list":
            inner = {"k": prop["of"], **{k: prop[k] for k in ("to",) if k in prop}} if "of" in prop else None
            items = []
            for item in filter(None, value.split(",")):
                if inner:
                    item = parse(inner, item, key)
                elif words and item.lstrip("!") not in words:
                    raise ValueError
                items.append(item)
            return ",".join(items)
        if kind == "ip":
            return str(address(value))
        if kind == "mac":
            return hardware(value)
        if kind == "prefix":
            # An interface address keeps its host part. A destination is a network.
            if prop.get("as") == "str":
                return str(ipaddress.ip_interface(value))
            return str(ipaddress.ip_network(value, strict=False))
        if kind == "range":
            if "/" in value:
                return str(ipaddress.ip_network(value, strict=False))
            first, dash, last = value.partition("-")
            low = ipaddress.ip_address(first)
            high = ipaddress.ip_address(last) if dash else low
            if low.version != high.version:
                raise ValueError
            low, high = min(low, high), max(low, high)
            if low == high:
                return str(low)
            # As the reference lists them: a range that is exactly one network is written as that network.
            blocks = list(ipaddress.summarize_address_range(low, high))
            return str(blocks[0]) if len(blocks) == 1 else f"{low}-{high}"
        if kind == "ports":
            for part in value.removeprefix("!").split(","):
                first, dash, last = part.partition("-")
                if not all(n.isdecimal() and int(n) <= 65535 for n in ((first, last) if dash else (first,))):
                    raise ValueError
            return value
        if kind == "date":
            match = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", value)
            if match:
                year, month, day = map(int, match.groups())
            else:
                match = re.fullmatch(r"([a-z]{3})/(\d{2})/(\d{4})", value.lower())
                year, month, day = int(match[3]), MONTHS.index(match[1]) + 1, int(match[2])
            return datetime.date(year, month, day).isoformat()
        if kind == "clock":
            if value in words or value == "startup":
                return value
            seconds = nanoseconds(value) // 10**9
            if not 0 <= seconds < 86400:
                raise ValueError
            return f"{seconds // 3600:02d}:{seconds // 60 % 60:02d}:{seconds % 60:02d}"
        return value
    except EngineError:
        raise
    except (ValueError, RuntimeError, AttributeError, TypeError):
        raise EngineError(f"invalid value for argument {key}") from None


def size(count):
    """A number of bytes as a listing writes it, in the unit that keeps it below 5000."""
    for unit, scale in (("", 1), ("KiB", 1 << 10), ("MiB", 1 << 20)):
        if count < 5000 * scale:
            return f"{count / scale:.1f}{unit}" if unit else str(count)
    return f"{count / (1 << 30):.1f}GiB"


def grouped(count):
    """A counter as a listing writes it: 140 311."""
    return f"{count:,}".replace(",", " ")


def speed(count):
    """A limit as a listing and an export write it, 10M or 1500k: in the largest unit that leaves no rest."""
    return next((f"{count // scale}{unit}" for unit, scale in (("G", 10 ** 9), ("M", 10 ** 6), ("k", 1000))
                 if count and count % scale == 0), str(count))


def bitrate(count):
    """A measured rate as a listing writes it: 1952bps, 2.1kbps."""
    unit, scale = next(((unit, scale) for unit, scale in (("Gbps", 10 ** 9), ("Mbps", 10 ** 6), ("kbps", 1000)) if count >= 2 * scale),
                       ("bps", 1))
    return f"{count}bps" if scale == 1 else f"{count // (scale // 10) / 10:.1f}{unit}"


def natural(name):
    """The place of a name among others: a number in it counts as a number, so v2 comes before v10."""
    return [(48, int(part)) if part.isdigit() else (ord(part), 0) for part in re.findall(r"[0-9]+|[^0-9]", name)]


FORMS = {"size": size, "grouped": grouped, "speed": speed, "rate": bitrate}


def shown(prop, value):
    """A value as a listing prints it."""
    if "f" in prop and re.fullmatch(r"[0-9]+(?:[/-][0-9]+)?", value):
        # A pair and a range are written half by half: 10M/1500k, 0-1k.
        return re.sub("[0-9]+", lambda half: FORMS[prop["f"]](int(half[0])), value)
    if prop["k"] in ("bool", "flag"):
        return "yes" if value == "true" else "no"
    if "u" in prop and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value):
        return value + prop["u"]
    return value


def remark(prefix, note):
    """The lines of a note above an item. The reference cuts a long one at the edge, also inside a word."""
    text, lines = ";;; " + note, []
    while True:
        room = max(screen() - 1 - len(prefix), 10)
        lines.append((prefix + text[:room]).rstrip())
        text = text[room:]
        if not text.strip():
            return lines
        prefix = prefix if len(lines) > 1 else " " * (len(prefix) + 4)


def lines_of(prop, value, stop=False):
    """The lines a value takes in a column: the parts of a list and the lines of a text, without the empty ones.
    A table stops at the first empty line."""
    if prop["k"] == "list":
        return value.split(",")
    text = shown(prop, value).replace("\t", "    ")
    if "\n" not in text and "\r" not in text:
        return [text]
    lines = re.split(r"\r\n|[\r\n]", text)
    if stop:
        return lines[:lines.index("")] if "" in lines[1:] else lines
    return [line for line in lines if line] or [""]


def read_as(kind, value, times=1):
    """A value as one type of the script language, or ValueError when it is none of that type."""
    if kind == "bool":
        if value not in ("true", "false", "yes", "no"):
            raise ValueError
        return value in ("true", "yes")
    if kind == "num":
        if re.fullmatch("0[xX][0-9a-fA-F]{1,15}", value):
            return int(value, 16)
        if not re.fullmatch(r"-?[0-9]{1,20}(\.[0-9]{1,9})?", value):
            raise ValueError
        return int(value) if times == 1 and "." not in value else round(float(value) * times)
    if kind == "time":
        return clock(nanoseconds(value))
    if kind.startswith("ip"):
        if "%" in value:
            raise ValueError
        found = ipaddress.ip_interface(value)
        if ("ip6" if found.version == 6 else "ip") + ("-prefix" if "/" in value else "") != kind:
            raise ValueError
        return Address(value)
    return value


def read(prop, value, whole=True):
    """A value as the recorded router gives it to a script. prop["t"]: the types it was seen to have, the narrow ones first."""
    if value == "" and "nil" in prop["t"]:
        return None
    if whole and any(kind.startswith("array:") for kind in prop["t"]) and value not in prop.get("sv", {}):
        if value == "":
            return []
        return [read(prop, part, False) for part in value.split(",")]
    kinds = [kind.removeprefix("array:") for kind in prop["t"]]
    if value in prop.get("sv", {}):
        value = prop["sv"][value]
        return clock(nanoseconds(value)) if "time" in kinds and isinstance(value, str) else value
    for kind in kinds:
        try:
            return read_as(kind, value, prop.get("get", 1))
        except ValueError:
            continue
    return value


def typed(prop, value):
    """A value as a script reads it."""
    if value is None:
        return None
    if "t" in prop:
        return read(prop, value)
    kind = prop["k"]
    if "get" in prop and re.fullmatch(r"-?[0-9]{1,15}(\.[0-9]{1,9})?", value):
        # A script reads a share in parts of a percent: 33.3% as 333.
        return round(float(value) * prop["get"])
    if "is" in prop:
        kind, rest = prop["is"], {**prop, "is": prop["k"]}
        if kind == "array":
            return [typed(rest, part) for part in value.split(",")] if value else []
        if kind == "id":
            return ItemId(value) if value.startswith("*") else value
        zone = kind == "num" and re.fullmatch(r"([+-])(\d\d):(\d\d)", value)
        if zone:
            return int(zone[1] + "1") * (int(zone[2]) * 60 + int(zone[3])) * 60
        prop = {"k": kind}
    if prop.get("f") in ("speed", "rate") and kind == "str":
        # A pair of limits is a text to a script, as a listing writes it.
        return shown(prop, value)
    if kind in ("bool", "flag"):
        return value == "true"
    if kind == "num":
        if value in prop.get("sv", {}):
            return prop["sv"][value]
        return int(value) if re.fullmatch(r"-?[0-9]{1,20}", value) else value
    if kind == "time":
        try:
            return clock(nanoseconds(value))
        except ValueError:
            return value
    if kind == "list":
        inner = {"k": prop.get("of", "str")}
        return [typed(inner, item) for item in value.split(",")] if value else []
    if kind == "ip" or kind == "prefix" and prop.get("as") != "str":
        try:
            ipaddress.ip_interface(value)
        except ValueError:
            return value
        return Address(value)
    return value


# What the commands that watch something tell by these names. Any other value is a number, yes or no, or a text.
WATCHED = {**dict.fromkeys(("uptime", "total-uptime", "duration", "last-topology-change", "last-request-rtt", "time-since-last"), "time"),
           **dict.fromkeys(("local-address", "remote-address", "local-ipv6-address", "remote-ipv6-address", "nexthop"), "ip"),
           **dict.fromkeys(("about", "nexthops", "remote-status", "supported", "advertising", "link-partner-advertising", "declared-vlan-ids",
                            "registered-vlan-ids", "attributes-details", "cpu-used-per-core"), "list")}


def seen(name, value):
    """A value of a command that watches something, as a script takes it."""
    if value is None or isinstance(value, (bool, int, dict)):
        return value
    if isinstance(value, (list, tuple)):
        return [seen("", part) for part in value]
    value, kind = str(value), WATCHED.get(name)
    if name == ".id":
        return ItemId(value)
    if kind == "list":
        return [typed({"k": "num"}, part) for part in value.split(",")] if value else []
    if kind:
        return typed({"k": kind}, value)
    return value == "true" if value in ("true", "false") else typed({"k": "num"}, value)


def quote(value):
    """One word of an export. Quote what the console would otherwise read as syntax."""
    if re.fullmatch(r"[A-Za-z0-9_.,:/!@%+*<>-]+", value):
        return value
    marks = {'"': '\\"', "\\": "\\\\", "$": "\\$", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    out = []
    for char in value:
        if char in marks:
            out.append(marks[char])
        elif char.isprintable():
            out.append(char)
        else:
            out.extend(f"\\{byte:02X}" for byte in char.encode())
    return '"' + "".join(out) + '"'


def wrap(head, words):
    """Break one export command into physical lines the way the reference does."""
    lines, line = [], head

    def write(value):
        # A text goes on in a new line where it has one itself, and where the line ends. No escape is cut in two.
        nonlocal line
        for mark in re.findall(r"\\[0-9A-F]{2}|\\.|.", value, re.S):
            if mark == "\\n" or len(line) + len(mark) > EXPORT_WIDTH + 1:
                lines.append(line + "\\")
                line = "    "
                if mark == " ":
                    # Blanks in front of a line are its indentation, so this one is written as an escape.
                    mark = "\\_"
            line += mark

    for word in words:
        key, equals, value = word.partition("=")
        if len(line) + 1 + len(word) <= EXPORT_WIDTH:
            line += " "
            write(word)
        elif equals and 4 + len(value) > EXPORT_WIDTH:
            # No line can hold this value. It is written in quotes and cut where each line ends.
            if len(line) + len(key) + 3 > EXPORT_WIDTH + 1:
                lines.append(line + " \\")
                line = "   "
            line += f' {key}="'
            write(value[1:] if value.startswith('"') else value + '"')
        elif equals and len(line) + 2 + len(key) <= EXPORT_WIDTH:
            lines.append(f"{line} {key}=\\")
            line = "    "
            write(value)
        else:
            lines.append(line + " \\")
            line = "    "
            if 4 + len(word) > EXPORT_WIDTH and equals:
                lines.append(f"    {key}=\\")
                write(value)
            else:
                write(word)
    return lines + [line]


class Memory:
    """A store that keeps a menu's rows in memory. The unit tests use it in place of a backend."""
    owned = None

    def __init__(self, rows=()):
        self.items, self.count, self.engine = {}, 0, None
        for row in rows:
            self.add(row)

    def rows(self):
        return [dict(row, _key=key) for key, row in self.items.items()]

    def add(self, values):
        self.count += 1
        self.items[str(self.count)] = dict(values)
        return str(self.count)

    def set(self, key, values, changed):
        kept = {k: v for k, v in self.items[key].items() if k.startswith("_")}
        self.items[key] = {**kept, **values}
        return key

    def remove(self, key):
        del self.items[key]

    def drop(self, row):
        """Remove a listed row. A menu overrides this when other menus keep the number of an item that is gone."""
        self.remove(row["_key"])

    def move(self, key, before):
        row = self.items.pop(key)
        order = list(self.items.items())
        at = next((i for i, (other, _) in enumerate(order) if other == before), len(order))
        order.insert(at, (key, row))
        self.items = dict(order)

    def derive(self, row):
        """Add what the system reports about a row, such as a network or a running flag."""

    def prepare(self, wanted, row, given):
        """Check a row before it is kept. given holds what this command set. Return the values to keep."""
        return wanted


class Settings(Memory):
    """A settings menu has one row and no items."""

    def __init__(self, values=None):
        super().__init__()
        self.items[""] = dict(values or {})

    def set(self, key, values, changed):
        self.items[""] = dict(values)
        return ""


# Where a listing names the device of a PPP session, which has another name on Linux than its entry.
SESSIONS = {
    **dict.fromkeys(("ip/address", "ipv6/address"), ("interface", "actual-interface")),
    **dict.fromkeys(("ip/route", "ipv6/route", "routing/route"), ("gateway", "immediate-gw", "local-address")),
    "interface/detect-internet/state": ("name",), "ip/neighbor": ("interface",), "queue/interface": ("interface",),
    "routing/nexthop": ("address", "immediate-gw.address"),
}
SESSION_DEVICE = re.compile(r"(?<![^%,])(?:ppp\d+|or(?:pptp|sstp)\d+|ovs[0-9a-f]{1,8})(?![^%,])")


def session_names():
    """{device: name} of the links that the PPP menus make."""
    from openros_ovpn import shared
    from openros_winbox_interfaces_windows import tunnels
    names = dict(tunnels()[1])
    with suppress(OSError, ValueError):
        names.update(shared())
    return names


def by_session_name(rows, keys):
    """Name the interface of a session as /interface does: <pppoe-user>, not ppp0. An item somebody made keeps what
    was given."""
    names = None
    for row in rows:
        for key in keys:
            if (not SESSION_DEVICE.search(row.get(key) or "")
                    or key in ("gateway", "interface") and row.get("dynamic", "true") != "true"):
                continue
            if names is None:
                names = session_names()
            row[key] = SESSION_DEVICE.sub(lambda found: names.get(found[0], found[0]), row[key])


# What a store says of a row besides its values. See Engine.rows().
MARKS = frozenset({"_hidden", "_usual", "_head", "_derived", "_verbose", "_written", "_empty", "_anew"})


class Engine:
    def __init__(self, stores, path=None, version=None, numbers=None, permit=None):
        self.stores, self.path, self.version = stores, path, version
        # What a reference installation calls itself in the files it writes. OpenROS has no such name.
        self.software = None
        # Called before every change. It raises when this caller may not change the router now.
        self.permit = permit
        # A number names the item that had it in the last listing, as on the reference console.
        self.numbers, self.printed = numbers, {}
        # {menu: (when, the names of its items)}. See known().
        self.seen = {}
        if numbers is not None:
            try:
                self.printed = json.loads(numbers.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self.printed = {}
        for store in stores.values():
            store.engine = self
        if hasattr(stores, "engine"):
            # One that makes a store when it is first asked for hands the engine on itself.
            stores.engine = self

    def names(self, menu):
        """The names of the items of a menu, for completion and for a value that names one. An interface may be one that
        the system has and one that waits for something."""
        system = []
        if menu == "interface":
            try:
                system = sorted(os.listdir("/sys/class/net"))
            except OSError:
                pass
        title = menus().get(menu, {}).get("name") if menu in self.stores else None
        if not title:
            return system
        with self.state() as data:
            return list(dict.fromkeys([*system, *(row[title] for row in self.rows(menu, data) if row.get(title))]))

    def known(self, menu, name):
        """Whether an item of a menu has the name. Some menus take long to read, and an import asks for the same name again
        and again. So one that was there a moment ago counts, until this engine changes the menu."""
        if menu == "interface":
            return name not in ("", ".", "..") and "/" not in name and os.path.exists("/sys/class/net/" + name) or name in self.names(menu)
        when, names = self.seen.get(menu, (0, ()))
        if name not in names or time.monotonic() - when > 2:
            names = self.names(menu)
            self.seen[menu] = time.monotonic(), names
        return name in names

    def value(self, menu, selector, key):
        """An item's number and one of its values as the menu keeps it, for the editor.
        The key must be a property that can be set."""
        spec = menus()[menu]
        if key not in (spec["set"] if spec["single"] else spec["add"]) and key != "comment" or key not in spec["props"]:
            raise EngineError("input does not match any value of value-name")
        with self.state() as data:
            rows = self.rows(menu, data)
            if not spec["single"]:
                rows = self.select(menu, rows, selector)
        if len(rows) != 1:
            raise EngineError("edit takes one item")
        return ("" if spec["single"] else rows[0][".id"]), shown(spec["props"][key], rows[0].get(key, ""))

    # State the engine keeps itself: item numbers, and properties with no effect of their own.

    @contextmanager
    def state(self):
        if getattr(HELD, "engine", None) is self:
            # A store that reads another menu during its change. The change around it holds the lock and saves.
            yield self.open
            return
        path = self.path or STORE
        lock = None
        try:
            import fcntl
            # An engine with a file of its own, as in a test, locks next to that file.
            lock = os.open(path.with_suffix(".lock") if self.path else LOCK, os.O_CREAT | os.O_RDWR, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX)
        except (ImportError, OSError):
            lock = None
        try:
            try:
                before = path.read_text(encoding="utf-8")
                data = json.loads(before)
            except (OSError, ValueError):
                before, data = "", {}
            outer, HELD.engine, self.open = getattr(HELD, "engine", None), self, data
            try:
                yield data
            finally:
                HELD.engine = outer
            after = json.dumps(data, sort_keys=True, separators=(",", ":"))
            if after != before:
                try:
                    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    handle, temporary = tempfile.mkstemp(dir=path.parent)
                    with os.fdopen(handle, "w", encoding="utf-8") as file:
                        file.write(after)
                        file.flush()
                        os.fsync(file.fileno())
                    os.replace(temporary, path)
                except OSError:
                    # A reader without write access still gets its answer. Its item numbers hold for this call.
                    pass
        finally:
            if lock is not None:
                os.close(lock)

    def rows(self, name, data):
        """Every row of a menu: backend values, kept values and defaults, numbered in listing order."""
        with still():
            return self._rows(name, data)

    def _rows(self, name, data):
        spec, store = menus()[name], self.stores[name]
        props = spec["props"]
        entry = data.setdefault(name, {})
        kept, ids = entry.setdefault("extra", {}), entry.setdefault("ids", {})
        counters = data.setdefault("next", {})
        space = spec.get("ids", {}).get("space", name)
        first = int(spec.get("ids", {}).get("first", "1"), 16)
        raw = store.rows()
        if name in SESSIONS:
            by_session_name(raw, SESSIONS[name])
        # An item that waits for a value lists its secrets no more than one the backend has.
        secret = getattr(store, "hidden", ())
        for key, values in entry.get("drafts", {}).items():
            raw.append({"_key": key, **{k: v for k, v in values.items() if k not in secret}, **({"invalid": "true"} if "invalid" in props else {})})
        present = {item["_key"] for item in raw}
        for key in [key for key in list(ids) + list(kept) if key not in present]:
            ids.pop(key, None)
            kept.pop(key, None)
        rows = []
        # A menu may have thousands of items, so what is the same for all of them is worked out once.
        usual = {prop: p["d"] for prop, p in props.items() if "d" in p and "sparse" not in p}
        depending = [(prop, *p["when"]) for prop, p in props.items() if "when" in p]
        filled, unsaid, marks = spec.get("filled", ()), spec.get("unsaid", {}).items(), MARKS
        for item in raw:
            key = item["_key"]
            row = {**usual, **kept.get(key, {})}
            for k, v in item.items():
                if k[:1] != "_" and v is not None:
                    row[k] = v
            for prop in filled:
                # The reference leaves out a number, a time or an address that is not set.
                if row.get(prop) == "":
                    del row[prop]
            for prop, value in unsaid:
                # A value that is the same as none, also when it was given.
                if row.get(prop) == value:
                    del row[prop]
            # _hidden: what the caller's policy may not read, with the reason a get of it reports. _usual: what an item
            # that cannot be added or removed has on a new router. An export names the item and what differs.
            # _head: the item's name in an export. _derived: what it takes from another item. _written: what only an export says.
            # _empty: what a listing shows although it has no value.
            if not marks.isdisjoint(item):
                row.update({k: item[k] for k in marks if k in item})
            store.derive(row)
            for prop in spec.get("on-only", ()) if row.get("disabled") == "true" else ():
                # A disabled item says no more than what it was given.
                if row.get(prop) == props[prop].get("d") and prop not in row.get("_explicit", ()):
                    del row[prop]
            for prop, other, wanted in depending:
                if prop in row:
                    actual = row.get(other, "")
                    if (actual == wanted[1:]) if wanted.startswith("!") else (actual != wanted):
                        del row[prop]
            if not row.get("comment"):
                row.pop("comment", None)
            if "_id" in item:
                number = int(item["_id"].lstrip("*"), 16)
            else:
                if key not in ids:
                    ids[key] = max(counters.get(space, first), first)
                    counters[space] = ids[key] + 1
                number = ids[key]
            row.update({"_key": key, "_order": number, ".id": f"*{number:X}"})
            rows.append(row)
        if spec["single"]:
            return rows
        if name == "ip/route":
            # Disabled routes come first, then every route by destination.
            def place(row):
                network = ipaddress.ip_network(row.get("dst-address", "0.0.0.0/0"), strict=False)
                return row.get("disabled") != "true", network.version, int(network.network_address), network.prefixlen
            rows.sort(key=place)
        elif spec.get("sorted"):
            rows.sort(key=lambda row: natural(row.get(spec["sorted"], "")))
        elif not spec.get("ordered") and not spec.get("as-listed"):
            rows.sort(key=lambda row: row["_order"])
        unnumbered, number = spec.get("unnumbered"), 0
        for index, row in enumerate(rows):
            row["_n"] = None
            if spec.get("numbered", True) and not (unnumbered and row.get(unnumbered) == "true"):
                row["_n"], number = number, number + 1
            if spec.get("nextid"):
                row[".nextid"] = rows[index + 1][".id"] if index + 1 < len(rows) else "*FFFFFFFF"
        return rows

    def table(self, name, reference=False):
        """The rows of a menu in the spelling of the reference API. reference: for a client of the reference's own
        interfaces, which has a property that is there or not, such as blackhole, without a value or not at all."""
        props = menus()[name]["props"]
        hidden = (".id", ".nextid") if menus()[name]["single"] else (".nextid",)
        flags = {key for key, prop in props.items() if reference and prop["k"] == "flag"}
        with self.state() as data:
            return [{k: "" if k in flags else v for k, v in row.items()
                     if not k.startswith("_") and k not in hidden and not (k in flags and v != "true")}
                    for row in self.rows(name, data)]

    # Selecting rows.

    def number(self, name, rows, whole):
        """Give the rows of a listing their numbers, and keep them for the commands that follow.

        A listing of the whole menu numbers it afresh. A listing of a part keeps the numbers its rows
        have and gives the next free ones to the rest. A count, and a listing that fails, number nothing.
        """
        before = self.printed.get(name)
        keys = [] if whole or before is None else list(before)
        for row in rows:
            if row["_n"] is None:
                continue
            if row["_key"] not in keys:
                keys.append(row["_key"])
            row["_n"] = keys.index(row["_key"])
        if keys != before:
            self.printed[name] = keys
            self.remember()

    def remember(self):
        if self.numbers is not None:
            try:
                self.numbers.write_text(json.dumps(self.printed), encoding="utf-8")
            except OSError:
                pass

    def forget(self, name):
        """No item of the menu has a number any more. A number that follows counts through the menu."""
        if self.printed.pop(name, None) is not None:
            self.remember()

    def select(self, name, rows, selector):
        spec, chosen = menus()[name], []
        if self.printed.get(name) is None and any(ref.isdecimal() for ref in selector.split(",")):
            # Without a listing so far, a number counts through the menu as a listing would.
            self.number(name, rows, True)
        listed, places, seen = self.printed.get(name), {}, set()

        def having(prop, value):
            """The rows with a value. A find may name thousands of them, so they are looked through once."""
            if prop not in places:
                places[prop] = {}
                for row in rows:
                    places[prop].setdefault(row.get(prop), []).append(row)
            return places[prop].get(value, [])
        # An empty selection, such as a find that matched nothing, changes nothing.
        for ref in filter(None, selector.split(",")):
            if ref.startswith("*"):
                found = having(".id", ref.upper())
            elif ref.isdecimal():
                # A number names the item that had it in the last listing, even when the menu changed since.
                key = listed[int(ref)] if int(ref) < len(listed) else None
                found = having("_key", key) if key is not None else []
            else:
                found = having(spec["name"], ref) if spec.get("name") else []
            if len(found) > 1:
                # A service and each connection to it have one name. The name stands for the one a user can set.
                found = [row for row in found if row.get("dynamic") != "true"] or found
            if len(found) != 1:
                raise EngineError(f"no such item ({ref})" if not found else f"ambiguous item ({ref})")
            if id(found[0]) not in seen:
                seen.add(id(found[0]))
                chosen.append(found[0])
        return chosen

    def test(self, spec, row, term, budget):
        props = spec["props"]
        match = re.fullmatch(r"([a-zA-Z0-9_.-]+?)(!=|>=|<=|!~|=|~|>|<)(.*)", term, re.S)
        if not match:
            inside = re.fullmatch(r"([a-zA-Z0-9_.-]+) in (.+)", term)
            if inside and inside[1] in props:
                try:
                    network = ipaddress.ip_network(inside[2], strict=False)
                    value = ipaddress.ip_network(row.get(inside[1], ""), strict=False)
                except ValueError:
                    return False
                return value.version == network.version and value.subnet_of(network)
            name = term.lstrip("!")
            if not re.fullmatch(r"[a-zA-Z0-9_.-]+", name):
                raise EngineError("syntax error in the where condition")
            return (row.get(name, "") not in ("", "false")) != term.startswith("!")
        name, operator, wanted = match.groups()
        # As on the reference, a property the menu does not have matches nothing and is no error.
        if name not in props and name != ".id":
            return False
        actual = row.get(name)
        if operator in ("~", "!~"):
            budget[0] -= len(actual or "") + len(wanted) + 1
            if budget[0] < 0:
                raise EngineError("the where condition costs too much")
            return safe_match(actual or "", wanted) != (operator == "!~")
        prop = props.get(name, {"k": "str"})
        try:
            wanted = parse(prop, wanted, name)
        except EngineError:
            pass
        if operator in ("=", "!="):
            return ((actual or "") == wanted) != (operator == "!=")
        if actual is None:
            return False
        try:
            if prop["k"] == "time":
                actual, wanted = nanoseconds(actual), nanoseconds(wanted)
            elif prop["k"] in ("ip", "prefix"):
                actual, wanted = address_key(actual), address_key(wanted)
            elif re.fullmatch(r"-?[0-9]+", actual) and re.fullmatch(r"-?[0-9]+", wanted):
                actual, wanted = int(actual), int(wanted)
        except ValueError:
            return False
        return {">": actual > wanted, "<": actual < wanted, ">=": actual >= wanted, "<=": actual <= wanted}[operator]

    @staticmethod
    def ordered(spec, rows, fields):
        """print order-by: up to three properties, a leading minus for the largest first. Rows without one go last."""
        props, names = spec["props"], [field.removeprefix("-") for field in fields]
        if not names or len(names) > 3 or len(set(names)) != len(names) or any(name not in props for name in names):
            raise EngineError("order-by takes up to three different properties of the menu")

        def rank(prop, value):
            if prop["k"] == "time":
                try:
                    return [("", nanoseconds(value))]
                except ValueError:
                    pass
            # Numbers inside a value count as numbers: 10.0.0.9 comes before 10.0.0.10.
            parts = re.split(r"([0-9]+)", value.lower())
            return [(text, int(digits or "0")) for text, digits in zip(parts[::2], parts[1::2] + [""])]

        # Sorting from the last property to the first keeps earlier ties in order.
        for field, name in reversed(list(zip(fields, names))):
            have = [row for row in rows if row.get(name, "") != ""]
            have.sort(key=lambda row: rank(props[name], row[name]), reverse=field.startswith("-"))
            rows = have + [row for row in rows if row.get(name, "") == ""]
        return rows

    def where(self, spec, rows, words):
        """Words next to each other must all hold. An or separates such groups."""
        if not words:
            raise EngineError("expected a where condition")
        if len(words) > 96:
            raise EngineError("too many where conditions")
        budget = [2_000_000]

        def expression(row, at, depth):
            groups, every, need = [], [], True
            while at < len(words):
                term = words[at]
                at += 1
                if term == ")":
                    if not depth or need:
                        raise EngineError("syntax error in the where condition")
                    return any(groups) or all(every), at
                if term in ("or", "||", "and", "&&"):
                    if need:
                        raise EngineError("syntax error in the where condition")
                    if term in ("or", "||"):
                        groups.append(all(every))
                        every = []
                    need = True
                    continue
                negate = term in ("!", "not")
                if negate:
                    if at >= len(words):
                        raise EngineError("syntax error in the where condition")
                    term = words[at]
                    at += 1
                if term == "(":
                    if depth > 24:
                        raise EngineError("the where condition nests too deep")
                    matched, at = expression(row, at, depth + 1)
                else:
                    if at + 1 < len(words) and words[at] in ("=", "!=", ">", "<", ">=", "<=", "~", "!~", "in"):
                        term += (" in " if words[at] == "in" else words[at]) + words[at + 1]
                        at += 2
                    matched = self.test(spec, row, term, budget)
                every.append(matched != negate)
                need = False
            if need or depth:
                raise EngineError("syntax error in the where condition")
            return any(groups) or all(every), at

        return [row for row in rows if expression(row, 0, 0)[0]]

    # What a script reads.

    def typed_row(self, spec, row):
        result = {}
        for key in sorted(k for k in row if not k.startswith("_")):
            if key in (".id", ".nextid"):
                if not spec["single"]:
                    result[key] = ItemId(row[key])
            else:
                result[key] = typed(spec["props"][key], row[key]) if key in spec["props"] else row[key]
        return result

    # Listings.

    @staticmethod
    def letters(spec, rows):
        return [group for group in spec.get("flags", [])
                if any(row.get(prop) == "true" for _, prop in group["f"] for row in rows)]

    @staticmethod
    def letter(group, row):
        return next((mark for mark, prop in group["f"] if row.get(prop) == "true"), "")

    def legend(self, groups, rows):
        used = [[f"{mark} - {prop.upper()}" for mark, prop in group["f"] if any(row.get(prop) == "true" for row in rows)]
                for group in groups]
        lines = ["Flags:"] if groups else []
        for at, (mark, last) in enumerate([(mark, mark is marks[-1]) for marks in used for mark in marks]):
            # A letter that has no room goes on the next line, and what would stand before it is left out.
            if at and len(lines[-1]) + 1 + len(mark) > screen() - 2:
                lines[-1] = lines[-1][:-1]
                lines.append(" " * 6)
            lines[-1] += f" {mark}" + (";" if last else ",")
        return [*lines[:-1], lines[-1][:-1]] if lines else []

    @staticmethod
    def labels(rows, ids):
        labels = [row[".id"] if ids else "" if row["_n"] is None else str(row["_n"]) for row in rows]
        width = max(map(len, labels), default=0)
        return [label.ljust(width) if ids else label.rjust(width) for label in labels], width

    @staticmethod
    def word(prop, key, value, quoted):
        if prop["k"] == "flag":
            return key
        text = shown(prop, value)
        if "\n" in text or "\r" in text or "\t" in text:
            # What a line cannot hold is written as \n. The words of a terse listing lose the backslash.
            mark = "\\" if quoted else ""
            text = text.replace("\n", mark + "n").replace("\r", mark + "r").replace("\t", "    ")
        if quoted and (text == "" or prop["k"] == "str" and not prop.get("raw")):
            text = f'"{text}"'
        return f"{key}={text}"

    @staticmethod
    def notes(row):
        """What stands above an item: what the router has to say about it, then its comment."""
        return (row[".about"].split("\n") if row.get(".about") else []) + ([row["comment"]] if "comment" in row else [])

    def words(self, spec, row, order, quoted):
        # "quiet" names a value that a listing leaves out, such as responder=yes, which its letter shows already.
        props, empty, quiet = spec["props"], spec.get("empty", ()), spec.get("quiet", {})
        # A row names in "_empty" what it lists although it has no value there. A menu does it with "empty".
        return [self.word(props[key], key, row[key], quoted) for key in order
                if key in row and key != ".about" and row[key] != quiet.get(key) and (row[key] != "" or props[key]["k"] in ("list", "flag") or key in empty or key in row.get("_empty", ()))]

    def brief(self, spec, rows, columns, ids):
        if not rows:
            return ""
        props, columns = spec["props"], [key for key in columns if key != ".about"]
        cells = [[lines_of(props[key], row[key], True) if key in row else [""] for key in columns] for row in rows]
        keep = [at for at in range(len(columns)) if any(any(lines[at]) for lines in cells)]
        # Plain numbers stand to the right. One value with a unit takes the whole column to the left. A time never counts.
        right = {columns[at] for at in keep if props[columns[at]]["k"] != "time" and all(re.fullmatch(r"-?[0-9 ]*", line) for lines in cells for line in lines[at])}
        groups = self.letters(spec, rows)
        labels, width = self.labels(rows, ids)
        lines = self.legend(groups, rows)

        def gutter(row):
            if not groups:
                return " " * spec.get("gap", 1) if width else ""
            return (" " if width else "") + "".join(self.letter(group, row) or " " for group in groups) + " " * (
                1 + (spec.get("pad", 0) if 0 not in keep else 0))

        widths, wrapped = self.fit(spec, [(at, columns[at], max(len(line) for lines in cells for line in lines[at])) for at in keep],
                                   width + len(gutter(rows[0])))
        if keep:
            names = [columns[at].upper() for at in widths] or ["-- (terminal too narrow)"]
            title = "Columns:"
            for at, name in enumerate(names):
                # The last name needs the room of a comma too.
                if len(title) + 2 + len(name) > screen() - 2 and title.strip():
                    lines.append(title)
                    title = " " * 8
                title += " " + name + ("," if at < len(names) - 1 else "")
            lines.append(title)
        keep = list(widths)
        for at in wrapped:
            for values in cells:
                # The last line goes on below. One before it ends at the edge.
                *before, last = values[at]
                values[at] = [part[:widths[at]] for part in before] + [
                    last[start:start + widths[at]] for start in range(0, len(last) or 1, widths[at])]

        def line(prefix, values):
            parts = [value.rjust(widths[at]) if columns[at] in right else value.ljust(widths[at])
                     for at, value in zip(keep, values)]
            return (prefix + "  ".join(parts)).rstrip()

        head = ("*".ljust(width) if ids else "#".rjust(width)) if width else ""
        lines.append(line(head + " " * len(gutter(rows[0])), [columns[at].upper()[:widths[at]] for at in keep]))
        for row, label, values in zip(rows, labels, cells):
            lines += [line for note in self.notes(row) for line in remark("", note)]
            prefix = label + gutter(row)
            for at in range(max([len(values[column]) for column in keep] or [1])):
                lines.append(line(prefix if at == 0 else " " * len(prefix),
                                  [values[column][at] if at < len(values[column]) else "" for column in keep]))
        return "\n".join(lines)

    @staticmethod
    def fit(spec, columns, used):
        """Fit a table to the screen: ({column: its width}, the columns that wrap). columns: [(column, name, width of its values)].
        The headings that are longest over their values, the last of them first, are cut to them until the table fits. Where that is not
        enough, the last column goes, and the cuts it needed go with it."""
        limit = screen() - 1 - used
        wrap = {at for at, name, _ in columns if name in spec.get("wrap", ())}
        for count in range(len(columns), 0, -1):
            chosen = columns[:count]
            over = {at: max(0, len(name) - width) for at, name, width in chosen}
            total = sum(WRAP_WIDTH if at in wrap else width for at, _, width in chosen) + 2 * (count - 1) + sum(over.values())
            cut = {at for at, name, _ in chosen if name in spec.get("cut", ())}
            for at in sorted(over, key=lambda at: (-over[at], -at)):
                if total <= limit:
                    break
                cut.add(at)
                total -= over[at]
            if total <= limit:
                widths = {at: width + (0 if at in cut else over[at]) for at, _, width in chosen}
                for at in wrap & widths.keys():
                    widths[at] = min(widths[at], limit - 2 * (count - 1) - sum(value for key, value in widths.items() if key != at))
                return widths, wrap & widths.keys()
        return {}, set()

    @staticmethod
    def groups(spec, rows, keys):
        """The items that share the values of some properties: [(the values, the items' numbers)], by value.
        A yes/no property is its name, with ! in front for no. A property an item lacks is !name, and comes last."""
        found = {}
        for row in rows:
            label, rank = [], []
            for key in keys:
                prop, value = spec["props"][key], row.get(key, "")
                if prop["k"] in ("bool", "flag"):
                    label.append(key if value == "true" else "!" + key)
                    rank.append((0, value == "true", ""))
                elif value == "":
                    label.append("!" + key)
                    rank.append((1, 0, ""))
                else:
                    label.append(shown(prop, value))
                    rank.append((0, int(value) if prop["k"] == "num" and value.isdecimal() else 0, value))
            found.setdefault((tuple(rank), ",".join(label)), []).append(row[".id"])
        return [(label, ids) for (_, label), ids in sorted(found.items())]

    @staticmethod
    def grouped(keys, groups, counting, total, numbers=False):
        """The table of print group-by: how many items each group has, or which. Numbers stand to the right."""
        cells = [(label, str(len(found)) if counting else ",".join(found)) for label, found in groups]
        if counting:
            cells.append(("Total", str(total)))
        left = max([len("VALUES")] + [len(label) for label, _ in cells])
        right = max([len("COUNT")] + [len(count) for _, count in cells])
        lines = ["Group by: " + ", ".join(key.upper() for key in keys), "VALUES".ljust(left) + "  COUNT"]
        lines += [(label.rjust(left) if numbers and label != "Total" else label.ljust(left)) + "  "
                  + (count.rjust(right) if counting else count) for label, count in cells]
        return "\n".join(lines)

    def detail(self, spec, rows, order, ids):
        if not rows:
            return ""
        groups = self.letters(spec, rows)
        labels, width = self.labels(rows, ids)
        blocks, edge = [], screen() - 1
        for row, label in zip(rows, labels):
            marks = "".join(self.letter(group, row).rjust(group["w"] if width else 1) for group in groups)
            gutter = label + ((" " if width else "") + marks + " " if groups else "  " if width else " ")
            indent = " " * len(gutter)
            out, line, fresh = [], gutter, True
            for note in self.notes(row):
                if len(out) > 1:
                    # The note after one that took several lines goes on in the last of them.
                    out[-1] += line + ";;; " + note
                    continue
                out += remark(line, note)
                line = indent
            words = self.words(spec, row, order, True)
            for key, word in zip([word.partition("=")[0] for word in words], shortened(words)):
                if key in spec.get("breaks", ()) and not fresh:
                    out.append(line)
                    line, fresh = indent, True
                if key in spec.get("block", ()) and len(text := re.split(r"\r\n|[\r\n]", row.get(key, ""))) > 1:
                    # A text of several lines stands below its name, three columns in.
                    if len(line) + len(key) + 1 + (not fresh) > edge:
                        out.append(line)
                        line, fresh = indent, True
                    out.append(line + ("" if fresh else " ") + key + "=")
                    out += [indent + "   " + part.replace("\t", "    ") for part in (text if text[-1] else text[:-1])]
                    line, fresh = indent, True
                    continue
                if len(line) + len(word) + (not fresh) <= edge:
                    line, fresh = line + ("" if fresh else " ") + word, False
                    continue
                if not fresh or not out and re.search(r"[^ ,-]{%d}" % (edge - len(line)), word):
                    out.append(line)
                    line = indent
                if len(line) + len(word) <= edge:
                    line, fresh = line + word, False
                    continue
                # A word longer than a line breaks after a comma, a space or a hyphen and continues three columns in.
                for piece in re.findall(r"[^ ,-]*[ ,-]|[^ ,-]+", word):
                    if len(line) + len(piece) > edge and line.strip() and len(piece) <= edge - len(indent) - 3:
                        out.append(line)
                        line = indent + "   "
                    while len(line) + len(piece) > edge:
                        # What has no such place breaks at the edge.
                        cut = edge - len(line)
                        out.append(line + piece[:cut])
                        line, piece = indent + "   ", piece[cut:]
                    line += piece
                fresh = False
            if line.strip():
                out.append(line)
            blocks.append("\n".join(text.rstrip() for text in out))
        # As the reference draws it: the line between two items holds one space.
        return "\n".join(self.legend(groups, rows) + ["\n \n".join(blocks)])

    def terse(self, spec, rows, order, ids):
        groups = self.letters(spec, rows)
        labels, width = self.labels(rows, ids)
        lines = []
        for row, label in zip(rows, labels):
            marks = "".join(self.letter(group, row) or " " for group in groups)
            gutter = label + ((" " if width else "") + marks + " " if groups else " ")
            notes = self.notes(row)
            words = (["comment=" + ",".join(notes)] if notes else []) + self.words(spec, row, order, False)
            lines.append((gutter + " ".join(words)).rstrip())
        return "\n".join(lines)

    def columns(self, spec, rows, order, counters=False):
        """print value-list: a line for each property and a column for each item. Counters stand to the right, without flags."""
        if not rows:
            return ""
        props, groups = spec["props"], [] if counters else self.letters(spec, rows)
        keys = [key for key in order if key != ".about" and any(key in row and (row[key] != "" or props[key]["k"] == "list")
                                            for row in rows)]
        lines = []
        for key in keys:
            cells = [lines_of(props[key], row[key]) if row.get(key, "") != "" else [""] for row in rows]
            # A date with a time takes two lines.
            cells = [cell[0].split(" ") if re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", cell[0]) else cell for cell in cells]
            lines += [(key + ":" if at == 0 else "", [cell[at] if at < len(cell) else "" for cell in cells])
                      for at in range(max(map(len, cells)))]
        notes = [[row.get(key, "") for row in rows] for key in ("comment", ".about") if any(row.get(key) for row in rows)]
        if counters:
            # A note takes several lines rather than widen its column.
            notes = [[note[at:at + 16] for note in line] for line in notes for at in range(0, max(map(len, line)), 16)]
        lines[:0] = [(";;;", line) for line in notes]
        if groups:
            lines.append(("flags:", ["".join(self.letter(group, row) for group in groups) for row in rows]))
        edge = 2 + max(len(label) for label, _ in lines if label != ";;;")
        widths = [max(len(cells[at]) for _, cells in lines) for at in range(len(rows))]
        return "\n".join(self.legend(groups, rows) + [
            " ".join([label.rjust(edge)] + [cell.rjust(width) if counters else cell.ljust(width) for cell, width in zip(cells, widths)]).rstrip()
            for label, cells in lines])

    def values(self, spec, row):
        """The listing of a settings menu: one property on each line, the names right aligned."""
        props = spec["props"]
        keys = [key for key in spec["order"] if key in row or key in spec.get("empty", ())]
        row = {**{key: "" for key in keys}, **row}
        width = max(map(len, keys), default=0) + 2
        lines = []
        for key in keys:
            parts = row[key].split(",") if props[key]["k"] == "list" else [shown(props[key], row[key])]
            lines.append(f"{key.rjust(width)}: {parts[0]}".rstrip())
            lines += [" " * (width + 2) + part for part in parts[1:]]
        for at, part in enumerate(row.get(".about", "").splitlines()):
            lines.insert(at, f"{';;;'.rjust(width + 1)} {part}")
        return "\n".join(lines)

    # Export.

    def export_words(self, spec, row, verbose):
        """The words of an item in an export. A value is quoted as the console needs it."""
        return [word if value is None else f"{key}={quote(value)}" for word, key, value in self.exported(spec, row, verbose)]

    @staticmethod
    def exported(spec, row, verbose):
        """What an export says about an item: (a word that stands alone, None, None) or (None, property, value as shown)."""
        props, rules = spec["props"], spec.get("export", {})
        settable = spec["set"] if spec["single"] else spec["add"]
        full = rules.get("verbose", ()) if verbose else ()
        clear = rules.get("unset", ()) if verbose or rules.get("unset-always") else ()
        words = []
        for key in sorted(settable):
            if key in rules.get("never", ()) or key in row.get("_derived", ()) and not (verbose and key in row.get("_verbose", ())):
                # "_derived" names what a row takes from another item, such as a connection from its instance.
                # "_verbose" names those of them that an export with all values has.
                continue
            prop = props[key]
            if key not in row:
                if key in row.get("_written", ()):
                    words.append((None, key, shown(prop, row["_written"][key])))
                elif key in clear:
                    words.append(("!" + key, None, None))
                continue
            value = row[key]
            # A yes/no property with no recorded default is off unless it says otherwise.
            usual = row.get("_usual", {}).get(key, prop.get("d", "false" if prop["k"] == "bool" else "" if spec.get("loose") else None))
            if value == "" and key in row.get("_empty", ()) and not (verbose and key in row.get("_verbose", ())):
                continue
            if not (key in rules.get("always", ()) and "_usual" not in row or full == "*" or key in full or value != usual
                    or key in rules.get("given", ()) and key in row.get("_explicit", ())):
                continue
            if key in rules.get("host", ()) and not verbose:
                # The mask an address has when none is typed is not written.
                value = value.removesuffix("/64" if ":" in value else "/32")
            words.append((key, None, None) if prop["k"] == "flag" else (None, key, shown(prop, value)))
        return words

    @staticmethod
    def head(spec, row):
        """How an export names an item that a new router has too. None for one that an add makes."""
        by = spec.get("heads")
        if "_head" in row:
            # The backend knows it, for a menu whose items are named in more than one way.
            return row["_head"]
        if not by or "add" in spec["verbs"] and "true" not in (row.get("default"), row.get("builtin")) and not (
                row.get("default-name") or by == "name" and row.get("name") in spec["factory"]):
            return None
        if by == "number":
            # An item that the user moved is not at this place on the router that imports it.
            moved = spec.get("ordered") and row.get("default") == "true" and str(row["_n"]) not in spec["factory"]
            return "[ find default=yes ]" if moved else str(row["_n"])
        if by == "id":
            return row[".id"]
        if by == "default":
            return "[ find default=yes ]"
        if by == "default-name" and by in row:
            return f"[ find {by}={quote(row[by])} ]"
        return row.get(by)

    def commands_for(self, name, data, verbose):
        """The commands that make a menu again: (set or add with what it names, its words, what the router says about the item)."""
        spec = menus()[name]
        commands, rows = [], self.rows(name, data)
        if not spec.get("ordered") and not spec.get("as-listed") and not spec.get("sorted"):
            rows.sort(key=lambda row: row["_order"])
        for row in rows:
            if row.get("dynamic") == "true" or row.get("builtin") == "true" and (not verbose or spec.get("loose") and "heads" not in spec):
                continue
            head = self.head(spec, row)
            if head and "_usual" not in row:
                factory = spec["factory"]
                title = next((title for title in (row.get(spec["heads"]), row.get("name"), str(row["_n"])) if title in factory),
                             next(iter(factory)) if len(factory) == 1 else None)
                row["_usual"] = factory.get(title, {})
            words, note = self.export_words(spec, row, verbose), " ".join(row.get(".about", "").split())
            if spec["single"]:
                if words:
                    commands.append(("set", words, note))
            elif head:
                if words:
                    commands.append(("set " + head, words, note))
            elif row.get("builtin") == "true":
                commands.append((f"set [ find name={row['name']} ]", words, note))
            elif "_usual" in row:
                if words:
                    commands.append((f"set {row['name']}", words, note))
            elif "add" in spec["verbs"]:
                commands.append(("add", words, note))
        return commands

    @staticmethod
    def export_lines(name, commands, terse):
        path = "/" + name.replace("/", " ")
        lines = [] if terse or not commands else [path]
        for head, words, note in commands:
            words = list(shortened(words))
            # What the router says about an item stands above it, as a remark.
            lines += [f"# {note}"] * bool(note) + ([" ".join([path, head, *words])] if terse else wrap(head, words))
        return lines

    @staticmethod
    def needed_first(parts):
        """The menus in the order an import can take. An item comes after the ones it names, and what names nothing keeps its place.
        parts: the commands of each menu, in the usual order."""
        makes, names = {}, {}
        for menu, commands in parts.items():
            for head, words, _ in commands:
                for word in words:
                    key, _, value = word.partition("=")
                    if key == "name":
                        # Every router has the built-in items already. A port may get another name.
                        if head == "add" or "default-name=" in head and not value.startswith("default"):
                            makes.setdefault(value.strip('"'), []).append(menu)
                    elif key != "comment":
                        names.setdefault(menu, set()).update(re.split("[,%]", value.strip('"')))
        order, open_ = {}, set()

        def place(menu):
            if menu in order or menu in open_:
                return
            open_.add(menu)
            needed = {other for value in names.get(menu, ()) for other in makes.get(value, ())}
            for other in parts:
                if other in needed:
                    place(other)
            order[menu] = parts[menu]

        for menu in parts:
            place(menu)
        return order

    def heading(self):
        """The lines an export starts with, and a listing that is kept in a file."""
        try:
            version = self.version or "OpenROS " + VERSION.read_text(encoding="utf-8").split()[0]
        except (OSError, IndexError):
            version = "OpenROS"
        lines = [f"# {datetime.datetime.now():%Y-%m-%d %H:%M:%S} by {version}"]
        return lines + ([f"# software id = {self.software}"] if self.software else []) + ["#"]

    def export_text(self, name, args):
        words = [word for word in args if word not in ("show-sensitive", "hide-sensitive")]
        if set(words) - {"verbose", "compact", "terse"}:
            raise EngineError("expected export [compact|verbose|terse] [file=name]")
        lines, parts = self.heading(), {}
        with self.state() as data:
            for menu in sorted((m for m in self.stores if (m not in _apart if not name else (m + "/").startswith(name + "/"))), key=lambda m: _exported[m]):
                if "export" not in menus()[menu]["verbs"] or menus()[menu].get("export", {}).get("none"):
                    # The rows of some menus, such as the files, are no configuration.
                    continue
                try:
                    parts[menu] = self.commands_for(menu, data, "verbose" in words)
                except (ValueError, OSError, RuntimeError) as exc:
                    if menu == name or not menus()[menu].get("loose"):
                        raise
                    # One part of the router that cannot answer does not take the rest of the file with it.
                    lines.append(f"# /{menu.replace('/', ' ')} was left out: {' '.join(str(exc).split())[:200]}")
        for menu, commands in self.needed_first(parts).items():
            lines += self.export_lines(menu, commands, "terse" in words)
        return "\n".join(lines)

    # Changes.

    @staticmethod
    def fixed(spec, row):
        """The router owns a built-in row and a dynamic one, unless the menu's dynamic rows are the user's."""
        return row.get("builtin") == "true" or row.get("dynamic") == "true" and not spec.get("own-dynamic")

    def checked(self, name, key, value):
        """Refuse a value the reference refuses: a word it does not know, an item that is not there, nothing where it needs
        something, and a number that is too large. Return the value, with the names in it that were cut short written out."""
        entry = refusals(name).get(key)
        if entry is None:
            return value
        _, empty, number, _, _, _, rule, words, *links = entry
        if not value and empty is None or value.isdecimal() and number is None:
            return value
        text = _refusals["texts"][number] if value.isdecimal() else ""
        told = "" if entry[0] is None else _refusals["texts"][entry[0]]
        if value and rule < 2 and "value of upload-" in told:
            halves(key, value, told, "" if number is None else _refusals["texts"][number])
            return value
        if text.endswith(("must be either yes or no", "mac address required")):
            raise EngineError(refused(name, key, value))
        if limits := re.search(r"out of range \((-?\d+)\.\.(\d+)\)", text):
            if int(limits[1]) <= int(value) <= int(limits[2]):
                return value
        elif value and (not rule or text and not re.search("must be either|mac address required|does not match any", text)):
            return value
        elif value or rule == 3 and links:
            if any(menu not in self.stores for menu in links):
                return value
            words = _refusals["words"][words]
            # A pair, as the queue of each direction, is written with a stroke.
            parts = re.split("([,/])" if rule == 3 else "(,)", value) if value not in words else []
            for at, part in enumerate(parts[::2]):
                bang, part = re.match(r"(\s*!?)(.*)", part, re.S).groups()
                # Some words have a value of their own behind them, such as IP:192.0.2.1.
                if part in words or part.partition(":")[0] in words or part[:1] == "*" or number is None and part.isdecimal() or value and not re.fullmatch(
                        ("", r"[A-Za-z][A-Za-z_-]*", r"[A-Za-z][\w-]*", r".+")[rule], part, re.S):
                    continue
                if any(self.known(menu, part) for menu in links):
                    continue
                names = [name for menu in links for name in self.names(menu)]
                begun = [word for word in (*words, *names) if word.startswith(part)]
                if len(begun) > 1:
                    raise EngineError((refused(name, key, "zz") or "").replace("input does not match any value of", "ambiguous value of")
                                      + ", more than one possible value matches input")
                if not begun:
                    raise EngineError(refused(name, key, value or "zz") or f"invalid value for argument {key}")
                parts[2 * at] = bang + begun[0]
            return "".join(parts) or value
        raise EngineError(refused(name, key, value) or f"invalid value for argument {key}")

    @staticmethod
    def lasting(key, value):
        """Refuse an interface of the listing that a setting cannot name, such as that of a PPP user without an entry."""
        from openros_ppp_names import why_not
        if why := why_not(key, value):
            raise unsupported(key, value, f". {why}")

    def values_from(self, name, verb, words, owned=(), checked=True):
        """Read key=value words. Return (selector, values, properties to clear). owned: what a backend checks itself.
        checked: whether these are new values. Undo brings back what the router had."""
        spec = menus()[name]
        props = spec["props"]
        settable = spec["set"] if verb == "set" or spec["single"] else spec["add"]
        selector, values, clear = None, {}, []
        for word in words:
            if word.startswith("!") and "=" not in word:
                if word[1:] not in settable:
                    raise EngineError(f"unknown parameter {word[1:]}")
                clear.append(word[1:])
                continue
            key, equals, value = word.partition("=")
            if key in ("numbers", ".id") and equals or not equals and not (
                    key in props and props[key]["k"] == "flag" and (verb == "add" or selector is not None)):
                if selector is not None or verb == "add" or spec["single"]:
                    raise EngineError(f"unexpected argument {word}")
                selector = value if equals else key
                continue
            if key not in settable:
                raise EngineError(f"unknown parameter {key}")
            if key in values or key in clear:
                raise EngineError(f"parameter {key} given twice")
            if checked:
                self.lasting(key, value)
                value = self.checked(name, key, value)
            try:
                values[key] = parse(props[key], value, key)
            except EngineError as exc:
                if not spec.get("loose") or key not in owned:
                    raise EngineError(refused(name, key, value) or str(exc)) from None
                # The kind of this property was read off a listing. Its backend knows what it takes.
                values[key] = value
        return selector, values, clear

    def keep(self, name, data, row, values, clear=(), rows=None):
        """Apply a change to one row, or add a row when there is none. Return the key of the row.
        rows: the menu as it is, where that is known."""
        spec, store = menus()[name], self.stores[name]
        props = spec["props"]
        settable = spec["set"] if spec["single"] else spec["add"]
        if row is not None and self.fixed(spec, row) and not getattr(store, "adopts", False):
            raise EngineError("failure: can not change dynamic interface" if name.partition("/")[0] == "interface" and
                              str(row.get("name", "")).startswith("<") else "cannot change a dynamic or built-in item")
        draft = data.get(name, {}).get("drafts", {}).get(row["_key"]) if row is not None else None
        # Of an item that waits for a value only what was given counts, not the usual values its listing shows.
        wanted = {key: row[key] for key in settable if key in row and key not in row.get("_derived", ())
                  and (draft is None or key in draft or key not in (store.owned or ()))} if row is not None else {}
        # Its listing leaves out a secret, and a value that another one hides.
        wanted.update({key: value for key, value in (draft or {}).items() if key in settable})
        # The reference remembers that a value was given, even when it is the default.
        marks = (set(row.get("_explicit", ())) if row is not None else set()) | set(values) & set(spec.get("explicit", ()))
        wanted.update(values)
        for key in clear:
            wanted.pop(key, None)
        if row is None:
            # A new item without a value that others get by themselves, such as a tunnel added with !keepalive.
            wanted.update(dict.fromkeys(set(clear) & set(getattr(store, "bare", ())), ""))
        wanted = store.prepare(wanted, row, values)
        # A backend that has no rules here never lists some values, such as a password.
        if missing := [key for key in spec.get("required", ()) if not wanted.get(key) and (row is None or not spec.get("loose") or key in clear)]:
            raise EngineError("missing value(s) of argument(s) " + " ".join(missing))
        if not spec["single"] and spec.get("any") and not any(wanted.get(key) for key in spec["any"]):
            raise EngineError("missing value(s) of argument(s) " + " or ".join(spec["any"]))
        title = spec.get("name")
        if title and title in props:
            rows = [] if spec["single"] else self.rows(name, data) if rows is None else rows
            others = [r for r in rows if row is None or r["_key"] != row["_key"]]
            if not wanted.get(title) and spec.get("auto"):
                taken, first = {r.get(title) for r in others}, 1
                # The number of the item itself, or the one before it.
                less = spec.get("auto-by-id") != "own"
                if spec.get("auto-by-id") and row is not None:
                    # An item that loses its name is named after its own number.
                    first = int(row[".id"].lstrip("*"), 16) - less
                elif spec.get("auto-by-id"):
                    # The reference names such an item after the item number it is about to get.
                    space = spec.get("ids", {}).get("space", name)
                    start = int(spec.get("ids", {}).get("first", "1"), 16)
                    first = max(data.get("next", {}).get(space, start), start) - less
                wanted[title] = next(f"{spec['auto']}{n}" for n in itertools.count(first)
                                     if f"{spec['auto']}{n}" not in taken)
            refusals(name)
            text = _refusals["taken"].get(name)
            if wanted.get(title) and (text or spec.get("auto") is not None or title in spec.get("required", ())):
                if any(r.get(title) == wanted[title] for r in others):
                    raise EngineError((text or "failure: already have such name").replace("{}", wanted[title]))
                if (text or "").startswith("failure: already have interface with name") and (row is None or row.get(title) != wanted[title]) and (
                        lists := self.stores.get("interface/list")):
                    if any(r["name"] == wanted[title] for r in lists.rows()):
                        raise EngineError(f"failure: already have interface list with name {wanted[title]}")
        mine, kept = {}, {}
        for key, value in wanted.items():
            if store.owned is None or key in store.owned:
                mine[key] = value
            elif key == "comment" or key in spec.get("stored", ()):
                kept[key] = value
            elif value == props[key].get("d", "") or row is not None and row.get(key) == value:
                continue
            else:
                raise unsupported(key, value, getattr(store, "refused", {}).get(key, " yet"))
        entry = data.setdefault(name, {})
        drafts = entry.get("drafts", {})
        if row is None or draft is not None:
            try:
                key = store.add(mine)
            except Incomplete:
                counters = data.setdefault("next", {})
                if row is None:
                    counters["drafts"] = counters.get("drafts", 0) + 1
                key = f"draft-{counters['drafts']}" if row is None else row["_key"]
                entry.setdefault("drafts", {})[key] = mine
            else:
                if row is not None:
                    del drafts[row["_key"]]
        else:
            # Everything the command named, also a value that is the usual one and so is not kept:
            # disabled=no has to reach the backend though no row holds it.
            key = store.set(row["_key"], mine, {name for name in set(values) | set(clear)
                                                if store.owned is None or name in store.owned})
        extra, ids = entry.setdefault("extra", {}), entry.setdefault("ids", {})
        if row is not None and key != row["_key"]:
            extra.pop(row["_key"], None)
            if row["_key"] in ids:
                ids[key] = ids.pop(row["_key"])
            if row["_key"] in self.printed.get(name, ()):
                self.printed[name][self.printed[name].index(row["_key"])] = key
                self.remember()
        stamped = {k: row[k] for k in spec.get("stored", ()) if row is not None and k in row and props[k].get("ro")}
        extra[key] = {**stamped, **{k: v for k, v in kept.items() if v != ""}}
        if marks - set(clear):
            extra[key]["_explicit"] = sorted(marks - set(clear))
        if not extra[key]:
            del extra[key]
        return key

    def renumber(self, name, new, old):
        """Give an item the number it had before it was removed. False when its backend numbers its items itself."""
        with self.state() as data:
            ids = data.get(name, {}).get("ids", {})
            key = next((key for key, number in ids.items() if f"*{number:X}" == new), None)
            if key is None or int(old[1:], 16) in ids.values():
                return False
            ids[key] = int(old[1:], 16)
            if getattr(self.stores[name], "ranked", False):
                # The first item that fits counts here, but no command moves one. So it goes back to its place by itself.
                later = [row["_key"] for row in self.rows(name, data) if row["_order"] > ids[key]]
                self.stores[name].move(key, next(iter(later), None))
            if hasattr(self.stores[name], "returned"):
                self.stores[name].returned(key, old)
            return True

    def change(self, name, verb, args):
        """Change a menu, and tell the history what is different. add returns the number of the new item."""
        import openros_journal as journal
        scope, given = journal.current() if self.permit is not None else None, list(args)
        # A change inside another one belongs to that one. Undo is no change of its own.
        kept = scope is not None and not scope.quiet and not scope.depth
        with self.state() as data:
            rows = self.rows(name, data)
            before = journal.look(self, name, verb, rows) if kept else None
            if kept:
                scope.depth += 1
            now, failed = None, True
            try:
                key = self.apply(name, verb, args, data, rows)
                failed = False
                if verb == "add":
                    now = self.rows(name, data)
                    return ItemId(next(row[".id"] for row in now if row["_key"] == key))
                return None
            except EngineError:
                raise
            except ValueError as fault:
                # What a backend says. The reference begins such a text with a word of its own.
                raise EngineError(str(fault) if SAID.match(str(fault)) else f"failure: {fault}") from fault
            finally:
                self.seen.pop(name, None)
                if kept:
                    scope.depth -= 1
                    # Also a change that failed half way has done something.
                    journal.add(self, scope, name, before, verb, given, now, failed)

    def apply(self, name, verb, args, data, rows):
        """Make a change. rows: the menu as it is. add returns the key of the new item."""
        import openros_journal as journal
        spec, store = menus()[name], self.stores[name]
        checked = not getattr(journal.current(), "quiet", False)
        if verb == "add":
            options = {}
            for word in list(args):
                if word.startswith(("copy-from=", "place-before=")):
                    options[word.partition("=")[0]] = word.partition("=")[2]
                    args.remove(word)
            _, values, clear = self.values_from(name, "add", args, store.owned or (), checked)
            if "copy-from" in options:
                source = self.select(name, rows, options["copy-from"])
                if len(source) != 1:
                    raise EngineError("copy-from takes one item")
                values = {**{k: source[0][k] for k in spec["add"] if k in source[0] and k not in source[0].get("_derived", ())}, **values}
            if "place-before" in options and not spec.get("ordered"):
                raise EngineError("unknown parameter place-before")
            with self.together(store, "add", rows):
                key = self.keep(name, data, None, values, clear, rows)
            # An item that lacks a value has no place yet: it cannot be moved, and nothing can stand before it.
            drafts = data.get(name, {}).get("drafts", {})
            if key in drafts:
                pass
            elif "place-before" in options:
                before = self.select(name, rows, options["place-before"])[0]["_key"]
                store.move(key, None if before in drafts else before)
            elif "copy-from" in options and spec.get("ordered"):
                # A copy of a rule takes the place right after the rule.
                after = [row["_key"] for row in rows]
                at = after.index(source[0]["_key"]) + 1
                after = [*after[:at], *(other for other in after[at:] if other not in drafts)]
                store.move(key, after[at] if at < len(after) else None)
            return key
        if verb == "move":
            if not spec.get("ordered"):
                raise EngineError("expected move <items> [destination]")
            counted(args, "numbers", most=2)
            chosen = self.select(name, rows, args[0].removeprefix("numbers="))
            target = self.select(name, rows, args[1].removeprefix("destination="))[0] if len(args) == 2 else None
            if target in chosen:
                raise EngineError("an item cannot move before itself")
            if data[name].get("drafts", {}).keys() & {row["_key"] for row in (*chosen, target or {"_key": None})}:
                raise EngineError("an item that lacks a value has no place yet")
            for row in chosen:
                store.move(row["_key"], target["_key"] if target else None)
            return None
        if verb == "reset":
            # An item becomes what add would make of the values the command gives: every other property
            # goes back to the value a new item has. A menu may name properties its items keep.
            try:
                selector, values, clear = self.values_from(name, "set", args, store.owned or (), checked)
            except EngineError as exc:
                raise EngineError("expected end of command" if "unexpected argument" in str(exc) else str(exc))
            if clear:
                raise EngineError("expected end of command")
            if spec["single"]:
                chosen = rows
            elif selector is None:
                raise EngineError("missing value(s) of argument(s) numbers")
            else:
                chosen = self.select(name, rows, selector)
            rules = spec.get("reset", {})
            settable = spec["set"] if spec["single"] else spec["add"]
            for row in chosen:
                for key in rules.get("same", ()):
                    # The reference does not take another name for an interface in a reset.
                    if key in values and values[key] != row.get(key):
                        raise EngineError(f"a reset cannot change the {key} of an item")
                fresh = {**{key: row[key] for key in rules.get("keep", ()) if key in row}, **values}
                if spec["single"]:
                    fresh = {**{key: spec["props"][key].get("d", "") for key in settable}, **fresh}
                self.keep(name, data, row, fresh, [key for key in settable if key not in fresh])
            return None
        if verb == "edit":
            raise EngineError("edit needs a terminal: open the property in the console's editor")
        if verb == "comment":
            if spec["single"]:
                raise EngineError("expected comment <items> <text>")
            counted(args, "numbers", "comment")
            verb, args = "set", [args[0], "comment=" + args[1].removeprefix("comment=")]
        if verb == "unset":
            counted(args, "numbers", "value-name", most=None)
            verb, args = "set", [args[0]] + ["!" + word.removeprefix("value-name=") for word in args[1:]]
        if verb in ("enable", "disable"):
            if "disabled" not in spec["props"]:
                raise EngineError(f"expected {verb} <items>")
            counted(args, "numbers")
            verb, args = "set", [args[0], "disabled=" + ("yes" if verb == "disable" else "no")]
        if verb == "remove":
            if spec["single"]:
                raise EngineError("expected remove <items>")
            counted(args, "numbers")
            chosen = self.select(name, rows, args[0].removeprefix("numbers="))
            with self.together(store, "remove", rows):
                for row in chosen:
                    if self.fixed(spec, row) and not getattr(store, "adopts", False):
                        raise EngineError("cannot remove a dynamic or built-in item")
                    if row["_key"] not in data[name].get("drafts", {}):
                        store.drop(row)
                    for part in ("extra", "ids", "drafts"):
                        data.get(name, {}).get(part, {}).pop(row["_key"], None)
            return None
        selector, values, clear = self.values_from(name, "set", args, store.owned or (), checked)
        if spec["single"]:
            chosen = rows
        elif selector is None:
            raise EngineError("missing value(s) of argument(s) numbers")
        else:
            chosen = self.select(name, rows, selector)
        with self.together(store, "set", rows):
            for row in chosen:
                fresh = self.differing(spec, data.get(name, {}).get("drafts", {}), row, values)
                if fresh or clear:
                    self.keep(name, data, row, fresh, clear, rows)
                    # The next item may not take the name that this one has now.
                    rows = None
        return None

    @staticmethod
    def together(store, verb, rows):
        """Around the changes of one command. A store that can takes them to its backend at once."""
        return store.together(verb, rows) if hasattr(store, "together") else nullcontext()

    def several(self, lines):
        """Make new items of one menu, each from a command line, and tell how many were made. The one after them has to be
        made by itself: something is wrong with it, or it goes by a way of its own."""
        try:
            return self._several(lines)
        except (ValueError, OSError, subprocess.SubprocessError):
            # The backend refused them as a whole. One by one shows which of them is wrong.
            return 0

    def _several(self, lines):
        name, _, _ = split(lines[0])
        if name not in self.stores or getattr(HELD, "engine", None) is self or not hasattr(self.stores[name], "together"):
            return 0
        spec, store = menus()[name], self.stores[name]
        import openros_journal as journal
        from openros_safemode import consistent
        with consistent() if self.permit is not None else nullcontext(), WRITE_LOCK:
            if self.permit is not None and self.permit() or journal.current() is not None:
                # Safe Mode looks at each change.
                return 0
            with journal.changing() as scope, self.state() as data:
                rows, count = self.rows(name, data), 0
                before = journal.look(self, name, "add", rows) if self.permit is not None else None
                names = set()
                scope.depth += 1
                try:
                    with store.together("add", rows):
                        for words in lines:
                            try:
                                args = self.spelled(spec, "add", split(words)[2])
                                if any(word.startswith(("copy-from=", "place-before=")) for word in args):
                                    break
                                self.apply(name, "add", list(args), data, rows)
                            except ValueError:
                                break
                            names |= {word for word in args if "=" in word}
                            count += 1
                finally:
                    scope.depth -= 1
                self.seen.pop(name, None)
                if count and before is not None:
                    journal.add(self, scope, name, before, "add", names, self.rows(name, data))
                return count

    @staticmethod
    def differing(spec, drafts, row, values):
        """What a set changes. As on the reference, a value an item has already is no change, also where the router owns the item.
        A value the item takes from elsewhere, one it lacks a companion of, and one that means more when it is given anew
        still has to be given."""
        if row["_key"] in drafts:
            return values
        apart, given = (*row.get("_derived", ()), *row.get("_anew", ())), row.get("_explicit", ())
        return {key: value for key, value in values.items()
                if row.get(key) != value or key in apart or key in spec.get("explicit", ()) and key not in given}

    def read(self, name, verb, args):
        spec = menus()[name]
        props = spec["props"]
        with self.state() as data:
            rows = self.rows(name, data)
        if "about" in props:
            # What the router says of an item is .about to the API, and about in a line of the console.
            rows = [{**row, "about": row[".about"]} if row.get(".about") and not row.get("about") else row for row in rows]
        if verb == "get":
            args = [word for word in args if word != "as-value"]
            if not spec["single"]:
                if not args:
                    raise EngineError("missing value(s) of argument(s) number")
                rows = self.select(name, rows, args.pop(0).removeprefix("numbers=").removeprefix(".id="))
            if len(rows) != 1 or len(args) > 1:
                raise EngineError("get takes one item and at most one property")
            # An older name of a property that only a get answers to, such as address of a service.
            rows = [{**rows[0], **{old: rows[0].get(new, "") for old, new in spec.get("older", {}).items()}}]
            if not args:
                return self.typed_row(spec, {key: value for key, value in rows[0].items() if key != ".about" or "about" not in props})
            key = args[0].removeprefix("value-name=")
            if key not in props:
                raise EngineError(f"unknown property {key}")
            if key in rows[0].get("_hidden", ()):
                raise EngineError(rows[0]["_hidden"][key])
            if key not in rows[0] and props[key]["k"] == "bool":
                return False
            return typed(props[key], rows[0].get(key))
        if verb == "find":
            if spec["single"]:
                raise EngineError("a settings menu has no items to find")
            if args[:1] == ["where"]:
                args = args[1:]
            elif args and args[0].startswith("!"):
                raise EngineError("syntax error, a negated condition needs where")
            else:
                # Without the word where, a first name the menu does not have is a parameter that does not exist.
                key = args and re.match(r"([a-zA-Z0-9_.-]+)(?=!=|>=|<=|!~|[=~><])", args[0])
                if key and key[1] not in props and key[1] not in (".id", ".nextid"):
                    raise EngineError(f"bad parameter {key[1]}")
            return [ItemId(row[".id"]) for row in (self.where(spec, rows, args) if args else rows)]
        everything = rows
        options, columns, at, order_by, group = set(), None, 0, None, None
        long, views, takes = spec.get("long", ()), spec.get("views", {}), spec["args"].get("print", PRINT_WORDS)
        while at < len(args) and args[at] != "where":
            word = args[at]
            at += 1
            if word in takes and (word in PRINT_WORDS or word in views or word.startswith("with-")):
                options.add(word)
            elif word.startswith(("proplist=", ".proplist=")):
                columns = [key for key in word.partition("=")[2].split(",") if key]
                unknown = [key for key in columns if key not in props]
                if unknown:
                    raise EngineError(f"unknown property {unknown[0]}")
            elif word.startswith("from=") and not spec["single"]:
                rows = self.select(name, rows, word[5:])
            elif word.startswith("order-by=") and not spec["single"] and order_by is None:
                order_by = [field for field in word[9:].split(",") if field]
            elif word.startswith("group-by=") and group is None:
                group = word[9:]
            else:
                raise EngineError(f"bad parameter {word.partition('=')[0]}")
        if at < len(args):
            if spec["single"]:
                raise EngineError("bad parameter where")
            rows = self.where(spec, rows, args[at + 1:])
        # The rows keep their numbers. Only the order of the listing changes.
        shown = rows if order_by is None else self.ordered(spec, rows, order_by)
        if group is not None:
            counting = "count-only" in options
            if spec["single"] or counting == ("show-ids" in options):
                raise EngineError("group-by is to be used with count-only or show-ids")
            keys = [key for key in group.split(",") if key]
            if not keys or any(key not in props for key in keys):
                raise EngineError("input does not match any value of group-by")
            if counting and rows is everything:
                # Counted groups of the whole menu show no item, and no item has a number after them.
                # Groups of ids leave the numbers alone, as a listing of a part does.
                self.forget(name)
            rows = shown
            groups = self.groups(spec, rows, keys)
            if "as-value" in options:
                return {"false" if label.startswith("!") else label: [ItemId(i) for i in found]
                        for label, found in groups}
            listing = self.grouped(keys, groups, counting, len(rows),
                                   len(keys) == 1 and props[keys[0]]["k"] == "num")
            if not counting:
                return Rendered(listing)
            # The groups are shown, and the command answers with the number of items.
            count = Counted(len(rows))
            count.listing = listing
            return count
        if "count-only" in options:
            # A count shows no item and leaves the numbers of the last listing as they are.
            return Counted(len(rows))
        if spec["single"]:
            if "as-value" not in options and (columns is not None or options - {"without-paging"}):
                raise EngineError("a settings menu lists in one way only")
        elif "as-value" not in options:
            # Only a listing that is shown numbers its items. One that fails changes no number.
            self.number(name, rows, rows is everything)
        elif rows is everything:
            # The whole menu as values shows no item either.
            self.forget(name)
        rows = shown
        # A table wins over a view of the menu, such as stats, and that over the other ways to list.
        named = next((word for word in ("brief", *views, "value-list", "terse", "detail") if word in options), None)
        view = views.get(named, {})
        style = view.get("style", "brief" if "columns" in view else "detail") if view else named or spec.get("style", "detail")
        asked = columns is not None
        flags = [prop for group in spec.get("flags", ()) for _, prop in group["f"]]
        inside = view.get("columns") or view.get("order") or ()
        if asked:
            # Those that were asked for, in that order. A property of a view, such as a counter, is listed by that view only.
            chosen = [key for key in columns if key in spec["order"] or key in flags or key in inside]
        elif view:
            columns = chosen = list(inside)
        else:
            chosen = [key for key in spec["order"] if style == "detail" or key not in long]
        if "as-value" in options:
            keys = None
            if asked:
                keys = {".id", "comment", *columns}
            elif view or style == "brief" and spec.get("columns"):
                # The values are those of the listing: its columns and its flags.
                keys = {".id", "comment", *(columns or spec["columns"]), *flags}
            # The counters are not in it: they are a listing of their own.
            counters = {key for form in spec.get("views", {}).values() for key in form.get("columns") or form.get("order", ())} - {*spec["order"], *flags}
            return [{k: v for k, v in self.typed_row(spec, row).items() if (keys is not None or k not in counters)
                     and k != ".nextid" and (k != ".about" or "about" not in props) and (k in keys if keys is not None else style == "detail" or k not in long)} for row in rows]
        ids = "show-ids" in options
        if spec["single"]:
            return Rendered(self.values(spec, rows[0]) if rows else "")
        # A listing shows it above the item and never as a property.
        unasked = {".about"} if asked and not {".about", "about"} & set(columns) else set()
        rows = [{key: value for key, value in row.items() if key not in unasked and (key != "about" or ".about" not in row)} for row in rows]
        if "line" in spec and not options & {"detail", "value-list"}:
            # A log has one line of plain values an item.
            keys = [key for key in spec["order"] if (key in spec["line"] or "with-" + key in options)
                    and (columns is None or key in columns)]
            return Rendered("\n".join((" " + " ".join(row[key] for key in keys if key in row)).rstrip() for row in rows))
        if style == "value-list":
            return Rendered(self.columns(spec, rows, chosen, bool(view)))
        if style == "terse":
            return Rendered(self.terse(spec, rows, chosen, ids))
        if style == "detail":
            return Rendered(self.detail(spec, rows, chosen, ids))
        return Rendered(self.brief(spec, rows, chosen if columns is not None else spec.get("columns") or chosen, ids))

    @staticmethod
    def spelled(spec, verb, args):
        """Write out the names among a command's words that were cut short. A word that is a value stays."""
        if verb == "find":
            # The words of find are a condition, and the reference takes the names in one as they are written.
            return args
        names = [name for name in spec["args"].get(verb, ()) if name not in PRINT_UNUSED]
        props = sorted(spec["props"])
        out, group = [], None
        for at, word in enumerate(args):
            if word == "where" and verb in ("print", "find", "export"):
                # What follows is a condition, and the reference takes its names as they are written.
                return out + list(args[at:])
            key, equals, value = word.partition("=")
            bang = "!" if key.startswith("!") else ""
            if group and key[len(bang):].startswith(".") and key not in (".id", ".proplist"):
                # Short for a property of the group the one before belongs to, as an export writes it.
                key = bang + group + key[len(bang):]
            group = family(key[len(bang):])
            if equals or bang:
                # What only OpenROS has goes by its full name. That may be how another name begins.
                own = spec["props"].get(key[len(bang):], {}).get("own")
                name = key[len(bang):] if own else named(key[len(bang):], names)
                if name is None and key not in (".id", ".proplist"):
                    raise EngineError(f"bad parameter {key[len(bang):]}")
                out.append(bang + (name or key) + equals + value)
            elif verb in ("print", "export"):
                name = named(word, names)
                if name is None:
                    raise EngineError(f"bad parameter {word}")
                out.append(name)
            elif verb in ("get", "unset", "reset", "edit") and at >= 1:
                # After the item comes the name of a property.
                out.append(",".join(named(part, props) or part for part in word.split(",")))
            else:
                out.append(word)
        return out

    def commands(self, name):
        from openros_engine_sections import actions
        return {**actions(name), **(getattr(self.stores[name], "commands", {}) if name in menus() else {})}

    def run(self, name, verb, args):
        """A command of one menu, such as clear. The function of its store takes the values and the rows of the items."""
        function, unnamed, *known = self.commands(name).get(verb) or (None, ())
        if function is None:
            raise EngineError(f"no such command ({verb})")
        known = known[0] if known else menus()[name]["args"][verb]
        values, chosen = {}, None
        for word in args:
            key, equals, value = word.partition("=")
            key = named(key, known) or ("numbers" if key == ".id" else None) if equals else None
            if key is None and word in FLAGS and word in known and word not in unnamed:
                key, value = word, "yes"
            if key is None:
                key, value = next((key for key in unnamed if key not in values), None), word
            if key is None or key in values:
                raise EngineError(f"bad parameter {word.partition('=')[0]}")
            values[key] = value
        for key in {"numbers", "number"} & values.keys():
            with self.state() as data:
                chosen = self.select(name, self.rows(name, data), values.pop(key))
                if not chosen:
                    # An empty [find] names no item. That is no error, and nothing to do.
                    return None
        if self.permit is None or verb in PASSING or name == "safe-mode":
            return function(values, chosen)
        from openros_journal import watching
        from openros_safemode import consistent, guard
        with consistent(), watching(self, name, verb), guard([*name.split("/"), verb, *args]):
            return function(values, chosen)

    def command(self, words):
        """Run one command line that split() accepted."""
        target = split(words)
        if not target:
            navigate(words)
            raise EngineError("no such command")
        name, verb, args = target
        if verb not in VERBS:
            return self.run(name, verb, args)
        if name in above():
            return self.export_text(name, args)
        if verb not in menus()[name]["verbs"] or name not in self.stores:
            raise EngineError(f"no such command ({verb})")
        # A store that is made now adds the settings that only OpenROS has to the names the menu knows.
        self.stores[name]
        args = self.spelled(menus()[name], verb, args)
        if verb == "export":
            return self.export_text(name, args)
        if verb in READS:
            return self.read(name, verb, args)
        if self.permit is None:
            return self.change(name, verb, args)
        import openros_journal as journal
        from openros_safemode import consistent
        with consistent(), WRITE_LOCK:
            covers = False
            if self.permit():
                # Safe Mode lets a change pass that the history can take back.
                if not journal.room():
                    raise EngineError("Safe Mode holds as many changes as it can take back. Release it first")
                chosen = None if menus()[name]["single"] else next(
                    (word.removeprefix("numbers=") for word in args if "=" not in word and word[:1] != "!" or word.startswith("numbers=")), "")
                covers = journal.able(self, name, verb, chosen, args)
            with journal.changing(covers):
                return self.change(name, verb, args)


_live = None


def numbers(token=None):
    """Where a console session keeps the item numbers of its last listings. None outside a console."""
    token = os.environ.get(SESSION, "") if token is None else token
    if not re.fullmatch(r"[0-9a-f]{64}", token):
        return None
    try:
        NUMBERS.mkdir(mode=0o700, exist_ok=True)
    except OSError:
        return None
    # The token itself owns a Safe Mode session. The file name must not reveal it.
    return NUMBERS / (hashlib.sha256(b"numbers " + token.encode()).hexdigest()[:32] + ".json")


def forget(token):
    """Remove the item numbers of a console session that ended."""
    path = numbers(token)
    if path is not None:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def live():
    """The engine on this router's own backends."""
    global _live
    if _live is None:
        import openros_engine_menus
        _live = Engine(openros_engine_menus.stores(), numbers=numbers(), permit=owner_only)
    return _live


def owner_only():
    """Whether Safe Mode is on. It covers the changes of every session, not only of the one that has it.

    The backends check what they apply themselves. A comment or another value that the engine keeps
    reaches no backend. Its file is part of what a rollback puts back.
    """
    import openros_safemode as safe
    try:
        held = safe.status()
    except (OSError, ValueError) as exc:
        raise EngineError(str(exc)) from None
    if held["reboot_required"]:
        raise EngineError("Safe Mode rollback incomplete, reboot required")
    return held["active"]
