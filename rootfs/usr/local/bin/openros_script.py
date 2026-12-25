# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bounded RouterOS-style scripting. All device access goes through command(words).

openros_script_parse reads the text, and this module runs what it found. The caller
supplies an authorized command adapter with its own timeout. No substituted value is
read as commands, except by the explicit :parse builtin, which uses the same parser,
permissions and budget as its caller.
"""
from __future__ import annotations

import base64
from contextlib import nullcontext
import csv
import hashlib
import hmac
from dataclasses import dataclass
from functools import lru_cache
from io import StringIO
import ipaddress
import json
import math
import re
import secrets
import string
from subprocess import SubprocessError
import sys
import time
from urllib.parse import quote_from_bytes, unquote_to_bytes


class ScriptError(ValueError):
    """A fault. message is what the console shows. Everywhere else the text also names the command and its line."""
    def __init__(self, message, line=None, where=None, argument=None):
        self.message, self.line = str(message), line
        # The command that failed. An empty one means that the text already says where the mistake is.
        self.where, self.argument = where, argument
        named = where and (f"{where} ({argument})" if argument else where)
        super().__init__(f"{self.message} ({named}; line {line})" if named else self.message)


class LimitError(ScriptError):
    """Resource limits cannot be intercepted by a script error handler."""


class Ended(LimitError):
    """The script ended itself with /quit or /exit, or somebody did so with Ctrl-C."""


class Return(Exception):
    pass


class Break(Exception):
    pass


class Continue(Exception):
    pass


class Function:
    """A piece of a program that is a value. A block after do= is an array for the console, and a parsed text is code."""
    __slots__ = ("source", "program", "whole", "seen", "place")

    def __init__(self, source, program=None, whole=False, seen=(), place=(1, 1)):
        # whole: made by :parse. seen: the global variables that were declared where the block stands, which is at place.
        self.source, self.program, self.whole, self.seen, self.place = source, program, whole, tuple(seen), tuple(place)

    def __eq__(self, other):
        return isinstance(other, Function) and (self.source, self.whole) == (other.source, other.whole)

    __hash__ = None


class Later:
    """An expression after > in brackets. It is worked out each time it is called."""
    __slots__ = ("node",)

    def __init__(self, node):
        self.node = node


class Address(str):
    pass


class Duration(str):
    pass


class ItemId(str):
    pass


class Octets(str):
    """Lossless raw conversion result for payloads that are not UTF-8 text."""


class Rendered(str):
    """A listing the command engine already laid out. A statement prints it as it is."""


class Counted(int):
    """The answer of print count-only. A console prints it even where a command takes its value."""


def raw_bytes(value):
    """Octets stores one byte per character. Ordinary strings use UTF-8."""
    if isinstance(value, Octets):
        return value.encode("latin-1")
    return text(value).encode("utf-8")


def raw_text(data):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return Octets(data.decode("latin-1"))


def join_strings(parts):
    if any(isinstance(s, Octets) for s in parts):
        return raw_text(b"".join(raw_bytes(s) for s in parts))
    return "".join(parts)


NOTHING = object()
GLOBAL_REF = object()
# The most a value may hold, and what the numbers of the language can be.
MAX_VALUE = 8 << 20
MAX_RANGE = 500000
# What the variables of a script hold together at most, and how much new data it makes before that is looked at again.
MAX_HELD, LOOK = 64 << 20, 16 << 20
MOST, LEAST = (1 << 63) - 1, -(1 << 63)
SAMPLE_VERBS = {"monitor", "monitor-traffic", "monitor-slaves", "cable-test"}
CLOCK = re.compile(r"(?:(\d{1,5})w)?(?:(\d{1,5})d)?(\d{1,4}):([0-5]\d)(?::([0-5]\d(?:\.\d{1,9})?))?")
UNITS = {"w": 604800 * 10**9, "d": 86400 * 10**9, "h": 3600 * 10**9, "m": 60 * 10**9, "s": 10**9, "ms": 10**6, "us": 1000,
         "ns": 1}
PART = re.compile(r"(\d*)(?:\.(\d+))?(ms|us|ns|[wdhms])?")
MAC = re.compile(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}")
MONTHS = "jan feb mar apr may jun jul aug sep oct nov dec".split()
NUMBER = re.compile(r"[+-]?\d+|-?0x[0-9a-fA-F]+")
IPV4 = re.compile(r"(\d{1,3}(?:\.\d{1,3}){1,3})(?:/(\d{1,2}))?")
IPV6 = re.compile(r"[0-9a-fA-F:.]*:[0-9a-fA-F:.]*:[0-9a-fA-F:.]*(?:/\d{1,3})?")
DATE = re.compile(r"([a-zA-Z]{3})/(\d{1,2})/(\d{4})|(\d{4})-(\d{1,2})-(\d{1,2})")


def clamp(number):
    return max(LEAST, min(MOST, number))


def wrap(number):
    """Numbers have 64 bits, and what does not fit is cut off."""
    return (number - LEAST & (1 << 64) - 1) + LEAST


def integer(s):
    """The number a text is, or None."""
    if len(s) > 64 or not NUMBER.fullmatch(s):
        return None
    return clamp(int(s, 16 if "x" in s else 10))


def spell_address(address):
    mapped = address.version == 6 and address.ipv4_mapped
    return f"::ffff:{mapped}" if mapped else str(address)


def network(s):
    """The address or prefix a text is, or None. The parts an IPv4 address leaves out are zeros before the last one."""
    found = IPV4.fullmatch(s)
    if found:
        parts = found[1].split(".")
        if any(len(part) > 1 and part[0] == "0" or int(part) > 255 for part in parts) or int(found[2] or 0) > 32:
            return None
        parts[-1:-1] = ["0"] * (4 - len(parts))
        return Address(".".join(parts) + (f"/{int(found[2])}" if found[2] else ""))
    if len(s) > 64 or not IPV6.fullmatch(s):
        return None
    try:
        if "/" in s:
            found = ipaddress.IPv6Network(s, strict=False)
            return Address(f"{spell_address(found.network_address)}/{found.prefixlen}")
        return Address(spell_address(ipaddress.IPv6Address(s)))
    except ValueError:
        return None


def interval(s):
    """The time a text is, in nanoseconds, or None. 1h30 and 1:30 both are ninety minutes, and 1.5 is a second and a half."""
    if MAC.fullmatch(s):
        return None
    if s.startswith("-"):
        rest = interval(s[1:])
        return None if rest is None else -rest
    if not s or len(s) > 64 or not (s[0].isdigit() or s[0] == "."):
        return None
    total, at, clock = 0, 0, ["h", "m", "s"]
    while at < len(s):
        found = PART.match(s, at)
        digits, fraction, unit = found.groups()
        if found.end() == at:
            return None
        at = found.end()
        if s[at:at + 1] == ":" and not unit and clock:
            unit = clock.pop(0)
            at += 1
            if clock == [] or at == len(s):
                # Whatever follows the seconds is not looked at.
                at = len(s)
        elif not unit:
            if at < len(s):
                return None
            unit = clock[0] if clock and len(clock) < 3 else "s"
        size = UNITS[unit]
        total += int(digits or 0) * size + int((fraction or "0")[:12].ljust(12, "0")) * size // 10**12
    return total


def date(s):
    """Nanoseconds from 1970 to the day a text names, or None."""
    found = DATE.fullmatch(s)
    if not found:
        return None
    if found[1]:
        if found[1].lower() not in MONTHS:
            return None
        month, day, year = MONTHS.index(found[1].lower()) + 1, int(found[2]), int(found[3])
    else:
        year, month, day = int(found[4]), int(found[5]), int(found[6])
    if not 1 <= day <= 31 or not month or year < 1:
        return None
    year, month = year + (month - 1) // 12, (month - 1) % 12 + 1
    # The days since 1970, by the rule for years that start in March.
    y, m = (year - 1, month + 9) if month < 3 else (year, month - 3)
    days = 365 * y + y // 4 - y // 100 + y // 400 + (153 * m + 2) // 5 + day - 1 - 719468
    return days * 86400 * 10**9


def argument(s):
    """The value a text is that an interface gives for an argument: that of a word, or with commas an array."""
    if s.startswith("{"):
        return s
    if "," not in s:
        found = typed_word(s.strip(" "), True)
        return s if type(found) is str else found
    plain, keyed, parts = [], {}, re.findall(r'((?:[^,"]|"[^"]*"|")+)', s)
    if len(parts) == 1 and s[0] == '"':
        return s
    for part in parts:
        part = part.lstrip(" ")
        key, sign, rest = part.partition("=")
        if sign and key and '"' not in key:
            keyed[key] = typed_word(rest, True)
        elif part:
            plain.append(part[1:-1] if len(part) > 1 and part[0] == part[-1] == '"' else typed_word(part, True))
    return {**dict(enumerate(plain)), **keyed} if keyed else plain or s


def typed_word(s, bare, seconds=False):
    """The value a word is written for. Outside of brackets (bare) a word that is none is a string, and None inside.
    seconds: a time is wanted."""
    if not seconds and s in ("true", "yes"):
        return True
    if not seconds and s in ("false", "no"):
        return False
    c = s[:1]
    if not (c.isdigit() or c in ".:-+*" or bare and "," in s or ":" in s or bare and DATE.fullmatch(s)):
        return s if bare else None
    if seconds:
        ns = interval(s)
        return s if ns is None or not LEAST <= ns <= MOST else duration(ns)
    number = integer(s)
    if number is not None:
        return number
    found = network(s)
    if found is not None:
        return found
    if bare and "," in s:
        parts = [part for part in s.split(",") if part]
        return [typed_word(part, True) for part in parts] if len(parts) > 1 else s
    ns = interval(s)
    if ns is None and bare:
        ns = date(s)
    if ns is not None and LEAST <= ns <= MOST:
        return duration(ns)
    if bare and re.fullmatch(r"\*[0-9a-fA-F]{0,16}", s):
        return ItemId("*" + (s[1:].lstrip("0").upper() or "0"))
    return s if bare else None


def items(value):
    """The keys and values of an array: first what has no key, in its order, and then the rest by its key."""
    if isinstance(value, dict):
        return [(key, value[key]) for key in sorted(value, key=lambda key: (isinstance(key, str), key))]
    if isinstance(value, list):
        return list(enumerate(value))
    raise ScriptError("expected an array")


def bounded(value, depth=0, remaining=None):
    """Bound both nested containers and expanded data, including repeated references."""
    remaining = MAX_VALUE if remaining is None else remaining
    if type(value) is int or value is None or value is NOTHING or type(value) is bool:
        if type(value) is int and not LEAST <= value <= MOST:
            raise ScriptError("integer overflow")
        return remaining
    if depth > 24 or remaining < 0:
        raise LimitError("value limit exceeded")
    if isinstance(value, dict):
        remaining -= 8 * len(value)
        for key, child in value.items():
            remaining = bounded(child, depth + 1, remaining - (len(key) if isinstance(key, str) else 1))
    elif isinstance(value, list):
        remaining -= 9 * len(value)
        for child in value:
            if type(child) is str and child.isascii():
                remaining -= len(child)
            elif type(child) is not int or not LEAST <= child <= MOST:
                remaining = bounded(child, depth + 1, remaining)
    elif isinstance(value, int) and not LEAST <= value <= MOST:
        raise ScriptError("integer overflow")
    elif isinstance(value, float) and not math.isfinite(value):
        raise ScriptError("invalid number")
    elif isinstance(value, str):
        if not value.isascii() and re.search(r"[\ud800-\udfff]", value):
            raise ScriptError("invalid Unicode scalar")
        remaining -= len(value)
    elif isinstance(value, Function):
        remaining -= len(value.source.encode())
    elif not isinstance(value, (int, float, Later)):
        raise ScriptError("unsupported value type")
    if remaining < 0:
        raise LimitError("value limit exceeded")
    return remaining


def text(value, sep=";"):
    if type(value) is str or isinstance(value, Octets):
        return value
    if value is None or value is NOTHING:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, Duration):
        # An interface may spell it as 1h30m.
        ns = interval(value)
        return str(value) if ns is None else str(duration(ns))
    if isinstance(value, (dict, list)):
        return sep.join(("" if isinstance(k, int) else f"{k}=") + text(v, sep) for k, v in items(value))
    if isinstance(value, (Function, Later)):
        return value.program.message if isinstance(getattr(value, "program", None), ScriptError) else "(code)"
    return str(value)


def kind(value):
    if value is NOTHING:
        return "nothing"
    if value is None:
        return "nil"
    if isinstance(value, Address):
        return ("ip6" if ":" in value else "ip") + ("-prefix" if "/" in value else "")
    if isinstance(value, Duration):
        return "time"
    if isinstance(value, ItemId):
        return "id"
    if isinstance(value, Function):
        return "code" if value.whole else "array"
    if isinstance(value, Later):
        return "op"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "num"
    return "array" if isinstance(value, (list, dict)) else "str"


def numeric(value):
    if isinstance(value, int):
        return int(value)
    if isinstance(value, str) and re.fullmatch(r"-?(?:[0-9]{1,20}|0[xX][0-9a-fA-F]{1,16})", value):
        return int(value, 16 if "x" in value.lower() else 10)
    raise ScriptError("expected an integer")


def nanoseconds(value):
    """A time as an interface or a setting spells it: 1h30m, 01:30:00 or a number of seconds."""
    value = text(value) if not isinstance(value, str) else str(value)
    ns = interval(value)
    if ns is None:
        raise ScriptError("invalid duration")
    return ns


def seconds(value):
    return nanoseconds(value) / 10**9


def duration(ns):
    if ns < 0:
        return Duration("-" + duration(-ns))
    if ns > 1 << 63:
        raise ScriptError("time overflow")
    sec, fraction = divmod(ns, 10**9)
    weeks, sec = divmod(sec, 604800)
    days, sec = divmod(sec, 86400)
    hours, sec = divmod(sec, 3600)
    minutes, sec = divmod(sec, 60)
    prefix = (f"{weeks}w" if weeks else "") + (f"{days}d" if days else "")
    tail = f".{fraction:09d}" if fraction else ""
    while tail.endswith("000"):
        # Thousandths, millionths or billionths, whichever are needed.
        tail = tail[:-3]
    return Duration(f"{prefix}{hours:02d}:{minutes:02d}:{sec:02d}{tail}")


def ip_math(op, a, b):
    """Shift an address, or join it with another one bit by bit."""
    left = ipaddress.ip_address(a)
    bits = left.max_prefixlen
    n = int(left)
    if op == "<<":
        n = n << b & (1 << bits) - 1 if b < bits else 0
    elif op == ">>":
        n >>= min(b, bits)
    elif op == "~":
        n ^= (1 << bits) - 1
    elif op == "+":
        n = n + b & (1 << bits) - 1
    else:
        right = int(ipaddress.ip_address(b))
        n = {"&": n & right, "|": n | right, "^": n ^ right}[op]
    return Address(spell_address(type(left)(n)))


def range_values(start, end, step=None):
    """The numbers from start to end, or the addresses."""
    address_type = None
    if isinstance(start, Address) and isinstance(end, Address) and step is not None:
        left, right = ipaddress.ip_address(start), ipaddress.ip_address(end)
        address_type, start, end = type(left), int(left), int(right)
    start, end = whole(start, "from"), whole(end, "to")
    step = (1 if start <= end else -1) if step is None else whole(step, "step")
    if not step:
        raise ScriptError("zero range step")
    if abs(end - start) // abs(step) >= MAX_RANGE:
        raise LimitError(f"size of the ranged array is too large (max {MAX_RANGE})")
    values = range(start, end + (1 if step > 0 else -1), step)
    return [Address(str(address_type(n))) for n in values] if address_type else list(values)


def whole(value, name):
    """The number an argument is, by its name."""
    if isinstance(value, bool) or not isinstance(value, int):
        found = number(value)
        if found is None:
            raise ScriptError(f'invalid value of "{name}", must be integer')
        return found
    return int(value)


def one_of(value, words, name):
    """The word of a list that a value stands for. A word can be cut short."""
    found = [word for word in words if word.startswith(value)]
    if value in found or len(found) == 1:
        return value if value in found else found[0]
    raise ScriptError(f"ambiguous value of {name}, more than one possible value matches input" if found
                      else f"input does not match any value of {name}")


def number(value):
    """The number a value stands for, or None: that of an address, the seconds of a time, or a number in a string."""
    if isinstance(value, bool) or value is None or value is NOTHING:
        return None
    if isinstance(value, int):
        return int(value)
    if isinstance(value, Duration):
        ns = interval(value)
        return ns // 10**9 if ns >= 0 else -(-ns // 10**9)
    if isinstance(value, Address):
        return int(ipaddress.IPv4Address(value)) if ":" not in value and "/" not in value else None
    if type(value) is str:
        found = integer(value.lstrip(" "))
        return None if found is None or value.lstrip(" ").startswith("+") else found
    return None


def concatenate(a, b):
    """The dot joins texts. With an array it joins the other side to each value that has no key."""
    mine, theirs = ([value for key, value in items(side) if isinstance(key, int)] if isinstance(side, (list, dict)) else
                    [] if side is None or side is NOTHING else [side] for side in (a, b))
    if not mine or not theirs:
        # Nothing is added to the other side, and it stays what it is.
        return a if mine else NOTHING if not theirs and isinstance(b, (list, dict)) else b
    if not isinstance(a, (list, dict)) and not isinstance(b, (list, dict)):
        return join_strings([text(a), text(b)])
    if len(mine) * len(theirs) > MAX_RANGE:
        raise LimitError("value limit exceeded")
    return [join_strings([text(x), text(y)]) for x in mine for y in theirs]


def merged(a, b):
    """Two values as one array. What has a key replaces what had the same one."""
    parts = [side if isinstance(side, (list, dict)) else [] if side is None or side is NOTHING else [side] for side in (a, b)]
    if all(isinstance(part, list) for part in parts):
        return parts[0] + parts[1]
    plain = [value for part in parts for key, value in items(part) if isinstance(key, int)]
    keyed = {key: value for part in parts for key, value in items(part) if isinstance(key, str)}
    return {**dict(enumerate(plain)), **keyed}


def element(array, key):
    """What an array holds at a key."""
    if isinstance(array, list):
        return array[key] if type(key) in (int, Counted) and 0 <= key < len(array) else NOTHING
    if isinstance(array, dict):
        return array.get(int(key) if isinstance(key, int) and not isinstance(key, bool) else text(key), NOTHING)
    return NOTHING if array is NOTHING else None


def replaced(array, key, value):
    """An array with one place changed. Without a value a key goes, and a place in the order stays empty."""
    array = array if isinstance(array, (list, dict)) else []
    if isinstance(array, list) and type(key) is int and 0 <= key <= len(array):
        plain = array.copy()
        plain[key:key + 1] = [value]
        return plain
    if isinstance(array, dict) and type(key) is str and value is not NOTHING:
        return {**array, key: value}
    if type(key) is int and key >= 0:
        plain = [item for at, item in items(array) if isinstance(at, int)]
        if key >= len(plain) + MAX_RANGE:
            raise LimitError("value limit exceeded")
        plain += [NOTHING] * (key + 1 - len(plain))
        plain[key] = value
        return plain if isinstance(array, list) else {**dict(enumerate(plain)), **{k: v for k, v in array.items() if isinstance(k, str)}}
    result = dict(items(array))
    if value is NOTHING:
        result.pop(text(key), None)
    else:
        result[text(key)] = value
    return result


TITLES = {"nothing": "nothing", "nil": "nil", "num": "integer number", "str": "string", "time": "time interval",
          "ip": "ip address", "ip-prefix": "ip prefix", "ip6": "ipv6 address", "ip6-prefix": "ipv6 prefix", "id": "id",
          "array": "array", "code": "code", "op": "code"}


def title(value):
    """What a value is, in the words of an error."""
    if isinstance(value, bool):
        return "truth value" if value else "false value"
    return TITLES[kind(value)]


def fault(message):
    """An error of the language itself, which the console marks as one."""
    return ScriptError("Script Error: " + message)


def loose(value, *kinds):
    """A string that holds a number, or an address, counts as one where a number or an address is needed."""
    if type(value) is str:
        found = integer(value) if "num" in kinds else None
        if found is not None and value[0] != "+":
            return found
        if "ip" in kinds and IPV4.fullmatch(value) and "/" not in value and value.count(".") == 3:
            return network(value) or value
    return value


def alike(a, b):
    """Whether two values are equal. A string equals the number or the address it holds."""
    ka, kb = kind(a), kind(b)
    if ka != kb:
        if "str" in (ka, kb):
            other = kb if ka == "str" else ka
            a, b = loose(a, other), loose(b, other)
            return kind(a) == kind(b) and a == b
        return False
    if ka in ("nothing", "nil"):
        return True
    if ka == "code":
        return True
    if ka == "id":
        return int(a[1:] or "0", 16) == int(b[1:] or "0", 16)
    if ka == "time":
        return interval(a) == interval(b)
    if ka == "array" and not isinstance(a, Function) and not isinstance(b, Function):
        mine, theirs = items(a), items(b)
        return len(mine) == len(theirs) and all(x[0] == y[0] and alike(x[1], y[1]) for x, y in zip(mine, theirs))
    return a == b


WORDS = {"+": ("add", "to"), "*": ("multiply", "by"), "/": ("divide", "by"), "%": ("compute", "modulo"), "&": '"and"', "|": '"or"',
         "^": '"or"'}
ORDERS = {"<": "less than", ">": "more than", "<=": "less than or equal to", ">=": "more than or equal to"}


def compared(op, a, b):
    """< > <= >= of two values."""
    empty = [value is None or value is NOTHING for value in (a, b)]
    if all(empty):
        return op in ("<=", ">=")
    if empty[1]:
        return None if b is None and (op != "<" or not isinstance(a, (list, dict))) else False
    if empty[0]:
        return op in ("<", "<=")
    if op == "<" and isinstance(a, (list, dict)) and not isinstance(b, (list, dict)):
        return text(a) < text(b)
    x, y = loose(a, "num", "ip"), loose(b, "num", "ip")
    kinds = {kind(x), kind(y)}
    if kinds <= {"num", "time"}:
        x, y = (interval(v) if isinstance(v, Duration) else v * 10**9 if len(kinds) == 2 else v for v in (x, y))
    elif kinds in ({"ip"}, {"ip6"}):
        x, y = int(ipaddress.ip_address(x)), int(ipaddress.ip_address(y))
    elif kinds == {"id"}:
        x, y = int(x[1:] or "0", 16), int(y[1:] or "0", 16)
    elif kinds == {"array"} and op in "<>":
        x, y = ([(isinstance(key, str), text(value)) for key, value in items(v)] for v in (x, y))
    else:
        raise fault(f"cannot compare if {title(a)} is {ORDERS[op]} {title(b)}")
    return {"<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}[op]


def inside(a, b):
    """The operator in: an address in a prefix, or a value in an array."""
    if a is None or a is NOTHING:
        return a
    if isinstance(b, (list, dict)):
        return any(alike(a, value) for key, value in items(b) if isinstance(key, int))
    a = loose(a, "ip")
    if not isinstance(a, Address) or not isinstance(b, Address) or "/" not in b:
        return False
    left, right = ipaddress.ip_network(a, strict=False), ipaddress.ip_network(b, strict=False)
    return left.version == right.version and left.subnet_of(right)


def matched(a, b):
    """The operator ~: whether a text has a match for the pattern. One value of an array is enough."""
    if type(b) is not str:
        return False
    if isinstance(a, (list, dict)):
        return any(matched(value, b) for _, value in items(a))
    try:
        return safe_match(octets(text(a)), octets(b))
    except BadPattern:
        return False


def negated(value):
    value = loose(value, "num")
    if value is None or value is NOTHING:
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return wrap(-value)
    raise fault(f"cannot arithmetically negate {title(value)}")


def inverted(value):
    value = loose(value, "ip")
    if value is None or value is NOTHING:
        return value
    if kind(value) in ("ip", "ip6"):
        return ip_math("~", value, 0)
    raise fault(f"cannot invert {title(value)}")


def denied(value):
    if value is None or value is NOTHING:
        return True
    if isinstance(value, bool):
        return not value
    raise fault(f"cannot logically negate {title(value)}")


def binary(op, a, b):
    """Every operator that needs both its sides."""
    if op == ".":
        return concatenate(a, b)
    if op == ",":
        return merged(a, b)
    if op == "->":
        return element(a, b)
    if op == " ":
        return b
    if op in ("=", "!="):
        if b is None and a is not None and a is not NOTHING and not isinstance(a, bool):
            return None
        return alike(a, b) == (op == "=")
    if op in ORDERS:
        return compared(op, a, b)
    if op == "in":
        return inside(a, b)
    if op == "~":
        return matched(a, b)
    empty = [value is None or value is NOTHING for value in (a, b)]
    if op == "+":
        if isinstance(a, (list, dict)):
            return merged(a, b)
        if empty[0] or empty[1]:
            return b if empty[0] else a
    elif op == "-" and (empty[0] or empty[1]):
        return negated(b) if empty[0] else a
    elif empty[0] or empty[1]:
        return a if empty[0] else b
    x = loose(a, "ip") if op in "&|^" else loose(a, "num", "ip")
    kx, ky = kind(x), kind(b)
    if ky == "str" and not (op == "+" and kx == "time"):
        y = loose(b, "ip") if op in "&|^" else loose(b, "num", "ip") if op == "-" else loose(b, "num")
        ky = kind(y)
    else:
        y = b
    pair = kx, ky
    if op in "+-":
        if pair == ("num", "num"):
            return wrap(x + y if op == "+" else x - y)
        if pair in (("num", "time"), ("time", "time")) or op == "-" and pair == ("time", "num"):
            x, y = (interval(v) if isinstance(v, Duration) else v * 10**9 for v in (x, y))
            return duration(wrap(x + y if op == "+" else x - y))
        if op == "+" and pair in (("num", "ip"), ("ip", "num"), ("ip", "ip")) and (type(a) is not str or ky != "ip"):
            x, y = (v if isinstance(v, int) else int(ipaddress.IPv4Address(v)) for v in (x, y))
            return Address(str(ipaddress.IPv4Address(x + y & 0xFFFFFFFF)))
        if op == "-" and pair == ("ip", "num") and str not in (type(a), type(b)):
            return Address(str(ipaddress.IPv4Address(int(ipaddress.IPv4Address(x)) - y & 0xFFFFFFFF)))
        if op == "-" and pair == ("ip", "ip"):
            return int(ipaddress.IPv4Address(x)) - int(ipaddress.IPv4Address(y)) & 0xFFFFFFFF
        raise fault(f"cannot add {title(a)} to {title(b)}" if op == "+" else f"cannot substract {title(a)} from {title(b)}")
    if op == "*":
        if pair == ("num", "num"):
            return wrap(x * y)
        if pair in (("num", "time"), ("time", "num")):
            x, y = (interval(v) if isinstance(v, Duration) else v for v in (x, y))
            return duration(wrap(x * y))
        raise fault(f"cannot multiply {title(a)} by {title(b)}")
    if op in "/%":
        rest = op == "%"
        if pair == ("num", "num") or pair == ("time", "num") or pair == ("time", "time") and not rest:
            m, n = (interval(v) if isinstance(v, Duration) else v for v in (x, y))
            if not n:
                raise ScriptError("division by zero")
            quotient = abs(m) // abs(n) * (-1 if (m < 0) != (n < 0) else 1)
            # With a number in a string on the right the original divides.
            found = m - quotient * n if rest and (type(b) is not str or type(a) is str) else quotient
            return duration(found) if pair == ("time", "num") else wrap(found)
        if not rest or kx in ("num", "time") and type(a) is not str:
            raise fault(f"cannot divide {title(a)} by {title(b)}")
        raise fault(f"cannot compute {title(a)} modulo {title(b)}")
    if op in ("<<", ">>"):
        if kx in ("num", "ip", "ip6") and ky == "num" and (type(b) is not str or kx == "ip") and (type(a) is not str or kx != "num"):
            if kx == "ip":
                return ip_math(op, x, y % 32)
            if y < 0:
                raise fault("shift count is negative")
            if kx == "ip6":
                return ip_math(op, x, y)
            if y > 63:
                raise fault("shift count out of range")
            return wrap(x << y) if op == "<<" else x >> y
        raise fault(f"cannot shift  {title(a)} {'left' if op == '<<' else 'right'} by {title(b)}")
    if op in "&|^":
        if pair == ("num", "num"):
            return {"&": x & y, "|": x | y, "^": x ^ y}[op]
        if pair in (("ip", "ip"), ("ip6", "ip6")):
            return ip_math(op, x, y)
        raise fault(f"cannot compute bitwise {'exclusive ' if op == '^' else ''}{WORDS[op]} of {title(a)} and {title(b)}")
    raise ScriptError("invalid operator")


def truth(value):
    """Whether a condition holds."""
    if isinstance(value, bool) or value is None or value is NOTHING:
        return value is True
    if isinstance(value, (list, dict)):
        return bool(value)
    if isinstance(value, int):
        return bool(value)
    if isinstance(value, (Address, ItemId)):
        return True
    raise ScriptError("conditional is not boolean")


def address_key(value):
    addr = ipaddress.ip_interface(value)
    return addr.version, int(addr.ip), addr.network.prefixlen if "/" in value else -1


def literal(s):
    """The value a text has where a script holds it as a word."""
    return typed_word(s, True) if "," not in s else s


class BadPattern(ScriptError):
    """The pattern is not a regular expression. The operator ~ then matches nothing."""


POSIX_CLASSES = {
    "alnum": "A-Za-z0-9", "alpha": "A-Za-z", "digit": "0-9", "xdigit": "A-Fa-f0-9",
    "lower": "a-z", "upper": "A-Z", "blank": r"\x09\x20", "space": r"\x09-\x0d\x20",
    "cntrl": r"\x00-\x1f\x7f", "graph": r"\x21-\x7e", "print": r"\x20-\x7e",
    "punct": r"\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e",
}
SHORT = {letter: re.compile("[" + body + "]", re.S) for letter, body in {
    "d": "0-9", "D": "^0-9", "w": "A-Za-z0-9_", "W": "^A-Za-z0-9_", "s": r"\x09-\x0d\x20", "S": r"^\x09-\x0d\x20"}.items()}
ANY = re.compile(".", re.S)
MAX_PATTERN, MAX_STATES, MAX_MATCH = 1024, 2048, 4_000_000


def _bracket(pattern, at):
    """The set in square brackets that starts at a place: (a test for one character, where it ends)."""
    i, body = at + 1, ""
    if pattern[i:i + 1] == "^":
        body, i = "^", i + 1
    first = True
    while i < len(pattern) and (pattern[i] != "]" or first):
        first = False
        if pattern.startswith("[:", i):
            end = pattern.find(":]", i + 2)
            if end < 0 or pattern[i + 2:end] not in POSIX_CLASSES:
                raise BadPattern("invalid regex pattern")
            body, i = body + POSIX_CLASSES[pattern[i + 2:end]], end + 2
            continue
        if pattern[i] == "\\" and pattern[i + 1:i + 2] == "\\":
            i += 1
        between = pattern[i] == "-" and body not in ("", "^") and pattern[i + 1:i + 2] not in ("]", "")
        body, i = body + ("-" if between else re.escape(pattern[i])), i + 1
    if i >= len(pattern):
        raise BadPattern("invalid regex pattern")
    try:
        return re.compile("[" + body + "]", re.S), i + 1
    except re.error:
        raise BadPattern("invalid regex pattern") from None


def _parsed(pattern):
    """A pattern as nested alternatives: [[(item, least, most)]]. An item is a character, a test, "^", "$" or again
    alternatives in a tuple."""
    stack, i = [[[]]], 0
    while i < len(pattern):
        c, item = pattern[i], None
        i += 1
        if c == "(":
            if len(stack) > 24:
                raise BadPattern("invalid regex pattern")
            stack.append([[]])
            continue
        if c == "|":
            stack[-1].append([])
            continue
        if c == ")" and len(stack) > 1:
            item = (stack.pop(),)
        elif c == "[":
            item, i = _bracket(pattern, i - 1)
        elif c == ".":
            item = ANY
        elif c in "^$":
            item = (c, c)
        elif c == "\\":
            if i == len(pattern) or pattern[i].isdigit() and pattern[i] != "0" or pattern[i] in "bB<>`'":
                raise ScriptError("unsupported regular expression")
            c, i = pattern[i], i + 1
            item = SHORT.get(c, c)
        elif c in "*+?":
            branch = stack[-1][-1]
            if branch:
                # A repetition of a repetition is the wider one of both.
                last, low, high = branch[-1]
                branch[-1] = (last, low if c == "+" else 0, None if c in "*+" or high is None else high)
            continue
        elif c == "{":
            found = re.compile(r"(\d*)(?:(,)(\d*))?\}").match(pattern, i)
            branch = stack[-1][-1]
            if not found or not found[1] or not branch or branch[-1][1:] != (1, 1):
                raise BadPattern("invalid regex pattern")
            low, high = int(found[1]), int(found[3]) if found[3] else None if found[2] else int(found[1])
            if max(low, high or 0) > 255 or high is not None and low > high:
                raise BadPattern("invalid regex pattern")
            branch[-1], i = (branch[-1][0], low, high), found.end()
            continue
        else:
            item = c
        stack[-1][-1].append((item, 1, 1))
    if len(stack) > 1:
        raise BadPattern("invalid regex pattern")
    return stack[0]


@lru_cache(maxsize=128)
def _patterns(pattern):
    """Compile a small transition graph. Python regexes only test one character."""
    if len(pattern) > MAX_PATTERN:
        raise ScriptError("pattern too long")
    graph = []

    def state():
        if len(graph) >= MAX_STATES:
            raise ScriptError("pattern has too many states")
        graph.append([])
        return len(graph) - 1

    def branches(options, start, end):
        for option in options:
            at = state()
            graph[start].append((None, at))
            for item, low, high in option:
                for _ in range(low):
                    at = single(item, at)
                if high is None:
                    loop = state()
                    graph[at].append((None, loop))
                    graph[single(item, loop)].append((None, loop))
                    at = loop
                elif high > low:
                    after = state()
                    for _ in range(high - low):
                        graph[at].append((None, after))
                        at = single(item, at)
                    graph[at].append((None, after))
                    at = after
            graph[at].append((None, end))

    def single(item, at):
        after = state()
        if isinstance(item, tuple) and len(item) == 1:
            branches(item[0], at, after)
        else:
            graph[at].append((item, after))
        return after

    start, end = state(), state()
    branches(_parsed(pattern), start, end)
    return graph


def pattern_cost(pattern):
    return len(_patterns(pattern))


def octets(s):
    """A script compares bytes, so a letter such as é is two of them."""
    return s if s.isascii() else raw_bytes(s).decode("latin-1")


def safe_match(target, pattern):
    """Reachable states per offset. No backtracking or recursive matching."""
    graph = _patterns(pattern)
    if (len(target) + 1) * len(graph) > MAX_MATCH:
        raise ScriptError("regex input too long")
    active = set()
    for offset in range(len(target) + 1):
        active.add(0)
        pending, nxt = list(active), set()
        c = target[offset] if offset < len(target) else None
        while pending:
            state = pending.pop()
            if state == 1:
                return True
            for atom, to in graph[state]:
                if atom is None or type(atom) is tuple:
                    if atom and (offset if atom[0] == "^" else c is not None):
                        continue
                    if to not in active:
                        active.add(to)
                        pending.append(to)
                elif c is not None and (atom == c if type(atom) is str else atom.match(c)):
                    nxt.add(to)
        active = nxt
    return False


KEY_TRANSFORMS = {
    "ed25519-private-to-x25519-private", "x25519-private-to-x25519-public",
    "ed25519-private-to-ed25519-public", "ed25519-public-to-x25519-public",
}


def key_transform(data, transform):
    """Only transform key bytes supplied by the script. Never consult device keys."""
    try:
        from nacl import bindings
    except ImportError:
        raise ScriptError("key transforms require PyNaCl") from None
    try:
        if transform == "x25519-private-to-x25519-public":
            if len(data) != 32:
                raise ValueError
            return bindings.crypto_scalarmult_base(data)
        if transform == "ed25519-public-to-x25519-public":
            if len(data) != 32:
                raise ValueError
            return bindings.crypto_sign_ed25519_pk_to_curve25519(data)
        if len(data) not in (32, 64):
            raise ValueError
        public, private = bindings.crypto_sign_seed_keypair(data[:32])
        if len(data) == 64 and not hmac.compare_digest(private, data):
            raise ValueError
        if transform == "ed25519-private-to-ed25519-public":
            return public
        return bindings.crypto_sign_ed25519_sk_to_curve25519(private)
    except (ValueError, RuntimeError, TypeError):
        raise ScriptError("invalid key for requested transform") from None


def _octet_values(value, most):
    """The numbers of an array of bytes or bits, or None."""
    found = [number(item) for _, item in items(value)] if isinstance(value, (list, dict)) else [None]
    return found if all(item is not None and 0 <= item <= most for item in found) else None


def decoded(value, source):
    """The bytes a value stands for in a format, or None where it is not in that format."""
    s = text(value)
    try:
        if source == "raw":
            return raw_bytes(value)
        if source == "num":
            n = number(value)
            if n is None:
                return None
            width = 8 if n < 0 else max(1, (n.bit_length() + 7) // 8)
            return n.to_bytes(width, "big", signed=n < 0)
        if source == "hex":
            return bytes.fromhex(s) if re.fullmatch("[0-9a-fA-F]*", s) else None
        if source == "base64":
            return base64.b64decode(s, validate=True)
        if source == "base64url":
            return base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_", validate=True)
        if source == "base32":
            return base64.b32decode(s, casefold=True)
        if source == "url":
            return unquote_to_bytes(s)
        if source == "byte-array":
            found = _octet_values(value, 255)
            return None if found is None else bytes(found)
        found = _octet_values(value, 1)
        if found is None or len(found) % 8:
            return None
        order = range(8) if source.endswith("lsb") else range(7, -1, -1)
        return bytes(sum(found[at + place] << bit for place, bit in enumerate(order)) for at in range(0, len(found), 8))
    except ValueError:
        return None


def encoded(data, dest):
    """Bytes in a format."""
    if dest == "raw":
        return raw_text(data)
    if dest == "num":
        return int.from_bytes(data, "big", signed=len(data) == 8) if 1 <= len(data) <= 8 else None
    if dest == "hex":
        return data.hex()
    if dest == "base64":
        return base64.b64encode(data).decode()
    if dest == "base64url":
        return base64.urlsafe_b64encode(data).decode().rstrip("=")
    if dest == "base32":
        return base64.b32encode(data).decode()
    if dest == "url":
        return re.sub("%..", lambda found: found[0].lower(), quote_from_bytes(data, safe=""))
    if len(data) > MAX_VALUE // 8:
        raise LimitError("value limit exceeded")
    if dest == "byte-array":
        return list(data)
    order = range(8) if dest.endswith("lsb") else range(7, -1, -1)
    return [(byte >> bit) & 1 for byte in data for bit in order]


def transformed(data, transform):
    if transform in KEY_TRANSFORMS:
        return key_transform(data, transform)
    if transform in ("sha256", "sha512", "md5"):
        return {"sha256": hashlib.sha256, "sha512": hashlib.sha512, "md5": hashlib.md5}[transform](data).digest()
    if transform == "reverse":
        return data[::-1]
    if transform in ("crlf", "lf"):
        data = data.replace(b"\r\n", b"\n")
        return data.replace(b"\n", b"\r\n") if transform == "crlf" else data
    if transform.replace("-", "").replace(" ", "") == "rot13":
        letters, cipher = (first + first.lower() for first in (b"ABCDEFGHIJKLMNOPQRSTUVWXYZ", b"NOPQRSTUVWXYZABCDEFGHIJKLM"))
        return data.translate(bytes.maketrans(letters, cipher))
    if transform not in ("uc", "lc", "ucfirst", "lcfirst"):
        raise ScriptError("unsupported conversion transform")
    fn = bytes.upper if transform.startswith("uc") else bytes.lower
    return fn(data[:1]) + data[1:] if transform.endswith("first") else fn(data)


def convert(value, source=None, dest="raw", transform="none"):
    """Small, explicit data conversions. What is not in the named format gives nothing."""
    data = decoded(value, source or "raw")
    if data is None:
        return ""
    if transform not in ("none", ""):
        data = transformed(data, transform)
    return encoded(data, dest)


def as_address(value, six):
    """What :toip and :toip6 make of a value."""
    if kind(value) in ("str", "ip", "ip6", "ip-prefix", "ip6-prefix"):
        found = network(text(value)) if type(value) is not str or "/" not in value else None
        found = found and found.partition("/")[0]
        if found and (":" in found) == six:
            return Address(found)
    return None


def as_time(value):
    """What :totime makes of a value."""
    if isinstance(value, Duration):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return duration(int(value) * 10**9) if abs(value) < 1 << 33 else None
    if type(value) is str:
        value = value.strip(" ")
        day, _, clock = value.partition(" ")
        ns = interval(value)
        if ns is None and date(day) is not None:
            rest = interval(clock) if clock else 0
            ns = None if rest is None else date(day) + rest
        return None if ns is None or not LEAST <= ns <= MOST else duration(ns)
    return None


def as_boolean(value):
    """What :tobool makes of a value."""
    if isinstance(value, bool):
        return value
    if value is None or value is NOTHING or isinstance(value, (list, dict)) and not value:
        return False
    if type(value) is str:
        return value in ("true", "yes") or bool(number(value))
    if isinstance(value, (Duration, Function, Later)):
        return None
    return bool(value) if type(value) in (int, Counted) else True


def as_array(value, delimiter=","):
    """What :toarray makes of a value."""
    if isinstance(value, (list, dict)) or value is None or value is NOTHING:
        return None if value is NOTHING else value
    if not isinstance(value, str) or isinstance(value, (Address, Duration, ItemId)):
        return [value]
    return [type(value)(part) for part in (part.lstrip(" ") for part in value.split(delimiter)) if part]


def picked(value, begin, end=None):
    """The part of a text or an array between two places, or what is at one."""
    if begin is None or end is None and begin < 0:
        return None
    begin = max(begin, 0)
    if isinstance(value, (list, dict)):
        found = items(value)
        if end is None:
            return found[begin][1] if begin < len(found) else None
        found = found[begin:end] if begin < end else ()
        plain = [item for key, item in found if isinstance(key, int)]
        keyed = {key: item for key, item in found if isinstance(key, str)}
        return ({**dict(enumerate(plain)), **keyed} if keyed else plain) or None
    found = raw_bytes(value)
    end = begin + 1 if end is None else end
    return raw_text(found[begin:end]) if begin < end and (begin < len(found) or not begin) else None


def found_at(value, wanted, after=-1):
    """Where a text or an array holds something, beginning behind a place."""
    if isinstance(value, (list, dict)):
        return next((key for key, item in items(value) if isinstance(key, int) and key > after and alike(item, wanted)), None)
    at = raw_bytes(value).find(raw_bytes(wanted), max(after + 1, 0))
    return at if at >= 0 else None


def read_word(value):
    """The value a text from another format is taken for."""
    found = value if "," in value else typed_word(value, True)
    if isinstance(found, Duration) and re.fullmatch(r"\d+\.\d+", value):
        # 1.5 is an address with two parts left out.
        found = network(value) or value
    return found


def read_json(value, typed):
    """A value read from JSON. A string that spells a number, an address or a time is one, unless typed is off."""
    if isinstance(value, list):
        # An array has no place for null.
        return [read_json(item, typed) for item in value if item is not None]
    if isinstance(value, dict):
        return {key: read_json(item, typed) for key, item in value.items()}
    if type(value) is int:
        return clamp(value)
    if isinstance(value, Fraction):
        return str(value)
    return read_word(value) if typed and type(value) is str else value


JSON_NUMBER = re.compile(r" *[+-]?(?:0x[0-9a-fA-F]+|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d{1,3})?)")


def json_text(value, typed, indent=""):
    """A value as JSON. A string that spells a number becomes one, unless typed is off."""
    def write(item, margin):
        if item is None or item is NOTHING:
            return "null"
        if isinstance(item, bool):
            return "true" if item else "false"
        if isinstance(item, int):
            return str(int(item))
        if isinstance(item, (list, dict)):
            plain = [child for key, child in items(item) if isinstance(key, int)]
            keyed = [(key, child) for key, child in items(item) if isinstance(key, str)]
            if keyed and plain:
                # Values with and without a key: the ones with a key are one object behind the others.
                plain, keyed = [*plain, dict(keyed)], []
            if not plain and not keyed:
                return "[]"
            inner = margin + indent
            rows = [json.dumps(key, ensure_ascii=False) + (": " if indent else ":") + write(child, inner) for key, child in keyed]
            rows = rows or [write(child, inner) for child in plain]
            if indent:
                rows = ["\r\n" + inner + row for row in rows]
            opening, closing = "{}" if keyed else "[]"
            return opening + ",".join(rows) + ("\r\n" + margin if indent else "") + closing
        if isinstance(item, Duration):
            # A time of the day without its parts of a second. From a day on it counts from the start of 1970.
            seconds = interval(item) // 10**9
            return time.strftime('"%Y-%m-%d %H:%M:%S"' if seconds >= 86400 else '"%H:%M:%S"', time.gmtime(seconds))
        if type(item) is str and typed and len(item) <= 64 and JSON_NUMBER.fullmatch(item):
            spelled = item.strip(" ")
            return f"{int(spelled, 16) if 'x' in spelled else float(spelled):f}"
        return json.dumps(raw_text(raw_bytes(item)), ensure_ascii=False)
    return write(value, "")


def columns(value):
    """The values of a column: those of an array, or one."""
    return [item for _, item in items(value)] if isinstance(value, (list, dict)) else [value]


def dsv_text(value, delimiter, flags, order):
    """An array of columns as lines of text, or with dsv.remap an array of rows."""
    if not isinstance(value, (list, dict)):
        raise ScriptError("input not an array")
    if order is not None and not isinstance(order, (list, dict)):
        raise ScriptError("order is not an array")
    if "dsv.remap" in flags:
        rows = [dict(items(row)) if isinstance(row, (list, dict)) else {0: row} for row in columns(value)]
        names = sorted({key for row in rows for key in row}, key=lambda key: (isinstance(key, str), key))
        value = {name: [row.get(name) for row in rows] for name in names}
    if isinstance(value, list):
        # Without names the values are one line.
        table = [value]
    else:
        head = [key for key, _ in items(value)]
        if order:
            wanted = [text(name) for name in columns(order)]
            head = [name for name in wanted if name in value]
        data = [columns(value[name]) for name in head]
        most = max(map(len, data), default=0)
        if most * len(head) > MAX_VALUE:
            raise LimitError("DSV table too large")
        table = [head, *([column[at] if at < len(column) else None for column in data] for at in range(most))]
    wrap = "dsv.wrap-strings" in flags
    return "\r\n".join(delimiter.join(
        f'"{text(item)}"' if wrap and type(item) is str else text(item) for item in row) for row in table)


def read_dsv(value, delimiter, flags):
    """Lines of text as arrays: one for each column, or one for each line."""
    if not isinstance(value, str) or not value:
        return None
    if len(delimiter) == 1:
        try:
            rows = list(csv.reader(StringIO(value, newline=""), delimiter=delimiter))
        except csv.Error:
            raise ScriptError("invalid DSV text") from None
    else:
        rows = [line.split(delimiter) for line in value.replace("\r\n", "\n").split("\n")]
    rows = [row for row in rows if row and row != [""]]
    bounded(rows)
    if "dsv.plain" in flags or not rows:
        return [[read_word(cell) for cell in row] for row in rows]
    head = rows.pop(0)
    for at, row in enumerate(rows, 2):
        if len(row) != len(head):
            raise ScriptError(f"column/value count mismatch, line {at}")
    if not rows:
        return None
    if "dsv.array" in flags:
        if len(rows) * sum(map(len, head)) > MAX_VALUE:
            raise LimitError("DSV keys too large")
        return [{key: read_word(cell) for key, cell in zip(head, row)} for row in rows]
    return {key: [read_word(row[head.index(key)]) for row in rows] for key in head}


class Fraction(str):
    """A number with a fraction from JSON. The language has no such numbers, so it is a string, and never an address."""
    def __new__(cls, spelled):
        if "e" in spelled.lower():
            raise ValueError
        return super().__new__(cls, repr(float(spelled)).removesuffix(".0"))


def serialize(value, reading, opts):
    """:serialize, or :deserialize when reading."""
    flags = set(text(opts.get("options"), ",").split(",")) - {""}
    typed = "json.no-string-conversion" not in flags
    if opts["from" if reading else "to"] == "dsv":
        # The original has no default for it.
        delimiter = text(opts.get("delimiter", ";"))
        if not delimiter:
            raise ScriptError("delimiter not specified")
        return read_dsv(value, delimiter, flags) if reading else dsv_text(value, delimiter, flags, opts.get("order"))
    if not reading:
        return json_text(value, typed, "    " if "json.pretty" in flags else "")
    if not text(value):
        return None
    try:
        found = json.loads(text(value), parse_float=Fraction, parse_constant=lambda word: 1 / 0)
    except (ValueError, ArithmeticError, RecursionError):
        raise ScriptError("invalid json") from None
    bounded(found)
    return read_json(found, typed)


@dataclass(frozen=True)
class StoredScript:
    """Trusted command adapter's request to run a named script in this VM."""
    source: str
    context: object = None
    private_globals: bool = False


@dataclass(frozen=True)
class ImportMode:
    """Trusted file metadata, never an interpreter variable or source prefix."""
    dry: bool
    verbose: str = "no"
    start: int = 1


class Call(str):
    """A command of the console's root that an interface of the router asks for by its name, or an export of a menu.
    given: the arguments, as texts by their names."""
    given = {}


class Running:
    """A command that goes on for a while, such as ping. Nothing runs before the caller asks for it, so that no lock is
    held meanwhile. alive() raises, or answers False, when it is time to stop."""

    def rows(self, alive):
        """Yield what the interfaces answer, row by row."""
        raise NotImplementedError

    def show(self, put, alive):
        """Give what a console shows to put() as it comes. Return the value of the command."""
        raise NotImplementedError


@dataclass(frozen=True)
class EnvironmentQuery:
    """Read the in-flight global frame without reacquiring the execution lock."""
    query: object


# What each command cannot do without. The console names all that is missing at once.
NEEDS = {name: words.split() for names, words in {
    "put error": "message", "if while": "condition do", "for": "do from to", "foreach": "do in", "onerror": "in",
    "do time retry": "command", "execute": "script", "grep": "script pattern", "import": "file-name",
    "parse convert len typeof tostr tonum tobool toarray totime toip toip6 toid tonsec toupper tolower tobase64": "value",
    "pick": "counter", "find": "in", "resolve": "domain-name", "serialize": "to value", "deserialize": "from value",
    "range rndnum": "from to", "delay": "delay-time", "tolf tocrlf": "input",
    "password": "confirm-new-password new-password old-password",
}.items() for name in names.split()}
# The names a command makes. Their absence has a complaint of its own.
NAMES = {"local": "name", "global": "name", "set": "name", "for": "counter", "foreach": "counter", "onerror": "error"}
# What an interface has to give, where it is more than that or in another order.
ASKED = {"for": "counter from to do", "foreach": "counter in do", "onerror": "error in", "return": "value"}
EXPORTS = {"compact", "terse", "verbose", "hide-sensitive", "show-sensitive"}
COMPLAINT = re.compile(r"(?:separator character should not be last in the value of|input does not match any value of|(?:invalid |ambiguous )?value of|invalid (?:time )?value for argument|invalid value .* for|invalid(?= time$)) "
                       r"([a-z.][\w.-]*)")
CONVERSIONS = {
    "typeof": kind, "tostr": text, "tonum": number, "tobool": as_boolean, "totime": as_time,
    "toip": lambda value: as_address(value, False), "toip6": lambda value: as_address(value, True),
    "toupper": lambda value: convert(value, transform="uc"), "tolower": lambda value: convert(value, transform="lc"),
    "tobase64": lambda value: convert(value, dest="base64"),
}


class Interpreter:
    def __init__(self, command, shared, output, steps, delay, timeout, cancel=None):
        self.command, self.output = command, output
        self.steps, self.delay, self.until = steps, delay, time.monotonic() + timeout
        self.scopes = [dict(shared), {}]
        # The scopes of whoever called the function, script or block that runs now.
        self.outer = []
        # The data made since the last look at what the variables hold, and the array that was changed last with its size.
        self.made, self.last = 0, (None, 0)
        self.commands_left = 20000
        self.resolutions_left = 64
        self.tones_left, self.tone_ms_left = 8, 2000
        self.monitor_samples = 16
        # Who sees a listing: a console, or a command that keeps what is shown.
        self.capture_depth = 0
        self.function_depth = self.script_depth = self.loops = 0
        # A line somebody typed: an error shows without the command it comes from.
        self.plain = False
        # Whether what it says goes to the terminal of the process it runs in.
        self.shows = False
        self.cancel = cancel
        # Where the global variables are that other scripts share with this one.
        self.share = None
        self.line = 1

    # Budgets.

    def tick(self, cost=1):
        self.steps -= cost
        if self.share and time.monotonic() >= self.share.due:
            self.share.sync()
        if self.cancel and self.cancel():
            raise LimitError("script job cancelled", self.line)
        if self.steps < 0 or time.monotonic() > self.until or len(self.scopes) > 512:
            raise LimitError("script execution limit exceeded", self.line)

    def charge(self, value):
        size = MAX_VALUE - bounded(value)
        if size > 4096 and isinstance(value, (list, dict)):
            # It takes a while to look at each item.
            self.steps -= size >> 7
        self.count(size)
        return value

    def count(self, size):
        """Note new data. From time to time all that the variables hold is added up."""
        self.made += size
        if self.made < LOOK:
            return
        self.made, left, seen = 0, MAX_HELD, set()
        for frame in (frame for scopes in (*self.outer, self.scopes) for frame in scopes):
            for value in () if id(frame) in seen else frame.values():
                if id(value) not in seen and value is not GLOBAL_REF:
                    seen.add(id(value))
                    left -= MAX_VALUE - bounded(value)
            seen.add(id(frame))
        if left < 0:
            raise LimitError("script data limit exceeded", self.line)

    def grown(self, array, old, value):
        """Charge an array with one place changed. Its size follows from the one before, so that a script which fills an
        array does not go through all of it each time."""
        part = MAX_VALUE - bounded(value, 1) + 72
        size = self.last[1] + part if old is self.last[0] else MAX_VALUE
        if size >= MAX_VALUE:
            size = MAX_VALUE - bounded(array)
        self.last = array, size
        self.count(part)
        return array

    def pause(self, delay):
        if delay <= 0:
            return
        if delay > self.delay or time.monotonic() + delay > self.until:
            raise LimitError("delay budget exceeded")
        self.delay -= delay
        while delay > 0:
            self.tick()
            time.sleep(min(delay, .1))
            delay -= .1

    # Expressions.

    def variable(self, name):
        for at in range(len(self.scopes) - 1, 0, -1):
            frame = self.scopes[at]
            if name in frame:
                value = frame[name]
                return self.scopes[0].get(name, NOTHING) if value is GLOBAL_REF else value
        return NOTHING

    def value(self, node):
        kind = node[0]
        if kind in ("value", "word"):
            return node[1]
        if kind in ("var", "prop"):
            return self.variable(node[1])
        if kind == "op":
            return self.operate(node)
        if kind == "join":
            value = self.value(node[1][0])
            for part in node[1][1:]:
                value = concatenate(value, self.value(part))
            return self.charge(value)
        if kind == "run":
            return self.bracket(node[1])
        if kind == "code":
            return Function(node[2], node[1], seen=node[3], place=node[4])
        if kind == "array":
            plain, keyed = [], {}
            for key, item in node[1]:
                if key is None:
                    plain.append(self.value(item))
                else:
                    keyed[key if isinstance(key, str) else text(self.value(key))] = self.value(item)
            return self.charge({**dict(enumerate(plain)), **keyed} if keyed else plain)
        value = self.value(node[1]) if kind != "later" else None
        if kind == "not":
            return denied(value)
        if kind == "neg":
            return negated(value)
        if kind == "inv":
            return inverted(value)
        if kind == "later":
            return node[1][1] if node[1][0] == "value" else Later(node[1])
        return value

    def operate(self, node):
        """Operators. A long row of them is worked off in a loop, so that it does not nest."""
        waiting = []
        while node[0] == "op":
            waiting.append(node)
            node = node[2]
        left = self.value(node)
        for _, sign, _, right in reversed(waiting):
            self.tick()
            if sign in ("and", "or"):
                left = self.both(sign, left, right)
                continue
            if right[0] == "word":
                # A word behind a property: 1500 is a number where the property is one.
                right = right[1] if type(left) is str else typed_word(right[1], True)
            else:
                right = self.value(right)
            if sign == "~" and type(right) is str:
                try:
                    cost = pattern_cost(octets(right))
                except BadPattern:
                    # Nothing fits a pattern with a mistake in it.
                    left = False
                    continue
                self.tick(1 + (len(text(left)) + 1) * cost // 64)
            left = self.charge(binary(sign, left, right))
        return left

    def both(self, sign, left, right):
        """and, or: the right side is worked out only where it matters."""
        if left is None or left is NOTHING:
            return left if sign == "and" else self.value(right)
        if isinstance(left, bool):
            return left if left == (sign == "or") else self.value(right)
        right = self.value(right)
        if right is None or right is NOTHING:
            return right if sign == "and" else left
        raise fault(f'cannot compute logical "{sign}" of {title(left)} and {title(right)}')

    def bracket(self, program):
        """[...] stands for the value of its last command."""
        line = self.line
        try:
            return self.block(program, None, True)
        except Return as returned:
            return returned.args[0]
        finally:
            self.line = line

    # Commands.

    def block(self, program, frame=None, taken=False):
        """Run commands in a scope of their own."""
        self.scopes.append({} if frame is None else frame)
        try:
            result = None
            for command in program.commands:
                result = self.step(command, taken)
            return result
        finally:
            self.scopes.pop()

    def step(self, command, taken=False):
        """Run one command. taken: something uses its value."""
        self.line = command.line
        self.tick()
        kind = command.kind
        try:
            if command.refusal:
                raise ScriptError(command.refusal, command.line, "")
            if kind == "root":
                return self.root(command)
            if kind == "menu":
                return self.device(command, taken)
            if kind == "call":
                return self.call(command)
            if kind == "block":
                return self.block(command.args)
            return None
        except ScriptError as exc:
            if exc.where is not None:
                raise
            raise type(exc)(exc.message, command.line, "" if self.plain else command.title(), exc.argument) from None
        except (IndexError, KeyError, TypeError, ValueError, OverflowError, AttributeError) as exc:
            raise ScriptError(str(exc) or type(exc).__name__, command.line, "" if self.plain else command.title()) from None

    def root(self, command):
        """A command of the console itself."""
        name, args = command.name, command.args
        if name in NAMES and NAMES[name] not in args:
            raise fault(f"missing value of argument {NAMES[name]}")
        missing = [need for need in NEEDS.get(name, ()) if need not in args]
        if missing:
            raise fault("missing value(s) of argument(s) " + " ".join(missing))
        if name in CONVERSIONS:
            return self.charge(CONVERSIONS[name](self.value(args["value"])))
        method = getattr(self, "on_" + name.replace("/", "_"), None)
        # The router itself serves the others, such as /undo.
        return method(args) if method else self.console(name, args)

    def called(self, name, given):
        """Run a command an interface asks for."""
        menu, _, verb = name.rpartition("/")
        if verb == "export":
            return self.ask(["/" + (menu or "export"), *(["export"] if menu else []),
                             *(key if value in ("", "yes", "true") else f"{key}={value}" for key, value in given.items())])
        from openros_script_parse import Command, signature
        kinds, args = signature(name)[1], {}
        if name == "delay" and not given:
            return None
        for key in given:
            if key not in kinds:
                raise ScriptError(f"bad parameter {key}")
        for need in ASKED.get(name, "").split() or [*([NAMES[name]] if name in NAMES else ()), *NEEDS.get(name, ())]:
            if need not in given:
                raise ScriptError(f"missing value(s) of argument(s) {need}")
        for key, value in given.items():
            kind = kinds[key]
            if kind == "b":
                raise ScriptError(f"invalid value for argument {key}")
            if len(kind) > 1 and "." not in kind and value not in kind.split(","):
                value = one_of(value, kind.split(","), key)
            elif key == "options" and set(value.split(",")) - set(kind.split(",")):
                raise ScriptError("\r\n    ".join(f"invalid value for argument {part}options" for part in ("", "json-", "dsv-"))
                                  .replace("\r", ":\r", 1))
            args[key] = ("var" if kind == "k" else "value", True if kind == "f" else argument(value) if kind == "a" else value)
        if name == "set" and given["name"] in self.scopes[0]:
            # An interface has no lines before this one that could declare it.
            self.scopes[-1][given["name"]] = GLOBAL_REF
        try:
            return self.root(Command("root", name, args, 1))
        except Return as returned:
            raise ScriptError(text(returned.args[0])) from None

    def given(self, args, name, other=None):
        return self.value(args[name]) if name in args else other

    def program(self, args, name):
        """The block of an argument, and the scope it starts with."""
        node = args[name]
        if node[0] == "code":
            return node[1], {}
        value = self.value(node)
        if isinstance(value, Function):
            return self.body(value), dict.fromkeys(value.seen, GLOBAL_REF)
        raise ScriptError(f"invalid value for argument {name}", argument=name)

    def body(self, function):
        """What a function runs. One that was kept is read again when it is first used."""
        if function.program is None:
            from openros_script_parse import read
            line, column = function.place
            function.program = read(function.source, menus=self.command, known=function.seen, line=line, column=column, inside=True)
        if isinstance(function.program, ScriptError):
            raise function.program
        return function.program

    def run_block(self, args, name, frame=None):
        """Run the block of an argument. What it gives is a list whose second item is the value of its last command."""
        program, own = self.program(args, name)
        return [None, self.block(program, {**own, **(frame or {})})]

    def call(self, command):
        """$f 1 x=2: run a function with its arguments."""
        node, given = command.args
        function = self.value(node)
        plain, frame = 0, {}
        for key, item in given:
            if key is None:
                plain += 1
                key = str(plain)
            frame[key] = self.value(item)
        if isinstance(function, Later):
            return self.value(function.node)
        if not isinstance(function, Function):
            return NOTHING if given else function
        if self.function_depth >= 128:
            raise LimitError("function call limit exceeded")
        frame["0"] = f"${command.name}" if command.name else ""
        if command.name:
            # A function can call itself by the name it was called by.
            frame.setdefault(command.name, function)
        # A function sees its arguments and the global variables that were declared around it, and no local of its caller.
        caller, line = self.scopes, self.line
        program = self.body(function)
        self.function_depth += 1
        self.outer.append(caller)
        self.scopes = [caller[0], dict.fromkeys(function.seen, GLOBAL_REF)]
        try:
            value = self.block(program, frame)
            return value if function.whole else [None, value]
        except Return as returned:
            return returned.args[0]
        finally:
            self.outer.pop()
            self.scopes, self.line = caller, line
            self.function_depth -= 1

    # Variables.

    def on_local(self, args):
        name, frame = args["name"][1], self.scopes[-1]
        value = self.given(args, "do" if "do" in args else "value", NOTHING)
        if frame.get(name) is not GLOBAL_REF:
            frame[name] = value

    def on_global(self, args):
        name, frame = args["name"][1], self.scopes[-1]
        value = self.given(args, "do" if "do" in args else "value", NOTHING)
        frame.setdefault(name, GLOBAL_REF)
        if "value" in args or "do" in args:
            self.scopes[0][name] = value
        else:
            self.scopes[0].setdefault(name, NOTHING)

    def on_set(self, args):
        node, value, places = args["name"], self.given(args, "do" if "do" in args else "value", NOTHING), []
        while node[:2] == ("op", "->"):
            places.append(self.value(node[3]))
            node = node[2]
        if node[0] != "var":
            raise ScriptError("expected a variable name")
        name = node[1]
        frame = next((frame for frame in reversed(self.scopes[1:]) if name in frame), None)
        if frame is None:
            raise ScriptError(f"unknown variable {name}")
        if places:
            held = [self.scopes[0].get(name, NOTHING) if frame[name] is GLOBAL_REF else frame[name]]
            for place in places[:0:-1]:
                held.append(element(held[-1], place))
            for place in places:
                self.tick()
                old = held.pop()
                value = self.grown(replaced(old, place, value), old, value)
        if frame[name] is GLOBAL_REF:
            self.scopes[0][name] = value
        else:
            frame[name] = value

    # Control.

    def on_if(self, args):
        chosen = "do" if truth(self.value(args["condition"])) else "else"
        return self.run_block(args, chosen) if chosen in args else None

    def loop(self, args, frames, test=None):
        """Run the block of a loop with each frame, or as long as the test holds."""
        result, name = None, "command" if "command" in args else "do"
        program, own = self.program(args, name)
        self.loops += 1
        try:
            for frame in frames:
                self.tick()
                if test and not test():
                    break
                try:
                    result = [None, self.block(program, {**own, **frame})]
                except Continue:
                    continue
                except Break:
                    break
                except LimitError:
                    raise
                except ScriptError:
                    if "on-error" not in args or test:
                        raise
                    result = self.run_block(args, "on-error")
        finally:
            self.loops -= 1
        return result

    def on_while(self, args):
        return self.loop(args, iter(dict, 0), lambda: truth(self.value(args["condition"])))

    def on_for(self, args):
        name, start, end = args["counter"][1], *(whole(self.value(args[key]), key) for key in ("from", "to"))
        step = whole(self.value(args["step"]), "step") if "step" in args else 1 if start <= end else -1
        if not step:
            raise ScriptError("step value of ':for' loop can't be zero")
        return self.loop(args, ({name: at} for at in range(start, end + (1 if step > 0 else -1), step)))

    def on_foreach(self, args):
        *key, name = args["counter"][1]
        value = self.value(args["in"])
        found = (items(value) if isinstance(value, (list, dict)) else [] if value is None or value is NOTHING else [(None, value)])
        return self.loop(args, ({**({key[0]: at} if key else {}), name: item} for at, item in found))

    def on_do(self, args):
        if "if" in args and not truth(self.value(args["if"])):
            return None
        try:
            if "while" not in args:
                return self.run_block(args, "command")
            first = True

            def again():
                nonlocal first
                once, first = first, False
                return once or truth(self.value(args["while"]))

            return self.loop(args, iter(dict, 0), again)
        except LimitError:
            raise
        except ScriptError as exc:
            if "on-error" not in args:
                raise
            known = any("message" in frame for frame in self.scopes[1:])
            # Earlier releases gave the error to the block as $message.
            return self.run_block(args, "on-error", None if known else {"message": exc.message})

    def on_onerror(self, args):
        try:
            self.run_block(args, "in")
        except LimitError:
            raise
        except Return:
            return False
        except ScriptError as exc:
            if "do" in args:
                self.run_block(args, "do", {args["error"][1][0]: str(exc)})
            return True
        return False

    def on_retry(self, args):
        most = whole(self.given(args, "max", 0), "max")
        delay = self.duration(args, "delay") if "delay" in args else 0
        tries = 0
        while True:
            self.tick()
            tries += 1
            try:
                return self.run_block(args, "command")
            except LimitError:
                raise
            except ScriptError:
                if tries == most:
                    if "on-error" in args:
                        return self.run_block(args, "on-error")
                    raise
                self.pause(delay)

    def leave(self, name, way):
        if not self.loops:
            raise fault(f":{name} is not in a loop")
        raise way

    def on_break(self, args):
        self.leave("break", Break)

    def on_continue(self, args):
        self.leave("continue", Continue)

    def on_return(self, args):
        raise Return(self.given(args, "value"))

    def on_nothing(self, args):
        return None

    def on_put(self, args):
        value = self.value(args["message"])
        self.output(self.charge(text(value)))
        return value

    def on_error(self, args):
        raise ScriptError(text(self.value(args["message"])))

    def integer(self, args, name, other):
        """A number that an option of a command is."""
        value = self.given(args, name, other)
        found = number(value)
        if found is None:
            raise ScriptError(f"invalid value {text(value)} for {name}, an integer required", argument=name)
        return found

    def duration(self, args, name):
        """The seconds of a time that is an argument."""
        value = self.value(args[name])
        value = as_time(value) if type(value) is not str or value.strip() else None
        if value is None:
            raise ScriptError(f"invalid time value for argument {name}", argument=name)
        return interval(value) / 10**9

    def on_exit(self, args):
        # Whoever types it leaves before a script runs. In a script it ends that.
        raise Ended("", where="")

    def on_quit(self, args):
        raise Ended("interrupted", where="")

    def on_lock(self, args):
        """The consoles lock themselves. A script has no terminal that it could lock."""

    # The terminal of somebody who waits for this script.

    def screen(self):
        """What draws on the terminal, or None for a script that has none."""
        if not self.shows:
            return None
        import openros_script_terminal as terminal
        return terminal if terminal.present() else None

    def waiting(self, seconds=None):
        """For how long to wait for a key at a time, until the time is up."""
        until = time.monotonic() + seconds if seconds else None

        def wait():
            self.tick()
            left = min(.1, until - time.monotonic()) if until else .1
            return left if left > 0 else None
        return wait

    def on_terminal_cuu(self, args):
        count, screen = self.integer(args, "count", 1), self.screen()
        if screen and 0 < count < 1000:
            screen.write(f"\x1b[{count}A")

    def on_terminal_el(self, args):
        if screen := self.screen():
            screen.write("\x1b[K")

    def on_terminal_style(self, args):
        """The terminals of OpenROS have no colours, and on such a one no style shows."""

    def on_terminal_inkey(self, args):
        seconds, screen = self.duration(args, "timeout") if "timeout" in args else 0, self.screen()
        if not screen:
            raise Ended("interrupted", where="")
        return screen.key(self.waiting(seconds))

    def on_terminal_ask(self, args):
        prompt, text_, name = (text(self.given(args, key, "")) for key in ("prompt", "preinput", "value-name"))
        screen = self.screen()
        try:
            return screen.line(self.waiting(), prompt, name, text_, self.given(args, "sensitive") == "yes") if screen else ""
        except KeyboardInterrupt:
            screen.write("\n")
            raise Ended("", where="") from None

    def on_delay(self, args):
        self.pause(self.duration(args, "delay-time"))

    def on_time(self, args):
        start = time.monotonic_ns()
        self.run_block(args, "command")
        return duration((time.monotonic_ns() - start) // 1000 * 1000)

    # Values.

    def on_len(self, args):
        value = self.value(args["value"])
        return len(value) if isinstance(value, (list, dict)) else len(raw_bytes(value))

    def on_pick(self, args):
        value = self.value(args["counter"])
        if value is None or value is NOTHING or value == "":
            return None
        begin = number(self.given(args, "begin", 0))
        if "end" not in args:
            return self.charge(picked(value, begin))
        end = number(self.value(args["end"]))
        return None if end is None else self.charge(picked(value, begin, end))

    def on_find(self, args):
        after = whole(self.value(args["from"]), "from") if "from" in args else -1
        value = self.value(args["in"])
        return None if value is NOTHING or value == "" else found_at(value, self.given(args, "key"), after)

    def on_toarray(self, args):
        delimiter = text(self.given(args, "delimiter", ","))
        if not delimiter:
            raise ScriptError("value of delimiter should not be shorter than 1", argument="delimiter")
        return self.charge(as_array(self.value(args["value"]), delimiter))

    def on_toid(self, args):
        value = self.value(args["value"])
        s = text(value)
        return typed_word(s, True) if s.startswith("*") and isinstance(typed_word(s, True), ItemId) else None

    def on_tonsec(self, args):
        value = self.value(args["value"])
        if isinstance(value, Duration):
            return interval(value)
        if type(value) not in (int, str):
            return None
        found = number(value)
        if found is None or str(value).startswith(" "):
            found = interval(value) if re.fullmatch(r" *-?\d*\.\d+", value) else None
            if found is None:
                raise ScriptError("invalid value")
            return found
        if not LEAST <= found * 10**9 <= MOST:
            raise ScriptError("value out of range")
        return found * 10**9

    def on_tolf(self, args):
        return self.charge(convert(self.value(args["input"]), transform="lf"))

    def on_tocrlf(self, args):
        return self.charge(convert(self.value(args["input"]), transform="crlf"))

    def on_range(self, args):
        return self.charge(range_values(self.value(args["from"]), self.value(args["to"]), self.given(args, "step")))

    def on_rndnum(self, args):
        low, high = sorted((whole(self.value(args["from"]), "from"), whole(self.value(args["to"]), "to")))
        return low + secrets.randbelow(high - low + 1)

    def on_rndstr(self, args):
        alphabet = text(self.given(args, "from", string.ascii_letters + string.digits))
        length = whole(self.given(args, "length", 16), "length")
        if length > 65536:
            raise ScriptError("afraid to create strings larger than 64kB")
        self.tick(max(length, 0) // 16)
        return "".join(secrets.choice(alphabet) for _ in range(length)) if alphabet else ""

    def on_timestamp(self, args):
        return duration(time.time_ns() + (time.localtime().tm_gmtoff if self.given(args, "use-tz") else 0) * 10**9)

    def on_convert(self, args):
        source, dest, transform = (text(self.given(args, name, other)) for name, other in
                                   (("from", "raw"), ("to", "raw"), ("transform", "none")))
        for name in ("from-scheme", "to-scheme", "transform-scheme"):
            if name in args:
                raise ScriptError(f"{name} is not supported by OpenROS")
        if transform in KEY_TRANSFORMS:
            self.tick(200)
        return self.charge(convert(self.value(args["value"]), source, dest, transform))

    def on_deserialize(self, args):
        return self.charge(serialize(self.value(args["value"]), True, {name: self.value(node) for name, node in args.items()}))

    def on_serialize(self, args):
        result = self.charge(serialize(self.given(args, "value"), False, {name: self.value(node) for name, node in args.items()}))
        if "file-name" not in args:
            return result
        self.ask([":output-file", text(self.value(args["file-name"])), result])
        return None

    def on_parse(self, args):
        from openros_script_parse import read
        source = text(self.value(args["value"]))
        try:
            program = read(source, menus=self.command)
        except ScriptError as exc:
            # The mistake shows when somebody runs it.
            program = exc
        return self.charge(Function(source, program, whole=True))

    # Commands that need the router.

    def on_jobname(self, args):
        return self.ask([":jobname"])

    def on_beep(self, args):
        hz, ns = self.integer(args, "frequency", 1000), 10**8
        if not 20 <= hz <= 20000:
            raise ScriptError("value of frequency out of range (20..20000)", argument="frequency")
        if "length" in args:
            ns = round(self.duration(args, "length") * 10**9)
        if not 40 <= hz <= 12000 or not 10**6 <= ns <= 10**9:
            raise ScriptError("beep requires 40..12000 Hz and 1ms..1s")
        ms = (ns + 999999) // 10**6
        if (not self.tones_left or ms > self.tone_ms_left or ms / 1000 > self.delay
                or time.monotonic() + ms / 1000 > self.until):
            raise LimitError("speaker budget exceeded")
        self.tones_left -= 1
        self.tone_ms_left -= ms
        self.ask([":beep", str(hz), str(ms)])
        self.pause(ms / 1000)

    def on_resolve(self, args):
        self.resolutions_left -= 1
        if self.resolutions_left < 0:
            raise LimitError("DNS lookup limit exceeded")
        return self.ask([":resolve", *(text(self.given(args, name, other)) for name, other in
                                       (("domain-name", ""), ("type", "any"), ("server", ""))),
                         str(whole(self.given(args, "server-port", 53), "server-port"))])

    def on_import(self, args):
        if "from-line" in args:
            self.integer(args, "from-line", 1)
        if "dry-run" in args and text(self.given(args, "verbose", "no")) == "no":
            raise ScriptError("dry-run parameter cannot be used in non-verbose mode")
        words = [name + "=" + (text(self.value(args[name])) if name != "dry-run" else "yes") for name in args if name != "file-name"]
        return self.ask(["/import", text(self.value(args["file-name"])), *words])

    def console(self, name, args):
        """A command of the console that the router serves: /undo, /redo, /lock and the like."""
        return self.ask(["/" + name, *(key if node == ("value", True) else f"{key}={text(self.value(node))}" for key, node in args.items())])

    def on_execute(self, args):
        node = args["script"]
        if "as-string" in args:
            lines = [line.replace("\n", "\r\n") if isinstance(line, Rendered) else line for line in self.captured(node, True)]
            return self.charge(join_strings(lines[:1] + ["\r\n" + line for line in lines[1:]]))
        source = node[2] if node[0] == "code" else text(self.value(node))
        return self.ask([":execute", source, text(self.given(args, "file", ""))])

    def captured(self, node, errors=False):
        """What a script shows, in lines. errors: one that ends it is the last line."""
        if self.capture_depth >= 8:
            raise LimitError("nested output capture limit exceeded")
        lines, size = [], 0

        def emit(line):
            nonlocal size
            self.tick()
            size += len(line) + 2
            if size > MAX_VALUE:
                raise LimitError("captured output too large")
            lines.append(line)

        caller = self.output, self.scopes, self.line, self.loops, self.plain, self.shows
        self.outer.append(self.scopes)
        try:
            if node[0] == "code":
                program, seen = node[1], node[3]
            else:
                from openros_script_parse import read
                program, seen = read(self.charge(text(self.value(node))), menus=self.command), ()
            self.output, self.scopes, self.loops = emit, [self.scopes[0], dict.fromkeys(seen, GLOBAL_REF)], 0
            self.plain = self.shows = False
            self.capture_depth += 1
            try:
                self.block(program)
            except Return as returned:
                emit(text(returned.args[0]))
            finally:
                self.capture_depth -= 1
        except ScriptError as exc:
            if not errors or isinstance(exc, LimitError) and not isinstance(exc, Ended):
                raise
            lines += [str(exc)] if str(exc) else []
        finally:
            self.outer.pop()
            self.output, self.scopes, self.line, self.loops, self.plain, self.shows = caller
        return lines

    def on_grep(self, args):
        before, after = (min(max(whole(self.given(args, name, 0), name), 0), MAX_VALUE) for name in ("before", "after"))
        pattern = text(self.value(args["pattern"]))
        cost = pattern_cost(pattern)
        parts = [part for line in self.captured(args["script"], True) for part in line.splitlines() or [""]]
        windows, count = [], 0
        for at, part in enumerate(parts):
            self.tick(1 + (len(part) + 1) * cost // 64)
            if safe_match(octets(part), octets(pattern)):
                count += 1
                first, stop = max(at - before, 0), min(at + after + 1, len(parts))
                if windows and first <= windows[-1][1]:
                    windows[-1] = (windows[-1][0], stop)
                else:
                    windows.append((first, stop))
        chosen = [parts[at] for start, end in windows for at in range(start, end)]
        if "filename" in args:
            self.ask([":output-file", text(self.value(args["filename"])), "".join(line + "\r\n" for line in chosen)])
        elif "as-array" in args:
            return self.charge(chosen)
        else:
            for part in chosen:
                self.output(self.charge(part))
        return count

    def ask(self, words):
        """Give a command to the router and take its answer."""
        self.commands_left -= 1
        if self.commands_left < 0:
            raise LimitError("command limit exceeded")
        self.charge(words)
        if self.share:
            self.share.sync()
        try:
            value = self.command(words)
            if isinstance(value, Running):
                value = self.follow(value)
            if isinstance(value, EnvironmentQuery):
                value = value.query(self.scopes[0])
            if isinstance(value, StoredScript):
                value = self.nested(value)
        except (OSError, ValueError, RuntimeError) as exc:
            if isinstance(exc, ScriptError):
                raise
            raise ScriptError(str(exc)) from None
        except SubprocessError:
            # Its text has the whole command line, which may name a secret.
            raise ScriptError("failure: a program of the router did not finish") from None
        if self.share:
            self.share.due = 0
        self.tick()
        return self.charge(value)

    def nested(self, script):
        """Run a stored script in this one. It has its own variables, and shares the budgets and the global ones."""
        if self.script_depth >= 8:
            raise LimitError("nested script limit exceeded")
        caller = self.scopes, self.line, self.loops
        self.outer.append(self.scopes)
        self.script_depth += 1
        self.scopes, self.loops = [{} if script.private_globals else self.scopes[0], {}], 0
        try:
            with script.context or nullcontext():
                return _interpret(self, self.charge(script.source))
        except Return as returned:
            return returned.args[0]
        finally:
            self.outer.pop()
            self.scopes, self.line, self.loops = caller
            self.script_depth -= 1

    def follow(self, running, put=None):
        """Run a command that shows what it finds as it goes. On a console it lasts until it is interrupted."""
        console = self.capture_depth
        seen = time.monotonic()

        def alive():
            nonlocal seen
            if console:
                self.until += time.monotonic() - seen
                seen = time.monotonic()
            self.tick(0)
            return True

        return running.show(put or (self.output if console else lambda line: None), alive)

    # Commands of the menus.

    def device(self, command, taken):
        """Run a command of a menu. Its arguments are texts, and the menu knows what they mean."""
        verb, path = command.name, command.path
        if path == ("log",) and verb in ("info", "warning", "error", "debug"):
            return self.log(command)
        head = ["/" + path[0], *path[1:]] if path else ["/"]
        words, controls, callback, destination, condition = [], {}, None, None, None
        sampling = verb in SAMPLE_VERBS
        for key, node in command.args:
            if key in ("where", "find"):
                condition = key, node
                continue
            if key == "do" and sampling:
                callback = self.program({key: node}, key)
                continue
            if node is None and not (verb == "print" and key == "file"):
                # A name with nothing after it is an argument that was not given. An empty text is written "".
                continue
            word = "" if node is None else node[1] if node[0] == "word" else self.charge(text(self.value(node), ","))
            if key is None:
                # A name with an equals sign in it is no property.
                words.append("numbers=" + word if "=" in word and node[0] != "word" and verb in ITEM_VERBS else word)
                continue
            if verb == "get" and key in ("number", "numbers"):
                words.insert(0, "numbers=" + word if "=" in word else word)
                continue
            if sampling and key == "once":
                words += ["once"] if word in ("yes", "true") else []
            elif (sampling or verb == "print") and key in ("interval", "duration"):
                controls[key] = word
            elif verb == "print" and key == "file":
                if not word:
                    raise ScriptError("expected one print output filename")
                destination = word if word.lower().endswith(".txt") else word + ".txt"
            else:
                words.append(f"{key}={word}")
        if verb == "print":
            for follow in ("follow", "follow-only"):
                if follow in words:
                    words.remove(follow)
                    controls["follow"] = follow
        argv = [*head, verb] if path else ["/" + verb]
        try:
            if condition:
                found = self.chosen(condition[1], head)
                if isinstance(found, bool):
                    if verb == "find":
                        return self.ask([*argv, *words]) if found else []
                    words += [] if found else ["where", ".id=*FFFFFFFFF"]
                elif verb == "find" and found and isinstance(found[0], ItemId):
                    return found
                elif found and isinstance(found[0], ItemId):
                    words.append("from=" + ",".join(found))
                else:
                    words += [*([] if condition[0] == "find" else ["where"]), *found]
            argv += words
            if controls or sampling and "once" not in words:
                return self.watch(argv, verb, controls, callback, destination)
            result = self.ask(argv)
        except ScriptError as exc:
            raise self.placed(exc, command, words) from None
        if callback:
            self.readings(callback, result, argv)
        # A count is shown, and no file is made for it.
        if destination is not None and not isinstance(result, Counted):
            return self.keep(result, destination, "append" in words)
        return self.shown(result, verb, words, taken)

    @staticmethod
    def value_fault(message, command, words):
        """The property a message is about, and what the console says instead of it. The console reads some values itself and
        names the place of a wrong one. A value that may be of several kinds gives several errors, each with its command.
        None and None for any other message."""
        if command.kind != "menu":
            return None, None
        from openros_engine import refusals, refused
        menu = "/".join(command.path)
        for (key, node), (_, start, end) in zip(command.args, command.places):
            if key and node and node[0] == "word" and re.match("[A-Za-z]", node[1]) and command.text.src[end - 1] != '"' and \
                    (found := refused(menu, key, node[1], console=True)) and refused(menu, key, node[1]) == message:
                sign = re.fullmatch(r"expected (?:value of (download-)|(\W)).*", found[0])
                if sign and (sign[2] or "/") in node[1]:
                    # The console is content with the form of it. The menu is not with a part.
                    continue
                start = command.text.src.index("=", start) + 1
                while command.text.src[start] in " \t":
                    start += 1
                return key, f"{found[0]} {command.text.place(start + found[1])}"
        about = next((key for key, equals, value in (word.partition("=") for word in words)
                      if equals and refused(menu, key, value) == message), None)
        if about and "\n" in message:
            if refusals(menu)[about][5]:
                message = "\r\n".join(
                    line if line.endswith(":") else str(ScriptError(line, command.line, command.title(), (COMPLAINT.match(line.strip()) or (0, None))[1]))
                    for line in message.split("\r\n"))
                message = str(ScriptError(message, command.line, command.title(), COMPLAINT.match(message)[1]))
            return about, message
        return about, None

    @staticmethod
    def item_fault(message, command, words):
        """What the console says about an item or a property that is not there, by what the menu said. None for another
        message."""
        found = re.fullmatch(r"no such item \((.*)\)", message, re.S)
        if found and command.name == "get" and found[1].startswith("value-name="):
            return "missing value(s) of argument(s) number"
        if found:
            if found[1].startswith("*") or found[1] == "4":
                return "no such item (4)"
            first = command.args[0] if command.args else (0, 0)
            if first[0] is None and first[1][0] == "word" and not re.fullmatch(r"[\d,]*", first[1][1]):
                from openros_engine import menus
                menu = menus().get("/".join(command.path))
                if menu and not menu["single"] and not menu.get("name"):
                    # Items without a name are only known by their number.
                    return f"syntax error {command.text.place(command.places[0][1])}"
            return "no such item"
        if message == "get takes one item and at most one property":
            from openros_engine import menus
            taken = 1 if menus().get("/".join(command.path), {}).get("single") else 2
            if len(words) > taken:
                word = words[taken].partition("=")[0]
                return f"bad parameter {word} {command.place_of(word) or ''}".rstrip()
            return "invalid internal item number" if words and "," in words[0] else "no such item"
        if message == "script not found":
            return "no such item" if words else "missing value(s) of argument(s) number"
        if message == "syntax error, a negated condition needs where":
            return f"syntax error {command.text.place(command.places[-1][1])}"
        if message.startswith("bad parameter ") and command.args and command.args[-1][0] == "find":
            first = re.compile(r'[\w.-]+ *[!<>=~]+ *(?:"(?:\\.|[^"\\])*"|[^\s\])}]*)').match(command.text.src, command.places[-1][1])
            return f"{message} {command.text.place(first.end() if first else command.places[-1][2])}"
        bare = [node[1] for key, node in command.args if key is None and node and node[0] == "word"]
        if message.startswith("unexpected argument ") and message[20:] in bare:
            from openros_engine import menus
            takes = menus().get("/".join(command.path), {}).get("args", {}).get(command.name, ())
            if any(name.startswith(message[20:]) for name in takes):
                # The command has it, and it needs a value.
                return f"expected end of command {command.place_of(message[20:], True) or ''}".rstrip()
            return "bad parameter " + message[20:]
        if command.name == "export" and message.startswith("expected export ["):
            word = next((word for word in words if "=" not in word and word not in EXPORTS), None)
            return word and f"bad parameter {word} {command.place_of(word) or ''}".rstrip()
        found = re.fullmatch(r"(input does not match any value of [\w.-]+) \(.*\)", message, re.S)
        if found:
            return found[1]
        found = re.fullmatch(r"invalid value for argument ([\w.-]+)", message)
        if found:
            from openros_engine import menus
            prop = menus().get("/".join(command.path), {"props": {}})["props"].get(found[1], {})
            return f"invalid time value for argument {found[1]}" if prop.get("k") == "time" else None
        if command.name == "get" and message.startswith("unknown property ") or \
                command.name == "unset" and message.startswith("unknown parameter "):
            return "input does not match any value of value-name"
        return None

    def placed(self, exc, command, words=()):
        """Say where in the text the word is that a menu does not know, and which argument has a wrong value."""
        if exc.where is not None:
            return exc
        key, message = self.value_fault(exc.message, command, words)
        message = message or self.item_fault(exc.message, command, words)
        if message is None:
            message = exc.message
        elif "(line " in message or "\n" in message:
            return type(exc)(message, command.line, "")
        else:
            exc = type(exc)(message)
        if message.startswith("bad parameter ") and "(line " not in message:
            place = command.place_of(message[14:])
            if place:
                return type(exc)(f"{message} {place}", command.line, "")
        if message.startswith("missing value(s) of argument(s)"):
            return type(exc)("Script Error: " + message)
        found = COMPLAINT.match(message)
        return type(exc)(message, argument=found[1] if found else key) if found or key else exc

    def log(self, command):
        """/log info and the others."""
        found = [node for key, node in command.args if key in (None, "message")]
        if not found:
            raise fault("missing value(s) of argument(s) message")
        if len(command.args) > 1 or found[0] is None:
            raise ScriptError("expected one message")
        return self.ask([":log", command.name, text(self.value(found[0]))])

    def shown(self, result, verb, words, taken):
        """Show the listing a command gives, and return what is its value."""
        console = self.capture_depth
        if isinstance(result, Counted):
            listing = getattr(result, "listing", None)
            if console:
                # Groups are shown in place of the count, with an empty line after them.
                self.output(self.charge(str(int(result)) if listing is None else listing + ("\n" if taken else "")))
            return result
        if verb == "export" and isinstance(result, str):
            if result:
                self.output(self.charge(text(result)))
            return None
        if isinstance(result, Rendered):
            if result and console:
                self.output(self.charge(result))
            return None
        if verb == "print" and "as-value" not in words and not taken and result is not None:
            for row in (result if isinstance(result, list) else [result]) if console else ():
                self.output(self.charge(text(row)))
            return None
        return result

    def keep(self, result, destination, append):
        """Write a listing into a file."""
        if isinstance(result, Rendered):
            # A listing goes under a heading of its own, after what the file holds when append says so.
            self.ask([":output-file", destination, str(result), "listing-append" if append else "listing"])
            return None
        rows = result if isinstance(result, list) else [result]
        self.ask([":output-file", destination, self.charge("".join(text(row) + "\r\n" for row in rows))])
        return None

    def readings(self, callback, result, argv):
        """Run the block of a monitor with the values of each interface. What goes wrong in it stays in it."""
        if isinstance(result, Rendered):
            rows = getattr(result, "rows", None)
            if rows is None and "as-value" not in argv:
                # This listing does not carry its values.
                result = self.ask([*argv, "as-value"])
        if not isinstance(result, Rendered):
            rows = result if isinstance(result, list) else [result]
        program, own = callback
        for row in rows or ():
            if not isinstance(row, dict):
                raise ScriptError("expected monitor samples")
            try:
                self.block(program, {**own, **row})
            except LimitError:
                raise
            except (Continue, Return, ScriptError):
                continue
            except Break:
                break

    def watch(self, argv, verb, controls, callback, destination):
        """Bound repeated reads to this job's existing sample and delay budgets."""
        following = controls.get("follow")
        if verb != "print":
            if "once" in argv:
                raise ScriptError("once cannot be combined with repeated samples")
            argv = [*argv, "once"]
        every = nanoseconds(controls.get("interval", "1s"))
        if every < 100_000_000:
            raise ScriptError("minimum monitoring interval is 100ms")
        if "duration" in controls:
            window = nanoseconds(controls["duration"])
            if window <= 0:
                raise ScriptError("duration must be positive")
            count = (window + every - 1) // every
            if count > self.monitor_samples or (count - 1) * every > int(self.delay * 10**9):
                raise LimitError("requested samples exceed the script budget")
        else:
            # RouterOS allows open-ended follow commands. A script gets at
            # most its remaining window, including one immediate read.
            count = min(self.monitor_samples, 1 + int(self.delay * 10**9) // every)
            window = count * every
        if not count:
            raise LimitError("monitoring sample limit exceeded")
        started = time.monotonic_ns()
        previous, lines, last = {}, [], None
        as_value = "as-value" in argv
        for index in range(count):
            self.tick()
            if index:
                wait = max(0, started + index * every - time.monotonic_ns())
                if time.monotonic_ns() - started >= window:
                    break
                if wait:
                    self.pause(wait / 10**9)
            if self.monitor_samples <= 0:
                raise LimitError("monitoring sample limit exceeded")
            self.monitor_samples -= 1
            snapshot = self.ask(argv)
            rows = snapshot if isinstance(snapshot, list) else [snapshot]
            if following:
                current = {}
                changed = []
                for position, row in enumerate(rows):
                    key = row.get(".id", position) if isinstance(row, dict) else position
                    if previous.get(key, NOTHING) != row and (index or following == "follow"):
                        changed.append(row)
                    current[key] = row
                previous, rows = current, changed
            if as_value:
                last = rows if following else snapshot
                continue
            if callback:
                self.readings(callback, snapshot, argv)
            for row in rows:
                shown = self.charge(text(row))
                if destination is None:
                    self.output(shown)
                else:
                    lines.append(shown + "\r\n")
        if destination is not None:
            self.ask([":output-file", destination, self.charge("".join(lines))])
        return last

    # Conditions.

    def chosen(self, node, head):
        """What a menu is asked for a condition: its words, whether it holds for all items or none, or the items."""
        names = getattr(self.command, "properties", lambda path: ())([part.strip("/") for part in head])
        found = self.terms(node, names)
        if found is not None and (isinstance(found, bool) or len(found) <= 90):
            return found
        # A condition that works something out of the properties is looked at item by item.
        rows, chosen = self.ask([*head, "print", "as-value"]), []
        for row in rows if isinstance(rows, list) else [rows]:
            self.tick()
            self.scopes.append({**dict.fromkeys(names, NOTHING), **row})
            try:
                if self.holds(node):
                    chosen.append(ItemId(row[".id"]))
            finally:
                self.scopes.pop()
        return chosen or False

    def holds(self, node):
        """Whether an item is meant. An error means that it is not."""
        try:
            value = self.value(node)
        except LimitError:
            raise
        except ScriptError:
            return False
        return not (value is None or value is False or value is NOTHING)

    def terms(self, node, names):
        """The words a menu takes for a condition, or whether it always or never holds. None when it takes no such one."""
        if not depends(node, names):
            return self.holds(node)
        kind = node[0]
        if kind == "prop":
            return [node[1]]
        if kind == "group":
            found = self.terms(node[1], names)
            return ["(", *found, ")"] if isinstance(found, list) else found
        if kind == "not":
            found = self.terms(node[1], names)
            if isinstance(found, bool):
                return not found
            return found and (["!" + found[0]] if node[1][0] == "prop" else ["!", *found] if found[0] == "(" else ["!", "(", *found, ")"])
        if kind == "op":
            _, sign, left, right = node
            if sign in ("and", "or", " "):
                sides = [self.terms(side, names) for side in (left, right)]
                if None in sides:
                    return None
                ends = sign == "or"
                if ends in sides:
                    return ends
                sides = [side for side in sides if isinstance(side, list)]
                if len(sides) < 2:
                    return sides[0] if sides else not ends
                if not ends:
                    sides = [["(", *side, ")"] if "or" in side and side[0] != "(" else side for side in sides]
                return [*sides[0], "or" if ends else "and", *sides[1]]
            if left[0] == "prop" and not depends(right, names):
                if sign in ("=", "!=", "<", ">", "<=", ">=", "~", "in"):
                    try:
                        value = self.value(right)
                    except LimitError:
                        raise
                    except ScriptError:
                        return False
                    if not isinstance(value, (list, dict)):
                        return [left[1], "in", text(value)] if sign == "in" else [left[1] + sign + text(value)]
                return None
        return None

    # Files.
    # How many lines of a file go to the router together.
    TOGETHER = 500

    def several(self, commands, at):
        """Give new items that a file lists one after the other to the router at once. Returns how many it took and how many
        it got. A list of thousands of addresses would take minutes one by one."""
        take, first, lines = getattr(self.command, "several", None), commands[at], []
        if take is None or first.kind != "menu" or first.name != "add":
            return 0, 0
        head = ["/" + first.path[0], *first.path[1:], "add"]
        for command in commands[at:at + self.TOGETHER]:
            if (command.kind, command.name, command.path) != ("menu", "add", first.path) or command.refusal or any(
                    key in (None, "where", "find") or node is None or node[0] not in ("word", "value") for key, node in command.args):
                break
            lines.append([*head, *(f"{key}={node[1] if node[0] == 'word' else text(node[1], ',')}" for key, node in command.args)])
        if len(lines) < 3 or len(lines) >= self.commands_left:
            return 0, 0
        self.line = first.line
        self.charge(lines)
        if self.share:
            self.share.sync()
        done = take(lines)
        if self.share:
            self.share.due = 0
        self.commands_left -= done
        self.tick(1 + 2 * done)
        return done, len(lines)

    def import_file(self, source, mode):
        """Run a file of commands. With verbose each command is shown before it runs, and one by one is looked at."""
        from openros_script_parse import statements
        known = [name for name, value in self.scopes[-1].items() if value is GLOBAL_REF]
        verbose, count, source = mode.verbose == "yes", 0, source + "\n"
        if not verbose and mode.verbose != "progress" and not mode.dry:
            found = statements(source, self.command, known)
            wrong = next((exc for _, _, _, exc in found if exc), None)
            if wrong:
                raise fault(wrong.message)
            if mode.start > 1:
                self.output("Warning: from-line parameter does not work for non-verbose import")
            plain, self.plain = self.plain, False
            try:
                commands, at, alone = [command for commands, *_ in found for command in commands], 0, 0
                while at < len(commands):
                    if at >= alone:
                        done, tried = self.several(commands, at)
                        at, alone = at + done, at + tried
                        if done:
                            continue
                    self.step(commands[at])
                    at += 1
            except LimitError:
                raise
            except ScriptError as exc:
                message = str(exc)
                raise ScriptError(message if message.startswith("Script Error: ") else "Script Error: " + message) from None
            finally:
                self.plain = plain
            if self.capture_depth:
                self.output("Script file loaded and executed successfully")
            return True
        shown = source.replace("\r\n", "\n").split("\n")

        def show(note=""):
            """The lines of a part of the file, with their numbers."""
            self.output(self.charge(f"#line {first}" + (f"..{last}" if last > first else "") + note))
            if not note:
                self.output(self.charge(Rendered("\n".join(shown[first - 1:last]))))

        found = ""
        for commands, first, last, wrong in statements(source, self.command, known, again=mode.dry):
            # Reading goes one line end beyond the file, which has no line there.
            last = min(last, len(shown) - 1)
            skipped = last < mode.start
            if verbose:
                show(", skip" if skipped else "")
            if skipped:
                continue
            if mode.dry:
                for at, exc in enumerate([wrong] if wrong else refusals(commands)):
                    count, found = count + 1, found or str(exc)
                    if not at and not verbose:
                        show()
                    self.output(self.charge(str(exc)))
                continue
            try:
                if wrong:
                    raise wrong
                for command in commands:
                    self.step(command)
            except LimitError:
                raise
            except ScriptError as exc:
                if not verbose:
                    show()
                raise ScriptError("Script Error: " + exc.message.removeprefix("Script Error: "), last, "") from None
        if mode.dry:
            if count:
                over = ScriptError(f"Script Error: found {count} error(s) in import file", self.line, "")
                # For who does not see the others.
                over.first = "Script Error: " + found
                raise over
            self.output("No syntax errors found in the import file")
        return True


ITEM_VERBS = frozenset("set remove enable disable get comment unset move reset edit".split())


def depends(node, names):
    """Whether an expression uses a property of the items, by itself or as a variable."""
    if isinstance(node, (tuple, list)):
        if node and node[0] == "prop":
            return True
        if len(node) == 2 and node[0] == "var":
            return node[1] in names
        return any(depends(part, names) for part in node)
    if isinstance(node, dict):
        return any(depends(part, names) for part in node.values())
    commands = getattr(node, "commands", None)
    if commands is not None:
        return any(depends(command.args, names) for command in commands)
    return False


def nested(commands):
    """Some commands, and every command in their blocks and brackets."""
    pending = list(commands)
    while pending:
        node = pending.pop(0)
        if isinstance(node, (tuple, list)):
            pending[:0] = node
        elif isinstance(node, dict):
            pending[:0] = node.values()
        elif hasattr(node, "commands"):
            pending[:0] = node.commands
        elif hasattr(node, "refusal"):
            yield node
            pending.insert(0, node.args)


def refusals(commands):
    """The names in some commands that nothing knows, those in their blocks included."""
    for node in nested(commands):
        if node.refusal:
            yield ScriptError(node.refusal, node.line, "")


class Lasting(Interpreter):
    """A script that goes on until it ends or is stopped, as the tasks of a terminal do. Its budgets come back as time
    passes, so one that is too busy waits instead of failing."""
    # What there is at most, and what comes back in a second.
    BUDGETS = {"steps": (5000000, 200000), "commands_left": (20000, 500), "resolutions_left": (64, 4),
               "tones_left": (8, 4), "tone_ms_left": (2000, 1000)}
    FOREVER = 100 * 365 * 86400
    # What is told, and when, that the script goes on for longer than others can wait.
    release, HOLD = None, 10
    # What is told that the script waits for something, as others may start meanwhile.
    waits = None

    def __init__(self, *args, **controls):
        super().__init__(*args, **controls)
        self.began = self.filled = time.monotonic()
        self.delay, self.until, self.monitor_samples = self.FOREVER, self.began + self.FOREVER, 1 << 40

    def on_delay(self, args):
        if self.waits:
            self.waits()
        super().on_delay(args)

    def tick(self, cost=1):
        self.steps -= cost
        while True:
            now = time.monotonic()
            if now - self.filled >= .05:
                for name, (most, rate) in self.BUDGETS.items():
                    setattr(self, name, min(most, getattr(self, name) + rate * (now - self.filled)))
                self.filled = now
                if self.release and now - self.began > self.HOLD:
                    self.release()
                    self.release = None
                if self.share and now >= self.share.due:
                    self.share.sync()
            if self.cancel and self.cancel():
                raise LimitError("script job cancelled", self.line)
            if all(getattr(self, name) >= 1 for name in self.BUDGETS):
                break
            time.sleep(.05)
        if len(self.scopes) > 512:
            raise LimitError("script execution limit exceeded", self.line)


def _interpret(runtime, source, known=(), menu=()):
    try:
        mode = getattr(source, "file_import", None)
        if isinstance(mode, ImportMode):
            result = runtime.import_file(source, mode)
        elif isinstance(source, Call):
            result = runtime.called(source, source.given)
        else:
            from openros_script_parse import read
            result = None
            for command in read(source, menus=runtime.command, known=known, menu=menu).commands:
                result = runtime.step(command)
        runtime.tick()
        return result
    except RecursionError:
        raise LimitError("recursion limit exceeded", runtime.line) from None


def validate(source, command=None):
    """Check syntax, including untaken blocks. Never run device commands. command: the adapter, which knows the
    commands that only some menus have."""
    from openros_script_parse import read
    read(source, menus=command)


def run(source, command, globals=None, *, output=print, max_steps=10000000, max_delay=None, max_seconds=60,
        cancel=None, console=False, event_fields=None, lasting=False, plain=False, declared=None,
        menu=(), release=None, waits=None, share=None):
    """Run a script and return :return or the final statement's value.

    The adapter accepts already-tokenized arguments and returns values or
    raises ValueError. The caller owns authorization and command timeouts.
    Globals are updated on successful completion, without functions.
    plain: somebody typed it, and errors show without the command they come from.
    declared: the global variables that earlier lines of a console declared, a set this run adds to.
    menu: the menu the console is in.
    lasting: the script has no end of its own, and whoever runs it can stop it.
    release: what to call when a lasting script holds others up for too long.
    event_fields: the variables of an event. The script itself sees them, and nothing that it calls does.
    waits: what to call when a lasting script waits for something.
    share: gives the global variables instead, and keeps them equal with those of the scripts that run at the same time.
    """
    shared = globals if globals is not None else {}
    runtime = (Lasting if lasting else Interpreter)(command, shared, output, max_steps,
                                                    max_seconds if max_delay is None else max_delay, max_seconds, cancel=cancel)
    runtime.release, runtime.waits = release, waits
    runtime.capture_depth, runtime.plain, runtime.shows = int(console), plain, console and output is print
    known = set(declared or ())
    runtime.scopes[-1].update(dict.fromkeys(known, GLOBAL_REF))
    if share:
        share.join(runtime.scopes[0])
        runtime.share = share
    if event_fields is not None:
        # Bind typed data directly. In particular DHCP values never enter the
        # parser, process arguments, persisted globals, or a nested evaluator.
        runtime.scopes[-1].update(runtime.charge(dict(event_fields)))
        known |= set(event_fields)
    try:
        result = _interpret(runtime, source, known, menu)
    except Return as returned:
        result = returned.args[0]
        if console:
            output(text(result))
    except Ended as exc:
        if str(exc):
            raise
        result = None
    finally:
        if declared is not None:
            declared.update(name for name, value in runtime.scopes[1].items() if value is GLOBAL_REF)
        if share:
            # What it set until then stays, also when it ends with an error.
            failed = sys.exc_info()[0]
            try:
                share.sync()
            except (ValueError, OSError):
                if not failed:
                    raise
    if globals is not None:
        def data_only(item):
            raise TypeError("unsupported global value")

        values = {k: v for k, v in runtime.scopes[0].items()
                  if v is not NOTHING and not isinstance(v, Function)}
        bounded(values)
        try:
            json.dumps(values, default=data_only, allow_nan=False)
        except (TypeError, ValueError):
            raise ScriptError("globals must contain data only", runtime.line) from None
        shared.clear()
        shared.update(values)
    return None if result is NOTHING else result
