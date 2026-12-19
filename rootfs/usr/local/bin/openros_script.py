# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bounded RouterOS-style scripting. All device access goes through command(words).

The caller supplies an authorized command adapter with its own timeout. No
substituted value is re-tokenized as commands, except by the explicit :parse
builtin, which uses the same parser, permissions and budget as its caller.
"""
from __future__ import annotations

import base64
from contextlib import nullcontext
import csv
import hashlib
import hmac
from dataclasses import dataclass
from decimal import Decimal
from functools import lru_cache
from io import StringIO
import ipaddress
import json
import math
import re
import secrets
import string
import time
from urllib.parse import quote_from_bytes, unquote_to_bytes


class ScriptError(ValueError):
    def __init__(self, message, line=None):
        self.message = str(message)
        self.line = line
        super().__init__(f"line {line}: {message}" if line else str(message))


class LimitError(ScriptError):
    """Resource limits cannot be intercepted by a script error handler."""


class Return(Exception):
    pass


class Break(Exception):
    pass


class Continue(Exception):
    pass


@dataclass
class Token:
    kind: str
    raw: str
    line: int
    spaced: bool
    body: object = None


@dataclass
class Function:
    body: list
    source: str = ""


class Address(str):
    pass


class Duration(str):
    pass


class ItemId(str):
    pass


class Octets(str):
    """Lossless raw conversion result for payloads that are not UTF-8 text."""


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
MAX_VALUE = 65536
PAIRS = {"(": ")", "[": "]", "{": "}"}
OPERATORS = ("->", "!=", "!~", "<=", ">=", "&&", "||", "<<", ">>", "==")
PREC = {
    ",": 1, "or": 2, "||": 2, "and": 3, "&&": 3, "=": 4, "==": 4, "!=": 4,
    "<": 4, ">": 4, "<=": 4, ">=": 4, "in": 4, "~": 4, "!~": 4, "|": 5, "^": 6,
    "&": 7, "<<": 8, ">>": 8, ".": 9, "+": 10, "-": 10, "*": 11, "/": 11,
    "%": 11, "->": 13,
}
SAMPLE_VERBS = {"monitor","monitor-traffic","monitor-slaves"}
VERBS = SAMPLE_VERBS | set(("add set remove enable disable move make-static reset-alert edit reset print export import "
             "get find read run run-file save load update start stop restart flush unset renew release comment "
             "reboot shutdown reset-configuration ping traceroute fetch scan backup").split())
ROOT_COMMANDS = set((
    "global local set put return do onerror retry if for foreach while break continue beep "
    "error delay parse execute grep convert serialize deserialize jobname len find pick "
    "range rndnum rndstr resolve nothing time timestamp typeof toarray tobool toid "
    "toip toip6 tonum tostr totime tonsec tocrlf tolf environment"
).split())
ROOT_MENUS = set("system interface ip ipv6 routing queue mpls disk file log tool ppp port caps-man iot openflow dude app".split())
CLOCK = re.compile(r"(?:(\d{1,5})w)?(?:(\d{1,5})d)?(\d{1,4}):([0-5]\d)(?::([0-5]\d(?:\.\d{1,9})?))?")
ATOM = re.compile(
    r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]+)?|"
    r"(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]+)?|"
    + CLOCK.pattern + r"(?![:0-9a-fA-F])|"
    r"(?:[0-9]{1,19}(?:\.[0-9]{1,9})?(?:ms|us|ns|[wdhms]))+(?![A-Za-z0-9_])|"
    r"(?:[0-9A-Fa-f]*:){2,}[0-9A-Fa-f:]*(?:/[0-9]+)?|"
    r":[a-zA-Z][a-zA-Z0-9_-]*|[a-zA-Z0-9_]+"
)


class Lexer:
    def __init__(self, source):
        if not isinstance(source, str):
            raise ScriptError("expected script text")
        if len(source) > 262144:
            raise LimitError("script too large")
        self.src = source.replace("\r\n", "\n").replace("\r", "\n")
        self.i = 0
        self.line = 1

    def escape(self):
        self.i += 1
        if self.i == len(self.src):
            raise ScriptError("unfinished escape", self.line)
        c = self.src[self.i]
        self.i += 1
        if c == "\n":
            self.line += 1
            return ""
        if c in "0123456789ABCDEF" and self.i < len(self.src) and self.src[self.i] in "0123456789ABCDEF":
            self.i += 1
            return Octets(chr(int(self.src[self.i - 2:self.i], 16)))
        return {"n": "\n", "r": "\r", "t": "\t", "a": "\a", "b": "\b", "f": "\f",
                "v": "\v", "_": " "}.get(c, c)

    def variable(self, depth, spaced):
        start, line = self.i, self.line
        self.i += 1
        c = self.src[self.i:self.i + 1]
        if c in ("(", "["):
            self.i += 1
            body = self.tokens(PAIRS[c], depth + 1)
            return Token(c, self.src[start:self.i], line, spaced, body)
        if c == '"':
            self.i += 1
            parts = []
            while self.i < len(self.src) and self.src[self.i] != '"':
                if self.src[self.i] == "\\":
                    parts.append(self.escape())
                else:
                    parts.append(self.src[self.i])
                    self.line += int(self.src[self.i] == "\n")
                    self.i += 1
            if self.i == len(self.src):
                raise ScriptError("unterminated variable name", line)
            name = join_strings(parts)
            self.i += 1
        else:
            while self.i < len(self.src) and (self.src[self.i].isalnum() or self.src[self.i] == "_"):
                self.i += 1
            name = self.src[start + 1:self.i]
        if not name:
            raise ScriptError("expected variable name after $", line)
        return Token("var", self.src[start:self.i], line, spaced, name)

    def quoted(self, depth):
        self.i += 1
        parts, literal = [], []
        while self.i < len(self.src):
            c = self.src[self.i]
            if c == "\\":
                literal.append(self.escape())
            elif c == "$":
                parts.append(join_strings(literal))
                literal.clear()
                parts.append(self.variable(depth, False))
            else:
                self.i += 1
                if c == '"':
                    return parts + [join_strings(literal)]
                if c == "\n":
                    self.line += 1
                literal.append(c)
        raise ScriptError("unterminated string", self.line)

    def tokens(self, end="", depth=0):
        if depth > 48:
            raise LimitError("nesting limit exceeded", self.line)
        tokens, spaced = [], True
        while self.i < len(self.src):
            start, line = self.i, self.line
            c = self.src[start]
            if c in ")]}":
                if c != end:
                    raise ScriptError(f"unexpected {c}", line)
                self.i += 1
                return tokens
            if c == "#":
                self.i = self.src.find("\n", self.i)
                if self.i < 0:
                    self.i = len(self.src)
                continue
            if c in "\n;":
                self.line += int(c == "\n")
                self.i += 1
                if end != ")" or c == ";":
                    tokens.append(Token("end", c, line, True))
                spaced = True
                continue
            if c.isspace():
                self.i += 1
                spaced = True
                continue
            body, kind = None, "word"
            if c in PAIRS:
                self.i += 1
                body, kind = self.tokens(PAIRS[c], depth + 1), c
            elif c == '"':
                body, kind = self.quoted(depth), "string"
            elif c == "$":
                tokens.append(self.variable(depth, spaced))
                spaced = False
                continue
            elif c == "\\":
                body, kind = self.escape(), "literal"
                if not body:
                    spaced = True
                    continue
            else:
                atom = ATOM.match(self.src, self.i)
                if atom:
                    self.i = atom.end()
                else:
                    self.i += 2 if self.src[self.i:self.i + 2] in OPERATORS else 1
            tokens.append(Token(kind, self.src[start:self.i], line, spaced, body))
            spaced = False
        if end:
            raise ScriptError(f"missing closing {end}", self.line)
        return tokens


def statements(tokens):
    statement = []
    for token in tokens:
        if token.kind == "end":
            if statement:
                yield statement
                statement = []
        else:
            statement.append(token)
    if statement:
        yield statement


def words(tokens):
    groups = []
    for token in tokens:
        if token.spaced or not groups:
            groups.append([])
        groups[-1].append(token)
    return groups


def items(value):
    if isinstance(value, dict):
        def order(key):
            s = str(key)
            return (0, int(s)) if re.fullmatch(r"0|[1-9][0-9]{0,17}", s) else (1, s)
        return [(order(k)[1], value[k]) for k in sorted(value, key=order)]
    if isinstance(value, list):
        return list(enumerate(value))
    raise ScriptError("expected an array")


def bounded(value, depth=0, remaining=MAX_VALUE):
    """Bound both nested containers and expanded data, including repeated references."""
    if depth > 24 or remaining < 0:
        raise LimitError("value limit exceeded")
    if isinstance(value, (list, dict)):
        remaining -= len(value)
        for key, child in (value.items() if isinstance(value, dict) else enumerate(value)):
            remaining = bounded(child, depth + 1, remaining - len(str(key)))
    elif isinstance(value, int) and not -(1 << 63) <= value < (1 << 63):
        raise ScriptError("integer overflow")
    elif isinstance(value, float) and not math.isfinite(value):
        raise ScriptError("invalid number")
    elif isinstance(value, str):
        if re.search(r"[\ud800-\udfff]", value):
            raise ScriptError("invalid Unicode scalar")
        remaining -= len(value)
    elif isinstance(value, Function):
        remaining -= len(value.source.encode())
    elif not (value is None or value is NOTHING or isinstance(value, (int, float))):
        raise ScriptError("unsupported value type")
    if remaining < 0:
        raise LimitError("value limit exceeded")
    return remaining


def text(value, sep=";"):
    if value is None or value is NOTHING:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return sep.join(("" if isinstance(k, int) else f"{k}=") + text(v, sep) for k, v in items(value))
    if isinstance(value, Function):
        return "(function)"
    if isinstance(value, Octets):
        return value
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
        return "code"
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
    value = text(value)
    if value.startswith("-"):
        if value.startswith("--"):
            raise ScriptError("invalid duration")
        return -nanoseconds(value[1:])
    clock = CLOCK.fullmatch(value)
    if clock:
        w, d, h, m, s = clock.groups("0")
        return (int(w)*604800 + int(d)*86400 + int(h)*3600 + int(m)*60)*10**9 + int(Decimal(s)*10**9)
    units = {"w": 604800*10**9, "d": 86400*10**9, "h": 3600*10**9, "m": 60*10**9,
             "s": 10**9, "ms": 10**6, "us": 1000, "ns": 1, "": 10**9}
    total, i = 0, 0
    for m in re.finditer(r"(\d{1,19}(?:\.\d{1,9})?)(ms|us|ns|[wdhms])?", value):
        if m.start() != i:
            raise ScriptError("invalid duration")
        total += int(Decimal(m[1]) * units[m[2] or ""])
        i = m.end()
    if not value or i != len(value):
        raise ScriptError("invalid duration")
    return total


def seconds(value):
    return nanoseconds(value) / 10**9


def duration(ns):
    if ns < 0:
        return Duration("-" + duration(-ns))
    if ns >= 1 << 63:
        raise ScriptError("time overflow")
    sec, fraction = divmod(ns, 10**9)
    weeks, sec = divmod(sec, 604800)
    days, sec = divmod(sec, 86400)
    hours, sec = divmod(sec, 3600)
    minutes, sec = divmod(sec, 60)
    prefix = (f"{weeks}w" if weeks else "") + (f"{days}d" if days else "")
    tail = f".{fraction:09d}".rstrip("0") if fraction else ""
    return Duration(f"{prefix}{hours:02d}:{minutes:02d}:{sec:02d}{tail}")


POSIX_CLASSES = {
    "alnum": "A-Za-z0-9", "alpha": "A-Za-z", "digit": "0-9", "xdigit": "A-Fa-f0-9",
    "lower": "a-z", "upper": "A-Z", "blank": r"\x09\x20", "space": r"\x09-\x0d\x20",
    "cntrl": r"\x00-\x1f\x7f", "graph": r"\x21-\x7e", "print": r"\x20-\x7e",
    "punct": r"\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e",
}


def _expand_classes(pattern):
    """Translate ASCII POSIX class names only inside a bracket expression."""
    parts, i, inside = [], 0, False
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            parts.append(pattern[i:i+2])
            i += 2
            continue
        if inside and pattern.startswith("[:", i):
            end = pattern.find(":]", i + 2)
            if end == -1 or pattern[i+2:end] not in POSIX_CLASSES:
                raise ScriptError("unknown POSIX character class")
            parts.append(POSIX_CLASSES[pattern[i+2:end]])
            i = end + 2
            continue
        if ch in "[]":
            inside = ch == "["
        parts.append(ch)
        i += 1
    return "".join(parts)


@lru_cache(maxsize=128)
def _patterns(pattern):
    """Compile a small transition graph. Python regexes only test one character."""
    if len(pattern) > 128:
        raise ScriptError("pattern too long")
    pattern = _expand_classes(pattern)
    tokens = re.findall(r"\[(?:\\.|[^\]\\])+\]|\\.?|\{\d{1,3}(?:,\d{0,3})?\}|.", pattern, re.S)
    graph = []
    i = 0

    def state():
        if len(graph) >= 256:
            raise ScriptError("pattern has too many states")
        graph.append([])
        return len(graph) - 1

    def group():
        nonlocal i
        start, end = state(), state()
        last, repeated = state(), False
        graph[start].append((None, last))
        while i < len(tokens) and tokens[i] != ")":
            raw = tokens[i]
            i += 1
            if raw == "|":
                graph[last].append((None, end))
                last = state()
                graph[start].append((None, last))
                continue
            nested_repeat = False
            if raw == "(":
                first, tail, nested_repeat = group()
                repeated |= nested_repeat
                if i >= len(tokens) or tokens[i] != ")":
                    raise ScriptError("unclosed pattern group")
                i += 1
            else:
                if raw in ("*", "+", "?", "}", "[", "]", "\\") or raw.startswith("{") or re.fullmatch(r"\\\d", raw):
                    raise ScriptError("unsupported regular expression")
                try:
                    atom = raw if raw in ("^", "$") else re.compile(raw)
                except re.error:
                    raise ScriptError("invalid pattern character") from None
                first, tail = state(), state()
                graph[first].append((atom, tail))
            graph[last].append((None, first))
            if i < len(tokens) and (tokens[i] in ("*", "+", "?") or tokens[i].startswith("{")):
                repeat = tokens[i]
                i += 1
                repeated = True
                if raw in ("^", "$") or nested_repeat:
                    raise ScriptError("unsupported regular expression")
                if repeat.startswith("{"):
                    if raw == "(" or repeat == "{":
                        raise ScriptError("unsupported counted repetition")
                    lo, comma, hi = repeat[1:-1].partition(",")
                    low, high = int(lo), int(hi or lo)
                    if low > high or high > 64:
                        raise ScriptError("invalid counted repetition")
                    graph[first].clear()
                    tip = first
                    for n in range(high):
                        nxt = state()
                        if n >= low:
                            graph[tip].append((None, tail))
                        graph[tip].append((atom, nxt))
                        tip = nxt
                    if comma and not hi:
                        graph[tip].append((atom, tip))
                    graph[tip].append((None, tail))
                else:
                    if repeat in ("?", "*"):
                        graph[first].append((None, tail))
                    if repeat in ("+", "*"):
                        graph[tail].append((None, first))
            last = tail
        graph[last].append((None, end))
        return start, end, repeated

    group()
    if i != len(tokens):
        raise ScriptError("unexpected pattern group end")
    return graph


def pattern_cost(pattern):
    return len(_patterns(pattern))


def safe_match(target, pattern):
    """Reachable states per offset. No backtracking or recursive matching."""
    if len(target) > 2048:
        raise ScriptError("regex input too long")
    graph = _patterns(pattern)
    active = set()
    for offset in range(len(target) + 1):
        active.add(0)
        pending, nxt = list(active), set()
        while pending:
            state = pending.pop()
            if state == 1:
                return True
            for atom, to in graph[state]:
                if atom in (None, "^", "$"):
                    if atom == "^" and offset or atom == "$" and offset != len(target):
                        continue
                    if to not in active:
                        active.add(to)
                        pending.append(to)
                elif offset < len(target) and atom.fullmatch(target[offset]):
                    nxt.add(to)
        active = nxt
    return False


def ip_math(op, a, b):
    left = ipaddress.ip_address(a)
    bits = left.max_prefixlen
    mask = (1 << bits) - 1
    if isinstance(b, Address):
        right = ipaddress.ip_address(b)
        if left.version != right.version:
            raise ScriptError("mixed IP address families")
        if op == "-":
            return int(left) - int(right)
        b = int(right)
    else:
        b = numeric(b)
    n = int(left)
    if op in ("<<", ">>"):
        if not 0 <= b < bits:
            raise ScriptError("invalid address shift")
        result = (n << b) & mask if op == "<<" else n >> b
    elif op == "~":
        result = n ^ mask
    else:
        result = binary(op, n, b)
    return Address(str(type(left)(result)))


def range_values(start, end, step=None):
    """Materialize only bounded integer or same-family address ranges."""
    address_type = None
    if isinstance(start, Address) or isinstance(end, Address):
        if not isinstance(start, Address) or not isinstance(end, Address):
            raise ScriptError("expected two IP addresses")
        left, right = ipaddress.ip_address(start), ipaddress.ip_address(end)
        if left.version != right.version:
            raise ScriptError("mixed IP address families")
        address_type = type(left)
        start, end = int(left), int(right)
    else:
        start, end = numeric(start), numeric(end)
    step = numeric(step) if step is not None else (1 if start <= end else -1)
    if not step:
        raise ScriptError("zero range step")
    if abs(end - start) // abs(step) >= 8192:
        raise LimitError("range too large")
    values = range(start, end + (1 if step > 0 else -1), step)
    if address_type:
        return [Address(str(address_type(n))) for n in values]
    return list(values)


def truth(value):
    return value is not NOTHING and bool(value)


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


def _compact_address(s):
    # The last part of an abbreviated IPv4 address fills the remaining octets.
    parts = [int(part) for part in s.split(".")]
    bits = 8 * (5 - len(parts))
    if any(part > 255 for part in parts[:-1]) or parts[-1] >= (1 << bits):
        return s
    packed = bytes(parts[:-1]) + parts[-1].to_bytes(bits // 8, "big")
    return Address(str(ipaddress.IPv4Address(packed)))


def convert(value, source=None, dest="raw", transform="none"):
    """Small, explicit data conversions. No dynamic codec or command names."""
    if source is None:
        if type(value) is str and re.fullmatch(r"0[0-9]{1,18}", value):
            value = numeric(value)
        elif type(value) is str and re.fullmatch(r"(?:[0-9]{1,3}\.){1,2}[0-9]{1,8}", value):
            value = _compact_address(value)
        source = "raw"
    s = text(value)
    if source == "raw":
        data = raw_bytes(value)
    elif source == "num":
        n = numeric(value)
        if not -(1 << 63) <= n < (1 << 63):
            raise ScriptError("number outside signed 64-bit range")
        width = 8 if n < 0 else max(1, (n.bit_length() + 7) // 8)
        data = n.to_bytes(width, "big", signed=n < 0)
    elif source == "hex":
        data = bytes.fromhex(s)
    elif source == "base64":
        data = base64.b64decode(s, validate=True)
    elif source == "base64url":
        if not re.fullmatch(r"[A-Za-z0-9_-]*={0,2}", s):
            raise ScriptError("invalid URL-safe base64 input")
        data = base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_", validate=True)
    elif source == "base32":
        data = base64.b32decode(s, casefold=True)
    elif source == "url":
        data = unquote_to_bytes(s)
    elif source == "byte-array" and isinstance(value, list):
        data = bytes(numeric(x) for x in value)
    elif source in ("bit-array-lsb", "bit-array-msb") and isinstance(value, list):
        if len(value) % 8 or any(bit not in (0, 1, "0", "1") for bit in value):
            raise ScriptError("expected complete groups of eight bits")
        order = range(8) if source.endswith("lsb") else range(7, -1, -1)
        data = bytes(sum(int(value[i+j]) << bit for j, bit in enumerate(order))
                     for i in range(0, len(value), 8))
    else:
        raise ScriptError("unsupported conversion source")
    if transform in KEY_TRANSFORMS:
        data = key_transform(data, transform)
    elif transform in ("sha256", "sha512", "md5"):
        digest = {"sha256": hashlib.sha256, "sha512": hashlib.sha512, "md5": hashlib.md5}[transform]
        data = digest(data).digest()
    elif transform == "reverse" and (source != "raw" or isinstance(value, Octets)):
        data = data[::-1]
    elif transform in ("crlf", "lf"):
        data = data.replace(b"\r\n", b"\n")
        if transform == "crlf":
            data = data.replace(b"\n", b"\r\n")
    elif transform in ("rot13", "rot-13", "rot 13"):
        letters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        cipher = b"NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"
        data = data.translate(bytes.maketrans(letters, cipher))
    elif transform in ("uc", "lc", "ucfirst", "lcfirst") and (
            isinstance(value, Octets) or source != "raw" and isinstance(raw_text(data), Octets)):
        fn = bytes.upper if transform.startswith("uc") else bytes.lower
        data = fn(data[:1]) + data[1:] if transform.endswith("first") else fn(data)
    elif transform != "none":
        v = data.decode()
        fn = {"lc": str.lower, "uc": str.upper, "lcfirst": lambda x: x[:1].lower() + x[1:],
              "ucfirst": lambda x: x[:1].upper() + x[1:], "reverse": lambda x: x[::-1]}.get(transform)
        if not fn:
            raise ScriptError("unsupported conversion transform")
        data = fn(v).encode()
    if dest == "raw":
        return raw_text(data)
    if dest == "num":
        if not 1 <= len(data) <= 8:
            raise ScriptError("expected one to eight bytes for num")
        return int.from_bytes(data, "big", signed=len(data) == 8)
    if dest == "hex":
        return data.hex()
    if dest == "base64":
        return base64.b64encode(data).decode()
    if dest == "base64url":
        return base64.urlsafe_b64encode(data).decode().rstrip("=")
    if dest == "base32":
        return base64.b32encode(data).decode()
    if dest == "url":
        return quote_from_bytes(data, safe="")
    if dest == "byte-array":
        return list(data)
    if dest in ("bit-array-lsb", "bit-array-msb"):
        if len(data) > MAX_VALUE // 8:
            raise LimitError("bit array too large")
        order = range(8) if dest.endswith("lsb") else range(7, -1, -1)
        return [(byte >> bit) & 1 for byte in data for bit in order]
    raise ScriptError("unsupported conversion destination")


def concatenate(a, b):
    """The dot operator maps a scalar over an array, preserving its keys."""
    left, right = isinstance(a, (list, dict)), isinstance(b, (list, dict))
    if not left and not right:
        return join_strings([text(a), text(b)])
    sequence = a if left else b
    if left and right and (type(a) is not type(b) or len(a) != len(b)
                           or isinstance(a, dict) and a.keys() != b.keys()):
        raise ScriptError("array size or key mismatch")
    result = {} if isinstance(sequence, dict) else []
    remaining = MAX_VALUE - len(sequence)
    for key in (sequence if isinstance(sequence, dict) else range(len(sequence))):
        value = join_strings([text(a[key] if left else a), text(b[key] if right else b)])
        remaining = bounded(value, remaining=remaining - len(str(key)))
        if isinstance(result, list):
            result.append(value)
        else:
            result[key] = value
    return result


def binary(op, a, b):
    if op == ".":
        return concatenate(a, b)
    if op == ",":
        if isinstance(a, dict) or isinstance(b, dict):
            result, index = {}, 0
            for value in (a, b):
                for k, v in items(value if isinstance(value, (list, dict)) else [value]):
                    if isinstance(k, int):
                        k = str(index)
                        index += 1
                    result[k] = v
            return result
        return (a if isinstance(a, list) else [a]) + (b if isinstance(b, list) else [b])
    if op == "->":
        if isinstance(a, dict):
            return a.get(text(b))
        if isinstance(a, str):
            index = numeric(b)
            data = raw_bytes(a)
            return raw_text(data[index:index + 1]) if 0 <= index < len(data) else None
        if isinstance(a, list):
            if isinstance(b, str) and not re.fullmatch(r"-?[0-9]{1,19}", b):
                return None
            index = numeric(b)
            return a[index] if 0 <= index < len(a) else None
        raise ScriptError("expected an array for ->")
    if isinstance(a, Duration) and isinstance(b, Duration):
        if op in ("+", "-"):
            return duration(binary(op, nanoseconds(a), nanoseconds(b)))
        a, b = nanoseconds(a), nanoseconds(b)
    elif isinstance(a, Duration) and op in ("*", "/"):
        return duration(binary(op, nanoseconds(a), b))
    elif isinstance(b, Duration) and op == "*":
        return duration(binary(op, a, nanoseconds(b)))
    if op in ("=", "==", "!="):
        if isinstance(a, Address) and isinstance(b, Address):
            a, b = address_key(a), address_key(b)
        elif isinstance(a, Address) != isinstance(b, Address):
            # Address literals and text fields can have identical display
            # values. Make converting one of the operands explicit.
            return op == "!="
        if isinstance(a, ItemId) and isinstance(b, ItemId):
            a, b = int(a[1:], 16), int(b[1:], 16)
        return (a == b) != (op == "!=")
    if op == "in":
        if isinstance(b, str) and "/" in b:
            try:
                left, right = ipaddress.ip_network(a, strict=False), ipaddress.ip_network(b, strict=False)
                return left.version == right.version and left.subnet_of(right)
            except ValueError:
                pass
        return a in b
    if op in ("~", "!~"):
        return safe_match(text(a), text(b)) != (op == "!~")
    if isinstance(a, Address) and op in ("+", "-", "&", "|", "^", "<<", ">>"):
        return ip_math(op, a, b)
    if op in ("<", ">", "<=", ">="):
        if a is None or b is None or a is NOTHING or b is NOTHING:
            a, b = a is not None and a is not NOTHING, b is not None and b is not NOTHING
        if isinstance(a, Address) and isinstance(b, Address):
            a, b = address_key(a), address_key(b)
            if a[0] != b[0]:
                raise ScriptError("mixed IP address families")
    if op == "<":
        return a < b
    if op == ">":
        return a > b
    if op == "<=":
        return a <= b
    if op == ">=":
        return a >= b
    a, b = numeric(a), numeric(b)
    if op == "+":
        return a + b
    if op == "-":
        return a - b
    if op == "*":
        return a * b
    if op in ("/", "%"):
        if not b:
            raise ScriptError("division by zero")
        quotient = (abs(a) // abs(b)) * (-1 if (a < 0) != (b < 0) else 1)
        return quotient if op == "/" else a - quotient * b
    if op in ("<<", ">>") and 0 <= b < 64:
        return a << b if op == "<<" else a >> b
    if op == "&":
        return a & b
    if op == "|":
        return a | b
    if op == "^":
        return a ^ b
    raise ScriptError("invalid operator or shift")


def address_key(value):
    addr = ipaddress.ip_interface(value)
    return addr.version, int(addr.ip), addr.network.prefixlen if "/" in value else -1


def literal(s):
    if s in ("true", "false"):
        return s == "true"
    if s.isdigit() or s.startswith(("0x", "0X")) or re.fullmatch(r"-[0-9]{1,19}", s):
        return numeric(s)
    if CLOCK.fullmatch(s):
        return Duration(s)
    if "." in s or ":" in s:
        try:
            (ipaddress.ip_interface if "/" in s else ipaddress.ip_address)(s)
            return Address(s)
        except ValueError:
            pass
    if re.fullmatch(r"(?:[0-9]{1,19}(?:\.\d{1,9})?(?:ms|us|ns|[wdhms]))+", s):
        return Duration(s)
    return s


def json_value(value, reading=False):
    """Apply the console's string conversions without changing object keys."""
    if isinstance(value, list):
        return [json_value(v, reading) for v in value]
    if isinstance(value, dict):
        return {k: json_value(v, reading) for k, v in value.items()}
    if type(value) is str:
        if reading:
            if re.fullmatch(r"\*[0-9a-fA-F]{1,16}", value):
                return ItemId(value.upper())
            try:
                return literal(value)
            except ScriptError:
                return value
        if re.fullmatch(r"-?[0-9]{16,19}", value):
            number = int(value)
            return number if -(1 << 63) <= number < 1 << 63 else value
        if re.fullmatch(r"-?[0-9]{1,15}(?:\.[0-9]{1,12})?", value):
            return float(value)
    return value


def dsv(value, reading, delimiter, flags, order):
    """RouterOS column arrays, row dictionaries, or headerless data."""
    allowed = {"dsv.array", "dsv.plain"} if reading else {
        "dsv.remap", "dsv.wrap-strings", "dsv.ignore-size"}
    if flags - allowed or reading and (len(flags) > 1 or order):
        raise ScriptError("invalid DSV options")
    if not isinstance(delimiter, str) or len(delimiter) != 1 or delimiter in '"\r\n\0':
        raise ScriptError("invalid DSV delimiter")
    if reading:
        if not isinstance(value, str):
            raise ScriptError("expected DSV text")
        try:
            rows = list(csv.reader(StringIO(value, newline=""), delimiter=delimiter, strict=True))
        except csv.Error:
            raise ScriptError("invalid DSV text") from None
        bounded(rows)
        if "dsv.plain" in flags:
            return rows
        if not rows:
            return [] if "dsv.array" in flags else {}
        keys = rows.pop(0)
        if not keys or not all(keys) or len(keys) != len(set(keys)):
            raise ScriptError("invalid or duplicate DSV column")
        if any(len(r) != len(keys) for r in rows):
            raise ScriptError("DSV array size mismatch")
        if "dsv.array" in flags:
            if len(rows) * sum(map(len, keys)) > MAX_VALUE:
                raise LimitError("DSV keys too large")
            return [dict(zip(keys, r)) for r in rows]
        return {k: [row[i] for row in rows] for i, k in enumerate(keys)}
    if isinstance(order, str):
        order = order.split(",") if order else []
    if not isinstance(order, list) or not all(isinstance(k, str) for k in order):
        raise ScriptError("invalid DSV column order")
    if "dsv.remap" in flags:
        if not isinstance(value, list) or any(not isinstance(r, dict) for r in value):
            raise ScriptError("dsv.remap requires an array of dictionaries")
        names = {k for row in value for k in row}
        columns = order or sorted(names)
        count = len(value)
        rows = ([row.get(k) for k in columns] for row in value)
    elif isinstance(value, dict):
        names = set(value)
        columns = order or sorted(names)
        data = {k: v if isinstance(v, list) else [v] for k, v in value.items()}
        sizes = set(map(len, data.values()))
        if len(sizes) > 1 and "dsv.ignore-size" not in flags:
            raise ScriptError("DSV array size mismatch")
        count = max(sizes, default=0)
        rows = ([data[k][i] if i < len(data[k]) else None for k in columns] for i in range(count))
    else:
        raise ScriptError("expected a dictionary or dsv.remap")
    if set(columns) - names or len(set(columns)) != len(columns):
        raise ScriptError("unknown or duplicate DSV column")
    if (count + 1) * len(columns) > MAX_VALUE:
        raise LimitError("DSV table too large")
    if not columns:
        return ""
    out = StringIO(newline="")
    mode = csv.QUOTE_NONNUMERIC if "dsv.wrap-strings" in flags else csv.QUOTE_MINIMAL
    writer = csv.writer(out, delimiter=delimiter, lineterminator="\r\n", quoting=mode)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([v if type(v) in (float, int) else text(v) for v in row])
        if out.tell() > MAX_VALUE:
            raise LimitError("DSV output too large")
    return out.getvalue()[:-2]


def serialize(value, reading, opts):
    fmt = opts.pop("from" if reading else "to", "")
    flags = set(text(opts.pop("options", ""), ",").split(",")) - {""}
    if fmt == "dsv" and not opts.keys() - {"delimiter", "order"}:
        return dsv(value, reading, opts.get("delimiter", ";"), flags, opts.get("order", []))
    if fmt != "json" or opts or flags - {"json.pretty", "json.no-string-conversion"}:
        raise ScriptError("invalid serialization format or option")
    if reading:
        value = json.loads(value)
        bounded(value)
    if "json.no-string-conversion" not in flags:
        value = json_value(value, reading)
    if reading:
        return value
    if "json.pretty" in flags:
        return json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False, sort_keys=True)
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False, sort_keys=True)


def name(token):
    if token.kind == "var":
        return token.body
    if token.kind == "string" and len(token.body) == 1 and token.body[0]:
        return token.body[0]
    if re.fullmatch(r"[A-Za-z0-9_]+", token.raw) and token.raw not in ("and", "or", "in"):
        return token.raw
    raise ScriptError("invalid variable name", token.line)


def block(group):
    if len(group) != 1 or group[0].kind != "{":
        raise ScriptError("expected a block in braces")
    return group[0].body


def arguments(tokens, *, call_order=False):
    positional, named, bindings = [], {}, []
    # Closed expressions delimit parameters even without whitespace, as in
    # :if($ok)do={...}else={...}. Keep dotted names and minus signs intact.
    parts = []
    for i, token in enumerate(tokens):
        boundary = (i and tokens[i-1].kind in ("(", "[", "{", "string")
                    and token.kind == "word" and i + 1 < len(tokens)
                    and tokens[i+1].raw == "=" and not tokens[i+1].spaced)
        if token.spaced or not parts or boundary:
            parts.append([])
        parts[-1].append(token)
    groups = iter(parts)
    for group in groups:
        eq = next((i for i, token in enumerate(group) if token.raw == "="), 0)
        key = "".join(t.raw for t in group[:eq])
        quoted = eq == 1 and group[0].kind == "string" and len(group[0].body) == 1
        if quoted:
            key = group[0].body[0]
        if eq and (re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]*", key)
                   or call_order and quoted and key and key.isprintable()):
            if len(group) == eq + 1:
                group = group + next(groups, [])
            if key in named or len(group) == eq + 1:
                raise ScriptError(f"invalid parameter {key}")
            named[key] = group[eq + 1:]
            if call_order:
                bindings.append((key, named[key]))
        else:
            positional.append(group)
            if call_order:
                bindings.append((str(len(positional)), group))
    if call_order:
        if len({k for k, _ in bindings}) != len(bindings):
            raise ScriptError("duplicate function argument")
        return bindings
    return positional, named


def ordered_arguments(tokens, names, aliases=None):
    """Bind positional and named operands before evaluating any expression."""
    positional, named = arguments(tokens)
    if len(positional) > len(names):
        raise ScriptError("too many parameters")
    values = dict(zip(names, positional))
    for key, group in named.items():
        key = (aliases or {}).get(key, key)
        if key not in names or key in values:
            raise ScriptError(f"invalid or duplicate parameter {key}")
        values[key] = group
    if not all(k in values for k in names[:2]):
        raise ScriptError(f"expected {names[0]} and {names[1]}")
    return [values[k] for k in names if k in values]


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
    verbose: str
    start: int
    review: object


@dataclass(frozen=True)
class EnvironmentQuery:
    """Read the in-flight global frame without reacquiring the execution lock."""
    query: object


class Interpreter:
    def __init__(self, command, shared, output, steps, delay, timeout, dry=False, cancel=None):
        self.command, self.output = command, output
        self.steps, self.delay, self.until = steps, delay, time.monotonic() + timeout
        self.scopes = [dict(shared), {}]
        self.dry, self.menu = dry, []
        self.review = None
        self.review_loops = 0
        self.bytes_left = 4 << 20
        self.commands_left = 1024
        self.resolutions_left = 16
        self.tones_left, self.tone_ms_left = 8, 2000
        self.monitor_samples = 16
        self.capture_depth = 0
        self.function_depth = 0
        self.event_context = False
        self.cancel = cancel
        self.line = 1

    def tick(self, cost=1):
        self.steps -= cost
        if self.cancel and self.cancel():
            raise LimitError("script job cancelled", self.line)
        if self.steps < 0 or time.monotonic() > self.until or len(self.scopes) > 64:
            raise LimitError("script execution limit exceeded", self.line)

    def charge(self, value):
        self.bytes_left -= MAX_VALUE - bounded(value)
        if self.bytes_left < 0:
            raise LimitError("script data limit exceeded", self.line)
        return value

    def scope(self, key):
        for frame in reversed(self.scopes[1:]):
            if key in frame:
                return self.scopes[0] if frame[key] is GLOBAL_REF else frame
        raise ScriptError(f"unknown variable {key}")

    def atom(self, token):
        self.tick()
        if token.kind == "var":
            if self.dry:
                return None
            try:
                frame = self.scope(token.body)
            except ScriptError:
                # Unbound parameters and globals that a function has not
                # imported have no local value. Never inspect caller locals.
                if self.function_depth or token.body in self.scopes[0]:
                    return NOTHING
                raise
            return frame.get(token.body, NOTHING)
        if token.kind == "literal":
            return token.body
        if token.kind == "string":
            pieces = []
            for part in token.body:
                s = part if isinstance(part, str) else text(self.atom(part))
                pieces.append(self.charge(s))
            return self.charge(join_strings(pieces))
        if token.kind == "(":
            return self.expr(token.body)
        if token.kind == "[":
            lines = list(statements(token.body))
            if not lines:
                raise ScriptError("expected a command inside brackets")
            old = self.menu, self.line
            try:
                if len(lines) == 1:
                    return self.statement(lines[0])
                # A substitution can have setup statements and an explicit
                # return. Keep locals private and share all execution budgets.
                self.scopes.append({})
                try:
                    result = None
                    for line in lines:
                        result = self.statement(line)
                    return result
                finally:
                    self.scopes.pop()
            except Return as returned:
                return returned.args[0]
            finally:
                self.menu, self.line = old
        if token.kind == "{":
            values, keyed = [], {}
            for row in statements(token.body):
                if len(row) >= 2 and row[1].raw == "=":
                    if row[0].kind in ("(", "[", "var", "string"):
                        key = text(self.atom(row[0]))
                    else:
                        key = name(row[0])
                    keyed[key] = self.expr(row[2:])
                else:
                    value = self.expr(row)
                    if isinstance(value, list) and any(t.raw == "," for t in row):
                        values.extend(value)
                    else:
                        values.append(value)
            if keyed:
                keyed.update({str(i): v for i, v in enumerate(values)})
                return self.charge(keyed)
            return self.charge(values)
        return literal(token.raw)

    def expr(self, tokens):
        """Precedence climbing with lazy boolean operands."""
        pos = 0

        def parse(minimum, active):
            nonlocal pos
            self.tick()
            if pos >= len(tokens):
                raise ScriptError("expected expression")
            token = tokens[pos]
            pos += 1
            if token.raw in ("!", "not", "-", "+", "~"):
                value = parse(12, active)
                if active:
                    if token.raw in ("!", "not"):
                        value = not truth(value)
                    elif token.raw == "~":
                        if not isinstance(value, Address):
                            raise ScriptError("bit inversion requires an IP address")
                        value = ip_math("~", value, 0)
                    elif isinstance(value, Duration):
                        value = duration(nanoseconds(value) * (-1 if token.raw == "-" else 1))
                    else:
                        value = numeric(value) * (-1 if token.raw == "-" else 1)
            elif token.raw == "*" and pos < len(tokens) and re.fullmatch("[0-9a-fA-F]{1,16}", tokens[pos].raw):
                value = ItemId("*" + tokens[pos].raw.upper())
                pos += 1
            elif token.raw in PREC:
                raise ScriptError(f"unexpected operator {token.raw}")
            else:
                value = self.atom(token) if active or self.dry else None
            while pos < len(tokens) and PREC.get(tokens[pos].raw, 0) >= minimum:
                op = tokens[pos].raw
                pos += 1
                lazy = (op in ("and", "&&") and not truth(value)) or (op in ("or", "||") and truth(value))
                rhs = parse(PREC[op] + 1, active and not lazy)
                if active:
                    if op in ("and", "&&", "or", "||"):
                        value = truth(value if lazy else rhs)
                    else:
                        if op in ("~", "!~"):
                            self.tick(1 + (len(text(value)) + 1) * pattern_cost(text(rhs)) // 16)
                        value = self.charge(binary(op, value, rhs))
            return value

        result = parse(1, not self.dry)
        if pos != len(tokens):
            raise ScriptError(f"unexpected token {tokens[pos].raw!r}")
        return self.charge(result)

    def call(self, argv):
        if self.dry:
            return None
        self.commands_left -= 1
        if self.commands_left < 0:
            raise LimitError("command limit exceeded")
        self.charge(argv)
        try:
            value = self.command(argv)
            if isinstance(value, EnvironmentQuery):
                value = value.query(self.scopes[0])
            if isinstance(value, StoredScript):
                # A nested script has its own locals and root menu. Keep all
                # execution budgets, the global frame and output in this VM.
                depth = getattr(self, "script_depth", 0)
                if depth >= 8:
                    raise LimitError("nested script limit exceeded", self.line)
                caller = self.scopes, self.menu, self.line
                self.script_depth = depth + 1
                frame = {} if value.private_globals else self.scopes[0]
                self.scopes, self.menu = [frame, {}], []
                try:
                    with value.context or nullcontext():
                        value = _interpret(self, self.charge(value.source))
                finally:
                    self.scopes, self.menu, self.line = caller
                    self.script_depth = depth
        except (OSError, ValueError, RuntimeError) as exc:
            if isinstance(exc, ScriptError):
                raise
            raise ScriptError(str(exc)) from None
        self.tick()
        return self.charge(value)

    def watch(self, argv, verb, controls, callback, destination):
        """Bound repeated reads to this job's existing sample and delay budgets."""
        if (not self.menu or len(argv) <= len(self.menu) or argv[len(self.menu)] != verb
                or any(not re.fullmatch(r"/?[a-zA-Z0-9_-]+", p) or p.lstrip("/") in VERBS
                       for p in self.menu)):
            raise ScriptError("expected an unambiguous menu before monitoring")
        following = controls.get("follow")
        if self.dry:
            if callback is not None:
                self.inspect_loop(callback)
            return
        if verb != "print":
            if "once" in argv:
                raise ScriptError("once cannot be combined with repeated samples")
            argv = [*argv, "once"]
        interval = nanoseconds(controls.get("interval", "1s"))
        if interval < 100_000_000:
            raise ScriptError("minimum monitoring interval is 100ms")
        if "duration" in controls:
            window = nanoseconds(controls["duration"])
            if window <= 0:
                raise ScriptError("duration must be positive")
            count = (window + interval - 1) // interval
            if count > self.monitor_samples or (count - 1) * interval > int(self.delay * 10**9):
                raise LimitError("requested samples exceed the script budget")
        else:
            # RouterOS allows open-ended follow commands. A script gets at
            # most its remaining window, including one immediate read.
            count = min(self.monitor_samples, 1 + int(self.delay * 10**9) // interval)
            window = count * interval
        if not count:
            raise LimitError("monitoring sample limit exceeded")
        started = time.monotonic_ns()
        previous, lines, last = {}, [], None
        as_value = "as-value" in argv
        for index in range(count):
            self.tick()
            if index:
                wait = max(0, started + index * interval - time.monotonic_ns())
                if time.monotonic_ns() - started >= window:
                    break
                if wait:
                    self.pause(wait / 10**9)
            if self.monitor_samples <= 0:
                raise LimitError("monitoring sample limit exceeded")
            self.monitor_samples -= 1
            snapshot = self.call(argv)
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
            if callback is not None:
                for row in rows:
                    if not isinstance(row, dict):
                        raise ScriptError("monitor callback requires structured rows")
                    try:
                        last = self.program(callback, dict(row))
                    except Continue:
                        continue
                    except Break:
                        return last
            elif destination is not None or not as_value:
                for row in rows:
                    output = self.charge(text(row))
                    if destination is None:
                        self.output(output)
                    else:
                        lines.append(output + "\r\n")
            else:
                last = rows if following else snapshot
        if destination is not None:
            self.call([":output-file", destination, self.charge("".join(lines))])
        return last

    def device(self, tokens):
        grouped = words(tokens)
        first = "".join(t.raw for t in grouped[0])
        if first == "/":
            self.menu = []
            if len(grouped) == 1:
                return
            grouped.pop(0)
        if first == "..":
            self.menu = self.menu[:-1]
            return
        # In /system script, a relative "import" registers a saved script.
        # Never turn that operation into immediate execution of the file.
        if first == "/import" or first == "import" and not self.menu:
            grouped[0] = [Token("word", "/import", self.line, True)]
            first = "/import"
        # A grouped where condition names row properties, not variables in
        # the expression interpreter. Parenthesized right-hand values still
        # evaluate normally, for example mtu=($size + 8).
        def conditions(groups):
            for group in groups:
                self.tick()
                separators = [i for i, t in enumerate(group) if t.raw in ("&&", "||")]
                if separators:
                    start = 0
                    for end in separators:
                        if end > start:
                            yield from conditions([group[start:end]])
                        yield [group[end]]
                        start = end + 1
                    if start < len(group):
                        yield from conditions([group[start:]])
                    continue
                if (len(group) == 3 and group[0].kind == "(" and group[1].raw in ("=", "!=")
                        and group[2].raw in ("true", "false")):
                    if (group[2].raw == "false") != (group[1].raw == "!="):
                        yield [Token("word", "!", self.line, True)]
                    group = group[:1]
                if group[-1].kind == "(" and (len(group) == 1 or len(group) == 2 and group[0].raw == "!"):
                    if len(group) == 2:
                        yield group[:1]
                    yield [Token("word", "(", self.line, True)]
                    yield from conditions(words(group[-1].body))
                    yield [Token("word", ")", self.line, True)]
                else:
                    yield group

        for index, group in enumerate(grouped):
            if len(group) == 1 and group[0].raw == "where":
                grouped[index + 1:] = conditions(grouped[index + 1:])
                break
        absolute = first.startswith("/")
        argv = [] if absolute else list(self.menu)
        found = False
        verb, callback, destination = None, None, None
        controls = {}
        filtering = False
        old = self.menu
        literal_path = True
        try:
            for group in grouped:
                if not found and any(t.kind != "word" for t in group):
                    literal_path = False
                if (self.dry and self.review and literal_path and verb in ("add", "set")
                        and len(group) == 3 and group[1].raw == "="):
                    menu = "/".join(p.strip("/") for p in self.menu)
                    if (menu, group[0].raw) in (("system/script", "source"), ("system/scheduler", "on-event")):
                        self.inspect_definition(group[2], menu == "system/scheduler")
                if (verb in SAMPLE_VERBS and len(group) == 3
                        and group[0].raw == "do" and group[1].raw == "="):
                    if callback is not None:
                        raise ScriptError("duplicate monitor callback")
                    callback = block(group[2:])
                    continue
                parts = []
                for t in group:
                    if t.kind == "{":
                        parts.append(t.raw[1:-1])
                    elif t.kind in ("var", "[", "(", "string", "literal"):
                        parts.append(self.charge(text(self.atom(t), ",")))
                    else:
                        parts.append(t.raw)
                word = "".join(parts)
                if verb in SAMPLE_VERBS and word in ("once=yes","once=true","once=no","once=false"):
                    if word in ("once=no","once=false"):
                        continue
                    word = "once"
                if (verb in SAMPLE_VERBS or verb=="print") and not filtering:
                    if (len(group) >= 2 and group[0].raw in ("interval", "duration")
                            and group[1].raw == "="):
                        key = group[0].raw
                        if key in controls:
                            raise ScriptError("duplicate sample parameter")
                        controls[key] = word.partition("=")[2]
                        continue
                    if verb == "print" and word in ("follow", "follow-only"):
                        if "follow" in controls:
                            raise ScriptError("duplicate follow parameter")
                        controls["follow"] = word
                        continue
                if verb == "print":
                    filtering |= word == "where"
                    if not filtering and len(group) >= 2 and group[0].raw == "file" and group[1].raw == "=":
                        if destination is not None or not self.dry and not word[5:]:
                            raise ScriptError("expected one print output filename")
                        destination = word[5:]
                        if not destination.lower().endswith(".txt"):
                            destination += ".txt"
                        continue
                # A slash inside a parameter or an interpolated value is data,
                # even if the value happens to spell a menu or command.
                path = (word.strip("/").split("/") if not found and "/" in word and "=" not in word
                        and all(t.kind == "word" for t in group) else [word])
                for part in path:
                    if not found and part in VERBS:
                        self.menu, found, verb = argv.copy(), True, part
                    argv.append(("/" if not argv and absolute else "") + part)
            if self.dry and self.review and literal_path:
                self.review(self.menu if found else argv, verb)
            if (absolute or self.menu or first.split("/")[0] in ROOT_MENUS) and not found and all("=" not in w for w in argv):
                old = argv
                return None
            if argv and argv[0].startswith(":"):
                raise ScriptError("a menu operand cannot invoke a global command")
            if controls or verb in SAMPLE_VERBS and "once" not in argv:
                return self.watch(argv, verb, controls, callback, destination)
            if not self.dry and verb in SAMPLE_VERBS:
                self.monitor_samples -= 1
                if self.monitor_samples < 0:
                    raise LimitError("interface sample limit exceeded")
            result = self.call(argv)
            if callback is not None:
                if self.dry:
                    return self.inspect_loop(callback)
                rows = result if isinstance(result, list) else [result]
                if not all(isinstance(row, dict) for row in rows):
                    raise ScriptError("expected monitor samples")
                last = None
                for row in rows:
                    try:
                        last = self.program(callback, dict(row))
                    except Continue:
                        continue
                    except Break:
                        break
                return last
            if destination is not None and not self.dry:
                rows = result if isinstance(result, list) else [result]
                data = self.charge("".join(text(row) + "\r\n" for row in rows))
                self.call([":output-file", destination, data])
                return None
            return result
        finally:
            self.menu = old

    def program(self, body, frame=None, *, progress=None):
        self.tick()
        if frame is not None:
            self.scopes.append(frame)
        old = self.menu
        try:
            result = None
            for line in statements(body):
                if progress:
                    progress(line[0].line)
                result = self.statement(line)
                if (not self.dry and result is not None and line[0].kind == "word"
                        and (not line[0].raw.startswith(":") or line[0].raw == ":environment")):
                    # Only standalone menu statements render here. Never infer
                    # an operation from a field value or a stored script name.
                    parts = ["".join(t.raw for t in group) for group in words(line)]
                    verb = next((part for group in parts for part in group.strip("/").split("/")
                                 if part in VERBS), None)
                    if verb == "export":
                        if result:
                            self.output(self.charge(text(result)))
                        result = None
                    elif self.capture_depth and verb == "print" and "as-value" not in parts:
                        for row in (result if isinstance(result, list) else [result]):
                            self.output(self.charge(text(row)))
            return result
        finally:
            self.menu = old
            if frame is not None:
                self.scopes.pop()

    def inspect_definition(self, token, schedule):
        """Review a literal stored program in its own menu and variable scope."""
        if token.kind == "{":
            body = token.body
        elif token.kind == "string" and len(token.body) == 1:
            source = token.body[0]
            if schedule and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", source.strip()):
                return
            parser = Lexer(source)
            parser.line = token.line
            body = parser.tokens()
        else:
            # Variable and interpolation results require execution to resolve.
            return
        if not body:
            raise ScriptError("empty script definition", token.line)
        caller = self.scopes, self.menu, self.line, self.review_loops
        self.scopes, self.menu, self.review_loops = [{}, {}], [], 0
        try:
            self.program(body)
        finally:
            self.scopes, self.menu, self.line, self.review_loops = caller

    def inspect_loop(self, body):
        self.review_loops += 1
        try:
            return self.program(body, {})
        finally:
            self.review_loops -= 1

    def import_file(self, source, mode):
        """Inspect complete top-level statements, then execute in this same VM."""
        normalized = source.replace("\r\n", "\n").replace("\r", "\n")
        if mode.start > 1:
            lines = normalized.split("\n")
            if mode.start > len(lines) or not any(line.strip() for line in lines[mode.start - 1:]):
                raise ScriptError("from-line is past the end of the file")
            prefix = "\n".join(lines[:mode.start - 1]) + "\n"
            if prefix.endswith("\\\n"):
                raise ScriptError("from-line cannot split a continued command")
            # An unterminated quote, substitution or block in the prefix
            # would let a suffix execute outside its original scope.
            # A common export opens a menu on one line and adds rows on
            # subsequent lines. Restore only literal menu declarations. Do
            # not evaluate substitutions or run skipped commands.
            for line in statements(Lexer(prefix).tokens()):
                self.tick()
                if any(token.kind != "word" for token in line):
                    continue
                parts = ["".join(t.raw for t in group) for group in words(line)]
                if parts == [".."]:
                    self.menu = self.menu[:-1]
                elif parts == ["/"]:
                    self.menu = []
                elif (parts[0].startswith("/") and
                      all(re.fullmatch(r"/?[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*", p) for p in parts)):
                    path = [p for part in parts for p in part.strip("/").split("/")]
                    if not any(p in VERBS for p in path):
                        path[0] = "/" + path[0]
                        mode.review(path, None)
                        self.menu = path
            normalized = "\n" * (mode.start - 1) + "\n".join(lines[mode.start - 1:])
        tokens = Lexer(normalized).tokens()
        errors, count = [], 0
        def report(line):
            nonlocal count
            count += 1
            if mode.verbose == "yes" or (mode.verbose == "progress" and (count == 1 or count % 25 == 0)):
                self.output(self.charge(f"#line {line}"))

        caller = self.scopes, self.menu, self.line, self.dry, self.review
        self.scopes, self.menu, self.dry = [{}, {}], self.menu.copy(), True
        self.review = mode.review if mode.dry else None
        try:
            for line in statements(tokens):
                if mode.dry:
                    report(line[0].line)
                try:
                    self.statement(line)
                except LimitError:
                    raise
                except ScriptError as exc:
                    if not mode.dry:
                        raise
                    errors.append(f"line {exc.line or line[0].line}: {exc.message[:192]}")
                    if len(errors) >= 16:
                        break
        finally:
            self.scopes, self.menu, self.line, self.dry, self.review = caller
        if errors:
            raise ScriptError(f"{len(errors)} import error(s): " + " | ".join(errors))
        if mode.dry:
            self.output(self.charge(f"No syntax errors found in {count} statements"))
            return True
        result = self.program(tokens, progress=report if mode.verbose != "no" else None)
        if mode.verbose == "progress":
            self.output(self.charge(f"Imported {count} statements"))
        return result

    def statement(self, line):
        self.line = line[0].line
        self.tick()
        try:
            return self.execute(line)
        except ScriptError as exc:
            if exc.line is not None:
                raise
            raise type(exc)(exc.message, line[0].line) from None
        except (IndexError, KeyError, TypeError, ValueError, OverflowError) as exc:
            raise ScriptError(f"{line[0].raw}: {exc}", line[0].line) from None

    def execute(self, line):
        head, args = line[0], line[1:]
        cmd = head.raw
        if not self.menu and (cmd in ROOT_COMMANDS or cmd == "log" and args and args[0].raw in (
                "info", "warning", "error", "debug")):
            cmd = ":" + cmd
        if head.kind == "{":
            return self.program(block(line), {})
        if head.kind in ("var", "(", "["):
            fn = self.atom(head)
            indexed = False
            while len(args) >= 2 and args[0].raw == "->":
                indexed = True
                key = self.atom(args[1])
                if not self.dry:
                    fn = binary("->", fn, key)
                args = args[2:]
            if not args and (indexed or head.kind != "var") and not isinstance(fn, Function):
                return fn
            # Positional and named expressions can be interleaved. Evaluate
            # substitutions in source order, before entering the callee.
            frame = {k: self.expr(group) for k, group in arguments(args, call_order=True)}
            if self.dry:
                return
            if not isinstance(fn, Function):
                raise ScriptError("expected a function")
            if self.function_depth >= 32:
                raise LimitError("function call limit exceeded")
            # Functions receive their own arguments and the global frame.
            # Variables in the caller's local frames cannot leak across calls.
            caller = self.scopes, self.menu, self.line
            self.function_depth += 1
            if head.kind == "var" and not indexed:
                frame.setdefault(head.body, fn)
            self.scopes, self.menu = [self.scopes[0], frame], []
            try:
                self.program(fn.body)
            except Return as exc:
                return exc.args[0]
            except (Break, Continue):
                raise ScriptError("loop command used outside a function loop") from None
            finally:
                self.scopes, self.menu, self.line = caller
                self.function_depth -= 1
            return None
        if not cmd.startswith(":"):
            return self.device(line)
        if cmd in (":local", ":global", ":set"):
            return self.assign(cmd, args)
        if cmd in (":if", ":while", ":for", ":foreach", ":do", ":onerror", ":retry"):
            return self.control(cmd, args)
        if cmd in (":execute", ":grep"):
            return self.capture(cmd, args)
        if cmd in (":break", ":continue", ":return"):
            if cmd != ":return" and self.dry and self.review and not self.review_loops:
                raise ScriptError("loop command used outside a loop")
            v = self.expr(args) if args else None
            if not self.dry:
                raise {":return": Return, ":break": Break, ":continue": Continue}[cmd](v)
            return
        if cmd in (":put", ":error", ":delay", ":parse"):
            if self.event_context and cmd == ":parse":
                raise ScriptError("event handlers cannot parse dynamic code")
            value = self.expr(args)
            if self.dry:
                return
            if cmd == ":put":
                self.output(self.charge(text(value)))
            elif cmd == ":error":
                raise ScriptError(text(value))
            elif cmd == ":parse":
                source = text(value)
                tokens = Lexer(source).tokens()
                # Validate dynamically parsed functions now, with the same
                # execution budget and no calls to the device adapter.
                caller = self.scopes, self.menu, self.line
                self.dry, self.scopes, self.menu = True, [{}, {}], []
                try:
                    self.program(tokens)
                finally:
                    self.dry = False
                    self.scopes, self.menu, self.line = caller
                return self.charge(Function(tokens, source))
            else:
                self.pause(seconds(value))
            return None
        return self.builtin(cmd, args)

    def capture(self, cmd, args):
        """Capture only interpreter output, with shared limits and caller policy."""
        if self.event_context:
            raise ScriptError("event handlers cannot execute additional scripts")
        pos, kw = arguments(args)
        asynchronous = False
        before = after = 0
        filename = "file" if cmd == ":execute" else "filename"
        if cmd == ":execute":
            flags = [group for group in pos if "".join(t.raw for t in group) == "as-string"]
            if len(flags) > 1 or kw.keys() - {"script", "file"} or flags and "file" in kw:
                raise ScriptError("expected :execute script=... [as-string | file=...]")
            asynchronous = not flags
            if flags:
                pos.remove(flags[0])
        elif kw.keys() - {"script", "pattern", "before", "after", "filename"} or "pattern" not in kw:
            raise ScriptError("expected :grep script=... pattern=... [before=N] [after=N] [filename=...]")
        else:
            before = self.expr(kw["before"]) if "before" in kw else 0
            after = self.expr(kw["after"]) if "after" in kw else 0
            if not self.dry:
                before, after = numeric(before), numeric(after)
                if not 0 <= before <= MAX_VALUE or not 0 <= after <= MAX_VALUE:
                    raise ScriptError("invalid context line count")
        if "script" in kw:
            pos.append(kw["script"])
        if len(pos) != 1:
            raise ScriptError("supply one script block or string")
        if self.capture_depth >= 8:
            raise LimitError("nested output capture limit exceeded")
        pattern = text(self.expr(kw["pattern"])) if "pattern" in kw else None
        destination = ""
        if filename in kw:
            group = kw[filename]
            destination = ("".join(t.raw for t in group) if all(t.kind == "word" for t in group)
                           else text(self.expr(group)))
            if not self.dry and not destination:
                raise ScriptError("expected a private output filename")
        if len(pos[0]) == 1 and pos[0][0].kind == "{":
            tokens = block(pos[0])
            source = pos[0][0].raw[1:-1]
        else:
            source = self.expr(pos[0])
            if self.dry:
                return
            if not isinstance(source, str):
                raise ScriptError("expected script text")
            tokens = Lexer(self.charge(source)).tokens() if not asynchronous else []
        if asynchronous and not self.dry:
            return self.call([":execute", source, destination])
        lines, size = [], 0

        def emit(line):
            nonlocal size
            self.tick()
            size += len(line) + 2
            if size > MAX_VALUE:
                raise LimitError("captured output too large")
            lines.append(line)

        caller = self.output, self.scopes, self.menu, self.line
        self.capture_depth += 1
        self.output, self.scopes, self.menu = emit, [self.scopes[0], {}], []
        try:
            self.program(tokens)
        except Return:
            pass
        except (Break, Continue):
            raise ScriptError("loop command outside captured loop") from None
        finally:
            self.output, self.scopes, self.menu, self.line = caller
            self.capture_depth -= 1
        if self.dry:
            return
        if cmd == ":execute":
            return self.charge("".join(line + "\r\n" for line in lines))
        # Match once, coalescing overlapping windows. This also handles
        # multiline :put values without duplicating context on close hits.
        parts = [part for line in lines for part in line.splitlines() or [""]]
        cost, windows = pattern_cost(pattern), []
        for i, part in enumerate(parts):
            self.tick((len(part) + 1) * cost)
            if safe_match(part, pattern):
                first, stop = max(i - before, 0), min(i + after + 1, len(parts))
                if windows and first <= windows[-1][1]:
                    windows[-1] = (windows[-1][0], stop)
                else:
                    windows.append((first, stop))
        selected = [parts[i] for start, end in windows for i in range(start, end)]
        if destination:
            data = self.charge("".join(line + "\r\n" for line in selected))
            self.call([":output-file", destination, data])
        else:
            for part in selected:
                self.tick()
                self.output(self.charge(part))

    def pause(self, delay):
        if delay < 0:
            raise ScriptError("negative delay")
        if delay > self.delay or time.monotonic() + delay > self.until:
            raise LimitError("delay budget exceeded")
        self.delay -= delay
        if delay and self.cancel:
            deadline = time.monotonic() + delay
            while (left := deadline - time.monotonic()) > 0:
                self.tick()
                time.sleep(min(left, .1))
        elif delay:
            time.sleep(delay)

    def assign(self, cmd, args):
        if not args:
            raise ScriptError("expected variable name")
        target, rhs = args[0], args[1:]
        indexes = []
        if target.kind == "(" and cmd == ":set":
            path = target.body
            if len(path) < 3 or path[1].raw != "->":
                raise ScriptError("expected array element")
            key, start = name(path[0]), 2
            for i in range(2, len(path) + 1):
                if i == len(path) or path[i].raw == "->":
                    indexes.append(self.expr(path[start:i]))
                    start = i + 1
        else:
            key = name(target)
            # Unparenthesized paths consume one atom at each arrow. A
            # computed key can itself be a parenthesized expression.
            if cmd == ":set" and target.kind == "var":
                while rhs and rhs[0].raw == "->":
                    if len(rhs) < 2:
                        raise ScriptError("missing array index")
                    indexes.append(self.atom(rhs[1]))
                    rhs = rhs[2:]
        if cmd == ":global":
            local = self.scopes[-1]
            if key in local and local[key] is not GLOBAL_REF:
                # A named argument shadows a global of the same name.
                if not rhs:
                    return
                frame = local
            else:
                local[key] = GLOBAL_REF
                frame = self.scopes[0]
        elif cmd == ":set" and not self.dry:
            frame = self.scope(key)
        else:
            frame = self.scopes[-1]
        if not rhs and not indexes:
            if cmd == ":set":
                frame.pop(key, None)
            elif cmd == ":local" or key not in frame:
                frame[key] = NOTHING
            return
        if not rhs:
            value = None
        elif len(rhs) >= 2 and rhs[0].raw == "do" and rhs[1].raw == "=":
            value = self.charge(Function(block(rhs[2:]), rhs[2].raw[1:-1]))
            if self.dry:
                outer, self.review_loops = self.review_loops, 0
                try:
                    self.program(value.body, {})
                finally:
                    self.review_loops = outer
        else:
            value = self.expr(rhs)
        if indexes and not self.dry:
            previous = frame[key]
            parents = []
            for index in indexes:
                self.tick()
                parents.append((previous, index))
                if len(parents) < len(indexes):
                    previous = binary("->", previous, index)
            delete = not rhs
            for previous, index in reversed(parents):
                if isinstance(previous, list) and type(index) is int and 0 <= index <= len(previous):
                    array = previous.copy()
                    array[index:index + 1] = [] if delete else [value]
                else:
                    array = {str(k): v for k, v in items(previous)}
                    if delete:
                        array.pop(text(index), None)
                        if type(index) is int and index >= 0 and isinstance(previous, dict) and str(index) in previous:
                            # Positional keys of mixed tables stay contiguous.
                            array = {str(k - 1 if isinstance(k, int) and k > index else k): v
                                     for k, v in items(array)}
                    else:
                        array[text(index)] = value
                value, delete = self.charge(array), False
        frame[key] = value

    def control(self, cmd, args):
        pos, kw = arguments(args)
        if cmd in (":if", ":while") and len(pos) > 1:
            pos = [[token for operand in pos for token in operand]]
        if cmd == ":do" and "while" in kw and len(pos) > 1:
            kw["while"] = kw["while"] + [t for group in pos[1:] for t in group]
            pos = pos[:1]

        def body(k):
            if k not in kw:
                raise ScriptError(f"missing {k}= block")
            return block(kw[k])

        def check(count, required, optional=()):
            if len(pos) != count or not set(required) <= kw.keys() or kw.keys() - set(required) - set(optional):
                raise ScriptError(f"invalid arguments to {cmd}")

        if cmd == ":retry":
            check(0, ("command", "max"), ("delay",))
            operand = kw["command"]
            # A function reference is already parsed code. Invoke it anew
            # on each attempt without evaluating a string as a program.
            attempt = operand if len(operand) == 1 and operand[0].kind == "var" else body("command")
            count = self.expr(kw["max"])
            delay = self.expr(kw["delay"]) if "delay" in kw else 0
            if self.dry:
                return self.program(attempt, {})
            count, delay = numeric(count), seconds(delay)
            if count < 1 or delay < 0:
                raise ScriptError("invalid retry count or delay")
            for i in range(count):
                self.tick()
                try:
                    return self.program(attempt, {})
                except LimitError:
                    raise
                except ScriptError:
                    if i + 1 == count:
                        raise
                    self.pause(delay)

        if cmd == ":if":
            check(1, ("do",), ("else",))
            cond = self.expr(pos[0])
            yes = body("do")
            no = body("else") if "else" in kw else []
            if self.dry:
                self.program(yes, {})
            return self.program(yes if truth(cond) and not self.dry else no, {})
        if cmd == ":onerror" or (cmd == ":do" and "on-error" in kw):
            if cmd == ":onerror":
                if len(pos) == 2:
                    if "in" in kw:
                        raise ScriptError("duplicate onerror block")
                    kw["in"] = pos.pop()
                check(1, ("in",), ("do",))
                if len(pos[0]) != 1:
                    raise ScriptError("expected an error variable")
                if "do" in kw and args[0] is not pos[0][0]:
                    raise ScriptError("declare the error variable before the handler")
                target, attempt = name(pos[0][0]), body("in")
                handler = body("do") if "do" in kw else []
            else:
                check(1, ("on-error",))
                target, attempt, handler = "message", block(pos[0]), body("on-error")
            try:
                self.program(attempt, {})
            except LimitError:
                raise
            except ScriptError as exc:
                if self.dry:
                    raise
                self.program(handler, {target: exc.message})
                return True
            if self.dry:
                self.program(handler, {})
            return False
        if cmd in (":while", ":do"):
            if cmd == ":do":
                check(1, (), ("while",))
                loop, test = block(pos[0]), kw.get("while")
            else:
                check(1, ("do",))
                loop, test = body("do"), pos[0]
            if self.dry:
                if test:
                    self.expr(test)
                return self.inspect_loop(loop)
            first = True
            while (first and cmd == ":do") or (test and truth(self.expr(test))):
                first = False
                try:
                    self.program(loop, {})
                except Continue:
                    continue
                except Break:
                    break
            return
        if cmd == ":for":
            check(1, ("from", "to", "do"), ("step",))
            if len(pos[0]) != 1:
                raise ScriptError("expected one loop variable")
            var = name(pos[0][0])
            start, end = self.expr(kw["from"]), self.expr(kw["to"])
            step = self.expr(kw["step"]) if "step" in kw else None
            if not self.dry:
                start, end = numeric(start), numeric(end)
                step = numeric(step) if step is not None else (1 if start <= end else -1)
                if not step:
                    raise ScriptError("zero loop step")
                frames = ({var: i} for i in range(start, end + (1 if step > 0 else -1), step))
        else:
            if len(pos) > 1 and sum(t.raw == "," for group in pos for t in group) == 1:
                pos = [[t for group in pos for t in group]]
            check(1, ("in", "do"))
            names = pos[0]
            if len(names) != 1 and not (len(names) == 3 and names[1].raw == ","):
                raise ScriptError("expected foreach value or key,value")
            val = name(names[-1])
            key = name(names[0]) if len(names) == 3 else None
            if key == val:
                raise ScriptError("foreach variables must differ")
            values = self.expr(kw["in"])
            if not self.dry:
                frames = ({key: k, val: v} if key else {val: v} for k, v in items(values))
        loop = body("do")
        if self.dry:
            return self.inspect_loop(loop)
        for frame in frames:
            try:
                self.program(loop, frame)
            except Continue:
                continue
            except Break:
                break

    def builtin(self, cmd, args):
        if cmd == ":beep":
            pos, kw = arguments(args)
            if pos or kw.keys() - {"frequency", "length"}:
                raise ScriptError("expected :beep [frequency=Hz] [length=time]")
            frequency = self.expr(kw["frequency"]) if "frequency" in kw else 1000
            length = self.expr(kw["length"]) if "length" in kw else "100ms"
            if self.dry:
                return
            hz, ns = numeric(frequency), nanoseconds(length)
            if not 40 <= hz <= 12000 or not 10**6 <= ns <= 10**9:
                raise ScriptError("beep requires 40..12000 Hz and 1ms..1s")
            ms = (ns + 999999) // 10**6
            if (not self.tones_left or ms > self.tone_ms_left or ms / 1000 > self.delay
                    or time.monotonic() + ms / 1000 > self.until):
                raise LimitError("speaker budget exceeded")
            self.tones_left -= 1
            self.tone_ms_left -= ms
            self.call([cmd, str(hz), str(ms)])
            self.pause(ms / 1000)
            return
        if cmd == ":jobname":
            if args:
                raise ScriptError("unexpected :jobname arguments")
            return self.call([cmd])
        if cmd == ":environment":
            return self.device([Token("word", "/system/script/environment", self.line, True)] + args)
        if cmd == ":log":
            if len(args) < 2 or args[0].raw not in ("info", "debug", "warning", "error"):
                raise ScriptError("expected log topic and message")
            return self.call([cmd, args[0].raw, text(self.expr(args[1:]))])
        if cmd == ":resolve":
            pos, kw = arguments(args)
            if "domain-name" in kw:
                pos.append(kw.pop("domain-name"))
            if len(pos) != 1 or kw.keys() - {"type", "server", "server-port"}:
                raise ScriptError("expected :resolve domain-name=... [type=ipv4|ipv6|any|any6] [server=address] [server-port=53]")
            host = ("".join(t.raw for t in pos[0]) if all(t.kind == "word" for t in pos[0])
                    else text(self.expr(pos[0])))
            family = text(self.expr(kw["type"])) if "type" in kw else "any"
            server = text(self.expr(kw["server"])) if "server" in kw else ""
            port = self.expr(kw["server-port"]) if "server-port" in kw else 53
            if not self.dry:
                if numeric(port) != 53:
                    raise ScriptError("only the configured DNS port is permitted")
                self.resolutions_left -= 1
                if self.resolutions_left < 0:
                    raise LimitError("DNS lookup limit exceeded")
            return self.call([cmd, host, family, server])
        if cmd == ":nothing":
            return None
        if cmd == ":timestamp":
            local = bool(args)
            if args and "".join(t.raw for t in args) != "use-tz":
                pos, kw = arguments(args)
                if pos or set(kw) != {"use-tz"}:
                    raise ScriptError("expected :timestamp [use-tz]")
                value = text(self.expr(kw["use-tz"]))
                if not self.dry and value not in ("yes", "true", "1", "no", "false", "0"):
                    raise ScriptError("expected boolean use-tz")
                local = value in ("yes", "true", "1")
            offset = time.localtime().tm_gmtoff if local else 0
            return duration(time.time_ns() + offset * 10**9)
        if cmd == ":time":
            start = time.monotonic_ns()
            if len(args) == 1 and args[0].kind == "var":
                self.program(args, {})
            elif len(args) == 1 and args[0].kind in ("(", "["):
                self.atom(args[0])
            else:
                self.program(block(args), {})
            return duration(time.monotonic_ns() - start)
        if cmd == ":range":
            groups = ordered_arguments(args, ("from", "to", "step"))
            bounds = [self.expr(group) for group in groups]
            if self.dry:
                return None
            return self.charge(range_values(*bounds))
        if cmd == ":rndstr":
            pos, kw = arguments(args)
            if pos or kw.keys() - {"from", "length"}:
                raise ScriptError("expected :rndstr [from=...] [length=...]")
            alphabet = text(self.expr(kw["from"])) if "from" in kw else string.ascii_letters + string.digits
            length = self.expr(kw["length"]) if "length" in kw else 16
            if self.dry:
                return
            if not alphabet or not 0 <= numeric(length) <= 4096:
                raise ScriptError("invalid alphabet or length")
            return self.charge("".join(secrets.choice(alphabet) for _ in range(numeric(length))))
        if cmd == ":rndnum":
            pos, kw = arguments(args)
            if pos or kw.keys() != {"from", "to"}:
                raise ScriptError("expected :rndnum from=... to=...")
            lo, hi = self.expr(kw["from"]), self.expr(kw["to"])
            if self.dry:
                return None
            lo, hi = numeric(lo), numeric(hi)
            if lo > hi:
                raise ScriptError("invalid random number bounds")
            return lo + secrets.randbelow(hi - lo + 1)
        supported = {":len", ":pick", ":find", ":typeof", ":tostr", ":tonum", ":tobool",
                     ":toarray", ":toip", ":toip6", ":totime", ":toupper", ":tolower",
                     ":tolf", ":tocrlf", ":tobase64", ":serialize", ":deserialize", ":convert",
                     ":tonsec", ":toid"}
        if cmd not in supported:
            raise ScriptError(f"unsupported command {cmd}")
        if cmd in (":serialize", ":deserialize", ":convert"):
            pos, kw = arguments(args)
            if "value" in kw:
                pos.append(kw.pop("value"))
            if len(pos) != 1:
                raise ScriptError("expected one conversion input")
            opts = {k: "".join(t.raw for t in g) if all(t.kind == "word" for t in g)
                    else self.expr(g) for k, g in kw.items()}
            # An explicit input format preserves literal leading zeroes and
            # separators. Without one, the console parses numeric operands.
            raw = "".join(t.raw for t in pos[0]) if all(t.kind == "word" for t in pos[0]) else ""
            if cmd == ":convert" and raw and ("from" in opts or re.fullmatch(r"(?:\d{1,3}\.){1,2}\d{1,8}", raw)):
                value = self.charge(raw)
            else:
                value = self.expr(pos[0])
            if self.dry:
                return
            if cmd == ":convert":
                if opts.keys() - {"from", "to", "transform"}:
                    raise ScriptError("unsupported conversion options")
                if opts.get("transform") in KEY_TRANSFORMS:
                    self.tick(200)
                return self.charge(convert(value, opts.get("from"), opts.get("to", "raw"),
                                           opts.get("transform", "none")))
            if cmd == ":serialize" and "file-name" in opts:
                destination = text(opts.pop("file-name"))
                if not destination:
                    raise ScriptError("expected a private output filename")
                data = self.charge(serialize(value, False, opts))
                self.call([":output-file", destination, data])
                return None
            return self.charge(serialize(value, cmd == ":deserialize", opts))
        if cmd == ":pick":
            groups = ordered_arguments(args, ("value", "start", "end"), {"from": "start", "to": "end"})
        elif cmd == ":find":
            groups = ordered_arguments(args, ("in", "key", "start"), {"value": "in", "from": "start"})
        else:
            groups = words(args)
            if len(groups) == 1 and [t.raw for t in args[:2]] == ["value", "="]:
                groups = [args[2:]]
        if not groups or len(groups) not in ((2, 3) if cmd in (":pick", ":find") else (1,)):
            raise ScriptError(f"wrong argument count for {cmd}")
        value, *extra = (self.expr(g) for g in groups)
        if self.dry:
            return None
        if cmd == ":len":
            if isinstance(value, str):
                return len(raw_bytes(value))
            return len(value) if isinstance(value, (dict, list)) else len(text(value))
        if cmd == ":typeof":
            return kind(value)
        if cmd in (":pick", ":find"):
            seq = [v for _, v in items(value)] if isinstance(value, dict) else value
            if isinstance(seq, str):
                seq = raw_bytes(seq)
            if cmd == ":pick":
                start = numeric(extra[0])
                if isinstance(seq, bytes):
                    if len(extra) == 1 and not 0 <= start < len(seq):
                        return None
                    end = numeric(extra[1]) if len(extra) == 2 else start + 1
                    return self.charge(raw_text(seq[start:end]))
                if len(extra) == 2:
                    return self.charge(seq[start:numeric(extra[1])])
                return seq[start] if 0 <= start < len(seq) else None
            if not isinstance(seq, (bytes, list)):
                raise ScriptError("expected a string or array")
            try:
                needle = raw_bytes(extra[0]) if isinstance(seq, bytes) else extra[0]
                index = seq.index(needle, max(0, numeric(extra[1]) + 1) if len(extra) > 1 else 0)
                return items(value)[index][0] if isinstance(value, dict) else index
            except ValueError:
                return None
        s = text(value)
        if cmd == ":tostr":
            return s
        if cmd == ":toarray":
            if isinstance(value, (list, dict)):
                return value
            if isinstance(value, Octets):
                return self.charge([Octets(part) for part in value.split(",")] if value else [])
            return self.charge(s.split(",") if s else [])
        transforms = {":toupper": "uc", ":tolower": "lc", ":tolf": "lf", ":tocrlf": "crlf"}
        if cmd in transforms:
            return self.charge(convert(value, source="raw", transform=transforms[cmd]))
        if cmd == ":tobase64":
            return self.charge(base64.b64encode(raw_bytes(value)).decode())
        try:
            if cmd == ":tonsec":
                return nanoseconds(value)
            if cmd == ":toid":
                if re.fullmatch(r"\*[0-9a-fA-F]{1,16}", s):
                    return ItemId(s.upper())
                n = numeric(value)
                return ItemId(f"*{n:X}") if n >= 0 else None
            if cmd == ":tonum":
                if isinstance(value, Address):
                    return int(ipaddress.ip_address(value))
                if isinstance(value, ItemId):
                    return int(s[1:], 16)
                if isinstance(value, Duration):
                    return nanoseconds(value) // 10**9
                return numeric(value)
            if cmd == ":tobool":
                return {"true": True, "false": False, "yes": True, "no": False, "1": True, "0": False}.get(s)
            if cmd == ":totime":
                return duration(nanoseconds(s))
            if cmd == ":toip" and re.fullmatch(r"(?:[0-9]{1,3}\.){1,2}[0-9]{1,8}", s):
                return Address(str(ipaddress.IPv4Address(_compact_address(s))))
            address = (ipaddress.IPv4Address if cmd == ":toip" else ipaddress.IPv6Address)(value)
            return Address(str(address))
        except ValueError:
            return None


def _interpret(runtime, source):
    try:
        mode = getattr(source, "file_import", None)
        if isinstance(mode, ImportMode) and not runtime.dry:
            try:
                result = runtime.import_file(source, mode)
            except LimitError:
                raise
            except ScriptError as exc:
                raise ScriptError(f"{source.name}: {exc}", exc.line) from None
        else:
            result = runtime.program(Lexer(source).tokens())
        runtime.tick()
        return result
    except Return as returned:
        return returned.args[0]
    except (Break, Continue):
        raise ScriptError("loop command used outside a loop", runtime.line) from None
    except RecursionError:
        raise LimitError("recursion limit exceeded", runtime.line) from None


def validate(source):
    """Check syntax, including untaken blocks. Never run device commands."""
    _interpret(Interpreter(None, {}, None, 100000, 0, 5, dry=True), source)


def run(source, command, globals=None, *, output=print, max_steps=100000, max_delay=10, max_seconds=30,
        cancel=None, persist_functions=False, console=False, event_fields=None):
    """Run a script and return :return or the final statement's value.

    The adapter accepts already-tokenized arguments and returns values or
    raises ValueError. The caller owns authorization and command timeouts.
    Globals are updated on successful completion. Function persistence is
    available only to callers that explicitly handle trusted global code.
    """
    shared = globals if globals is not None else {}
    runtime = Interpreter(command, shared, output, max_steps, max_delay, max_seconds, cancel=cancel)
    runtime.capture_depth = int(console)
    if event_fields is not None:
        # Bind typed data directly. In particular DHCP values never enter the
        # parser, process arguments, persisted globals, or a nested evaluator.
        if globals is not None or not isinstance(event_fields, dict):
            raise ScriptError("event handlers require an isolated local environment")
        runtime.event_context = True
        runtime.scopes[-1].update(runtime.charge(dict(event_fields)))
        runtime.commands_left = 32
    result = _interpret(runtime, source)
    if globals is not None:
        def data_only(item):
            # Trusted callers use a separate tagged encoding for saved
            # functions, including function-valued dictionary properties.
            if persist_functions and isinstance(item, Function):
                return item.source
            raise TypeError("unsupported global value")

        values = {k: v for k, v in runtime.scopes[0].items()
                  if v is not NOTHING and (persist_functions or not isinstance(v, Function))}
        bounded(values)
        try:
            json.dumps(values, default=data_only, allow_nan=False)
        except (TypeError, ValueError):
            raise ScriptError("globals must contain data only", runtime.line) from None
        shared.clear()
        shared.update(values)
    return None if result is NOTHING else result
