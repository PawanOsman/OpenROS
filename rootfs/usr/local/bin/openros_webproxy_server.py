# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The HTTP proxy of /ip/proxy: requests, CONNECT tunnels, redirected connections and the shared cache.

It runs without rights, in a process of its own. It never connects to an address the router itself has, whatever name,
spelling or redirect a client uses, so that no service of the router can be reached through it.
"""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from email.utils import formatdate, parsedate_to_datetime
import hashlib
import html
import ipaddress as ip
import json
import os
import re
import secrets
import socket
import syslog
import time

from openros_dns_static import Pattern

TOKEN = rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
REQUEST = re.compile(rb"(" + TOKEN + rb") ([\x21-\x7e]{1,16384}) HTTP/1\.([01])")
STATUS = re.compile(rb"HTTP/1\.([01]) ([1-9][0-9]{2})(?: ([\x20-\x7e\x80-\xff]*))?")
HEADER = re.compile(rb"(" + TOKEN + rb"):[ \t]*([\x20-\x7e\t\x80-\xff]*?)[ \t]*")
CHUNK = re.compile(rb"([0-9a-fA-F]{1,8})[ \t]*(?:;[\x20-\x7e\t]*)?\r\n")
HOST = re.compile(r"(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*")
HOP = {"connection", "keep-alive", "proxy-connection", "proxy-authorization", "proxy-authenticate", "te", "trailer",
       "transfer-encoding", "upgrade", "content-length", "expect", "host"}
GROUPS = ("access", "direct", "cache")
LOOKUPS = ("successes", "not-found", "non-cacheable", "denied", "expired", "no-expiration-info")
INSERTS = ("successes", "denied", "too-large", "no-memory", "errors")
REFRESHES = ("url-requests", "request-max-age", "expired", "response-max-age", "config-max-fresh", "heuristic", "other")
TOTALS = ("requests", "hits", "received-from-servers", "sent-to-clients", "hits-sent-to-clients")
# A tunnel goes to these ports. Any other one needs a rule in Access that allows it.
TUNNELS = {443, 563}
# Where clouds tell a machine its secrets.
METADATA = {ip.ip_address(text) for text in ("169.254.169.254", "100.100.100.200", "fd00:ec2::254")}
NAT64 = ip.IPv6Network("64:ff9b::/96")
HEAD_LIMIT, BLOCK = 65536, 65536
# Seconds without progress before a connection ends, by what it does.
PATIENCE = {"rx header": 30, "idle": 60, "resolving": 20, "connecting": 90, "waiting": 180, "rx body": 180, "tx header": 60,
            "tx body": 180, "tunnel": 3600}
OBJECT_LIMIT, HELD_LIMIT = 32 << 20, 64 << 20
ENTRIES = 65536
SIGNATURE = "OpenROS HTTP proxy"
PAGE = """<!doctype html>
<html lang="en"><meta charset="utf-8"><title>$(status)</title>
<body><h1>$(status)</h1>
<p>The proxy could not get <b>$(url)</b>.</p>
$(if error)<p>$(error)</p>
$(endif)<p>Questions go to $(admin).</p>
<hr><small>$(signature)</small></body></html>
"""
WORDS = {302: "Found", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 431: "Request Header Fields Too Large",
         501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout", 508: "Loop Detected"}
ITSELF = "The proxy does not lead to the router itself."


class Refused(Exception):
    """A request the proxy answers itself."""

    def __init__(self, status, error="", location=""):
        super().__init__(error)
        self.status, self.error, self.location = status, error, location


# ---- rules ----
def turned(text):
    """(whether the value has a ! in front, the value)."""
    return (True, text[1:].strip()) if text.startswith("!") else (False, text)


def span(text):
    """(version, first, last) of an address, a prefix or a range."""
    first, dash, last = text.partition("-")
    if dash:
        first, last = ip.ip_address(first.strip()), ip.ip_address(last.strip())
        if first.version != last.version or first > last:
            raise ValueError("The first address of a range comes before the last")
        return first.version, int(first), int(last)
    network = ip.ip_network(text, strict=False)
    return network.version, int(network[0]), int(network[-1])


def ports(text):
    """The ranges of a list such as 80,8000-8010."""
    found = []
    for part in text.split(","):
        match = re.fullmatch(r"\s*(\d{1,5})(?:\s*-\s*(\d{1,5}))?\s*", part)
        low, high = (int(match[1]), int(match[2] or match[1])) if match else (1, 0)
        if not 0 <= low <= high <= 65535:
            raise ValueError("Use ports such as 80,8000-8010")
        found.append((low, high))
    return found


class Glob:
    """A text with * and ?, or a regular expression after a colon. The time it takes does not depend on tricks of the text."""

    def __init__(self, text, fold=False):
        self.fold = fold
        self.pattern = Pattern(text[1:]) if text.startswith(":") else None
        if self.pattern:
            return
        if len(text) > 1024 or not text.isprintable():
            raise ValueError("Use up to 1024 printable characters")
        self.parts = [(re.compile("".join("." if char == "?" else re.escape(char) for char in part), re.DOTALL | re.ASCII), len(part))
                      for part in (text.lower() if fold else text).split("*")]

    def fits(self, text):
        if self.pattern:
            return self.pattern.search(text)
        text = text.lower() if self.fold else text
        (first, size), rest = self.parts[0], self.parts[1:]
        if not first.match(text):
            return False
        if not rest:
            return len(text) == size
        at, (last, tail) = size, rest[-1]
        for part, _ in rest[:-1]:
            found = part.search(text, at)
            if not found:
                return False
            at = found.end()
        return len(text) - tail >= at and bool(last.match(text, len(text) - tail))


class Rule:
    def __init__(self, row):
        self.id, self.action, self.data = row[".id"], row.get("action", "allow"), row.get("action-data", "")
        self.tests = []
        self.resolves = bool(row.get("dst-address"))
        # A rule that names tunnels or ports can open a tunnel to a port that is closed otherwise.
        self.opens = bool(row.get("dst-port")) or row.get("method", "").upper() == "CONNECT"
        for key in ("src-address", "dst-address"):
            if row.get(key):
                negated, text = turned(row[key])
                self.tests.append((key, negated, self._inside(span(text))))
        for key in ("dst-port", "local-port"):
            if row.get(key):
                negated, text = turned(str(row[key]))
                ranges = ports(text)
                self.tests.append((key, negated, lambda port, ranges=ranges: any(low <= port <= high for low, high in ranges)))
        for key in ("dst-host", "path"):
            if row.get(key):
                negated, text = turned(row[key])
                self.tests.append((key, negated, Glob(text, key == "dst-host").fits))
        if row.get("method"):
            negated, text = turned(row["method"])
            if not re.fullmatch(TOKEN.decode(), text):
                raise ValueError("Use one method, such as GET or CONNECT")
            self.tests.append(("method", negated, lambda method, word=text.upper(): method.upper() == word))

    @staticmethod
    def _inside(limits):
        version, first, last = limits
        return lambda address: address.version == version and first <= int(address) <= last

    def fits(self, facts):
        # What a request does not have, such as the path of a tunnel, fits no value and no !value.
        return all(facts.get(key) is not None and bool(test(facts[key])) != negated for key, negated, test in self.tests)


# ---- addresses ----
def bare(address):
    """An address without the interface it is valid on, and the IPv4 address in a mapped one."""
    address = ip.ip_address(str(address).partition("%")[0])
    return getattr(address, "ipv4_mapped", None) or address


def own(address):
    """True when the router itself answers at an address. The kernel answers a question to itself from the address it asks,
    and connecting a datagram socket sends nothing."""
    if address.is_loopback or address.is_unspecified or address.is_multicast or address == ip.IPv4Address("255.255.255.255"):
        return True
    if address.version == 4 and address in ip.IPv4Network("0.0.0.0/8"):
        return True
    with socket.socket(socket.AF_INET if address.version == 4 else socket.AF_INET6, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect((str(address), 9))
        except OSError:
            return False
        return bare(probe.getsockname()[0]) == address


def nearby(address):
    """True for a client that has an address of a local network, or of one that a port of the router is in. The network that
    leads to the Internet does not count."""
    if not address.is_global:
        return True
    networks, outside = [], set()
    try:
        lines = [line.split() for line in open("/proc/net/route" if address.version == 4 else "/proc/net/ipv6_route")]
        for line in lines[1:] if address.version == 4 else lines:
            if address.version == 4:
                start, mask = (int.from_bytes(bytes.fromhex(line[at]), "little") for at in (1, 7))
                network, flags, name = ip.ip_network((start, mask.bit_count())), int(line[3], 16), line[0]
            else:
                network, flags, name = ip.ip_network((int(line[0], 16), int(line[1], 16))), int(line[8], 16), line[9]
            if not network.prefixlen:
                outside.add(name)
            elif not flags & 2:  # No gateway, so its members are neighbours.
                networks.append((network, name))
    except (OSError, ValueError, IndexError):
        return False
    return any(address in network for network, name in networks if name not in outside)


def closed(address):
    """Why the proxy does not go to an address, or nothing."""
    inner = [address]
    if address.version == 6:
        inner += [found for found in (address.sixtofour, ip.IPv4Address(int(address) & 0xffffffff) if address in NAT64 else None) if found]
    if any(own(item) for item in inner):
        return ITSELF
    if any(item.is_link_local or item in METADATA for item in inner):
        return "The proxy does not lead to addresses of one link."
    return ""


# ---- messages ----
class Head:
    """The first line and the header lines of a message."""

    def __init__(self, lines):
        self.lines = lines

    @classmethod
    def parse(cls, raw):
        lines, found = raw[:-4].split(b"\r\n"), []
        for line in lines[1:]:
            match = HEADER.fullmatch(line)
            if not match or len(found) >= 128:
                raise ValueError("bad header")
            found.append((match[1].decode("ascii"), match[2].decode("latin-1")))
        return lines[0], cls(found)

    def all(self, name):
        return [value for key, value in self.lines if key.lower() == name]

    def one(self, name, default=""):
        return ", ".join(self.all(name)) or default

    def words(self, name):
        return [word.strip().lower() for word in self.one(name).split(",") if word.strip()]

    def passed(self):
        """The lines that go on to the next one: none that speaks of this connection only."""
        named = {*self.words("connection"), *self.words("proxy-connection")}
        return [(key, value) for key, value in self.lines if key.lower() not in HOP and key.lower() not in named]

    def length(self, version):
        """How the body is framed: a number of bytes, "chunked" or None. A message that says two things is refused, since the
        next one on the way could read it differently."""
        sizes, coding = self.all("content-length"), self.words("transfer-encoding")
        if coding:
            if coding != ["chunked"] or sizes or version == 0:
                raise ValueError("bad framing")
            return "chunked"
        if sizes:
            if len(sizes) != 1 or not re.fullmatch(r"[0-9]{1,15}", sizes[0]):
                raise ValueError("bad framing")
            return int(sizes[0])
        return None


def written(first, lines):
    return "".join([first, "\r\n", *(f"{key}: {value}\r\n" for key, value in lines), "\r\n"]).encode("latin-1")


async def pieces(reader, length, link):
    """The bytes of a body, as they come."""
    if length == "chunked":
        while True:
            match = CHUNK.fullmatch(await reader.readuntil(b"\r\n"))
            if not match:
                raise ValueError("bad chunk")
            size = int(match[1], 16)
            if not size:
                break
            async for part in pieces(reader, size, link):
                yield part
            if await reader.readexactly(2) != b"\r\n":
                raise ValueError("bad chunk")
        for _ in range(128):
            if await reader.readuntil(b"\r\n") == b"\r\n":
                return
        raise ValueError("bad trailer")
    left = length
    while left is None or left:
        part = await reader.read(BLOCK if left is None else min(BLOCK, left))
        if not part:
            if left is None:
                return
            raise ConnectionError("short body")
        link.received(len(part))
        if left is not None:
            left -= len(part)
        yield part


class Link:
    """One connection, as /ip/proxy/connections lists it."""

    def __init__(self, proxy, writer, client, state):
        self.proxy, self.writer, self.client = proxy, writer, client
        self.id = f"*{next(proxy.numbers):X}"
        self.here, self.there = writer.get_extra_info("sockname"), writer.get_extra_info("peername")
        self.rx = self.tx = 0
        self.protocol = ""
        self.enter(state)
        proxy.links[self.id] = self

    def enter(self, state):
        self.state, self.touched = state, time.monotonic()

    def received(self, count):
        self.rx += count
        self.touched = time.monotonic()
        if not self.client:
            self.proxy.totals["received-from-servers"] += count

    async def send(self, data):
        self.writer.write(data)
        await self.writer.drain()
        self.tx += len(data)
        self.touched = time.monotonic()
        if self.client:
            self.proxy.totals["sent-to-clients"] += len(data)

    def row(self):
        source, target = (self.there, self.here) if self.client else (self.here, self.there)
        return {".id": self.id, "client": self.client, "server": not self.client, "src-address": str(bare(source[0])),
                "dst-address": str(bare(target[0])), "dst-port": target[1], "last-protocol": self.protocol,
                "state": "tx body" if self.state == "tunnel" else self.state, "rx-bytes": self.rx, "tx-bytes": self.tx}

    def close(self, abort=False):
        self.proxy.links.pop(self.id, None)
        self.writer.transport.abort() if abort else self.writer.close()


# ---- the cache ----
def moment(text):
    try:
        found = parsedate_to_datetime(text)
        return found.timestamp() if found.tzinfo else None
    except (TypeError, ValueError, OverflowError, IndexError):
        return None


def directives(head):
    """The words of Cache-Control, {word: number or None}. A word that is given twice or has a bad number forbids the cache."""
    found = {}
    for word in head.words("cache-control"):
        name, _, value = word.partition("=")
        value = value.strip('"')
        if name in ("max-age", "s-maxage"):
            if not re.fullmatch(r"[0-9]{1,10}", value) or name in found:
                return {"no-store": None}
            found[name] = int(value)
        else:
            found[name] = value or None
    return found


def lifetime(status, head, limit, now):
    """(how long an answer stays fresh, what says so, how old it is), or a word of LOOKUPS that says why it is not kept."""
    said = directives(head)
    if (status not in (200, 203, 301, 410) or said.keys() & {"no-store", "private", "no-cache"} or head.all("set-cookie")
            or head.all("www-authenticate") or head.one("pragma").lower() == "no-cache"
            or set(head.words("vary")) - {"accept-encoding"} or head.all("content-range")):
        return "non-cacheable"
    date, age = moment(head.one("date")) or now, head.one("age")
    age = max(0.0, now - date, float(age) if re.fullmatch(r"[0-9]{1,10}", age) else 0.0)
    changed = moment(head.one("last-modified"))
    if "s-maxage" in said or "max-age" in said:
        fresh, why = said.get("s-maxage", said.get("max-age")), "response-max-age"
    elif head.all("expires"):
        fresh, why = (moment(head.one("expires")) or 0) - date, "expired"
    elif changed:
        # The usual guess: what did not change for ten days stays as it is for another one.
        fresh, why = min(max(0.0, (date - changed) / 10), 86400), "heuristic"
    else:
        return "no-expiration-info"
    if fresh > limit:
        fresh, why = limit, "config-max-fresh"
    return (fresh, why, age) if fresh > age else "no-expiration-info"


class Entry:
    def __init__(self, key, status, reason, lines, data, found, now, length=None):
        self.key, self.status, self.reason, self.lines, self.data = key, status, reason, lines, data
        self.fresh, self.why, age = found
        self.since, self.accessed = now - age, now
        self.length = len(data) if length is None else length

    def age(self, now):
        return max(0, now - self.since)

    def head(self):
        return Head(self.lines)


class Cache:
    """What was kept, in memory or in files of one directory. What was not used for the longest time goes first."""

    def __init__(self, folder=None):
        self.entries, self.used, self.folder, self.limit = {}, 0, folder, 0
        self.building = folder is not None

    @staticmethod
    def name(key):
        return hashlib.sha256("\n".join(key).encode()).hexdigest()

    def load(self):
        """The files that an earlier run left. Anything else in the directory goes."""
        now, found = time.time(), []
        for name in os.listdir(self.folder):
            try:
                with open(os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.folder), "rb") as file:
                    kept = json.loads(file.readline(HEAD_LIMIT))
                    size = os.fstat(file.fileno()).st_size - file.tell()
                entry = Entry(tuple(kept["key"]), kept["status"], kept["reason"], [tuple(line) for line in kept["lines"]], None,
                              (kept["fresh"], kept["why"], now - kept["since"]), now, kept["length"])
                entry.accessed = kept["accessed"]
                if size != entry.length or self.name(entry.key) != name or entry.why not in REFRESHES or len(found) >= ENTRIES:
                    raise ValueError
                found.append(entry)
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                self._unlink(name)
        return sorted(found, key=lambda entry: entry.accessed)

    def take(self, found):
        for entry in found:
            if entry.key not in self.entries:
                self.entries[entry.key] = entry
                self.used += entry.length
        self.building = False

    def _unlink(self, name):
        try:
            os.unlink(name, dir_fd=self.folder)
        except OSError:
            pass

    def drop(self, key):
        entry = self.entries.pop(key, None)
        if entry:
            self.used -= entry.length
            if self.folder is not None:
                self._unlink(self.name(key))

    def clear(self):
        for key in list(self.entries):
            self.drop(key)

    def get(self, key):
        entry = self.entries.pop(key, None)
        if entry:
            self.entries[key] = entry
        return entry

    def read(self, entry):
        if entry.data is not None:
            return entry.data
        with open(os.open(self.name(entry.key), os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.folder), "rb") as file:
            file.readline(HEAD_LIMIT)
            data = file.read(entry.length + 1)
        if len(data) != entry.length:
            raise OSError("damaged file")
        return data

    def put(self, entry):
        """Keep an answer. Returns the word of INSERTS that says how it went."""
        room = self.limit
        self.drop(entry.key)
        if self.folder is not None:
            # The data disk also keeps the settings. Half of what is free is left alone.
            space = os.fstatvfs(self.folder)
            room = min(room, self.used + space.f_bavail * space.f_frsize // 2)
        if entry.length > room:
            return "no-memory"
        while self.entries and (self.used + entry.length > room or len(self.entries) >= ENTRIES):
            self.drop(next(iter(self.entries)))
        if self.folder is not None:
            name, half = self.name(entry.key), ".new-" + secrets.token_hex(8)
            head = json.dumps({key: getattr(entry, key) for key in ("key", "status", "reason", "lines", "fresh", "why", "since", "length",
                                                                    "accessed")}).encode()
            try:
                if len(head) >= HEAD_LIMIT:
                    raise OSError("too many header lines")
                with open(os.open(half, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=self.folder), "wb") as file:
                    file.write(head + b"\n" + entry.data)
                os.replace(half, name, src_dir_fd=self.folder, dst_dir_fd=self.folder)
            except OSError:
                self._unlink(half)
                return "errors"
            entry.data = None
        self.entries[entry.key] = entry
        self.used += entry.length
        return "successes"


# ---- the proxy ----
class Target:
    """What a request asks for."""

    def __init__(self, method, target, head):
        self.method, self.path = method, None
        if method == "CONNECT":
            text, port = target, None
        elif target[:7].lower() == "http://":
            text, slash, rest = re.fullmatch(r"([^/?#]*)(/?)(.*)", target[7:]).groups()
            self.path, port = "/" + rest, 80
        elif target.startswith("/") or target == "*" and method == "OPTIONS":
            # A connection that a NAT rule sent here. Only its Host line says where it was going.
            hosts = head.all("host")
            if len(hosts) != 1:
                raise Refused(400, "The request does not name one host.")
            text, self.path, port = hosts[0], target, 80
        elif re.match(r"[a-z][a-z0-9+.-]*:", target, re.IGNORECASE):
            raise Refused(501, "This proxy takes http addresses, and tunnels for the others.")
        else:
            raise Refused(400, "The address cannot be read.")
        match = re.fullmatch(r"(\[[0-9A-Fa-f:.]{2,45}\]|[^:\[\]@/?#\\]{1,254})(?::([0-9]{1,5}))?", text)
        if not match or not (match[2] or port) or match[2] and not 1 <= int(match[2]) <= 65535:
            raise Refused(400, "The address cannot be read.")
        self.port, self.host = int(match[2] or port), match[1].lower().removesuffix(".")
        if self.host.startswith("["):
            try:
                self.host = str(ip.IPv6Address(self.host[1:-1]))
            except ValueError:
                raise Refused(400, "The address cannot be read.") from None
        elif not HOST.fullmatch(self.host):
            raise Refused(400, "The name of the server cannot be read.")
        self.path = self.path and self.path.partition("#")[0]

    @property
    def authority(self):
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}" if self.port != 80 or self.method == "CONNECT" else host

    @property
    def url(self):
        return self.authority if self.path is None else f"http://{self.authority}{self.path if self.path != '*' else ''}"


class Proxy:
    def __init__(self, config, folder=None):
        self.identity, self.numbers = secrets.token_hex(8), iter(range(1, 1 << 60))
        self.links, self.locks = {}, {}
        self.started, self.totals = time.monotonic(), dict.fromkeys(TOTALS, 0)
        self.lookups, self.inserts, self.refreshes = (dict.fromkeys(names, 0) for names in (LOOKUPS, INSERTS, REFRESHES))
        self.hits = {group: {} for group in GROUPS}
        self.cache, self.serving, self.held, self.told = Cache(folder), 0, 0, []
        self.configure(config)

    def configure(self, config):
        """Take new settings. Connections that are open go on."""
        self.settings = settings = config["settings"]
        self.rules = {group: [Rule(row) for row in config[group] if not row["disabled"]] for group in GROUPS}
        self.hits = {group: {row[".id"]: self.hits[group].get(row[".id"], 0) for row in config[group]} for group in GROUPS}
        self.resolves = any(rule.resolves for rules in self.rules.values() for rule in rules)
        self.page = config.get("page") or PAGE
        self.source, self.parent = (None if ip.ip_address(settings[key]).is_unspecified else bare(settings[key])
                                    for key in ("src-address", "parent-proxy"))
        self.cache.limit, self.max_fresh = config["cache-limit"], config["max-fresh"]
        self.object_limit = min(settings["max-cache-object-size"] << 10, OBJECT_LIMIT)
        if not self.cache.limit:
            self.cache.clear()

    # ---- what the management asks ----
    def control(self, op, given=None):
        if op == "status":
            clients = sum(link.client for link in self.links.values())
            return {"status": "invalid address" if self.source and not own(self.source) else
                    "building cache" if self.cache.building else "running" if self.cache.limit else "passthrough",
                    "uptime": int(time.monotonic() - self.started), "client-connections": clients,
                    "server-connections": len(self.links) - clients, "cache-used": self.cache.used, **self.totals}
        if op in ("lookups", "inserts", "refreshes"):
            return getattr(self, op)
        if op == "hits":
            return self.hits[given]
        if op == "reset":
            group, ref = given
            for key in self.hits[group]:
                if ref in (None, key):
                    self.hits[group][key] = 0
        elif op == "connections":
            return [link.row() for link in list(self.links.values())]
        elif op == "drop":
            if given not in self.links:
                raise ValueError("no such item")
            self.links[given].close(abort=True)
        elif op == "contents":
            return [{".id": self._ref(key), "uri": key[0], "file-size": entry.length, "last-accessed": entry.accessed,
                     "last-modified": moment(entry.head().one("last-modified"))}
                    for key, entry in list(self.cache.entries.items())[-10000:]]
        elif op == "evict":
            key = next((key for key in self.cache.entries if self._ref(key) == given), None)
            if not key:
                raise ValueError("no such item")
            self.cache.drop(key)
        elif op == "clear":
            self.cache.clear()
        elif op == "configure":
            self.configure(given)
        else:
            raise ValueError("Unknown request")
        return {}

    def _ref(self, key):
        return "*" + self.cache.name(key)[:15].upper()

    # ---- the way to the server ----
    def rule(self, group, facts):
        rule = self._first(group, facts)
        if rule:
            self.hits[group][rule.id] = self.hits[group].get(rule.id, 0) + 1
        return rule

    def _first(self, group, facts):
        return next((rule for rule in self.rules[group] if rule.fits(facts)), None)

    def _alike(self, group, facts, addresses, rule):
        """The addresses of a name to which the same rule applies. The others are not a way around it."""
        return addresses and [address for address in addresses if self._first(group, {**facts, "dst-address": address}) is rule]

    async def resolve(self, host, port):
        try:
            async with asyncio.timeout(15):
                found = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except TimeoutError:
            raise Refused(504, "No answer to the question for this name.") from None
        except (OSError, UnicodeError):
            raise Refused(404, "This name does not exist.") from None
        addresses = list(dict.fromkeys(bare(item[4][0]) for item in found))
        if not addresses:
            raise Refused(404, "This name has no address.")
        return addresses

    @staticmethod
    def literal(host):
        """The parent proxy looks names up. An address is also not sent there when it is closed here."""
        try:
            reason = closed(bare(socket.inet_ntoa(socket.inet_aton(host)) if ":" not in host else host))
        except (OSError, ValueError):
            reason = ITSELF if host == "localhost" or host.endswith(".localhost") else ""
        if reason:
            raise Refused(403, reason)

    async def connect(self, addresses, port):
        """A connection to the first address that takes one. Every address of a name must be one the proxy may go to."""
        for address in addresses:
            if reason := closed(address):
                raise Refused(403, reason)
        for address in addresses[:8]:
            source = (str(self.source), 0) if self.source and self.source.version == address.version else None
            try:
                async with asyncio.timeout(10):
                    reader, writer = await asyncio.open_connection(str(address), port, local_addr=source, limit=HEAD_LIMIT)
            except OSError:
                continue
            # The address was checked before. This holds also when it became one of the router in the meantime.
            if bare(writer.get_extra_info("sockname")[0]) == bare(writer.get_extra_info("peername")[0]):
                writer.transport.abort()
                raise Refused(403, ITSELF)
            return reader, writer
        raise Refused(504, "The server does not answer.")

    async def server(self, link, target, facts, addresses):
        """(reader, link of the server, whether it is the parent proxy)."""
        if sum(not other.client for other in self.links.values()) >= self.settings["max-server-connections"]:
            raise Refused(503, "The proxy has too many connections to servers.")
        rule = self.rule("direct", facts) if self.parent else None
        through = bool(self.parent) and (rule is None or rule.action != "allow")
        if self.parent:
            addresses = self._alike("direct", facts, addresses, rule)
        if through:
            self.literal(target.host)
        elif addresses is None:
            link.enter("resolving")
            addresses = await self.resolve(target.host, target.port)
        link.enter("connecting")
        reader, writer = await self.connect([self.parent] if through else addresses,
                                            (self.settings["parent-proxy-port"] or 8080) if through else target.port)
        return reader, Link(self, writer, False, "waiting"), through

    # ---- one client ----
    async def client(self, reader, writer):
        if self.serving >= self.settings["max-client-connections"]:
            writer.transport.abort()
            return
        self.serving += 1
        link = Link(self, writer, True, "rx header")
        try:
            while await self.request(reader, link):
                link.enter("idle")
        except (OSError, EOFError, ValueError, asyncio.LimitOverrunError):
            pass
        finally:
            self.serving -= 1
            link.close()

    async def head(self, reader, link):
        raw = await reader.readuntil(b"\r\n\r\n")
        link.received(len(raw))
        return raw

    async def request(self, reader, link):
        """Serve one request. Returns whether the connection can take another one."""
        method, url, keep, length, sent = "GET", "", False, None, link.tx
        try:
            try:
                raw = await self.head(reader, link)
            except asyncio.LimitOverrunError:
                raise Refused(431, "The request is too long.") from None
            self.totals["requests"] += 1
            link.enter("rx header")
            try:
                first, head = Head.parse(raw)
                match = REQUEST.fullmatch(first)
                if not match:
                    raise ValueError("bad request")
                method, url, version = match[1].decode(), match[2].decode(), int(match[3])
                length = head.length(version)
                if method == "CONNECT" and length is not None:
                    raise ValueError("bad framing")
            except ValueError:
                raise Refused(400, "The request cannot be read.") from None
            link.protocol = f"HTTP/1.{version}"
            target = Target(method, url, head)
            url = target.url
            said = {*head.words("connection"), *head.words("proxy-connection")}
            keep = "close" not in said and (version == 1 or "keep-alive" in said)
            if self.identity in head.words("x-proxy-id"):
                raise Refused(508, "The request came from this proxy.")
            await self.serve(reader, link, target, head, version, length, keep)
            return keep
        except Refused as answer:
            if link.tx != sent:
                # An answer has begun. The client notices that it ends too early.
                return False
            # What is left of a body would be read as the next request.
            keep = keep and not length and method != "CONNECT"
            await self.refuse(link, method, url, answer, keep)
            return keep

    async def refuse(self, link, method, url, answer, keep):
        status = f"{answer.status} {WORDS[answer.status]}"
        values = {"status": status, "url": url[:2048], "error": answer.error, "admin": self.settings["cache-administrator"],
                  "signature": SIGNATURE}
        page = re.sub(r"\$\(if (\w+)\)(.*?)\$\(endif\)", lambda found: found[2] if values.get(found[1]) else "", self.page,
                      flags=re.DOTALL)
        page = re.sub(r"\$\((\w+)\)", lambda found: html.escape(values.get(found[1], "")), page).encode()
        lines = [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", len(page)), ("Cache-Control", "no-store"),
                 ("Date", formatdate(usegmt=True)), ("X-Content-Type-Options", "nosniff"),
                 *([("Location", answer.location)] if answer.location else []), ("Connection", "keep-alive" if keep else "close")]
        link.enter("tx header")
        await link.send(written(f"HTTP/1.1 {status}", lines) + (b"" if method == "HEAD" else page))

    async def serve(self, reader, link, target, head, version, length, keep):
        addresses = None
        if self.resolves:
            link.enter("resolving")
            addresses = await self.resolve(target.host, target.port)
        facts = {"src-address": bare(link.there[0]), "local-port": link.here[1], "dst-host": target.host, "dst-port": target.port,
                 "method": target.method, "path": target.path and target.path.partition("?")[0],
                 "dst-address": addresses[0] if addresses else None}
        rule = self.rule("access", facts)
        if rule is None and not nearby(facts["src-address"]):
            self.tell(f"refused {facts['src-address']}: a client with a public address needs a rule in /ip/proxy/access")
            raise Refused(403, "A client with an address outside of the local networks needs a rule in Access.")
        addresses = self._alike("access", facts, addresses, rule)
        if rule and rule.action == "deny":
            raise Refused(403, "The rules of the proxy do not allow this address.")
        if rule and rule.action == "redirect":
            raise Refused(302, "", rule.data if re.match(r"https?://", rule.data, re.IGNORECASE) else "http://" + rule.data)
        if rule and rule.action == "url-append" and target.path:
            target.path += rule.data
        if target.method != "CONNECT":
            return await self.fetch(reader, link, target, head, version, length, keep, facts, addresses)
        if target.port not in TUNNELS and not (rule and rule.opens):
            self.tell(f"refused a tunnel of {facts['src-address']} to port {target.port}: only ports 443 and 563 are open, "
                      "any other needs a rule in /ip/proxy/access that names it")
            raise Refused(403, "Tunnels go to port 443. A rule in Access that names another port can allow it.")
        await self.tunnel(reader, link, target, facts, addresses, head)

    def tell(self, text):
        """A line in the log for a limit that somebody may look for. A client cannot fill the log with it."""
        now = time.monotonic()
        self.told = [when for when in self.told if now - when < 60]
        if len(self.told) < 5:
            self.told.append(now)
            syslog.syslog(syslog.LOG_WARNING, "web proxy: " + text)

    async def tunnel(self, reader, link, target, facts, addresses, head):
        up, server, through = await self.server(link, target, facts, addresses)
        try:
            server.protocol = link.protocol
            if through:
                try:
                    await server.send(written(f"CONNECT {target.authority} HTTP/1.1",
                                              [("Host", target.authority), *self.marks(link, head)]))
                    match = STATUS.fullmatch(Head.parse(await self.head(up, server))[0])
                except (ValueError, OSError, EOFError, asyncio.LimitOverrunError):
                    match = None
                if not match or match[2] != b"200":
                    raise Refused(502, "The parent proxy did not open the tunnel.")
            link.enter("tunnel")
            server.enter("tunnel")
            await link.send(b"HTTP/1.1 200 Connection established\r\n\r\n")
            ways = [asyncio.create_task(self.pump(*way)) for way in ((reader, link, server), (up, server, link))]
            try:
                await asyncio.gather(*ways)
            finally:
                for way in ways:
                    way.cancel()
                await asyncio.gather(*ways, return_exceptions=True)
        finally:
            server.close()
        raise ConnectionError("the tunnel has ended")

    async def pump(self, reader, source, target):
        while data := await reader.read(BLOCK):
            source.received(len(data))
            await target.send(data)
            source.touched = target.touched
        if source.id not in self.links:
            raise ConnectionError("dropped")
        if target.writer.can_write_eof():
            target.writer.write_eof()

    def marks(self, link, head):
        """What tells a server who asks. Nothing of it when the proxy is anonymous."""
        if self.settings["anonymous"]:
            return []
        return [("X-Forwarded-For", ", ".join([*head.all("x-forwarded-for"), str(bare(link.there[0]))])),
                ("Via", ", ".join([*head.all("via"), f"1.1 {self.identity} ({SIGNATURE})"])),
                ("X-Proxy-ID", ", ".join([*head.all("x-proxy-id"), self.identity]))]

    # ---- requests with an answer ----
    def lookup(self, target, head, length, facts):
        """(the kept answer that serves the request or None, the key under which a new one may be kept or None)."""
        asked = directives(head)
        if (not self.cache.limit or target.method not in ("GET", "HEAD") or length or head.all("authorization") or head.all("range")
                or "no-store" in asked):
            self.lookups["non-cacheable"] += 1
            return None, None
        rule = self.rule("cache", facts)
        if rule and rule.action == "deny":
            self.lookups["denied"] += 1
            return None, None
        key = (target.url, "gzip" if any(word.split(";")[0] == "gzip" for word in head.words("accept-encoding")) else "")
        entry, now = self.cache.get(key), time.time()
        if not entry:
            self.lookups["not-found"] += 1
            return None, key
        if not self.settings["always-from-cache"]:
            if "no-cache" in asked or head.one("pragma").lower() == "no-cache":
                self.refreshes["url-requests"] += 1
                return None, key
            if isinstance(asked.get("max-age"), int) and entry.age(now) > asked["max-age"]:
                self.refreshes["request-max-age"] += 1
                return None, key
        if entry.age(now) >= entry.fresh:
            self.lookups["expired"] += 1
            self.refreshes[entry.why] += 1
            return None, key
        self.lookups["successes"] += 1
        return entry, key

    async def fetch(self, reader, link, target, head, version, length, keep, facts, addresses):
        entry, key = self.lookup(target, head, length, facts)
        if entry and await self.answer(link, target, head, entry, keep):
            return
        if "only-if-cached" in directives(head):
            raise Refused(504, "The cache does not have this page.")
        given = (reader, link, target, head, version, length, keep, facts, addresses, key)
        if not self.settings["serialize-connections"]:
            return await self.forward(*given)
        place = (target.host, target.port)
        turn = self.locks.setdefault(place, [asyncio.Lock(), 0])
        turn[1] += 1
        try:
            link.enter("waiting")
            async with turn[0]:
                await self.forward(*given)
        finally:
            turn[1] -= 1
            if not turn[1]:
                self.locks.pop(place, None)

    async def answer(self, link, target, head, entry, keep):
        """Send a kept answer. False when its file is gone."""
        try:
            data = self.cache.read(entry)
        except OSError:
            self.cache.drop(entry.key)
            self.inserts["errors"] += 1
            return False
        entry.accessed = now = time.time()
        kept = entry.head()
        tags, tag = [word.removeprefix("w/") for word in head.words("if-none-match")], kept.one("etag").lower().removeprefix("w/")
        since, changed = moment(head.one("if-modified-since")), moment(kept.one("last-modified"))
        fits = "*" in tags or bool(tag) and tag in tags if tags else None not in (since, changed) and changed <= since
        same = entry.status == 200 and fits
        lines = [(name, value) for name, value in entry.lines if name.lower() != "age"]
        lines += [("Age", int(entry.age(now))), *([] if same else [("Content-Length", entry.length)]),
                  ("Connection", "keep-alive" if keep else "close")]
        self.mark(link, self.settings["cache-hit-dscp"])
        link.enter("tx header")
        await link.send(written("HTTP/1.1 304 Not Modified" if same else f"HTTP/1.1 {entry.status} {entry.reason}", lines))
        if target.method != "HEAD" and not same:
            link.enter("tx body")
            for at in range(0, len(data), BLOCK):
                await link.send(data[at:at + BLOCK])
            self.totals["hits-sent-to-clients"] += len(data)
        self.mark(link, 0)
        self.totals["hits"] += 1
        return True

    @staticmethod
    def mark(link, dscp):
        """The mark that tells the network a page of the cache from others."""
        sock = link.writer.get_extra_info("socket")
        try:
            if sock.family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_TCLASS, dscp << 2)
            else:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, dscp << 2)
        except (OSError, AttributeError):
            pass

    async def forward(self, reader, link, target, head, version, length, keep, facts, addresses, key):
        up, server, through = await self.server(link, target, facts, addresses)
        stale, upload = self.cache.entries.get(key), None
        try:
            lines = [("Host", target.authority), *((name, value) for name, value in head.passed()
                                                   if name.lower() not in ("via", "x-forwarded-for", "x-proxy-id")),
                     *self.marks(link, head), ("Connection", "close")]
            asks = not stale or head.all("if-none-match") or head.all("if-modified-since")
            validators = [] if asks else [(name, stale.head().one(given)) for name, given in
                                          (("If-None-Match", "etag"), ("If-Modified-Since", "last-modified")) if stale.head().all(given)]
            if length is not None:
                lines.append(("Transfer-Encoding", "chunked") if length == "chunked" else ("Content-Length", length))
            server.protocol = "HTTP/1.1"
            await server.send(written(f"{target.method} {target.url if through else target.path} HTTP/1.1", lines + validators))
            link.enter("waiting")
            if length:
                if "100-continue" in head.words("expect"):
                    await link.send(b"HTTP/1.1 100 Continue\r\n\r\n")
                link.enter("rx body")
                upload = asyncio.create_task(self.upload(reader, link, server, length))
                # The server waits for the rest of a request that broke off, and would never answer.
                upload.add_done_callback(lambda done: done.cancelled() or done.exception() and server.close(abort=True))
            for _ in range(16):
                first, answer = Head.parse(await self.head(up, server))
                match = STATUS.fullmatch(first)
                if not match or match[2] == b"101":
                    raise ValueError("bad answer")
                if match[2][:1] != b"1":
                    break
            else:
                raise ValueError("no answer")
            status, reason = int(match[2]), (match[3] or b"").decode("latin-1")
            if status == 304 and validators:
                self.refresh(stale, answer)
                if not await self.answer(link, target, head, stale, keep):
                    raise Refused(502, "The kept page is damaged.")
                return
            await self.relay(up, server, link, target, status, reason, answer, version, keep, key)
            if upload and not upload.done():
                # The server answered before it had read everything. The rest of the request is still on the way.
                raise ConnectionError("unread request")
        except (ValueError, EOFError, asyncio.LimitOverrunError):
            broken = upload and upload.done() and not upload.cancelled() and isinstance(upload.exception(), (ValueError, EOFError))
            raise (Refused(400, "The request cannot be read.") if broken else
                   Refused(502, "The server sent no valid answer.")) from None
        except OSError:
            if link.writer.is_closing() or link.id not in self.links:
                raise
            raise Refused(502, "The connection to the server has ended.") from None
        finally:
            if upload:
                upload.cancel()
                await asyncio.gather(upload, return_exceptions=True)
            server.close()

    async def upload(self, reader, link, server, length):
        async for part in pieces(reader, length, link):
            await server.send(b"%x\r\n%b\r\n" % (len(part), part) if length == "chunked" else part)
        if length == "chunked":
            await server.send(b"0\r\n\r\n")

    def refresh(self, entry, answer):
        """The server says that a kept answer still holds."""
        now = time.time()
        said = answer if answer.all("cache-control") or answer.all("expires") else Head(
            [line for line in entry.lines if line[0].lower() not in ("date", "age")])
        found = lifetime(200, said, self.max_fresh, now)
        entry.fresh, entry.why, age = found if isinstance(found, tuple) else (0, "other", 0)
        entry.since = now - age

    async def relay(self, up, server, link, target, status, reason, answer, version, keep, key):
        empty, size = target.method == "HEAD" or status in (204, 304), answer.length(1)
        lines, found, kept = answer.passed(), None, None
        if key and target.method == "GET" and not self.cache.building:
            found = lifetime(status, answer, self.max_fresh, time.time())
            if found == "no-expiration-info":
                self.lookups[found] += 1
            elif isinstance(found, str):
                self.inserts["denied"] += 1
            elif isinstance(size, int) and size > self.object_limit:
                self.inserts["too-large"] += 1
            else:
                kept = []
        out = [*lines, *([] if self.settings["anonymous"] else [("Via", f"1.1 {self.identity} ({SIGNATURE})")])]
        chunked = not empty and not isinstance(size, int) and version == 1
        if isinstance(size, int) or chunked:
            out.append(("Transfer-Encoding", "chunked") if chunked else ("Content-Length", size))
        ends = keep and (empty or isinstance(size, int) or chunked)
        link.enter("tx header")
        await link.send(written(f"HTTP/1.1 {status} {reason}", [*out, ("Connection", "keep-alive" if ends else "close")]))
        held = 0
        try:
            if not empty:
                link.enter("tx body")
                server.enter("rx body")
                async for part in pieces(up, size, server):
                    await link.send(b"%x\r\n%b\r\n" % (len(part), part) if chunked else part)
                    if kept is not None:
                        kept.append(part)
                        held += len(part)
                        self.held += len(part)
                        if held > self.object_limit or self.held > HELD_LIMIT:
                            self.inserts["too-large" if held > self.object_limit else "no-memory"] += 1
                            self.held -= held
                            kept, held = None, 0
                if chunked:
                    await link.send(b"0\r\n\r\n")
            if kept is not None and self.cache.limit:
                self.inserts[self.cache.put(Entry(key, status, reason, lines, b"".join(kept), found, time.time()))] += 1
        finally:
            self.held -= held
        if keep and not ends:
            raise ConnectionError("the end of the answer is the end of the connection")

    # ---- housekeeping ----
    async def watch(self):
        """End what makes no progress."""
        while True:
            await asyncio.sleep(5)
            now = time.monotonic()
            for link in list(self.links.values()):
                if now - link.touched > PATIENCE[link.state]:
                    link.close(abort=True)


async def run(proxy, listeners, control):
    """Serve until the process ends. control: a bound Unix socket for the management."""
    async def manage(reader, writer):
        try:
            async with asyncio.timeout(10):
                op, given = json.loads(await reader.read(-1))
            try:
                result = {"result": proxy.control(op, given)}
            except (ValueError, KeyError) as exc:
                result = {"error": str(exc)}
            writer.write(json.dumps(result).encode())
            await writer.drain()
        except (OSError, ValueError):
            pass
        finally:
            writer.close()

    # Names are looked up in threads. One slow name server must not hold up the names of others.
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(64))
    if proxy.cache.building:
        loading = asyncio.get_running_loop().run_in_executor(None, proxy.cache.load)
        loading.add_done_callback(lambda done: proxy.cache.take([] if done.exception() else done.result()))
    servers = [await asyncio.start_server(proxy.client, sock=sock, limit=HEAD_LIMIT) for sock in listeners]
    servers.append(await asyncio.start_unix_server(manage, sock=control, limit=4 << 20, cleanup_socket=False))
    await proxy.watch()
