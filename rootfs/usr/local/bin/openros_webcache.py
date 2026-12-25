# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Private LAN HTTPS asset mirror. Never a CONNECT or arbitrary forwarding service."""
from collections import OrderedDict
from contextlib import contextmanager, suppress
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime, formatdate
import hashlib
import html
import ipaddress as ip
import json
import os
from pathlib import Path
import pwd
import re
import select
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time

import openros_network as net
import openros_provider as provider
import openros_reverse as tls
import openros_storage as storage

# /ip/proxy is the HTTP proxy of openros_webproxy.py. Settings from before it still name this menu so.
PROXY, FORMER = "ip/proxy-https", "ip/proxy"
ACCESS, DIRECT, CACHE, CONNECTIONS, CONTENTS = [PROXY + "/" + name for name in
                                              ("access", "direct", "cache", "connections", "cache-contents")]
PATTERN = "ip/firewall/layer7-protocol"
POLICY = (ACCESS, DIRECT, CACHE)
FIELDS = "*#sequence src-address *dst-host *path method #local-port #dst-port layer7-protocol action !hits ?disabled comment"
LIVE = {"always-from-cache": False, "cache-hit-dscp-tos": 0, "serialize-connections": False,
        "cache-administrator": "", "error-message": ""}
RULE = provider.EDIT + " reset-counters reset-all-counters"
SCHEMAS = {
    PROXY: ("set clear-cache reset-html", "?enabled interface src-address allowed-address #port sni certificate "
            "?always-from-cache #cache-hit-dscp-tos ?serialize-connections cache-administrator error-message "
            "#max-cache-size #max-cache-object-size #max-client-connections #max-server-connections "
            "#max-fresh-time !running !status !uptime !client-connections !server-connections !requests "
            "!hits !cache-used !received-from-servers !sent-to-clients !hits-sent-to-clients !successes "
            "!denied !errors !expired !too-large !non-cachable ?cache-on-disk !cache-path !total-ram-used !not-found "
            "!no-expiration-info !no-memory !url-requests !request-max-age !response-max-age !config-max-fresh"),
    ACCESS: (RULE, FIELDS + " dst-address"),
    DIRECT: (RULE, FIELDS + " *dst-address"),
    CACHE: (RULE, FIELDS + " dst-address"),
    CONNECTIONS: ("", "!src-address !dst-address !dst-port !last-protocol !state !tx-bytes !rx-bytes !method "
                     "!tls-version !duration-ms !cache-status !cache-entry !access-rule !direct-rule !cache-rule"),
    CONTENTS: ("remove", "!uri !file-size !last-modified !last-accessed !expires-in !age !hits !storage !sha256"),
    PATTERN: ("add set remove", "*name *regexp comment"),
}
SINGLE = {PROXY}
HINTS = {
    PROXY: "Private LAN HTTPS asset cache. Supply a dedicated LAN IP, certificate and SNI. "
           "Request /origin.example/assets/file.png on this local hostname. Cache and object sizes in bytes, "
           "freshness in seconds. Always from cache refuses misses. DSCP is 0 to 63. These and the "
           "connection serialization and error page settings preserve cached objects. Rule changes clear them. "
           "Disk mode stores bodies in a private temporary file on /rw until the service stops.",
    ACCESS: "First match by sequence. Allow or deny one hostname, path prefix and optional client prefix. "
            "GET or HEAD only. Default deny.",
    DIRECT: "Map an explicitly allowed destination hostname to one public IPv4 address on TLS port 443 or 8443. "
            "The certificate must verify for dst-host. Only static asset paths are accepted.",
    CACHE: "Allow caching or deny to fetch fresh. Default bypass. Only explicitly public responses "
           "with positive freshness and known length are served.",
    CONTENTS: "Fresh public assets. No cookies, client tokens, query strings or bodies are listed.",
    CONNECTIONS: "Current TLS client transfers, including upstream address once a policy matches.",
    PATTERN: r"Match a cache asset path only. Use anchors, escaped dots, up to eight .* gaps and up to four "
             r"choice groups, for example (?i)^/images/.*\.(png|jpg)$. No arbitrary packet inspection.",
}
DEFAULTS = {PROXY: {"enabled": False, "port": 8080, "max-cache-size": 16*1024*1024,
                   "max-cache-object-size": 512*1024, "max-client-connections": 12,
                   "max-server-connections": 4, "max-fresh-time": 259200, "cache-hit-dscp-tos": 4,
                   "cache-administrator": "webmaster"},
            PATTERN: {}, **{p: {"disabled": True, "action": "allow", "method": "both"} for p in POLICY}}
STATS = ("requests", "hits", "server-connections", "cache-used", "received-from-servers", "sent-to-clients",
         "hits-sent-to-clients", "successes", "denied", "errors", "expired", "too-large", "non-cachable", "not-found",
         "no-expiration-info", "no-memory", "url-requests", "request-max-age", "response-max-age", "config-max-fresh")
RUN = Path("/run/openros-webcache")
OWNER, STATE, CONTROL = RUN/"owner", RUN/"settings", RUN/"control"
# No HTML, script, XML, SVG, PDFs, executables or active document types.
TYPES = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "webp": "image/webp",
         "gif": "image/gif", "avif": "image/avif", "woff": "font/woff", "woff2": "font/woff2"}


def _pattern(value):
    fold = value.startswith("(?i)")
    if fold:
        value = value[4:]
    if not 3 <= len(value) <= 384 or not value.startswith("^/") or not value.endswith("$"):
        raise ValueError("Use an anchored path pattern starting with ^/ and ending with $")
    literal = value[1:-1].lower() if fold else value[1:-1]
    # Bound the expansion of non-nested choices. Match without running
    # user-provided regular expressions, including when many rules share a host.
    alternatives = [""]
    offset = 0
    for index, choice in enumerate(re.finditer(r"\(([^()]*)\)", literal)):
        choices = choice[1].split("|")
        if index>=4 or len(alternatives)*len(choices)>32:
            raise ValueError("Use up to four groups and 32 expanded paths")
        if not 2 <= len(choices) <= 8 or any(not part or len(part) > 64 for part in choices):
            raise ValueError("Use two to eight nonempty alternatives")
        alternatives = [base + literal[offset:choice.start()] + part for base in alternatives for part in choices]
        offset = choice.end()
    alternatives = [base+literal[offset:] for base in alternatives]
    result = []
    for pattern in alternatives:
        parts = pattern.split(".*")
        if len(parts) > 9 or not all(re.fullmatch(r"(?:[A-Za-z0-9/_~-]|\\\.)*", p) for p in parts):
            raise ValueError("Use literal paths, escaped periods, up to eight .* gaps and non-nested choices")
        result.append(tuple(p.replace(r"\.", ".") for p in parts))
    return fold, result


def _matches(pattern, path):
    fold, alternatives = pattern
    if fold:
        path = path.lower()
    for parts in alternatives:
        if len(parts) == 1:
            if path == parts[0]:
                return True
            continue
        start, stop = len(parts[0]), len(path) - len(parts[-1])
        if start > stop or not path.startswith(parts[0]) or not path.endswith(parts[-1]):
            continue
        for fragment in parts[1:-1]:
            i = path.find(fragment, start, stop)
            if i < 0:
                break
            start = i + len(fragment)
        else:
            return True
    return False


def _path(value):
    return bool(re.fullmatch(r"/[A-Za-z0-9._~/-]{0,511}", value)
                and "//" not in value and not any(p.startswith(".") for p in value.split("/")))


def _network(value):
    network = ip.IPv4Network(value)
    if (str(network) != value or network.prefixlen < 16 or
            not any(network.subnet_of(block) for block in tls.PRIVATE)):
        raise ValueError("Use a private LAN IPv4 prefix /16 or narrower")
    return network


def _validate(tables):
    cfg = tables[PROXY][0]
    net.number(cfg.get("cache-hit-dscp-tos", 0), 0, 63)
    if len(cfg.get("error-message", "")) > 256 or len(cfg.get("cache-administrator", "")) > 128:
        raise ValueError("Use up to 256 characters for the error text and 128 for the contact")
    for key, low, high in (("max-cache-size", 65536, 64 << 20), ("max-cache-object-size", 1024, 2 << 20),
                           ("max-client-connections", 1, 32), ("max-server-connections", 1, 8),
                           ("max-fresh-time", 1, 259200), ("port", 1024, 65535)):
        net.number(cfg[key], low, high)
    if cfg["max-cache-object-size"] > cfg["max-cache-size"]:
        raise ValueError("Choose an object limit within the cache size")
    required = {"interface", "src-address", "allowed-address", "certificate", "sni"}
    if cfg["enabled"] and required - cfg.keys():
        raise ValueError("Specify LAN interface, src-address, allowed-address, certificate and sni")
    if "interface" in cfg and (net.name(cfg["interface"]) in ("lo", "default", "all") or ":" in cfg["interface"]):
        raise ValueError("Select a LAN interface")
    if "src-address" in cfg and not any(ip.IPv4Address(cfg["src-address"]) in block for block in tls.PRIVATE):
        raise ValueError("The local listener must have a private IPv4 address")
    if "allowed-address" in cfg:
        _network(cfg["allowed-address"])
    if "certificate" in cfg:
        provider.label(cfg["certificate"])
    if "sni" in cfg:
        tls._dns(cfg["sni"])
    rules = {r["name"]: _pattern(r["regexp"]) for r in tables[PATTERN]}
    if len(rules) > 128:
        raise ValueError("Use at most 128 path classifiers")
    pins = {}
    for path in POLICY:
        rows = tables[path]
        if len(rows) > 128 or len({r["sequence"] for r in rows}) != len(rows):
            raise ValueError("Use up to 128 rules with distinct sequence numbers per menu")
        for r in rows:
            tls._dns(r["dst-host"])
            if "local-port" in r:
                net.number(r["local-port"], 1024, 65535)
            if r.get("dst-port", 443) not in (443, 8443):
                raise ValueError("Use TLS port 443 or 8443")
            if path != DIRECT and r.get("dst-address"):
                ip.IPv4Network(r["dst-address"], strict=False)
            if r["method"] not in ("GET", "HEAD", "both") or r["action"] not in ("allow", "deny"):
                raise ValueError("Use GET, HEAD or both with allow or deny")
            if not _path(r["path"]):
                raise ValueError("Use a literal URL path or a directory prefix ending in /")
            if r.get("src-address"):
                _network(r["src-address"])
            if r.get("layer7-protocol") and r["layer7-protocol"] not in rules:
                raise ValueError("Unknown or referenced cache classifier")
            if path == DIRECT:
                dest = ip.IPv4Address(r["dst-address"])
                if not dest.is_global or dest.is_multicast or dest.is_reserved or str(dest) != r["dst-address"]:
                    raise ValueError("Use a public unicast origin IPv4 address")
                endpoint = dest, r.get("dst-port", 443)
                if not r["disabled"] and pins.setdefault(r["dst-host"], endpoint) != endpoint:
                    raise ValueError("Use one pinned address and port per active origin hostname")
    # Removing the final allow must remain possible without disabling the
    # listener. Either missing allow list causes every request to be denied.


class Store(provider.Database):
    """The saved tables. Settings saved before a property had a default of its own keep acting as they did."""
    def validate_settings(self, data):
        tables = data.get("tables") if isinstance(data, dict) else None
        if isinstance(tables, dict) and FORMER in tables:
            for path in [path for path in tables if path == FORMER or path.startswith(FORMER + "/")]:
                tables[PROXY + path[len(FORMER):]] = tables.pop(path)
        rows = tables.get(PROXY) if isinstance(tables, dict) else None
        for row in rows if isinstance(rows, list) else ():
            if isinstance(row, dict):
                for key in LIVE.keys() & self.defaults[PROXY].keys():
                    row.setdefault(key, LIVE[key])
        super().validate_settings(data)


DB = Store("webcache", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _timestamp(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="seconds")


def _headers(stream):
    lines = {}
    remaining = 16384
    for _ in range(64):
        raw = stream.readline(min(remaining + 1, 4097))
        remaining -= len(raw)
        if raw == b"\r\n":
            return lines
        if remaining < 0 or len(raw) > 4096 or not re.fullmatch(rb"[a-zA-Z0-9-]+:[\x20-\x7e]*\r\n", raw):
            break
        name, value = raw.decode("ascii").split(":", 1)
        name = name.lower()
        if name in lines:
            break
        lines[name] = value.strip()
    raise ValueError("Invalid HTTP headers")


@contextmanager
def _deadline(sock, seconds):
    # Bound the entire transfer even if a peer keeps sending one byte just
    # before the per-operation inactivity timeout.
    def abort():
        with suppress(OSError, ValueError):
            sock.shutdown(socket.SHUT_RDWR)
    timer = threading.Timer(seconds, abort)
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()


def _freshness(headers, duration, limit):
    directives = [d.strip().lower() for d in headers.get("cache-control", "").split(",")]
    if "public" not in directives or not all(
            d in {"public", "immutable", "must-revalidate", "proxy-revalidate"}
            or re.fullmatch(r"(s-maxage|max-age)=[0-9]{1,10}", d) for d in directives):
        raise ValueError("An explicitly public response is required")
    values = [d.split("=", 1) for d in directives if "=" in d]
    if not values or len(values) != len(dict(values)):
        raise ValueError("Expected an explicit lifetime")
    if not re.fullmatch("[0-9]{1,10}", headers.get("age", "0")):
        raise ValueError("Bad response age")
    now = time.time()
    date = parsedate_to_datetime(headers["date"])
    if date.tzinfo is None or date.timestamp() > now + 30:
        raise ValueError("Unreliable origin date")
    age = max(now - date.timestamp(), int(headers.get("age", "0")) + duration)
    left = min([limit] + [int(v) for _, v in values]) - age
    if left <= 0:
        raise ValueError("Stale response")
    return int(age), left


class Cache:
    def __init__(self, tables, client_tls, origin_tls):
        self.cfg = {**LIVE, **tables[PROXY][0]}
        self.rules = {p: sorted((r for r in tables[p] if not r["disabled"]), key=lambda r:r["sequence"])
                      for p in POLICY}
        self.patterns = {r["name"]: _pattern(r["regexp"]) for r in tables[PATTERN]}
        self.network = _network(self.cfg["allowed-address"])
        self.front, self.back = client_tls, origin_tls
        self.lock = threading.RLock()
        self.clients = threading.BoundedSemaphore(self.cfg["max-client-connections"])
        self.origins = threading.BoundedSemaphore(self.cfg["max-server-connections"])
        self.start = time.monotonic()
        self.stats = dict.fromkeys(STATS, 0)
        self.serial = threading.Lock()
        self.hits = {p: {r[".id"]: 0 for r in tables[p]} for p in POLICY}
        self.links, self.cache = {}, OrderedDict()
        self.generation = 0
        self.spool = None
        if self.cfg.get("cache-on-disk"):
            if not storage.status()["persistent"]:
                raise ValueError("Disk caching requires an installed data volume")
            # Obtain an anonymous file before dropping privileges. No cache directory
            # or pathname is ever accessible to the worker after initialization.
            self.spool = tempfile.TemporaryFile(dir=storage.RW)
            pages = (self.cfg["max-cache-size"]+4095)//4096 + 512
            self.free = list(reversed(range(pages)))
            self.spool.truncate(pages*4096)

    def policy(self, group, client, method, host, path, origin=None):
        for r in self.rules[group]:
            if r["dst-host"] != host or r["method"] not in ("both", method):
                continue
            if r.get("local-port", self.cfg["port"]) != self.cfg["port"]:
                continue
            if origin is not None:
                if "dst-port" in r and r["dst-port"] != origin.get("dst-port", 443):
                    continue
                if r.get("dst-address") and ip.IPv4Address(origin["dst-address"]) not in ip.IPv4Network(r["dst-address"], strict=False):
                    continue
            if r.get("src-address") and client not in _network(r["src-address"]):
                continue
            base = r["path"]
            if not (path.startswith(base) if base.endswith("/") else path == base):
                continue
            pattern = r.get("layer7-protocol")
            if pattern and not _matches(self.patterns[pattern], path):
                continue
            self.hits[group][r[".id"]] += 1
            return r if r["action"] == "allow" else None
        return None

    def discard(self, key):
        entry = self.cache.pop(key)
        self.stats["cache-used"] -= entry["length"]
        if self.spool:
            self.free.extend(entry["pages"])

    def body(self, entry):
        if not self.spool:
            return entry["data"]
        data = b"".join(os.pread(self.spool.fileno(),min(4096,entry["length"]-i*4096),page*4096)
                        for i,page in enumerate(entry["pages"]))
        if len(data)!=entry["length"] or hashlib.sha256(data).digest()!=entry["digest"]:
            raise OSError("Invalid cache body")
        return data

    def expire(self):
        now = time.monotonic()
        for key in [k for k, row in self.cache.items() if row["expiry"] <= now]:
            self.discard(key)
            self.stats["expired"] += 1

    def store(self, key, entry):
        self.expire()
        if key in self.cache:
            self.discard(key)
        size = len(entry["data"])
        while len(self.cache) >= 512 or self.stats["cache-used"] + size > self.cfg["max-cache-size"]:
            self.discard(next(iter(self.cache)))
        entry = dict(entry,digest=hashlib.sha256(entry["data"]).digest(),hits=0)
        # A delayed remove must never target a replacement at the same URL.
        entry["id"] = "*" + os.urandom(8).hex().upper()
        if self.spool:
            pages = []
            try:
                for i in range(0,size,4096):
                    pages.append(self.free.pop())
                    chunk = entry["data"][i:i+4096]
                    if os.pwrite(self.spool.fileno(),chunk,pages[-1]*4096)!=len(chunk):
                        raise OSError("Short cache write")
            except OSError:
                self.free.extend(pages)
                self.stats["no-memory"] += 1
                return
            entry.pop("data")
            entry["pages"] = pages
        self.cache[key] = entry
        self.stats["cache-used"] += size
        return entry["id"]

    def control(self, op):
        with self.lock:
            self.expire()
            if op.startswith("preferences "):
                settings = json.loads(op[12:])
                if settings.keys() != LIVE.keys():
                    raise ValueError("Incomplete preferences")
                self.cfg.update(settings)
                self.generation += 1
                return {"updated": True}
            if op == "clear-cache":
                for key in list(self.cache):
                    self.discard(key)
                self.generation += 1
                self.stats["cache-used"] = 0
                return {"cleared": True}
            if op.startswith("reset "):
                _, group, ref = op.split()
                for key in self.hits[group]:
                    if ref in ("all", key):
                        self.hits[group][key] = 0
                return {"reset": True}
            if op == CONNECTIONS:
                return [{**{k:v for k,v in r.items() if k != "_start"},
                         "duration-ms": int((time.monotonic() - r["_start"]) * 1000)} for r in self.links.values()]
            if op.startswith("evict "):
                ref = op.split(" ", 1)[1]
                matches = [uri for uri,item in self.cache.items() if item["id"] == ref]
                if len(matches) != 1:
                    return {"removed": False}
                self.discard(matches[0])
                self.generation += 1
                return {".id": ref, "removed": True}
            if op == CONTENTS:
                now = time.monotonic()
                return [{".id": row["id"], "uri": uri, "hits":row["hits"],
                         "age":row["age"]+int(now-row["created"]), "sha256":row["digest"].hex(),
                         "storage":"disk" if self.spool else "memory",
                         "file-size": row["length"], "last-modified": row["modified"],
                         "last-accessed": _timestamp(row["accessed"]),
                         "expires-in": max(0, int(row["expiry"] - time.monotonic()))}
                        for uri, row in self.cache.items()]
            if op in POLICY:
                return self.hits[op].copy()
            if op == PROXY:
                rss = int(Path("/proc/self/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE")
                return {**self.stats, "total-ram-used": rss, "uptime": int(time.monotonic() - self.start),
                        "client-connections": len(self.links)}
            raise ValueError("Unknown cache control")

    def fetch(self, host, address, port, path, mime, method):
        begin = time.monotonic()
        # Send fixed headers only. The literal address chooses the TCP peer.
        # The operator's exact DNS name selects the verified TLS identity.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(5)
            sock.connect((address, port))
            authority = host if port == 443 else f"{host}:{port}"
            with self.back.wrap_socket(sock, server_hostname=host) as upstream, _deadline(upstream, 10):
                upstream.sendall((f"{method} {path} HTTP/1.1\r\nHost: {authority}\r\nAccept-Encoding: identity\r\n"
                                  "Connection: close\r\n\r\n").encode("ascii"))
                with upstream.makefile("rb") as data:
                    status = data.readline(512)
                    if re.fullmatch(rb"HTTP/1\.[01] 404 [ -~]*\r\n", status):
                        raise FileNotFoundError
                    if not re.fullmatch(rb"HTTP/1\.[01] 200 [ -~]*\r\n", status):
                        raise ValueError("Unsupported origin status")
                    headers = _headers(data)
                    if set(headers) & {"set-cookie", "vary", "www-authenticate", "content-encoding", "pragma",
                                       "location", "transfer-encoding", "content-range", "trailer", "upgrade"}:
                        raise ValueError("Unsupported origin response")
                    if (headers.get("content-type", "").lower() != mime
                            or not re.fullmatch("[0-9]{1,10}", headers.get("content-length", ""))):
                        raise ValueError("Origin metadata mismatch")
                    length = int(headers["content-length"])
                    if not 0 < length <= self.cfg["max-cache-object-size"]:
                        with self.lock:
                            self.stats["too-large"] += 1
                        raise ValueError("Object outside cache limits")
                    body = data.read(length) if method == "GET" else b""
                    if method == "GET" and len(body) != length:
                        raise ValueError("Short response")
        limits = [int(s) for s in re.findall(r"(?:s-maxage|max-age)=([0-9]{1,10})", headers.get("cache-control", "").lower())]
        with self.lock:
            if not limits:
                self.stats["no-expiration-info"] += 1
            elif min(limits) <= self.cfg["max-fresh-time"]:
                self.stats["response-max-age"] += 1
            else:
                self.stats["config-max-fresh"] += 1
        age, left = _freshness(headers, time.monotonic() - begin, self.cfg["max-fresh-time"])
        with self.lock:
            self.stats["received-from-servers"] += len(body)
        return {"data": body, "length": length, "age": age, "created": time.monotonic(), "expiry": time.monotonic() + left,
                "modified": headers.get("last-modified", "")[:64], "accessed": time.time()}

    def transfer(self, client, link, sock):
        with sock.makefile("rb") as stream:
            line = stream.readline(1024)
            match = re.fullmatch(rb"(GET|HEAD) /([a-z0-9.-]{1,253})(/[A-Za-z0-9._~/-]{1,511}) HTTP/1\.1\r\n", line)
            if not match:
                raise PermissionError
            method, host, path = [s.decode("ascii") for s in match.groups()]
            try:
                fields = _headers(stream)
            except ValueError:
                raise PermissionError from None
        expected = f"{self.cfg['sni']}:{self.cfg['port']}"
        if (fields.get("host", "").lower() != expected or not _path(path)
                or set(fields) & {"authorization", "proxy-authorization", "cookie", "content-length", "range",
                                  "transfer-encoding", "expect", "upgrade", "trailer", "proxy-connection"}
                or any(key.startswith("if-") for key in fields)):
            raise PermissionError
        mime = TYPES.get(path.rsplit(".", 1)[-1].lower()) if "." in path else None
        with self.lock:
            link["rx-bytes"] = len(line) + sum(len(k) + len(v) + 4 for k, v in fields.items()) + 2
            self.stats["url-requests"] += 1
            if not mime:
                raise PermissionError
            origin = self.policy(DIRECT, client, method, host, path)
            access = origin and self.policy(ACCESS, client, method, host, path, origin)
            if not access:
                raise PermissionError
            link["dst-address"] = origin["dst-address"]
            port = origin.get("dst-port", 443)
            link.update({"method":method,"dst-port":port,"direct-rule":origin[".id"],"access-rule":access[".id"]})
            key = "https://" + host + ("" if port == 443 else f":{port}") + path
            cache_control = fields.get("cache-control", "").lower()
            directives = [s.strip() for s in cache_control.split(",") if s.strip()]
            local_only = self.cfg["always-from-cache"] or "only-if-cached" in directives
            ages = [int(s[8:]) for s in directives if re.fullmatch(r"max-age=[0-9]{1,10}", s)]
            policy = self.policy(CACHE, client, method, host, path, origin)
            if policy:
                link["cache-rule"] = policy[".id"]
            cacheable = (policy is not None
                         and len(ages) <= 1 and len(ages) + directives.count("only-if-cached") == len(directives)
                         and not fields.get("pragma"))
            self.expire()
            generation = self.generation
            hit = cacheable and key in self.cache
            if hit and ages:
                entry = self.cache[key]
                if not ages[0] or entry["age"] + time.monotonic() - entry["created"] > ages[0]:
                    self.stats["request-max-age"] += 1
                    hit = False
            if hit:
                self.cache.move_to_end(key)
                entry = self.cache[key]
                entry["accessed"] = time.time()
                if self.spool and method=="GET":
                    try:
                        entry = dict(entry,data=self.body(entry))
                    except OSError:
                        self.discard(key)
                        raise
                self.cache[key]["hits"] += 1
                link.update({"cache-status":"hit","cache-entry":entry["id"]})
                self.stats["hits"] += 1
                dscp = self.cfg["cache-hit-dscp-tos"]
            else:
                link["cache-status"] = "miss" if cacheable else "bypass"
                if local_only:
                    raise TimeoutError("Cache miss")
                if not cacheable:
                    self.stats["non-cachable"] += 1
                if not self.origins.acquire(blocking=False):
                    raise OSError("Origin concurrency limit")
                link["state"] = "upstream"
                self.stats["server-connections"] += 1
        if not hit:
            try:
                entry = self.fetch(host, origin["dst-address"], port, path, mime, method)
                with self.lock:
                    if method == "GET" and cacheable and generation == self.generation:
                        ref = self.store(key, entry)
                        if ref:
                            link["cache-entry"] = ref
            finally:
                with self.lock:
                    self.origins.release()
                    self.stats["server-connections"] -= 1
        age = entry["age"] + int(time.monotonic() - entry["created"])
        size = entry["length"]
        head = (f"HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {size}\r\n"
                f"Age: {age}\r\nDate: {formatdate(usegmt=True)}\r\nCache-Control: no-store\r\n"
                "X-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; sandbox\r\n"
                "Connection: close\r\n\r\n").encode("ascii")
        body = entry["data"] if method == "GET" else b""
        with self.lock:
            link["state"] = "sending"
        if hit and dscp:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, dscp << 2)
        sock.sendall(head)
        if body:
            sock.sendall(body)
        with self.lock:
            link["tx-bytes"] = len(head) + len(body)
            self.stats["sent-to-clients"] += len(body)
            self.stats["successes"] += 1
            if hit:
                self.stats["hits-sent-to-clients"] += len(body)

    def handle(self, raw, client):
        ident = "*" + os.urandom(6).hex().upper()
        link = {".id": ident, "_start": time.monotonic(), "src-address": str(client), "state": "handshake", "dst-address": "",
                "last-protocol": "https", "tx-bytes": 0, "rx-bytes": 0}
        with self.lock:
            self.links[ident] = link
        try:
            raw.settimeout(5)
            with self.front.wrap_socket(raw, server_side=True) as sock, _deadline(sock, 25):
                with self.lock:
                    link["state"] = "request"
                    link["tls-version"] = sock.version()
                    self.stats["requests"] += 1
                    serialize = self.cfg["serialize-connections"]
                try:
                    if serialize and not self.serial.acquire(timeout=5):
                        raise TimeoutError("Queue busy")
                    try:
                        self.transfer(client, link, sock)
                    finally:
                        if serialize:
                            self.serial.release()
                    return
                except PermissionError:
                    status = "403 Forbidden"
                    with self.lock:
                        self.stats["denied"] += 1
                except FileNotFoundError:
                    status = "404 Not Found"
                    with self.lock:
                        self.stats["not-found"] += 1
                except MemoryError:
                    with self.lock:
                        self.stats["no-memory"] += 1
                    return
                except (ValueError, OSError, KeyError, OverflowError, TypeError) as exc:
                    with self.lock:
                        self.stats["errors"] += 1
                        if link["state"] == "sending":
                            return
                    status = "504 Gateway Timeout" if isinstance(exc, TimeoutError) else "502 Bad Gateway"
                with self.lock:
                    text = html.escape(self.cfg["error-message"] or status)
                    contact = html.escape(self.cfg["cache-administrator"])
                body = (f'<!doctype html><meta charset="utf-8"><title>{status}</title>'
                        f'<h1>{text}</h1><p>{contact}</p>').encode()
                head = (f"HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {len(body)}\r\n"
                        "Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n"
                        "Content-Security-Policy: default-src 'none'; sandbox\r\nX-Content-Type-Options: nosniff\r\n\r\n")
                sock.sendall(head.encode() + (b"" if link.get("method") == "HEAD" else body))
        except OSError:
            pass
        finally:
            raw.close()
            with self.lock:
                self.links.pop(ident, None)
            self.clients.release()


def _local(tables):
    cfg = tables[PROXY][0]
    lan = _network(cfg["allowed-address"])
    bind = cfg["src-address"]
    links = json.loads(net.command("ip", "-j", "-4", "address", "show"))
    hosts = [(link["ifname"], a) for link in links for a in link.get("addr_info", [])]
    if not any(dev == cfg["interface"] and a["local"] == bind and
               lan.subnet_of(ip.IPv4Network((bind, a["prefixlen"]), strict=False)) for dev, a in hosts):
        raise ValueError("The LAN address and client prefix must belong to the selected local interface")
    local = {a["local"] for _, a in hosts}
    if any(r["dst-address"] in local for r in tables[DIRECT] if not r["disabled"]):
        raise ValueError("Choose a separate, public HTTPS origin")
    return tls._certificate(cfg)


def _serve():
    payload = json.loads(storage._read(STATE))
    validate_settings(payload)
    tables = payload["tables"]
    cfg = tables[PROXY][0]
    if not cfg["enabled"]:
        raise ValueError("Cache disabled")
    cert, key, bundle = _local(tables)
    front = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    front.minimum_version = ssl.TLSVersion.TLSv1_2
    front.load_cert_chain(cert, key)
    front.sni_callback = lambda sock, name, context: (None if name == cfg["sni"]
                                                     else ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME)
    from openros_crl import context
    back = context("www", None if bundle == tls.BUNDLE else bundle)
    back.minimum_version = ssl.TLSVersion.TLSv1_2
    back.hostname_checks_common_name = False
    cache = Cache(tables, front, back)
    account = pwd.getpwnam("nobody")
    if account.pw_uid == 0 or account.pw_gid == 0:
        raise ValueError("Cache requires an unprivileged runtime identity")
    with socket.socket() as lan, socket.socket(socket.AF_UNIX) as control:
        lan.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, cfg["interface"].encode() + b"\0")
        lan.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lan.bind((cfg["src-address"], cfg["port"]))
        control.bind(str(CONTROL))
        # No request parsing or network I/O before giving up root.
        os.setgroups([])
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
        lan.listen(cfg["max-client-connections"])
        control.listen(4)
        while True:
            ready = select.select([control, lan], [], [])[0]
            if control in ready:
                with control.accept()[0] as conn:
                    conn.settimeout(1)
                    try:
                        with conn.makefile("rb") as stream:
                            op = stream.read(4096).decode("ascii").strip()
                        conn.sendall(json.dumps(cache.control(op)).encode())
                    except (OSError, KeyError, ValueError):
                        pass
            if lan in ready:
                client, peer = lan.accept()
                address = ip.IPv4Address(peer[0])
                if address not in cache.network or not cache.clients.acquire(blocking=False):
                    client.close()
                    continue
                try:
                    threading.Thread(target=cache.handle, args=(client, address), daemon=True).start()
                except RuntimeError:
                    client.close()
                    cache.clients.release()


def _query(op):
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(2)
            sock.connect(str(CONTROL))
            sock.sendall(op.encode("ascii"))
            sock.shutdown(socket.SHUT_WR)
            with sock.makefile("rb") as data:
                return json.loads(data.read(1 << 20))
    except (ValueError, OSError):
        raise ValueError("Web cache control unavailable") from None


def _argv():
    return [sys.executable, "-EsB", str(Path(__file__).resolve()), "--worker"]


def _owner():
    try:
        saved = json.loads(storage._read(OWNER, 512))
        pid = net.number(saved["pid"], 2, 2**31-1)
        proc = Path("/proc") / str(pid)
        if ((proc/"stat").read_text().rsplit(")", 1)[1].split()[19] == saved["birth"]
                and os.getpgid(pid) == pid
                and (proc/"cmdline").read_bytes() == b"".join(os.fsencode(arg) + b"\0" for arg in _argv())):
            return saved
    except (FileNotFoundError, ProcessLookupError):
        pass
    return None


def _stop():
    owner = _owner()
    if owner:
        with suppress(ProcessLookupError):
            fd = os.pidfd_open(owner["pid"])
            try:
                if owner != _owner():
                    raise ValueError("Cache process ownership changed")
                signal.pidfd_send_signal(fd, signal.SIGTERM)
                if not select.select([fd], [], [], 4)[0]:
                    raise ValueError("Waiting for cache shutdown")
            finally:
                os.close(fd)
    for path in (STATE, OWNER, CONTROL):
        path.unlink(missing_ok=True)


def _start(tables):
    RUN.mkdir(mode=0o700, exist_ok=True)
    info = RUN.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("The cache runtime directory must be private and root owned")
    storage._write(STATE, json.dumps({"schema": 1, "tables": tables}).encode())
    proc = subprocess.Popen(_argv(), cwd=RUN, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"},
                            umask=0o077, start_new_session=True)
    try:
        birth = Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        net.atomic(OWNER, json.dumps({"pid": proc.pid, "birth": birth}))
        for _ in range(80):
            if proc.poll() is not None:
                break
            if CONTROL.is_socket() and _owner():
                with suppress(ValueError):
                    _query(PROXY)
                    return
            time.sleep(.05)
        raise ValueError("Cache startup failed. Check the LAN listener and selected TLS certificate")
    except Exception:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
        _stop()
        raise


def _apply(tables, previous):
    if not tables[PROXY][0]["enabled"]:
        if previous[PROXY][0]["enabled"] or _owner():
            _stop()
        return
    _local(tables)
    restore = previous[PROXY][0]["enabled"] and _owner()
    if restore and all(tables[p] == previous[p] for p in tables if p != PROXY):
        curr, prev = tables[PROXY][0], previous[PROXY][0]
        if all(curr.get(k) == prev.get(k) for k in (curr.keys() | prev.keys()) - LIVE.keys()):
            _query("preferences " + json.dumps({k: curr.get(k, v) for k, v in LIVE.items()}))
            return
    _stop()
    try:
        _start(tables)
    except Exception:
        if restore:
            _start(previous)
        raise


def check_detach(devices, *, port_only=False):
    if DB.path.exists() and not port_only:
        cfg = DB.load()[PROXY][0]
        if cfg["enabled"] and cfg["interface"] in devices:
            raise ValueError("Disable the web cache before removing its LAN interface")


def check_certificate(name):
    if DB.path.exists():
        cfg = DB.load()[PROXY][0]
        if cfg["enabled"] and cfg["certificate"] == name:
            raise ValueError("Disable the web cache before removing its certificate")


def read(path):
    if path not in SCHEMAS:
        raise ValueError("Unknown cache menu")
    with provider.locked(DB.name):
        tables = DB.load()
        running = bool(tables[PROXY][0]["enabled"] and _owner())
        if path in (CONTENTS, CONNECTIONS):
            return _query(path) if running else []
        if path == PROXY:
            config = tables[PROXY][0]
            status = "running" if running else "stopped" if config["enabled"] else "disabled"
            return [{**LIVE, **config, **(_query(PROXY) if running else dict.fromkeys(STATS, 0)), "running": running,
                     "status": status, "cache-on-disk": config.get("cache-on-disk",False),
                     "cache-path": "/rw" if config.get("cache-on-disk") else "memory"}]
        if path in POLICY:
            hits = _query(path) if running else {}
            return [{**({"dst-port": 443} if path == DIRECT else {}), **row, "hits": hits.get(row[".id"], 0)}
                    for row in sorted(tables[path], key=lambda r:r["sequence"])]
        return tables[path]


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported web cache operation")
    if path == CONTENTS:
        if set(attrs) != {".id"} or not re.fullmatch(r"\*[0-9A-F]{16}", attrs[".id"]):
            raise ValueError("Select one cache entry")
        with provider.locked(DB.name):
            if not _owner():
                raise ValueError("The web cache is stopped")
            result = _query("evict " + attrs[".id"])
            if not result.get("removed"):
                raise ValueError("The cache entry has expired or is ambiguous")
            return result
    if path == PROXY and verb == "reset-html":
        if attrs not in ({}, {".id": "*1"}):
            raise ValueError("Reset HTML has no arguments")
        return DB.change(PROXY, "set", {"error-message": "", "cache-administrator": DEFAULTS[PROXY]["cache-administrator"]}, apply=_apply)
    if verb in ("clear-cache", "reset-counters", "reset-all-counters"):
        with provider.locked(DB.name):
            if not _owner():
                raise ValueError("The web cache is stopped")
            if verb == "clear-cache" and attrs in ({}, {".id": "*1"}):
                return _query("clear-cache")
            if verb == "reset-all-counters" and not attrs:
                return _query("reset " + path + " all")
            if verb == "reset-counters" and set(attrs) == {".id"}:
                if any(row[".id"] == attrs[".id"] for row in DB.load()[path]):
                    return _query("reset " + path + " " + attrs[".id"])
            raise ValueError("Select the intended cache rule or use reset-all-counters")
    def linked(tables,previous,row):
        if path==PATTERN and verb=="set" and "name" in attrs:
            old = next(r["name"] for r in previous[PATTERN] if r[".id"]==row[".id"])
            for group in POLICY:
                for rule in tables[group]:
                    if rule.get("layer7-protocol")==old:
                        rule["layer7-protocol"] = row["name"]
    return DB.change(path, verb, attrs, apply=_apply, linked=linked)


def boot():
    if DB.path.is_file():
        with provider.locked(DB.name):
            tables = DB.load()
            if FORMER in json.loads(storage._read(DB.path))["tables"]:
                # Others read this file as it is.
                storage._write(DB.path, (json.dumps({"schema": 1, "tables": tables}, sort_keys=True) + "\n").encode())
            if tables[PROXY][0]["enabled"] and not _owner():
                _apply(tables, DB.empty()["tables"])


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    _serve()
