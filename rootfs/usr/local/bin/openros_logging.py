# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Opt-in kernel log subscriptions and certificate-verified remote syslog."""
from collections import defaultdict
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import socket
import ssl
import stat
import sys
import time

import openros_provider as provider
from openros_network import atomic


RULES = "system/logging"
ACTIONS = RULES + "/action"
SCHEMAS = {
    RULES: (provider.EDIT, "*topics *action prefix ?disabled comment !state !matched"),
    ACTIONS: (provider.EDIT, "*name *+type #memory-lines remote #remote-port ?disabled comment "
              "!protocol !state !delivered !dropped !last-error"),
}
HINTS = {
    RULES: "Rules start disabled. Subscribe to new kernel events with kernel, system, critical, error, warning, "
           "info or debug. Separate levels with commas and use ! to exclude a level. Sensitive messages are redacted.",
    ACTIONS: "Choose memory or remote. Remote syslog requires a unicast IP address and a certificate valid for "
             "that IP under the router's trusted CAs. The TLS port defaults to 6514. Delivery is bounded and "
             "best effort. Nothing is sent until a matching rule is enabled.",
}
SINGLE = set()
SECRET_FIELDS = {}
RUN = Path("/run/openros-logging")
STATUS = RUN / "status.json"
MEMORY = RUN / "memory.json"
LEVELS = ("critical", "critical", "critical", "error", "warning", "info", "info", "debug")
SENSITIVE = re.compile(
    r"(?:passw(?:or)?d|passphrase|password|authorization|bearer|cookie|credential|secret|token|"
    r"private[-_ ]?key|api[-_ ]?key|pre[-_ ]?shared|psk\b|auth[-_ ]?key|key\s*[:=]|"
    r"(?:https?|s?ftp)://|command line:|(?:[A-Za-z0-9+/=_-]){32,})", re.I)


def _levels(text):
    topics = [topic.strip().lower() for topic in text.split(",")]
    names = set(LEVELS)
    if not set(topics) <= names | {"!" + name for name in names} | {"kernel", "system"}:
        raise ValueError("Use kernel, system and supported severity topics")
    result = (names.intersection(topics) or names) - {s[1:] for s in topics if s.startswith("!")}
    if not result:
        raise ValueError("A rule must match at least one severity")
    return result


def _destination(value):
    if "%" in value:
        raise ValueError("Use an unscoped IP address for remote logging")
    address = ipaddress.ip_address(value)
    if (address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local
            or address.is_reserved or address.version == 6 and address.ipv4_mapped):
        raise ValueError("Expected a unicast syslog server IP address")
    return address


def _validate(tables):
    actions = {row["name"]: row for row in tables[ACTIONS]}
    if len(actions) > 16 or len(tables[RULES]) > 64 or sum(r["type"] == "remote" for r in actions.values()) > 4:
        raise ValueError("Use at most 16 logging actions, 4 remote targets and 64 rules")
    for action in actions.values():
        if action["type"] == "memory":
            if ({"remote", "remote-port"} & action.keys()
                    or not 1 <= action.get("memory-lines", 100) <= 512):
                raise ValueError("Memory actions accept 1–512 lines and no remote destination")
        elif action["type"] == "remote":
            if "memory-lines" in action or not 1 <= action.get("remote-port", 6514) <= 65535:
                raise ValueError("Set a TLS syslog port in 1–65535 and omit memory-lines")
            _destination(action.get("remote", ""))
        else:
            raise ValueError("Logging action type must be memory or remote")
    for rule in tables[RULES]:
        if rule["action"] not in actions:
            raise ValueError("Choose an existing logging action")
        if not re.fullmatch(r"[A-Za-z0-9_. -]{0,32}", rule.get("prefix", "")):
            raise ValueError("Use a simple log prefix of up to 32 characters")
        _levels(rule["topics"])


DB = provider.Database("logging", SCHEMAS, {RULES: {"disabled": True}, ACTIONS: {"disabled": False}},
                       SINGLE, _validate, initial={ACTIONS: [{"name": "memory", "type": "memory", "memory-lines": 100}]})
validate_settings = DB.validate_settings


def _subscriptions(tables):
    actions = {a["name"]: a for a in tables[ACTIONS] if not a["disabled"]}
    return [(rule, actions[rule["action"]], _levels(rule["topics"])) for rule in tables[RULES]
            if not rule["disabled"] and rule["action"] in actions]


def _start(tables, previous=None):
    if _subscriptions(tables):
        provider.worker(__file__, "logging")


def boot():
    if DB.path.exists():
        with provider.locked("logging"):
            _start(DB.load())


def _prepare(path, attrs):
    if "remote" in attrs:
        attrs["remote"] = str(_destination(attrs["remote"]))
    if attrs.get("type") == "memory":
        attrs.setdefault("memory-lines", 100)
    elif attrs.get("type") == "remote":
        attrs.setdefault("remote-port", 6514)


def change(path, verb, attrs):
    if verb == "set" and "type" in attrs:
        raise ValueError("Create another logging action to change type")
    return DB.change(path, verb, attrs, prepare=_prepare, apply=_start)


def _load(path, fallback):
    try:
        return json.loads(path.read_text())
    except (ValueError, OSError):
        return fallback


def messages():
    """The optional in-memory view is separate from the standard router log."""
    actions = {row["name"]: row[".id"] for row in DB.read(ACTIONS) if row["type"] == "memory"}
    return [{k: v for k, v in row.items() if k != "action-id"} for row in _load(MEMORY, [])
            if actions.get(row["action"]) == row["action-id"]]


def read(path):
    if path not in SCHEMAS:
        raise ValueError("Unsupported logging table")
    with provider.locked("logging"):
        tables = DB.load()
    state = _load(STATUS, {})
    live = state.get("state", "starting") if time.monotonic() - state.get("time", -100) < 45 else "worker inactive"
    active = {rule[".id"] if path == RULES else action[".id"] for rule, action, _ in _subscriptions(tables)}
    result = []
    for row in tables[path]:
        ident = row[".id"]
        current = "disabled" if row["disabled"] else live if ident in active else "inactive"
        item = {**row, "state": current}
        if path == RULES:
            item["matched"] = state.get("matched", {}).get(ident, 0)
        else:
            item["protocol"] = "tls" if row["type"] == "remote" else "memory"
            counts = state.get("actions", {}).get(ident, {})
            item.update({k: counts.get(k, 0) for k in ("delivered", "dropped")})
            item["last-error"] = counts.get("last-error", "")
        result.append(item)
    return result


def _source():
    # A private read cursor leaves the kernel ring and existing syslog readers
    # untouched. Seek past old entries on first enable and after loss of input.
    fd = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISCHR(info.st_mode) or info.st_rdev != os.makedev(1, 11):
            raise OSError("Kernel message device unavailable")
        os.lseek(fd, 0, os.SEEK_END)
        return fd
    except OSError:
        os.close(fd)
        raise


def _event(raw):
    first = raw.split(b"\n", 1)[0]
    header, sep, body = first.partition(b";")
    fields = header.split(b",")
    # Reject non-kernel facilities, including userspace writes to /dev/kmsg.
    if (not sep or len(fields) < 3 or not re.fullmatch(rb"[0-7]", fields[0])
            or not re.fullmatch(rb"[0-9]{1,20}", fields[1])):
        return None
    message = body.decode("utf-8", "replace")
    if SENSITIVE.search(message) or re.search(r"\\x[0-9a-fA-F]{2}", message):
        message = "[sensitive kernel message redacted]"
    message = "".join(c if c.isprintable() else " " for c in message)[:512]
    level = int(fields[0])
    return level, fields[1].decode(), message


def _send(action, batch):
    address = _destination(action["remote"])
    host = str(address)
    from openros_crl import context as client_context
    context = client_context("syslog")
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    # The target is a validated IP literal. No DNS lookups, credentials,
    # plaintext fallback, user-controlled certificate paths or shell commands.
    with socket.socket(socket.AF_INET if address.version == 4 else socket.AF_INET6, socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        sock.connect((host, action.get("remote-port", 6514)))
        with context.wrap_socket(sock, server_hostname=host) as tls:
            tls.sendall(b"".join(batch))


def _memory(entries, actions):
    kept = []
    sizes = defaultdict(int)
    for item in reversed(entries):
        ident = item["action-id"]
        if ident in actions and sizes[ident] < actions[ident].get("memory-lines", 100):
            kept.append(item)
            sizes[ident] += 1
        if len(kept) >= 1024:
            break
    kept.reverse()
    atomic(MEMORY, json.dumps(kept))
    return kept


def _revision():
    try:
        return DB.path.stat().st_ino, DB.path.stat().st_mtime_ns
    except FileNotFoundError:
        return None


def _worker():
    RUN.mkdir(mode=0o700, exist_ok=True)
    entries = _load(MEMORY, [])
    counts = defaultdict(lambda: {"delivered": 0, "dropped": 0})
    matched, retry = defaultdict(int), defaultdict(float)
    revision, subscriptions, fd = object(), [], None
    actions = {}
    heartbeat = 0
    while True:
        try:
            if revision != _revision():
                with provider.locked("logging"):
                    tables = DB.load()
                    revision = _revision()
                subscriptions = _subscriptions(tables)
                actions = {row[".id"]: row for row in tables[ACTIONS]}
                entries = _memory(entries, actions)
                retry.clear()
                if fd is not None:
                    os.close(fd)
                    fd = None
                heartbeat = 0
            if not subscriptions:
                time.sleep(2)
                continue
            if fd is None:
                fd = _source()
            remote, added = defaultdict(list), []
            ready = select.select([fd], [], [], 1)[0]
            for _ in range(32 if ready else 0):
                try:
                    item = _event(os.read(fd, 8192))
                except BlockingIOError:
                    break
                if not item:
                    continue
                level, sequence, text = item
                stamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
                destinations = set()
                for rule, action, levels in subscriptions:
                    if LEVELS[level] not in levels:
                        continue
                    matched[rule[".id"]] += 1
                    ident = action[".id"]
                    if ident in destinations:
                        continue
                    destinations.add(ident)
                    message = (rule.get("prefix", "") + " " + text).strip()
                    if action["type"] == "memory":
                        added.append({".id": "*" + format(int(sequence), "X") + ident[1:], "time": stamp,
                                      "topics": "system,kernel," + LEVELS[level], "message": message,
                                      "action": action["name"], "action-id": ident})
                        counts[ident]["delivered"] += 1
                    else:
                        # RFC 5424 header, RFC 5425 octet-counted TLS framing.
                        payload = f"<{level}>1 {stamp} - OpenROS - kernel - {message}".encode()
                        remote[ident].append(str(len(payload)).encode() + b" " + payload)
            if added:
                entries = _memory(entries + added, actions)
            for ident, batch in remote.items():
                if revision != _revision() or time.monotonic() < retry[ident]:
                    counts[ident]["dropped"] += len(batch)
                    continue
                try:
                    _send(actions[ident], batch)
                    counts[ident]["delivered"] += len(batch)
                    counts[ident]["last-error"] = ""
                    retry[ident] = time.monotonic() + 1
                except OSError as error:
                    counts[ident]["dropped"] += len(batch)
                    counts[ident]["last-error"] = ("TLS verification failed" if isinstance(error, ssl.SSLCertVerificationError)
                                                    else "Delivery failed")
                    retry[ident] = time.monotonic() + 30
            if time.monotonic() >= heartbeat:
                atomic(STATUS, json.dumps({"time": time.monotonic(), "state": "listening",
                                           "actions": counts, "matched": matched}))
                heartbeat = time.monotonic() + 5
            if ready:
                time.sleep(0.1)
        except (OSError, ValueError):
            if fd is not None:
                os.close(fd)
                fd = None
            try:
                atomic(STATUS, json.dumps({"time": time.monotonic(), "state": "source unavailable",
                                           "actions": counts, "matched": matched}))
            except OSError:
                pass
            time.sleep(10)


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("Use the system logging menus")
    _worker()
