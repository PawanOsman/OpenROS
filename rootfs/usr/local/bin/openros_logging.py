# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Rules over the system log: keep, print, send, mail or script what matches."""
from collections import defaultdict
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import sys
import syslog
import time

import openros_provider as provider
from openros_network import atomic, name as device_name


RULES = "system/logging"
ACTIONS = RULES + "/action"
SCHEMAS = {
    RULES: (provider.EDIT, "topics *action prefix regex ?disabled comment !state !matched"),
    ACTIONS: (provider.EDIT, "*name *type #memory-lines ?memory-stop-on-full disk-file-name #disk-lines-per-file "
              "#disk-file-count ?disk-stop-on-full ?remember remote #remote-port src-address remote-log-format "
              "remote-protocol #syslog-facility #syslog-severity ?syslog-topics syslog-time-format "
              "cef-event-delimiter vrf ?check-certificate email-to email-cc ?email-start-tls script ?disabled comment "
              "!protocol !state !delivered !dropped !last-error"),
}
HINTS = {
    RULES: "Every topic of a rule must fit a message, and a topic after ! must not. One of several severities is "
           "enough. A rule without topics takes every message. A regex narrows the choice further. Sensitive messages are redacted.",
    ACTIONS: "Targets are memory, disk (a private file), echo (the console), remote, email and script. Mail goes through "
             "the server set in E-mail, to the addresses of the action or to the recipient set there. Remote logging "
             "sends to one unicast IP address over tls, tcp or udp. TLS needs a certificate valid for that address under "
             "the router's trusted CAs. Without Check Certificate anybody can take the place of the server. Delivery is "
             "bounded and best effort.",
}
SINGLE = set()
SECRET_FIELDS = {}
SOURCE = Path("/var/log/messages")
RUN = Path("/run/openros-logging")
STATUS = RUN / "status.json"
MEMORY = RUN / "memory.json"
LEVELS = ("critical", "critical", "critical", "error", "warning", "info", "info", "debug")
SEVERITY = {"emerg": 0, "panic": 0, "alert": 1, "crit": 2, "err": 3, "error": 3, "warning": 4, "warn": 4,
            "notice": 5, "info": 6, "debug": 7}
# Topics this router can produce, with the numbers its management clients know them by.
TOPICS = {"info": 1, "warning": 2, "error": 3, "critical": 4, "debug": 5, "account": 7, "firewall": 8, "script": 9,
          "system": 10, "ppp": 11, "pptp": 12, "pppoe": 13, "l2tp": 14, "dhcp": 16, "hotspot": 17, "ipsec": 19,
          "snmp": 20, "web-proxy": 22, "wireless": 23, "ospf": 24, "radius": 25, "bgp": 26, "ssh": 33, "sstp": 34,
          "route": 37, "watchdog": 38, "rip": 41, "ups": 42, "e-mail": 43, "radvd": 44, "ovpn": 47, "pim": 48, "ntp": 49,
          "mpls": 56, "ldp": 57, "bfd": 60, "interface": 61, "vrrp": 62, "smb": 63, "dns": 65, "lte": 66, "upnp": 67,
          "dude": 69, "tr069": 70, "gps": 71, "bridge": 73, "dot1x": 77, "mqtt": 78, "wireguard": 81, "container": 82,
          "netwatch": 84, "isis": 88, "natpmp": 89, "disk": 92, "ptp": 96, "kernel": 1000}
DAEMONS = {"dnsmasq-dhcp": "dhcp", "dnsmasq": "dns", "unbound": "dns", "sshd": "ssh", "sshd-session": "ssh",
           "login": "account", "sudo": "account", "su": "account", "passwd": "account", "chpasswd": "account",
           "useradd": "account", "userdel": "account", "usermod": "account", "pppd": "ppp", "pptpd": "pptp",
           "pppoe-server": "pppoe", "xl2tpd": "l2tp", "openvpn": "ovpn", "charon": "ipsec", "charon-systemd": "ipsec",
           "snmpd": "snmp", "squid": "web-proxy", "hostapd": "wireless", "wpa_supplicant": "wireless", "iwd": "wireless",
           "ospfd": "ospf", "ospf6d": "ospf", "bgpd": "bgp", "ripd": "rip", "ripngd": "rip", "isisd": "isis",
           "ldpd": "ldp", "bfdd": "bfd", "pimd": "pim", "pim6d": "pim", "vrrpd": "vrrp", "keepalived": "vrrp",
           "zebra": "route", "staticd": "route", "radvd": "radvd", "chronyd": "ntp", "smbd": "smb", "nmbd": "smb",
           "miniupnpd": "upnp", "gpsd": "gps", "mosquitto": "mqtt", "freeradius": "radius", "radiusd": "radius",
           "upsd": "ups", "upsmon": "ups", "usbhid-ups": "ups", "ptp4l": "ptp", "phc2sys": "ptp", "smartd": "disk",
           "ModemManager": "lte", "podman": "container", "conmon": "container"}
KERNEL = ((re.compile(r"\bIN=\S* OUT="), "firewall"), (re.compile(r"\bwireguard\b", re.I), "wireguard"),
          (re.compile(r"\b(?:cfg80211|mac80211|wlan\d+)\b"), "wireless"),
          (re.compile(r"entered (?:blocking|forwarding|learning|disabled) state"), "bridge"),
          (re.compile(r"\blink (?:is )?(?:up|down)\b|link becomes ready", re.I), "interface"),
          (re.compile(r"\b(?:EXT4-fs|BTRFS|XFS|I/O error|nvme\d+n\d+|sd[a-z]+|vd[a-z]+|md\d+)\b"), "disk"),
          (re.compile(r"\bwatchdog\b", re.I), "watchdog"))
# The severity of a syslog message is the message's own one.
AUTOMATIC = 0xFFFFFFFF
# What the script of a message logs has this behind the name of the program, and starts no script again.
MARK, OWN = "OPENROS_LOG_SCRIPT", re.compile(r"(?:\S+ +){5}openros\S*:script: ")
SOCKET = "/dev/log"
FORMATS, PROTOCOLS, STAMPS = ("default", "bsd-syslog", "cef"), ("udp", "tcp", "tls"), ("bsd-syslog", "iso8601")
OWNED = {"memory": {"memory-lines", "memory-stop-on-full"},
         "disk": {"disk-file-name", "disk-lines-per-file", "disk-file-count", "disk-stop-on-full"},
         "echo": {"remember"},
         "remote": {"remote", "remote-port", "src-address", "remote-log-format", "remote-protocol", "syslog-facility",
                    "syslog-severity", "syslog-topics", "syslog-time-format", "cef-event-delimiter", "vrf", "check-certificate"},
         "email": {"email-to", "email-cc", "email-start-tls"}, "script": {"script"}}
FILE_BYTES = 31 * 1024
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


def _selector(text):
    """Severities of which one must fit, topics that must all fit, and topics that must not."""
    topics = [topic.strip().lower() for topic in text.split(",")] if text else []
    unknown = [topic for topic in topics if topic.removeprefix("!") not in TOPICS]
    if unknown:
        raise ValueError("Unknown topic " + (unknown[0].removeprefix("!") or "name"))
    wanted, unwanted = ({t for t in topics if t[0] != "!"}, {t[1:] for t in topics if t[0] == "!"})
    levels = (set(LEVELS) & wanted or set(LEVELS)) - unwanted
    if not levels or wanted & unwanted:
        raise ValueError("A rule must be able to match a message")
    return levels, wanted - set(LEVELS), unwanted - set(LEVELS)


def _fits(selector, topics):
    levels, wanted, unwanted = selector
    return bool(levels & topics) and wanted <= topics and not unwanted & topics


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
        kind = action["type"]
        if kind not in OWNED:
            raise ValueError("Choose memory, disk, echo, remote, email or script")
        # An action keeps what it was given for another target. That counts once it gets the target.
        if not 1 <= action.get("memory-lines", 1000) <= 4096:
            raise ValueError("Keep 1 to 4096 lines in memory")
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,31}", action.get("disk-file-name", "log")):
            raise ValueError("Use a simple file name without an extension")
        if not 1 <= action.get("disk-lines-per-file", 1000) <= 65535 or not 1 <= action.get("disk-file-count", 2) <= 16:
            raise ValueError("Keep 1 to 65535 lines in each of up to 16 files")
        if not 1 <= action.get("remote-port", 6514) <= 65535:
            raise ValueError("Set a syslog port from 1 to 65535")
        if action.get("remote"):
            target = _destination(action["remote"])
            if action.get("src-address") and _destination(action["src-address"]).version != target.version:
                raise ValueError("The source address must be of the same IP version as the server")
        for key, choices in (("remote-log-format", FORMATS), ("remote-protocol", PROTOCOLS), ("syslog-time-format", STAMPS)):
            if action.get(key, choices[0]) not in choices:
                raise ValueError(f"Choose {key} from " + ", ".join(choices))
        if not 0 <= action.get("syslog-facility", 3) <= 23 or (
                action.get("syslog-severity", AUTOMATIC) not in (*range(8), AUTOMATIC)):
            raise ValueError("Syslog facilities are 0 to 23 and severities 0 to 7")
        if len(action.get("cef-event-delimiter", "")) > 8:
            raise ValueError("Use an event delimiter of up to eight characters")
        if action.get("vrf", "main") != "main":
            device_name(action["vrf"])
        for key in ("email-to", "email-cc"):
            if action.get(key):
                from openros_mail import _recipients
                _recipients(action[key])
        if kind == "script" and not action.get("script"):
            raise ValueError("Choose a script")
        if action.get("script"):
            from openros_script_events import validate_lease_script
            validate_lease_script(action["script"])
    for rule in tables[RULES]:
        if rule["action"] not in actions:
            raise ValueError("Choose an existing logging action")
        if not re.fullmatch(r"[A-Za-z0-9_. -]{0,32}", rule.get("prefix", "")):
            raise ValueError("Use a simple log prefix of up to 32 characters")
        if len(rule.get("regex", "")) > 128:
            raise ValueError("Use a regular expression of up to 128 characters")
        try:
            re.compile(rule.get("regex", ""))
        except re.error:
            raise ValueError("Invalid regular expression") from None
        _selector(rule.get("topics", ""))


DB = provider.Database("logging", SCHEMAS, {RULES: {"disabled": False}, ACTIONS: {"disabled": False}}, SINGLE, _validate, initial={
    ACTIONS: [{"name": "memory", "type": "memory", "memory-lines": 1000}, {"name": "disk", "type": "disk"},
              {"name": "echo", "type": "echo"}, {"name": "remote", "type": "remote", "remote-protocol": "udp", "remote-port": 514}],
    RULES: [{"topics": "info", "action": "memory"}, {"topics": "error", "action": "memory"},
            {"topics": "warning", "action": "memory"}, {"topics": "critical", "action": "echo"}]})
BUILT_IN = {"*1", "*2", "*3", "*4"}
validate_settings = DB.validate_settings


def _subscriptions(tables):
    actions = {a["name"]: a for a in tables[ACTIONS] if not a["disabled"]}
    return [(rule, actions[rule["action"]], _selector(rule.get("topics", ""))) for rule in tables[RULES]
            if not rule["disabled"] and rule["action"] in actions
            and (actions[rule["action"]]["type"] != "remote" or actions[rule["action"]].get("remote"))]


def _start(tables, previous=None):
    if _subscriptions(tables):
        provider.worker(__file__, "logging")


def boot():
    if DB.path.exists():
        with provider.locked("logging"):
            _start(DB.load())


def _prepare(path, attrs):
    for key in ("remote", "src-address"):
        if attrs.get(key):
            attrs[key] = str(_destination(attrs[key]))
    if attrs.get("vrf", "main") != "main":
        from openros_time import _device
        _device(attrs["vrf"])


def _follow(tables, previous, row):
    """Rules keep their action when it gets another name, and two actions do not write to one file."""
    files = [action.get("disk-file-name", "log") for action in tables[ACTIONS] if action["type"] == "disk"]
    if row in tables[ACTIONS] and row["type"] == "disk" and files.count(row.get("disk-file-name", "log")) > 1:
        raise ValueError("Another disk action writes to this file")
    names = {action[".id"]: action["name"] for action in tables[ACTIONS]}
    renamed = {action["name"]: names.get(action[".id"], action["name"]) for action in previous[ACTIONS]}
    for rule in tables[RULES]:
        if rule in previous[RULES]:
            rule["action"] = renamed.get(rule["action"], rule["action"])


def change(path, verb, attrs):
    if path == ACTIONS and attrs.get(".id") in BUILT_IN:
        current = next(row for row in read(ACTIONS) if row[".id"] == attrs[".id"])
        if verb == "remove" or any(attrs.get(key, current[key]) != current[key] for key in ("name", "type")):
            raise ValueError("The first four actions are built in. They keep their names and targets and cannot be removed")
    if path == ACTIONS and verb == "remove":
        if any(row["name"] == action["name"] for action in read(ACTIONS) if action[".id"] == attrs.get(".id")
               for row in ({"name": rule["action"]} for rule in read(RULES))):
            raise ValueError("A logging rule uses this action")
    if verb == "add" and attrs.get("type") == "memory":
        attrs = {"memory-lines": 100, **attrs}
    elif verb == "add" and attrs.get("type") == "remote":
        attrs = {"remote-port": 514 if attrs.get("remote-protocol") in ("udp", "tcp") else 6514, **attrs}
    return DB.change(path, verb, attrs, prepare=_prepare, apply=_start, linked=_follow)


def clear(ident):
    """Forget the messages one action keeps in memory."""
    with provider.locked("logging-memory"):
        atomic(MEMORY, json.dumps([row for row in _load(MEMORY, []) if row["action-id"] != ident]))


def _load(path, fallback):
    try:
        return json.loads(path.read_text())
    except (ValueError, OSError):
        return fallback


def messages():
    """What the memory actions keep. The first look after a start also starts the collector."""
    if not STATUS.exists() and SOURCE.exists() and Path("/run/syslogd.pid").exists():
        with provider.locked("logging"):
            _start(DB.load())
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
            item["protocol"] = row.get("remote-protocol", "tls") if row["type"] == "remote" else row["type"]
            counts = state.get("actions", {}).get(ident, {})
            item.update({k: counts.get(k, 0) for k in ("delivered", "dropped")})
            item["last-error"] = counts.get("last-error", "")
        result.append(item)
    return result


class _Tail:
    """New lines of the system log, across its rotation. The first start after a boot begins at the top."""

    def __init__(self, position):
        self.handle, self.inode, self.rest = None, None, b""
        self.start, self.replay = position or [0, 0], not position

    def lines(self):
        try:
            info = SOURCE.stat()
        except OSError:
            return None
        if self.handle is None or info.st_ino != self.inode or info.st_size < self.handle.tell():
            if self.handle:
                self.handle.close()
            self.handle, self.inode, self.rest = SOURCE.open("rb"), info.st_ino, b""
            if self.start[0] == self.inode and self.start[1] <= info.st_size:
                self.handle.seek(self.start[1])
        data = self.rest + self.handle.read(65536)
        *found, self.rest = data.split(b"\n")
        self.rest = self.rest[-8192:]
        if not found:
            self.replay = False
        return [line.decode("utf-8", "replace") for line in found]

    def position(self):
        return [self.inode, self.handle.tell() - len(self.rest)] if self.handle else self.start


def own():
    """What this process and its commands log from now on starts no script. It runs one that a message started."""
    os.environ[MARK] = "1"
    syslog.openlog("openros:script")


def note(topic, level, text):
    """Write one message to the system log under a topic of the router, or several with commas between them."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as log:
        try:
            log.connect(SOCKET)
            log.send(f"<{24 + SEVERITY[level]}>openros_{topic}{':script' * (MARK in os.environ)}: {text}".encode()[:1000])
        except OSError:
            pass


def _event(line):
    """Severity number, topics and text of one line, with secrets removed."""
    match = re.match(r"[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d \S+ (\w+)\.(\w+) (.*)", line)
    if not match or match[2] not in SEVERITY:
        return None
    level, (tag, colon, text) = SEVERITY[match[2]], match[3].partition(": ")
    tag = re.sub(r"\[\d+\]$", "", tag).removesuffix(":script")
    if not colon or " " in tag:
        tag, text = "", match[3]
    if tag == "kernel":
        text = re.sub(r"^\[ *\d+\.\d+\] ", "", text)
        topics = ["system", "kernel", *(topic for pattern, topic in KERNEL if pattern.search(text))][:3]
    else:
        # Programs written for OpenROS log under the name of their module.
        # A topic at the start of their text counts more: any of them can run a script that logs.
        own = re.match(r"openros(?:[_-]([\w,]+))?", tag)
        named, _, rest = text.partition(": ")
        if own and named in TOPICS and rest:
            topics, text = [named], rest
        else:
            topics = own[1].split(",") if own and own[1] and set(own[1].split(",")) <= TOPICS.keys() else [DAEMONS.get(tag, "system")]
            text = f"{tag}: {text}" if tag and topics == ["system"] else text
    if SENSITIVE.search(text) or re.search(r"\\x[0-9a-fA-F]{2}", text):
        text = "[sensitive message redacted]"
    text = "".join(c if c.isprintable() else " " for c in text)[:512]
    return level, [*topics, LEVELS[level]], text


def delimiter(action):
    """What ends a CEF event. The setting has line ends in their escaped form."""
    text = action.get("cef-event-delimiter", "\\r\\n")
    return text.replace("\\r", "\r").replace("\\n", "\n").replace("\\t", "\t")


def _payload(action, level, topics, stamp, text):
    """One message in the format of a remote action."""
    host, form = socket.gethostname()[:64], action.get("remote-log-format", "default")
    if form == "default" and action.get("remote-protocol", "tls") == "tls":
        return f"<{level}>1 {stamp} - OpenROS - {topics[0]} - {text}".encode()
    severity = action.get("syslog-severity", AUTOMATIC)
    severity = level if severity == AUTOMATIC else severity
    named = ",".join(topics)
    if form == "default":
        return f"{named} {text}".encode()
    iso = action.get("syslog-time-format") == "iso8601"
    when = stamp if iso else time.strftime("%b %e %H:%M:%S")
    if form == "cef":
        def quoted(value, marks):
            return re.sub("([" + re.escape(marks) + "])", r"\\\1", value)
        weight = {0: 10, 1: 9, 2: 8, 3: 7, 4: 5, 5: 3, 6: 2, 7: 0}[severity]
        return (f"{when} {host} CEF:0|OpenROS|OpenROS|1|{quoted(named, '|')}|{quoted(text[:128], '|')}|{weight}|"
                f"msg={quoted(text, '=')}" + delimiter(action)).encode()
    label = named + ": " if action.get("syslog-topics") else ""
    return f"<{action.get('syslog-facility', 3) * 8 + severity}>{when} {host} {label}{text}".encode()


def _send(action, batch):
    address, protocol = _destination(action["remote"]), action.get("remote-protocol", "tls")
    kind = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM
    # The target is a validated IP literal. No DNS lookups, credentials or shell commands.
    with socket.socket(socket.AF_INET if address.version == 4 else socket.AF_INET6, kind) as sock:
        sock.settimeout(2)
        if action.get("vrf", "main") != "main":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, action["vrf"].encode() + b"\0")
        if action.get("src-address"):
            sock.bind((action["src-address"], 0))
        sock.connect((str(address), action.get("remote-port", 6514)))
        if protocol == "udp":
            for item in batch:
                sock.send(item)
            return
        # RFC 5425 octet counting over TLS, one line for each message over plain TCP.
        if protocol == "tcp":
            sock.sendall(b"".join(item.rstrip(b"\r\n") + b"\n" for item in batch))
            return
        if action.get("check-certificate", True):
            from openros_crl import context as client_context
            context = client_context("syslog")
        else:
            # Set for this one action. What is sent is encrypted, and nobody knows who reads it.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        with context.wrap_socket(sock, server_hostname=str(address)) as tls:
            tls.sendall(b"".join(str(len(item)).encode() + b" " + item for item in batch))


def _disk(action, lines):
    """Append to the newest private file of an action and turn the files when it is full."""
    import openros_files as files
    base, count = action.get("disk-file-name", "log"), action.get("disk-file-count", 2)
    limit, stop = action.get("disk-lines-per-file", 1000), action.get("disk-stop-on-full", False)
    names = [f"{base}.{number}.txt" for number in range(count)]
    with files._directory(True) as directory:
        def rows(name):
            try:
                with files._open(directory, name) as (fd, info):
                    return os.read(fd, files.MAX_FILE).decode("utf-8", "replace").splitlines()
            except FileNotFoundError:
                return []

        def full(content, extra=""):
            return len(content) >= limit or sum(len(line.encode()) + 1 for line in content) + len(extra.encode()) + 1 > FILE_BYTES
        kept, written = rows(names[0]), 0
        for line in lines:
            if full(kept, line):
                if stop and rows(names[-1]):
                    break
                files._save(directory, files._listing(directory), names[0], ("\n".join(kept) + "\n").encode(),
                            next((r for r in files._listing(directory) if r["name"] == names[0]), None))
                for old, new in list(zip(names, names[1:]))[::-1]:
                    try:
                        os.rename(old, new, src_dir_fd=directory, dst_dir_fd=directory)
                    except FileNotFoundError:
                        continue
                kept = []
            kept.append(line)
            written += 1
        listing = files._listing(directory)
        files._save(directory, listing, names[0], ("\n".join(kept) + "\n").encode(),
                    next((r for r in listing if r["name"] == names[0]), None))
    return written


def _deliver(action, batch):
    """Hand a batch of (level, topics, stamp, text) to its action. Returns how many were taken."""
    kind = action["type"]
    lines = [f"{time.strftime('%b/%d/%Y %H:%M:%S')} {','.join(topics)} {text}" for _, topics, _, text in batch]
    if kind == "remote":
        _send(action, [_payload(action, *item) for item in batch])
    elif kind == "disk":
        return _disk(action, lines)
    elif kind == "echo":
        with open("/dev/console", "w") as console:
            console.write("".join("\r\n" + line for line in lines) + "\r\n")
    elif kind == "email":
        from openros_mail import MAIL, change as mail
        mail(MAIL, "send-email", {
            "subject": f"Log message from {socket.gethostname()[:64]}", "body": "\n".join(lines)[:2000],
            **{key: action["email-" + key] for key in ("to", "cc") if action.get("email-" + key)},
            **({"tls": "start-tls"} if action.get("email-start-tls") else {})})
    elif kind == "script":
        from openros_script_hooks import tell
        for _, topics, _, text in batch:
            tell("log", action["name"], action["script"], {"topics": ",".join(topics), "message": text})
    return len(batch)


def _memory(added, actions):
    with provider.locked("logging-memory"):
        entries = _load(MEMORY, [])
        held = defaultdict(int)
        for item in entries:
            held[item["action-id"]] += 1
        for item in added:
            action = actions.get(item["action-id"], {})
            if not action.get("memory-stop-on-full") or held[item["action-id"]] < action.get("memory-lines", 1000):
                entries.append(item)
                held[item["action-id"]] += 1
        kept, sizes = [], defaultdict(int)
        for item in reversed(entries):
            ident = item["action-id"]
            if ident in actions and sizes[ident] < actions[ident].get("memory-lines", 1000):
                kept.append(item)
                sizes[ident] += 1
            if len(kept) >= 8192:
                break
        kept.reverse()
        atomic(MEMORY, json.dumps(kept))


def _revision():
    try:
        return DB.path.stat().st_ino, DB.path.stat().st_mtime_ns
    except FileNotFoundError:
        return None


def _worker():
    RUN.mkdir(mode=0o700, exist_ok=True)
    previous = _load(STATUS, {})
    tail, sequence = _Tail(previous.get("position")), previous.get("sequence", 0)
    counts = defaultdict(lambda: {"delivered": 0, "dropped": 0}, previous.get("actions", {}))
    matched, retry = defaultdict(int, previous.get("matched", {})), defaultdict(float)
    revision, subscriptions, actions, heartbeat = object(), [], {}, 0

    def report(state):
        atomic(STATUS, json.dumps({"time": time.monotonic(), "state": state, "actions": counts, "matched": matched,
                                   "position": tail.position(), "sequence": sequence}))
    while True:
        try:
            if revision != _revision():
                with provider.locked("logging"):
                    tables = DB.load()
                    revision = _revision()
                subscriptions = _subscriptions(tables)
                actions = {row[".id"]: row for row in tables[ACTIONS]}
                _memory([], actions)
                known = actions.keys() | {row[".id"] for row in tables[RULES]}
                for gone in (*(counts.keys() - known), *(matched.keys() - known)):
                    counts.pop(gone, None)
                    matched.pop(gone, None)
                retry.clear()
                heartbeat = 0
            replay, lines = tail.replay, tail.lines()
            if lines is None:
                raise OSError("The system log is not available")
            pending, added = defaultdict(list), []
            for line in lines:
                item = _event(line)
                if not item:
                    continue
                level, topics, text = item
                stamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
                # The log keeps local time without a year.
                shown = time.strftime("%Y-") + time.strftime("%m-%d %H:%M:%S", time.strptime("2000 " + line[:15], "%Y %b %d %H:%M:%S"))
                destinations = set()
                for rule, action, selector in subscriptions:
                    if not _fits(selector, set(topics)) or rule.get("regex") and not re.search(rule["regex"], text):
                        continue
                    matched[rule[".id"]] += 1
                    ident = action[".id"]
                    if ident in destinations:
                        continue
                    destinations.add(ident)
                    message = (rule.get("prefix", "") + " " + text).strip()
                    if action["type"] == "memory" or action["type"] == "echo" and action.get("remember", True):
                        # An echo action that remembers its messages leaves them in the memory log as well.
                        store = action if action["type"] == "memory" else next(
                            (a for a in actions.values() if a["type"] == "memory" and a["name"] == "memory"), None)
                        if store and store[".id"] not in destinations - {ident}:
                            sequence += 1
                            added.append({".id": "*" + format(sequence & 0x7FFFFFFF, "X"), "time": shown,
                                          "topics": ",".join(topics), "message": message, "action": store["name"],
                                          "action-id": store[".id"]})
                            destinations.add(store[".id"])
                    if action["type"] == "memory":
                        counts[ident]["delivered"] += 1
                    elif not replay and not (action["type"] == "script" and OWN.match(line)):
                        pending[ident].append((level, topics, stamp, message))
            if added:
                _memory(added, actions)
            for ident, batch in pending.items():
                taken = 0
                if time.monotonic() >= retry[ident]:
                    try:
                        taken = _deliver(actions[ident], batch[-64:])
                        counts[ident]["last-error"] = ""
                    except (OSError, ValueError) as error:
                        counts[ident]["last-error"] = ("TLS verification failed" if isinstance(error, ssl.SSLCertVerificationError)
                                                       else str(error) if isinstance(error, ValueError) else "Delivery failed")
                        retry[ident] = time.monotonic() + 30
                counts[ident]["delivered"] += taken
                counts[ident]["dropped"] += len(batch) - taken
            if time.monotonic() >= heartbeat or added:
                report("listening")
                heartbeat = time.monotonic() + 5
            time.sleep(0.1 if lines else 1)
        except (OSError, ValueError):
            try:
                report("source unavailable")
            except OSError:
                pass
            time.sleep(10)


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("Use the system logging menus")
    _worker()
