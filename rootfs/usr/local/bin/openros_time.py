# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Opt-in Chrony client/server settings, the clock and its time zone for OpenROS."""
import csv
from contextlib import contextmanager, suppress
from copy import deepcopy
import ctypes
from datetime import date, datetime, time as daytime, timezone
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import select
import signal
import struct
import subprocess
import sys
import time
from zoneinfo import ZoneInfo, available_timezones

from openros_network import atomic


CLOCK = "system/clock"
ZONES = CLOCK + "/time-zone"
CLIENT = "system/ntp/client"
SERVERS = CLIENT + "/servers"
PEERS = CLIENT + "/peers"
SERVER = "system/ntp/server"
KEYS = SERVER + "/key"
SECRET_FIELDS = {KEYS: {"key-value"}}
SCHEMAS = {
    CLOCK: ("set", "time date time-zone-name !gmt-offset !dst-active time-zone dst-delta dst-start dst-end"),
    ZONES: ("", "!name !active"),
    CLIENT: ("set reset-drift", "?enabled !mode ntp-servers vrf !status !synchronized !reference !stratum !freq-drift "
             "!synced-server !synced-stratum !system-offset"),
    SERVERS: ("add set enable disable remove", "*address !resolved-address #min-poll #max-poll #key-id ?iburst ?disabled comment"),
    KEYS: ("add set remove", "*#key-id *key-value algorithm !key-set !key-bytes !used-by !enabled-sources !status"),
    PEERS: ("", "!type !address !state !stratum !hpoll !reach !last-rx !offset !dispersion !jitter "
            "!reference-id !ppoll !root-delay !root-dispersion !delay"),
    SERVER: ("set", "?enabled ?broadcast ?multicast broadcast-addresses vrf ?use-local-clock #local-clock-stratum #key-id allow !status"),
}
SINGLE = {CLOCK, CLIENT, SERVER}
HINTS = {
    KEYS: "Symmetric keys. Text without spaces makes an MD5 key, 32 to 64 bytes in hexadecimal a SHA256, SHA384 or SHA512 key. "
          "Referenced key IDs cannot be removed. "
          "A zero key-id on an upstream disables authentication for that upstream.",
    CLOCK: "Select an installed time-zone name, or manual to use time-zone, dst-delta, dst-start and dst-end. "
           "Set time and date by hand while the NTP client is off.",
    CLIENT: "Unicast Chrony client. Add servers or supply a complete comma-separated list here. "
            "Enabling the client lets Chrony adjust the system clock.",
    SERVERS: "Use one IP address or DNS name per entry. Poll intervals are exponents of two seconds, from 3 to 17.",
    PEERS: "Current Chrony sources and sample statistics. Offset, dispersion and jitter are in seconds.",
    SERVER: "UDP 123 is off by default. Allow is a comma-separated list of private IPv4 or IPv6 ULA networks. Without one, "
            "enabling the server allows all of them. Clients trust the time once the NTP client is synchronized or "
            "use-local-clock is on. Broadcast sends the time to broadcast-addresses each minute, multicast to 224.0.1.1.",
}
STATE = Path("/etc/openros/time.json")
LEARNED = Path("/run/openros-dhcp/time-servers.json")
RUN = Path("/run/openros-time")
CONFIG = RUN / "chrony.conf"
KEYFILE = RUN / "keys"
CONTROL = RUN / "daemon"
PID = CONTROL / "chronyd.pid"
SOCKET = CONTROL / "chronyd.sock"
DRIFT = CONTROL / "drift"
ZONEINFO = Path("/usr/share/zoneinfo")
LOCALTIME = Path("/etc/localtime")
TZNAME = Path("/etc/timezone")
LAN = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
DEFAULTS = {"min-poll": 6, "max-poll": 10, "iburst": True, "disabled": False}
MANUAL = "manual"
OFFSETS = {"time-zone": "+00:00", "dst-delta": "+00:00", "dst-start": "1970-01-01 00:00:00", "dst-end": "1970-01-01 00:00:00"}
SERVING = {"broadcast": False, "multicast": False, "broadcast-addresses": "", "use-local-clock": False,
           "local-clock-stratum": 5, "key-id": 0}
NTP_GROUP = "224.0.1.1"
ALGORITHMS = ("MD5", "SHA1", "SHA256", "SHA384", "SHA512")
HEX = re.compile(r"(?:[0-9a-fA-F]{2}){32,64}")


def _shift(value):
    """Seconds of a UTC offset such as +02:00."""
    match = re.fullmatch(r"([+-]?)([0-9]{1,2}):([0-5][0-9])", value) if isinstance(value, str) else None
    if not match or int(match[2]) > 14:
        raise ValueError("Expected a UTC offset such as +02:00")
    return (int(match[2]) * 3600 + int(match[3]) * 60) * (-1 if match[1] == "-" else 1)


def _moment(value):
    """A local date and time as seconds, before any UTC offset is applied."""
    try:
        return int(datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp())
    except (TypeError, ValueError):
        raise ValueError("Expected a date and time such as 2026-03-29 03:00:00") from None


def _manual_zone(manual):
    """A time zone file with one fixed offset and at most one daylight saving period."""
    base, delta = _shift(manual["time-zone"]), _shift(manual["dst-delta"])
    # The start is in standard time and the end in daylight saving time, as clocks show them.
    start, end = _moment(manual["dst-start"]) - base, _moment(manual["dst-end"]) - base - delta
    moves = [(start, 1), (end, 0)] if delta and start < end else []

    def label(seconds):
        hours, minutes = divmod(abs(seconds) // 60, 60)
        return "%s%02d%s" % ("-" if seconds < 0 else "+", hours, "%02d" % minutes if minutes else "")
    names = [label(base), label(base + delta)]
    abbreviations = b"".join(n.encode() + b"\0" for n in names)
    kinds = struct.pack(">iBB", base, 0, 0) + struct.pack(">iBB", base + delta, 1, len(names[0]) + 1)

    def block(form, moments):
        counts = struct.pack(">6I", 0, 0, 0, len(moments), 2, len(abbreviations))
        return (b"TZif2" + bytes(15) + counts + b"".join(struct.pack(form, when) for when, _ in moments)
                + bytes(kind for _, kind in moments) + kinds + abbreviations)
    hours, minutes = divmod(abs(base) // 60, 60)
    footer = "\n<%s>%s%d:%02d\n" % (names[0], "" if base <= 0 else "-", hours, minutes)
    return block(">i", []) + block(">q", moves) + footer.encode()


def _zone(name):
    if (not isinstance(name, str) or len(name) > 128 or not re.fullmatch(r"[A-Za-z0-9_+/-]+", name)
            or name.startswith(("/", "right/", "posix/")) or name in ("localtime", "posixrules")
            or not (ZONEINFO / name).is_file() or not (ZONEINFO / name).resolve().is_relative_to(ZONEINFO)
            or name not in available_timezones()):
        raise ValueError("Choose an installed time-zone name")
    return ZoneInfo(name)


def _zone_name():
    if not LOCALTIME.is_symlink() and TZNAME.is_file() and TZNAME.read_text().strip() == MANUAL:
        return MANUAL
    if LOCALTIME.is_symlink():
        link = LOCALTIME.readlink()
        if not link.is_absolute():
            link = LOCALTIME.parent / link
        with suppress(ValueError):
            return str(Path(os.path.normpath(link)).relative_to(ZONEINFO))
    with suppress(OSError, ValueError):
        name = TZNAME.read_text().strip()
        _zone(name)
        if LOCALTIME.read_bytes() == (ZONEINFO / name).read_bytes():
            return name
    return ""


def _current_zone(name):
    if name == MANUAL:
        with LOCALTIME.open("rb") as handle:
            return ZoneInfo.from_file(handle, key=MANUAL)
    return ZoneInfo(name) if name else None


def _label(name):
    """A router on which nobody chose a time zone has a manual one with no offset, which is UTC."""
    if name not in ("", "UTC", "Etc/UTC"):
        return name
    saved = json.loads(STATE.read_text()) if STATE.exists() else {"zone": MANUAL}
    return MANUAL if saved.get("zone") == MANUAL else name


def clock():
    name = _zone_name()
    now = datetime.now(_current_zone(name)) if name else datetime.now().astimezone()
    offset = now.strftime("%z")
    return {"time": now.strftime("%H:%M:%S"), "date": now.date().isoformat(),
            "time-zone-name": _label(name) or now.tzname(), "gmt-offset": offset[:3] + ":" + offset[3:],
            "dst-active": bool(now.dst()) if name else time.localtime().tm_isdst > 0}


def _install_zone(name, manual=None):
    content = _manual_zone({**OFFSETS, **(manual or {})}) if name == MANUAL else None
    if content is None:
        _zone(name)
        if _zone_name() == name:
            return
    # Keep both files on their native filesystem for atomic replacement.
    pending = LOCALTIME.with_name(".openros-zone-" + secrets.token_hex(8))
    previous = TZNAME.read_text() if TZNAME.exists() else None
    if content is None:
        pending.symlink_to(ZONEINFO / name)
    else:
        pending.write_bytes(content)
        pending.chmod(0o644)
    try:
        atomic(TZNAME, name + "\n")
        TZNAME.chmod(0o644)
        os.replace(pending, LOCALTIME)
    except OSError:
        if previous is None:
            TZNAME.unlink(missing_ok=True)
        else:
            atomic(TZNAME, previous)
            TZNAME.chmod(0o644)
        raise
    finally:
        pending.unlink(missing_ok=True)
    time.tzset()


def _instant(values, zone):
    """The moment that a local time and date name, each defaulting to now."""
    now = datetime.now(zone) if zone else datetime.now().astimezone()
    try:
        day = date.fromisoformat(values["date"]) if "date" in values else now.date()
        at = daytime.fromisoformat(values["time"]) if "time" in values else now.time().replace(microsecond=0)
    except (TypeError, ValueError):
        raise ValueError("Expected a date such as 2026-12-31 and a time such as 23:59:59") from None
    if not 2000 <= day.year <= 2099 or at.tzinfo:
        raise ValueError("Set a year from 2000 to 2099")
    return datetime.combine(day, at, zone or now.tzinfo).timestamp()


def _set_clock(when):
    if _running():
        raise ValueError("Turn the NTP client off to set the time by hand")
    time.clock_settime(time.CLOCK_REALTIME, when)
    # Keep the hardware clock in step where there is one, so a restart starts from this time.
    with suppress(OSError):
        utc = time.gmtime(when)
        with open("/dev/rtc0", "wb", buffering=0) as rtc:
            fcntl.ioctl(rtc, 0x4024700A, struct.pack("9i", utc.tm_sec, utc.tm_min, utc.tm_hour, utc.tm_mday,
                                                     utc.tm_mon - 1, utc.tm_year - 1900, 0, 0, 0))


def _address(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 253 or "%" in value:
        raise ValueError("Invalid NTP server address")
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        labels = value.rstrip(".").split(".")
        if (value.endswith("..") or labels[-1].isdigit() or labels[-1].lower() == "localhost"
                or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", v) for v in labels)):
            raise ValueError("Invalid NTP server name") from None
        return ".".join(labels).lower()
    if addr.is_multicast or addr.is_unspecified or addr.is_loopback or addr.is_link_local:
        raise ValueError("A unicast NTP server address is required")
    if addr.version == 6 and addr.ipv4_mapped or addr.version == 4 and addr.is_reserved:
        raise ValueError("Invalid NTP server address")
    return str(addr)


def _allow(value):
    if not isinstance(value, str) or len(value) > 1024:
        raise ValueError("Invalid NTP client networks")
    if not value:
        return []
    networks = []
    for text in value.split(","):
        if "/" not in text or "%" in text:
            raise ValueError("Specify private networks with explicit prefix lengths")
        net = ipaddress.ip_network(text.strip())
        if not any(net.version == block.version and net.subnet_of(block) for block in LAN):
            raise ValueError("NTP server access requires private IPv4 or IPv6 ULA networks")
        if str(net) in networks or len(networks) >= 32:
            raise ValueError("Use at most 32 distinct client networks")
        networks.append(str(net))
    return networks


def _vrf(name):
    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", name):
        raise ValueError("Invalid VRF name")
    return name


def _addresses(value):
    found = [str(ipaddress.IPv4Address(part.strip())) for part in value.split(",") if part.strip()]
    if len(found) > 16 or len(set(found)) != len(found):
        raise ValueError("Use at most 16 distinct broadcast addresses")
    for address in map(ipaddress.IPv4Address, found):
        if address.is_multicast or address.is_unspecified or address.is_loopback:
            raise ValueError("Expected the broadcast address of a network")
    return found


def validate_settings(data):
    if (not isinstance(data, dict) or set(data) - {"keys", "manual", "vrf"} != {"schema", "zone", "enabled", "servers", "server"}
            or type(data["schema"]) is not int or data["schema"] != 1 or type(data["enabled"]) is not bool
            or not isinstance(data["servers"], list) or len(data["servers"]) > 32
            or not isinstance(data["server"], dict)
            or set(data["server"]) - SERVING.keys() - {"vrf"} != {"enabled", "allow"}
            or type(data["server"]["enabled"]) is not bool
            or any(type(data["server"].get(k, v)) is not type(v) for k, v in SERVING.items())):
        raise ValueError("Invalid OpenROS time settings")
    manual = data.get("manual", {})
    if not isinstance(manual, dict) or manual.keys() - OFFSETS.keys():
        raise ValueError("Invalid manual time zone")
    _manual_zone({**OFFSETS, **manual})
    if data["zone"] not in ("", MANUAL):
        _zone(data["zone"])
    for name in (data.get("vrf", "main"), data["server"].get("vrf", "main")):
        _vrf(name)
    ids, addresses, keys = set(), set(), set()
    if not isinstance(data.get("keys", []), list) or len(data.get("keys", [])) > 64:
        raise ValueError("Use up to 64 symmetric NTP keys")
    for key in data.get("keys", []):
        if (not isinstance(key, dict) or set(key) - {"algorithm"} != {".id", "key-id", "key-value"}
                or key.get("algorithm", _digest(key.get("key-value"))) not in ALGORITHMS
                or not isinstance(key[".id"], str) or not re.fullmatch(r"\*[0-9A-F]{8}", key[".id"])
                or key[".id"] in ids or type(key["key-id"]) is not int
                or not 1 <= key["key-id"] <= 0xffffffff or key["key-id"] in keys
                or not isinstance(key["key-value"], str) or not re.fullmatch(r"[!-~]{1,128}", key["key-value"])
                or key.get("algorithm") in ALGORITHMS[2:] and not HEX.fullmatch(key["key-value"])):
            raise ValueError("Use a unique positive NTP key ID with key text without spaces, or 32–64 bytes in hexadecimal")
        ids.add(key[".id"])
        keys.add(key["key-id"])
    for row in data["servers"]:
        if (not isinstance(row, dict) or row.keys() - DEFAULTS.keys() - {".id", "address", "comment", "key-id"}
                or type(row.get("key-id", 0)) is not int or (row.get("key-id") and row["key-id"] not in keys)
                or not isinstance(row.get(".id"), str) or not re.fullmatch(r"\*[0-9A-F]{8}", row[".id"])
                or row[".id"] in ids or any(type(row.get(k)) is not type(v) for k, v in DEFAULTS.items())):
            raise ValueError("Invalid NTP server entry")
        addr = _address(row.get("address"))
        if addr in addresses:
            raise ValueError("Duplicate NTP server")
        addresses.add(addr)
        ids.add(row[".id"])
        if not 3 <= row["min-poll"] <= row["max-poll"] <= 17:
            raise ValueError("NTP poll exponents must satisfy 3 ≤ min-poll ≤ max-poll ≤ 17")
        comment = row.get("comment", "")
        if not isinstance(comment, str) or len(comment) > 256 or not comment.isprintable():
            raise ValueError("Invalid NTP server comment")
    server = {**SERVING, **data["server"]}
    networks = _allow(server["allow"])
    if not 1 <= server["local-clock-stratum"] <= 15:
        raise ValueError("The local clock stratum is a number from 1 to 15")
    _addresses(server["broadcast-addresses"])
    if server["key-id"] and server["key-id"] not in keys:
        raise ValueError("Choose an existing NTP key")
    if server["key-id"] and (server["broadcast"] or server["multicast"]):
        raise ValueError("Broadcasts of the time cannot be signed. A client that asks may use any key")
    if server["enabled"] and not networks:
        raise ValueError("Specify the private networks that may ask for the time")


def _digest(value):
    """The algorithm of a key for which none was chosen."""
    return "SHA256" if HEX.fullmatch(str(value)) else "MD5"


def _new(address):
    addr = _address(address)
    return {".id": "*" + secrets.token_hex(4).upper(), **DEFAULTS, "address": addr}


def _initial():
    data = {"schema": 1, "zone": MANUAL, "enabled": False, "servers": [], "server": {"enabled": False, "allow": ""}}
    # Import only explicit legacy addresses. Do not activate a service on import.
    with suppress(OSError, ValueError, AttributeError):
        old = json.loads(Path("/etc/openros/config.json").read_text()).get("ntp_servers")
        if isinstance(old, list):
            for entry in old[:32]:
                with suppress(ValueError):
                    row = _new(entry)
                    row[".id"] = "*" + hashlib.sha256(row["address"].encode()).hexdigest()[:8].upper()
                    if row not in data["servers"]:
                        data["servers"].append(row)
    return data


@contextmanager
def _locked():
    RUN.mkdir(mode=0o755, exist_ok=True)
    if RUN.stat().st_mode & 0o777 != 0o755:
        # A command has a strict umask, and chronyd reaches its own folder below this one without rights.
        RUN.chmod(0o755)
    with (RUN / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        data = json.loads(STATE.read_text()) if STATE.exists() else _initial()
        validate_settings(data)
        yield data


def _learned():
    try:
        found = json.loads(LEARNED.read_text())
        return [str(ipaddress.IPv4Address(item)) for item in found][:8]
    except (OSError, ValueError, TypeError):
        return []


def follow(servers):
    """Use the time servers of the DHCP leases next to the configured ones, while the NTP client is on."""
    if servers == _learned():
        return
    with _locked() as data:
        atomic(LEARNED, json.dumps(servers))
        if data["enabled"]:
            _stop()
            _start(data)


def _conf(data):
    server = {**SERVING, **data["server"]}
    # Never include distribution, DHCP or user-supplied directive files.
    lines = [f"pidfile {PID}", "cmdport 0", f"bindcmdaddress {SOCKET}", "rtcsync", f"driftfile {DRIFT}",
             "port 123" if server["enabled"] else "port 0"]
    if data.get("vrf", "main") != "main":
        lines.append("bindacqdevice " + _vrf(data["vrf"]))
    if data.get("keys"):
        lines.append(f"keyfile {KEYFILE}")
    for row in data["servers"] if data["enabled"] else ():
        if not row["disabled"]:
            lines.append(f"server {_address(row['address'])} minpoll {row['min-poll']} maxpoll {row['max-poll']}"
                         + (" iburst" if row["iburst"] else "")
                         + (f" key {row['key-id']}" if row.get("key-id") else ""))
    own = {row["address"] for row in data["servers"]}
    # The servers of the DHCP clients that may name them. The addresses are checked again here.
    lines.extend(f"server {address} iburst" for address in _learned() if data["enabled"] and address not in own)
    if server["enabled"]:
        lines.extend("allow " + cidr for cidr in _allow(server["allow"]))
        if server.get("vrf", "main") != "main":
            lines.append("binddevice " + _vrf(server["vrf"]))
        if server["use-local-clock"]:
            lines.append(f"local stratum {server['local-clock-stratum']}")
        targets = _addresses(server["broadcast-addresses"]) if server["broadcast"] else []
        lines.extend("broadcast 60 " + address for address in [*targets, *([NTP_GROUP] if server["multicast"] else [])])
    return "\n".join(lines) + "\n"


def _owner():
    try:
        raw = PID.read_text().strip()
    except FileNotFoundError:
        return None
    if not re.fullmatch(r"[1-9][0-9]{0,7}", raw):
        return None
    proc = Path("/proc") / raw
    try:
        fd = os.pidfd_open(int(raw))
    except ProcessLookupError:
        return None
    try:
        if ((proc / "exe").resolve().name == "chronyd"
                and os.fsencode(CONFIG) in (proc / "cmdline").read_bytes().split(b"\0")):
            return fd
    except FileNotFoundError:
        pass
    except Exception:
        os.close(fd)
        raise
    os.close(fd)
    return None


def _running():
    fd = _owner()
    if fd is None:
        return False
    os.close(fd)
    return True


def _stop():
    fd = _owner()
    if fd is None:
        return
    try:
        with suppress(ProcessLookupError):
            signal.pidfd_send_signal(fd, signal.SIGTERM)
        if not select.select([fd], [], [], 3)[0]:
            raise ValueError("Timed out stopping OpenROS Chrony")
    finally:
        os.close(fd)


def _wanted(data):
    """chronyd ends at once when it has neither a source nor anyone to serve."""
    return data["server"]["enabled"] or data["enabled"] and (any(not row["disabled"] for row in data["servers"]) or bool(_learned()))


def _reset_drift():
    """Forget the measured frequency error of the local clock."""
    DRIFT.unlink(missing_ok=True)
    # struct timex: modes, padding, offset, freq and the rest. ADJ_FREQUENCY is 2.
    state = ctypes.create_string_buffer(struct.pack("I4xqq", 2, 0, 0), 512)
    if ctypes.CDLL(None, use_errno=True).adjtimex(state) < 0:
        raise OSError(ctypes.get_errno(), "Unable to reset the clock frequency")


def _start(data):
    KEYFILE.unlink(missing_ok=True)
    if not _wanted(data):
        return
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise ValueError("Safe Chrony process control unavailable")
    for proc in Path("/proc").glob("[0-9]*/comm"):
        with suppress(OSError):
            if proc.read_text().strip() == "chronyd" and (proc.parent / "exe").exists():
                raise ValueError("Another Chrony process is running")
    try:
        account = pwd.getpwnam("_chrony")
    except KeyError:
        raise ValueError("Chrony service account is missing") from None
    CONTROL.mkdir(mode=0o700, exist_ok=True)
    os.chown(CONTROL, account.pw_uid, account.pw_gid)
    PID.unlink(missing_ok=True)
    SOCKET.unlink(missing_ok=True)
    if data.get("keys"):
        atomic(KEYFILE, "".join("{} {} {}:{}\n".format(
            k["key-id"], k.get("algorithm") or _digest(k["key-value"]), "HEX" if HEX.fullmatch(k["key-value"]) else "ASCII", k["key-value"])
            for k in data["keys"]))
        os.chown(KEYFILE, 0, account.pw_gid)
        KEYFILE.chmod(0o640)
    atomic(CONFIG, _conf(data))
    try:
        result = subprocess.run(["chronyd", "-u", "_chrony", "-f", str(CONFIG)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=7)
        if result.returncode or not _running():
            raise ValueError("Unable to start OpenROS Chrony")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        _stop()
        raise ValueError("Unable to start OpenROS Chrony") from None


def _query(*args):
    try:
        mode = [] if "-N" in args else ["-n"]
        res = subprocess.run(["chronyc", *mode, "-h", str(SOCKET), *args],
                             text=True, capture_output=True, timeout=2, errors="replace")
        return res.stdout.splitlines() if not res.returncode else []
    except (OSError, subprocess.TimeoutExpired):
        return []


def _peers():
    jitter = {line[0]: line[7] for line in csv.reader(_query("-c", "sourcestats")) if len(line) >= 8}
    states = {"*": "selected", "+": "combined", "-": "excluded", "?": "unreachable",
              "x": "falseticker", "~": "unstable"}
    details = {}
    for line in "\n".join(_query("ntpdata")).split("\n\n"):
        found = {k.strip(): v.strip() for k, sep, v in (part.partition(":") for part in line.splitlines()) if sep}
        details[found.get("Remote address", "").split(" ")[0]] = found
    rows = []
    for fields in csv.reader(_query("-c", "sources")):
        if len(fields) < 10:
            continue
        kind, state, address, stratum, poll, reach, rx, offset, _, dispersion = fields[:10]
        more = details.get(address, {})
        known = more if more.get("Leap status", "").lower() != "not synchronised" and int(more.get("Total RX", "0") or 0) else {}
        rows.append({".id": "*" + hashlib.sha256(address.encode()).hexdigest()[:8].upper(),
                     "type": {"^": "server", "=": "peer", "#": "local"}.get(kind, kind),
                     "address": address, "state": states.get(state, state), "stratum": stratum,
                     "hpoll": poll, "reach": reach, "last-rx": rx, "offset": offset,
                     "dispersion": dispersion, "jitter": jitter.get(address, ""),
                     **{name: known[label].split(" ")[0] for name, label in (
                         ("ppoll", "Poll interval"), ("root-delay", "Root delay"), ("delay", "Peer delay"),
                         ("root-dispersion", "Root dispersion"), ("reference-id", "Reference ID")) if label in known}})
    return rows


def _status(path, data):
    if path == KEYS:
        running = _running() and KEYFILE.is_file()
        result = []
        for k in data.get("keys", []):
            clients = [r for r in data["servers"] if r.get("key-id") == k["key-id"]]
            count = sum(not r["disabled"] for r in clients)
            result.append({".id": k[".id"], "key-id": k["key-id"], "key-set": True,
                           "algorithm": k.get("algorithm") or _digest(k["key-value"]),
                           "key-bytes": len(k["key-value"]) // (2 if HEX.fullmatch(k["key-value"]) else 1),
                           "used-by": ",".join(r["address"] for r in clients), "enabled-sources": count,
                           "status": "configured" if not running else "upstream key" if count else
                                     "available to server" if data["server"]["enabled"] else "unused"})
        return result
    active = _running()
    if path == SERVERS:
        entries = [dict(row) for row in data["servers"]]
        if active:
            live = list(csv.reader(_query("-c", "sources")))
            original = list(csv.reader(_query("-N", "-c", "sources")))
            resolved = {a[2].lower(): b[2] for a, b in zip(original, live)
                        if len(a) >= 3 and len(b) >= 3 and a[:2] == b[:2]} if len(original) == len(live) else {}
            for row in entries:
                if not row["disabled"]:
                    row["resolved-address"] = resolved.get(row["address"].lower(), "")
        return entries
    if path == PEERS:
        return _peers() if active else []
    if path == SERVER:
        server = data["server"]
        return [{"vrf": "main", **SERVING, **server,
                 "status": "disabled" if not server["enabled"] else "running" if active else "stopped"}]
    stats = {}
    for line in (_query("tracking") if active else ()):
        key, sep, value = line.partition(":")
        if sep:
            stats[key.strip()] = value.strip()
    sync = stats.get("Leap status") in ("Normal", "Insert second", "Delete second")
    reference = stats.get("Reference ID", "")
    addr = re.search(r"\(([^)]+)\)", reference)
    stratum = stats.get("Stratum", "")
    source_stratum = str(int(stratum) - 1) if sync and stratum.isdigit() and int(stratum) > 1 else ""
    addresses = [r["address"] for r in data["servers"]]
    status = ("disabled" if not data["enabled"] else "waiting" if not _wanted(data) else "stopped" if not active else
              "synchronized" if sync else "waiting" if stats else "unknown")
    return [{"enabled": data["enabled"], "mode": "unicast", "ntp-servers": ",".join(addresses),
             "servers": addresses, "vrf": data.get("vrf", "main"), "status": status, "synchronized": sync, "reference": reference,
             "stratum": stratum, "freq-drift": stats.get("Frequency", ""),
             "synced-server": addr[1] if sync and addr else "", "synced-stratum": source_stratum,
             "system-offset": stats.get("System time", "")}]


def read(path):
    if path == CLOCK:
        with _locked() as data:
            return [{**clock(), **OFFSETS, **data.get("manual", {})}]
    if path == ZONES:
        current = _label(_zone_name())
        return [{"name": name, "active": name == current} for name in [MANUAL, *sorted(available_timezones())]
                if name not in ("localtime", "posixrules") and not name.startswith(("right/", "posix/"))]
    if path not in SCHEMAS:
        raise ValueError("Unsupported time menu")
    with _locked() as data:
        return _status(path, data)


def _edit(data, path, verb, values):
    servers = data["servers"]
    if path == KEYS:
        keys = data.setdefault("keys", [])
        ref = values.pop(".id", None)
        if verb == "add" and ref is None:
            row = {".id": "*" + secrets.token_hex(4).upper()}
            keys.append(row)
        else:
            row = next((k for k in keys if k[".id"] == ref), None)
            if not row or verb == "add":
                raise ValueError("Select one NTP key")
        if verb!="add":
            clients = [s for s in servers if s.get("key-id")==row["key-id"]]
            if data["server"].get("key-id") == row["key-id"]:
                clients.append(data["server"])
            if verb=="remove" and clients:
                raise ValueError("Detach all referencing NTP sources before removing this key")
            if verb=="set" and "key-id" in values:
                for source in clients:
                    source["key-id"] = values["key-id"]
        if verb == "remove" and not values:
            keys.remove(row)
            return {".id": ref, "removed": True}
        if verb not in ("add", "set") or not values or values.keys() - {"key-id", "key-value", "algorithm"}:
            raise ValueError("Invalid NTP key arguments")
        if "algorithm" in values:
            values["algorithm"] = str(values["algorithm"]).upper()
        elif "key-value" in values and not HEX.fullmatch(str(values["key-value"])):
            row.pop("algorithm", None)
        row.update(values)
        return {".id": row[".id"], "key-id": row.get("key-id"), "algorithm": row.get("algorithm") or _digest(row.get("key-value")), "key-set": True}
    if path == SERVERS:
        if verb == "add":
            row = _new(values.get("address"))
            servers.append(row)
        else:
            ref = values.pop(".id", "")
            row = next((r for r in servers if r[".id"] == ref), None)
            if row is None:
                raise ValueError("Select an existing NTP server")
        if verb in ("add", "set"):
            if not values or values.keys() - DEFAULTS.keys() - {"address", "comment", "key-id"}:
                raise ValueError("Expected writable NTP server fields")
            row.update(values)
            row["address"] = _address(row["address"])
        elif values:
            raise ValueError("Unexpected NTP server arguments")
        elif verb == "remove":
            servers.remove(row)
        else:
            row["disabled"] = verb == "disable"
        return row
    if path == CLIENT:
        if not values or values.keys() - {"enabled", "ntp-servers", "vrf"}:
            raise ValueError("Specify enabled, ntp-servers or vrf")
        if "vrf" in values:
            data["vrf"] = _device(values["vrf"])
        if "ntp-servers" in values:
            if not isinstance(values["ntp-servers"], str):
                raise ValueError("Expected a comma-separated list of NTP servers")
            old = {r["address"]: r for r in servers}
            items = values["ntp-servers"].split(",") if values["ntp-servers"] else []
            data["servers"] = [old.get(addr) or _new(addr) for addr in map(_address, map(str.strip, items))]
        if "enabled" in values:
            data["enabled"] = values["enabled"]
    elif path == SERVER:
        if not values or values.keys() - SERVING.keys() - {"enabled", "allow", "vrf"}:
            raise ValueError("Specify writable NTP server settings")
        if "vrf" in values:
            _device(values["vrf"])
        data["server"].update(values)
        if "broadcast-addresses" in values:
            data["server"]["broadcast-addresses"] = ",".join(_addresses(values["broadcast-addresses"]))
        data["server"]["allow"] = ",".join(_allow(data["server"]["allow"]))
        if values.get("enabled") and not data["server"]["allow"]:
            data["server"]["allow"] = ",".join(map(str, LAN))
    elif path == CLOCK:
        if not values or values.keys() - OFFSETS.keys() - {"time", "date", "time-zone-name"}:
            raise ValueError("Specify the time, the date or the time zone")
        if "time-zone-name" in values:
            if values["time-zone-name"] != MANUAL:
                _zone(values["time-zone-name"])
            data["zone"] = values["time-zone-name"]
        manual = {k: v for k, v in values.items() if k in OFFSETS}
        if manual:
            data["manual"] = {**data.get("manual", {}), **manual}


def _device(name):
    """A VRF that exists. main is the routing table without one."""
    links = subprocess.run(["ip", "-j", "link", "show", "type", "vrf"], capture_output=True, text=True, timeout=5)
    if _vrf(name) != "main" and name not in {link.get("ifname") for link in json.loads(links.stdout or "[]")}:
        raise ValueError("Choose an existing VRF")
    return name


def _save(data):
    atomic(STATE, json.dumps(data, sort_keys=True) + "\n")


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported time operation")
    with _locked() as before:
        if verb == "reset-drift":
            if attrs:
                raise ValueError("Unexpected NTP client arguments")
            active = _running()
            if active:
                _stop()
            try:
                _reset_drift()
            finally:
                if active:
                    _start(before)
            return _status(path, before)[0]
        updated = deepcopy(before)
        row = _edit(updated, path, verb, attrs.copy())
        validate_settings(updated)
        if path == CLOCK:
            asked = {k: v for k, v in attrs.items() if k in ("time", "date")}
            # A client sends the time it shows along with other changes. Seconds of age are not a new time.
            asked = asked if asked and abs(_instant(asked, _current_zone(_zone_name())) - time.time()) > 5 else {}
            if asked and _running():
                raise ValueError("Turn the NTP client off to set the time by hand")
            zoned = attrs.keys() - {"time", "date"}
            if zoned:
                _save(updated)
                try:
                    if updated["zone"]:
                        _install_zone(updated["zone"], updated.get("manual"))
                except (OSError, ValueError):
                    _save(before)
                    raise
            if asked:
                _set_clock(_instant(asked, _current_zone(_zone_name())))
            return clock()
        active = _running()
        restart = active != _wanted(updated) or (active and
                  (_conf(before) != _conf(updated) or before.get("keys") != updated.get("keys")))
        if restart:
            _stop()
        try:
            if restart:
                _start(updated)
            _save(updated)
        except (OSError, ValueError):
            if restart:
                _stop()
                if active:
                    _start(before)
            raise
        return row if row is not None else _status(path, updated)[0]


def replay():
    if STATE.exists():
        with _locked() as data:
            if data["zone"]:
                _install_zone(data["zone"], data.get("manual"))
            if _wanted(data) and not _running():
                _start(data)


if __name__ == "__main__":
    if sys.argv[1:] != ["replay"]:
        raise SystemExit("usage: openros_time.py replay")
    try:
        replay()
    except (ValueError, OSError):
        raise SystemExit("Unable to restore OpenROS time settings") from None
