# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Opt-in Chrony client/server settings and installed time zones for OpenROS."""
import csv
from contextlib import contextmanager, suppress
from copy import deepcopy
from datetime import datetime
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
    CLOCK: ("set", "!time !date time-zone-name !gmt-offset !dst-active"),
    ZONES: ("", "!name !active"),
    CLIENT: ("set", "?enabled !mode ntp-servers !status !synchronized !reference !stratum !freq-drift "
             "!synced-server !synced-stratum !system-offset"),
    SERVERS: ("add set enable disable remove", "*address !resolved-address #min-poll #max-poll #key-id ?iburst ?disabled comment"),
    KEYS: ("add set remove", "*#key-id *key-value algorithm !key-set !key-bytes !used-by !enabled-sources !status"),
    PEERS: ("", "!type !address !state !stratum !hpoll !reach !last-rx !offset !dispersion !jitter"),
    SERVER: ("set", "?enabled allow !status"),
}
SINGLE = {CLOCK, CLIENT, SERVER}
HINTS = {
    KEYS: "Chrony SHA256, SHA384 or SHA512 keys. Supply 32 to 64 bytes in hexadecimal. Referenced key IDs cannot be removed. "
          "A zero key-id on an upstream disables authentication for that upstream.",
    CLOCK: "Select an installed time-zone name. The system clock is synchronized through the NTP client.",
    CLIENT: "Unicast Chrony client. Add servers first or supply a complete comma-separated list here. "
            "Enabling the client lets Chrony adjust the system clock. Disabling also stops the NTP server.",
    SERVERS: "Use one IP address or DNS name per entry. Poll intervals are exponents of two seconds, from 4 to 17.",
    PEERS: "Current Chrony sources and sample statistics. Offset, dispersion and jitter are in seconds.",
    SERVER: "Unicast UDP 123 is off by default. Enable the NTP client and supply an explicit comma-separated "
            "list of private IPv4 or IPv6 ULA network prefixes to allow.",
}
STATE = Path("/etc/openros/time.json")
RUN = Path("/run/openros-time")
CONFIG = RUN / "chrony.conf"
KEYFILE = RUN / "keys"
CONTROL = RUN / "daemon"
PID = CONTROL / "chronyd.pid"
SOCKET = CONTROL / "chronyd.sock"
ZONEINFO = Path("/usr/share/zoneinfo")
LOCALTIME = Path("/etc/localtime")
TZNAME = Path("/etc/timezone")
LAN = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
DEFAULTS = {"min-poll": 6, "max-poll": 10, "iburst": True, "disabled": False}


def _zone(name):
    if (not isinstance(name, str) or len(name) > 128 or not re.fullmatch(r"[A-Za-z0-9_+/-]+", name)
            or name.startswith(("/", "right/", "posix/")) or name in ("localtime", "posixrules")
            or not (ZONEINFO / name).is_file() or not (ZONEINFO / name).resolve().is_relative_to(ZONEINFO)
            or name not in available_timezones()):
        raise ValueError("Choose an installed time-zone name")
    return ZoneInfo(name)


def _zone_name():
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


def clock():
    name = _zone_name()
    if name:
        now = datetime.now(ZoneInfo(name))
    else:
        now = datetime.now().astimezone()
    offset = now.strftime("%z")
    return {"time": now.strftime("%H:%M:%S"), "date": now.date().isoformat(),
            "time-zone-name": name or now.tzname(), "gmt-offset": offset[:3] + ":" + offset[3:],
            "dst-active": bool(now.dst()) if name else time.localtime().tm_isdst > 0}


def _install_zone(name):
    _zone(name)
    if _zone_name() == name:
        return
    # Keep both files on their native filesystem for atomic replacement.
    pending = LOCALTIME.with_name(".openros-zone-" + secrets.token_hex(8))
    previous = TZNAME.read_text() if TZNAME.exists() else None
    pending.symlink_to(ZONEINFO / name)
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


def validate_settings(data):
    if (not isinstance(data, dict) or set(data) - {"keys"} != {"schema", "zone", "enabled", "servers", "server"}
            or type(data["schema"]) is not int or data["schema"] != 1 or type(data["enabled"]) is not bool
            or not isinstance(data["servers"], list) or len(data["servers"]) > 32
            or not isinstance(data["server"], dict) or set(data["server"]) != {"enabled", "allow"}
            or type(data["server"]["enabled"]) is not bool):
        raise ValueError("Invalid OpenROS time settings")
    if data["zone"] != "":
        _zone(data["zone"])
    ids, addresses, keys = set(), set(), set()
    if not isinstance(data.get("keys", []), list) or len(data.get("keys", [])) > 64:
        raise ValueError("Use up to 64 symmetric NTP keys")
    for key in data.get("keys", []):
        if (not isinstance(key, dict) or set(key) - {"algorithm"} != {".id", "key-id", "key-value"}
                or key.get("algorithm", "SHA256") not in ("SHA256", "SHA384", "SHA512")
                or not isinstance(key[".id"], str) or not re.fullmatch(r"\*[0-9A-F]{8}", key[".id"])
                or key[".id"] in ids or type(key["key-id"]) is not int
                or not 1 <= key["key-id"] <= 0xffffffff or key["key-id"] in keys
                or not isinstance(key["key-value"], str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}){32,64}", key["key-value"])):
            raise ValueError("Use a unique positive NTP key ID and 32–64 bytes of hex key data")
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
        if not 4 <= row["min-poll"] <= row["max-poll"] <= 17:
            raise ValueError("NTP poll exponents must satisfy 4 ≤ min-poll ≤ max-poll ≤ 17")
        comment = row.get("comment", "")
        if not isinstance(comment, str) or len(comment) > 256 or not comment.isprintable():
            raise ValueError("Invalid NTP server comment")
    if data["enabled"] and not any(not row["disabled"] for row in data["servers"]):
        raise ValueError("An enabled NTP client requires an active upstream server")
    networks = _allow(data["server"]["allow"])
    if data["server"]["enabled"] and (not data["enabled"] or not networks):
        raise ValueError("Enable the NTP client and specify allowed LAN networks first")


def _new(address):
    addr = _address(address)
    return {".id": "*" + secrets.token_hex(4).upper(), **DEFAULTS, "address": addr}


def _initial():
    data = {"schema": 1, "zone": "", "enabled": False, "servers": [], "server": {"enabled": False, "allow": ""}}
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
    with (RUN / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        data = json.loads(STATE.read_text()) if STATE.exists() else _initial()
        validate_settings(data)
        yield data


def _conf(data):
    server = data["server"]
    # Never include distribution, DHCP or user-supplied directive files.
    lines = [f"pidfile {PID}", "cmdport 0", f"bindcmdaddress {SOCKET}", "rtcsync",
             "port 123" if server["enabled"] else "port 0"]
    if data.get("keys"):
        lines.append(f"keyfile {KEYFILE}")
    for row in data["servers"]:
        if not row["disabled"]:
            lines.append(f"server {_address(row['address'])} minpoll {row['min-poll']} maxpoll {row['max-poll']}"
                         + (" iburst" if row["iburst"] else "")
                         + (f" key {row['key-id']}" if row.get("key-id") else ""))
    if server["enabled"]:
        lines.extend("allow " + cidr for cidr in _allow(server["allow"]))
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


def _start(data):
    KEYFILE.unlink(missing_ok=True)
    if not data["enabled"]:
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
        atomic(KEYFILE, "".join(f"{k['key-id']} {k.get('algorithm', 'SHA256')} HEX:{k['key-value']}\n" for k in data["keys"]))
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
    rows = []
    for fields in csv.reader(_query("-c", "sources")):
        if len(fields) < 10:
            continue
        kind, state, address, stratum, poll, reach, rx, offset, _, dispersion = fields[:10]
        rows.append({".id": "*" + hashlib.sha256(address.encode()).hexdigest()[:8].upper(),
                     "type": {"^": "server", "=": "peer", "#": "local"}.get(kind, kind),
                     "address": address, "state": states.get(state, state), "stratum": stratum,
                     "hpoll": poll, "reach": reach, "last-rx": rx, "offset": offset,
                     "dispersion": dispersion, "jitter": jitter.get(address, "")})
    return rows


def _status(path, data):
    if path == KEYS:
        running = _running() and KEYFILE.is_file()
        result = []
        for k in data.get("keys", []):
            clients = [r for r in data["servers"] if r.get("key-id") == k["key-id"]]
            count = sum(not r["disabled"] for r in clients)
            result.append({".id": k[".id"], "key-id": k["key-id"], "key-set": True,
                           "algorithm": k.get("algorithm", "SHA256"), "key-bytes": len(k["key-value"]) // 2,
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
        return [{**server, "status": "disabled" if not server["enabled"] else "running" if active else "stopped"}]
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
    status = ("disabled" if not data["enabled"] else "stopped" if not active else
              "synchronized" if sync else "waiting" if stats else "unknown")
    return [{"enabled": data["enabled"], "mode": "unicast", "ntp-servers": ",".join(addresses),
             "servers": addresses, "status": status, "synchronized": sync, "reference": reference,
             "stratum": stratum, "freq-drift": stats.get("Frequency", ""),
             "synced-server": addr[1] if sync and addr else "", "synced-stratum": source_stratum,
             "system-offset": stats.get("System time", "")}]


def read(path):
    if path == CLOCK:
        return [clock()]
    if path == ZONES:
        current = _zone_name()
        return [{"name": name, "active": name == current} for name in sorted(available_timezones())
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
        row.update(values)
        return {".id": row[".id"], "key-id": row.get("key-id"), "algorithm": row.get("algorithm", "SHA256"), "key-set": True}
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
        if not values or values.keys() - {"enabled", "ntp-servers"}:
            raise ValueError("Specify enabled or ntp-servers")
        if "ntp-servers" in values:
            if not isinstance(values["ntp-servers"], str):
                raise ValueError("Expected a comma-separated list of NTP servers")
            old = {r["address"]: r for r in servers}
            items = values["ntp-servers"].split(",") if values["ntp-servers"] else []
            data["servers"] = [old.get(addr) or _new(addr) for addr in map(_address, map(str.strip, items))]
        if "enabled" in values:
            data["enabled"] = values["enabled"]
            if not data["enabled"]:
                data["server"]["enabled"] = False
    elif path == SERVER:
        if not values or values.keys() - {"enabled", "allow"}:
            raise ValueError("Specify enabled or allow")
        data["server"].update(values)
        data["server"]["allow"] = ",".join(_allow(data["server"]["allow"]))
    elif path == CLOCK:
        if values.keys() != {"time-zone-name"}:
            raise ValueError("Only the time zone can be set manually")
        _zone(values["time-zone-name"])
        data["zone"] = values["time-zone-name"]


def _save(data):
    atomic(STATE, json.dumps(data, sort_keys=True) + "\n")


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported time operation")
    with _locked() as before:
        updated = deepcopy(before)
        row = _edit(updated, path, verb, attrs.copy())
        validate_settings(updated)
        if path == CLOCK:
            _save(updated)
            try:
                _install_zone(updated["zone"])
            except (OSError, ValueError):
                _save(before)
                raise
            return clock()
        active = _running()
        restart = active != updated["enabled"] or (active and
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
                _install_zone(data["zone"])
            if data["enabled"] and not _running():
                _start(data)


if __name__ == "__main__":
    if sys.argv[1:] != ["replay"]:
        raise SystemExit("usage: openros_time.py replay")
    try:
        replay()
    except (ValueError, OSError):
        raise SystemExit("Unable to restore OpenROS time settings") from None
