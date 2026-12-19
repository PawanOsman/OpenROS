# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Read-only Net-SNMP on one local UDP endpoint. No arbitrary directives."""
from __future__ import annotations

from contextlib import contextmanager, suppress
from copy import deepcopy
import fcntl
import ipaddress as ip
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import select
import shutil
import signal
import subprocess
import sys
import time

import openros_network as net
import openros_storage as storage

SNMP, USER = "snmp", "snmp/community"
SCHEMAS = {
    SNMP: ("set", "?enabled src-address contact-info location !port !running !engine-id !engine-boots !status"),
    USER: ("add set remove enable disable",
           "*name *addresses security authentication-protocol encryption-protocol authentication-password encryption-password "
           "?disabled comment !read-access !write-access !name-set !authentication-password-set !encryption-password-set"),
}
SINGLE = {SNMP}
SECRET_FIELDS = {USER: {"name", "authentication-password", "encryption-password"}}
HINTS = {
    SNMP: "Disabled by default. Select a local IPv4 address, then enable UDP/161 for scoped read-only system and interface data.",
    USER: "Use security=none for v2c, private for v3 SHA-256/AES. Specify IPv4 sources (/24 to /32). Active v3 users share the same source list and require persistent storage. No v1, write access or mixed modes.",
}
STATE = Path("/etc/openros/snmp.json")
RUN = Path("/run/openros-snmp")
OWNER = RUN / "owner"
CONF = RUN / "agent.conf"
NATIVE = RUN / "state"
ACL = RUN / "acl"
ENGINE = storage.RW / ".openros-snmp-engine"
PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
DEFAULT = {"enabled": False, "src-address": "", "contact-info": "", "location": ""}
AUTH = {"authentication-protocol": "SHA-256", "encryption-protocol": "AES"}
PASSWORDS = ("authentication-password", "encryption-password")


@contextmanager
def _locked():
    fd = os.open("/run/openros-snmp.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _host(value):
    try:
        addr = ip.IPv4Address(str(value))
    except ValueError:
        raise ValueError("Expected an IPv4 address") from None
    if addr.is_multicast or addr.is_reserved or addr.is_link_local or int(addr) < 1 << 24:
        raise ValueError("Use a specific unicast IPv4 endpoint")
    return str(addr)


def _sources(value):
    if not isinstance(value, str) or len(value) > 192:
        raise ValueError("Invalid SNMP sources")
    networks = []
    for item in value.split(","):
        try:
            network = ip.IPv4Network(item.strip())
        except ValueError:
            raise ValueError("Use explicit IPv4 source hosts or network prefixes") from None
        _host(network.network_address)
        if network.prefixlen < 24 or len(networks) >= 8 or any(n.overlaps(network) for n in networks):
            raise ValueError("Use up to eight non-overlapping IPv4 sources from /24 to /32")
        networks.append(network)
    return ",".join(str(n) for n in sorted(networks))


def _clean(path, attrs):
    fields = {s.lstrip("*?") for s in SCHEMAS[path][1].split() if not s.startswith("!")}
    if attrs.keys() - fields:
        raise ValueError("Unknown or read-only SNMP field")
    clean = {}
    for key, value in attrs.items():
        if key in ("enabled", "disabled"):
            value = net.yes(str(value).lower())
        elif key == "src-address":
            value = _host(value) if value else ""
        elif key == "addresses":
            value = _sources(value)
        elif key == "security":
            if value not in ("none", "private"):
                raise ValueError("Use none for SNMPv2c or private for SNMPv3 authPriv")
        elif key in AUTH:
            if str(value).upper() != AUTH[key]:
                raise ValueError("Only SHA-256 authentication with AES encryption is supported")
            value = AUTH[key]
        elif key == "name":
            if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value):
                raise ValueError("Expected a literal community or username token")
        elif key in PASSWORDS:
            if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_+.,!/@=-]{16,64}", value):
                raise ValueError("SNMPv3 passphrases require 16–64 literal characters")
        elif key in ("contact-info", "location"):
            if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9 @.,_()+/-]{0,96}", value):
                raise ValueError("Use simple contact or location text")
            value = value.strip()
        elif not isinstance(value, str) or not value.isprintable() or len(value) > 255:
            raise ValueError("Invalid comment")
        clean[key] = value
    return clean


def _active(data):
    return [r for r in data["communities"] if not r["disabled"]]


def validate_settings(data):
    if (not isinstance(data, dict) or set(data) != {"schema", "settings", "communities"}
            or type(data["schema"]) is not int or data["schema"] != 1
            or not isinstance(data["settings"], dict) or data["settings"].keys() != DEFAULT.keys()
            or not isinstance(data["communities"], list) or len(data["communities"]) > 32):
        raise ValueError("Invalid SNMP settings")
    settings = data["settings"]
    if type(settings["enabled"]) is not bool or _clean(SNMP, settings) != settings:
        raise ValueError("Invalid SNMP endpoint settings")
    names, ids = set(), set()
    for row in data["communities"]:
        if (not isinstance(row, dict) or not {"name", "security", "addresses", "disabled"} <= row.keys()
                or type(row["disabled"]) is not bool or not isinstance(row.get(".id"), str)
                or not re.fullmatch(r"\*[0-9A-F]{8}", row[".id"]) or row[".id"] in ids):
            raise ValueError("Invalid SNMP credential")
        attrs = {k: v for k, v in row.items() if k != ".id"}
        if _clean(USER, attrs) != attrs or row["name"] in names:
            raise ValueError("Invalid or duplicate SNMP identity")
        ids.add(row[".id"])
        names.add(row["name"])
        if row["security"] == "none":
            if len(row["name"]) < 16 or any(k in row for k in (*PASSWORDS, *AUTH)):
                raise ValueError("Use a v2c community with at least 16 characters and no v3 fields")
        elif (len(row["name"]) > 32 or not all(row.get(k) for k in PASSWORDS)
              or row[PASSWORDS[0]] == row[PASSWORDS[1]] or any(row.get(k) != v for k, v in AUTH.items())):
            raise ValueError("v3 requires a username up to 32 characters and distinct authentication and encryption passwords")
    active = _active(data)
    if settings["enabled"] and (not settings["src-address"] or not active):
        raise ValueError("An explicit local address and at least one enabled identity are required")
    if len({r["security"] for r in active}) > 1:
        raise ValueError("Enable only one SNMP security family at a time")
    if len({r["addresses"] for r in active if r["security"] == "private"}) > 1:
        raise ValueError("Active SNMPv3 identities must share the same allowed source networks")
    if settings["enabled"]:
        local = ip.IPv4Address(settings["src-address"]).is_loopback
        for row in active:
            if any(ip.IPv4Network(n).is_loopback != local for n in row["addresses"].split(",")):
                raise ValueError("Loopback SNMP sources require a loopback endpoint and conversely")


def _load():
    if not STATE.exists():
        return {"schema": 1, "settings": dict(DEFAULT), "communities": []}
    data = json.loads(storage._read(STATE))
    validate_settings(data)
    return data


def _public(row):
    result = {k: v for k, v in row.items() if k not in SECRET_FIELDS[USER]}
    result.update({k + "-set": bool(row.get(k)) for k in SECRET_FIELDS[USER]})
    return {**result, "read-access": True, "write-access": False}


def _edit(data, path, verb, attrs):
    values = dict(attrs)
    ident = values.pop(".id", None)
    if path == SNMP:
        if ident not in (None, "*1") or not values:
            raise ValueError("Expected SNMP settings")
        data["settings"].update(_clean(path, values))
        return data["settings"]
    rows = data["communities"]
    if verb == "add":
        if ident is not None:
            raise ValueError("An identity ID is assigned automatically")
        row = {".id": "*" + secrets.token_hex(4).upper(), "disabled": False, "security": "none"}
        rows.append(row)
    else:
        row = next((r for r in rows if r[".id"] == ident), None)
        if not row:
            raise ValueError("Select an SNMP identity by ID")
    if verb in ("add", "set"):
        if not values:
            raise ValueError("No SNMP changes")
        values = {k: v for k, v in values.items() if not (k in AUTH and v == "")}
        clean = _clean(path, values)
        if verb == "set" and clean.get("security", row["security"]) != row["security"]:
            raise ValueError("Create a new identity to change security families")
        row.update(clean)
        if row["security"] == "private":
            row.update(AUTH)
    elif values:
        raise ValueError("Expected only a credential selector")
    elif verb == "remove":
        rows.remove(row)
    else:
        row["disabled"] = verb == "disable"
    return row


def _agent_config(data, engine):
    settings = data["settings"]
    lines = ["agentAddress udp:" + settings["src-address"] + ":161",
             "view orRead included .1.3.6.1.2.1.1",       # system
             "view orRead included .1.3.6.1.2.1.2",       # interfaces
             "view orRead included .1.3.6.1.2.1.31.1.1"]  # IF-MIB ifXTable
    for key, directive in (("contact-info", "sysContact"), ("location", "sysLocation")):
        if settings[key]:
            lines.append(directive + " " + settings[key])
    if engine:
        lines.append("engineID " + engine["suffix"])
        if engine["id"]:
            lines.extend(("oldEngineID " + engine["id"], f"engineBoots {engine['boots']}"))
    for row in _active(data):
        identity = "or" + row[".id"][1:]
        if engine:
            lines.extend((f'createUser {row["name"]} SHA-256 "{row[PASSWORDS[0]]}" AES "{row[PASSWORDS[1]]}"',
                          f'group {identity} usm {row["name"]}',
                          f'access {identity} "" usm priv exact orRead none none'))
        else:
            # com2sec alone also matches v1. VACM admits only the v2c model.
            for source in row["addresses"].split(","):
                lines.append(f"com2sec {identity} {source} {row['name']}")
            lines.extend((f"group {identity} v2c {identity}",
                          f'access {identity} "" v2c noauth exact orRead none none'))
    return ("\n".join(lines) + "\n").encode()


def _engine():
    if not ENGINE.exists():
        return {"suffix": secrets.token_hex(12), "id": "", "boots": 0}
    value = json.loads(storage._read(ENGINE, 512))
    if (not isinstance(value, dict) or set(value) != {"suffix", "id", "boots"}
            or not isinstance(value["suffix"], str) or not re.fullmatch("[0-9a-f]{24}", value["suffix"])
            or not isinstance(value["id"], str) or not re.fullmatch("0x[0-9a-f]{10,64}", value["id"])
            or type(value["boots"]) is not int or not 1 <= value["boots"] < 2147483647):
        raise ValueError("Invalid device-local SNMP engine state")
    return value


def _reserve_engine():
    if not storage.status()["persistent"]:
        raise ValueError("SNMPv3 requires persistent device storage")
    old = _engine()
    if old["boots"] >= 2147483646:
        raise ValueError("SNMP engine counter exhausted")
    # This root-only file stays outside restored configuration generations.
    # Reserve before opening a socket. A failed start may skip a counter but
    # must never reuse one. A fresh suffix is published only after validation.
    if old["id"]:
        storage._write(ENGINE, json.dumps(dict(old, boots=old["boots"] + 1)).encode())
    return old


def _native_engine(previous):
    # snmpd stores its own authoritative values after initialization. Do not
    # admit any v3 traffic if the build ignored or reset the engine counter.
    try:
        raw = storage._read(NATIVE / "snmpd.conf", 1 << 20)
    except FileNotFoundError:
        return None
    engine_id = re.search(rb"(?m)^oldEngineID\s+(0x[0-9a-fA-F]{10,64})\s*$", raw)
    boots = re.search(rb"(?m)^engineBoots\s+([0-9]{1,10})\s*$", raw)
    if not engine_id or not boots:
        return None
    current = engine_id[1].decode().lower()
    count = int(boots[1])
    if (not current.endswith(previous["suffix"].encode().hex())
            or previous["id"] not in ("", current) or not previous["boots"] < count < 2147483647):
        raise ValueError("SNMP engine identity or boot counter did not advance safely")
    return {"id": current, "boots": count, "suffix": previous["suffix"]}


def _binary(name):
    path = shutil.which(name, path=PATH)
    if path is None:
        raise ValueError(f"Local {name} provider unavailable")
    return Path(path).resolve()


def _gate(endpoint=None, networks=()):
    """A dedicated input filter for v3 only. No rule accepts past other policy."""
    if ACL.exists():
        table = storage._read(ACL, 64).decode()
        if not re.fullmatch("openros_snmp_[0-9a-f]{16}", table):
            raise ValueError("Invalid SNMP filter identity")
    elif endpoint:
        table = "openros_snmp_" + secrets.token_hex(8)
        storage._write(ACL, table.encode())
    else:
        return
    commands = [f"add table inet {table}", f"delete table inet {table}"]
    if endpoint:
        target = f"ip daddr {_host(endpoint)} udp dport 161"
        commands.extend((f"table inet {table} {{", " chain restrict_input {",
                         "  type filter hook input priority -125; policy accept;"))
        for source in networks:
            commands.append(f"  {target} ip saddr {ip.IPv4Network(source)} return")
        commands.extend((f"  {target} drop", " }", "}"))
    result = subprocess.run([_binary("nft"), "-f", "-"], input=("\n".join(commands) + "\n").encode(),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    if result.returncode:
        raise ValueError("Could not apply SNMP source restrictions")
    if not endpoint:
        ACL.unlink(missing_ok=True)


def _identity(proc):
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    return fields[19] if fields[0] not in ("Z", "X") else None


def _owner():
    try:
        owner = json.loads(storage._read(OWNER, 256))
        pid = owner["pid"]
        if type(pid) is not int or pid <= 1:
            raise ValueError("Invalid SNMP process identity")
        handle = os.pidfd_open(pid)
    except (FileNotFoundError, ProcessLookupError):
        return None
    try:
        proc = Path("/proc") / str(pid)
        if (owner["start"] and _identity(proc) == owner["start"] and os.getsid(pid) == pid
                and (proc / "exe").resolve(strict=True) == _binary("snmpd")):
            return handle
    except (FileNotFoundError, ProcessLookupError):
        pass
    except Exception:
        os.close(handle)
        raise
    os.close(handle)
    return None


def _running():
    handle = _owner()
    if handle is None:
        return False
    os.close(handle)
    return True


def _bound(proc, account, endpoint):
    # Read local socket ownership only, without sending any SNMP probes.
    status = (proc / "status").read_text()
    for field, expected in (("Uid", account.pw_uid), ("Gid", account.pw_gid)):
        match = re.search(rf"(?m)^{field}:\s+(\d+)\s+(\d+)", status)
        if not match or int(match[2]) != expected:
            return False
    sockets = set()
    for fd in (proc / "fd").glob("*"):
        with suppress(OSError):
            sockets.add(os.readlink(fd))
    target = ip.IPv4Address(endpoint).packed[::-1].hex().upper() + ":00A1"
    actual = []
    for file in (Path("/proc/net/udp"), Path("/proc/net/udp6")):
        if file.exists():
            for line in file.read_text().splitlines()[1:]:
                fields = line.split()
                if len(fields) > 9 and f"socket:[{fields[9]}]" in sockets and fields[1].endswith(":00A1"):
                    actual.append(fields[1])
    return actual == [target]


def _stop():
    handle = _owner()
    if handle is not None:
        try:
            with suppress(ProcessLookupError):
                signal.pidfd_send_signal(handle, signal.SIGTERM)
            if not select.select([handle], [], [], 6)[0]:
                raise ValueError("Timed out stopping managed SNMP")
        finally:
            os.close(handle)
    elif ACL.exists():
        # Do not release a v3 source gate if an orphaned daemon could still
        # serve an already-bound socket using the previous configuration.
        for proc in Path("/proc").glob("[0-9]*/comm"):
            with suppress(OSError):
                if proc.read_text().strip() == "snmpd" and (proc.parent / "exe").exists():
                    raise ValueError("Cannot release SNMP filter while an unowned agent is present")
    OWNER.unlink(missing_ok=True)
    CONF.unlink(missing_ok=True)
    _gate()


def _local(endpoint):
    addresses = json.loads(net.command("ip", "-j", "-4", "address", "show"))
    return any(v.get("local") == endpoint for row in addresses if "UP" in row.get("flags", [])
               for v in row.get("addr_info", []))


def _start(data):
    if not data["settings"]["enabled"]:
        return
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise ValueError("Safe process control unavailable")
    endpoint = data["settings"]["src-address"]
    if not _local(endpoint):
        raise ValueError("Choose an IPv4 address assigned to an active local interface")
    target = ip.IPv4Address(endpoint).packed[::-1].hex().upper() + ":00A1"
    for line in Path("/proc/net/udp").read_text().splitlines()[1:]:
        fields = line.split()
        if len(fields) > 1 and fields[1] in ("00000000:00A1", target):
            raise ValueError("Another service already owns this UDP endpoint")
    binary = _binary("snmpd")
    for entry in Path("/proc").glob("[0-9]*/exe"):
        with suppress(OSError):
            if entry.resolve(strict=True) == binary:
                raise ValueError("An independent Net-SNMP service is already running")
    try:
        account = pwd.getpwnam("Debian-snmp")
    except KeyError:
        raise ValueError("Net-SNMP service account unavailable") from None
    if not account.pw_uid or not account.pw_gid:
        raise ValueError("A non-root SNMP service account is required")
    RUN.mkdir(mode=0o700, exist_ok=True)
    if RUN.is_symlink() or RUN.stat().st_uid != 0 or RUN.stat().st_mode & 0o027:
        raise ValueError("Expected a private SNMP runtime directory")
    os.chown(RUN, 0, account.pw_gid)
    os.chmod(RUN, 0o710)
    if NATIVE.is_symlink():
        raise ValueError("Invalid SNMP runtime state directory")
    if NATIVE.exists():
        # All files below this fixed path are disposable daemon output.
        # Do not reuse any file names controlled by an earlier service UID.
        if not shutil.rmtree.avoids_symlink_attacks:
            raise ValueError("Safe private SNMP directory replacement unavailable")
        shutil.rmtree(NATIVE)
    NATIVE.mkdir(mode=0o700)
    os.chown(NATIVE, account.pw_uid, account.pw_gid)
    os.chmod(NATIVE, 0o700)
    first = _active(data)[0]
    engine = _reserve_engine() if first["security"] == "private" else None
    env = {"PATH": PATH, "LC_ALL": "C", "SNMP_PERSISTENT_DIR": str(NATIVE),
           "SNMP_PERSISTENT_FILE": str(NATIVE / "snmpd.conf"), "HOME": str(NATIVE)}
    proc = None
    try:
        if engine:
            _gate(endpoint)  # Closed until engine identity and counter are confirmed.
        else:
            _gate()
        storage._write(CONF, _agent_config(data, engine))
        os.chown(CONF, 0, account.pw_gid)
        os.chmod(CONF, 0o640)
        # -C excludes all distro and legacy files, including old communities.
        proc = subprocess.Popen([binary, "-f", "-Lo", "-C", "-c", CONF, "-u", account.pw_name,
                                 "-g", str(account.pw_gid), "-p", NATIVE / "agent.pid"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, env=env, start_new_session=True)
        directory = Path("/proc") / str(proc.pid)
        owner = {"pid": proc.pid, "start": _identity(directory)}
        storage._write(OWNER, json.dumps(owner).encode())
        deadline = time.monotonic() + 6
        while proc.poll() is None and time.monotonic() < deadline:
            if _bound(directory, account, endpoint):
                current = _native_engine(engine) if engine else None
                if not engine or current:
                    break
            time.sleep(.08)
        else:
            raise ValueError("SNMP endpoint, service account or engine could not be confirmed")
        if not _running():
            raise ValueError("SNMP service ownership could not be established")
        if engine:
            storage._write(ENGINE, json.dumps(current).encode())
            _gate(endpoint, first["addresses"].split(","))
    except Exception:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        OWNER.unlink(missing_ok=True)
        _gate()
        raise
    finally:
        CONF.unlink(missing_ok=True)


def _settings(data):
    row = data["settings"]
    running = _running()
    active = _active(data)
    engine = _engine() if running and active and active[0]["security"] == "private" else {}
    return {".id": "*1", **row, "port": 161, "running": running,
            "status": "running" if running else "unavailable" if row["enabled"] else "disabled",
            "engine-id": engine.get("id", ""), "engine-boots": engine.get("boots", "")}


def read(path):
    with _locked():
        data = _load()
        if path == SNMP:
            return [_settings(data)]
        if path == USER:
            return [_public(row) for row in data["communities"]]
        raise ValueError("Unknown SNMP menu")


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported SNMP action")
    with _locked():
        before = _load()
        data = deepcopy(before)
        row = _edit(data, path, verb, attrs)
        validate_settings(data)
        live = _running()
        restart = live != data["settings"]["enabled"] or (live and before != data)
        if restart and live:
            _stop()
        try:
            if restart:
                _start(data)
            storage._write(STATE, (json.dumps(data, sort_keys=True) + "\n").encode())
        except (ValueError, OSError, subprocess.SubprocessError):
            if restart:
                _stop()
                if live:
                    _start(before)
            raise ValueError("SNMP changes were not saved. Check the local endpoint, storage and provider") from None
        if path == SNMP:
            return _settings(data)
        return {".id": row[".id"], "removed": True} if verb == "remove" else _public(row)


def boot():
    if STATE.exists():
        with _locked():
            if not _running():
                _start(_load())


if __name__ == "__main__":
    if sys.argv[1:] != ["replay"]:
        raise SystemExit("Expected replay")
    boot()
