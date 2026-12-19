# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Opt-in, mutually authenticated RadSec for selected read-only HTTPS requests."""
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import threading
import time

import openros_provider as provider
import openros_storage as storage

BASE = "user/aaa"
SCHEMAS = {
    BASE: ("set", "?use-radius ?accounting #interim-update #idle-timeout default-group exclude-groups allowed-users "
           "address #port tls-name ca-certificate client-certificate !service !transport")
}
HINTS = {BASE: "Allowlisted HTTPS monitoring via mutually authenticated RadSec. Requires Filter-Id=openros-read. "
               "Group read allows health, identity, clock and resource. Group health allows only health and resource. "
               "An interim update of 60–3600 seconds aggregates accounting by user and source until idle. Zero "
               "uses separate Start and Stop per GET. Every request requires fresh authentication."}
DEFAULT = {"use-radius": False, "accounting": False, "default-group": "read", "allowed-users": "",
           "address": "", "port": 2083, "tls-name": "", "ca-certificate": "", "client-certificate": "", "exclude-groups": "",
           "interim-update": 0, "idle-timeout": 300}
KEY = "management-aaa"
CERTS = Path("/etc/openros/certs")
READS = {"/rest/system/" + p for p in ("identity", "resource", "clock", "health")}
ROLES = {"read": READS, "health": {"/rest/system/health", "/rest/system/resource"}}
SLOTS = threading.BoundedSemaphore(2)
# RadSec uses a fixed RADIUS secret inside its mutually authenticated TLS tunnel.
SECRET = b"radsec"


def validate(data):
    cfg = data.get(KEY, DEFAULT)
    if isinstance(cfg, dict):
        for key in ("exclude-groups", "interim-update", "idle-timeout"):
            cfg.setdefault(key, DEFAULT[key])
    if (not isinstance(cfg, dict) or cfg.keys() != DEFAULT.keys()
            or any(type(cfg[k]) is not type(v) for k, v in DEFAULT.items())
            or not 1024 <= cfg["port"] <= 65535 or cfg["default-group"] not in ROLES):
        raise ValueError("Expected a read-only RadSec profile with a nonprivileged port")
    interval = cfg["interim-update"]
    if (not 60 <= cfg["idle-timeout"] <= 86400 or interval and
            (not 60 <= interval <= 3600 or interval >= cfg["idle-timeout"])):
        raise ValueError("Use interim-update 0 or 60–3600 seconds below an idle timeout of 60–86400 seconds")
    if cfg["address"]:
        address = ipaddress.ip_address(cfg["address"])
        if ("%" in cfg["address"] or address.is_unspecified or address.is_loopback or address.is_multicast
                or address.is_reserved or address.is_link_local or getattr(address, "ipv4_mapped", None)):
            raise ValueError("Use one unicast RadSec IPv4 or IPv6 address")
    excluded = cfg["exclude-groups"].split(",") if cfg["exclude-groups"] else []
    if len(excluded) > 16 or len(set(excluded)) != len(excluded) or any(
            not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", group) for group in excluded):
        raise ValueError("Use up to sixteen distinct group names separated by commas")
    host = cfg["tls-name"]
    if host and (len(host) > 253 or any(not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", p)
                                        for p in host.split("."))):
        raise ValueError("Use the exact DNS name in the server certificate")
    for field in ("ca-certificate", "client-certificate"):
        if cfg[field]:
            provider.label(cfg[field])
    if cfg["client-certificate"] and not cfg["client-certificate"].startswith("radsec-"):
        raise ValueError("Choose a dedicated client identity beginning with radsec-")
    users = cfg["allowed-users"].split(",") if cfg["allowed-users"] else []
    if (len(users) > 16 or len(set(users)) != len(users) or len(cfg["allowed-users"]) > 1024
            or any(not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,62}", u) or u.lower() in ("admin", "root") for u in users)):
        raise ValueError("Specify distinct non-administrator usernames separated by commas")
    if cfg["use-radius"] and not (users and cfg["address"] and cfg["ca-certificate"] and cfg["client-certificate"]):
        raise ValueError("Set allowed users, server address, issuing CA and dedicated client identity first")


def _view(cfg):
    return {".id": "*1", **cfg, "service": "HTTPS monitoring", "transport": "RadSec"}


def read():
    import openros_access as access
    with access._locked():
        return [_view(access._load().get(KEY, DEFAULT))]


def _context(cfg):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.hostname_checks_common_name = False
    ca = storage._read(CERTS / (cfg["ca-certificate"] + ".crt"), 131072)
    ctx.load_verify_locations(cadata=ca.decode("ascii"))
    identity = CERTS / cfg["client-certificate"]
    crt, key = (Path(str(identity) + suffix) for suffix in (".crt", ".key"))
    if any(p.is_symlink() for p in (CERTS, key, crt)) or key.stat().st_mode & 0o077:
        raise ValueError("Use a dedicated protected RadSec private key")
    ctx.load_cert_chain(crt, key, password=lambda: b"")
    return ctx


def change(verb, attrs):
    import openros_access as access
    values = dict(attrs)
    if verb != "set" or values.pop(".id", "*1") != "*1" or not values or values.keys() - DEFAULT.keys():
        raise ValueError("Invalid management AAA settings")
    with access._locked():
        data = access._load()
        old = data.get(KEY, DEFAULT)
        cfg = data[KEY] = {**old, **values}
        validate(data)
        if cfg["use-radius"]:
            if old["use-radius"] and any(old[k] != cfg[k] for k in (
                    "address", "port", "tls-name", "ca-certificate", "client-certificate")):
                raise ValueError("Disable RadSec before redirecting authentication")
            _context(cfg)
        access.validate_settings(data)
        access._save(data, {})
        return _view(cfg)


def _attr(kind, value):
    if isinstance(value, str):
        value = value.encode("ascii")
    if isinstance(value, int):
        value = struct.pack("!I", value)
    return bytes((kind, len(value)+2)) + value


def _password(raw, request_authenticator):
    # Encode PAP inside TLS. Never persist or log any password or packet.
    raw += bytes(-len(raw) % 16)
    result = bytearray()
    previous = request_authenticator
    for offset in range(0, len(raw), 16):
        mask = hashlib.md5(SECRET + previous).digest()
        previous = bytes(a ^ b for a, b in zip(mask, raw[offset:offset+16]))
        result.extend(previous)
    return _attr(2, bytes(result))


def _receive(sock, length, deadline):
    result = bytearray()
    while len(result) < length:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        sock.settimeout(left)
        data = sock.recv(length - len(result))
        if not data:
            raise ValueError("Incomplete RadSec message")
        result.extend(data)
    return bytes(result)


def _request(sock, attrs, deadline, password=None):
    ident = secrets.randbelow(256)
    auth = secrets.token_bytes(16) if password is not None else bytes(16)
    if password is not None:
        attrs += _password(password, auth)
    header = struct.pack("!BBH", 1 if password is not None else 4, ident, len(attrs) + 38)
    attrs += b"\x50\x12"
    attrs += hmac.digest(SECRET, header + auth + attrs + bytes(16), "md5")
    if password is None:
        auth = hashlib.md5(header + auth + attrs + SECRET).digest()
    sock.sendall(header + auth + attrs)
    header = _receive(sock, 4, deadline)
    code, reply_id, length = struct.unpack("!BBH", header)
    if reply_id != ident or code != (2 if password is not None else 5) or not 20 <= length <= 4096:
        raise ValueError("RadSec request denied")
    digest = _receive(sock, 16, deadline)
    body = _receive(sock, length-20, deadline)
    if not hmac.compare_digest(digest, hashlib.md5(header + auth + body + SECRET).digest()):
        raise ValueError("Invalid RadSec response")
    result = {}
    offset = 0
    while offset < len(body):
        if len(body)-offset < 2:
            raise ValueError("Truncated RadSec attribute")
        kind, size = body[offset:offset+2]
        if size < 2 or size > len(body)-offset or kind in result:
            raise ValueError("Invalid or duplicate RadSec attribute")
        value = body[offset+2:offset+size]
        if kind == 80:
            payload = body[:offset+2] + bytes(16) + body[offset+size:]
            if not hmac.compare_digest(value, hmac.digest(SECRET, header + auth + payload, "md5")):
                raise ValueError("Invalid RadSec Message-Authenticator")
        result[kind] = value
        offset += size
    if 80 not in result:
        raise ValueError("Missing RadSec Message-Authenticator")
    return result


_sessions = {}
_session_lock = threading.Lock()


def _usage(entry, kind, reason=0):
    elapsed = max(0, int(time.monotonic() - entry["start"]))
    output = entry["bytes"]
    attrs = entry["identity"] + _attr(40, kind) + _attr(55, int(time.time())) + _attr(46, elapsed)
    attrs += _attr(42, 0) + _attr(43, output & 0xffffffff) + _attr(53, output >> 32)
    return attrs + (_attr(49, reason) if reason else b"")


def _report(key, entry):
    # No credential or authorization result crosses into the accounting
    # thread. The accounting context stays pinned to the original TLS peer.
    cfg = entry["config"]
    try:
        while True:
            with _session_lock:
                if _sessions.get(key) is not entry:
                    return
                now = time.monotonic()
                end = min(entry["last"] + entry["idle"], entry["end"])
                delay = min(entry["next"], end) - now
                if delay <= 0:
                    closing = now >= end
                    if closing:
                        del _sessions[key]
                    else:
                        entry["next"] = now + entry["interval"]
                    cause = (5 if now >= entry["end"] else 4) if closing else 0
                    body = _usage(entry, 2 if closing else 3, cause)
            if delay > 0:
                time.sleep(min(5, delay))
                continue
            if read()[0] != cfg:
                return
            with socket.create_connection((cfg["address"], cfg["port"]), timeout=2) as raw:
                with entry["tls"].wrap_socket(raw, server_hostname=cfg["tls-name"] or cfg["address"]) as sock:
                    if ipaddress.ip_address(sock.getsockname()[0]) != entry["nas"]:
                        return
                    _request(sock, body, time.monotonic() + 4)
            if closing:
                return
    except (OSError, ValueError, TypeError, KeyError):
        return
    finally:
        with _session_lock:
            if _sessions.get(key) is entry:
                del _sessions[key]


def _number(reply, kind, default):
    if kind not in reply:
        return default
    if len(reply[kind]) != 4:
        raise ValueError("Invalid RadSec timing attribute")
    return int.from_bytes(reply[kind], "big")


def _account(sock, cfg, reply, common, nas, ctx, size, deadline):
    now = time.monotonic()
    interval = cfg["interim-update"]
    idle = min(cfg["idle-timeout"], _number(reply, 28, 86400))
    lifetime = min(86400, _number(reply, 27, 86400))
    if not idle or not lifetime:
        raise ValueError("The monitoring session has expired")
    if interval:
        interval = min(interval, max(60, _number(reply, 85, interval)))
    if 25 in reply:
        common += _attr(25, reply[25])
    key = hashlib.sha256(json.dumps(cfg, sort_keys=True).encode() + common).digest()
    with _session_lock:
        existing = _sessions.get(key)
        if existing:
            if now >= min(existing["last"] + existing["idle"], existing["end"]):
                raise ValueError("Waiting for previous RadSec accounting session to close")
            existing["bytes"] += size
            existing["last"] = now
            existing["idle"] = min(existing["idle"], idle)
            existing["end"] = min(existing["end"], now + lifetime)
            return
        if interval and len(_sessions) >= 16:
            raise ValueError("Concurrent accounting session limit reached")
        identity = common + _attr(44, secrets.token_hex(16))
        _request(sock, identity + _attr(40, 1) + _attr(55, int(time.time())), deadline)
        entry = {"identity": identity, "config": cfg, "nas": nas, "tls": ctx, "bytes": size,
                 "start": now, "last": now, "end": now + lifetime, "idle": idle,
                 "interval": interval, "next": now + interval}
        if not interval:
            _request(sock, _usage(entry, 2, 1), deadline)
            return
        _sessions[key] = entry
        try:
            threading.Thread(target=_report, args=(key, entry), name="radsec-accounting", daemon=True).start()
        except RuntimeError:
            del _sessions[key]
            raise ValueError("Monitoring accounting worker unavailable") from None


def monitor(user, password, client, path, render):
    """Return only the selected monitoring response, never a privileged token."""
    if (path not in READS or not user or user.lower() in ("root", "admin")
            or not password or "\0" in password or len(password.encode()) > 128 or not SLOTS.acquire(blocking=False)):
        return None
    try:
        cfg = read()[0]
        if (not cfg["use-radius"] or user not in cfg["allowed-users"].split(",")
                or path not in ROLES[cfg["default-group"]]):
            return None
        common = _attr(1, user) + _attr(32, "OpenROS-HTTPS") + _attr(31, client)
        ctx = _context(cfg)
        deadline = time.monotonic() + 6
        with socket.create_connection((cfg["address"], cfg["port"]), timeout=2) as raw:
            with ctx.wrap_socket(raw, server_hostname=cfg["tls-name"] or cfg["address"]) as sock:
                nas = ipaddress.ip_address(sock.getsockname()[0])
                common += _attr(4 if nas.version == 4 else 95, nas.packed)
                reply = _request(sock, common + _attr(6, 7), deadline, password.encode())
                if reply.get(11) != b"openros-read" or reply.get(1, user.encode()) != user.encode() or cfg != read()[0]:
                    return None
                group = cfg["default-group"]
                if 26 in reply:
                    # Never let a vendor attribute grant an additional role. A single
                    # MikroTik-Group VSA can only narrow the existing read grant.
                    vsa = reply[26]
                    if (len(vsa) < 7 or vsa[:4] != struct.pack("!I", 14988) or vsa[4] != 3
                            or vsa[5] != len(vsa)-4):
                        return None
                    group = vsa[6:].decode("ascii")
                if (group not in ROLES or path not in ROLES[group] or group in cfg["exclude-groups"].split(",")
                        or cfg["default-group"] in cfg["exclude-groups"].split(",")
                        or not _number(reply, 27, 86400) or not _number(reply, 28, 86400)):
                    return None
                response = render(path)
                if cfg["accounting"]:
                    _account(sock, cfg, reply, common, nas, ctx, len(json.dumps(response).encode()), deadline)
                return response if cfg == read()[0] else None
    except (OSError, ValueError, KeyError, TypeError):
        return None
    finally:
        SLOTS.release()
