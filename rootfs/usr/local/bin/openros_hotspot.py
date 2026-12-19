# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""IPv4 guest access on dedicated routed interfaces, with an HTTPS sign-in portal."""
import collections
import hashlib
import hmac
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress as ip
import json
import math
import os
from pathlib import Path
import re
import secrets
import select
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import parse_qs

import openros_network as net
import openros_provider as provider
import openros_storage as storage
from openros_dhcp import interval, mac, elapsed
from openros_management import management_config

BASE = "ip/hotspot"
PROFILE, USERS, GROUPS, ACTIVE, HOST, BIND, PORTS, WALL, IPWALL, COOKIES = (
    BASE + "/" + key for key in ("profile", "user", "user/profile", "active", "host", "ip-binding",
                                "service-port", "walled-garden", "walled-garden/ip", "cookie"))
EDIT = provider.EDIT
SCHEMAS = {
    BASE: (EDIT, "*name *interface *profile ?disabled comment !running !status !active-users"),
    PROFILE: ("add set remove", "*name *hotspot-address dns-name *ssl-certificate !login-by comment"),
    USERS: (EDIT, "*name *password server profile address mac-address ?disabled comment !active"),
    GROUPS: ("add set remove", "*name session-timeout #shared-users comment"),
    ACTIVE: ("remove", "!server !user !address !mac-address !login-by !uptime !session-time-left"),
    HOST: ("", "!server !address !mac-address !authorized !bypassed !state"),
    BIND: (EDIT, "server address mac-address *type ?disabled comment"),
    PORTS: ("", "!name !ports !protocol"),
    WALL: (EDIT, "server *dst-address #dst-port action ?disabled comment"),
    IPWALL: (EDIT, "server *dst-address protocol #dst-port action ?disabled comment"),
    COOKIES: ("remove", "!user !server !mac-address !expires-in"),
}
SINGLE = set()
SECRET_FIELDS = {USERS: {"password"}}
HINTS = {
    BASE: "Use a dedicated routed guest LAN with a static IPv4 address. Enabling restricts router access to DNS, DHCP and the portal. IPv6 forwarding is blocked. Configure DHCP and upstream NAT separately.",
    PROFILE: "Use a local certificate name without extension. The HTTPS portal listens on port 64873. If set, DNS Name must resolve to the portal.",
    USERS: "Local HotSpot credentials are hashed. Profiles limit simultaneous sessions and session duration.",
    GROUPS: "Session timeouts from 60 seconds through 24 hours. Profile default allows one concurrent session.",
    ACTIVE: "Removing a row disconnects that session.",
    COOKIES: "Removing the sign-out cookie also revokes the corresponding session. No persistent MAC sign-in.",
    BIND: "Use blocked or bypassed with an exact IPv4 address, a MAC address, or both.",
    WALL: "HTTP(S) exceptions by IPv4 network and destination TCP port. First matching rule wins.",
    IPWALL: "IPv4 exceptions for TCP, UDP, ICMP or any protocol. Rules apply before guest authentication.",
}
DEFAULTS = {
    BASE: {"disabled": True}, PROFILE: {"dns-name": ""},
    USERS: {"profile": "default", "server": "all", "disabled": False},
    GROUPS: {"session-timeout": "1h", "shared-users": 1},
    BIND: {"server": "all", "disabled": False},
    WALL: {"server": "all", "dst-port": 80, "action": "allow", "disabled": False},
    IPWALL: {"server": "all", "protocol": "all", "action": "allow", "disabled": False},
}
RUN = Path("/run/openros-hotspot")
SESSIONS, HEART = RUN/"sessions", RUN/"status"
TABLE = "openros_hotspot"
HTTP, HTTPS = 64872, 64873


def _validate(t):
    profiles = {x["name"] for x in t[PROFILE]}
    groups = {x["name"] for x in t[GROUPS]}
    servers = {x["name"] for x in t[BASE]}
    if "all" in servers or "default" not in groups or len(servers) > 16:
        raise ValueError("Keep the default user profile and use at most 16 named servers")
    for row in t[PROFILE]:
        address = ip.IPv4Address(row["hotspot-address"])
        if address.is_loopback or address.is_multicast or address.is_unspecified:
            raise ValueError("Invalid portal address")
        provider.label(row["ssl-certificate"])
        if row["dns-name"] and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,251}[A-Za-z0-9]", row["dns-name"]):
            raise ValueError("Expected a DNS hostname")
    interfaces = set()
    for row in t[BASE]:
        dev = net.name(row["interface"])
        if dev == "lo" or dev in interfaces or row["profile"] not in profiles:
            raise ValueError("Specify one server per guest LAN and a valid profile")
        interfaces.add(dev)
    for row in t[GROUPS]:
        net.number(interval(row["session-timeout"]), 60, 86400)
        net.number(row["shared-users"], 1, 32)
    for key in (USERS, BIND, WALL, IPWALL):
        for row in t[key]:
            if row["server"] != "all" and row["server"] not in servers:
                raise ValueError("Unknown or referenced HotSpot server")
            if row.get("mac-address"):
                mac(row["mac-address"])
            if row.get("address"):
                ip.IPv4Address(row["address"])
            if key == USERS:
                if row["profile"] not in groups or not re.fullmatch("[0-9a-f]{32}:[0-9a-f]{64}", row["password"]):
                    raise ValueError("Invalid HotSpot account profile or password hash")
            elif key == BIND:
                if not (row.get("address") or row.get("mac-address")) or row["type"] not in ("blocked", "bypassed"):
                    raise ValueError("Expected a blocked or bypassed address or MAC")
            else:
                ip.IPv4Network(row["dst-address"], strict=False)
                protocol = row.get("protocol", "tcp")
                if protocol not in ("tcp", "udp", "icmp", "all") or row["action"] not in ("allow", "deny"):
                    raise ValueError("Invalid walled garden rule")
                if "dst-port" in row:
                    if protocol not in ("tcp", "udp"):
                        raise ValueError("Ports require TCP or UDP")
                    net.number(row["dst-port"], 1, 65535)


DB = provider.Database("hotspot", SCHEMAS, DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS,
                       initial={GROUPS: [{"name": "default"}]})
validate_settings = DB.validate_settings


def _prepare(path, attrs):
    if path == USERS and "password" in attrs:
        raw = attrs["password"].encode()
        if not 12 <= len(raw) <= 128:
            raise ValueError("Use 12 to 128 bytes for the HotSpot password")
        salt = secrets.token_bytes(16)
        attrs["password"] = salt.hex() + ":" + _hash(raw, salt)
    if attrs.get("mac-address"):
        attrs["mac-address"] = mac(attrs["mac-address"])


def _hash(raw, salt):
    return hashlib.scrypt(raw, salt=salt, n=32768, r=8, p=1, maxmem=64 << 20, dklen=32).hex()


def _enabled(t):
    return [s for s in t[BASE] if not s["disabled"]]


def _profile(t, server):
    return next(p for p in t[PROFILE] if p["name"] == server["profile"])


def _rules(t, path, server):
    return (r for r in t[path] if not r["disabled"] and r["server"] in ("all", server["name"]))


def _allowed(t, server, address, hardware):
    for mode in ("blocked", "bypassed"):
        for r in _rules(t, BIND, server):
            if (r["type"] == mode and (not r.get("address") or address == r["address"])
                    and (not r.get("mac-address") or hardware == r["mac-address"])):
                return mode
    return ""


def _snapshot():
    tables = json.loads(net.command("nft", "-j", "list", "tables", "inet"))["nftables"]
    if not any(x.get("table", {}).get("name") == TABLE for x in tables):
        return None
    objects = json.loads(net.command("nft", "-j", "list", "table", "inet", TABLE))["nftables"]
    if not any(x.get("chain", {}).get("name") == "openros_guest_owner_v1" for x in objects):
        raise ValueError("Reserved guest table belongs to another provider")
    return net.number(next(x["table"]["handle"] for x in objects if "table" in x), 1, (1 << 64) - 1)


def _policy(t, sessions):
    """One nft transaction. The kernel expires grants even if the web worker exits."""
    handle = _snapshot()
    lines = [f"delete table inet handle {handle}"] if handle else []
    def put(line):
        lines.append(line)
    if _enabled(t):
        put(f"create table inet {TABLE}")
        put(f"add chain inet {TABLE} openros_guest_owner_v1")
        for name, kind, priority in (("input", "filter", -50), ("forward", "filter", -50),
                                     ("prerouting", "nat", -110)):
            put(f"add chain inet {TABLE} {name} {{ type {kind} hook {name} priority {priority}; policy accept; }}")
    for s in _enabled(t):
        dev, tag = s["interface"], "auth" + s[".id"][1:]
        address = _profile(t, s)["hotspot-address"]
        put(f"add set inet {TABLE} {tag} {{ type ipv4_addr . ether_addr; flags timeout; }}")
        for item in sessions:
            seconds = math.floor(item["until"] - time.monotonic())
            if seconds > 0 and item["server"] == s["name"]:
                peer = str(ip.IPv4Address(item["address"]))
                hardware = mac(item["mac-address"])
                put(f"add element inet {TABLE} {tag} {{ {peer} . {hardware} timeout {seconds}s }}")
        inp = f'add rule inet {TABLE} input iifname "{dev}" '
        fwd = f'add rule inet {TABLE} forward iifname "{dev}" '
        redirect = f'add rule inet {TABLE} prerouting iifname "{dev}" '
        put(inp + "meta nfproto ipv4 udp dport 67 accept")
        put(inp + f"ip daddr {address} udp dport 53 accept")
        put(inp + f"ip daddr {address} tcp dport {{ 53, {HTTP}, {HTTPS} }} accept")
        put(inp + "drop")
        put(fwd + "meta nfproto ipv6 drop")
        put(f'add rule inet {TABLE} forward oifname "{dev}" ct state != {{ established, related }} drop')
        put(f'add rule inet {TABLE} forward oifname "{dev}" meta nfproto ipv6 drop')
        for mode in ("blocked", "bypassed"):
            for r in _rules(t, BIND, s):
                if r["type"] != mode:
                    continue
                match = ("ip saddr " + r["address"] + " " if r.get("address") else "")
                if r.get("mac-address"):
                    match += "ether saddr " + mac(r["mac-address"]) + " "
                put(fwd + match + ("drop" if mode == "blocked" else "accept"))
                put(redirect + match + "return")
        auth = f"ip saddr . ether saddr @{tag} "
        put(fwd + auth + "accept")
        put(redirect + auth + "return")
        for path in (WALL, IPWALL):
            for r in _rules(t, path, s):
                match = "ip daddr " + str(ip.IPv4Network(r["dst-address"], strict=False)) + " "
                proto = r.get("protocol", "tcp")
                if proto != "all":
                    match += "meta l4proto " + proto + " "
                if r.get("dst-port"):
                    match += f'{proto} dport {r["dst-port"]} '
                put(fwd + match + ("accept" if r["action"] == "allow" else "drop"))
                put(redirect + match + "return")
        put(fwd + "drop")
        put(redirect + f"meta nfproto ipv4 tcp dport 80 redirect to :{HTTP}")
    if lines:
        net.command("nft", "-f", "-", stdin="\n".join(lines) + "\n")


def _sessions():
    if not SESSIONS.exists():
        return []
    return [r for r in json.loads(storage._read(SESSIONS)) if r["until"] > time.monotonic()]


def _commit(t, sessions):
    _policy(t, sessions)
    try:
        storage._write(SESSIONS, json.dumps(sessions).encode())
    except OSError:
        _policy(t, [])
        raise


def _neighbors(server):
    dev = server["interface"]
    for item in json.loads(net.command("ip", "-j", "-4", "neigh", "show", "dev", dev)):
        if item.get("lladdr") and item.get("dst"):
            yield str(ip.IPv4Address(item["dst"])), mac(item["lladdr"]), item.get("state", [])


def _healthy():
    return HEART.exists() and time.time() - HEART.stat().st_mtime < 20


def read(path):
    if path == PORTS:
        return [{"name": n, "ports": v, "protocol": "tcp"} for n, v in (("http", HTTP), ("https", HTTPS))]
    with provider.locked("hotspot"):
        t, sessions = DB.load(), _sessions()
        if path in (ACTIVE, COOKIES):
            rows = []
            for r in sessions:
                remaining = elapsed(max(0, int(r["until"] - time.monotonic())))
                row = {k:r[k] for k in (".id", "user", "server", "mac-address")}
                if path == ACTIVE:
                    row.update({"address": r["address"], "login-by": "https",
                                "uptime": elapsed(int(time.monotonic()-r["since"])), "session-time-left": remaining})
                else:
                    row["expires-in"] = remaining
                rows.append(row)
            return rows
        if path == HOST:
            return [{"server": s["name"], "address": addr, "mac-address": hw, "state": state,
                     "authorized": any(r["address"] == addr and r["mac-address"] == hw and r["server"] == s["name"]
                                       for r in sessions), "bypassed": _allowed(t, s, addr, hw) == "bypassed"}
                    for s in _enabled(t) for addr, hw, state in _neighbors(s)]
        rows = [DB.public(path, r) for r in t[path]]
        for row in rows:
            if path == PROFILE:
                row["login-by"] = "https"
            if path in (USERS, BASE):
                key = "user" if path == USERS else "server"
                count = sum(r[key] == row["name"] for r in sessions)
                if path == USERS:
                    row["active"] = count
                else:
                    running = not row["disabled"] and _healthy()
                    row.update({"active-users": count, "running": running,
                                "status": "disabled" if row["disabled"] else "running" if running else "waiting for portal"})
        return rows


def _context(t, s):
    p = _profile(t, s)
    listen = p["hotspot-address"]
    if management_config().get("OPENROS_LISTEN", "127.0.0.1") in ("0.0.0.0", listen):
        raise ValueError("Move management to a separate interface first")
    dev = s["interface"]
    if (Path("/sys/class/net")/dev/"master").exists():
        raise ValueError("Use the routed interface, not an enslaved port")
    addresses = json.loads(net.command("ip", "-j", "-4", "addr", "show", "dev", dev))
    if not any(a.get("local") == listen for link in addresses for a in link.get("addr_info", [])):
        raise ValueError("Assign the portal address to the guest LAN first")
    sslbase = Path("/etc/openros/certs") / p["ssl-certificate"]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(sslbase)+".crt", str(sslbase)+".key", password=lambda: b"")
    return ctx


def _apply(t, old):
    RUN.mkdir(mode=0o700, exist_ok=True)
    if not _enabled(t) and not _enabled(old):
        return
    for s in _enabled(t):
        _context(t, s)
    if _enabled(t):
        provider.worker(__file__, "hotspot")
    # Revoke sessions if auth, interface or access policy changed.
    _commit(t, [])


def change(path, verb, attrs):
    if path in (ACTIVE, COOKIES):
        with provider.locked("hotspot"):
            rows = _sessions()
            if verb != "remove" or set(attrs) != {".id"} or not any(x[".id"] == attrs[".id"] for x in rows):
                raise ValueError("Select one active session")
            _commit(DB.load(), [x for x in rows if x[".id"] != attrs[".id"]])
            return {**attrs, "removed": True}
    return DB.change(path, verb, attrs, apply=_apply, prepare=_prepare)


def boot():
    if DB.path.is_file():
        with provider.locked("hotspot"):
            t = DB.load()
            if _enabled(t):
                _apply(t, DB.empty()["tables"])


def check_detach(devices):
    if DB.path.exists() and any(row["interface"] in devices for row in _enabled(DB.load())):
        raise ValueError("Disable HotSpot on the interface before detaching it")


def _login(t, server, peer, hardware, credentials):
    username, password = credentials.get("username", ""), credentials.get("password", "")
    user = next((r for r in _rules(t, USERS, server) if r["name"] == username), None)
    salt, digest = (user["password"] if user else "00"*16 + ":" + "00"*32).split(":")
    if (not hmac.compare_digest(_hash(password.encode(), bytes.fromhex(salt)), digest) or not user
            or user.get("mac-address") and user["mac-address"] != hardware
            or user.get("address") and user["address"] != peer):
        raise ValueError("Invalid sign-in")
    group = next(g for g in t[GROUPS] if g["name"] == user["profile"])
    sessions = [r for r in _sessions() if (r["server"], r["address"]) != (server["name"], peer)]
    if len(sessions) >= 512 or sum(r["user"] == username for r in sessions) >= group["shared-users"]:
        raise ValueError("Session limit reached")
    token = secrets.token_hex(32)
    seconds = interval(group["session-timeout"])
    now = time.monotonic()
    sessions.append({".id": "*" + secrets.token_hex(4).upper(), "server": server["name"], "user": username,
                     "address": peer, "mac-address": hardware, "since": now, "until": now + seconds,
                     "token": hashlib.sha256(token.encode()).hexdigest()})
    _commit(t, sessions)
    return token, seconds


class Portal(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _respond(self, form, status=200, cookie=None):
        body = ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" '
                'content="width=device-width,initial-scale=1"><title>Guest network</title>'
                '<main><h1>Guest network</h1>' + form + '</main></html>').encode()
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; form-action 'self'")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if cookie:
            self.send_header("Set-Cookie", f"__Host-guest={cookie[0]}; Path=/; Max-Age={cookie[1]}; Secure; HttpOnly; SameSite=Strict")
        self.end_headers()
        self.wfile.write(body)

    def _page(self):
        if not self.server.tls:
            if self.command != "GET":
                return self._respond("Use HTTPS for guest access.", 403)
            self.send_response(302)
            self.send_header("Location", "https://" + self.server.authority + "/")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        if self.headers.get("Host", "").lower() != self.server.authority.lower():
            return self._respond("Use the configured portal address.", 400)
        values = {}
        if self.command == "POST":
            if (self.headers.get("Origin", "").lower() != "https://" + self.server.authority.lower()
                    or "Transfer-Encoding" in self.headers or len(self.headers.get_all("Content-Length", [])) != 1
                    or self.headers.get_content_type() != "application/x-www-form-urlencoded"):
                raise ValueError("Invalid form")
            length = net.number(self.headers["Content-Length"], 1, 2048)
            values = {k:v[0] for k,v in parse_qs(self.rfile.read(length).decode(), max_num_fields=3).items()}
        peer = str(ip.IPv4Address(self.client_address[0]))
        cookie = re.search(r"(?:^|;\s*)__Host-guest=([a-f0-9]{64})(?:;|$)", self.headers.get("Cookie", ""))
        token = hashlib.sha256(cookie[1].encode()).hexdigest() if cookie else ""
        result = None
        with provider.locked("hotspot"):
            t = DB.load()
            server = next(s for s in _enabled(t) if s == self.server.guest and _profile(t, s) == self.server.profile)
            hardware = next(hw for addr, hw, _ in _neighbors(server) if peer == addr)
            if _allowed(t, server, peer, hardware) == "blocked":
                raise ValueError("Access denied")
            sessions = _sessions()
            current = next((r for r in sessions if r["server"] == server["name"] and r["address"] == peer
                            and r["mac-address"] == hardware and hmac.compare_digest(token, r["token"])), None)
            if self.command == "POST" and self.path == "/logout" and current:
                sessions.remove(current)
                _commit(t, sessions)
                current, result = None, ("", 0)
            elif self.command == "POST" and self.path == "/login":
                now = time.monotonic()
                attempts = self.server.attempts
                while attempts and now - attempts[0][0] >= 60:
                    attempts.popleft()
                if len(attempts) >= 60 or sum(x[1] == peer for x in attempts) >= 5:
                    raise ValueError("Please wait")
                attempts.append((now, peer))
                result = _login(t, server, peer, hardware, values)
                current = {"user": values["username"]}
            elif self.command == "POST":
                raise ValueError("Invalid form")
        if current:
            form = ('<p>Connected as ' + escape(current["user"]) + '.</p><form action="/logout" method="post">'
                    '<button name="logout" value="yes">Sign out</button></form>')
        else:
            form = ('<form action="/login" method="post"><p><label>Username <input name="username" required '
                    'autocomplete="username" maxlength="63"></label></p><p><label>Password <input type="password" '
                    'name="password" autocomplete="current-password" required maxlength="128"></label></p>'
                    '<button>Sign in</button></form>')
        self._respond(form, cookie=result)

    def do_GET(self):
        try:
            self._page()
        except (ValueError, KeyError, StopIteration, OSError, subprocess.SubprocessError):
            self._respond('<p>Guest access unavailable. <a href="/">Return to sign-in</a></p>', 403)

    do_POST = do_GET


class Listener(HTTPServer):
    def __init__(self, s, profile, context):
        self.guest, self.profile, self.tls = s, profile, context
        self.attempts = collections.deque()
        self.authority = (profile["dns-name"] or profile["hotspot-address"]) + ":" + str(HTTPS)
        super().__init__((profile["hotspot-address"], HTTPS if context else HTTP), Portal, bind_and_activate=False)
        try:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, s["interface"].encode() + b"\0")
            self.server_bind()
            self.server_activate()
        except Exception:
            self.server_close()
            raise

    def get_request(self):
        conn, address = super().get_request()
        try:
            conn.settimeout(3)
            return (self.tls.wrap_socket(conn, server_side=True) if self.tls else conn), address
        except Exception:
            conn.close()
            raise


def serve():
    instances = {}
    while True:
        try:
            with provider.locked("hotspot"):
                t = DB.load()
            desired = {(s[".id"], tls): (s, _profile(t, s)) for s in _enabled(t) for tls in (False, True)}
            for key, server in list(instances.items()):
                if desired.get(key) != (server.guest, server.profile):
                    instances.pop(key).server_close()
            for key in desired.keys() - instances.keys():
                s, profile = desired[key]
                instances[key] = Listener(s, profile, _context(t, s) if key[1] else None)
            if not instances:
                HEART.unlink(missing_ok=True)
                time.sleep(2)
                continue
            HEART.touch(mode=0o600)
            for server in select.select(list(instances.values()), [], [], 2)[0]:
                server.handle_request()
        except (ValueError, OSError, subprocess.SubprocessError):
            HEART.unlink(missing_ok=True)
            time.sleep(2)


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    serve()
