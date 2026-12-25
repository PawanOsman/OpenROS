# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""SSTP and PPTP servers of accel-ppp, and PPTP clients of pppd.

Each concentrator has a private account file, TLS/transport policy, and a
separately authenticated loopback control connection. Never issue commands
to an unowned daemon. openros_ppp_names gives the interface of a user the
name of the user's binding.
"""
from contextlib import suppress
from datetime import datetime, timezone
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import stat
import subprocess
import time

import openros_access as access
import openros_names as names
import openros_network as net
import openros_ppp_dns as peer_dns
import openros_ppp_names as entries
import openros_provider as provider
import openros_storage as storage
from openros_ppp_options import credential, helper, keepalive, options as ppp_options, quoted
from openros_routing_sstp import check_tls, cipher_lists
from openros_x509 import valid_at, same_key

RUN = Path("/run/openros-tunnels")
PPPD = Path("/usr/sbin/pppd")
ACCEL = Path("/usr/local/libexec/openros-accel/sbin/accel-pppd")
CERTS = Path("/etc/openros/certs")
SSTP = "interface/sstp-server/server"
PPTP = "interface/pptp-server/server"
CLIENT = "interface/pptp-client"
SERVERS = {SSTP: "sstp", PPTP: "pptp"}
SERVER_FOR = {name: path for path, name in SERVERS.items()}
BINDINGS = {"interface/" + name + "-server": name for name in ("sstp", "pptp", "pppoe", "l2tp")}
SINGLE = set(SERVERS)
SECRET_FIELDS = {CLIENT: {"password"}}
LINK = "#max-mtu #max-mru #keepalive-timeout !running !status "
SERVER = ("?enabled listen-address allowed-addresses local-address default-profile authentication "
          "#max-sessions !active-sessions " + LINK)
BIND = ("*name *user comment !service !actual-interface !interface !profile !local-address !address "
        "!caller-id !uptime !rx-bytes !tx-bytes !session-id !mru !connected !dynamic !status")
SCHEMAS = {
    SSTP: ("set", SERVER + "#port certificate ca-certificate ?verify-client-certificate tls-version pfs ciphers"),
    PPTP: ("set", SERVER + "?legacy-mode !port"),
    CLIENT: (provider.EDIT, LINK + "*name *connect-to *user *password profile ?legacy-mode ?disabled "
             "#mrru allow ?use-peer-dns ?add-default-route #default-route-distance ?dial-on-demand "
             "!local-address !actual-interface !password-set comment"),
    **{p: (provider.EDIT + " disconnect",
           (BIND.replace("!service", "service !vlan-id") if s == "pppoe" else BIND) + " ?disabled" +
           ("" if s in SERVER_FOR else " #session-timeout #idle-timeout")) for p, s in BINDINGS.items()},
}
HINTS = {
    SSTP: "Select a named server certificate with a private key. The server listens on every IPv4 address of the router and "
          "takes every client, unless listen-address and allowed-addresses say otherwise. Configure PPP secrets for service=sstp. "
          "Optional client certificate verification requires a named CA. Disable before editing.",
    PPTP: "PPTP is obsolete and easy to break. Use another VPN for sensitive data. The server listens on every IPv4 address of "
          "the router and takes every client, unless listen-address and allowed-addresses say otherwise. Uses service=pptp secrets.",
    CLIENT: "PPTP is obsolete and easy to break. Use a dedicated username, password and interface. MPPE and MS-CHAPv2 required.",
    **{p: "The name of the interface of one PPP user, for rules, addresses, routes and queues. They wait while the user is away. "
          "Other users who are connected are dynamic. A disabled entry ends the session and keeps the user out." +
          ("" if s in SERVER_FOR else " Timeouts in seconds apply at the next login.")
       for p, s in BINDINGS.items()},
}
# Sizes and times of a new entry are those of RouterOS.
COMMON = {"max-mtu": 1450, "max-mru": 1450, "keepalive-timeout": 30}
BASE = {**COMMON, "authentication": "mschap2", "enabled": False, "default-profile": "default", "max-sessions": 256}
DEFAULTS = {
    SSTP: {**BASE, "max-mtu": 1500, "max-mru": 1500, "keepalive-timeout": 60, "port": 443, "verify-client-certificate": False,
           "tls-version": "any", "pfs": "no", "ciphers": "aes256-sha,aes256-gcm"},
    PPTP: {**BASE, "default-profile": "default-encryption", "legacy-mode": False},
    CLIENT: {**COMMON, "keepalive-timeout": 60, "allow": "mschap2", "profile": "default-encryption", "disabled": True, "legacy-mode": False,
             "add-default-route": False, "use-peer-dns": False, "dial-on-demand": False},
    **{p: {"disabled": False} for p in BINDINGS},
}
CLI_PORTS = {"sstp": 46172, "pptp": 46173}
ALL = "0.0.0.0"


def _address(value):
    addr = ip.IPv4Address(access._ip(value))
    if not (int(addr) >> 24):
        raise ValueError("Expected a unicast IPv4 address")
    return str(addr)


def _ranges(row):
    """The networks whose clients may connect. None at all stands for every client."""
    if not row.get("allowed-addresses"):
        return []
    networks = [ip.IPv4Network(v.strip()) for v in row["allowed-addresses"].split(",")]
    if (len(networks) > 32 or any(not n.prefixlen or n.is_loopback or n.is_multicast or n.is_reserved
            or n.is_link_local or not (int(n.network_address) >> 24) for n in networks)
            or any(n.overlaps(o) for i, n in enumerate(networks) for o in networks[:i])):
        raise ValueError("Specify 1–32 distinct, non-overlapping transport source prefixes")
    return networks


def _validate(tables):
    seen = set()
    for path, service in BINDINGS.items():
        if len(tables[path]) > 512:
            raise ValueError("Too many PPP user bindings")
        for row in tables[path]:
            key = path, access._label(row["user"])
            if key in seen:
                raise ValueError("Use one binding per service and PPP user")
            seen.add(key)
            if row.get("service"):
                provider.label(row["service"])
            for key in ("session-timeout", "idle-timeout"):
                if key in row:
                    net.number(row[key], 0, 604800)
    if len(tables[CLIENT]) > 16:
        raise ValueError("At most 16 PPTP client definitions")
    for path in (SSTP, PPTP, CLIENT):
        for row in tables[path]:
            for key in ("max-mtu", "max-mru"):
                net.number(row[key], 576, 1500)
            keepalive(row)
            if path == CLIENT:
                if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,14}", row["name"]) or row["name"] in ("lo", "all", "default"):
                    raise ValueError("Choose a dedicated client interface name")
                if not names.is_name(row["connect-to"]):
                    _address(row["connect-to"])
                credential(row["user"], "user name")
                access._label(row["profile"], profile=True)
                credential(row["password"], "password")
                if row["allow"] != "mschap2":
                    raise ValueError("PPTP requires MS-CHAPv2")
                ppp_options(row)
                continue
            net.number(row["max-sessions"], 1, 256)
            access._label(row["default-profile"], profile=True)
            if row["authentication"] != "mschap2":
                raise ValueError("This concentrator requires MS-CHAPv2")
            _ranges(row)
            for key in ("local-address", "listen-address"):
                if row.get(key):
                    _address(row[key])
            if path == PPTP:
                continue
            net.number(row["port"], 1, 65535)
            for key in ("certificate", "ca-certificate"):
                if row.get(key):
                    provider.label(row[key])
                elif row["enabled"] and (key == "certificate" or row["verify-client-certificate"]):
                    raise ValueError("Set the certificate of the SSTP server first" if key == "certificate" else
                                     "Set the ca-certificate whose clients may connect first")
            check_tls(row)


DB = provider.Database("ppp-tunnels", SCHEMAS, DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def check_certificate(name):
    if DB.path.exists():
        row = DB.load()[SSTP][0]
        if row["enabled"] and name in (row.get("certificate"), row.get("ca-certificate")):
            raise ValueError("Disable the SSTP server before removing its certificate")


def check_detach(devices, *, port_only=False):
    if port_only or not DB.path.exists():
        return
    tables = DB.load()
    if any(not row["disabled"] and row["name"] in devices for row in tables[CLIENT]):
        raise ValueError("Disable the PPTP client before removing its link")
    listeners = {tables[path][0].get("listen-address") for path in SERVERS if tables[path][0]["enabled"]} - {None, ""}
    if listeners:
        for link in json.loads(net.command("ip", "-j", "-4", "address", "show")):
            if link["ifname"] in devices and any(a.get("local") in listeners for a in link.get("addr_info", ())):
                raise ValueError("Disable the bound PPP tunnel server before removing this interface")


def _profile(accounts, name):
    row = next((r for r in accounts[access.PROFILE] if r["name"] == name), None)
    if row is None:
        raise ValueError("Choose an existing PPP profile")
    return row


def _authorized(accounts, tables, path):
    """Generate a distinct local account set for each service under the access lock. Returns the profile with the address of
    the server, and {user: (password, address, profile)}. The server has one address for all users. Without one it waits."""
    row, service = tables[path][0], SERVERS[path]
    profile = _profile(accounts, row["default-profile"])
    if profile.get("idle-timeout"):
        raise ValueError(f"The program of the {service.upper()} server cannot enforce the idle-timeout of a profile")
    leases = access._leases(accounts)
    local = profile.get("local-address") or row.get("local-address")
    if not local:
        # The secrets can name it too, as long as all of them mean the same one.
        found = {access._effective(secret, accounts, leases).get("local-address") for secret in accounts[access.SECRET]
                 if not secret["disabled"] and access.told(secret) == service} - {None, ""}
        local = found.pop() if len(found) == 1 else ""
    profile = {**profile, "local-address": local}
    denied = {r["user"] for r in tables[path.removesuffix("/server")] if r["disabled"]}
    users = {}
    for secret in accounts[access.SECRET]:
        if secret["disabled"] or access.told(secret) not in ("any", service) or secret["name"] in denied:
            continue
        peer = access._effective(secret, accounts, leases)
        if not peer.get("remote-address"):
            continue
        try:
            address = _address(peer["remote-address"])
            if address == local:
                raise ValueError(f"The user {secret['name']} has the address of the server, {local}")
            if peer.get("local-address") and peer["local-address"] != local:
                raise ValueError(f"The {service.upper()} server has the address {local or 'of nobody'} for all users, "
                                 f"and {secret['name']} asks for {peer['local-address']}")
            for key in ("dns-server", "idle-timeout", "session-timeout"):
                if peer.get(key) and peer.get(key) != profile.get(key):
                    raise ValueError(f"The {service.upper()} server has one {key} for all users, the one of its default-profile. "
                                     f"{secret['name']} asks for another one")
        except ValueError:
            # An account for any service may suit another server only. It cannot log in here.
            if secret["service"] == "any":
                continue
            raise
        users[secret["name"]] = (secret["password"], address, secret["profile"])
    return profile, users


def pppd_bindings(tables=None):
    if tables is None:
        if not DB.path.exists():
            return {}
        tables = DB.load()
    return {(svc, item["user"]): item for p, svc in BINDINGS.items() if svc in ("l2tp", "pppoe")
            for item in tables[p]}


def guard_access(before, after):
    """Called with access._locked. Never acquire the tunnels lock in reverse order.

    Everything is checked here. The function it returns gives running servers the new accounts, once those are saved."""
    if not DB.path.exists():
        return lambda: None
    tables = DB.load()
    changes = _account_changes((before, tables), (after, tables), [p for p in SERVERS if tables[p][0]["enabled"]])
    for client in tables[CLIENT]:
        if not client["disabled"]:
            _profile(after, client["profile"])  # What changed there counts from the next connection on.

    def refresh():
        problems = _refresh(changes)
        if problems:
            raise ValueError("The accounts are saved, but " + ", ".join(problems) + ". Disable and enable the server")
    return refresh


def _account_changes(before, after, paths):
    """{server: ((profile, its users) now, the same then)} where they differ. accel-ppp reads its account file at every login,
    and its settings when it is told to."""
    changes, links = {}, None
    for path in paths:
        (profile, old), (updated, new) = (_authorized(accounts, tables, path) for accounts, tables in (before, after))
        if old != new or access.settled(profile, True) != access.settled(updated, True):
            links = links or json.loads(net.command("ip", "-j", "-4", "address", "show"))
            _separate(new, links)
            changes[path] = (profile, old), (updated, new)
    return changes


def _separate(users, links):
    own = {addr["local"] for link in links for addr in link.get("addr_info", ()) if addr.get("local")}
    if taken := next(((name, user[1]) for name, user in users.items() if user[1] in own), None):
        raise ValueError(f"The user {taken[0]} has the address {taken[1]}, which is one of this router")


def _account_file(users):
    return "".join(f"{name} * {user[0]} {user[1]}\n" for name, user in users.items()).encode()


def _refresh(changes):
    """Give running servers their new accounts and settings, and end the sessions of users who lost theirs. Returns what failed."""
    problems = []
    for path, ((before, old), (profile, new)) in changes.items():
        service, folder = SERVERS[path], RUN / SERVERS[path]
        owner = _owned(folder)
        if not owner:
            continue  # Not running. It reads the saved accounts when it starts.
        if before != profile:
            try:
                if not profile["local-address"]:
                    _stop(folder)
                    continue
                row = json.loads(storage._read(folder / "settings", 65536))
                storage._write(folder / "config", _settings_file(path, row, profile, folder, owner["secret"]))
                _control(folder, owner, "reload")
            except (OSError, ValueError):
                problems.append(f"the running {service.upper()} server still uses the former profile")
        try:
            storage._write(folder / "accounts", _account_file(new))
            entries.gate()
        except (OSError, ValueError, subprocess.SubprocessError):
            with suppress(OSError):
                storage._write(folder / "accounts", _account_file(old))
            problems.append(f"the running {service.upper()} server still uses the old ones")
            continue
        gone = {name for name, user in old.items() if new.get(name) != user}
        try:
            left = [s for s in _sessions(service) if s["user"] in gone]
        except (OSError, ValueError):
            problems.append(f"open {service.upper()} sessions of changed users could not be checked")
            continue
        for session in left:
            try:
                _terminate(service, session)
            except (OSError, ValueError):
                problems.append(f"{session['user']} is still connected over {service.upper()}")
    return problems


def renew(accounts):
    """Write the account files of running servers again, after a pool changed."""
    if DB.path.exists():
        tables = DB.load()
        for path in SERVERS:
            if tables[path][0]["enabled"]:
                with suppress(ValueError):
                    now = _authorized(accounts, tables, path)
                    _refresh({path: (now, now)})


def _terminate(service, session):
    folder = RUN / service
    if _control(folder, _owned(folder), "terminate sid " + session["session-id"] + " soft").strip():
        raise ValueError("The concentrator rejected the session disconnect")


def _tls(row, folder):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID
    now = datetime.now(timezone.utc)
    name = row["certificate"]
    try:
        leaf = storage._read(CERTS / (name + ".crt"), 131072)
        key = storage._read(CERTS / (name + ".key"), 65536)
    except FileNotFoundError:
        raise ValueError(f"The certificate {name} is not on this router, or has no private key here") from None
    cert = x509.load_pem_x509_certificate(leaf)
    private = serialization.load_pem_private_key(key, password=None)
    if not same_key(cert, private):
        raise ValueError(f"The private key of the certificate {name} belongs to another one")
    if not valid_at(cert, now):
        raise ValueError(f"The certificate {name} is not valid at the time this router has now")
    try:
        if ExtendedKeyUsageOID.SERVER_AUTH not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            raise ValueError(f"The key-usage of the certificate {name} has no tls-server")
    except x509.ExtensionNotFound:
        pass
    storage._write(folder / "server.crt", leaf)
    storage._write(folder / "server.key", key)
    if row["verify-client-certificate"]:
        trust = storage._read(CERTS / (row["ca-certificate"] + ".crt"), 131072)
        ca = x509.load_pem_x509_certificate(trust)
        if (not valid_at(ca, now) or trust.count(b"BEGIN CERTIFICATE") != 1
                or not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca):
            raise ValueError("Select exactly one current SSTP client CA")
        storage._write(folder / "client-ca.crt", trust)


def _tls_lines(row, folder):
    old, modern, first, last = cipher_lists(row)
    return ["accept=ssl", "cert-hash-proto=sha256", "ssl-protocol=" + ",".join(f"tls{n}" for n in ("1.2", "1.3") if first <= n <= last),
            f"ssl-pemfile={folder}/server.crt", f"ssl-keyfile={folder}/server.key", "ssl-prefer-server-ciphers=1",
            *([f"ssl-ciphersuites={modern}"] if modern else []), f"ssl-ciphers={old}",
            *([f"ssl-ca-file={folder}/client-ca.crt"] if row["verify-client-certificate"] else [])]


def _directory(folder):
    folder.mkdir(mode=0o700, exist_ok=True)
    info = folder.lstat()
    if info.st_uid or info.st_mode & 0o077 or not stat.S_ISDIR(info.st_mode):
        raise ValueError("PPP runtime storage must be private and root owned")


def _server_config(path, tables, accounts, folder):
    service = SERVERS[path]
    profile, users = _authorized(accounts, tables, path)
    row = tables[path][0]
    listener, port = row.get("listen-address") or ALL, row.get("port", 1723)
    links = json.loads(net.command("ip", "-j", "-4", "address", "show"))
    if listener != ALL and not any(a.get("local") == listener for link in links if "UP" in link["flags"] for a in link.get("addr_info", ())):
        raise ValueError(f"The listen-address {listener} is on no active interface of this router")
    _separate(users, links)
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((listener, port))
        except OSError:
            raise ValueError(f"Another service of this router uses TCP port {port} already") from None
    storage._write(folder / "accounts", _account_file(users))
    entries.gate()
    if path == SSTP:
        _tls(row, folder)
    secret = secrets.token_hex(32)
    storage._write(folder / "settings", (json.dumps(row) + "\n").encode())
    storage._write(folder / "config", _settings_file(path, row, profile, folder, secret))
    return {"ip": listener, "port": port, "service": service, "secret": secret}


def _settings_file(path, row, profile, folder, secret):
    service, listener, port = SERVERS[path], row.get("listen-address") or ALL, row.get("port", 1723)
    lines = [
        "[modules]", "connlimit", "chap-secrets", service, "auth_mschap_v2",
        "[core]", "thread-count=2", "log-error=/dev/null",
        "[common]", "single-session=deny", "sid-source=urandom", "check-ip=1",
        "max-starting=16", f"max-sessions={row['max-sessions']}",
        f"session-timeout={profile.get('session-timeout', 0)}",
        "[ppp]", "min-mtu=576", f"mtu={row['max-mtu']}", f"mru={row['max-mru']}",
        "ipv4=require", "ipv6=deny", "mppe=" + ("require" if path == PPTP else "deny"),
        "lcp-echo-failure=3", f"lcp-echo-interval={row['keepalive-timeout']}",
        "[auth]", "max-failure=3", "timeout=10",
        "[connlimit]", "limit=10/min", "burst=3", "timeout=60",
        "[chap-secrets]", f"chap-secrets={folder}/accounts", "gw-ip-address=" + profile["local-address"],
        "[client-ip-range]", *(map(str, _ranges(row)) if row.get("allowed-addresses") else ["disable"]),
        "[cli]", "tcp=127.0.0.1:" + str(CLI_PORTS[service]), "password=" + secret,
        "[" + service + "]", "bind=" + listener, f"port={port}", "ifname=or" + service + "%d",
        f"ppp-max-mtu={row['max-mtu']}",
    ]
    if path == SSTP:
        lines.extend(_tls_lines(row, folder))
    else:
        lines += ["mppe=require", f"echo-interval={row['keepalive-timeout']}"]
    if profile.get("dns-server"):
        lines += ["[dns]"] + [f"dns{i}={addr}" for i, addr in enumerate(profile["dns-server"].split(","), 1)]
    if profile.get("wins-server"):
        lines += ["[wins]"] + [f"wins{i}={addr}" for i, addr in enumerate(profile["wins-server"].split(","), 1)]
    return ("\n".join(lines) + "\n").encode()


def _client_config(row, accounts, folder):
    profile = _profile(accounts, row["profile"])
    iface, target = row["name"], names.current(row["connect-to"])
    if (Path("/sys/class/net") / iface).exists() or iface in net.load()["links"]:
        raise ValueError("Select an unused client interface")
    if not Path("/usr/sbin/pptp").is_file():
        raise ValueError("PPTP helper unavailable")
    # The only value interpolated into pppd's shell command is a canonical
    # numeric address. Credentials live in the private options file only.
    opts = ["nodetach", "noauth", "noipdefault", "hide-password", "lock",
            "refuse-eap", "refuse-pap", "refuse-chap", "refuse-mschap", "require-mppe-128",
            "nodeflate", "nobsdcomp", "lcp-echo-failure 3", f"lcp-echo-interval {row['keepalive-timeout']}",
            f"mtu {row['max-mtu']}", f"mru {row['max-mru']}", f"ifname {iface}",
            *helper("pptp", f"/usr/sbin/pptp {_address(target)} --nolaunchpppd", folder / "called"),
            "user " + quoted(row["user"]), "password " + quoted(row["password"]),
            "defaultroute" if row["add-default-route"] else "nodefaultroute"]
    if not access.ipv6(profile, accounts[access.PROFILE]):
        opts.append("noipv6")
    if row["use-peer-dns"]:
        opts.extend(peer_dns.options())
    if row["dial-on-demand"]:
        opts.extend(["demand", "holdoff 30", "maxfail 0"])
    else:
        # A server that does not answer now may do so later.
        opts.extend(["persist", "holdoff 10", "maxfail 0"])
    if profile.get("local-address") or profile.get("remote-address"):
        opts.append(profile.get("local-address", "") + ":" + profile.get("remote-address", ""))
    for name, param in (("session-timeout", "maxconnect"), ("idle-timeout", "idle")):
        if profile.get(name):
            opts.append(f"{param} {profile[name]}")
    storage._write(folder / "config", ("\n".join(opts + ppp_options(row)) + "\n").encode())
    return {"service": "client", "remote": target}


def _folder(path, row):
    return RUN / (SERVERS[path] if path in SERVERS else "client-" + row[".id"][1:])


def _birth(proc):
    return (proc / "stat").read_text().rsplit(")", 1)[1].split()[19]


def _owned(folder):
    try:
        owner = json.loads(storage._read(folder / "owner", 1024))
        proc = Path("/proc") / str(net.number(owner["pid"], 2, 2**31-1))
        binary = ACCEL if owner["service"] in CLI_PORTS else PPPD
        if (proc.stat().st_uid == 0 and (proc / "exe").samefile(binary)
                and _birth(proc) == owner["birth"]
                and os.fsencode(folder / "config") in (proc / "cmdline").read_bytes().split(b"\x00")):
            return owner
    except (FileNotFoundError, ProcessLookupError):
        pass
    return None


def _listening(owner):
    proc = Path("/proc") / str(owner["pid"])
    sockets = set()
    for fd in (proc / "fd").iterdir():
        with suppress(FileNotFoundError):
            match = re.fullmatch(r"socket:\[(\d+)\]", os.readlink(fd))
            if match:
                sockets.add(match[1])
    endpoints = set()
    for line in (proc / "net/tcp").read_text().splitlines()[1:]:
        fields = line.split()
        if len(fields) < 10 or fields[3] != "0A" or fields[9] not in sockets:
            continue
        addr, port = fields[1].split(":")
        endpoints.add((socket.inet_ntoa(bytes.fromhex(addr)[::-1]), int(port, 16)))
    return {(owner["ip"], owner["port"]), ("127.0.0.1", CLI_PORTS[owner["service"]])} <= endpoints


def _control(folder, owner, command):
    if not owner or owner != _owned(folder) or not _listening(owner):
        raise ValueError("The expected tunnel listener and private control channel are unavailable")
    with socket.create_connection(("127.0.0.1", CLI_PORTS[owner["service"]]), timeout=2) as conn:
        if owner != _owned(folder) or not _listening(owner):
            raise ValueError("Tunnel daemon changed")
        conn.sendall((owner["secret"] + "\n" + command + "\nexit\n").encode())
        data = bytearray()
        while True:
            piece = conn.recv(8192)
            if not piece:
                break
            data.extend(piece)
            if len(data) > 262144:
                raise ValueError("Too much session data")
    return data.decode("utf-8", errors="replace")


COLUMNS = "ifname,username,ip,calling-sid,sid,state,uptime-raw,rx-bytes-raw,tx-bytes-raw"


def _sessions(service):
    folder = RUN / service
    owner = _owned(folder)
    if not owner:
        return []
    result = []
    data = _control(folder, owner, "show sessions " + COLUMNS)
    for line in data.splitlines():
        cols = [s.strip() for s in line.split("|")]
        if len(cols) != 9 or cols[5] != "active":
            continue
        dev, user, addr, caller, sid, _, elapsed, rx, tx = cols
        if (not entries.BORN[service].fullmatch(dev) or not re.fullmatch(r"[0-9a-fA-F]{16}", sid)
                or not all(c.isdecimal() for c in (elapsed, rx, tx))):
            continue
        result.append({"interface": entries.present(dev), "service": service, "user": access._label(user),
                       "name": user, "address": str(ip.ip_address(addr)), "caller-id": caller,
                       "session-id": sid, "rx-bytes": int(rx), "tx-bytes": int(tx), "uptime": elapsed + "s"})
    return result


def _stop(folder):
    owner = _owned(folder)
    if owner:
        with suppress(ProcessLookupError):
            fd = os.pidfd_open(owner["pid"])
            try:
                if _owned(folder) != owner:
                    raise ValueError("Tunnel daemon ownership changed")
                signal.pidfd_send_signal(fd, signal.SIGTERM)
                if not select.select([fd], [], [], 6)[0]:
                    # It waits for users who do not answer any more.
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                    if not select.select([fd], [], [], 2)[0]:
                        raise ValueError("Timed out waiting for the selected tunnel daemon")
            finally:
                os.close(fd)
    for name in ("owner", "config", "settings", "accounts", "server.key", "server.crt", "client-ca.crt", "called"):
        (folder / name).unlink(missing_ok=True)


def _start(path, row, tables, accounts):
    if path == CLIENT and names.current(row["connect-to"]) is None:
        return  # follow() starts it when the name has an address.
    if path in SERVERS and not _authorized(accounts, tables, path)[0]["local-address"]:
        return  # follow() starts it when the profile or the secrets have an address for it.
    folder = _folder(path, row)
    _directory(RUN)
    _directory(folder)
    if _owned(folder):
        raise ValueError("The selected tunnel service is already running")
    _stop(folder)
    proc = None
    try:
        if path == CLIENT:
            metadata = _client_config(row, accounts, folder)
            args = [PPPD, "file", folder / "config"]
        else:
            metadata = _server_config(path, tables, accounts, folder)
            args = [ACCEL, "-c", folder / "config"]
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True, umask=0o077,
                                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        metadata.update({"pid": proc.pid, "birth": _birth(Path("/proc") / str(proc.pid))})
        storage._write(folder / "owner", json.dumps(metadata).encode())
        for _ in range(40):
            time.sleep(.075)
            if proc.poll() is not None:
                break
            if _owned(folder) != metadata:
                continue
            if path == CLIENT or _listening(metadata):
                return
        raise ValueError("Tunnel startup failed. Check listener conflicts, TLS settings and PPP support")
    except Exception:
        if proc and proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=8)
        _stop(folder)
        raise


# Seconds after which a client whose program ended is started again.
REDIAL = 10


def called():
    """The names of the servers of the clients that are on, for openros_names."""
    return [(row["connect-to"], 4) for row in DB.load()[CLIENT] if not row["disabled"] and names.is_name(row["connect-to"])]


def follow():
    """Start the programs that ended, and the clients whose server has an address now or another one."""
    if not _active(DB.load()):
        return
    from openros_safemode import consistent
    failed = None
    with consistent(), provider.locked("network"), access._locked(), provider.locked(DB.name):
        tables = DB.load()
        for (path, _), row in _active(tables).items():
            folder = _folder(path, row)
            address, item = (names.current(row["connect-to"]), "pptp " + row["name"]) if path == CLIENT else ("", SERVERS[path] + " server")
            if address is None:
                continue
            owner = _owned(folder)
            if owner and owner.get("remote", address) == address:
                names.tell(item)
                continue
            try:
                if owner:
                    _stop(folder)
                _start(path, row, tables, access._load()["tables"])
                names.tell(item)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                names.failed(item, exc)
                failed = exc
    if failed:
        raise failed


def _active(tables):
    return {(p, row[".id"]): row for p in (*SERVERS, CLIENT) for row in tables[p]
            if (row["enabled"] if p in SERVERS else not row["disabled"])}


def _apply(tables, previous):
    before, after = _active(previous), _active(tables)
    if any(before[key] != after[key] for key in before.keys() & after.keys()):
        raise ValueError("Disable the tunnel before changing its active settings")
    accounts = access._load()["tables"]
    changes = _account_changes((accounts, previous), (accounts, tables),
                               [path for path, _ in before.keys() & after.keys() if path in SERVERS])
    for path, service in BINDINGS.items():
        if tables[path] == previous[path]:
            continue
        if service in ("pppoe", "l2tp"):
            access._commit(access._ppp_files(accounts, tables))
    for key in before.keys() - after.keys():
        _stop(_folder(key[0], before[key]))
    for key in after.keys() - before.keys():
        _start(key[0], after[key], tables, accounts)
    problems = _refresh(changes)
    if problems:
        # A binding is saved after this. Without the change the servers need their former accounts.
        _refresh({path: (new, old) for path, (old, new) in changes.items()})
        raise ValueError("Nothing was changed: " + ", ".join(problems))


def active_sessions():
    """Service-owned links used in PPP Active. No address-based guesses."""
    data = DB.load()
    active = {}
    for path, service in SERVERS.items():
        row = data[path][0]
        if row["enabled"]:
            with suppress(OSError, ValueError):
                local = _authorized(access._load()["tables"], data, path)[0]["local-address"]
                for session in _sessions(service):
                    active[session["interface"]] = {**session, "local-address": local}
    return active


def _pppd_rows(service):
    from openros_runtime import read as runtime_read
    for row in runtime_read("ppp/active", {}):
        if row["service"] != service or "profile" not in row:
            continue
        with suppress(OSError, ValueError, IndexError):
            dev = row["interface"]
            owner = access.pppd_owner(dev)
            if not owner or owner[0] != service:
                continue
            counters = {d + "-bytes": int((Path("/sys/class/net") / dev / "statistics" / (d + "_bytes")).read_text())
                        for d in ("rx", "tx")}
            result = {k: row[k] for k in ("name", "profile", "interface", "uptime", "address", "local-address", "caller-id",
                                          "session-id", "radius")}
            result.update({**counters, "user": row["name"], "service": service})
            if service == "l2tp":
                import openros_routing_l2tp as l2tp
                result["mru"] = l2tp.mru(l2tp.RUN / "server")
            if service == "pppoe":
                import openros_pppoe as ac
                server = ac.session(owner)
                if not server:
                    continue
                result["service"] = server.get("service-name", "")
                result["actual-interface"] = dev
                result["interface"] = ac.session_port(server, owner)
                with suppress(OSError, ValueError):
                    result["mru"] = min(server["max-mru"], ac.room(result["interface"]))
                vlan = Path("/proc/net/vlan") / result["interface"]
                if result["interface"] and vlan.is_file():
                    match = re.search(r"\bVID:\s*(\d+)", vlan.read_text()[:512])
                    if match:
                        result["vlan-id"] = int(match[1])
            yield result


def _bindings(tables, path):
    service = BINDINGS[path]
    live = _sessions(service) if service in SERVER_FOR else list(_pppd_rows(service))
    results = []
    for row in tables[path]:
        item = {**row, "dynamic": False, "status": "disabled" if row.get("disabled") else "waiting",
                "connected": False, "service": row.get("service", "") if service == "pppoe" else service}
        # A session of the user that has not the name of the entry is a further one, and is listed without it.
        name = row["name"] if entries.named(row) else ""
        session = next((s for s in live if s["user"] == row["user"] and not row.get("disabled")
                        and name in ("", s.get("actual-interface", s["interface"]))
                        and (not row.get("service") or s.get("service") in ("", row["service"]))), None)
        if session:
            live.remove(session)
            item.update({**session, "name": row["name"], "connected": True, "status": "connected",
                         "actual-interface": session.get("actual-interface", session["interface"])})
        results.append(item)
    for session in live:
        token = hashlib.sha256((service + "/" + session["session-id"]).encode()).hexdigest()[:12].upper()
        dev = session.get("actual-interface", session["interface"])
        # A second session of the same user has a number behind its name.
        name, number = f"{service}-{session['user']}", 0
        while f"<{name}{-number or ''}>" in {item["name"] for item in results}:
            number += 1
        results.append({**session, ".id": "*" + token, "name": f"<{name}{-number or ''}>", "dynamic": True,
                        "connected": True, "actual-interface": dev, "status": "connected"})
    if service in SERVER_FOR:
        accounts = access._load()["tables"]
        profiles = {a["name"]: a["profile"] for a in accounts[access.SECRET] if access.told(a) in ("any", service)}
        for item in results:
            item["profile"] = profiles.get(item["user"], "")
            if item["connected"]:
                item["local-address"] = _authorized(accounts, tables, SERVER_FOR[service])[0]["local-address"]
                item["mru"] = tables[SERVER_FOR[service]][0]["max-mru"]
    return results


def _disconnect(path, attrs):
    if set(attrs) != {".id"}:
        raise ValueError("Select one active session")
    matches = [r for r in _bindings(DB.load(), path) if r[".id"] == attrs[".id"] and r["connected"]]
    if len(matches) != 1:
        raise ValueError("Session has ended or changed")
    row = matches[0]
    service = BINDINGS[path]
    if service in SERVER_FOR:
        _terminate(service, row)
    else:
        dev = row["actual-interface"]
        owner = access.pppd_owner(dev)
        from openros_ppp_radius import session_id
        if not owner or owner[0] != service or session_id(owner) != row["session-id"]:
            raise ValueError("PPP process changed")
        fd = os.pidfd_open(owner[1])
        try:
            if access.pppd_owner(dev) != owner:
                raise ValueError("PPP process changed")
            signal.pidfd_send_signal(fd, signal.SIGTERM)
        finally:
            os.close(fd)
    return {".id": row[".id"], "status": "disconnect requested"}


def read(path):
    if path in BINDINGS:
        # pppd lookup may acquire the access lock. Do not invert lock order.
        return _bindings(DB.load(), path)
    with provider.locked(DB.name):
        tables = DB.load()
        result = []
        for cfg in tables[path]:
            row = DB.public(path, cfg)
            active = row["enabled"] if path in SERVERS else not row["disabled"]
            owner = _owned(_folder(path, row)) if active else None
            row.update({"running": False, "status": "stopped" if active else "disabled"})
            if path in SERVERS:
                if path == PPTP:
                    row["port"] = 1723
                if active and not owner:
                    row["status"] = names.why(None, 0, SERVERS[path] + " server") or (
                        "stopped" if _authorized(access._load()["tables"], tables, path)[0]["local-address"] else
                        f"waiting, the PPP profile {row['default-profile']} has no local-address")
                if owner:
                    row["status"] = "listener unavailable"
                    with suppress(OSError, ValueError):
                        sessions = _sessions(SERVERS[path])
                        if _listening(owner):
                            row.update({"running": True, "status": "listening", "active-sessions": len(sessions)})
            else:
                row["password-set"] = True
                if owner:
                    row["status"] = "waiting for traffic" if row["dial-on-demand"] else "dialing"
                    with suppress(OSError, ValueError, subprocess.SubprocessError, IndexError):
                        device = row["name"]
                        # With -4 the command leaves out the kind of the link.
                        link = json.loads(net.command("ip", "-j", "address", "show", "dev", device))[0]
                        addr = next((a["local"] for a in link["addr_info"] if a.get("local") and a["family"] == "inet"), "")
                        if addr and "UP" in link["flags"] and link.get("link_type") == "ppp":
                            row.update({"actual-interface": device, "local-address": addr})
                            if "LOWER_UP" in link["flags"]:
                                row.update({"running": True, "status": "connected"})
            result.append(row)
        return result


def change(path, verb, attrs):
    if verb == "disconnect" and path in BINDINGS:
        with provider.locked(DB.name if BINDINGS[path] in SERVER_FOR else "ppp-session-disconnect"):
            return _disconnect(path, attrs)
    if path == CLIENT and verb == "add" and not attrs.get("disabled", True):
        raise ValueError("Create the PPTP client disabled and enable it separately")
    with provider.locked("network"), access._locked():
        before = DB.load() if path in BINDINGS else None
        if before and entries.named(attrs) and not any(row[".id"] == attrs.get(".id") and row["name"] == attrs["name"] for row in before[path]):
            _unused(attrs["name"])
        result = DB.change(path, verb, attrs, apply=_apply)
        if before:
            entries.gate()
    if before:
        entries.release(before, DB.load())
        entries.settle(every=True)
    return result


def _unused(name):
    """The name of an entry is the name of an interface. The one of an entry that was just removed may be there for a moment."""
    from openros_rename import service
    if name in net.load()["links"] or service(name) or (Path("/sys/class/net") / name).exists() and entries.born(name) == name:
        raise ValueError(f"failure: already have interface with name {name}")
    net.unlisted(name)


def boot():
    failures = 0
    with provider.locked("network"), access._locked(), provider.locked(DB.name):
        tables = DB.load()
        accounts = access._load()["tables"]
        for (path, _), row in _active(tables).items():
            try:
                if not _owned(_folder(path, row)):
                    _start(path, row, tables, accounts)
            except (OSError, ValueError, subprocess.SubprocessError):
                failures += 1
    if failures:
        raise ValueError("One or more PPP tunnel services could not be restored")
