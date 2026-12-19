# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Local protected SSTP and explicitly opt-in legacy PPTP services.

Each concentrator has a private account file, TLS/transport policy, and a
separately authenticated loopback control connection. Never issue commands
to an unowned daemon. Bindings are management records, independent of the
transient Linux device names and session IDs.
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
import openros_network as net
import openros_provider as provider
import openros_storage as storage
from openros_ppp_options import options as ppp_options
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
        "!caller-id !uptime !rx-bytes !tx-bytes !session-id !connected !dynamic !status")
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
    SSTP: "Select a named server certificate with a private key and a local IPv4 listen address. "
          "Restrict transport peers with allowed-addresses. Configure PPP secrets for service=sstp. "
          "Optional client certificate verification requires a named CA. Disable before editing.",
    PPTP: "Legacy isolated networks only. PPTP is obsolete. Requires legacy-mode=yes, a private IPv4 listener, "
          "private source prefixes and service=pptp secrets. Use a protected VPN for sensitive data.",
    CLIENT: "Legacy PPTP for isolated private networks. Use a dedicated username, password and interface. "
            "Requires legacy-mode=yes and a private IPv4 destination. MPPE and MS-CHAPv2 required.",
    **{p: "Bind one PPP user to a persistent management name. Unbound live sessions are dynamic. "
          "Disconnect targets a single active session. " +
          ("Disabled bindings block the account on this service. Disable the server before editing bindings."
           if s in SERVER_FOR else "Disable to block new logins. Per-user timeout limits in seconds apply at the next login.")
       for p, s in BINDINGS.items()},
}
COMMON = {"max-mtu": 1400, "max-mru": 1400, "keepalive-timeout": 15}
BASE = {**COMMON, "authentication": "mschap2", "enabled": False, "default-profile": "default", "max-sessions": 32}
DEFAULTS = {
    SSTP: {**BASE, "port": 443, "verify-client-certificate": False,
           "tls-version": "any", "pfs": "required", "ciphers": "aes256-gcm,aes128-gcm"},
    PPTP: {**BASE, "legacy-mode": False},
    CLIENT: {**COMMON, "allow": "mschap2", "profile": "default", "disabled": True, "legacy-mode": False,
             "add-default-route": False, "use-peer-dns": False, "dial-on-demand": False},
    **{p: {"disabled": False} for p in BINDINGS},
}
PRIVATE = tuple(map(ip.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
TLS = {"any": "tls1.2,tls1.3", "only-1.2": "tls1.2", "only-1.3": "tls1.3"}
CIPHERS = {"aes256-gcm": "AES256-GCM-SHA384", "aes128-gcm": "AES128-GCM-SHA256"}
CLI_PORTS = {"sstp": 46172, "pptp": 46173}


def _address(value, private=False):
    addr = ip.IPv4Address(access._ip(value))
    if not (int(addr) >> 24) or private and not any(addr in n for n in PRIVATE):
        raise ValueError("Expected an RFC1918 address for an isolated legacy network")
    return str(addr)


def _ranges(row, private):
    networks = [ip.IPv4Network(v.strip()) for v in row.get("allowed-addresses", "").split(",")]
    if (len(networks) > 32 or any(not n.prefixlen or n.is_loopback or n.is_multicast or n.is_reserved
            or n.is_link_local or not (int(n.network_address) >> 24)
            or private and not any(n.subnet_of(block) for block in PRIVATE) for n in networks)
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
            net.number(row["keepalive-timeout"], 5, 300)
            if path == CLIENT:
                if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,14}", row["name"]) or row["name"] in ("lo", "all", "default"):
                    raise ValueError("Choose a dedicated client interface name")
                _address(row["connect-to"], True)
                access._label(row["user"])
                access._label(row["profile"])
                access._credential(row["password"], 12)
                if row["allow"] != "mschap2" or not row["disabled"] and not row["legacy-mode"]:
                    raise ValueError("PPTP requires MS-CHAPv2 and explicit legacy mode")
                ppp_options(row)
                continue
            net.number(row["max-sessions"], 1, 256)
            access._label(row["default-profile"])
            if row["authentication"] != "mschap2":
                raise ValueError("This concentrator requires MS-CHAPv2")
            if row.get("allowed-addresses") or row["enabled"]:
                _ranges(row, path == PPTP)
            for key in ("local-address", "listen-address"):
                if row.get(key) or row["enabled"]:
                    _address(row.get(key, ""), path == PPTP or key == "local-address")
            if path == PPTP:
                if row["enabled"] and not row["legacy-mode"]:
                    raise ValueError("Enable legacy mode only for an isolated PPTP network")
                continue
            net.number(row["port"], 1, 65535)
            for key in ("certificate", "ca-certificate"):
                if row.get(key) or row["enabled"] and (key == "certificate" or row["verify-client-certificate"]):
                    provider.label(row.get(key, ""))
            algs = row["ciphers"].split(",")
            if (len(set(algs)) != len(algs) or set(algs) - CIPHERS.keys() or row["tls-version"] not in TLS
                    or row["pfs"] != "required"):
                raise ValueError("Select TLS any, only-1.2 or only-1.3 with required PFS and AES-GCM")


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
    listeners = {tables[path][0]["listen-address"] for path in SERVERS if tables[path][0]["enabled"]}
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
    """Generate a distinct local account set for each service under the access lock."""
    row, service = tables[path][0], SERVERS[path]
    if accounts[access.AAA][0]["use-radius"]:
        raise ValueError("Local tunnel service requires PPP local authentication")
    profile = _profile(accounts, row["default-profile"])
    local = row["local-address"]
    if profile.get("local-address") and profile["local-address"] != local:
        raise ValueError("Select a profile with the server's local address")
    if profile.get("idle-timeout"):
        raise ValueError("The selected tunnel server cannot enforce idle timeout")
    sources = _ranges(row, path == PPTP)
    denied = {r["user"] for r in tables[path.removesuffix("/server")] if r["disabled"]}
    users = {}
    for secret in accounts[access.SECRET]:
        if secret["disabled"] or secret["service"] != service or secret["name"] in denied:
            continue
        peer = access._effective(secret, accounts)
        address = _address(peer["remote-address"], True)
        if (address in (local, row["listen-address"]) or any(ip.ip_address(address) in n for n in sources)
                or peer.get("local-address") and peer["local-address"] != local):
            raise ValueError("Give each tunnel user an isolated private peer address outside the transport prefixes")
        for key in ("dns-server", "idle-timeout", "session-timeout"):
            if peer.get(key) and peer.get(key) != profile.get(key):
                raise ValueError("Use the server profile for common tunnel DNS and session timeouts")
        users[secret["name"]] = (secret["password"], address, secret["profile"])
    if not users:
        raise ValueError("Enable a PPP secret with service=" + service + " and a unique private address")
    return profile, users


def pppd_bindings(tables=None):
    if tables is None:
        if not DB.path.exists():
            return {}
        tables = DB.load()
    return {(svc, item["user"]): item for p, svc in BINDINGS.items() if svc in ("l2tp", "pppoe")
            for item in tables[p]}


def guard_pppoe(service, tables=None):
    if any(row.get("service") and row["service"] != service
           for (svc, _), row in pppd_bindings(tables).items() if svc == "pppoe"):
        raise ValueError("PPPoE user binding specifies a different service name")


def guard_access(before, after):
    """Called with access._locked. Never acquire the tunnels lock in reverse order."""
    if not DB.path.exists():
        return
    tables = DB.load()
    for path in SERVERS:
        if tables[path][0]["enabled"] and _authorized(before, tables, path) != _authorized(after, tables, path):
            raise ValueError("Disable the corresponding PPP tunnel server before changing active accounts")
    for client in tables[CLIENT]:
        if not client["disabled"] and _profile(before, client["profile"]) != _profile(after, client["profile"]):
            raise ValueError("Disable the PPTP client before editing its profile")
    for path, service in BINDINGS.items():
        for row in tables[path]:
            if not any(s["name"] == row["user"] and (s["service"] == service or
                       service not in SERVER_FOR and s["service"] == "any") for s in after[access.SECRET]):
                raise ValueError("Remove the PPP user binding before removing or renaming its account")


def _tls(row, folder):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID
    now = datetime.now(timezone.utc)
    leaf = storage._read(CERTS / (row["certificate"] + ".crt"), 131072)
    key = storage._read(CERTS / (row["certificate"] + ".key"), 65536)
    cert = x509.load_pem_x509_certificate(leaf)
    private = serialization.load_pem_private_key(key, password=None)
    if not same_key(cert, private) or not valid_at(cert, now):
        raise ValueError("The SSTP TLS key and current server certificate must match")
    try:
        if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError("Select a server leaf certificate")
    except x509.ExtensionNotFound:
        pass
    try:
        if ExtendedKeyUsageOID.SERVER_AUTH not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            raise ValueError("Select a server authentication certificate")
    except x509.ExtensionNotFound:
        pass
    storage._write(folder / "server.crt", leaf)
    storage._write(folder / "server.key", key)
    lines = ["accept=ssl", "cert-hash-proto=sha256", "ssl-protocol=" + TLS[row["tls-version"]],
             f"ssl-pemfile={folder}/server.crt", f"ssl-keyfile={folder}/server.key",
             "ssl-prefer-server-ciphers=1", "ssl-ciphersuites=" + ":".join(
                 "TLS_AES_256_GCM_SHA384" if alg == "aes256-gcm" else "TLS_AES_128_GCM_SHA256"
                 for alg in row["ciphers"].split(",")), "ssl-ciphers=" + ":".join(
                 "ECDHE-" + kind + "-" + CIPHERS[alg] for alg in row["ciphers"].split(",") for kind in ("RSA", "ECDSA"))]
    if row["verify-client-certificate"]:
        trust = storage._read(CERTS / (row["ca-certificate"] + ".crt"), 131072)
        ca = x509.load_pem_x509_certificate(trust)
        if (not valid_at(ca, now) or trust.count(b"BEGIN CERTIFICATE") != 1
                or not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca):
            raise ValueError("Select exactly one current SSTP client CA")
        storage._write(folder / "client-ca.crt", trust)
        lines.append(f"ssl-ca-file={folder}/client-ca.crt")
    return lines


def _directory(folder):
    folder.mkdir(mode=0o700, exist_ok=True)
    info = folder.lstat()
    if info.st_uid or info.st_mode & 0o077 or not stat.S_ISDIR(info.st_mode):
        raise ValueError("PPP runtime storage must be private and root owned")


def _server_config(path, tables, accounts, folder):
    service = SERVERS[path]
    profile, users = _authorized(accounts, tables, path)
    row = tables[path][0]
    listener = row["listen-address"]
    links = json.loads(net.command("ip", "-j", "-4", "address", "show"))
    if not any(a.get("local") == listener for link in links if "UP" in link["flags"] for a in link.get("addr_info", ())):
        raise ValueError("Select a local listen address on an active interface")
    for link in links:
        for addr in link.get("addr_info", ()):
            network = ip.IPv4Network((addr["local"], addr["prefixlen"]), strict=False)
            if any(ip.ip_address(v[1]) in network for v in users.values()):
                raise ValueError("A tunnel client address overlaps a connected subnet")
    storage._write(folder / "accounts", "".join(
        f"{name} * {value[0]} {value[1]}\n" for name, value in users.items()).encode())
    port = row.get("port", 1723)
    secret = secrets.token_hex(32)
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
        "[chap-secrets]", f"chap-secrets={folder}/accounts", "gw-ip-address=" + row["local-address"],
        "[client-ip-range]", *map(str, _ranges(row, path == PPTP)),
        "[cli]", "tcp=127.0.0.1:" + str(CLI_PORTS[service]), "password=" + secret,
        "[" + service + "]", "bind=" + listener, f"port={port}", "ifname=or" + service + "%d",
        f"ppp-max-mtu={row['max-mtu']}",
    ]
    if path == SSTP:
        lines.extend(_tls(row, folder))
    else:
        lines += ["mppe=require", f"echo-interval={row['keepalive-timeout']}"]
    if profile.get("dns-server"):
        lines += ["[dns]"] + [f"dns{i}={addr}" for i, addr in enumerate(profile["dns-server"].split(","), 1)]
    storage._write(folder / "config", ("\n".join(lines) + "\n").encode())
    return {"ip": listener, "port": port, "service": service, "secret": secret}


def _client_config(row, accounts, folder):
    profile = _profile(accounts, row["profile"])
    iface, target = row["name"], row["connect-to"]
    if (Path("/sys/class/net") / iface).exists() or iface in net.load()["links"]:
        raise ValueError("Select an unused client interface")
    if not Path("/usr/sbin/pptp").is_file():
        raise ValueError("PPTP helper unavailable")
    if profile.get("dns-server"):
        raise ValueError("Use peer DNS or router DNS for a PPTP client")
    # The only value interpolated into pppd's shell command is a canonical
    # numeric address. Credentials live in the private options file only.
    opts = ["nodetach", "noauth", "noipdefault", "hide-password", "noipv6", "lock",
            "refuse-eap", "refuse-pap", "refuse-chap", "refuse-mschap", "require-mppe-128",
            "nodeflate", "nobsdcomp", "lcp-echo-failure 3", f"lcp-echo-interval {row['keepalive-timeout']}",
            f"mtu {row['max-mtu']}", f"mru {row['max-mru']}", f"ifname {iface}",
            f'pty "exec /usr/sbin/pptp {_address(target, True)} --nolaunchpppd"',
            f'user "{row["user"]}"', f'password "{row["password"]}"',
            "defaultroute" if row["add-default-route"] else "nodefaultroute"]
    if row["use-peer-dns"]:
        opts.append("usepeerdns")
    if row["dial-on-demand"]:
        if not profile.get("local-address") or not profile.get("remote-address"):
            raise ValueError("Dial on demand requires profile local and remote addresses")
        opts.extend(["demand", "holdoff 30", "maxfail 0"])
    else:
        opts.append("nopersist")
    if profile.get("local-address") or profile.get("remote-address"):
        opts.append(profile.get("local-address", "") + ":" + profile.get("remote-address", ""))
    for name, param in (("session-timeout", "maxconnect"), ("idle-timeout", "idle")):
        if profile.get(name):
            opts.append(f"{param} {profile[name]}")
    storage._write(folder / "config", ("\n".join(opts + ppp_options(row)) + "\n").encode())
    return {"service": "client"}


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
        if (not re.fullmatch("or" + service + r"\d+", dev) or not re.fullmatch(r"[0-9a-fA-F]{16}", sid)
                or not all(c.isdecimal() for c in (elapsed, rx, tx))):
            continue
        result.append({"interface": dev, "service": service, "user": access._label(user),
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
                if not select.select([fd], [], [], 8)[0]:
                    raise ValueError("Timed out waiting for the selected tunnel daemon")
            finally:
                os.close(fd)
    for name in ("owner", "config", "accounts", "server.key", "server.crt", "client-ca.crt"):
        (folder / name).unlink(missing_ok=True)


def _start(path, row, tables, accounts):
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


def _active(tables):
    return {(p, row[".id"]): row for p in (*SERVERS, CLIENT) for row in tables[p]
            if (row["enabled"] if p in SERVERS else not row["disabled"])}


def _apply(tables, previous):
    before, after = _active(previous), _active(tables)
    for key in before.keys() & after.keys():
        path = key[0]
        if (before[key] != after[key] or path in SERVERS and
                previous[path.removesuffix("/server")] != tables[path.removesuffix("/server")]):
            raise ValueError("Disable the tunnel before changing its active settings and users")
    accounts = access._load()["tables"]
    for path, service in BINDINGS.items():
        if tables[path] == previous[path]:
            continue
        for row in tables[path]:
            if not any(s["name"] == row["user"] and (s["service"] == service or
                    service not in SERVER_FOR and s["service"] == "any") for s in accounts[access.SECRET]):
                raise ValueError("Choose a PPP subscriber for this service")
        if service in ("pppoe", "l2tp"):
            if service == "pppoe":
                import openros_pppoe as ac
                servers = ac.DB.load()[ac.SERVER]
                if servers:
                    guard_pppoe(servers[0]["service-name"], tables)
            access._commit(access._ppp_files(accounts, tables))
    for key in before.keys() - after.keys():
        _stop(_folder(key[0], before[key]))
    for key in after.keys() - before.keys():
        _start(key[0], after[key], tables, accounts)


def active_sessions():
    """Service-owned links used in PPP Active. No address-based guesses."""
    data = DB.load()
    active = {}
    for path, service in SERVERS.items():
        row = data[path][0]
        if row["enabled"]:
            with suppress(OSError, ValueError):
                for session in _sessions(service):
                    active[session["interface"]] = {**session, "local-address": row["local-address"]}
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
            sid = hashlib.sha256(str(owner).encode()).hexdigest()[:16]
            counters = {d + "-bytes": int((Path("/sys/class/net") / dev / "statistics" / (d + "_bytes")).read_text())
                        for d in ("rx", "tx")}
            result = {k: row[k] for k in ("name", "profile", "interface", "uptime", "address", "local-address")}
            result.update({**counters, "user": row["name"], "service": service, "session-id": sid})
            if service == "pppoe":
                import openros_pppoe as ac
                server = ac._enabled(ac.DB.load())
                if not server:
                    continue
                result["service"] = server["service-name"]
                result["actual-interface"] = dev
                result["interface"] = ac.session_port(server, owner)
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
        session = next((s for s in live if s["user"] == row["user"] and not row.get("disabled")
                        and (not row.get("service") or row["service"] == s.get("service"))), None)
        if session:
            live.remove(session)
            item.update({**session, "name": row["name"], "connected": True, "status": "connected",
                         "actual-interface": session.get("actual-interface", session["interface"])})
        results.append(item)
    for session in live:
        token = hashlib.sha256((service + "/" + session["session-id"]).encode()).hexdigest()[:12].upper()
        dev = session.get("actual-interface", session["interface"])
        results.append({**session, ".id": "*" + token, "name": dev, "dynamic": True,
                        "connected": True, "actual-interface": dev, "status": "connected"})
    if service in SERVER_FOR:
        server = tables[SERVER_FOR[service]][0]
        accounts = access._load()["tables"]
        profiles = {a["name"]: a["profile"] for a in accounts[access.SECRET] if a["service"] == service}
        for item in results:
            item["profile"] = profiles.get(item["user"], "")
            if item["connected"]:
                item["local-address"] = server["local-address"]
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
        folder = RUN / service
        reply = _control(folder, _owned(folder), "terminate sid " + row["session-id"] + " soft")
        if reply.strip():
            raise ValueError("The concentrator rejected the session disconnect")
    else:
        dev = row["actual-interface"]
        owner = access.pppd_owner(dev)
        if (not owner or owner[0] != service or
                hashlib.sha256(str(owner).encode()).hexdigest()[:16] != row["session-id"]):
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
                        link = json.loads(net.command("ip", "-j", "-4", "address", "show", "dev", device))[0]
                        addr = next((a["local"] for a in link["addr_info"] if a.get("local")), "")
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
        return DB.change(path, verb, attrs, apply=_apply)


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
