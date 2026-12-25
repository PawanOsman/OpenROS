#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The listeners of /ip service and the settings of /ip ssh.

The file holds only what was set. A router without it runs as management.conf and its certificates say. The servers
written in Python follow the file by themselves: they open and close listening sockets and nothing else, so the
answer to a change goes out and open sessions stay. sshd reads a new configuration, and its sessions are processes
of their own. Management without encryption stays limited to loopback or the explicit opt-in of management.conf.
"""
import copy
import errno
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import ssl
import subprocess
import sys
import syslog
import threading
import time
import zlib

import openros_storage as storage

PATH = Path("/etc/openros/listeners.json")
CERTS = Path("/etc/openros/certs")
SSHD = Path("/run/openros-sshd.conf")
RUN = Path("/run")
KEYS = Path("/etc/openros/authorized_keys")
MANAGEMENT = Path("/etc/openros/management.conf")
LINKS = Path("/sys/class/net")
TABLE = "openros_services"
POLL = .5
MAX_SESSIONS = 20
# name: (item number, port, variable that names another port, program, TLS)
SERVICES = {
    "ftp": (0x1, 21, "", "openros-ftp", False),
    "ssh": (0x4, 22, "", "sshd", False),
    "telnet": (0x0, 23, "", "telnetd", False),
    "www": (0x2, 80, "OPENROS_WEB_PORT", "openros-api", False),
    "www-ssl": (0x6, 443, "OPENROS_WEB_TLS_PORT", "openros-api", True),
    "winbox": (0x8, 8291, "OPENROS_WINBOX_PORT", "openros-winbox", False),
    "api": (0x7, 8728, "OPENROS_ROSAPI_PORT", "openros-rosapi", False),
    "api-ssl": (0x9, 8729, "OPENROS_ROSAPI_TLS_PORT", "openros-rosapi", True),
}
# These send a password in clear text. The first two are off on a new router and have no encrypted form. An administrator
# who enables one accepts that for the network of the management address. The other two need the opt-in of management.conf.
CHOSEN = {"telnet": "Use SSH", "ftp": "Use SFTP, which the SSH service offers"}
PLAIN = {*CHOSEN, "www", "api"}
ACCEPTED = "clear-text"
FACTORY_CERTIFICATE = {"www-ssl": "web", "api-ssl": "api"}
SUPERVISED = {"sshd": "ssh"}
# How the command line of a program ends that is a module and has no name of its own.
SCRIPTS = {"telnetd": r"openros_listeners\.py telnet$", "openros-ftp": r"openros_ftp\.py$"}
# Sockets of the router's other servers, which the listing shows and nobody sets here.
OTHERS = {("udp", 67): (0xE, "dhcp"), ("udp", 68): (0xF, "dhcpclient"), ("tcp", 2000): (0xB, "btest"), ("udp", 5678): (0xD, "discover")}
FORWARDING = {"no": "no", "both": "yes", "local": "local", "remote": "remote"}
CIPHERS = {
    "aes-ctr": ("aes256-ctr", "aes192-ctr", "aes128-ctr"), "aes-gcm": ("aes256-gcm@openssh.com", "aes128-gcm@openssh.com"),
    "aes-cbc": ("aes256-cbc", "aes192-cbc", "aes128-cbc"), "3des-cbc": ("3des-cbc",),
}
STRONG = {
    "Ciphers": ("chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes256-ctr"),
    "MACs": ("hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512", "hmac-sha2-256"),
    "KexAlgorithms": ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
                      "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp521", "ecdh-sha2-nistp384"),
}
# What the SSH server does while nothing is set: keys only, and both directions of forwarding for whoever has one.
SSH = {"ciphers": "auto", "forwarding-enabled": "both", "host-key-size": "2048", "host-key-type": "ed25519",
       "password-authentication": "no", "publickey-authentication-options": "none", "strong-crypto": "false"}
SSH_VALUES = {"forwarding-enabled": set(FORWARDING), "host-key-size": {"2048", "4096", "8192"}, "host-key-type": {"rsa", "ed25519"},
              "password-authentication": {"no", "yes", "yes-if-no-key"},
              "publickey-authentication-options": {"none", "touch-required", "verify-required"},
              "strong-crypto": {"true", "false"}}
NAME = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}")


# ---- settings ----
def validate_settings(data):
    if not isinstance(data, dict) or data.keys() != {"schema", "services", "ssh"} or data["schema"] != 1 or \
            not isinstance(data["services"], dict) or not isinstance(data["ssh"], dict):
        raise ValueError("Invalid service settings")
    for name, row in data["services"].items():
        if name not in SERVICES or not isinstance(row, dict):
            raise ValueError("Unknown management service")
        for key, value in row.items():
            check(name, key, value)
    for key, value in data["ssh"].items():
        check_ssh(key, value)
    ciphers(data["ssh"])
    return data


def check(name, key, value):
    """One property of a service in the spelling the file keeps."""
    if not isinstance(value, str):
        raise ValueError(f"Invalid {key} of the {name} service")
    if key == "disabled" and value in ("true", "false") or key == ACCEPTED and name in CHOSEN and value == "accepted":
        return
    if key in ("port", "max-sessions"):
        if value.isascii() and value.isdecimal() and 1 <= int(value) <= (65535 if key == "port" else 1000):
            return
    elif key == "available-from":
        nets = value.split(",") if value else []
        if len(nets) > 64:
            raise ValueError("Up to 64 networks are supported")
        for net in nets:
            ipaddress.ip_network(net)
        return
    elif key == "vrf" and re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", value):
        return
    elif key in ("certificate", "tls-version") and not SERVICES[name][4]:
        raise ValueError(f"The {name} service has no {key}. It does not use TLS")
    elif key == "certificate" and NAME.fullmatch(value) or key == "tls-version" and value in ("any", "only-1.2"):
        return
    raise ValueError(f"Invalid {key} of the {name} service")


def check_ssh(key, value):
    if key == "ciphers" and isinstance(value, str):
        words = value.split(",")
        if "null" in words:
            raise ValueError("The SSH server always encrypts. It has no null cipher")
        if len(words) == len(set(words)) and (value == "auto" or set(words) <= CIPHERS.keys()):
            return
        raise ValueError("Choose auto, or some of " + ", ".join(CIPHERS))
    if key == "host-key-size" and value in ("1024", "1536"):
        raise ValueError("SSH clients reject host keys that short. Use 2048 bits or more")
    if key not in SSH_VALUES or value not in SSH_VALUES[key]:
        raise ValueError(f"Invalid {key} of the SSH server")


def settings():
    try:
        data = storage._read(PATH)
    except FileNotFoundError:
        return {"schema": 1, "services": {}, "ssh": {}}
    return validate_settings(json.loads(data))


def _keep(data):
    validate_settings(data)
    storage._write(PATH, json.dumps(data, sort_keys=True, separators=(",", ":")).encode())


def management():
    """(listen address, whether clear text is allowed on it)."""
    from openros_management import management_config
    config = management_config(MANAGEMENT)
    listen = ipaddress.IPv4Address(config.get("OPENROS_LISTEN", "127.0.0.1"))
    return listen, listen.is_loopback or config.get("OPENROS_ALLOW_INSECURE_LAN") == "1"


def pair(name):
    return CERTS / f"{name}.crt", CERTS / f"{name}.key"


def usual(name, plain):
    """The settings of a service nobody changed."""
    _, port, variable, program, secure = SERVICES[name]
    row = {"port": os.environ.get(variable, "") or str(port), "available-from": "", "vrf": "main", "max-sessions": str(MAX_SESSIONS),
           "disabled": "true" if name in CHOSEN or name in PLAIN and not plain else "false"}
    if name == "ssh":
        # sshd counts sign-ins under way and not sessions, so there is no limit until one is set.
        del row["max-sessions"]
    if secure:
        own = FACTORY_CERTIFICATE[name]
        ready = all(path.is_file() for path in pair(own))
        row.update({"certificate": own if ready else "none", "tls-version": "any", "disabled": "false" if ready else "true"})
    return row


def merged(data=None):
    data = settings() if data is None else data
    plain = management()[1]
    return {name: {**usual(name, plain), **data["services"].get(name, {})} for name in SERVICES}


def blocked(name, row, plain):
    """Why an enabled service cannot listen, or None."""
    if name in CHOSEN and not plain and row.get(ACCEPTED) != "accepted":
        return (f"The {name} service was on at the loopback address only, or a backup brought it. It sends passwords in clear "
                f"text, so nothing opens it on the network until somebody disables and enables it here. {CHOSEN[name]}")
    if name in PLAIN and name not in CHOSEN and not plain:
        return (f"The {name} service sends the password in clear text. Outside the loopback address that needs the explicit "
                f"opt-in OPENROS_ALLOW_INSECURE_LAN=1 in management.conf. Use {name}-ssl with a certificate")
    if SERVICES[name][4]:
        if row["certificate"] == "none":
            return f"The {name} service needs a certificate"
        if not all(path.is_file() for path in pair(row["certificate"])):
            return f"There is no certificate {row['certificate']} with a private key"
    return None


def exposed(name, row, listen=None):
    """Whether one of the services that only an administrator opens is on and sends passwords over a network."""
    listen = listen or management()[0]
    return name in CHOSEN and row["disabled"] == "false" and not listen.is_loopback


def plan(program, rows=None):
    """What a program should listen on: {service: (address, port, VRF)}, with the services that can."""
    listen, plain = management()
    rows = merged() if rows is None else rows
    return {name: (str(listen), int(row["port"]), row["vrf"]) for name, row in rows.items()
            if SERVICES[name][3] == program and row["disabled"] == "false" and not blocked(name, row, plain)}


def warning(name, row, listen, plain):
    """What to say about a service that is on and sends passwords over a network. None about any other."""
    if exposed(name, row, listen):
        return blocked(name, row, plain) or f"Passwords go over the network in clear text. {CHOSEN[name]}"
    return None


def restored(raw):
    """The settings from a backup. Whoever restores it did not enable a service, so telnet and ftp stay closed on the
    network until somebody does."""
    data = json.loads(raw)
    names = [name for name, row in data["services"].items() if row.pop(ACCEPTED, None)]
    if not names:
        return raw
    syslog.syslog(syslog.LOG_WARNING, f"account: the backup had {' and '.join(sorted(names))} open on the network, in clear text. "
                  "That stays closed until somebody disables and enables it in /ip service")
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


# ---- the servers written in Python ----
def bind(address, port, vrf):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if vrf != "main":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, vrf.encode() + b"\0")
        sock.bind((address, port))
        sock.listen(16)
        sock.setblocking(False)
    except BaseException:
        sock.close()
        raise
    return sock


def tls(row):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if row["tls-version"] == "only-1.2":
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(*map(str, pair(row["certificate"])))
    from openros_certificates import complete
    complete(context, row["certificate"])
    return context


class Door:
    """One listening socket with the rules of its service."""

    def __init__(self, spec):
        self.spec, self.socket = spec, bind(*spec)

    def rule(self, row, context):
        self.context, self.limit = context, int(row["max-sessions"])
        self.networks = [ipaddress.ip_network(net) for net in row["available-from"].split(",") if net]

    def admits(self, address):
        if not self.networks:
            return True
        address = ipaddress.ip_address(address)
        return any(address.version == net.version and address in net for net in self.networks)


class Listeners:
    def __init__(self, program, start):
        self.program, self.start = program, start
        self.doors, self.busy, self.lock = {}, {}, threading.Lock()
        self.seen = self.waiting = self.said = None

    def say(self, text):
        # A listener that waits for its address or certificate tries again and again. The log needs that once.
        if text != self.said:
            print(f"{self.program}: {text}", file=sys.stderr, flush=True)
        self.said = text

    @property
    def mark(self):
        return RUN / f"openros-listeners.{self.program}"

    def stamp(self):
        """What the listeners depend on. A change of any of these files is taken over."""
        files = [PATH, MANAGEMENT]
        for name in FACTORY_CERTIFICATE:
            files += pair(FACTORY_CERTIFICATE[name])
        for door in (self.rows or {}).values():
            if door.get("certificate", "none") != "none":
                files += pair(door["certificate"])
        marks = []
        for path in files:
            try:
                info = path.stat()
                marks.append((str(path), info.st_ino, info.st_mtime_ns, info.st_size))
            except OSError:
                marks.append((str(path),))
        return marks

    rows = None

    def follow(self):
        """Bring the sockets in step with the settings. A new socket opens before the old one closes, and the old one
        stays when that fails, so a wrong setting never leaves the router without its listener."""
        seen = self.stamp()
        if seen == self.seen and not self.waiting:
            return
        rows = merged()
        wanted = plan(self.program, rows)
        self.waiting = False
        try:
            contexts = {name: tls(rows[name]) if SERVICES[name][4] else None for name in wanted}
        except (OSError, ValueError) as exc:
            # No socket changes, so a damaged certificate never leaves clear text as the only way in.
            self.say(f"a certificate cannot be used, no listener was opened or changed ({exc})")
            self.waiting = True
            return
        for name in list(self.doors):
            if name not in wanted:
                self.doors.pop(name).socket.close()
        for name, spec in wanted.items():
            door = self.doors.get(name)
            try:
                fresh = door if door and door.spec == spec else self.replaced(door, spec)
            except OSError as exc:
                self.say(f"{name} cannot listen on {spec[0]}:{spec[1]} ({exc})")
                self.waiting = True
                continue
            fresh.rule(rows[name], contexts[name])
            if door and fresh is not door:
                door.socket.close()
            self.doors[name] = fresh
        self.rows = {name: rows[name] for name in wanted}
        self.seen = self.stamp()
        if not self.waiting:
            self.said = None
            # Whoever made the change waits for this: which file the listeners now follow.
            storage._write(self.mark, version(seen).encode())

    @staticmethod
    def replaced(door, spec):
        try:
            return Door(spec)
        except OSError as exc:
            if exc.errno != errno.EADDRINUSE or door is None or door.spec[1:] != spec[1:]:
                raise
        # The same port at another address, such as one address in place of all of them. The two cannot be open together.
        door.socket.close()
        try:
            return Door(spec)
        except OSError:
            door.socket = bind(*door.spec)
            raise

    def accept(self, name):
        door = self.doors[name]
        try:
            connection, address = door.socket.accept()
        except BlockingIOError:
            return
        except OSError as exc:
            if exc.errno in (errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM):
                time.sleep(.1)
            return
        with self.lock:
            if not door.admits(address[0]) or self.busy.get(name, 0) >= door.limit:
                connection.close()
                return
            self.busy[name] = self.busy.get(name, 0) + 1
        left = threading.Event()

        def done():
            with self.lock:
                if not left.is_set():
                    left.set()
                    self.busy[name] -= 1
        connection.setblocking(True)
        try:
            self.start(connection, address, door.context, done)
        except Exception:
            connection.close()
            done()

    def run(self):
        again = 0
        while True:
            now = time.monotonic()
            if now >= again:
                try:
                    self.follow()
                except (OSError, ValueError) as exc:
                    if self.seen is None:
                        raise
                    self.say(f"the new settings cannot be used, so the old ones stay ({exc})")
                again = now + (POLL if not self.waiting else 4 * POLL)
            if not self.doors and not self.waiting and not any(self.busy.values()):
                # Whoever enables a service starts its program again.
                plain, rows = management()[1], merged()
                self.say("nothing to serve, so it ends. " + ". ".join(
                    f"{name}: " + (blocked(name, rows[name], plain) or "disabled") for name in rows if SERVICES[name][3] == self.program))
                return
            poll = select.poll()
            names = {}
            for name, door in self.doors.items():
                poll.register(door.socket, select.POLLIN)
                names[door.socket.fileno()] = name
            for number, _ in poll.poll(max(0, again - time.monotonic()) * 1000):
                self.accept(names[number])


def version(stamp=None):
    """Which file of settings is in place."""
    if stamp is None:
        try:
            info = PATH.stat()
            return f"{info.st_ino} {info.st_mtime_ns} {info.st_size}"
        except OSError:
            return "none"
    return " ".join(map(str, stamp[0][1:])) or "none"


def serve(program, start):
    """Serve the services of one program, by their settings, until none is left and nobody is connected.
    start(connection, address, context, done) begins a session without waiting for it. The session calls done() at its end."""
    Listeners(program, start).run()


# ---- telnet ----
def telnet_session(connection, address, context, done):
    import openros_telnet

    def run():
        try:
            openros_telnet.serve(connection, address[0])
        finally:
            done()
    threading.Thread(target=run, daemon=True).start()


# ---- SSH ----
def ciphers(row):
    """The ciphers sshd is told to use, or none for its own choice."""
    strong, chosen = row.get("strong-crypto") == "true", row.get("ciphers", "auto")
    if chosen == "auto":
        return STRONG["Ciphers"] if strong else ()
    found = [cipher for word in chosen.split(",") for cipher in CIPHERS[word] if not strong or cipher in STRONG["Ciphers"]]
    if any(not any(cipher in found for cipher in CIPHERS[word]) for word in chosen.split(",")):
        raise ValueError("Strong crypto works with aes-gcm and aes-ctr only. Choose these or auto")
    return found


def keys_installed():
    try:
        return any(line.strip() and not line.lstrip().startswith("#") for line in KEYS.read_text().splitlines())
    except OSError:
        return False


def sshd_config(data=None):
    """The configuration of the SSH server, or None while the service is disabled."""
    data = settings() if data is None else data
    rows, ssh = merged(data), data["ssh"]
    spec = plan("sshd", rows).get("ssh")
    if spec is None:
        return None
    address, port, vrf = spec
    lines = [f"ListenAddress {address}:{port}" + (f" rdomain {vrf}" if vrf != "main" else ""),
             f"AuthorizedKeysFile {KEYS}"]
    password = ssh.get("password-authentication", "no")
    if password == "yes" or password == "yes-if-no-key" and not keys_installed():
        # The administrator is the only account that signs in over SSH.
        lines += ["PasswordAuthentication yes", "PermitRootLogin yes"]
    if "forwarding-enabled" in ssh:
        lines += [f"{word} {FORWARDING[ssh['forwarding-enabled']]}" for word in ("AllowTcpForwarding", "AllowStreamLocalForwarding")]
    if ssh.get("publickey-authentication-options", "none") != "none":
        lines.append("PubkeyAuthOptions " + ssh["publickey-authentication-options"])
    if chosen := ciphers(ssh):
        lines.append("Ciphers " + ",".join(chosen))
    if ssh.get("strong-crypto") == "true":
        lines += [f"{word} {','.join(STRONG[word])}" for word in ("MACs", "KexAlgorithms")]
    if "host-key-type" in ssh:
        lines.append(f"HostKey /etc/ssh/ssh_host_{ssh['host-key-type']}_key")
    # sshd takes the first value it finds, so what is set comes before the image's own settings.
    return "\n".join(lines + ["Include /etc/ssh/sshd_config"]) + "\n"


def nft_rules(data=None):
    """The packet rules for what sshd does not limit itself: who may connect, and how many."""
    rows = merged(data)
    row, spec = rows["ssh"], plan("sshd", rows).get("ssh")
    # An empty table that is made and deleted removes the old one, whether there was one or not.
    text = f"table inet {TABLE}\ndelete table inet {TABLE}\n"
    if spec is None or not row["available-from"] and "max-sessions" not in row:
        return text
    port = f"tcp dport {spec[1]}"
    networks = [ipaddress.ip_network(net) for net in row["available-from"].split(",") if net]
    rules = []
    if networks:
        for version, word, family in ((4, "ip", "ipv4"), (6, "ip6", "ipv6")):
            mine = list(ipaddress.collapse_addresses(net for net in networks if net.version == version))
            match = f"{word} saddr != {{ {', '.join(map(str, mine))} }}" if mine else f"meta nfproto {family}"
            rules.append(f"{match} {port} reject with tcp reset")
    if "max-sessions" in row:
        rules.append(f"{port} ct state new ct count over {row['max-sessions']} reject with tcp reset")
    return text + "\n".join([f"table inet {TABLE} {{", "chain input {", "type filter hook input priority -5; policy accept;",
                             *rules, "}", "}", ""])


def limit(data=None):
    before = subprocess.run(["nft", "list", "table", "inet", TABLE], capture_output=True, text=True, timeout=10)
    rules = nft_rules(data)
    if before.returncode and "chain" not in rules:
        return
    done = subprocess.run(["nft", "-f", "-"], input=rules, capture_output=True, text=True, timeout=10)
    if done.returncode:
        raise ValueError("The limits of the SSH service could not be set")


def host_key(kind, size="2048"):
    """Make the host key of the chosen kind when the router has none."""
    path = Path(f"/etc/ssh/ssh_host_{kind}_key")
    if not path.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", kind, *(["-b", size] if kind == "rsa" else []), "-N", "", "-f", str(path)],
                       check=True, capture_output=True, timeout=60)


def test_sshd(data):
    """Let sshd read a configuration before it replaces the one in use."""
    text = sshd_config(data)
    if text is None:
        return
    if "host-key-type" in data["ssh"]:
        host_key(data["ssh"]["host-key-type"], data["ssh"].get("host-key-size", "2048"))
    trial = SSHD.with_suffix(".new")
    try:
        storage._write(trial, text.encode())
        done = subprocess.run(["/usr/sbin/sshd", "-t", "-f", str(trial)], capture_output=True, text=True, timeout=10)
    finally:
        trial.unlink(missing_ok=True)
    if done.returncode:
        raise ValueError("The SSH server does not take these settings")


def prepare_ssh():
    """Write what sshd reads when it starts or reloads. Return whether it should run."""
    data = settings()
    text = sshd_config(data)
    limit(data)
    if text is None:
        SSHD.unlink(missing_ok=True)
        return False
    if "host-key-type" in data["ssh"]:
        host_key(data["ssh"]["host-key-type"], data["ssh"].get("host-key-size", "2048"))
    if not SSHD.exists() or SSHD.read_text() != text:
        storage._write(SSHD, text.encode())
    return True


def refresh_ssh():
    """The administrator's keys changed. A password is taken only while there is none, where that was chosen."""
    if settings()["ssh"].get("password-authentication") == "yes-if-no-key" and running("sshd"):
        prepare_ssh()
        _reload_sshd()


def _reload_sshd():
    # Only the listener has this name. A session is a process of its own and stays.
    subprocess.run(["pkill", "-HUP", "-x", "sshd"], capture_output=True, timeout=5)


# ---- running programs ----
def _pattern(program):
    if program == "sshd":
        return ["-x", "sshd"]
    return ["-f", SCRIPTS.get(program) or r"^[^ ]*python3 .*/" + re.escape(program) + "( |$)"]


def running(program):
    return subprocess.run(["pgrep", *_pattern(program)], capture_output=True, timeout=5).returncode == 0


def launch(program):
    name = SUPERVISED.get(program, program)
    # A supervisor that waits before its next try would start a second one later.
    subprocess.run(["pkill", "-f", "/etc/openros/supervise " + name + "$"], capture_output=True, timeout=5)
    subprocess.Popen(["/etc/openros/supervise", name], start_new_session=True, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})


def apply(programs=None):
    """Bring the running programs in step with the settings, without waiting for them."""
    rows = merged()
    for program in programs or ("sshd", "openros-api", "openros-rosapi", "openros-winbox", "telnetd", "openros-ftp"):
        wanted, up = plan(program, rows), running(program)
        if program == "sshd":
            prepare_ssh()
            if up and wanted:
                _reload_sshd()
            elif up:
                subprocess.run(["pkill", "-TERM", "-x", "sshd"], capture_output=True, timeout=5)
        if wanted and not up:
            launch(program)


def ready():
    """A service that nobody changed is on as soon as its usual certificate is there. A program that is running sees
    that by itself, and one that had nothing to serve has ended."""
    rows = merged()
    for program in {SERVICES[name][3] for name in FACTORY_CERTIFICATE}:
        if plan(program, rows) and not running(program):
            launch(program)


def sockets():
    """The router's own TCP and UDP sockets: (protocol, state, local address, local port, remote, process name, pid)."""
    done = subprocess.run(["ss", "-Htunap"], capture_output=True, text=True, timeout=10)
    found, names = [], {}
    for line in done.stdout.splitlines():
        parts = line.split()
        owner = re.search(r'\("([^"]+)",pid=(\d+)', line)
        if len(parts) < 6 or not owner:
            continue
        name, pid = owner.groups()
        if name.startswith("python"):
            # The programs written in Python share one process name. The script tells them apart.
            if pid not in names:
                names[pid] = _script(pid) or name
            name = names[pid]
        address, _, port = parts[4].rpartition(":")
        if port.isdecimal():
            found.append((parts[0], parts[1], address.partition("%")[0].strip("[]").removeprefix("::ffff:"), int(port),
                          re.sub(r"\[(?:::ffff:)?([^]]*)\]", r"\1", parts[5]), name, int(pid)))
    return found


def _script(pid):
    try:
        words = Path("/proc", pid, "cmdline").read_text(errors="replace").split("\0")
    except OSError:
        return None
    if any(word.endswith("/openros_listeners.py") for word in words):
        return "telnetd"
    if any(word.endswith("/openros_ftp.py") for word in words):
        return "openros-ftp"
    return next((Path(word).name for word in words if "/openros-" in word), None)


def open_ports(found=None):
    return {(row[5], row[3]) for row in (sockets() if found is None else found) if row[0] == "tcp" and row[1] == "LISTEN"}


def settle(program, timeout=6):
    """Wait until a program listens as the settings say. Return whether it does."""
    wanted, until = {spec[1] for spec in plan(program).values()}, time.monotonic() + timeout

    def ready():
        if {port for owner, port in open_ports() if owner == program} != wanted:
            return False
        # The ports can be right while the networks, the limit or the certificate are still the old ones.
        mark = RUN / f"openros-listeners.{program}"
        return program == "sshd" or not wanted or mark.exists() and mark.read_text() == version()
    while not ready():
        if time.monotonic() >= until:
            return False
        time.sleep(.1)
    return True


# ---- changes ----
def _others_port(name, rows, plain):
    row = rows[name]
    for other, there in rows.items():
        if other != name and there["disabled"] == "false" and not blocked(other, there, plain) and \
                (there["port"], there["vrf"]) == (row["port"], row["vrf"]):
            raise ValueError(f"The {other} service uses port {row['port']}")


def _test(name, rows, before):
    """Refuse what would leave an enabled service without a listener."""
    listen, plain = management()
    row = rows[name]
    if row["vrf"] != "main" and row != before[name] and not (LINKS / row["vrf"]).is_dir():
        raise ValueError(f"input does not match any value of vrf ({row['vrf']})")
    if row["disabled"] == "true":
        return
    reason = blocked(name, row, plain)
    if reason and (name in PLAIN or row.get("certificate", "none") != "none"):
        # A TLS service without a certificate can be enabled and is shown as invalid, as on the original.
        raise ValueError(reason)
    if reason:
        return
    if SERVICES[name][4]:
        try:
            tls(row)
        except (OSError, ValueError):
            raise ValueError(f"The certificate {row['certificate']} cannot be used by a server") from None
    _others_port(name, rows, plain)
    spec = (str(listen), int(row["port"]), row["vrf"])
    if spec == plan(SERVICES[name][3], before).get(name):
        return
    try:
        bind(*spec).close()
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE and any(spec[1] == int(there["port"]) and there["disabled"] == "false"
                                                 and SERVICES[other][3] == SERVICES[name][3] for other, there in before.items()):
            # The program itself still holds the port and closes it with this change.
            return
        if exc.errno == errno.EADDRINUSE:
            raise ValueError(f"Port {spec[1]} is in use by another service") from None
        if exc.errno == errno.EADDRNOTAVAIL and spec[2] != "main":
            raise ValueError(f"The management address {listen} does not belong to an interface of {spec[2]}") from None
        raise ValueError(f"The router cannot listen on {listen}:{spec[1]}") from None


def _change(words, programs, edit):
    import openros_provider as provider
    import openros_safemode as safe
    import openros_sections as sections
    with safe.guard(words), provider.locked("listeners"):
        existed, before = PATH.exists(), settings()
        data = copy.deepcopy(before)
        edit(data, before)
        if data == before:
            return
        _keep(data)
        try:
            apply(programs)
            late = [program for program in programs if not settle(program)]
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            late, reason = programs, str(exc) if isinstance(exc, ValueError) else "The service did not start"
        else:
            reason = "The service did not take the new settings, so the old ones were put back"
        if late:
            if existed:
                _keep(before)
            else:
                PATH.unlink(missing_ok=True)
            apply(programs)
            raise ValueError(reason)
        os.sync()
        sections.remember_native(words)


def change(name, values):
    """Set properties of a service. None puts a property back to what a new router has. Returns what to say about that."""
    if name not in SERVICES:
        raise ValueError("The router keeps this entry itself")
    program = SERVICES[name][3]

    def edit(data, before):
        row = data["services"].setdefault(name, {})
        base = usual(name, management()[1])
        for key, value in values.items():
            if value is None:
                row.pop(key, None)
                continue
            check(name, key, value)
            row[key] = value
            if key not in ("disabled", "certificate") and value == base.get(key):
                del row[key]
        if row.get("disabled") != "false":
            row.pop(ACCEPTED, None)
        elif "disabled" in values and exposed(name, row):
            row[ACCEPTED] = "accepted"
        if not row:
            del data["services"][name]
        _test(name, merged(data), merged(before))
        if name == "ssh":
            test_sshd(data)
    was = merged()[name]
    _change(["ip", "service", "set"], [program], edit)
    row = merged()[name]
    about = warning(name, row, *management()) if any(row[key] != was[key] for key in ("disabled", "port", "vrf")) else None
    if about and row.get(ACCEPTED):
        # The log leaves out a line with the word password.
        syslog.syslog(syslog.LOG_WARNING, f"account: the {name} service is open on port {row['port']}. Everything goes over the "
                      f"network in clear text, also what users sign in with. {CHOSEN[name]}")
    return about


def change_ssh(values):
    def edit(data, before):
        for key, value in values.items():
            if value is not None:
                check_ssh(key, value)
            # Once there are keys of both kinds, the usual kind is a choice as well. Without one sshd offers them all.
            if value is None or value == SSH[key] and key != "host-key-type":
                data["ssh"].pop(key, None)
            else:
                data["ssh"][key] = value
        ciphers(data["ssh"])
        test_sshd(data)
    _change(["ip", "ssh", "set"], ["sshd"], edit)


# ---- listing ----
def rows():
    """The services, and what is connected to them or listens beside them, in the order of their ports."""
    found, listing = sockets(), []
    ports, (listen, plain) = open_ports(found), management()
    data = settings()
    for name, row in merged(data).items():
        about = warning(name, row, listen, plain)
        row.pop(ACCEPTED, None)
        number, _, _, program, secure = SERVICES[name]
        broken = row["disabled"] == "false" and (program, int(row["port"])) not in ports
        listing.append({**row, "_id": f"*{number:X}", "_key": name, "name": name, "proto": "tcp", "dynamic": "false",
                        "invalid": "true" if broken or secure and row["certificate"] == "none" else "false",
                        "_usual": usual(name, plain), "_program": program, **({".about": about} if about else {})})
    owners = {}
    for row in listing:
        owners.setdefault(row["_program"], []).append((row["name"], int(row["port"])))
    seen = set()
    for proto, state, address, port, remote, owner, _ in found:
        other = OTHERS.get((proto, port))
        if other and state in ("LISTEN", "UNCONN") and other not in seen:
            seen.add(other)
            listing.append({"_id": f"*{other[0]:X}", "_key": other[1], "name": other[1], "port": str(port), "proto": proto,
                            "dynamic": "true", "disabled": "false", "invalid": "false", "_usual": {}})
        owner = "sshd" if owner in ("sshd-session", "sshd-auth") else owner
        if proto == "tcp" and state == "ESTAB" and owner in owners and owner and (address, port, remote) not in seen:
            seen.add((address, port, remote))
            # After a change of the port, an older session is still on the old one.
            name = next((name for name, at in owners[owner] if at == port), owners[owner][0][0])
            number = 0x1000000 | zlib.crc32(f"{address} {port} {remote}".encode()) >> 8
            listing.append({"_id": f"*{number:X}", "_key": f"{name} {remote}", "name": name, "port": str(port), "proto": "tcp",
                            "local": address, "remote": remote, "connection": "true", "dynamic": "true", "disabled": "false",
                            "invalid": "false", "_usual": {}})
    return sorted(listing, key=lambda row: (int(row["port"]), row.get("connection", ""), int(row["_id"][1:], 16)))


def ssh_row():
    return {**SSH, **settings()["ssh"]}


if __name__ == "__main__":
    if sys.argv[1:] == ["ssh"]:
        prepare_ssh()
    elif sys.argv[1:] == ["telnet"]:
        # A shell that starts a program in the background makes it ignore these. The terminals of the service need them.
        for number in (signal.SIGINT, signal.SIGQUIT):
            signal.signal(number, signal.SIG_DFL)
        serve("telnetd", telnet_session)
    else:
        sys.exit("usage: openros_listeners.py ssh|telnet")
