# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""/ip/proxy: an HTTP proxy for the clients of the router, with rules and a shared cache. It is off on a new router.

This module keeps the settings and starts the program. openros_webproxy_server.py does the work, without rights.
The cache of single HTTPS sites is a service of its own, see openros_webcache.py.
"""
import asyncio
from contextlib import suppress
from datetime import datetime
import ipaddress as ip
import json
import os
from pathlib import Path
import pwd
import re
import resource
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import syslog
import time

import openros_network as net
import openros_provider as provider
import openros_storage as storage
import openros_webproxy_server as server

PROXY = "ip/proxy"
ACCESS, DIRECT, CACHE, CONNECTIONS, CONTENTS, INSERTS, LOOKUPS, REFRESHES = [PROXY + "/" + name for name in (
    "access", "direct", "cache", "connections", "cache-contents", "inserts", "lookups", "refreshes")]
GROUPS = {ACCESS: "access", DIRECT: "direct", CACHE: "cache"}
COUNTS = {INSERTS: server.INSERTS, LOOKUPS: server.LOOKUPS, REFRESHES: server.REFRESHES}
FIELDS = "src-address dst-address dst-port local-port dst-host path method action {}?disabled comment !#hits"
RULE = provider.EDIT + " move reset-counters reset-counters-all"
STATS = ("client-connections", "server-connections", "cache-used", *server.TOTALS)
SCHEMAS = {
    PROXY: ("set clear-cache reset-html",
            "?enabled src-address port ?anonymous parent-proxy #parent-proxy-port cache-administrator max-cache-size "
            "#max-cache-object-size ?cache-on-disk cache-path #max-client-connections #max-server-connections max-fresh-time "
            "?serialize-connections ?always-from-cache #cache-hit-dscp !status !uptime !#total-ram-used !note "
            + " ".join("!#" + name for name in STATS)),
    ACCESS: (RULE, FIELDS.format("action-data ")), DIRECT: (RULE, FIELDS.format("")), CACHE: (RULE, FIELDS.format("")),
    CONNECTIONS: ("remove", "!?client !?server !src-address !dst-address !#dst-port !last-protocol !state !#rx-bytes !#tx-bytes"),
    CONTENTS: ("remove", "!uri !#file-size !last-modified !last-accessed"),
    **{path: ("", " ".join("!#" + name for name in names)) for path, names in COUNTS.items()},
}
SINGLE = {PROXY, *COUNTS}
DEFAULTS = {
    PROXY: {"enabled": False, "src-address": "::", "port": "8080", "anonymous": False, "parent-proxy": "::", "parent-proxy-port": 0,
            "cache-administrator": "webmaster", "max-cache-size": "unlimited", "max-cache-object-size": 2048, "cache-on-disk": False,
            "cache-path": "web-proxy", "max-client-connections": 600, "max-server-connections": 600, "max-fresh-time": "3d",
            "serialize-connections": False, "always-from-cache": False, "cache-hit-dscp": 4},
    **{path: {"action": "allow", "disabled": False} for path in GROUPS},
}
RULES = ("The first rule that fits decides, from the top. A ! in front turns a value around. Hosts and paths take * and ?, or a regular "
         "expression after a colon. ")
HINTS = {
    PROXY: "An HTTP proxy for the clients of this router. It listens on every address, so limit who uses it, with the input chain "
           "of the firewall or with Access. Clients with an address outside of the local networks always need a rule in Access. "
           "The proxy never leads to the router itself. Sizes are in KiB. In memory the cache takes at most an eighth of the RAM, "
           "on disk at most half of what is free. One kept page has at most 32 MiB.",
    ACCESS: RULES + "Redirect sends the client to the address in action-data, url-append adds it to the address. A tunnel (CONNECT) to "
            "another port than 443 needs a rule that names its port.",
    DIRECT: RULES + "What is allowed here goes to the server itself, the rest to the parent proxy. Without a parent the list has no effect.",
    CACHE: RULES + "Denied pages are fetched and not kept.",
    CONNECTIONS: "The connections of clients, and those to servers. Removing one closes it.",
    CONTENTS: "What the cache keeps, the latest use last.",
}
RUN = Path("/run/openros-webproxy")
OWNER, STATE, CONTROL = RUN / "owner", RUN / "settings", RUN / "control"
DISK = storage.RW / "webproxy-cache"


# ---- settings ----
def _ports(text):
    ports = [int(part) for part in text.split(",") if re.fullmatch(r"\s*[0-9]{1,5}\s*", part) and 1 <= int(part) <= 65535]
    if len(ports) != text.count(",") + 1 or len(set(ports)) != len(ports) or len(ports) > 16:
        raise ValueError("Use one or more ports, such as 8080,3128")
    return ports


def _seconds(text):
    from openros_script import nanoseconds
    try:
        return nanoseconds(text) // 10**9
    except ValueError:
        raise ValueError("Use a time such as 3d for max-fresh-time") from None


def _within(row, key, low, high):
    if not low <= int(row[key]) <= high:
        raise ValueError(f"value of {key} out of range ({low}..{high})")


def _address(row, key):
    try:
        address = ip.ip_address(row[key])
    except ValueError:
        address = None
    if address is None or getattr(address, "scope_id", None) or address.is_multicast:
        raise ValueError(f"Use an IP address for {key}, or :: for none")


def _validate(tables):
    row = tables[PROXY][0]
    _ports(row["port"])
    for key in ("src-address", "parent-proxy"):
        _address(row, key)
    for key, low, high in (("parent-proxy-port", 0, 65535), ("cache-hit-dscp", 0, 63), ("max-cache-object-size", 1, 2**32 - 1),
                           ("max-client-connections", 1, 2**32 - 1), ("max-server-connections", 1, 2**32 - 1)):
        _within(row, key, low, high)
    if row["max-cache-size"] not in ("none", "unlimited"):
        if not re.fullmatch(r"[0-9]{1,10}", row["max-cache-size"]):
            raise ValueError("Use none, unlimited or a number of KiB for max-cache-size")
        _within(row, "max-cache-size", 1, 2**32 - 1)
    if len(row["cache-administrator"]) > 255:
        raise ValueError("cache-administrator is too long")
    if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,62}", row["cache-path"]):
        raise ValueError("Use a simple name for cache-path. It is a directory on the data disk")
    _seconds(row["max-fresh-time"])
    for path in GROUPS:
        for row in tables[path]:
            _rule(path, row)


def _rule(path, row):
    actions = ("allow", "deny", "redirect", "url-append") if path == ACCESS else ("allow", "deny")
    if row["action"] not in actions:
        raise ValueError("Use one of these actions: " + ", ".join(actions))
    data = row.get("action-data", "")
    if row["action"] in actions[2:]:
        if not re.fullmatch(r"[\x21-\x7e]{1,1024}", data):
            raise ValueError("action-data is needed here, as an address without spaces")
    elif data:
        raise ValueError("action-data goes with the actions redirect and url-append")
    for key in ("src-address", "dst-address", "dst-port", "dst-host", "path", "method"):
        if row.get(key):
            try:
                server.Rule({".id": "", key: row[key]})
            except ValueError as error:
                # A message of the address module repeats the value. The others say what to use.
                why = str(error) if key not in ("src-address", "dst-address") else "Use an address, a prefix or a range"
                raise ValueError(f"{key}: {why}") from None
    if not re.fullmatch(r"!?[0-9]{1,5}", row.get("local-port") or "0") or int((row.get("local-port") or "0").lstrip("!")) > 65535:
        raise ValueError("value of local-port out of range (0..65535)")


def _prepare(path, attrs):
    if path == PROXY:
        # An empty value stands for the usual one.
        attrs.update({key: DEFAULTS[PROXY][key] for key in ("port", "src-address", "parent-proxy", "cache-administrator")
                      if attrs.get(key) == ""})
        if "port" in attrs:
            attrs["port"] = ",".join(map(str, _ports(attrs["port"])))
        if "max-fresh-time" in attrs:
            from openros_engine import compact
            attrs["max-fresh-time"] = compact(_seconds(attrs["max-fresh-time"]) * 10**9)
    else:
        if path == ACCESS and attrs.get("action") in ("allow", "deny"):
            attrs.setdefault("action-data", "")
        if attrs.get("local-port") == "0":
            attrs["local-port"] = ""


DB = provider.Database("webproxy", SCHEMAS, DEFAULTS, {PROXY}, _validate)
validate_settings = DB.validate_settings


# ---- who can reach it ----
# What a rule of the input chain may ask for and still keep strangers out.
LIMITS = {"in-interface", "in-interface-list"}
PLAIN = {".id", "table", "chain", "action", "comment", "disabled", "log", "log-prefix", "reject-with", "protocol", "dst-port", "connection-state"}


def _covers(rule, port):
    """Whether a rule of the firewall is about new connections to a port."""
    protocol, state = rule.get("protocol", "tcp"), rule.get("connection-state", "new")
    if protocol.lstrip("!") not in ("tcp", "6") and not protocol.startswith("!") or protocol in ("!tcp", "!6"):
        return False
    if ("new" in state.lstrip("!").split(",")) == state.startswith("!"):
        return False
    negated, text = server.turned(rule.get("dst-port") or "1-65535")
    with suppress(ValueError):
        return any(low <= port <= high for low, high in server.ports(text)) != negated
    return False


def _guarded(rules, port):
    """Whether the input chain keeps someone away from a port. It is a hint for the administrator, not a protection."""
    for rule in rules:
        if rule.get("chain") != "input" or rule.get("disabled") or not _covers(rule, port):
            continue
        more = {key for key in rule.keys() - PLAIN if rule[key] not in ("", False, None)}
        if rule.get("action", "accept") == "accept" and not more:
            return False
        more -= {key for key in ("src-address", "src-address-list") if str(rule.get(key, "")).startswith("!")}
        if rule.get("action") in ("drop", "reject", "tarpit") and more <= LIMITS:
            return True
    return False


def _firewalls():
    """The rules of the IPv4 firewall, and of the IPv6 one when the router has an address that is known outside."""
    def saved(name, *way):
        try:
            data = json.loads(storage._read(provider.ETC / name))
            for key in way:
                data = data[key]
            return data
        except (FileNotFoundError, KeyError):
            return []
    found = [[rule for rule in saved("firewall.json", "rules") if rule.get("table") != "nat"]]
    with suppress(OSError):
        if any(line.split()[3] == "00" for line in Path("/proc/net/if_inet6").read_text().splitlines()):
            found.append(saved("ipv6.json", "tables", "ipv6/firewall/filter"))
    return found


def note(tables):
    """What the administrator should know, or nothing."""
    row = tables[PROXY][0]
    if not row["enabled"]:
        return ""
    ports = _ports(row["port"])
    rules = [server.Rule(rule) for rule in tables[ACCESS] if not rule["disabled"]]
    stranger = {"dst-host": "www.example.org", "dst-port": 80, "method": "GET", "path": "/", "dst-address": ip.ip_address("198.51.100.1"),
                "local-port": ports[0]}
    for family, chain in zip(("100.127.255.254", "fd00::ffff:ffff"), _firewalls()):
        first = next((rule for rule in rules if rule.fits({**stranger, "src-address": ip.ip_address(family)})), None)
        if (first is None or first.action == "allow") and not all(_guarded(chain, port) for port in ports):
            return "every interface can reach the proxy, neither the firewall nor a rule in Access limits who uses it"
    return ""


def warning():
    with provider.locked(DB.name):
        return note(DB.load())


# ---- the program ----
def _config(tables):
    row = tables[PROXY][0]
    if row["max-cache-size"] == "none":
        limit = 0
    else:
        limit = 1 << 50 if row["max-cache-size"] == "unlimited" else int(row["max-cache-size"]) << 10
        if not row["cache-on-disk"]:
            limit = min(limit, os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") // 8)
    return {"listen": {"ports": _ports(row["port"]), "folder": row["cache-path"] if row["cache-on-disk"] and limit else ""},
            "settings": {key: value for key, value in row.items() if key != ".id"}, "cache-limit": limit,
            "max-fresh": _seconds(row["max-fresh-time"]), "page": _page(), **{name: tables[path] for path, name in GROUPS.items()}}


def _page():
    """The page that the administrator wrote for refusals, or nothing for the built-in one."""
    from openros_files import MAX_FILE, PAGE, load
    try:
        data = load(PAGE)
        if len(data) > MAX_FILE:
            raise ValueError("too large")
        return data.decode()
    except FileNotFoundError:
        return ""
    except (OSError, ValueError):
        syslog.syslog(syslog.LOG_WARNING, f"web proxy: {PAGE} is not used. It must be text of up to {MAX_FILE >> 10} KiB")
        return ""


def _query(op, given=None):
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(8)
            sock.connect(str(CONTROL))
            sock.sendall(json.dumps([op, given]).encode())
            sock.shutdown(socket.SHUT_WR)
            with sock.makefile("rb") as data:
                answer = json.loads(data.read(16 << 20))
    except (ValueError, OSError):
        raise ValueError("The web proxy does not answer") from None
    if "error" in answer:
        raise ValueError(answer["error"])
    return answer["result"]


def _argv():
    return [sys.executable, "-EsB", str(Path(__file__).resolve()), "--worker"]


def _owner():
    """The program that runs, or None. A number that another program has got since then is not taken for it."""
    try:
        saved = json.loads(storage._read(OWNER, 512))
        pid = net.number(saved["pid"], 2, 2**31 - 1)
        proc = Path("/proc") / str(pid)
        if ((proc / "stat").read_text().rsplit(")", 1)[1].split()[19] == saved["birth"]
                and (proc / "cmdline").read_bytes() == b"".join(os.fsencode(arg) + b"\0" for arg in _argv())):
            return saved
    except (FileNotFoundError, ProcessLookupError):
        pass
    return None


def _stop():
    owner = _owner()
    if owner:
        with suppress(ProcessLookupError):
            fd = os.pidfd_open(owner["pid"])
            try:
                if owner == _owner():
                    signal.pidfd_send_signal(fd, signal.SIGTERM)
                    if not select.select([fd], [], [], 4)[0]:
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                        select.select([fd], [], [], 4)
            finally:
                os.close(fd)
    for path in (STATE, OWNER, CONTROL):
        path.unlink(missing_ok=True)


def _folder(name):
    """Make the directory of a cache on the disk, and remove those that are not in use."""
    if DISK.is_dir() and not DISK.is_symlink():
        for other in DISK.iterdir():
            if other.name != name:
                shutil.rmtree(other)
    if not name:
        return
    if not storage.status()["persistent"]:
        raise ValueError("cache-on-disk needs a data disk, and this router has none")
    DISK.mkdir(mode=0o711, exist_ok=True)
    os.chmod(DISK, 0o711)
    folder, account = DISK / name, pwd.getpwnam("nobody")
    folder.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fchown(fd, account.pw_uid, account.pw_gid)
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def _start(config):
    RUN.mkdir(mode=0o700, exist_ok=True)
    info = RUN.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("The runtime directory of the web proxy must be private")
    _folder(config["listen"]["folder"])
    storage._write(STATE, json.dumps(config).encode())
    proc = subprocess.Popen(_argv(), cwd=RUN, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}, umask=0o077, start_new_session=True)
    try:
        birth = Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        net.atomic(OWNER, json.dumps({"pid": proc.pid, "birth": birth}))
        for _ in range(200):
            if proc.poll() is not None:
                break
            if CONTROL.is_socket():
                with suppress(ValueError):
                    _query("status")
                    return
            time.sleep(.05)
        said = proc.stderr.read(65536).decode(errors="replace").strip() if proc.poll() is not None else "no answer"
        if said.startswith("Port "):
            raise ValueError(said)
        syslog.syslog(syslog.LOG_ERR, "web proxy: it did not start: " + said.rpartition("\n")[2][:200])
        raise ValueError("The web proxy did not start. The log says why")
    except Exception:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
        _stop()
        raise
    finally:
        proc.stderr.close()


def _apply(tables, _previous=None):
    """Make the program do what the tables say. It keeps its connections when it needs no new start."""
    if not tables[PROXY][0]["enabled"]:
        _stop()
        return
    config = _config(tables)
    now = json.loads(storage._read(STATE, 16 << 20)) if _owner() and STATE.exists() else None
    if now and now["listen"] == config["listen"]:
        _query("configure", config)
        storage._write(STATE, json.dumps(config).encode())
        return
    _stop()
    try:
        _start(config)
    except Exception:
        if now:
            with suppress(ValueError, OSError):
                _start(now)
        raise
    if said := note(tables):
        syslog.syslog(syslog.LOG_WARNING, "web proxy: " + said)


def follow():
    """The file was put back, by an undo or a restore, or the error page changed."""
    with provider.locked(DB.name):
        _apply(DB.load())


def page_changed():
    """openros_files.py calls this after a change of the error page."""
    if STATE.exists():
        follow()


def boot():
    if DB.path.is_file():
        follow()


def _listeners(ports):
    """The sockets, on every address of the router."""
    found = []
    for port in ports:
        for family, address in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
            try:
                sock = socket.socket(family, socket.SOCK_STREAM)
            except OSError:
                continue  # A kernel without IPv6.
            found.append(sock)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            try:
                sock.bind((address, port))
                sock.listen(256)
            except OSError:
                sys.exit(f"Port {port} is in use by another service")
    return found


def _serve():
    config = json.loads(storage._read(STATE, 16 << 20))
    listen, account = config["listen"], pwd.getpwnam("nobody")
    if account.pw_uid == 0 or account.pw_gid == 0:
        sys.exit("The web proxy needs an account without rights")
    listeners = _listeners(listen["ports"])
    folder = os.open(DISK / listen["folder"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW) if listen["folder"] else None
    control = socket.socket(socket.AF_UNIX)
    control.bind(str(CONTROL))
    most = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (most, most))
    # When memory runs out, this program ends before one that routes.
    Path("/proc/self/oom_score_adj").write_text("500")
    # No request is read before the rights are gone.
    os.setgroups([])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)
    asyncio.run(server.run(server.Proxy(config, folder), listeners, control))


# ---- menus ----
def _moment(value):
    return datetime.fromtimestamp(value).strftime("%Y-%m-%d %H:%M:%S") if value else ""


def _memory(owner):
    text = Path(f"/proc/{owner['pid']}/status").read_text()
    return int(re.search(r"VmRSS:\s+(\d+)", text)[1])


def monitor():
    """The state and the counters of the program. Numbers of bytes are in KiB."""
    owner = _owner()
    if not owner:
        return {"status": "stopped", **dict.fromkeys(STATS, 0), "total-ram-used": 0}
    found = _query("status")
    with suppress(OSError, TypeError):
        found["total-ram-used"] = _memory(owner)
    return {**found, **{key: found[key] >> 10 for key in ("cache-used", "received-from-servers", "sent-to-clients",
                                                          "hits-sent-to-clients")}}


def read(path):
    if path not in SCHEMAS:
        raise ValueError("Unknown web proxy menu")
    running = bool(_owner())
    if path == PROXY:
        with provider.locked(DB.name):
            tables = DB.load()
        return [{**tables[PROXY][0], **monitor(), "note": note(tables)}]
    if path in COUNTS:
        return [{".id": "*1", **(_query(path.rpartition("/")[2]) if running else dict.fromkeys(COUNTS[path], 0))}]
    if path in GROUPS:
        hits = _query("hits", GROUPS[path]) if running else {}
        return [{**row, "hits": hits.get(row[".id"], 0)} for row in DB.read(path)]
    if not running:
        return []
    if path == CONNECTIONS:
        return _query("connections")
    return [{**row, "last-modified": _moment(row["last-modified"]), "last-accessed": _moment(row["last-accessed"])}
            for row in _query("contents")]


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported web proxy operation")
    ident = attrs.get(".id")
    if path in (CONNECTIONS, CONTENTS):
        if not ident:
            raise ValueError("no such item")
        if not _owner():
            raise ValueError("The web proxy is stopped")
        _query("drop" if path == CONNECTIONS else "evict", ident)
        return {".id": ident, "removed": True}
    if verb == "clear-cache":
        with provider.locked(DB.name):
            if _owner():
                _query("clear")
            else:
                _folder("")
        return {}
    if verb == "reset-html":
        import openros_files
        openros_files.save(openros_files.PAGE, server.PAGE.encode())
        return {}
    if verb.startswith("reset-counters"):
        if verb == "reset-counters" and not any(row[".id"] == ident for row in DB.read(path)):
            raise ValueError("no such item")
        if _owner():
            _query("reset", [GROUPS[path], None if verb.endswith("-all") else ident])
        return {}
    if verb == "move":
        row = next((row for row in DB.read(path) if row[".id"] == ident), None)
        if row is None:
            raise ValueError("no such item")
        return DB.change(path, "set", {".id": ident, "disabled": row["disabled"]}, apply=_apply,
                         linked=lambda tables, _, row: _move(tables[path], row, attrs["destination"]))
    return DB.change(path, verb, attrs, prepare=_prepare, apply=_apply, linked=_plain)


def _plain(_tables, _previous, row):
    """A redirect goes to http:// when its address does not say how. The address is kept without it."""
    if row.get("action") == "redirect":
        row["action-data"] = re.sub(r"(?i)\Ahttp://", "", row.get("action-data", ""))


def _move(rows, row, destination):
    target = next((other for other in rows if other[".id"] == destination), None)
    if target is None and destination != "end":
        raise ValueError("no such item")
    if target is not row:
        rows.remove(row)
        rows.insert(len(rows) if target is None else rows.index(target), row)


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    _serve()
