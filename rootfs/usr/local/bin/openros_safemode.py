#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""One session's rollback point. The other sessions may change the router too, and their changes go back with its own.

A snapshot covers managed networking, firewall and identity. Every other change of the command engine is taken
back through the history of changes (openros_journal), and a change neither of them can take back is refused.

All normal CLI dispatchers share a read lock. Beginning, committing and undoing
a transaction take the exclusive lock, so an in-flight command cannot straddle
a snapshot or a restore. The persistent encrypted snapshot is the commit record.
"""
from __future__ import annotations

import atexit
import base64
from contextlib import contextmanager
from contextvars import ContextVar
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import time

import openros_storage as storage

ENV = "OPENROS_SAFE_OWNER"
# The process whose end is the end of the session.
KEEPER = "OPENROS_SAFE_KEEPER"
# Shows that a command belongs to a rollback, which holds the lock already.
ROLLING = "OPENROS_SAFE_ROLLBACK"
OWNER = Path("/run/openros-safe-owner")
_session = ContextVar("safe_owner", default=None)
_rolling = ContextVar("safe_rollback", default=None)
AAD = b"OpenROS Safe Mode v1"
# engine.json holds the comments and item ids of the command engine's menus.
PROTECTED = {"openros/config.json", "openros/engine.json", "openros/firewall.json", "openros/network.json",
             "openros/listeners.json", "openros/note.txt", "openros/note.json", "openros/redundancy.json",
             "openros/script-events.json", "openros/webproxy.json"}
# The tables of sections.json that belong to a bridge. The rest of that file is other menus', and stays as it is.
SECTIONS = "openros/sections.json"
POLICIES, MEMBERS = TABLES = ("interface/bridge/settings", "interface/bridge/vlan")


def new_owner():
    return secrets.token_hex(32)


@contextmanager
def session(token):
    previous = _session.set(token)
    try:
        yield
    finally:
        _session.reset(previous)


def join(token):
    """This program is a session of its own from now on. Its end takes back what Safe Mode covers."""
    _session.set(token)
    atexit.register(disconnect, token)


def environment():
    from openros_journal import environment as journal
    env = {**os.environ, **journal()}
    if (token := _session.get()) is not None:
        env[ENV], env[KEEPER] = token, str(os.getpid())
    if (key := _rolling.get()) is not None:
        env[ROLLING] = key
    return env


def rolling():
    """True in the rollback itself and in the commands it runs."""
    key = _rolling.get() or os.environ.get(ROLLING)
    if not key:
        return False
    try:
        return secrets.compare_digest(json.loads(storage._read(OWNER, 1024)).get("rolling", ""), _digest(key))
    except (OSError, ValueError):
        return False


@contextmanager
def _rollback(owner):
    """The commands in this block may change the router though Safe Mode is on and its lock is held."""
    key = new_owner()
    storage._write(OWNER, json.dumps(dict(owner, failed=True, rolling=_digest(key))).encode())
    token = _rolling.set(key)
    try:
        yield
    finally:
        _rolling.reset(token)
        storage._write(OWNER, json.dumps(dict(owner, failed=True)).encode())


def _digest(token):
    if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{64}", token):
        raise ValueError("Invalid Safe Mode session")
    return hashlib.sha256(token.encode()).hexdigest()


def _owned(owner, token):
    return bool(token and owner and secrets.compare_digest(owner["digest"], _digest(token)))


def _snapshot():
    return storage.RW / ".safe-mode"


@contextmanager
def _lock(exclusive=False, timeout=None):
    # Use the volume directory itself so there is no removable lockfile and
    # nested CLI invocations (including scripts) can hold concurrent reads.
    fd = os.open(storage.RW, os.O_DIRECTORY | os.O_RDONLY)
    try:
        mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        if timeout is None:
            fcntl.flock(fd, mode)
        else:
            until = time.monotonic() + timeout
            while True:
                try:
                    fcntl.flock(fd, mode | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= until:
                        raise ValueError("Another command is running, retry Safe Mode")
                    time.sleep(.05)
        yield
    finally:
        os.close(fd)


def _owner():
    if not _snapshot().exists():
        return None
    if not OWNER.exists():
        raise ValueError("Safe Mode recovery pending, reboot required")
    return json.loads(storage._read(OWNER, 1024))


def _status(owner, token):
    return {"active": bool(owner), "owned": _owned(owner, token),
            "reboot_required": bool(owner and owner.get("failed"))}


def own():
    """The session of this program, or of the one that started it."""
    return _session.get() or os.environ.get(ENV)


def status(token=None):
    if not _snapshot().exists() or rolling():
        return _status(None, token)
    with _lock():
        return _status(_owner(), token or own())


def holder():
    """Who has Safe Mode: the id of its lease, the user and the kind of the session. None when nobody has."""
    if not _snapshot().exists():
        return None
    with _lock():
        owner = _owner()
    return owner and {"id": owner.get("id", 0), "user": owner.get("user", ""), "owner": owner.get("via", "")}


# Match complete read commands, not the presence of a "print" token. A print
# argument on a mutation must never confer permission to write.
READ = re.compile(
    r"(?:help|version|--help|(?:service|routing|user|storage|container|log|queue(?: simple)?) print"
    r"|system (?:identity|resource|package(?: bundles| components| update)?|sections|routerboard|health|license|clock|storage|note|ntp|backup|"
    r"scheduler|script(?: environment| job)?)(?: print)?"
    r"|interface(?: (?:ethernet|bridge|bridge port|vlan|wireguard|wireguard peers))? print"
    r"|ip (?:address|route|arp|dns(?: static)?|dhcp-client(?: option)?|dhcp-server(?: network| lease| option(?: sets| matcher)?| matcher| alert| setup| config)?|pool|"
    r"firewall(?: filter| nat| address-list)?) print|ipv6 (?:address|route|firewall) print)"
)
WRITE = re.compile(
    r"(?:system identity set|system note (?:set|clear)|ip service set|ip ssh set|ip dns set|ip pool (?:add|remove|set)"
    r"|ip dhcp-client (?:add|set|remove|enable|disable|renew|release)"
    r"|ip dhcp-client option (?:add|set|remove)"
    r"|ip dhcp-server setup add|ip dns (?:adlist|forwarders) (?:add|set|remove|enable|disable|pause|reload)"
    r"|tool traffic-monitor (?:add|set|remove|enable|disable)"
    r"|ip dhcp-server(?: network| lease| option(?: sets| matcher)?| matcher| alert)? (?:add|set|remove|enable|disable)"
    r"|ip dhcp-server lease make-static|ip dns static (?:add|set|remove|enable|disable|move)"
    r"|ip firewall(?: filter| nat| address-list)? (?:add|remove|set|enable|disable|move)"
    r"|ip proxy (?:set|clear-cache)|ip proxy (?:connections|cache-contents) remove"
    r"|ip proxy (?:access|direct|cache) (?:add|remove|set|enable|disable|move|reset-counters|reset-counters-all)"
    r"|(?:ip|ipv6) (?:address|route) (?:add|remove)|(?:ip|ipv6) address (?:enable|disable)"
    r"|routing static add|ip vrf (?:add|set|remove|enable|disable)|interface bridge (?:settings|vlan) (?:add|set|remove|enable|disable)"
    r"|(?:ip|ipv6) route (?:set|enable|disable)|ip route routes (?:add|remove|set|enable|disable)"
    r"|interface(?: (?:ethernet|bridge|bridge port|vlan|wireguard|wireguard peers|dummy|veth|"
    r"bonding|tunnel|vrf|vrrp|macvlan|ipvlan))? (?:add|set|enable|disable|remove))"
    r"(?: .*)?"
)


def runs_script(raw):
    """A script changes nothing by itself. Each command in it asks Safe Mode."""
    return raw[:1] in (["script-eval"], ["import"]) or raw[:3] == ["system", "script", "run"]


def _authorize(raw, owner):
    words = [s for s in raw if s not in ("--json", "--as-value")]
    if not words or (all(" " not in s for s in words) and READ.fullmatch(" ".join(words))):
        return
    if words[-1:] == ["print"] and all(re.fullmatch(r"[a-z0-9-]+", w) for w in words[:-1]):
        from openros_sections import registry
        page = registry().get("/".join(words[:-1]))
        if page and "print" in page["actions"]:
            return
    if words in (["reboot"], ["system", "reboot"]):
        return
    if owner.get("failed"):
        raise ValueError("Safe Mode rollback incomplete, reboot required")
    args = [s for s in words if not re.match(r"^[a-zA-Z][a-zA-Z0-9_-]*=", s)]
    from openros_journal import current
    scope = current()
    if (any(" " in s for s in args[:3]) or not WRITE.fullmatch(" ".join(args))
            or any(s.startswith("--") for s in args)):
        if scope is None or not scope.covers:
            raise ValueError("Safe Mode cannot take this change back, so it is refused")
        scope.passed = True
        return
    if scope is not None:
        scope.snapshot = True
    if args[:2] == ["interface", "add"]:
        from openros_network import KINDS
        if len(args) < 3 or args[2] not in KINDS:
            raise ValueError("Safe Mode requires a managed interface type")
    if args and args[0] in ("interface", "ip", "ipv6", "routing"):
        _managed_only(args, dict(s.split("=", 1) for s in words if "=" in s))
        if not owner.get("network") and args[:2] not in (["ip", "firewall"], ["ip", "service"], ["ip", "ssh"], ["ip", "proxy"]):
            # A removed and re-created device can have identical JSON but a
            # different live interface index, MAC address or private key.
            owner["network"] = True
            storage._write(OWNER, json.dumps(owner).encode())


def _managed_only(args, attrs):
    """Kernel-only objects have no authoritative configuration to replay."""
    import openros_network as net
    if args[0] == "interface" and args[1:2] != ["add"]:
        parts = args[1:]
        if parts[0] in net.KINDS | {"ethernet"}:
            parts = parts[1:]
        if parts[0] in ("set", "enable", "disable") and ("address" in attrs or len(parts) > 4):
            raise ValueError("Use ip address add separately in Safe Mode")
        if parts[0] == "remove":
            name = parts[1] if len(parts) > 1 else attrs.get("name") or attrs.get("interface") or attrs.get("numbers")
            if name not in net.load()["links"]:
                raise ValueError("Cannot remove an unmanaged link in Safe Mode")
    if args[:3] == ["ip", "vrf", "remove"]:
        _managed_only(["interface", "remove", *args[3:]], attrs)
    if args[0] not in ("ip", "ipv6", "routing"):
        return
    values = iter(args[3:])
    if args[1] == "address":
        name = net.name(attrs.get("interface") or next(values, ""))
        addr = ipaddress.ip_interface(attrs.get("address") or next(values, ""))
        saved = net.load()
        if [name, str(addr)] in saved["addresses-off"]:
            # Kept, and not on the interface. Changing it touches nothing an outside owner has.
            return
        from openros_vrrp import virtual
        if [name, str(addr)] not in saved["addresses"] and not virtual(name):
            if args[2] in ("remove", "disable"):
                raise ValueError("Cannot remove an unmanaged address in Safe Mode")
            links = json.loads(net.command("ip", "-j", "address", "show", "dev", name))
            if any(a.get("local") == str(addr.ip) for link in links for a in link.get("addr_info", ())):
                raise ValueError("Cannot replace an existing address in Safe Mode")
    if args[1] in ("route", "static"):
        # The network transaction resolves IDs and verifies ownership against
        # the live table, metric, protocol and next hop while holding its lock.
        return


@contextmanager
def consistent():
    """Keep an ownership change from splitting a multi-command operation.

    Each mutation within this scope still needs its own guard.
    """
    if not storage.RW.exists() and not OWNER.exists() or rolling():
        # Host-side CLI tests and development trees do not mount an appliance. A rollback holds the lock itself.
        yield
        return
    with _lock():
        yield


@contextmanager
def guard(raw):
    """Protect a complete normalized CLI operation or direct GUI mutation."""
    with consistent():
        owner = None if rolling() else _owner()
        if not owner or runs_script(raw):
            yield
            return
        # The entry of this change in the history has to know which way it goes back.
        from openros_journal import changing
        with changing():
            _authorize(raw, owner)
            yield


def _protected(name):
    return name in PROTECTED or (name.startswith("wireguard/") and name.endswith(".key")
                                 and storage._managed(name))


def _files():
    return {name: data for name, data in storage._collect(storage.ETC).items() if _protected(name)}


def _tables(data):
    held = json.loads(data)["tables"] if data else {}
    return {path: held.get(path, []) for path in TABLES}


def _with_tables(data, saved):
    """sections.json with these tables as they were."""
    state = json.loads(data) if data else {"schema": 1, "tables": {}}
    for path, rows in saved.items():
        state["tables"].pop(path, None)
        if rows:
            state["tables"][path] = rows
    return (json.dumps(state, sort_keys=True) + "\n").encode()


def _seal(files, runtime, others):
    """others: the files that only a restart puts back. A rollback changes what is in them with commands."""
    data = json.dumps({"files": {k: base64.b64encode(v).decode() for k, v in files.items()},
                       "others": {k: base64.b64encode(v).decode() for k, v in others.items()},
                       "runtime": runtime}, separators=(",", ":")).encode()
    if len(data) > 2 * storage.LIMIT:
        raise ValueError("Safe Mode snapshot too large")
    cipher = storage.AESGCM(storage._device_key(True))
    nonce = os.urandom(12)
    return nonce + cipher.encrypt(nonce, data, AAD)


def _open():
    cipher = storage.AESGCM(storage._device_key(False))
    data = storage._read(_snapshot(), 2 * storage.LIMIT + 28)
    try:
        body = json.loads(cipher.decrypt(data[:12], data[12:], AAD))
    except (ValueError, storage.InvalidTag):
        raise ValueError("Safe Mode snapshot authentication failed") from None
    files = {}
    for name, encoded in body["files"].items():
        if not _protected(name):
            raise ValueError("Unexpected Safe Mode file")
        files[name] = base64.b64decode(encoded, validate=True)
    # A snapshot of version 0.4 has no other files. A router may be updated while Safe Mode is on.
    others = {name: base64.b64decode(encoded, validate=True) for name, encoded in body["others"].items()} if "others" in body else None
    if any(_protected(name) or not storage._managed(name) for name in others or ()):
        raise ValueError("Unexpected Safe Mode file")
    return files, {**body["runtime"], "others": others}


def boot_files(current):
    """The files of the next atomic storage generation: all as they were when Safe Mode began, except the accounts."""
    saved, runtime = _open()
    if runtime["others"] is not None:
        return {**{k: v for k, v in current.items() if not storage._managed(k)}, **runtime["others"], **saved}
    files = {**{k: v for k, v in current.items() if not _protected(k)}, **saved}
    tables = runtime.get("tables")
    if tables is not None and tables != _tables(files.get(SECTIONS)):
        files[SECTIONS] = _with_tables(files.get(SECTIONS), tables)
    return files


def _process(pid):
    try:
        fields = Path(f"/proc/{int(pid)}/stat").read_text().rsplit(")", 1)[1].split()
        return fields[19] if fields[0] not in ("Z", "X") else None
    except (FileNotFoundError, ProcessLookupError):
        return None


def _runtime():
    from openros_network import command
    links = {}
    for row in json.loads(command("ip", "-j", "link", "show")):
        links[row["ifname"]] = {"mtu": row["mtu"], "mac": row.get("address"), "index": row["ifindex"],
                                "up": "UP" in row["flags"], "master": row.get("master")}
    clients = [p.name[7:-4] for p in Path("/run").glob("udhcpc.*.pid")]
    return {"hostname": socket.gethostname(), "links": links, "clients": clients}


def _keeper(token):
    """The process whose end ends this session: the console, and not a command that the console runs."""
    if token == os.environ.get(ENV) and _session.get() is None:
        try:
            return int(os.environ[KEEPER])
        except (KeyError, ValueError):
            pass
    return os.getpid()


def begin(token, by=None, otherwise="abort"):
    """Take Safe Mode for a session. by: the kind of the session and its user. otherwise: what happens to a Safe Mode
    that is on. Its changes stay with release, are taken back with unroll, and abort leaves it as it is."""
    # A script or local password prompt may hold a shared lock for a while.
    # Taking Safe Mode must not hang the authenticated management connection.
    with _lock(True, timeout=5):
        if _snapshot().exists():
            owner = _owner()
            if owner.get("failed") or otherwise not in ("release", "unroll"):
                raise ValueError("Safe Mode already active")
            _keep() if otherwise == "release" else _undo(owner)
        if (storage.RW / ".restore").exists():
            raise ValueError("Backup restore pending, reboot first")
        pid, (via, user) = _keeper(token), by or _by()
        owner = {"digest": _digest(token), "pid": pid, "start": _process(pid), "id": secrets.randbelow(0x7ffffffe) + 1,
                 "via": via, "user": user}
        every = storage._collect(storage.ETC)
        files = {name: data for name, data in every.items() if _protected(name)}
        storage._validate({**files, "auth.json": storage._accounts()})
        try:
            tables = _tables(storage._read(storage.ETC / SECTIONS, storage.LIMIT))
        except FileNotFoundError:
            tables = _tables(None)
        data = _seal(files, {**_runtime(), "tables": tables}, {name: data for name, data in every.items() if name not in files})
        from openros_journal import begin as remember
        remember()
        storage._write(OWNER, json.dumps(owner).encode())
        storage._write(_snapshot(), data)
        return _status(owner, token)


def _finish():
    _snapshot().unlink()
    storage._flush(storage.RW)
    OWNER.unlink(missing_ok=True)
    return _status(None, None)


def _by():
    from openros_admin import ACTOR
    from openros_system_accounts import ADMIN, acting
    via, user = ACTOR.get() or ("console", "")
    # The administrator signs in to some services with the name of the Linux account.
    return "api" if via == "rest" else via or "console", ADMIN if user == "root" else user or acting()


def _require(token, lease=None):
    """lease: the id that holder() tells. Whoever knows it may end the Safe Mode of another session."""
    owner = _owner()
    if not (_owned(owner, token) or owner and lease is not None and owner.get("id") == lease):
        raise ValueError("Safe Mode is not owned by this session")
    if owner.get("failed"):
        raise ValueError("Safe Mode rollback incomplete, reboot required")
    return owner


def _keep():
    # Some managed files use rename, others are direct writes. Flush
    # their contents before removing the rollback point.
    os.sync()
    result = _finish()
    from openros_journal import commit as keep
    keep()
    return result


def commit(token, lease=None):
    with _lock(True):
        _require(token, lease)
        return _keep()


def _restore_files(before, saved):
    for name, data in saved.items():
        if before.get(name) != data:
            path = storage.ETC / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            storage._write(path, data)
    for name in before.keys() - saved.keys():
        path = storage.ETC / name
        path.unlink()
        storage._flush(path.parent)


def _restore_runtime(current, saved, runtime):
    import openros_firewall as firewall
    import openros_network as net
    errors = []

    def attempt(fn, *args):
        try:
            fn(*args)
        except (ValueError, OSError, KeyError, subprocess.SubprocessError) as exc:
            errors.append(exc)

    if current.get("openros/firewall.json") != saved.get("openros/firewall.json"):
        # _apply uses one nftables transaction for the two OpenROS tables.
        # An absent baseline means the first-ever rule must also be undone.
        attempt(firewall._apply, firewall._load())
    if current.get("openros/listeners.json") != saved.get("openros/listeners.json"):
        # The servers in Python follow the restored file by themselves. sshd is told, and one that was stopped starts.
        import openros_listeners
        attempt(openros_listeners.apply)
    if current.get("openros/webproxy.json") != saved.get("openros/webproxy.json"):
        import openros_webproxy
        attempt(openros_webproxy.follow)
    if socket.gethostname() != runtime["hostname"]:
        attempt(net.command, "hostname", runtime["hostname"])
        attempt(storage._write, storage.ETC / "hostname", (runtime["hostname"] + "\n").encode(), 0o644)
    if runtime.get("network") or current.get("openros/network.json") != saved.get("openros/network.json"):
        now = json.loads(current.get("openros/network.json", b"{}"))
        attempt(_restore_network, now, net.load(), runtime, attempt)
        import openros_interfaces
        attempt(openros_interfaces.seal, net.load())
        for name, link in net.load()["links"].items():
            if link.get("kind") == "vrf" and now.get("links", {}).get(name, link).get("table") != link.get("table"):
                from openros_rename import retabled
                attempt(retabled, name)
        if {name for state in (now, net.load()) for name, link in state.get("links", {}).items() if link.get("kind") == "vrf"}:
            from openros_routing_rules import refresh
            attempt(refresh)
    if runtime.get("network") or current.get("openros/redundancy.json") != saved.get("openros/redundancy.json"):
        import openros_redundancy
        attempt(openros_redundancy.follow, True)
    if "tables" in runtime:
        attempt(_restore_tables, runtime, attempt)
    if runtime.get("network"):
        import openros_mvrpd
        import openros_rstpd
        attempt(openros_rstpd.settle, net.load())
        attempt(openros_mvrpd.settle, net.load())
    if errors:
        raise errors[0]


def _restore_tables(runtime, attempt):
    """Put back the policy and the VLANs of each bridge. A bridge that was made again has lost both."""
    import openros_sections as sections
    import openros_switching as switching
    goal, links = runtime["tables"], runtime.get("links", {})
    with sections._exclusive():
        data = sections.STORE.read_bytes() if sections.STORE.exists() else None
        now = _tables(data)

        def made_again(row):
            try:
                index = int((switching.SYS / row["bridge"] / "ifindex").read_text())
            except (OSError, ValueError):
                index = None
            return index != links.get(row["bridge"], {}).get("index")
        fresh = {row["bridge"] for held in (goal, now) for rows in held.values() for row in rows if made_again(row)}
        if now == goal and not fresh:
            return
        sections.atomic(sections.STORE, _with_tables(data, goal).decode())
        steps = []
        for path in TABLES:
            before, after = ({row[".id"]: row for row in rows[path]} for rows in (now, goal))
            gone = [(path, row, None) for key, row in before.items() if key not in after and row["bridge"] not in fresh]
            # What goes comes first, and the VLANs of a bridge before its policy.
            steps = gone + steps + [(path, None if row["bridge"] in fresh else before.get(key), row) for key, row in after.items()
                                    if row != before.get(key) or row["bridge"] in fresh]
        for step in steps:
            attempt(switching.apply, *step)


def _client_changed(dev, now, goal):
    """Restart only clients whose effective settings changed in Safe Mode."""
    def settings(config):
        profile = config.get("dhcp-clients", {}).get(dev, {})
        values = {k: v for k, v in profile.items() if k != "comment"}
        options = config.get("dhcp-client-options", {})
        requested = {}
        for key in profile.get("dhcp-options", "").split(","):
            if key and key in options:
                requested[key] = (options[key]["code"], options[key]["value"])
        return config.get("dhcp", {}).get(dev, True), values, requested

    return settings(now) != settings(goal)


def _restore_network(now, goal, runtime, attempt):
    """Undo managed deltas only. Never flush all links, routes or addresses."""
    import openros_network as net
    live = _runtime()
    before, after = runtime["links"], live["links"]
    links = now.get("links", {})
    changed = {n for n in links.keys() | goal["links"].keys()
               if links.get(n) != goal["links"].get(n)
               or before.get(n, {}).get("index") != after.get(n, {}).get("index")}
    # Deleting one end of a veth removes its peer. The peer has no separate
    # saved link definition, but its address and port state need replay.
    for table in (links, goal["links"]):
        for name, row in table.items():
            if name in changed and row["kind"] == "veth":
                changed.add(row["peer"])
    # If a parent link is recreated, its child devices must be replayed too.
    for name, row in goal["links"].items():
        if row.get("link") in changed:
            changed.add(name)
    for name in set(live["clients"]) - set(runtime["clients"]):
        if name in after and name in now.get("dhcp", {}):
            attempt(net.dhcp_client, name, False)
    for route in now.get("routes", []):
        if route not in goal["routes"] and route.get("interface") not in changed:
            attempt(net.route, route, True)
    for pair in now.get("addresses", []):
        if (pair not in goal["addresses"] or net.peer_of(now, *pair) != net.peer_of(goal, *pair)) and pair[0] not in changed:
            attempt(net.address, pair[0], pair[1], True, False, net.peer_of(now, *pair))
    for name in reversed(links):
        if name in changed and name in after:
            attempt(net.command, "ip", "link", "del", "dev", name)
    for name, row in goal["links"].items():
        if name in changed:
            attempt(net.create_link, row)
    reconfigure = set(changed)
    for name, link in before.items():
        if name not in after and name not in changed and name not in goal["settings"]:
            continue
        if ((name in changed and link["master"]) or link["master"] in changed
                or now.get("ports", {}).get(name) != goal["ports"].get(name)):
            args = ("master", link["master"]) if link["master"] else ("nomaster",)
            attempt(net.command, "ip", "link", "set", "dev", name, *args)
            reconfigure.add(name)
        if (name in changed or now.get("settings", {}).get(name) != goal["settings"].get(name)
                or now.get("dhcp", {}).get(name) != goal["dhcp"].get(name)):
            values = {"disabled": "no" if link["up"] else "yes"}
            if link["mtu"] <= 65535:  # A VRF has a larger one, which it gets by itself.
                values["mtu"] = link["mtu"]
            if link["mac"] and link["mac"] != after.get(name, {}).get("mac"):
                values["mac-address"] = link["mac"]
            attempt(net.set_link, name, values, goal)
            reconfigure.add(name)
    for dev, addr in goal["addresses"]:
        if dev in reconfigure or [dev, addr] not in now.get("addresses", []) or net.peer_of(now, dev, addr) != net.peer_of(goal, dev, addr):
            attempt(net.address, dev, addr, False, False, net.peer_of(goal, dev, addr))
    for dev in runtime["clients"]:
        if (dev in changed or dev not in live["clients"] or _client_changed(dev, now, goal)
                or now.get("settings", {}).get(dev) != goal["settings"].get(dev)):
            attempt(net.dhcp_client, dev, True)
    for route in goal["routes"]:
        if route not in now.get("routes", []) or reconfigure:
            attempt(net.route, route)
    for key, peer in now.get("peers", {}).items():
        # Replace modified peers completely so an endpoint or keepalive that
        # was absent at entry cannot survive an in-place wg set operation.
        if peer != goal["peers"].get(key) and peer["interface"] not in changed:
            attempt(net.command, "wg", "set", peer["interface"], "peer", peer["public-key"], "remove")
    for key, peer in goal["peers"].items():
        if peer["interface"] in changed or peer != now.get("peers", {}).get(key):
            attempt(net.apply_peer, peer)
    attempt(net.settle_peers, goal)
    for name, queue in goal["queues"].items():
        if name in changed:
            attempt(net.shape, queue)
    attempt(net.restart_dns, goal)


def _engine_file(now, saved, menus):
    """The engine's file as it was, with the numbers and comments the items of these menus have after the rollback."""
    if not menus or now is None:
        return saved
    current, before = json.loads(now), json.loads(saved or b"{}")
    for menu in menus:
        before.pop(menu, None)
        if menu in current:
            before[menu] = current[menu]
    counters = {key: max(current.get("next", {}).get(key, 0), before.get("next", {}).get(key, 0))
                for key in current.get("next", {}).keys() | before.get("next", {}).keys()}
    return json.dumps({**before, "next": counters}, sort_keys=True, separators=(",", ":")).encode()


def _undo(owner):
    # All of it goes back, also what the one who ends Safe Mode could not have changed.
    from openros_system_accounts import router_work
    with router_work():
        return _take_back(owner)


def _take_back(owner):
    import openros_journal as journal
    engine_file = "openros/engine.json"
    try:
        # If this process dies mid-rollback, a future reader must not treat
        # already-restored files as proof the live kernel was also restored.
        storage._write(OWNER, json.dumps(dict(owner, failed=True)).encode())
        with _rollback(owner):
            left, menus = journal.rollback()
        saved, runtime = _open()
        current = _files()
        if merged := _engine_file(current.get(engine_file), saved.get(engine_file), menus):
            saved[engine_file] = merged
        runtime["network"] = owner.get("network", False)
        _restore_files(current, saved)
        _restore_runtime(current, saved, runtime)
        if left:
            # These needed something the snapshot brought back.
            with _rollback(owner):
                left, _ = journal.rollback(left)
            if left:
                raise ValueError("a change could not be taken back")
        journal.forget()
    except Exception as exc:
        # Do not allow a failed live restore to be committed. Boot storage
        # will rebuild from the snapshot before any services or forwarding.
        storage._write(OWNER, json.dumps(dict(owner, failed=True)).encode())
        raise ValueError(f"Safe Mode rollback incomplete, reboot required ({type(exc).__name__})") from exc
    return _finish()


def rollback(token, lease=None):
    with _lock(True):
        return _undo(_require(token, lease))


def disconnect(token):
    if not _snapshot().exists():
        # Most sessions end this way, and must not wait for the commands of the others.
        return _status(None, token)
    with _lock(True):
        owner = _owner()
        if _owned(owner, token) and not owner.get("failed"):
            return _undo(owner)
        return _status(owner, token)


def command(verb, token, by=None, otherwise="abort"):
    """The commands take, release, unroll and toggle for a session, as RouterOS has them. Anybody may release or unroll.
    Return whether it was done, and None when there was nothing to do or the command does not go on."""
    held = holder()
    mine = held is not None and status(token)["owned"]
    if verb == "toggle" and held and not mine:
        return False
    if verb == "take" or verb == "toggle" and not held:
        if held and (mine or otherwise not in ("release", "unroll")):
            return False if otherwise == "ask" and not mine else None
        begin(token, by, otherwise)
    elif held is None:
        return None
    else:
        (rollback if verb == "unroll" else commit)(token, held["id"])
    return True


def _check():
    if not _snapshot().exists():
        return
    with _lock(True):
        owner = _owner()
        if owner and not owner.get("failed") and _process(owner["pid"]) != owner["start"]:
            _undo(owner)


def watch():
    while True:
        time.sleep(1)
        try:
            _check()
        except (OSError, ValueError, KeyError) as exc:
            print(f"Safe Mode recovery failed ({type(exc).__name__})", file=sys.stderr, flush=True)


if __name__ == "__main__":
    if sys.argv[1:] != ["watch"]:
        sys.exit("usage: openros_safemode.py watch")
    # The commands of a rollback import this module by its name. Only that one can tell them that the lock is held for them.
    import openros_safemode
    openros_safemode.watch()
