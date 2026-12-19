#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""One session's rollback point for managed networking, firewall and identity.

All normal CLI dispatchers share a read lock. Beginning, committing and undoing
a transaction take the exclusive lock, so an in-flight command cannot straddle
a snapshot or a restore. The persistent encrypted snapshot is the commit record.
"""
from __future__ import annotations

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
OWNER = Path("/run/openros-safe-owner")
_session = ContextVar("safe_owner", default=None)
AAD = b"OpenROS Safe Mode v1"
PROTECTED = {"openros/config.json", "openros/firewall.json", "openros/network.json", "openros/note.txt",
             "openros/script-events.json"}


def new_owner():
    return secrets.token_hex(32)


@contextmanager
def session(token):
    previous = _session.set(token)
    try:
        yield
    finally:
        _session.reset(previous)


def environment():
    env = os.environ.copy()
    if (token := _session.get()) is not None:
        env[ENV] = token
    return env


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


def status(token=None):
    if not _snapshot().exists():
        return _status(None, token)
    with _lock():
        return _status(_owner(), token or _session.get() or os.environ.get(ENV))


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
    r"(?:system identity set|system note (?:set|clear)|ip dns set|ip pool (?:add|remove|set)"
    r"|ip dhcp-client (?:add|set|remove|enable|disable|renew|release)"
    r"|ip dhcp-client option (?:add|set|remove)"
    r"|ip dhcp-server setup add|ip dns (?:adlist|forwarders) (?:add|set|remove|enable|disable|pause|reload)"
    r"|tool traffic-monitor (?:add|set|remove|enable|disable)"
    r"|ip dhcp-server(?: network| lease| option(?: sets| matcher)?| matcher| alert)? (?:add|set|remove|enable|disable)"
    r"|ip dhcp-server lease make-static|ip dns static (?:add|set|remove|enable|disable)"
    r"|ip firewall(?: filter| nat| address-list)? (?:add|remove|set|enable|disable|move)"
    r"|(?:ip|ipv6) (?:address|route) (?:add|remove)|routing static add|ip vrf (?:add|remove)"
    r"|(?:ip|ipv6) route (?:set|enable|disable)|ip route routes (?:add|remove|set|enable|disable)"
    r"|interface(?: (?:ethernet|bridge|bridge port|vlan|wireguard|wireguard peers|dummy|veth|"
    r"bonding|tunnel|vrf|macvlan|ipvlan))? (?:add|set|enable|disable|remove))"
    r"(?: .*)?"
)


def _authorize(raw, owner, token):
    words = [s for s in raw if s not in ("--json", "--as-value")]
    if not words or (all(" " not in s for s in words) and READ.fullmatch(" ".join(words))):
        return
    if words[-1:] == ["print"] and all(re.fullmatch(r"[a-z0-9-]+", w) for w in words[:-1]):
        from openros_sections import registry
        page = registry().get("/".join(words[:-1]))
        if page and "print" in page["actions"]:
            return
    if words in (["reboot"], ["system", "reboot"]) and (owner.get("failed") or _owned(owner, token)):
        return
    if owner.get("failed"):
        raise ValueError("Safe Mode rollback incomplete, reboot required")
    if not _owned(owner, token):
        raise ValueError("Safe Mode is owned by another session")
    args = [s for s in words if not re.match(r"^[a-zA-Z][a-zA-Z0-9_-]*=", s)]
    if (any(" " in s for s in args[:3]) or not WRITE.fullmatch(" ".join(args))
            or any(s.startswith("--") for s in args)):
        raise ValueError("Command is not supported in Safe Mode")
    if args[:2] == ["interface", "add"]:
        from openros_network import KINDS
        if len(args) < 3 or args[2] not in KINDS:
            raise ValueError("Safe Mode requires a managed interface type")
    if args and args[0] in ("interface", "ip", "ipv6", "routing"):
        _managed_only(args, dict(s.split("=", 1) for s in words if "=" in s))
        if not owner.get("network") and args[:2] != ["ip", "firewall"]:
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
        if [name, str(addr)] not in net.load()["addresses"]:
            if args[2] == "remove":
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
    if not storage.RW.exists() and not OWNER.exists():
        # Host-side CLI tests and development trees do not mount an appliance.
        yield
        return
    with _lock():
        yield


@contextmanager
def guard(raw):
    """Protect a complete normalized CLI operation or direct GUI mutation."""
    with consistent():
        owner = _owner()
        if owner:
            _authorize(raw, owner, _session.get() or os.environ.get(ENV))
        yield


def _protected(name):
    return name in PROTECTED or (name.startswith("wireguard/") and name.endswith(".key")
                                 and storage._managed(name))


def _files():
    return {name: data for name, data in storage._collect(storage.ETC).items() if _protected(name)}


def _seal(files, runtime):
    data = json.dumps({"files": {k: base64.b64encode(v).decode() for k, v in files.items()},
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
    return files, body["runtime"]


def boot_files(current):
    """Merge only protected files into the next atomic storage generation."""
    saved, _ = _open()
    return {**{k: v for k, v in current.items() if not _protected(k)}, **saved}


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


def begin(token):
    # A script or local password prompt may hold a shared lock for a while.
    # Taking Safe Mode must not hang the authenticated management connection.
    with _lock(True, timeout=5):
        if _snapshot().exists():
            raise ValueError("Safe Mode already active")
        if (storage.RW / ".restore").exists():
            raise ValueError("Backup restore pending, reboot first")
        owner = {"digest": _digest(token), "pid": os.getpid(), "start": _process(os.getpid())}
        files = _files()
        storage._validate({**files, "auth.json": storage._accounts()})
        data = _seal(files, _runtime())
        storage._write(OWNER, json.dumps(owner).encode())
        storage._write(_snapshot(), data)
        return _status(owner, token)


def _finish():
    _snapshot().unlink()
    storage._flush(storage.RW)
    OWNER.unlink(missing_ok=True)
    return _status(None, None)


def _require(token):
    owner = _owner()
    if not _owned(owner, token):
        raise ValueError("Safe Mode is not owned by this session")
    if owner.get("failed"):
        raise ValueError("Safe Mode rollback incomplete, reboot required")
    return owner


def commit(token):
    with _lock(True):
        _require(token)
        # Some managed files use rename, others are direct writes. Flush
        # their contents before removing the rollback point.
        os.sync()
        return _finish()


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
    if socket.gethostname() != runtime["hostname"]:
        attempt(net.command, "hostname", runtime["hostname"])
        attempt(storage._write, storage.ETC / "hostname", (runtime["hostname"] + "\n").encode(), 0o644)
    if runtime.get("network") or current.get("openros/network.json") != saved.get("openros/network.json"):
        now = json.loads(current.get("openros/network.json", b"{}"))
        attempt(_restore_network, now, net.load(), runtime, attempt)
    if errors:
        raise errors[0]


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
        if pair not in goal["addresses"] and pair[0] not in changed:
            attempt(net.address, pair[0], pair[1], True)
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
            values = {"disabled": "no" if link["up"] else "yes", "mtu": link["mtu"]}
            if link["mac"] and link["mac"] != after.get(name, {}).get("mac"):
                values["mac-address"] = link["mac"]
            attempt(net.set_link, name, values)
            reconfigure.add(name)
    for dev, addr in goal["addresses"]:
        if dev in reconfigure or [dev, addr] not in now.get("addresses", []):
            attempt(net.address, dev, addr)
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
    for name, queue in goal["queues"].items():
        if name in changed:
            attempt(net.shape, queue)
    attempt(net.restart_dns, goal)


def _undo(owner):
    try:
        saved, runtime = _open()
        current = _files()
        # If this process dies mid-rollback, a future reader must not treat
        # already-restored files as proof the live kernel was also restored.
        storage._write(OWNER, json.dumps(dict(owner, failed=True)).encode())
        runtime["network"] = owner.get("network", False)
        _restore_files(current, saved)
        _restore_runtime(current, saved, runtime)
    except Exception as exc:
        # Do not allow a failed live restore to be committed. Boot storage
        # will rebuild from the snapshot before any services or forwarding.
        storage._write(OWNER, json.dumps(dict(owner, failed=True)).encode())
        raise ValueError(f"Safe Mode rollback incomplete, reboot required ({type(exc).__name__})") from exc
    return _finish()


def rollback(token):
    with _lock(True):
        return _undo(_require(token))


def disconnect(token):
    with _lock(True):
        owner = _owner()
        if _owned(owner, token) and not owner.get("failed"):
            return _undo(owner)
        return _status(owner, token)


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
    watch()
