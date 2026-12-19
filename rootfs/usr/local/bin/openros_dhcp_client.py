# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Persistent OpenROS DHCPv4 clients and the BusyBox lease event adapter."""
from __future__ import annotations

from contextlib import contextmanager
import copy
import fcntl
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import subprocess
import sys
import syslog
import time

import openros_network as net
from openros_dhcp import elapsed, ident, label, mac, members, option_data, read, selector

RUN = Path("/run/openros-dhcp/clients")
PEER_DNS = Path("/run/openros-peer-dns.conf")
SCRIPT = "/etc/openros/udhcpc.script"
IP = "/usr/bin/ip"
FIELDS = {"interface", "name", "disabled", "add-default-route", "default-route-distance",
          "use-peer-dns", "use-broadcast", "dhcp-options", "script", "comment"}
DEFAULTS = {"add-default-route": True, "default-route-distance": 100, "use-peer-dns": False,
            "use-broadcast": "both", "dhcp-options": "", "comment": "", "disabled": False}
PRESETS = {
    "hostname": {"name": "hostname", "code": 12, "value": "$(HOSTNAME)"},
    "clientid": {"name": "clientid", "code": 61, "value": "0x01$(CLIENT_MAC)"},
}


def _device(value):
    value = net.name(value)
    if value == "lo":
        raise ValueError("loopback cannot run a DHCP client")
    return value


def _comment(value):
    if not isinstance(value, str) or len(value) > 512 or value and not value.isprintable():
        raise ValueError("expected a single-line comment up to 512 characters")
    return value


def _data(value, dev=None):
    if not isinstance(value, str) or len(value) > 1024 or "$(NETWORK_GATEWAY)" in value:
        raise ValueError("invalid DHCP client option value")
    parts = value.split("$(CLIENT_MAC)")
    if len(parts) > 2:
        raise ValueError("expected at most one client MAC variable")
    address = b"\x00" * 6
    if len(parts) > 1 and dev is not None:
        source = (Path("/sys/class/net") / _device(dev) / "address").read_text().strip()
        address = bytes.fromhex(mac(source).replace(":", ""))
    raw = address.join(option_data(part) for part in parts)
    if not 1 <= len(raw) <= 220:
        raise ValueError("DHCP client option must contain 1 to 220 bytes")
    return raw


def _option(row):
    if row.keys() - {"name", "code", "value", "comment"}:
        raise ValueError("unsupported DHCP client option property")
    key = label(row.get("name"))
    code = net.number(row.get("code"), 1, 254)
    if code in (50, 51, 52, 53, 54, 55, 57, 58, 59, 82, 90):
        raise ValueError("reserved DHCP client protocol option")
    _data(row.get("value"))
    return {"name": key, "code": code, "value": row["value"], "comment": _comment(row.get("comment", ""))}


def _options(c, profile, dev=None):
    definitions = {**c.get("dhcp-client-options", {}), **PRESETS}
    selected = {}
    for key in members(profile.get("dhcp-options", ""), limit=16):
        if key not in definitions:
            raise ValueError("unknown or referenced DHCP client option: " + key)
        opt = _option(definitions[key])
        code = opt["code"]
        if code in selected:
            raise ValueError("duplicate DHCP client option code")
        raw = _data(opt["value"], dev)
        if code == 61 and len(raw) < 2:
            raise ValueError("client ID requires at least two bytes")
        selected[code] = raw
    if sum(len(raw) + 2 for raw in selected.values()) > 224:
        raise ValueError("combined client options exceed 224 bytes")
    return selected


def _profile(c, dev, attrs):
    _device(dev)
    if attrs.keys() - FIELDS:
        raise ValueError("unsupported DHCP client property")
    row = {**DEFAULTS, "name": dev, "interface": dev, **attrs}
    if row["interface"] != dev:
        raise ValueError("create a new DHCP client to change interface")
    label(row["name"])
    _comment(row["comment"])
    if "script" in row:
        from openros_script_events import validate_lease_script
        row["script"] = validate_lease_script(row["script"])
    for key in ("add-default-route", "use-peer-dns", "disabled"):
        if type(row[key]) is not bool:
            row[key] = net.yes(row[key])
    row["default-route-distance"] = net.number(row["default-route-distance"], 1, 255)
    if row["use-broadcast"] not in ("always", "both"):
        raise ValueError("use-broadcast must be always or both")
    row["dhcp-options"] = ",".join(members(row["dhcp-options"], limit=16))
    _options(c, row)
    return row


def _stored(c, dev):
    settings = c.get("dhcp-clients", {}).get(dev, {})
    return _profile(c, dev, {**settings, "disabled": not c.get("dhcp", {}).get(dev, True)})


def configured(c):
    """Export explicit assignments only, including old interface-to-bool records."""
    rows = [_stored(c, dev) for dev in sorted(c.get("dhcp", {}))]
    identifiers = {}
    for row in rows:
        for key in ("name", "interface"):
            if identifiers.setdefault(row[key], row["interface"]) != row["interface"]:
                raise ValueError("duplicate or ambiguous DHCP client name")
    return rows


def peer_mode(c):
    return any(c.get("dhcp", {}).get(dev) and row.get("use-peer-dns")
               for dev, row in c.get("dhcp-clients", {}).items())


def _lease(dev):
    return RUN / ("lease-" + _device(dev) + ".json")


def _pidfile(dev):
    return Path("/run") / ("udhcpc." + _device(dev) + ".pid")


def _state(dev):
    try:
        data = json.loads(_lease(dev).read_text())
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict):
        raise ValueError("invalid DHCP client runtime state")
    return data


@contextmanager
def _lease_lock():
    # udhcpc calls the hook synchronously, including on shutdown. Do not
    # reacquire the outer network lock held by an enable/disable operation.
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (RUN / "lease.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _addresses(value):
    result = []
    for word in value.split()[:8]:
        try:
            value = ip.IPv4Address(word)
        except ValueError:
            continue
        if not (value.is_multicast or value.is_unspecified or value.is_loopback or value.is_reserved):
            result.append(str(value))
    return result


def dynamic_dns(c):
    result = []
    for dev in sorted(c.get("dhcp-clients", {})):
        if not c["dhcp"].get(dev) or not c["dhcp-clients"][dev].get("use-peer-dns"):
            continue
        state = _state(dev)
        if state.get("expires", 0) > time.time() and state.get("address"):
            result.extend(_addresses(" ".join(state.get("dns", []))))
    return list(dict.fromkeys(result))


def _write_dns(c):
    static = [str(ip.ip_address(addr)) for addr in c.get("dns", {}).get("servers", [])]
    servers = list(dict.fromkeys(static + dynamic_dns(c))) or ["1.1.1.1", "9.9.9.9"]
    text = "".join(f"nameserver {server}\n" for server in servers)
    if not PEER_DNS.exists() or PEER_DNS.read_text() != text:
        net.atomic(PEER_DNS, text)
        # dnsmasq drops privileges after startup, and polls this path.
        PEER_DNS.chmod(0o644)


def refresh_dns(c):
    with _lease_lock():
        _write_dns(c)


def _signal(dev, event=None):
    """Signal only a matching BusyBox process whose private argv we recognize."""
    pidfile = _pidfile(dev)
    try:
        pid = net.number(pidfile.read_text().strip(), 2, 1 << 24)
        fd = os.pidfd_open(pid)
    except (FileNotFoundError, ProcessLookupError):
        return False
    try:
        proc = Path("/proc") / str(pid)
        argv = (proc / "cmdline").read_bytes().split(b"\0")
        expected = [b"/bin/busybox", b"udhcpc", b"-f", b"-i", dev.encode(),
                    b"-p", os.fsencode(pidfile), b"-s", os.fsencode(SCRIPT)]
        if ((argv[:len(expected)] != expected and argv[:len(expected)-1] != expected[1:])
                or Path(os.readlink(proc / "exe")).name != "busybox"):
            raise ValueError("refusing to signal an unmanaged DHCP client")
        if event is not None:
            signal.pidfd_send_signal(fd, event)
            if event == signal.SIGTERM and not select.select([fd], [], [], 5)[0]:
                raise ValueError("DHCP client did not stop")
        return True
    except (FileNotFoundError, ProcessLookupError):
        return False
    finally:
        os.close(fd)


def _public(c):
    devices = set(c.get("dhcp", {})) | {p.name[7:-4] for p in Path("/run").glob("udhcpc.*.pid")}
    rows = {}
    for dev in sorted(devices):
        row = _stored(c, dev)
        row[".id"] = ident("dhcp-client", dev)
        row["dynamic"] = dev not in c["dhcp"]
        present = not row["disabled"] and _signal(dev)
        state = _state(dev) if present else {}
        row["status"] = state.get("status", "searching") if present else "stopped"
        row["address"] = state.get("address", "")
        if row["address"]:
            expires = max(0, int(state["expires"] - time.time()))
            row["expires-after"] = elapsed(expires)
            row["expires-after-seconds"] = expires
            row["gateway"] = state.get("gateway", "")
            row["dhcp-server"] = state.get("server", "")
            for key in ("dns", "ntp"):
                for suffix, value in zip(("primary", "secondary"), state.get(key, [])):
                    row[suffix + "-" + key] = value
        rows[dev] = row
    return rows


def _option_rows(c):
    rows = {}
    for key, item in {**PRESETS, **c.get("dhcp-client-options", {})}.items():
        opt = _option(item)
        raw = "" if "$(CLIENT_MAC)" in opt["value"] else _data(opt["value"]).hex()
        rows[key] = {**opt, ".id": ident("client-option", key), "raw-value": raw, "preset": key in PRESETS}
    return rows


def _session(dev):
    return RUN / ("client-" + _device(dev) + ".json")


def _address_file(dev):
    return Path("/run") / ("openros-dhcp-" + _device(dev))


def _remove_route(dev, route):
    # Match only the previously installed four-tuple. Leave other DHCP and
    # manually configured routes on this link alone.
    if route:
        gateway = str(ip.IPv4Address(route["gateway"]))
        metric = str(net.number(route["distance"], 1, 255))
        entries = json.loads(net.command(IP, "-j", "-4", "route", "show", "default", "dev", dev, "proto", "16"))
        if any(r.get("gateway") == gateway and str(r.get("metric")) == metric for r in entries):
            net.command(IP, "-4", "route", "del", "default", "via", gateway, "dev", dev,
                        "proto", "16", "metric", metric)


def _local(dev):
    devices = json.loads(net.command(IP, "-j", "-4", "addr", "show", "dev", dev))
    return {f"{r['local']}/{r['prefixlen']}" for d in devices for r in d.get("addr_info", [])}


def _clear(c, dev):
    old = _state(dev)
    if old.get("address") and (Path("/sys/class/net") / dev).exists():
        if old.get("ifindex") == socket.if_nametoindex(dev):
            _remove_route(dev, old.get("route"))
            addr = str(ip.IPv4Interface(old["address"]))
            if old.get("owned") and [dev, addr] not in c["addresses"] and addr in _local(dev):
                net.command(IP, "-4", "addr", "del", addr, "dev", dev)
    _lease(dev).unlink(missing_ok=True)
    _address_file(dev).unlink(missing_ok=True)


def _bound(c, dev, policy, env):
    addr = ip.IPv4Interface(env["ip"] + "/" + (env.get("subnet") or "24"))
    if not _addresses(str(addr.ip)) or addr.ip in (addr.network.network_address, addr.network.broadcast_address):
        raise ValueError("unusable DHCP address")
    gateways = [g for g in _addresses(env.get("router", "")) if ip.IPv4Address(g) in addr.network and g != str(addr.ip)]
    servers = _addresses(env.get("serverid", ""))
    lifetime = net.number(env.get("lease") or 3600, 1, 0xffffffff)
    lease = {"status": "bound", "address": str(addr), "ifindex": socket.if_nametoindex(dev),
             "server": servers[0] if servers else "", "gateway": gateways[0] if gateways else "",
             "dns": _addresses(env.get("dns", "")), "ntp": _addresses(env.get("ntpsrv", "")),
             "expires": int(time.time()) + lifetime}
    vendor = env.get("opt43","")
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}){1,255}",vendor):
        lease["vendor-specific-hex"] = vendor.lower()
    if policy["add-default-route"] and lease["gateway"]:
        lease["route"] = {"gateway": lease["gateway"], "distance": policy["default-route-distance"]}
    old = _state(dev)
    same = old.get("address") == str(addr) and old.get("ifindex") == lease["ifindex"]
    if not same:
        _clear(c, dev)
    lease["owned"] = same and old.get("owned", False)
    if str(addr) not in _local(dev):
        net.command(IP, "-4", "addr", "add", str(addr), "dev", dev)
        lease["owned"] = True
    previous = old.get("route") if same else None
    route = lease.get("route")
    # Save address ownership before touching the route. If a static route
    # prevents installation we still retain the valid address and report it.
    record = {**lease, "route": previous}
    net.atomic(_lease(dev), json.dumps(record))
    net.atomic(_address_file(dev), str(addr) + "\n")
    if route != previous:
        _remove_route(dev, previous)
        if route:
            try:
                net.command(IP, "-4", "route", "add", "default", "via", route["gateway"], "dev", dev,
                            "proto", "16", "metric", str(route["distance"]))
            except ValueError:
                lease["status"] = "route-error"
                lease.pop("route")
    net.atomic(_lease(dev), json.dumps(lease))


def event(action, env):
    if action not in ("bound", "renew", "deconfig", "nak", "leasefail"):
        return
    dev = _device(env.get("interface"))
    with _lease_lock():
        session = _session(dev)
        if not session.is_file():
            return
        policy = json.loads(session.read_text())
        if not secrets.compare_digest(env.get("OPENROS_DHCP_ID", ""), policy["generation"]):
            return
        c = net.load()
        if action in ("bound", "renew"):
            _bound(c, dev, policy, env)
        elif action in ("deconfig", "nak"):
            _clear(c, dev)
            if policy.get("released"):
                net.atomic(_lease(dev), json.dumps({"status": "released"}))
        if policy["use-peer-dns"]:
            # A client may acquire its lease before the configuration commit.
            c["dhcp"][dev] = True
            c["dhcp-clients"][dev] = {"use-peer-dns": True}
            _write_dns(c)


def activate(c, dev, enabled):
    """Reconcile one foreground udhcpc. Prior configuration can be replayed on failure."""
    dev = _device(dev)
    pidfile = _pidfile(dev)
    if enabled:
        from openros_pppoe import guard_interface
        guard_interface(dev)
        if not (Path("/sys/class/net") / dev).exists():
            raise ValueError("no such DHCP interface")
        if dev in c["servers"] and not c["servers"][dev].get("disabled"):
            raise ValueError("disable the DHCP server before starting a client on this interface")
        profile = _stored(c, dev)
        selected = _options(c, profile, dev)
        argv = ["/bin/busybox", "udhcpc", "-f", "-i", dev, "-p", str(pidfile), "-s", SCRIPT,
                "-R", "-O", "42"]
        if profile.get("script"):
            argv.extend(["-O", "43"])
        if profile["use-broadcast"] == "always":
            argv.append("-B")
        if 60 in selected:
            argv.extend(["-V", ""])
        for code, raw in selected.items():
            argv.extend(["-x", f"0x{code:02x}:{raw.hex()}"])
    _signal(dev, signal.SIGTERM)
    pidfile.unlink(missing_ok=True)
    with _lease_lock():
        _session(dev).unlink(missing_ok=True)
        _clear(c, dev)
        if peer_mode(c):
            _write_dns(c)
        if not enabled:
            return
        policy = {k: profile[k] for k in ("add-default-route", "default-route-distance", "use-peer-dns")}
        policy["generation"] = secrets.token_hex(16)
        net.atomic(_session(dev), json.dumps(policy))
    net.command(IP, "link", "set", "dev", dev, "up")
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "OPENROS_DHCP_ID": policy["generation"]},
                             start_new_session=True, close_fds=True)
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if child.poll() is not None:
            break
        if pidfile.exists() and pidfile.read_text().strip() == str(child.pid):
            return
        time.sleep(.025)
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
    raise ValueError("managed DHCP client did not start")


def _automatic(c, dev):
    physical = sorted(p.name for p in Path("/sys/class/net").iterdir() if (p / "device").exists())
    return bool(physical and physical[0] == dev and dev not in c.get("dhcp-client-removed", [])
                and not any(n == dev and ":" not in addr for n, addr in c["addresses"])
                and dev not in c["servers"] and dev not in c["ports"])


def _effective(c, dev, implicit=False):
    if not c["dhcp"].get(dev, implicit):
        return None
    row = _stored(c, dev)
    return (row["use-peer-dns"], row["add-default-route"], row["default-route-distance"],
            row["use-broadcast"], _options(c, row), bool(row.get("script")))


def _dns_update(before, after):
    if peer_mode(before) != peer_mode(after):
        net.restart_dns(after)
    elif peer_mode(after):
        refresh_dns(after)


def restore(current, goal):
    devices = (current["dhcp"].keys() | goal["dhcp"].keys() |
               set(current.get("dhcp-client-removed", [])) | set(goal.get("dhcp-client-removed", [])))
    for dev in sorted(devices):
        if (_effective(current, dev) != _effective(goal, dev)
                or (dev in current.get("dhcp-client-removed", [])) != (dev in goal.get("dhcp-client-removed", []))):
            activate(goal, dev, goal["dhcp"][dev] if dev in goal["dhcp"] else _automatic(goal, dev))
    _dns_update(current, goal)


def _select(rows, ref):
    if not ref:
        raise ValueError("expected a DHCP client selector")
    matches = [key for key, row in rows.items() if ref in (key, row.get("name")) or ref.upper() == row[".id"]]
    if len(matches) == 1:
        return matches[0]
    if not matches and re.fullmatch("[0-9]{1,6}", ref) and int(ref) < len(rows):
        return list(rows)[int(ref)]
    raise ValueError("missing or ambiguous DHCP client selector")


def _edit_option(c, action, args, kv):
    table = c["dhcp-client-options"]
    if action not in ("add", "set", "remove"):
        raise ValueError("expected client option add, set, remove or print")
    old = None
    if action == "add":
        if args and "name" not in kv:
            kv["name"] = args.pop(0)
        if len(table) >= 256:
            raise ValueError("too many DHCP client options")
    else:
        old = _select(_option_rows(c), selector(args, kv, "name", "option"))
        if old in PRESETS:
            raise ValueError("built-in DHCP client options are read-only")
    if args or action == "remove" and kv:
        raise ValueError("unexpected client option arguments")
    if action == "remove":
        result = table.pop(old)
        result = {**result, ".id": ident("client-option", old)}
    else:
        row = _option({**table.get(old, {}), **kv})
        new = row["name"]
        if new in PRESETS or new != old and new in table:
            raise ValueError("duplicate or reserved DHCP client option")
        if old and old != new:
            del table[old]
            for client in c["dhcp-clients"].values():
                keys = client.get("dhcp-options", "").split(",")
                if old in keys:
                    client["dhcp-options"] = ",".join(new if key == old else key for key in keys)
        table[new] = row
        result = _option_rows(c)[new]
    # Also check references from disabled profiles before removing an option.
    configured(c)
    return result


def _manual(dev, action, c):
    if not c["dhcp"].get(dev, True):
        raise ValueError("enable this DHCP client first")
    with _lease_lock():
        path = _session(dev)
        if path.is_file():
            policy = json.loads(path.read_text())
            policy["released"] = action == "release"
            net.atomic(path, json.dumps(policy))
            if action == "renew" and _state(dev).get("status") == "released":
                _lease(dev).unlink(missing_ok=True)
    if action == "renew":
        if not _signal(dev, signal.SIGUSR1):
            activate(c, dev, True)
        return
    if not _signal(dev, signal.SIGUSR2):
        raise ValueError("client is not running")
    # SIGUSR2 releases the current lease. The same worker waits for SIGUSR1,
    # retaining its settings without converting a release into a disable.
    for _ in range(100):
        if not _state(dev).get("address"):
            break
        time.sleep(.025)
    with _lease_lock():
        if _state(dev).get("address"):
            raise ValueError("client did not release its lease")
        net.atomic(_lease(dev), json.dumps({"status": "released"}))


def edit(c, action, args, kv):
    args, kv = list(args), dict(kv)
    options = action == "option"
    if options:
        action = args.pop(0) if args else "print"
    if action in ("print", "find", "get"):
        return read(_option_rows(c) if options else _public(c), "option" if options else "server",
                    action, args, kv)
    if action not in ("add", "set", "remove", "enable", "disable", "renew", "release"):
        raise ValueError("unsupported DHCP client operation")
    for key in ("dhcp-client-options", "dhcp-clients"):
        c.setdefault(key, {})
    removed = c.setdefault("dhcp-client-removed", [])
    before = copy.deepcopy(c)
    if options:
        result = _edit_option(c, action, args, kv)
        affected = [dev for dev in c["dhcp"] if _effective(before, dev) != _effective(c, dev)]
    else:
        rows = _public(c)
        if action == "add":
            dev = _device(kv.get("interface") or (args.pop(0) if args else None))
            if dev in c["dhcp"]:
                raise ValueError("DHCP client already configured, use set")
        else:
            ref = selector(args, kv, "interface", "server")
            if (action in ("enable", "disable") and ref and ref not in rows
                    and re.fullmatch("[A-Za-z_][a-zA-Z0-9_.:-]{0,14}", ref)
                    and not any(item["name"] == ref for item in rows.values())):
                dev = _device(ref)
            else:
                dev = _select(rows, ref)
        if args or action not in ("add", "set") and kv:
            raise ValueError("unexpected DHCP client arguments")
        if action in ("release", "renew"):
            _manual(dev, action, c)
            return _public(c)[dev]
        if action == "remove":
            c["dhcp"].pop(dev, None)
            c["dhcp-clients"].pop(dev, None)
            if dev not in removed:
                removed.append(dev)
            result = {".id": ident("dhcp-client", dev), "interface": dev, "removed": True}
        else:
            if len(c["dhcp"]) >= 256 and dev not in c["dhcp"]:
                raise ValueError("too many DHCP clients")
            if action in ("enable", "disable"):
                kv["disabled"] = action == "disable"
            if action == "set" and not kv:
                raise ValueError("expected at least one DHCP client property")
            profile = _profile(c, dev, {**_stored(c, dev), **kv})
            c["dhcp"][dev] = not profile["disabled"]
            c["dhcp-clients"][dev] = profile
            if dev in removed:
                removed.remove(dev)
            configured(c)
            result = {**profile, ".id": ident("dhcp-client", dev)}
        # Taking ownership of the implicit first-boot WAN profile or editing
        # its comment must not needlessly release the management address.
        running = _signal(dev)
        changed = _effective(before, dev, running) != _effective(c, dev)
        affected = [dev] if changed or running != c["dhcp"].get(dev, False) else []
    changed = []
    try:
        for dev in affected:
            old_active = _signal(dev)
            changed.append((dev, old_active))
            activate(c, dev, c["dhcp"].get(dev, False))
        _dns_update(before, c)
    except (OSError, ValueError, subprocess.SubprocessError):
        for dev, active in reversed(changed):
            activate(before, dev, active)
        _dns_update(c, before)
        raise
    return result


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("expected a DHCP event")
    try:
        event(sys.argv[1], os.environ)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        syslog.syslog(syslog.LOG_ERR, "DHCP client event failed: " + type(exc).__name__)
        sys.exit(1)
