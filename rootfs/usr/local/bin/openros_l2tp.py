# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Static Linux L2TPv3 Ethernet sessions. Independent of pppd, xl2tpd and IPsec."""
from __future__ import annotations

import ipaddress as ip
import json
from pathlib import Path
import re
import secrets
import subprocess

import openros_names as names
import openros_network as net
import openros_provider as provider
import openros_storage as storage

MENU = "interface/l2tp-ether"
SCHEMAS = {
    MENU: (provider.EDIT,
           "*name *interface *local-address *connect-to *#local-tunnel-id *#remote-tunnel-id "
           "*#local-session-id *#remote-session-id encapsulation #local-port #remote-port #max-mtu "
           "bridge mac-address ?use-l2-specific-sublayer cookie-length send-cookie peer-cookie ?disabled comment !running !status !actual-mtu !unmanaged-mode !l2tp-protocol-version "
           "!rx-packets !tx-packets !rx-bytes !tx-bytes !rx-errors !tx-errors"),
}
SINGLE = set()
HINTS = {
    MENU: "Static L2TPv3 Ethernet. Select the IPv4 transport interface and reverse both ID pairs on the peer. "
          "Encapsulation is udp or ip. The two cookies of 4 or 8 bytes are hex digits, reversed on the peer. Optional managed bridge. Starts disabled. No authentication or encryption. "
          "Use a trusted or independently protected underlay. Running means installed locally, not peer reachability.",
}
DEFAULTS = {MENU: {"disabled": True, "encapsulation": "udp", "local-port": 17010, "remote-port": 17010,
                   "max-mtu": 1400, "bridge": ""}}
SYS = Path("/sys/class/net")
# The bytes of a cookie.
COOKIES = {"0": 0, "4-bytes": 4, "8-bytes": 8}


def _host(value):
    try:
        address = ip.IPv4Address(value)
    except ValueError:
        raise ValueError(f"{value} is neither an IPv4 address nor a DNS name") from None
    if (address.is_multicast or address.is_reserved or address.is_loopback or address.is_link_local
            or int(address) < 1 << 24 or value != str(address)):
        raise ValueError("L2TPv3 requires unicast IPv4 endpoints")
    return str(address)


def _mac(value):
    if not re.fullmatch("(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", value) or int(value[:2], 16) & 1 or not int(value.replace(":", ""), 16):
        raise ValueError("Expected a MAC address of one device, such as 02:00:00:00:00:01")
    return value


def _validate(tables):
    if len(tables[MENU]) > 64:
        raise ValueError("Use at most 64 static Ethernet sessions")
    taken = {r["name"] for r in tables[MENU]}
    local_tunnels, local_sessions, remote, udp = set(), set(), set(), set()
    for row in tables[MENU]:
        name, dev = net.name(row["name"]), net.name(row["interface"])
        bridge = net.name(row["bridge"]) if row["bridge"] else ""
        if (dev in taken or bridge in taken or dev == bridge or {name, dev, bridge} & {"lo", "all", "default"}
                or ":" in name):
            raise ValueError("Choose separate tunnel, transport and bridge interfaces")
        src, dst = _host(row["local-address"]), row["connect-to"].lower() if names.is_name(row["connect-to"]) else _host(row["connect-to"])
        if src == dst:
            raise ValueError("Choose distinct endpoints")
        for side in ("local", "remote"):
            for kind in ("tunnel", "session"):
                net.number(row[side + "-" + kind + "-id"], 1, 4294967295)
        key = (dst, row["remote-tunnel-id"], row["remote-session-id"])
        if (row["local-tunnel-id"] in local_tunnels or row["local-session-id"] in local_sessions
                or key in remote):
            raise ValueError("Use distinct local tunnel IDs, session IDs and remote session tuples")
        local_tunnels.add(row["local-tunnel-id"])
        local_sessions.add(row["local-session-id"])
        remote.add(key)
        net.number(row["max-mtu"], 576, 9000)
        if row["encapsulation"] not in ("udp", "ip"):
            raise ValueError("Use udp or ip encapsulation")
        for field in ("local-port", "remote-port"):
            net.number(row[field], 1024, 65535)
        if row["encapsulation"] == "udp":
            bind = src, row["local-port"]
            if bind in udp or row["local-port"] == 1701:
                raise ValueError("Choose a distinct local UDP endpoint outside the PPP/L2TP service port")
            udp.add(bind)
        if row.get("mac-address"):
            _mac(row["mac-address"])
        if row.get("cookie-length", "0") not in COOKIES:
            raise ValueError("Choose a cookie length of 0, 4-bytes or 8-bytes")
        for field in ("send-cookie", "peer-cookie"):
            text = row.get(field, "")
            if not re.fullmatch("(?:[0-9a-fA-F]{8}){0,2}", text):
                raise ValueError(f"Expected 8 or 16 hexadecimal digits for {field}, or an empty string")
            if _cookie(row) and len(text) != 2 * _cookie(row):
                raise ValueError(f"cookie-length={row['cookie-length']} needs a {field} of {2 * _cookie(row)} hexadecimal digits")
        if len(row.get("comment", "")) > 255:
            raise ValueError("Comment too long")


def _cookie(row):
    """The size of the cookies in use."""
    return COOKIES[row.get("cookie-length", "0")]


def _sublayer(row):
    """Every session had this header before there was a choice."""
    return row.get("use-l2-specific-sublayer", True)


DB = provider.Database("l2tp", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _file(row):
    return Path("/run") / ("openros-l2tp-" + row[".id"][1:] + ".json")


def _value(dev, path):
    try:
        return (SYS / dev / path).read_text().strip()
    except OSError:
        return ""


def _tunnel_args(r):
    args = ["tunnel_id", r["local-tunnel-id"], "peer_tunnel_id", r["remote-tunnel-id"],
            "encap", r["encapsulation"], "local", r["local-address"], "remote", r["connect-to"]]
    if r["encapsulation"] == "udp":
        args.extend(("udp_sport", r["local-port"], "udp_dport", r["remote-port"], "udp_csum", "on"))
    return args


def _session_args(r):
    args = ["tunnel_id", r["local-tunnel-id"], "session_id", r["local-session-id"], "peer_session_id", r["remote-session-id"],
            "name", r["name"], "l2spec_type", "default" if _sublayer(r) else "none"]
    if _cookie(r):
        args += ["cookie", r["send-cookie"].lower(), "peer_cookie", r["peer-cookie"].lower()]
    return args


def _sessions():
    text = net.command("ip", "l2tp", "show", "session")
    result = {}
    for block in re.split(r"(?im)(?=^Session\s+[0-9]+ in tunnel )", text):
        match = re.match(r"Session\s+([0-9]+) in tunnel ([0-9]+)", block, re.I)
        if not match:
            if block.strip():
                raise ValueError("Cannot identify current L2TP session ownership")
            continue
        peer = re.search(r"Peer session\s+([0-9]+),\s+tunnel\s+([0-9]+)", block, re.I)
        name = re.search(r"interface name:\s*(\S+)", block, re.I)
        key = int(match[2]), int(match[1])
        result[key] = (int(peer[2]), int(peer[1]), name[1]) if peer and name else None
    return result


def _owned(row, sessions):
    if not _file(row).exists():
        return False
    dev = row["name"]
    marker = json.loads(storage._read(_file(row), 512))
    return (marker["index"] == _value(dev, "ifindex")
            and marker["alias"] == _value(dev, "ifalias")
            and sessions.get((row["local-tunnel-id"], row["local-session-id"])) ==
            (row["remote-tunnel-id"], row["remote-session-id"], dev))


def _eligible(row):
    dev, src, dst, bridge = row["interface"], row["local-address"], row["connect-to"], row["bridge"]
    network = net.load()
    if (row["name"] in network["links"] or row["name"] in network["ports"]
            or (SYS / row["name"]).exists()):
        raise ValueError("Device name belongs to an existing interface")
    links = json.loads(net.command("ip", "-j", "-4", "address", "show"))
    addresses = {r["ifname"]: {a.get("local") for a in r.get("addr_info", [])} for r in links if "UP" in r.get("flags", [])}
    if src not in addresses.get(dev, set()) or any(dst in ips for ips in addresses.values()):
        raise ValueError("Assign the local endpoint to the selected active transport and use a nonlocal peer")
    # A local kernel route lookup does not contact the remote endpoint. Do
    # not send encapsulated Ethernet back through its own access bridge.
    routes = json.loads(net.command("ip", "-j", "-4", "route", "get", dst, "from", src))
    if (len(routes) != 1 or routes[0].get("dev") != dev
            or routes[0].get("type", "unicast") != "unicast" or dev in network["ports"]):
        raise ValueError("The IPv4 peer route must use the selected independent transport")
    mtu = int(_value(dev, "mtu") or 0)
    overhead = (50 if row["encapsulation"] == "udp" else 38) + 4 * _sublayer(row) + _cookie(row)
    if row["max-mtu"] + overhead > mtu:
        raise ValueError("Allow headroom for the inner Ethernet and L2TPv3 headers")
    if bridge:
        if (network["links"].get(bridge, {}).get("kind") != "bridge"
                or _value(bridge, "bridge/vlan_filtering") != "0"):
            raise ValueError("Select an existing managed bridge without VLAN filtering")
        chain = set()
        while dev and dev not in chain:
            if dev == bridge or network["ports"].get(dev) == bridge:
                raise ValueError("The transport must be independent of its destination bridge")
            chain.add(dev)
            dev = network["links"].get(dev, {}).get("link")


def _del_session(row):
    net.command("ip", "l2tp", "del", "session", "tunnel_id", row["local-tunnel-id"],
                "session_id", row["local-session-id"])


def _del_tunnel(row):
    net.command("ip", "l2tp", "del", "tunnel", "tunnel_id", row["local-tunnel-id"])


def _attach(row):
    dev = row["name"]
    alias = "OpenROS-L2TPv3-" + row[".id"][1:]
    if _sessions().get((row["local-tunnel-id"], row["local-session-id"])) != (
            row["remote-tunnel-id"], row["remote-session-id"], dev):
        raise ValueError("Kernel did not create the expected Ethernet session")
    net.command("ip", "link", "set", "dev", dev, "mtu", row["max-mtu"], "alias", alias,
                *(["address", row["mac-address"]] if row.get("mac-address") else []))
    if row["bridge"]:
        net.command("ip", "link", "set", "dev", dev, "master", row["bridge"])
    storage._write(_file(row), json.dumps({"index": _value(dev, "ifindex"), "alias": alias, "remote": row["connect-to"]}).encode())
    net.command("ip", "link", "set", "dev", dev, "up")


def _placed(row):
    """The session with the address that the name of its other end has now, or None."""
    address = names.current(row["connect-to"])
    if address is None:
        return None
    if _host(address) == row["local-address"]:
        raise ValueError("Choose distinct endpoints")
    return {**row, "connect-to": address}


def _create(row):
    row = _placed(row)
    if row is None:
        return
    _eligible(row)
    # Exclusive kernel creation prevents adoption of administrator-created
    # sessions, including PPP sessions. Never delete a device by link name.
    net.command("ip", "l2tp", "add", "tunnel", *_tunnel_args(row))
    created = False
    try:
        net.command("ip", "l2tp", "add", "session", *_session_args(row))
        created = True
        _attach(row)
    except Exception:
        if created:
            _del_session(row)
        if not any(t == row["local-tunnel-id"] for t, _ in _sessions()):
            _del_tunnel(row)
        _file(row).unlink(missing_ok=True)
        raise


def _destroy(row):
    sessions = _sessions()
    if not _owned(row, sessions):
        raise ValueError("Session ownership changed. Refusing to remove an unmanaged tunnel")
    if sum(t == row["local-tunnel-id"] for t, _ in sessions) != 1:
        raise ValueError("This tunnel also carries an unmanaged session")
    master = SYS / row["name"] / "master"
    if (master.resolve().name if master.is_symlink() else "") != row["bridge"]:
        raise ValueError("Bridge attachment was modified outside the managed session")
    before = _installed(row)
    _del_session(row)
    try:
        _del_tunnel(row)
    except Exception:
        net.command("ip", "l2tp", "add", "session", *_session_args(row))
        _attach({**row, "connect-to": before})
        raise
    _file(row).unlink(missing_ok=True)


def _installed(row):
    """The address of the other end that the kernel has. None without a session."""
    if not _file(row).exists():
        return None
    # An earlier version wrote no address, and took no names.
    return json.loads(storage._read(_file(row), 512)).get("remote", row["connect-to"])


def called():
    """The names of the sessions that are on, for openros_names."""
    return [(row["connect-to"], 4) for row in DB.load()[MENU] if not row["disabled"] and names.is_name(row["connect-to"])]


def follow():
    """Take the sessions to the addresses that their names have now."""
    with provider.locked("network"), provider.locked("l2tp"):
        failed = None
        for row in DB.load()[MENU]:
            if row["disabled"] or not names.is_name(row["connect-to"]):
                continue
            address, now, item = names.current(row["connect-to"]), _installed(row), "l2tp-ether " + row["name"]
            if address is None or address == now:
                continue
            try:
                if now:
                    _destroy(row)
                _create(row)
                names.tell(item)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                names.failed(item, exc, "the kernel refuses the session")
                failed = exc
        if failed:
            raise failed


def _apply(tables, before):
    def active(state):
        return {r[".id"]: {k: v for k, v in r.items() if k != "comment"}
                for r in state[MENU] if not r["disabled"]}
    old, new = active(before), active(tables)
    if any(old[key] != new[key] for key in old.keys() & new.keys()):
        raise ValueError("Disable the session before changing transport settings")
    for key in old.keys() - new.keys():
        row = old[key]
        if _file(row).exists():
            _destroy(row)
    for key in new.keys() - old.keys():
        _create(new[key])


def read(path):
    if path != MENU:
        raise ValueError("Unknown Ethernet tunnel menu")
    with provider.locked("l2tp"):
        rows = DB.load()[MENU]
        sessions = _sessions() if any(_file(row).exists() for row in rows) else {}
        result = []
        for row in rows:
            dev = row["name"]
            owned = not row["disabled"] and _owned(row, sessions)
            running = owned and bool(int(_value(dev, "flags") or "0", 0) & 1)
            status = "disabled" if row["disabled"] else "installed" if running else "down" if owned else (
                names.why(row["connect-to"], 4, "l2tp-ether " + row["name"]) or "absent")
            item = {**row, "running": running, "status": status,
                    "mac-address": row.get("mac-address") or (_value(dev, "address").upper() if owned else ""),
                    "use-l2-specific-sublayer": _sublayer(row), "cookie-length": row.get("cookie-length", "0"),
                    "unmanaged-mode": True, "l2tp-protocol-version": "l2tpv3"}
            if owned:
                item["actual-mtu"] = int(_value(dev, "mtu") or 0)
                for field in ("rx-packets", "tx-packets", "rx-bytes", "tx-bytes", "rx-errors", "tx-errors"):
                    item[field] = int(_value(dev, "statistics/" + field.replace("-", "_")) or 0)
            result.append(item)
        return result


def change(path, verb, attrs):
    attrs = {key: value.upper() if key == "mac-address" else value for key, value in attrs.items()}
    if verb == "add":
        # The kernel would give the device another address at every start.
        attrs = {"use-l2-specific-sublayer": "false", **attrs,
                 "mac-address": attrs.get("mac-address") or "FE:" + secrets.token_bytes(5).hex(":").upper()}
    with provider.locked("network"):
        return DB.change(path, verb, attrs, apply=_apply)


def check_detach(devices, *, port_only=False):
    for row in DB.load()[MENU]:
        if row["name"] in devices or not port_only and {row["interface"], row["bridge"]} & devices:
            raise ValueError("Remove dependent L2TP Ethernet sessions first")


def boot():
    if not DB.path.exists():
        return
    failed = 0
    with provider.locked("network"), provider.locked("l2tp"):
        for row in DB.load()[MENU]:
            if row["disabled"]:
                continue
            try:
                if not _file(row).exists() or not _owned(row, _sessions()):
                    _create(row)
            except (OSError, ValueError, subprocess.SubprocessError):
                failed += 1
    if failed:
        raise ValueError(f"{failed} managed L2TPv3 Ethernet sessions unavailable")
