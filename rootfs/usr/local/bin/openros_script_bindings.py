# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The events of DHCP clients, DHCPv6 servers, PPP sessions and virtual routers, for the script scheduler.

Each look compares what there is with the look before, and tells what is different as (kind, name, script, variables, key).
All variables are texts, as on the reference, except where a function says otherwise."""
from __future__ import annotations

import ipaddress as ip
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

import openros_network as net
import openros_script as language

ROUTER = {"vrrp-master": "on-master", "vrrp-backup": "on-backup", "vrrp-fail": "on-fail"}


def _clients6():
    import openros_dhcp_edge as edge
    return {net.name(row["interface"]): row for row in edge.read(edge.CLIENT) if not row["disabled"]} if edge.STATE.exists() else {}


def _addresses(values, version):
    if isinstance(values, str):
        values = values.replace(",", " ").split()
    if not isinstance(values, list) or len(values) > 16:
        raise ValueError("invalid DHCP address list")
    address = ip.IPv4Address if version == 4 else ip.IPv6Address
    return [str(address(item)) for item in values]


def _option(addresses):
    return b"".join(ip.ip_address(value).packed for value in addresses).decode("latin-1")


def _lease4(dev):
    from openros_dhcp_client import _state
    state = _state(dev)
    if not state.get("address") or state.get("expires", 0) <= time.time():
        return None
    try:
        if state.get("ifindex") != socket.if_nametoindex(dev):
            return None
    except OSError:
        return None
    addr = ip.IPv4Interface(state["address"])
    gateway = _addresses([state["gateway"]] if state.get("gateway") else [], 4)
    server = _addresses([state["server"]] if state.get("server") else [], 4)
    vendor = state.get("vendor-specific-hex", "")
    vendor = bytes.fromhex(vendor).decode("latin-1") if re.fullmatch(r"(?:[0-9a-fA-F]{2}){1,255}", str(vendor)) else ""
    # The options that this client keeps, with one character for each byte.
    options = {"1": addr.netmask.packed.decode("latin-1"), "15": state.get("domain", ""), "3": _option(gateway),
               "42": _option(_addresses(state.get("ntp", []), 4)), "43": vendor,
               "51": state["lifetime"].to_bytes(4, "big").decode("latin-1") if state.get("lifetime") else "",
               "53": "\x05", "54": _option(server), "6": _option(_addresses(state.get("dns", []), 4))}
    return {"bound": "1", "server-address": server[0] if server else "", "lease-address": str(addr.ip), "interface": dev,
            **({"gateway-address": gateway[0]} if gateway else {}), "vendor-specific": vendor,
            "lease-options": {code: options[code] for code in sorted(options) if options[code]}}


def _lease6(row):
    prefix = str(ip.IPv6Network(row["prefix"])) if row.get("prefix") else ""
    addr = str(ip.IPv6Interface(row["address"]).ip) if row.get("address") else ""
    if not prefix and not addr:
        return None
    dns = _addresses(row.get("dns-servers", []), 6)
    return {**({"pd-valid": "1", "pd-prefix": prefix} if prefix else {}), **({"na-valid": "1", "na-address": addr} if addr else {}),
            "options": {"23": _option(dns)} if dns else {}}


def _numbers():
    """{name: the number of the item} of the interfaces. The command engine gives the numbers. It is large, and a session
    comes now and then only, so it does not stay in this process."""
    found = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), "--numbers"], capture_output=True, timeout=60, stdin=subprocess.DEVNULL)
    return json.loads(found.stdout) if not found.returncode else {}


def _known(fields):
    """A lease without the time that it has left, which each renewal can change."""
    return fields and {**fields, "lease-options": {**fields.get("lease-options", {}), "51": ""}}


def _stamp(path):
    try:
        found = path.stat()
        return found.st_ino, found.st_mtime_ns, found.st_size
    except OSError:
        return None


class Bindings:
    def __init__(self, boot=False):
        """boot: nothing had its script before, so what is there at the first look is new."""
        self.boot = boot
        self.leases, self.lease_scripts, self.lease_stamp, self.lease_end = {}, None if not boot else {}, None, None
        self.patience = 3
        self.clients = {"client4": {} if boot else None, "client6": {} if boot else None}
        self.client_scripts = {"client4": {}, "client6": {}}
        self.sessions = {} if boot else None
        self.routers = {} if boot else None
        from openros_ppp_follow import Follower
        self.follower = Follower()

    def _clients(self, kind):
        """What the DHCP clients of this router got or lost."""
        if kind == "client4":
            config = net.load()
            rows = {net.name(dev): row for dev, row in config.get("dhcp-clients", {}).items() if config.get("dhcp", {}).get(dev)}
            current = {dev: _lease4(dev) for dev in rows}
        else:
            rows = _clients6()
            current = {dev: _lease6(row) for dev, row in rows.items()}
        old, self.clients[kind] = self.clients[kind], current
        # A client that somebody disabled or removed gives its lease back, and its script hears of it as well.
        scripts = {**self.client_scripts[kind], **{dev: row.get("script") for dev, row in rows.items()}}
        self.client_scripts[kind] = {dev: scripts[dev] for dev in rows}
        events = []
        for dev, lease in {**dict.fromkeys(old or ()), **current}.items():
            previous = lease if old is None else old.get(dev)
            if _known(lease) == _known(previous):
                continue
            if lease is None:
                lease = {key: "0" if key in ("bound", "pd-valid", "na-valid") else value for key, value in previous.items()
                         if key not in ("lease-options", "options")}
            events.append((kind, dev, scripts.get(dev), lease))
        return events

    def _server6(self):
        """What the clients of the DHCPv6 servers got or gave back since the last look."""
        import openros_dhcp6 as server
        def stamp():
            return [_stamp(path) for path in (server.STATE, server.RUN / "clients.json", *server._files())]
        now = stamp()
        if now == self.lease_stamp and (self.lease_end is None or time.time() < self.lease_end):
            return []
        scripts = server.scripts()
        leases = server.bound(scripts) if scripts else {}
        if stamp() != now:
            return []  # the server writes at this moment
        if self.patience and any(key[2] == "prefix" and not found[1] for key, found in leases.items() if key not in self.leases):
            self.patience -= 1
            return []  # who asked is written down a moment later
        self.patience = 3
        if self.lease_scripts is None:
            self.lease_scripts = scripts
            self.leases = leases
        events = []
        for bound, found, other in (("0", self.leases, leases), ("1", leases, self.leases)):
            for key in sorted(found.keys() - other.keys()):
                name, duid, kind, address = key
                # What the clients of a server have when it gets its script is no event.
                if name in scripts and (self.lease_scripts.get(name) or self.boot):
                    client = found[key][1]
                    events.append(("binding6", name, scripts[name], {
                        "bindingBound": bound, "bindingServerName": name, "bindingDUID": duid.replace(":", ""),
                        "bindingAddress": client if kind == "prefix" else address, **({"bindingPrefix": address} if kind == "prefix" else {})}))
        self.leases, self.lease_scripts, self.lease_stamp = leases, scripts, now
        self.lease_end = min((until for until, _ in leases.values()), default=None)
        return events

    def _ppp(self):
        """The users of the PPP servers here and the links that this router dialed."""
        self.follower.poll()
        rows = self.follower.rows
        if rows is None:
            self.sessions = {} if self.boot else None
            return []
        current, numbers = {}, None
        for row in rows:
            remote = row.get("remote", row["address"])
            if not row["local"] and row["interface"]:
                row["local"] = self.follower.ends(row["interface"])[0]
            if not remote or not row["local"]:
                continue  # Its addresses come a moment later.
            try:
                index = socket.if_nametoindex(row["interface"]) if row["interface"] else 0
            except OSError:
                continue
            key = row["name"], row["menu"], row["id"], index, remote
            if self.sessions and key in self.sessions:
                current[key] = row["profile"]["name"], self.sessions[key][1]
                continue
            if numbers is None:
                numbers = _numbers()
            # The addresses are of the type ip, and the interface is an item of its menu.
            current[key] = row["profile"]["name"], {
                **({"user": row["user"]} if row["user"] else {}), "local-address": language.Address(row["local"]),
                "remote-address": language.Address(remote), "caller-id": row["caller"], "called-id": row.get("called", ""),
                **({"interface": language.ItemId(numbers[row["interface"]])} if row["interface"] in numbers else {})}
        for key, value in (self.sessions or {}).items():
            if key not in current and key[3]:
                try:
                    # A link that is still there has not ended, whatever its rows say at this moment.
                    socket.if_indextoname(key[3])
                    current[key] = value
                except OSError:
                    pass
        events, profiles = [], {row["name"]: row for row in self.follower.profiles()}
        for way, found, other in (("down", self.sessions, current), ("up", current, self.sessions)):
            for key in found.keys() - other.keys() if self.sessions is not None else ():
                profile, fields = found[key]
                events.append((("ppp-" if "user" in fields else "dial-") + way, key[0], profiles.get(profile, {}).get("on-" + way), fields,
                               ("ppp", key[0])))
        self.sessions = current
        return events

    def _vrrp(self):
        """What became of the virtual routers since the last look."""
        import openros_vrrp as vrrp
        routers, words = {row["name"]: row for row in vrrp.rows()}, {}
        if any(row[key] for row in routers.values() for key in vrrp.SCRIPTS):
            from openros_redundancy import VRRP, read
            states = {"address-active": "vrrp-master", "waiting": "vrrp-backup", "disabled": ""}
            words = {row["name"]: states.get(row["state"], "vrrp-fail") for row in read(VRRP)}
        before, self.routers = self.routers, {name: words.get(name) for name in routers}
        events = []
        for name, kind in self.routers.items():
            # None is the state of a router at a time when no router had a script.
            old = None if before is None else before.get(name, "new")
            if kind and old is not None and kind != old and (old, kind) != ("new", "vrrp-fail"):
                # A new router has no address yet. That is no failure.
                events.append((kind, name, routers[name][ROUTER[kind]], {}, ("vrrp", name)))
        return events

    def poll(self):
        """Isolate providers so a temporarily unavailable one does not reset the others."""
        events, failed = [], False
        for sample in (lambda: self._clients("client4"), lambda: self._clients("client6"), self._server6, self._ppp, self._vrrp):
            try:
                events.extend(event for event in sample() if event[2])
            except (ValueError, TypeError, KeyError, IndexError, OSError, subprocess.SubprocessError):
                failed = True
        self.boot = False
        return events, failed


if __name__ == "__main__":
    import openros_engine
    print(json.dumps({row["name"]: row[".id"] for row in openros_engine.live().table("interface", True)}))
