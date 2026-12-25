# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What a PPP profile and a PPP secret ask for while a user is connected.

A profile has a rate limit, address lists, an interface list, chains for the packets, IPv6 pools and one session for each user. A secret
has the networks behind the user, an IPv6 prefix and a limit of bytes for each session. The script scheduler looks once a second, and does nothing while nobody asks."""
from __future__ import annotations

import hashlib
import ipaddress as ip
import json
import os
import re
import signal
import subprocess
import syslog
import threading
import time
from pathlib import Path

import openros_access as access
import openros_ppp_ipv6
from openros_ppp_ipv6 import LEASE
from openros_ppp_names import born

STATE = Path("/run/openros-ppp-sessions.json")
# When the last session of a user of the PPP secrets ended: {name: seconds since 1970}. A restart forgets it.
LEFT = Path("/run/openros-ppp-left.json")
# The interfaces of the users of the servers, by the names their programs gave them.
SERVED = re.compile(r"ppp\d|or(pptp|sstp)\d|ovs[0-9a-f]")
SYS = Path("/sys/class/net")
MARK = "PPP session"
NO_POOL = (None, "", "none")
PROTOCOL = "248"  # The routes of this module, and of nothing else.
SERVERS = {f"interface/{service}-server": service for service in ("pppoe", "l2tp", "pptp", "sstp", "ovpn")}
# The files with the links that the router starts. Each is the name of an interface that is there only while the link is up.
DIALED = {"lines": ("interface/pppoe-client", "interface/ppp-client", "interface/ppp-server"), "ppp-tunnels": ("interface/pptp-client",),
          "routing-sstp": ("interface/sstp-client",), "routing-l2tp": ("interface/l2tp-client",), "ovpn": ("interface/ovpn-client", "interface/ovpn-server/server")}
CLIENTS = tuple(f"interface/{service}-client" for service in ("pppoe", "l2tp", "pptp", "sstp", "ovpn", "ppp"))
# An entry of an address list ends by itself when nobody renews it. nft takes no more than some hundred days.
LIFE, RENEW = 30 * 86400, 86400
EVERY, SOON = 10, 5
REDIAL = 10


def asked(tables):
    """The profiles and secrets that have such settings."""
    return ({row["name"] for row in tables[access.PROFILE]
             if any(row.get(key) for key in ("rate-limit", "address-list", "interface-list", "incoming-filter", "outgoing-filter",
                                             "remote-ipv6-prefix-pool", "dhcpv6-pd-pool")) or row.get("only-one") == "yes"},
            {row["name"] for row in tables[access.SECRET]
             if not row["disabled"] and any(row.get(key) for key in ("routes", "ipv6-routes", "remote-ipv6-prefix", "limit-bytes-in",
                                                                     "limit-bytes-out"))})


def dialed():
    """The names of the links that the router starts, and of the entries for the users of its servers, up or not."""
    from openros_ppp_names import named, names
    found = set()
    for file, menus in DIALED.items():
        try:
            tables = json.loads((access.STATE.parent / f"{file}.json").read_text())["tables"]
        except (OSError, ValueError, KeyError):
            continue
        found.update(row["name"] for menu in menus for row in tables.get(menu, ()) if named(row))
        if file == "ppp-tunnels":
            found |= names(tables)
    return found


def refresh():
    """To Linux a link that connects again is another interface. Give it the addresses it has here, and the routes through it
    or to a gateway behind it."""
    import openros_network as net
    from openros_provider import locked
    here = {name for name in dialed() if (SYS / name).exists()}
    if not here:
        return
    with locked("network"):
        config, there, behind = net.load(), set(), []
        for link in json.loads(net.command("ip", "-j", "address", "show")):
            if link.get("ifname") in here:
                for addr in link.get("addr_info", ()):
                    there.add((link["ifname"], f"{addr.get('local')}/{addr.get('prefixlen')}"))
                    behind += [ip.ip_interface(f"{addr['local']}/{addr['prefixlen']}").network,
                               *([ip.ip_network(addr["address"], strict=False)] if addr.get("address") else [])]
        for name, address in config["addresses"]:
            if name in here and (name, address) not in there:
                net.address(name, address)
                behind.append(ip.ip_interface(address).network)

        def through(row):
            gateway = row.get("gateway") and ip.ip_address(row["gateway"])
            return row.get("interface") in here or gateway and any(
                gateway.version == network.version and gateway in network and network.prefixlen for network in behind)
        net.settle_routes(config, [row for row in config["routes"] if through(row)])


def device(name):
    return bool(name) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", name) is not None


def _counters(row, name):
    if name:
        return [int((SYS / name / "statistics" / (way + "_bytes")).read_text()) for way in ("rx", "tx")]
    return [row.get("rx-bytes", 0), row.get("tx-bytes", 0)]


def sessions(tables, dialed=True):
    """The users who are connected and the links this router dialed: who, by which profile, through which interface."""
    from openros_management import rows_for
    found = []
    for menu, service in SERVERS.items():
        for row in rows_for(menu):
            if not row.get("connected"):
                continue
            # The users of an OpenVPN server share its interface.
            name = "" if service == "ovpn" else row.get("actual-interface", "")
            found.append({"user": row["user"], "service": service, "interface": name, "menu": menu, "id": row[".id"],
                          "name": row.get("name", ""), "local": row.get("local-address") or "",
                          "caller": row.get("caller-id") or _caller(row.get("real-address")), 
                          "radius": row.get("radius") in (True, "true"),
                          # Whom a PPPoE client called is the name of the service.
                          "called": row.get("service") or "" if service == "pppoe" else "",
                          "address": row.get("virtual-address" if service == "ovpn" else "address", ""), "bytes": _counters(row, name)})
    if any(path.name.startswith("ppp") for path in SYS.iterdir()):
        for row in rows_for("ppp/active"):
            if row.get("service") == "ppp" and row.get("profile"):
                found.append({"user": row["name"], "service": "ppp", "interface": row["interface"], "menu": "", "id": "",
                              "radius": row.get("radius") in (True, "true"), "name": f"<ppp-{row['name']}>", "local": row.get("local-address") or "", "caller": row.get("caller-id") or "",
                              "address": row.get("address", ""), "bytes": _counters(row, row["interface"])})
    result, profiles = [], {row["name"]: row for row in tables[access.PROFILE]}
    for item in found:
        if item.get("radius"):
            # The RADIUS server names the user, and may name a profile and a limit of its own.
            known = _granted(item["interface"])
            if known and known["profile"] in profiles:
                profile = dict(profiles[known["profile"]])
                profile.update({key: known[key] for key in ("rate-limit", "address-list") if known.get(key)})
                result.append({**item, "profile": profile, "secret": {}, "ipv6": access.ipv6(profile, tables[access.PROFILE])})
            continue
        secret = next((row for row in tables[access.SECRET] if row["name"] == item["user"] and not row["disabled"]
                       and row["service"] in ("any", item["service"])), None)
        if secret:
            profile = profiles[secret["profile"]]
            result.append({**item, "profile": profile, "secret": secret, "ipv6": item["service"] not in ("pptp", "sstp", "ovpn")
                           and access.ipv6(profile, tables[access.PROFILE])})
    for menu in CLIENTS if dialed else ():
        for row in rows_for(menu):
            name = row.get("actual-interface") or row.get("name", "")
            if not row.get("disabled") and row.get("profile") in profiles and device(name) and (SYS / name).exists():
                local, remote = _ends(name)
                result.append({"user": "", "service": "", "interface": name, "menu": "", "id": "", "address": local,
                               "name": row["name"], "local": local, "remote": remote, "caller": "",
                               "bytes": [0, 0], "profile": profiles[row["profile"]], "secret": {}})
    return result


def _granted(name):
    from openros_ppp_radius import login
    try:
        owner = access.pppd_owner(name)
    except (OSError, ValueError, IndexError):
        return None
    return owner and login(owner)


def _ends(name):
    """The addresses of a link: the one here and the one of the other end."""
    from openros_network import command
    links = json.loads(command("ip", "-j", "-4", "address", "show", "dev", name))
    return next(((addr["local"], addr.get("address", "").split("/")[0]) for link in links for addr in link.get("addr_info", ())), ("", ""))


def _caller(text):
    """OpenVPN adds the protocol and the port: udp4:192.0.2.1:40000, udp6:[2001:db8::1]:40000."""
    return re.sub(r"^(?:udp|tcp)[a-z0-9-]*:|:\d+$|[][]", "", text or "")


def wanted(rows, before=()):
    """What the sessions ask of the rest of the router: queues, jumps in the filter, address lists, routes, interface lists,
    IPv6 prefixes and DHCPv6 servers, and the sessions to end.
    before: the sessions that were there already. With one session for each user those stay."""
    from openros_dhcp import networks_behind, shape
    asks = {key: [] for key in ("queues", "filters", "lists", "routes", "members", "prefixes", "servers", "ends")}
    lists, routes, ends, held = set(), asks["routes"], asks["ends"], set()
    for row in sorted(rows, key=lambda row: key(row) not in before):
        profile, secret = row["profile"], row["secret"]
        limits = [int(secret.get("limit-bytes-" + way) or 0) for way in ("in", "out")]
        if any(limit and count >= limit for limit, count in zip(limits, row["bytes"])):
            ends.append(row)
            continue
        if row["user"] and profile.get("only-one") == "yes":
            if row["user"] in held:
                ends.append(row)
                continue
            held.add(row["user"])
        address = str(ip.IPv4Address(row["address"])) if row["address"] else ""
        for word in filter(None, profile.get("address-list", "").split(",") if address else ()):
            lists.add((word, address))
        name = f"{row['service']}-{row['user']}" if row["user"] else row["interface"]
        if profile.get("rate-limit") and (row["interface"] or address):
            # The first number is what this router receives from the other end. A user may always have what the limit says.
            limit = shape(profile["rate-limit"])
            entry = row.get("name", "") if row["user"] else ""
            asks["queues"].append({"limit-at": limit["max-limit"], "name": entry if entry[:1] not in ("", "<") else f"<{name}>", "target": row["interface"] or address, "parent": profile.get("parent-queue", ""),
                                   "queue": profile.get("queue-type", ""), "before": profile.get("insert-queue-before", ""),
                                   **limit})
        for key_, side, end in (("incoming-filter", "in", "src"), ("outgoing-filter", "out", "dst")):
            if profile.get(key_) and (row["interface"] or address):
                # The users of an OpenVPN server share its interface.
                match = {side + "-interface": row["interface"]} if row["interface"] else {end + "-address": address}
                asks["filters"].append({"chain": "ppp", **match, "action": "jump", "jump-target": profile[key_]})
        if row["interface"] and profile.get("interface-list"):
            asks["members"].append([profile["interface-list"], row["interface"]])
        if row["interface"] and row.get("ipv6"):
            link = {"interface": row["interface"], "user": name}
            if secret.get("remote-ipv6-prefix"):
                asks["prefixes"].append({**link, "prefix": secret["remote-ipv6-prefix"]})
            elif profile.get("remote-ipv6-prefix-pool") not in NO_POOL:
                asks["prefixes"].append({**link, "pool": profile["remote-ipv6-prefix-pool"],
                                         "reuse": profile.get("remote-ipv6-prefix-reuse") is True})
            if profile.get("dhcpv6-pd-pool") not in NO_POOL:
                asks["servers"].append({**link, "pool": profile["dhcpv6-pd-pool"], "lease-time": profile.get("dhcpv6-lease-time") or LEASE})
            routes += [[*item, row["interface"]] for item in access.ipv6_behind(secret.get("ipv6-routes", ""))]
        if row["interface"] and address:
            for item in networks_behind(secret.get("routes", "")):
                target, gateway, distance = (*item, *(address, 1)[len(item) - 1:])
                routes.append([target, gateway, distance, row["interface"] if gateway == address else ""])
    return {**asks, "lists": [list(item) for item in sorted(lists)], "members": sorted(asks["members"])}


def key(row):
    return "/".join((row["menu"], row["interface"], row["id"], row["user"]))


def _end(row):
    """End one session. The other end may call again, and then counts from zero."""
    if row["menu"]:
        from openros_management import change
        change(row["menu"], "disconnect", {".id": row["id"]})
        return
    owner = access.pppd_owner(row["interface"])
    if owner:
        handle = os.pidfd_open(owner[1])
        try:
            if access.pppd_owner(row["interface"]) == owner:
                signal.pidfd_send_signal(handle, signal.SIGTERM)
        finally:
            os.close(handle)


def _route(verb, target, gateway, distance, name):
    six = ":" in target
    through = (["via", gateway] if gateway and (six or not name) else []) + (["dev", name] if name else [])
    return subprocess.run(["ip", "-6" if six else "-4", "route", verb, target, *through, "proto", PROTOCOL, "metric", str(distance)],
                          capture_output=True, timeout=10).returncode == 0


def apply(rows):
    from openros_dhcp import _lists
    from openros_network import atomic
    before = json.loads(STATE.read_text()) if STATE.exists() else {}
    asks = wanted(rows, before.get("sessions", ()))
    queues, filters, lists, routes, members, ends = (asks[key] for key in ("queues", "filters", "lists", "routes", "members", "ends"))
    for name, prefix in openros_ppp_ipv6.apply(asks["prefixes"], asks["servers"]).items():
        routes.append([prefix, "", 1, name])
    for item in before.get("routes", []):
        if item not in routes:
            _route("del", *item)
    if routes and "routes" not in before:
        # Whatever is there of an earlier run has no owner any more.
        for family in ("-4", "-6"):
            subprocess.run(["ip", family, "route", "flush", "proto", PROTOCOL], capture_output=True, timeout=10)
    # A route that exists already, or one without a way to its gateway, is tried again at the next look.
    routes = [item for item in routes if item in before.get("routes", []) or _route("add", *item)]
    if queues != before.get("queues", []):
        import openros_qos
        openros_qos.dynamic("ppp", queues)
    now, listed, renewed = time.monotonic(), before.get("lists", []), before.get("renewed", 0)

    def save():
        if queues or filters or listed or routes or rows:
            atomic(STATE, json.dumps({"queues": queues, "filters": filters, "routes": routes, "members": members, "lists": listed, "renewed": renewed,
                                      "sessions": [key(row) for row in rows]}))
        else:
            STATE.unlink(missing_ok=True)

    save()
    if filters != before.get("filters", []):
        import openros_firewall
        openros_firewall.reload()
    if members != before.get("members", []):
        from openros_firewall import refresh_interfaces
        refresh_interfaces()
    if lists != listed or lists and now - renewed > RENEW:
        # This loads the firewall again.
        _lists({tuple(item): LIFE for item in lists}, bool(listed), MARK)
        listed, renewed = lists, now
        save()
    for row in ends:
        _end(row)


def _shared():
    """The interfaces of the OpenVPN servers."""
    if not (access.STATE.parent / "ovpn.json").exists():
        return set()
    from openros_ovpn import served
    try:
        return set(served())
    except (OSError, ValueError, KeyError):
        return set()


def left():
    try:
        return json.loads(LEFT.read_text())
    except (OSError, ValueError):
        return {}


def in_pools():
    """[(pool or address of the profile, address, server and caller, user)] of the users whose address is not one of their own."""
    with access._locked():
        tables = access._load()["tables"]
    words = {"l2tp": "L2TP", "pptp": "PPTP", "sstp": "SSTP", "pppoe": "PPPoE"}
    return [(row["profile"]["remote-address"], row["address"], f"{words.get(row['service'], 'PPP')}<{row['caller']}>", row["user"])
            for row in sessions(tables, dialed=False)
            if row["address"] and row["profile"].get("remote-address") and not row["secret"].get("remote-address")]


def filter_rules():
    """The jumps to the chains of the profiles. They stand in the chain ppp of the filter, which the user's own rules lead to."""
    try:
        return json.loads(STATE.read_text()).get("filters", [])
    except (OSError, ValueError):
        return []


def listed():
    """The links that are in an interface list because of their profile, as rows of the members of the lists."""
    try:
        members = json.loads(STATE.read_text()).get("members", [])
    except (OSError, ValueError):
        return []
    return [{".id": "*" + hashlib.sha256("/".join(item).encode()).hexdigest()[:8].upper(), "list": item[0], "interface": item[1],
             "dynamic": True} for item in members if (SYS / item[1]).exists()]


class Follower:
    """Looks at the interfaces every time, and at the sessions when one came or went, or now and then."""

    def __init__(self):
        self.seen, self.stamp, self.due, self.soon, self.active = None, None, 0.0, 0, False
        self.links, self.next, self.failure = None, 0.0, ""
        # The sessions at the last look, or None while no profile has a script.
        self.rows, self.hooked = None, False
        # The users with a secret, and whether there can be any.
        self.users, self.known = set(), False

    def _dial(self):
        import openros_routing_l2tp
        try:
            openros_routing_l2tp.follow()
            self.failure = ""
        except Exception as exc:  # The next look tries again.
            if str(exc) != self.failure:
                self.failure = str(exc)
                syslog.syslog(syslog.LOG_WARNING, f"The L2TP client did not start: {self.failure[:200]}")

    def ends(self, name):
        return _ends(name)

    def profiles(self):
        return self.tables[access.PROFILE]

    def poll(self):
        if time.monotonic() >= self.next and not (self.links and self.links.is_alive()):
            # The start of a client can take seconds, and scripts wait for nothing here.
            self.next = time.monotonic() + REDIAL
            self.links = threading.Thread(target=self._dial, name="l2tp", daemon=True)
            self.links.start()
        try:
            state = access.STATE.stat()
        except FileNotFoundError:
            return
        now, stamp = time.monotonic(), (state.st_ino, state.st_mtime_ns)
        if stamp != self.stamp:
            with access._locked():
                self.tables = access._load()["tables"]
            self.hooked = any(row.get("on-up") or row.get("on-down") for row in self.tables[access.PROFILE])
            self.known = any(not row["disabled"] for row in self.tables[access.SECRET])
            self.stamp, self.active, self.seen = stamp, any(asked(self.tables)) or STATE.exists() or self.hooked or self.known, None
            if not self.hooked:
                self.rows = None
        if not self.active:
            return
        seen = {(path.name, (path / "ifindex").read_text()) for path in SYS.iterdir()
                if (path / "type").exists() and (path / "type").read_text().strip() in ("512", "65534")}
        if seen != self.seen:
            # A session has its address, and a server lists it, a moment after its interface is there.
            self.seen, self.soon, self.due = seen, SOON, 0
        if now < self.due:
            return
        self.soon -= 1
        # The users of an OpenVPN server come and go without an interface of their own.
        self.due = now + (1 if self.soon > 0 or self.hooked and any(row["service"] == "ovpn" for row in self.rows or ()) else EVERY)
        asking = any(asked(self.tables))
        served = self.known and (any(SERVED.match(born(name)) for name, _ in seen) or not _shared().isdisjoint(name for name, _ in seen))
        rows = sessions(self.tables) if asking or self.hooked or served else []
        self._gone({row["user"] for row in rows if row["secret"]})
        if self.hooked:
            self.rows = rows
        if asking or STATE.exists():
            apply(rows if asking else [])
        self.active = asking or STATE.exists() or self.hooked or self.known

    def _gone(self, users):
        if gone := self.users - users:
            from openros_network import atomic
            names = {row["name"] for row in self.tables[access.SECRET]}
            atomic(LEFT, json.dumps({name: when for name, when in {**left(), **dict.fromkeys(gone, int(time.time()))}.items() if name in names}))
        self.users = users
