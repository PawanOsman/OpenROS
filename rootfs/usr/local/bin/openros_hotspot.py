# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""IPv4 guest access on dedicated routed interfaces, with a sign-in page that is encrypted unless a profile says otherwise."""
import base64
import collections
import fcntl
from functools import lru_cache
import hashlib
import hmac
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress as ip
import json
import math
import os
from pathlib import Path
import re
import secrets
import select
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs
import zlib

import openros_hotspot_hosts as hosts
import openros_hotspot_page as page
import openros_hotspot_radius as radius
import openros_hotspot_web as web
import openros_network as net
import openros_provider as provider
import openros_storage as storage
from openros_dhcp import interval, mac, elapsed, shape
from openros_dns_static import GUESTS as NAMED
from openros_firewall_rules import PACKET_MARK, PROTOCOLS, mark as mark_number
from openros_management import management_config

BASE = "ip/hotspot"
PROFILE, USERS, GROUPS, ACTIVE, HOST, BIND, PORTS, WALL, IPWALL, COOKIES = (
    BASE + "/" + key for key in ("profile", "user", "user/profile", "active", "host", "ip-binding",
                                "service-port", "walled-garden", "walled-garden/ip", "cookie"))
EDIT = provider.EDIT
SCHEMAS = {
    BASE: (EDIT, "*name *interface address-pool profile idle-timeout keepalive-timeout login-timeout addresses-per-mac ?disabled comment "
           "!running !status !active-users !ip-of-dns-name !?invalid !?https !about"),
    PROFILE: ("add set remove", "*name hotspot-address dns-name ssl-certificate login-by http-cookie-lifetime mac-auth-mode "
              "mac-auth-password ?install-hotspot-queue rate-limit ?split-user-domain trial-uptime-limit trial-uptime-reset trial-user-profile ?use-radius "
              "?radius-accounting radius-interim-update nas-port-type radius-default-domain radius-location-id radius-location-name "
              "radius-mac-format smtp-server http-proxy comment !?default !about"),
    USERS: (EDIT + " reset-counters", "*name password otp-secret server profile address mac-address email limit-uptime limit-bytes-in "
            "limit-bytes-out limit-bytes-total ?disabled comment !active !uptime !bytes-in !bytes-out !packets-in !packets-out "
            "!?default !?dynamic !about"),
    GROUPS: ("add set remove", "*name address-pool session-timeout idle-timeout keepalive-timeout status-autorefresh shared-users rate-limit "
             "queue-type parent-queue insert-queue-before incoming-filter outgoing-filter incoming-packet-mark outgoing-packet-mark "
             "address-list ?transparent-proxy ?add-mac-cookie mac-cookie-timeout open-status-page ?advertise advertise-url advertise-interval advertise-timeout "
             "~on-login ~on-logout comment !?default"),
    ACTIVE: ("remove login", "!server !user !domain !address !mac-address !login-by !uptime !idle-time !session-time-left !idle-timeout "
             "!keepalive-timeout !limit-bytes-in !limit-bytes-out !limit-bytes-total !bytes-in !bytes-out !packets-in "
             "!packets-out !?radius !?blocked !comment"),
    HOST: ("remove make-binding", "!server !address !to-address !mac-address !authorized !bypassed !?static !?dynamic !?DHCP !state !uptime "
           "!idle-time !host-dead-time !idle-timeout !keepalive-timeout !found-by !bytes-in !bytes-out !packets-in !packets-out"),
    BIND: (EDIT + " move", "server address mac-address to-address type ?disabled comment"),
    PORTS: ("", "!name !ports !protocol"),
    WALL: (EDIT + " move reset-counters reset-counters-all",
           "server src-address dst-address method dst-host dst-port path action ?disabled comment !hits"),
    IPWALL: (EDIT + " move", "server src-address src-address-list dst-address dst-address-list dst-host protocol dst-port action ?disabled comment"),
    COOKIES: ("remove", "!user !server !mac-address !expires-in !?mac-cookie"),
}
SINGLE = set()
SECRET_FIELDS = {USERS: {"password", "otp-secret"}, PROFILE: {"mac-auth-password"}}
HINTS = {
    BASE: "Use a dedicated routed guest LAN with a static IPv4 address. Enabling restricts router access to DNS, DHCP and the portal. IPv6 forwarding is blocked. Configure DHCP and upstream NAT separately.",
    PROFILE: "Use a local certificate name without extension. The HTTPS portal listens on port 64873, and the router leads port 443 of its address there. "
             "With DNS Name the DNS service of this router leads that name to the portal. "
             "Without an address the portal takes the one of the interface. Guests sign in by https. Add cookie to let a browser sign in "
             "again by itself, mac-cookie to know a device by its Ethernet address after it signed in once, mac to let in the "
             "devices whose Ethernet address is a user name, or trial to let every device in for a while. http-chap and http-pap open a "
             "page without encryption on port 80 as well. With http-chap the browser sends a digest that counts once, with http-pap "
             "it sends the password readable, and /login takes username and password from the address too. Browsers are led to that page only "
             "without https. With RADIUS the servers of "
             "/radius for the hotspot are asked about users that are not in the list here.",
    USERS: "Local HotSpot credentials are hashed. While a profile has http-chap, passwords that are set are also kept readable, because "
           "the digest of a browser cannot be checked without them. Limits count over all sessions until the counters are reset. A user without a "
           "password can only sign in by an Ethernet address. The address is the one the guest gets for the rest of the network. "
           "The limits of default-trial hold for every trial.",
    GROUPS: "Without a session timeout a guest stays signed in. Rate limit is what the guest sends, a slash and what the guest receives. "
            "Status autorefresh is how often the page of a signed-in guest reloads. The filters are chains of the firewall, which a "
            "rule has to lead to through the chain hotspot.",
    ACTIVE: "Removing a row disconnects that session.",
    COOKIES: "Removing a cookie of a signed-in guest also ends the session.",
    BIND: "Use blocked or bypassed with an IPv4 address or range, a MAC address, or both. The first match counts. To address is "
          "what the device is to the rest of the network.",
    WALL: "Web exceptions by host name or IPv4 network. Without a port they cover 80 and 443. First matching rule wins. "
          "An entry that names nothing matches everything. A method, a path or a pattern of host names counts for http, where the "
          "router reads the request and passes it on. The method CONNECT stands for https.",
    IPWALL: "IPv4 exceptions before guests sign in. An entry that names nothing matches everything.",
}
# Ways to sign in. The page is encrypted with https. Without it, or beside it with one of OPEN, there is one that is not.
METHODS = ("https", "cookie", "mac", "mac-cookie", "trial", "http-chap", "http-pap")
OPEN = {"http-chap", "http-pap"}
MAC_MODES = ("mac-as-username", "mac-as-username-and-password")
DEFAULTS = {
    BASE: {"profile": "default", "address-pool": "", "idle-timeout": "5m", "keepalive-timeout": "none", "login-timeout": "none",
           "addresses-per-mac": "2", "disabled": True},
    PROFILE: {"dns-name": "", "hotspot-address": "0.0.0.0", "ssl-certificate": "", "login-by": "https", "http-cookie-lifetime": "3d",
              "mac-auth-mode": "mac-as-username", "mac-auth-password": "", "smtp-server": "0.0.0.0", "http-proxy": "0.0.0.0:0",
              "install-hotspot-queue": False, "rate-limit": "",
              "split-user-domain": False, "trial-uptime-limit": "30m", "trial-uptime-reset": "1d", "trial-user-profile": "default",
              "use-radius": False, "radius-accounting": True, "radius-interim-update": "received", "nas-port-type": "wireless-802.11",
              "radius-default-domain": "", "radius-location-id": "", "radius-location-name": "", "radius-mac-format": radius.MAC_FORMATS[0]},
    USERS: {"password": "", "otp-secret": "", "profile": "default", "server": "all", "email": "", "limit-uptime": "", "limit-bytes-in": "",
            "limit-bytes-out": "", "limit-bytes-total": "", "disabled": False},
    GROUPS: {"address-pool": "", "session-timeout": "", "idle-timeout": "none", "keepalive-timeout": "2m",
             "status-autorefresh": "1m", "shared-users": "1", "rate-limit": "", "address-list": "", "queue-type": "", "parent-queue": "",
             "insert-queue-before": "", "incoming-filter": "", "outgoing-filter": "", "incoming-packet-mark": "", "outgoing-packet-mark": "",
             "open-status-page": "always", "transparent-proxy": False, "advertise": False, "advertise-url": "", "advertise-interval": "", "advertise-timeout": "1m",
             "add-mac-cookie": True, "mac-cookie-timeout": "3d", "on-login": "", "on-logout": ""},
    BIND: {"server": "all", "type": "regular", "to-address": "", "disabled": False},
    WALL: {"server": "all", "src-address": "", "dst-address": "", "method": "", "dst-host": "", "dst-port": "", "path": "", "action": "allow",
           "disabled": False},
    IPWALL: {"server": "all", "src-address": "", "src-address-list": "", "dst-address": "", "dst-address-list": "", "dst-host": "",
             "protocol": "all", "dst-port": "", "action": "allow", "disabled": False},
}
# The user that stands for all trials. It is there from the start and only its limits change.
TRIAL = {".id": "*0", "name": "default-trial", "comment": "counters and limits for trial users"}
LIMITS = ("limit-uptime", "limit-bytes-in", "limit-bytes-out", "limit-bytes-total")
# What a user did in earlier sessions. It is no menu of its own, the user table shows it.
USAGE = BASE + "/usage"
COUNTS = ("bytes-in", "packets-in", "bytes-out", "packets-out")
# The passwords that http-chap needs readable. They are there only while a profile has it, and nothing shows them.
READABLE = BASE + "/readable"
# Entries saved before these properties existed keep acting as they did.
FORMER = {BASE: {"idle-timeout": "none"}, GROUPS: {"keepalive-timeout": "none", "status-autorefresh": "none"}}
RUN = Path("/run/openros-hotspot")
# Why a session ends, as RADIUS counts it, and what the script of the profile reads.
CAUSES = {1: "user request", 2: "keepalive timeout", 4: "idle timeout", 5: "session timeout", 6: "admin reset"}
SESSIONS, HEART, NAMES, GUARD, KEPT, HITS, HOSTS, ROUTES, TRIALS, ENDED, TOLD, CODES, WEB, SPARE, MET, SHOWN = (RUN/name for name in (
    "sessions", "status", "names", "guard", "cookies", "hits", "hosts", "routes", "trials", "ended", "told", "codes", "web", "readable", "met", "rules"))
# How long a grant without an end may last in the kernel. The worker renews it.
DAY, ENDLESS = 86400, 10 * 365 * 86400
MARK = "Hotspot user"
TABLE = "openros_hotspot"
HTTP, HTTPS = 64872, 64873
VERDICTS = {"allow": "accept", "accept": "accept", "deny": "drop", "drop": "drop", "reject": "reject",
            "bypassed": "accept", "blocked": "drop", "regular": "return"}
# Which entries name an entry of another menu.
LINKS = {BASE: [(path, "server") for path in (USERS, BIND, WALL, IPWALL)], PROFILE: [(BASE, "profile")],
         GROUPS: [(USERS, "profile")], USERS: [(USAGE, "name"), (READABLE, "name")]}


def _time(value):
    """Seconds of an optional time, or None."""
    return None if value in ("", "none") else interval(value)


def _ways(profile):
    """The ways to sign in that a profile allows."""
    return list(filter(None, profile["login-by"].split(",")))


def _pages(profile):
    """Which pages there are: the one with encryption (True), the one without (False)."""
    ways = set(_ways(profile))
    return [True] * ("https" in ways) + [False] * ("https" not in ways or bool(OPEN & ways))


def _span(value):
    """A network or an address range, in the words of nft."""
    if "-" in value:
        first, last = (ip.IPv4Address(end) for end in value.split("-"))
        if first > last:
            raise ValueError("The range ends before it starts")
        return f"{first}-{last}"
    return str(ip.IPv4Network(value, strict=False))


def _ports(value):
    spans = []
    for part in value.split(","):
        ends = [net.number(end, 1, 65535) for end in part.split("-")]
        if len(ends) > 2 or ends[0] > ends[-1]:
            raise ValueError("Expected a port or a range of ports")
        spans.append("-".join(map(str, ends)))
    return "{ " + ", ".join(spans) + " }"


def _protocol(value):
    """A protocol in the words of nft."""
    return value if value in ("tcp", "udp", "icmp") else str(PROTOCOLS[value] if value in PROTOCOLS else net.number(value, 0, 255))


def _open_ports(row):
    """The ports a walled garden entry is about. One for the web has the usual two when it names none."""
    return row["dst-port"] or ("" if "protocol" in row else "443" if row.get("method") == "CONNECT" else "80,443")


def _match(row, names):
    """What a walled garden entry matches, or None while its host has no known address."""
    found, protocol = [], row.get("protocol", "tcp")
    for field, value, convert in (("ip saddr", row["src-address"], _span), ("ip daddr", row["dst-address"], _span),
                                  ("meta l4proto", "" if protocol in ("", "all") else protocol, _protocol),
                                  (protocol + " dport", _open_ports(row), _ports)):
        if value:
            sign = "!= " if value.startswith("!") else ""
            found.append(f"{field} {sign}{convert(value.removeprefix('!'))} ")
    for field, key in (("ip saddr", "src-address-list"), ("ip daddr", "dst-address-list")):
        if row.get(key):
            found.append(f"{field} {'!= ' * row[key].startswith('!')}@{_list_set(row[key])} ")
    if row["dst-host"]:
        if not names.get(row["dst-host"]):
            return None
        found.append("ip daddr { " + ", ".join(names[row["dst-host"]]) + " } ")
    return "".join(found)


def _list_set(name):
    """The copy of an address list of the firewall in the guest table."""
    from openros_firewall_rules import set_name
    return set_name(name.removeprefix("!"))


def _validate_group(row):
    if row["rate-limit"]:
        shape(row["rate-limit"])
    for key in ("address-pool", "queue-type", "parent-queue", "insert-queue-before"):
        if len(row[key]) > 128 or not row[key].isprintable():
            raise ValueError("Invalid " + key)
    for key in ("incoming-packet-mark", "outgoing-packet-mark"):
        if row[key]:
            mark_number(row[key])
    for key in ("incoming-filter", "outgoing-filter"):
        if row[key] and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", row[key]):
            raise ValueError(key + " is the name of a chain of the firewall")
    if row["open-status-page"] not in ("always", "http-login"):
        raise ValueError("The status page opens always or after an http-login")
    pages, times = (list(filter(None, row[key].split(","))) for key in ("advertise-url", "advertise-interval"))
    if len(pages) > 32 or any(not re.fullmatch(r"(?:https?://)?[A-Za-z0-9\[][!-+\--~]{0,1000}", page) for page in pages):
        raise ValueError("Write each page as an address on the web, with commas between two of them")
    if len(times) > 32 or any(not 1 <= interval(item) <= 365 * DAY for item in times):
        raise ValueError("Expected the times between two pages, separated by commas")
    if row["advertise-timeout"] not in ("immediately", "never"):
        interval(row["advertise-timeout"])


def _validate_profile(row, groups):
    if row["rate-limit"]:
        shape(row["rate-limit"])
    if row["trial-user-profile"] not in groups:
        raise ValueError("The profile for trials is not there")
    for key in ("trial-uptime-limit", "trial-uptime-reset"):
        net.number(_time(row[key]) or 0, 0, 365 * DAY)
    if row["radius-interim-update"] != "received":
        net.number(_time(row["radius-interim-update"]) or 0, 0, 365 * DAY)
    if row["nas-port-type"] not in radius.PORT_TYPES or row["radius-mac-format"] not in radius.MAC_FORMATS:
        raise ValueError("Unknown port type or form of an Ethernet address")
    for key in ("radius-default-domain", "radius-location-id", "radius-location-name"):
        if len(row[key].encode()) > 200 or not row[key].isprintable():
            raise ValueError("Invalid " + key)


def _validate(t):
    profiles = {x["name"] for x in t[PROFILE]}
    groups = {x["name"] for x in t[GROUPS]}
    servers = {x["name"] for x in t[BASE]}
    if "all" in servers or "default" not in groups or len(servers) > 16:
        raise ValueError("Keep the default user profile and use at most 16 named servers")
    for row in t[PROFILE]:
        address, _, port = row["http-proxy"].rpartition(":")
        if row["http-proxy"] != "0.0.0.0:0" and (not port.isdigit() or not 1 <= int(port) <= 65535 or not ip.IPv4Address(address).is_global
                                                 and not ip.IPv4Address(address).is_private or ip.IPv4Address(address).is_loopback):
            raise ValueError("Write the proxy as 10.0.0.1:8080")
        for key in ("hotspot-address", "smtp-server"):
            address = ip.IPv4Address(row[key])
            if address.is_loopback or address.is_multicast:
                raise ValueError("Invalid portal or mail server address")
        if row["ssl-certificate"]:
            provider.label(row["ssl-certificate"])
        ways = _ways(row)
        if set(ways) - set(METHODS) or len(set(ways)) != len(ways):
            raise ValueError("Guests sign in by " + ", ".join(METHODS))
        _validate_profile(row, groups)
        if row["mac-auth-mode"] not in MAC_MODES:
            raise ValueError("Choose " + " or ".join(MAC_MODES))
        if len(row["mac-auth-password"]) > 128 or not row["mac-auth-password"].isprintable():
            raise ValueError("Invalid password for Ethernet addresses")
        net.number(interval(row["http-cookie-lifetime"]), 60, 365 * DAY)
        if row["dns-name"] and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,251}[A-Za-z0-9]", row["dns-name"]):
            raise ValueError("Expected a DNS hostname")
    for row in t[BASE]:
        dev = net.name(row["interface"])
        if dev == "lo" or row["profile"] not in profiles:
            raise ValueError("Choose the interface of a guest network and a valid profile")
        if row["addresses-per-mac"] != "unlimited":
            net.number(row["addresses-per-mac"], 1, 255)
        if len(row["address-pool"]) > 128 or not row["address-pool"].isprintable():
            raise ValueError("Invalid address-pool")
        net.number(_time(row["login-timeout"]) or 60, 5, 365 * DAY)
    for row in t[BASE] + t[GROUPS]:
        for key in ("idle-timeout", "keepalive-timeout"):
            net.number(_time(row[key]) or 30, 30, 86400)
    for row in t[GROUPS]:
        net.number(_time(row["session-timeout"]) or 60, 30, 365 * DAY)
        net.number(_time(row["status-autorefresh"]) or 60, 5, 86400)
        if row["shared-users"] != "unlimited":
            net.number(row["shared-users"], 1, 1000)
        for item in filter(None, row["address-list"].split(",")):
            provider.label(item)
        net.number(interval(row["mac-cookie-timeout"]), 60, 365 * DAY)
        _validate_group(row)
    for key in (USERS, BIND, WALL, IPWALL):
        for row in t[key]:
            if row["server"] != "all" and row["server"] not in servers:
                raise ValueError("Unknown or referenced HotSpot server")
            if row.get("mac-address"):
                mac(row["mac-address"])
            if row.get("address"):
                _span(row["address"]) if key == BIND else ip.IPv4Address(row["address"])
            if key == USERS:
                if row["profile"] not in groups or not re.fullmatch("(?:[0-9a-f]{32}:[0-9a-f]{64})?", row["password"]):
                    raise ValueError("Invalid HotSpot account profile or password hash")
                _time(row["limit-uptime"])
                if any(not re.fullmatch("[0-9]{0,18}", row["limit-bytes-" + way]) for way in ("in", "out", "total")):
                    raise ValueError("Expected a number of bytes")
            elif key == BIND:
                if row["type"] not in ("regular", "blocked", "bypassed"):
                    raise ValueError("Expected a regular, blocked or bypassed address or MAC")
                if row["to-address"]:
                    ip.IPv4Address(row["to-address"])
            else:
                if key == WALL:
                    web.validate(row)
                for item in ("src-address-list", "dst-address-list"):
                    if row.get(item):
                        _list_set(row[item])
                if row["dst-host"] and not (key == WALL and web.pattern(row["dst-host"])) and not re.fullmatch(
                        r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}", row["dst-host"]):
                    raise ValueError("Enter one full host name" + ("" if key == WALL else ". An address list holds many of them"))
                if row["action"] not in (("accept", "drop", "reject") if key == IPWALL else ("allow", "deny")):
                    raise ValueError("Unknown action")
                if row["dst-port"] and row.get("protocol", "tcp") not in ("tcp", "udp"):
                    raise ValueError("Ports require TCP or UDP")
                _match(row, {})
    for row in t[USAGE]:
        interval(row["uptime"]) if row["uptime"] != "0s" else 0
        if any(not row[key].isdecimal() for key in COUNTS):
            raise ValueError("Invalid HotSpot counters")
    if any(not row["password"] or len(row["password"].encode()) > 128 for row in t[READABLE]):
        raise ValueError("Invalid HotSpot password")


# The two tables once shared the words of their actions.
WORDS = {WALL: {"reject": "deny"}, IPWALL: {"allow": "accept", "deny": "drop"}}


class Store(provider.Database):
    """The saved tables. Those of an earlier version lack some properties."""
    def validate_settings(self, data):
        tables = data.get("tables") if isinstance(data, dict) else None
        if isinstance(tables, dict):
            tables.setdefault(USAGE, [])
            tables.setdefault(READABLE, [])
            profiles = tables.get(PROFILE)
            if isinstance(profiles, list) and not any(isinstance(row, dict) and "default" in (row.get("name"), row.get(".id"))
                                                      or isinstance(row, dict) and row.get(".id") == "*1" for row in profiles):
                # There was no default profile once.
                profiles.insert(0, {".id": "*1", "name": "default"})
            users = tables.get(USERS)
            if isinstance(users, list) and not any(isinstance(row, dict) and row.get(".id") == TRIAL[".id"] for row in users):
                for row in users:
                    if isinstance(row, dict) and row.get("name") == TRIAL["name"]:
                        # Somebody has this name already. That user keeps the account under another one.
                        row["name"] = next(name for name in (f"{TRIAL['name']}{n}" for n in range(1, 2000))
                                           if all(other.get("name") != name for other in users if isinstance(other, dict)))
                users.insert(0, dict(TRIAL))
            for path, rows in tables.items():
                for row in rows if isinstance(rows, list) else ():
                    if isinstance(row, dict) and path in self.defaults:
                        for key, value in {**self.defaults[path], **FORMER.get(path, {})}.items():
                            row.setdefault(key, value)
                        for key in ("dst-port", "shared-users", "addresses-per-mac"):
                            if type(row.get(key)) is int:
                                row[key] = str(row[key])
                        if path in (WALL, IPWALL):
                            row["action"] = WORDS[path].get(row["action"], row["action"])
        super().validate_settings(data)


DB = Store("hotspot", {**SCHEMAS, USAGE: ("", "*name *uptime " + " ".join("*" + key for key in COUNTS)), READABLE: ("", "*name *password")},
           {**DEFAULTS, USAGE: {}, READABLE: {}}, SINGLE, _validate, secrets_map=SECRET_FIELDS, named=provider.title,
           initial={GROUPS: [{"name": "default"}], PROFILE: [{"name": "default"}], USERS: [dict(TRIAL)]})
validate_settings = DB.validate_settings


def _prepare(path, attrs):
    if path == PROFILE:
        # The console lists some of these only while they count. Without them there is always the usual value.
        attrs.update({key: usual for key, usual in DEFAULTS[path].items() if attrs.get(key) == "" != usual and key != "login-by"})
    if path in (BASE, GROUPS):
        for key in ("address-pool", "parent-queue"):
            if attrs.get(key) == "none":
                attrs[key] = ""
        if attrs.get("address-pool") and attrs["address-pool"] not in net.load()["pools"]:
            raise ValueError(f"There is no pool {attrs['address-pool']}")
    if path == USERS and attrs.get("password"):
        raw = attrs["password"].encode()
        if not 12 <= len(raw) <= 128:
            raise ValueError("Use 12 to 128 bytes for the HotSpot password")
        salt = secrets.token_bytes(16)
        attrs["password"] = salt.hex() + ":" + _hash(raw, salt)
    if attrs.get("otp-secret"):
        attrs["otp-secret"] = attrs["otp-secret"].replace(" ", "").upper()
        if not re.fullmatch("[A-Z2-7]{16,128}={0,6}", attrs["otp-secret"]):
            raise ValueError("The secret of the one-time password has 16 to 128 of the characters A-Z and 2-7")
    if attrs.get("mac-address"):
        attrs["mac-address"] = mac(attrs["mac-address"])
    for key in {"on-login", "on-logout"} & attrs.keys():
        from openros_script_events import validate_lease_script
        attrs[key] = validate_lease_script(attrs[key])
    if attrs.get("dst-host"):
        attrs["dst-host"] = attrs["dst-host"].lower().rstrip(".")
    for key in ("limit-bytes-in", "limit-bytes-out", "limit-bytes-total"):
        size = re.fullmatch(r"(\d{1,15})([kKMGT]?)", attrs.get(key, ""))
        if size:
            total = int(size[1]) * 1000 ** " KMGT".index(size[2].upper() or " ")
            attrs[key] = str(total) if total else ""
    for key in ("limit-uptime", "session-timeout"):
        if attrs.get(key) in ("0", "0s", "none"):
            attrs[key] = ""
    if attrs.get("ssl-certificate") == "none":
        attrs["ssl-certificate"] = ""
    if path == IPWALL and "protocol" in attrs:
        number = _protocol(attrs["protocol"]) if attrs["protocol"] not in ("", "all") else ""
        attrs["protocol"] = next((name for name, own in PROTOCOLS.items() if number in (name, str(own))), number or "all")


def _hash(raw, salt):
    return hashlib.scrypt(raw, salt=salt, n=32768, r=8, p=1, maxmem=64 << 20, dklen=32).hex()


def _guarded():
    """The servers that run, with the address of their portal."""
    try:
        return json.loads(storage._read(GUARD))
    except FileNotFoundError:
        return {}


def _enabled(t):
    running = _guarded()
    return [s for s in t[BASE] if not s["disabled"] and s[".id"] in running]


def _local(dev):
    """The first IPv4 address of an interface."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            return socket.inet_ntoa(fcntl.ioctl(probe, 0x8915, struct.pack("256s", dev.encode()))[20:24])
        except OSError:
            return ""


def _profile(t, server):
    """The profile of a server. A portal without an address of its own has the one of the interface."""
    row = next(p for p in t[PROFILE] if p["name"] == server["profile"])
    if row["hotspot-address"] == "0.0.0.0":
        row = {**row, "hotspot-address": _local(server["interface"]) or _guarded().get(server[".id"], "0.0.0.0")}
    return row


def _lacking(t, s):
    """What an enabled server still needs before it can run, or nothing."""
    profile = _profile(t, s)
    if not (Path("/sys/class/net") / s["interface"]).exists():
        return "There is no such interface"
    if any(other["interface"] == s["interface"] and other[".id"] != s[".id"] for other in _enabled(t)):
        return "Another server runs on this interface"
    secure = True in _pages(profile)
    if secure and not profile["ssl-certificate"]:
        return "The profile has no certificate for the sign-in page"
    if profile["hotspot-address"] == "0.0.0.0":
        return "The interface has no IPv4 address"
    try:
        (_context if secure else _place)(t, s)
    except ValueError as error:
        return str(error)
    except (OSError, subprocess.SubprocessError):
        return "The certificate of the profile cannot be used"
    return ""


def _admit(t, old=None):
    """Choose the servers that run, and tell whether that is another choice than before.

    One that ran goes on guarding its network when its address or its certificate is lost. Only a new start needs both.
    """
    before, now, taken = _guarded(), {}, set()
    for s in sorted(t[BASE], key=lambda row: row[".id"] not in before):
        if s["disabled"]:
            continue
        was = next((row for row in old[BASE] if row[".id"] == s[".id"]), None) if old else None
        same = was and all(next(row for row in tables[PROFILE] if row["name"] == server["profile"]).get(key) == value
                           for tables, server in ((old, was),) for key, value in
                           next(row for row in t[PROFILE] if row["name"] == s["profile"]).items()) and was == s
        reason = "" if s[".id"] in before and same else _lacking(t, s)
        if reason and s[".id"] in before and old:
            raise ValueError(reason)
        if not reason and s["interface"] not in taken:
            taken.add(s["interface"])
            now[s[".id"]] = _profile(t, s)["hotspot-address"]
    if now == before:
        return False
    storage._write(GUARD, json.dumps(now).encode())
    return True


def _rules(t, path, server):
    return (r for r in t[path] if not r["disabled"] and r["server"] in ("all", server["name"]))


def _inside(address, span):
    if "-" in span:
        first, last = (ip.IPv4Address(end) for end in span.split("-"))
        return first <= ip.IPv4Address(address) <= last
    return ip.IPv4Address(address) in ip.IPv4Network(span, strict=False)


def _bound(t, server, address, hardware):
    """The entry of the bindings for a device."""
    return next((r for r in _rules(t, BIND, server) if (r.get("address") or r.get("mac-address"))
                 and (not r.get("address") or _inside(address, r["address"]))
                 and (not r.get("mac-address") or hardware == r["mac-address"])), {})


def _allowed(t, server, address, hardware):
    return _bound(t, server, address, hardware).get("type", "regular").replace("regular", "")


# ---- who a guest is to the rest of the network ----
def _state(path, empty):
    return json.loads(storage._read(path)) if path.exists() else empty


def _hosts():
    """The devices that have another address here than the one they use."""
    return _state(HOSTS, [])


def _taken(sessions, known):
    return {r["to"] for r in sessions if "to" in r} | {h["to"] for h in known}


def _learn(t, server, address, hardware, foreign=None):
    """Give a device the address its binding or the pool of the server has for it. True when that is new."""
    known = _hosts()
    row = next((h for h in known if (h["server"], h["address"], h["mac-address"]) == (server["name"], address, hardware)), None)
    if foreign is None:
        foreign = not any(ip.IPv4Address(address) in item.network for item in hosts.here(server["interface"]))
    fixed = _bound(t, server, address, hardware).get("to-address", "")
    wanted = fixed or (row["to"] if row and not row["static"] else "") if foreign and server["address-pool"] or fixed else ""
    if row and row["to"] == wanted:
        return False
    if not wanted and (not foreign or not server["address-pool"]):
        if row is None:
            return False
        storage._write(HOSTS, json.dumps([h for h in known if h is not row]).encode())
        return True
    if row is None and (len(known) >= hosts.MOST or server["addresses-per-mac"] != "unlimited" and sum(
            (h["server"], h["mac-address"]) == (server["name"], hardware) for h in known) >= int(server["addresses-per-mac"])):
        raise ValueError("This device has as many addresses as it may")
    wanted = wanted or hosts.free(server["address-pool"], _taken(_sessions(), known))
    known = [h for h in known if h is not row and (not fixed or h["to"] != wanted)]
    known.append({"server": server["name"], "address": address, "mac-address": hardware, "to": wanted, "static": bool(fixed)})
    storage._write(HOSTS, json.dumps(known).encode())
    if foreign:
        hosts.known_as(address, hardware, server["interface"])
    return True


def _as(address, hardware, name):
    """The address a device has for this router before it signs in."""
    return next((h["to"] for h in _hosts() if (h["server"], h["address"], h["mac-address"]) == (name, address, hardware)), address)


def _devices(server):
    """The devices of a guest network: the address each has here, its own one and its Ethernet address."""
    known = {(h["address"], h["mac-address"]): h["to"] for h in _hosts() if h["server"] == server["name"]}
    return [(known.get((address, hardware), address), address, hardware, state) for address, hardware, state in _neighbors(server)]


def _trials():
    return _state(TRIALS, {})


def _person(t, r):
    """The user of a session. One that a RADIUS server knows, or a trial, is not in the table."""
    return r.get("own") or next((u for u in t[USERS] if u["name"] == r["user"]), {})


def _group(t, user):
    """The profile of a user, with what a RADIUS server says instead."""
    row = next((g for g in t[GROUPS] if g["name"] == user.get("profile")), {})
    return {**row, **{key: user[key] for key in ("rate-limit", "address-list", "idle-timeout", "incoming-filter", "outgoing-filter") if user.get(key)}}


def _objects():
    """What the kernel holds of the guest table."""
    tables = json.loads(net.command("nft", "-j", "list", "tables", "inet"))["nftables"]
    if not any(x.get("table", {}).get("name") == TABLE for x in tables):
        return []
    objects = json.loads(net.command("nft", "-j", "list", "table", "inet", TABLE))["nftables"]
    if not any(x.get("chain", {}).get("name") == "openros_guest_owner_v1" for x in objects):
        raise ValueError("Reserved guest table belongs to another provider")
    return objects


def _snapshot():
    objects = _objects()
    return net.number(next(x["table"]["handle"] for x in objects if "table" in x), 1, (1 << 64) - 1) if objects else None


def _counters():
    """What the kernel counted for each address, by the set that holds it, and for each rule that the firewall lists."""
    raw = {}
    for item in _objects():
        rule = item.get("rule", {})
        if rule.get("comment", "").startswith("hs:"):
            count = next((part["counter"] for part in rule["expr"] if "counter" in part), None)
            raw["rule", rule["comment"].split(":")[1]] = [count["bytes"], count["packets"]] if count else [0, 0]
        kind = item.get("set", {}).get("name", "")
        for element in item.get("set", {}).get("elem", ()) if kind[:4] in ("auth", "down", "came", "went") else ():
            element = element.get("elem", element) if isinstance(element, dict) else {}
            if "counter" in element:
                address = element["val"] if isinstance(element["val"], str) else element["val"]["concat"][0]
                raw[kind, address] = [element["counter"]["bytes"], element["counter"]["packets"]]
    return raw


def _count(row, raw, ways, tag, address):
    """Add what one session or device moved since the last look."""
    now = [value for way in ways for value in raw.get((way + tag, address), (0, 0))]
    gained = [value - mark if value >= mark else value for value, mark in zip(now, row["mark"])]
    if any(gained):
        row["count"], row["seen"] = [a + b for a, b in zip(row["count"], gained)], time.monotonic()
        row["alive"] = row["seen"]
    row["mark"] = now


def _sample(sessions, raw=None):
    """Add what the kernel counted since the last look to each session."""
    raw = _counters() if raw is None and sessions else raw or {}
    for r in sessions:
        _count(r, raw, ("auth", "down"), r["tag"], r["to"])
    return sessions


def _meet(t, raw=None):
    """The devices of the guest networks with their first and last sign of life and what they moved."""
    before, now, found, servers = _state(MET, {}), time.monotonic(), {}, _enabled(t)
    raw = _counters() if raw is None and servers else raw or {}
    for s in servers:
        for address, hardware, state in _neighbors(s):
            key = f"{s['.id']} {address} {hardware}"
            row = before.get(key) or {"since": now, "seen": now, "alive": now, "count": [0] * 4, "mark": [0] * 4}
            _count(row, raw, ("came", "went"), s[".id"][1:], address)
            if "REACHABLE" in state:
                row["alive"] = now
            found[key] = row
    return found


def _used(t, name, sessions):
    """What a user consumed since the counters were reset: seconds, then the numbers of COUNTS."""
    total = [0] * 5
    for row in t[USAGE]:
        if row["name"] == name:
            total = [0 if row["uptime"] == "0s" else interval(row["uptime"]), *(int(row[key]) for key in COUNTS)]
    total = _trials().get(name, {}).get("used", total)
    for r in sessions:
        if r["user"] == name:
            spent = [int(min(time.monotonic(), r["until"]) - r["since"]), *r["count"]]
            total = [a + max(0, b - c) for a, b, c in zip(total, spent, r["waived"])]
    return total


def _book(t, gone):
    """Keep what ended sessions consumed with their user."""
    names = {row["name"] for row in t[USERS]}
    t[USAGE] = [row for row in t[USAGE] if row["name"] in names]
    trials, told = _trials(), [r for r in gone if r.get("report")]
    if told:
        # The worker tells the RADIUS server how the session ended.
        now = time.monotonic()
        storage._write(ENDED, json.dumps([*_state(ENDED, []), *({**r, "ended": min(now, r["until"])} for r in told)][-4096:]).encode())
    for name in {r["user"] for r in gone} & trials.keys():
        trials[name]["used"] = _used(t, name, [r for r in gone if r["user"] == name])
        storage._write(TRIALS, json.dumps(trials).encode())
    for name in {r["user"] for r in gone if not r.get("own")} & names:
        total = _used(t, name, [r for r in gone if r["user"] == name and not r.get("own")])
        t[USAGE] = [row for row in t[USAGE] if row["name"] != name]
        t[USAGE].append({".id": "*" + secrets.token_hex(4).upper(), "name": name, "uptime": f"{total[0]}s",
                         **dict(zip(COUNTS, map(str, total[1:])))})


def _limits(row):
    """The idle and keepalive time of a session, by its user profile, or of a device that has not signed in, by the server."""
    return tuple(_time(row.get(key, "none")) for key in ("idle-timeout", "keepalive-timeout"))


def _left(user, used):
    """Whether a user may go on. A limit that is not set does not count."""
    total = {"uptime": used[0], "bytes-in": used[1], "bytes-out": used[3], "bytes-total": used[1] + used[3]}
    for key, spent in total.items():
        limit = user.get("limit-" + key)
        if limit and spent >= (interval(limit) if key == "uptime" else int(limit)):
            return False
    return True


def _known():
    try:
        return json.loads(storage._read(NAMES))
    except FileNotFoundError:
        return {}


def _named_lists(t):
    """The address lists of the firewall that entries here name, with their networks now."""
    wanted = {r[key].removeprefix("!") for r in t[IPWALL] for key in ("src-address-list", "dst-address-list") if r[key] and not r["disabled"]}
    if not wanted:
        return {}
    import openros_firewall as firewall
    known, found = firewall._names(), {name: [] for name in wanted}
    for row in firewall._load()["address-list"]:
        if row["list"] in wanted and not row.get("disabled"):
            entry = firewall._entry(row)
            found[row["list"]] += map(ip.IPv4Network, known.get(entry, [])) if isinstance(entry, str) else entry
    for row in firewall._timed():
        if row["family"] == 4 and row["list"] in wanted:
            found[row["list"]].append(ip.IPv4Network(row["address"]))
    for name, entries in firewall._live()[1].items():
        if name in wanted:
            found[name] += map(ip.IPv4Network, entries)
    return {name: [str(item) for item in ip.collapse_addresses(rows)] for name, rows in found.items()}


def _translate(t, sessions, put):
    """The rules that change the addresses of guests on the way in and back on the way out."""
    known, wanted = _hosts(), {}
    put(f"add chain inet {TABLE} arrive {{ type filter hook prerouting priority -310; policy accept; }}")
    put(f"add chain inet {TABLE} leave {{ type filter hook postrouting priority 310; policy accept; }}")
    for s in _enabled(t):
        ident, dev = s[".id"][1:], s["interface"]
        first = {(h["address"], h["mac-address"]): h["to"] for h in known if h["server"] == s["name"]}
        then = {(r["address"], r["mac-address"]): r["to"] for r in sessions if r["server"] == s["name"] and r["to"] != r["address"]}
        then = {key: to for key, to in then.items() if first.get(key) != to}
        for name, pairs in (("first", first), ("then", then)):
            put(f"add map inet {TABLE} {name}{ident} {{ type ipv4_addr . ether_addr : ipv4_addr; }}")
            if pairs:
                put(f"add element inet {TABLE} {name}{ident} {{ " + ", ".join(f"{address} . {hw} : {to}" for (address, hw), to in pairs.items()) + " }")
        back = {to: address for pairs in (first, then) for (address, _), to in pairs.items()}
        put(f"add map inet {TABLE} back{ident} {{ type ipv4_addr : ipv4_addr; }}")
        if back:
            put(f"add element inet {TABLE} back{ident} {{ " + ", ".join(f"{to} : {address}" for to, address in back.items()) + " }")
            wanted |= dict.fromkeys(back, dev)
        # What a guest says to the router itself keeps the first address, so that no connection breaks at the sign-in.
        put(f'add rule inet {TABLE} arrive iifname "{dev}" ip daddr != {_profile(t, s)["hotspot-address"]} '
            f"ip saddr set ip saddr . ether saddr map @then{ident}")
        put(f'add rule inet {TABLE} arrive iifname "{dev}" ip saddr set ip saddr . ether saddr map @first{ident}')
        put(f'add rule inet {TABLE} leave oifname "{dev}" ip daddr set ip daddr map @back{ident}')
    return wanted


def _tell_firewall(sessions, devices):
    """The commands that refill the sets of the firewall rules with the matcher hotspot."""
    found = json.loads(net.command("nft", "-j", "list", "sets"))["nftables"]
    now, lines = time.monotonic(), []
    signed = [f"{r['to']} timeout {min(DAY, int(r['until'] - now))}s" for r in sessions if r["until"] - now >= 1]
    for item in found:
        row = item.get("set", {})
        if row.get("name") in ("hs_auth", "hs_device") and row["table"] != TABLE:
            target = f"{row['family']} {row['table']} {row['name']}"
            values = signed if row["name"] == "hs_auth" else [f'"{dev}"' for dev in devices]
            lines += [f"flush set {target}", *([f"add element {target} {{ {', '.join(values)} }}"] if values else [])]
    return lines


def names_pool(name):
    """Whether a server or a user profile gives addresses of this pool."""
    try:
        t = DB.load()
    except (OSError, ValueError):
        return False
    return any(row.get("address-pool") == name for path in (BASE, GROUPS) for row in t[path])


def guests():
    """The signed-in guests for the rules of the firewall: address and seconds left, the interfaces and the ports of the portal."""
    try:
        t, now = DB.load(), time.monotonic()
        return {"auth": [[r["to"], min(DAY, int(r["until"] - now))] for r in _stored() if r["until"] - now >= 1],
                "devices": [s["interface"] for s in _enabled(t)], "ports": [HTTP, HTTPS]}
    except (OSError, ValueError, KeyError):
        return {"auth": [], "devices": [], "ports": [HTTP, HTTPS]}


def _web_port():
    """The port of the web proxy of this router, or 0 while it is off."""
    import openros_webproxy
    try:
        row = openros_webproxy.DB.load()[openros_webproxy.PROXY][0]
        return openros_webproxy._ports(row["port"])[0] if row["enabled"] else 0
    except (OSError, ValueError, LookupError):
        return 0


# The chains in the order in which the firewall lists them.
CHAINS = ("dstnat", "hotspot", "forward", "input", "hs-input", "hs-unauth", "hs-auth")


def firewall_rows(menu):
    """The rules of the running servers in the form of the firewall, with their counters. Nobody changes them there."""
    rows = [row for row in _state(SHOWN, []) if row["menu"] == menu]
    raw = _counters() if rows else {}
    for row in rows:
        row["bytes"], row["packets"] = raw.get(("rule", row[".id"][1:]), (0, 0))
        del row["menu"]
    return rows


def _policy(t, sessions, raw=None):
    """One nft transaction. The kernel expires grants even if the web worker exits. raw: what it has counted until now."""
    handle, names, shown, many = _snapshot(), _known(), [], len(_enabled(t)) > 1
    port = _web_port() if any(group["transparent-proxy"] for group in t[GROUPS]) else 0
    _hits()
    lines = [f"delete table inet handle {handle}"] if handle else []
    people = {r["to"]: _group(t, _person(t, r)) for r in sessions}
    way = {}
    def put(line):
        lines.append(line)

    def tell(menu, line, verdict="", entry="", **row):
        """Add a rule that the firewall lists too. Its counter goes on where it stood. entry: the one of the walled garden behind it."""
        row = {key.replace("_", "-"): value for key, value in row.items() if value}
        if many:
            row["out-interface" if "to-client" in row.get("hotspot", "") else "in-interface"] = dev
        number = zlib.crc32(json.dumps([menu, row], sort_keys=True).encode()) & 0xFFFFFFF
        while any(other[".id"] == f"*B{number:07X}" for other in shown):
            number = number + 1 & 0xFFFFFFF
        size, packets = (raw or {}).get(("rule", f"B{number:07X}"), (0, 0))
        put(f'{line} counter packets {packets} bytes {size} {verdict} comment "hs:B{number:07X}{entry and ":" + entry}"')
        shown.append({".id": f"*B{number:07X}", "menu": menu, **row})
    def refuse(line, chain):
        """Say no at once, or the programs of a guest wait for an answer."""
        for protocol, match, word, how in (("tcp", "meta l4proto tcp", "tcp-reset", "tcp reset"),
                                           ("", "meta nfproto ipv4", "icmp-net-prohibited", "icmp type net-prohibited")):
            tell("filter", line + match, "reject with " + how, chain=chain, action="reject", protocol=protocol, reject_with=word)
        put(line + "drop")
    if _enabled(t):
        put(f"create table inet {TABLE}")
        put(f"add chain inet {TABLE} openros_guest_owner_v1")
        # Every device is counted by the address it uses itself, so before that changes and after it changed back.
        put(f"add chain inet {TABLE} meet {{ type filter hook prerouting priority -320; policy accept; }}")
        put(f"add chain inet {TABLE} part {{ type filter hook postrouting priority 320; policy accept; }}")
        for s in _enabled(t):
            dev, came, went = s["interface"], "came" + s[".id"][1:], "went" + s[".id"][1:]
            put(f"add set inet {TABLE} {came} {{ type ipv4_addr . ether_addr; size {hosts.MOST}; flags dynamic,timeout; timeout 1d; }}")
            put(f"add set inet {TABLE} {went} {{ type ipv4_addr; size {hosts.MOST}; flags dynamic,timeout; timeout 1d; }}")
            put(f'add rule inet {TABLE} meet iifname "{dev}" update @{came} {{ ip saddr . ether saddr counter }}')
            put(f'add rule inet {TABLE} part oifname "{dev}" update @{went} {{ ip daddr counter }}')
        for name, kind, priority in (("input", "filter", -50), ("forward", "filter", -50),
                                     ("prerouting", "nat", -110)):
            put(f"add chain inet {TABLE} {name} {{ type {kind} hook {name} priority {priority}; policy accept; }}")
        for name, networks in _named_lists(t).items():
            put(f"add set inet {TABLE} {_list_set(name)} {{ type ipv4_addr; flags interval; }}")
            if networks:
                put(f"add element inet {TABLE} {_list_set(name)} {{ " + ", ".join(networks) + " }")
        way = _translate(t, sessions, put)
        for n, (key, hook) in enumerate((("incoming-packet-mark", "prerouting"), ("outgoing-packet-mark", "postrouting"))):
            marks = {}
            for r in sessions:
                if people[r["to"]].get(key):
                    marks.setdefault(people[r["to"]][key], []).append(r["to"])
            if marks:
                put(f"add chain inet {TABLE} mark{n} {{ type filter hook {hook} priority -151; policy accept; }}")
            devices = "{ " + ", ".join(f'"{s["interface"]}"' for s in _enabled(t)) + " }"
            for name, addresses in marks.items():
                put(f"add rule inet {TABLE} mark{n} {('oifname', 'iifname')[not n]} {devices} ip {('daddr', 'saddr')[not n]} "
                    f"{{ {', '.join(addresses)} }} meta mark set meta mark & {0xFFFFFFFF ^ PACKET_MARK:#x} | {mark_number(name):#x}")
    for s in _enabled(t):
        dev, tag = s["interface"], "auth" + s[".id"][1:]
        profile = _profile(t, s)
        address = profile["hotspot-address"]
        # The set for forwarded packets counts them. New connections are looked up in one of its own.
        seen, down = "seen" + s[".id"][1:], "down" + s[".id"][1:]
        put(f"add set inet {TABLE} {tag} {{ type ipv4_addr . ether_addr; flags timeout; counter; }}")
        put(f"add set inet {TABLE} {seen} {{ type ipv4_addr . ether_addr; flags timeout; }}")
        put(f"add set inet {TABLE} {down} {{ type ipv4_addr; flags timeout; counter; }}")
        # Guests whose next page is the one of the portal, and those who go nowhere before they have seen it.
        caught, held = "caught" + s[".id"][1:], "held" + s[".id"][1:]
        for name in (caught, held):
            put(f"add set inet {TABLE} {name} {{ type ipv4_addr . ether_addr; }}")
        for item in sessions:
            seconds = min(DAY, math.floor(item["until"] - time.monotonic()))
            if seconds > 0 and item["server"] == s["name"]:
                peer = str(ip.IPv4Address(item["to"]))
                hardware = mac(item["mac-address"])
                for name in (tag, seen):
                    put(f"add element inet {TABLE} {name} {{ {peer} . {hardware} timeout {seconds}s }}")
                put(f"add element inet {TABLE} {down} {{ {peer} timeout {seconds}s }}")
                for name in (caught, held):
                    if item.get(name[:-len(s[".id"][1:])]):
                        put(f"add element inet {TABLE} {name} {{ {peer} . {hardware} }}")
        inp = f'add rule inet {TABLE} input iifname "{dev}" '
        fwd = f'add rule inet {TABLE} forward iifname "{dev}" '
        redirect = f'add rule inet {TABLE} prerouting iifname "{dev}" '
        tell("nat", redirect, chain="dstnat", action="jump", jump_target="hotspot", hotspot="from-client")
        bind, divert, back, passed = (name + s[".id"][1:] for name in ("bind", "divert", "back", "passed"))
        for chain in (bind, divert, back):
            put(f"add chain inet {TABLE} {chain}")
        # Where the devices are that an entry lets through. Others may get to them.
        put(f"add set inet {TABLE} {passed} {{ type ipv4_addr; size {hosts.MOST}; flags dynamic,timeout; timeout 1d; }}")
        near = sorted({peer for peer, hardware, _ in _neighbors(s) if _allowed(t, s, peer, hardware) == "bypassed"}
                      if any(r["type"] == "bypassed" for r in _rules(t, BIND, s)) else ())
        if near:
            put(f"add element inet {TABLE} {passed} {{ {', '.join(near)} }}")
        through = {**VERDICTS, "bypassed": f"update @{passed} {{ ip saddr }} accept"}
        tell("filter", inp, chain="input", action="jump", jump_target="hs-input", hotspot="from-client")
        there = {"chain": "hs-input", "action": "accept"}
        tell("filter", inp + "meta nfproto ipv4 udp dport 67", "accept", **there, protocol="udp", dst_port="67")
        tell("filter", inp + f"ip daddr {address} udp dport 53", "accept", **there, protocol="udp", dst_address=address, dst_port="53")
        tell("filter", inp + f"ip daddr {address} tcp dport {{ 53, {HTTP}, {HTTPS} }}", "accept", **there, protocol="tcp",
             dst_address=address, dst_port=f"53,{HTTP}-{HTTPS}")
        browsing = ", ".join(r["to"] for r in sessions if r["server"] == s["name"] and people[r["to"]].get("transparent-proxy"))
        elsewhere = profile["http-proxy"] != "0.0.0.0:0"
        if browsing and port and not elsewhere:
            tell("filter", inp + f"ip saddr {{ {browsing} }} tcp dport {port} ct status dnat", "accept", **there, protocol="tcp",
                 dst_port=str(port), hotspot="auth", connection_nat_state="dstnat")
        put(inp + "jump " + bind)
        refuse(inp, "hs-input")
        put(fwd + "meta nfproto ipv6 drop")
        put(f'add rule inet {TABLE} forward oifname "{dev}" meta nfproto ipv6 drop')
        put(f'add rule inet {TABLE} forward oifname "{dev}" ct state != {{ established, related }} jump {back}')
        tell("filter", f'add rule inet {TABLE} forward oifname "{dev}" ct state != {{ established, related }}', "reject with icmp type host-prohibited",
             chain="forward", action="reject", hotspot="to-client", connection_state="!established,related", reject_with="icmp-host-prohibited")
        put(f'add rule inet {TABLE} forward oifname "{dev}" ip daddr @{down} counter')
        # The page answers at the usual ports of the portal address too.
        for port_, page_ in ((80, HTTP), (443, HTTPS))[:1 + (True in _pages(profile))]:
            tell("nat", redirect + f"ip daddr {address} tcp dport {port_}", f"redirect to :{page_}", chain="hotspot", action="redirect",
                 protocol="tcp", dst_address=address, dst_port=str(port_), to_ports=str(page_))
        for chain, rule in ((bind, fwd), (divert, redirect)):
            put(rule + "jump " + chain)
        put(f"add rule inet {TABLE} {back} ip daddr @{passed} accept")
        for address, hardware, to in dict.fromkeys((r["address"], r["mac-address"], r["to"]) for r in [
                *(h for h in _hosts() if h["server"] == s["name"]),
                *(r for r in sessions if r["server"] == s["name"] and r["to"] != r["address"])]):
            # The rules below see the address the device has here, the entries name the one it uses.
            verdict = _allowed(t, s, address, hardware)
            for chain, words in ((bind, through[verdict or "regular"]), (divert, "accept" if verdict else "return")):
                put(f"add rule inet {TABLE} {chain} ip saddr {to} ether saddr {hardware} {words}")
        for r in _rules(t, BIND, s):
            if not r.get("address") and not r.get("mac-address"):
                continue
            match = ("ip saddr " + _span(r["address"]) + " " if r.get("address") else "")
            if r.get("mac-address"):
                match += "ether saddr " + mac(r["mac-address"]) + " "
            # A regular host goes on to the sign-in like any other, whatever the later entries say.
            put(f"add rule inet {TABLE} {bind} " + match + through[r["type"]])
            if not r.get("mac-address"):
                put(f"add rule inet {TABLE} {back} {match.replace('saddr', 'daddr')}{VERDICTS[r['type']]}")
            put(f"add rule inet {TABLE} {divert} " + match + ("return" if r["type"] == "regular" else "accept"))
        put(fwd + f"ip saddr . ether saddr @{tag} ip saddr . ether saddr != @{held} accept")
        tell("filter", fwd, chain="forward", action="jump", jump_target="hs-unauth", hotspot="from-client,!auth")
        there = {"chain": "hs-auth", "protocol": "tcp"}
        if profile["smtp-server"] != "0.0.0.0":
            tell("nat", redirect + f"ip saddr . ether saddr @{seen} tcp dport 25", f"dnat ip to {profile['smtp-server']}", **there,
                 action="dst-nat", dst_port="25", to_addresses=profile["smtp-server"])
        asked = ",".join(f"{first}-{last}" if first != last else str(first) for first, last in web.watched(_rules(t, WALL, s)))
        read_ports = "{ " + asked.replace(",", ", ") + " }"
        put(redirect + f"ip saddr . ether saddr @{caught} meta nfproto ipv4 tcp dport 80 redirect to :{HTTP}")
        if browsing and (port or elsewhere):
            host, _, number = profile["http-proxy"].partition(":")
            tell("nat", redirect + f"ip saddr . ether saddr @{seen} ip saddr . ether saddr != @{held} ip saddr {{ {browsing} }} "
                 f"ip daddr != {profile['hotspot-address']} tcp dport 80", f"dnat ip to {profile['http-proxy']}" if elsewhere else f"redirect to :{port}",
                 **there, dst_port="80", dst_address="!" + profile["hotspot-address"], action="dst-nat" if elsewhere else "redirect",
                 to_addresses=elsewhere and host, to_ports=number if elsewhere else str(port))
        put(redirect + f"ip saddr . ether saddr @{seen} ip saddr . ether saddr != @{held} return")
        tell("nat", redirect, chain="hotspot", action="jump", jump_target="hs-unauth", hotspot="!auth")
        for path in (WALL, IPWALL):
            reading = False
            for r in _rules(t, path, s):
                reading = reading or path == WALL and web.inside(r)
                match = None if path == WALL and web.inside(r) else _match(r, names)
                if match is None:
                    continue
                if reading and not web.connects(r):
                    # The portal looks at http from here on, in the same order.
                    match += f"tcp dport != {read_ports} "
                verdict, protocol = VERDICTS[r["action"]], r.get("protocol", "tcp")
                entry = {"chain": "hs-unauth", "protocol": protocol.replace("all", ""), "dst_port": _open_ports(r), "comment": r["comment"] or r["dst-host"],
                         **{key.replace("-", "_"): r.get(key) for key in ("src-address", "dst-address", "src-address-list", "dst-address-list")}}
                tell("filter", fwd + match, verdict, **entry, action=verdict, reject_with="icmp-port-unreachable" if verdict == "reject" else "")
                # A connection is looked at once here, so this is the place to count.
                tell("nat", redirect + match, "return", entry=r[".id"][1:] if path == WALL else "", **entry, action="return")
        refuse(fwd, "hs-unauth")
        there = {"chain": "hs-unauth", "action": "redirect"}
        tell("nat", redirect + f"meta nfproto ipv4 tcp dport {read_ports}", f"redirect to :{HTTP}", **there, protocol="tcp", dst_port=asked, to_ports=str(HTTP))
        # Whatever name server a guest has set, the router answers until the guest has signed in.
        for protocol in ("udp", "tcp"):
            tell("nat", redirect + f"meta nfproto ipv4 {protocol} dport 53", "redirect to :53", **there, protocol=protocol, dst_port="53", to_ports="53")
    lines += _tell_firewall(sessions, [s["interface"] for s in _enabled(t)])
    if lines:
        net.command("nft", "-f", "-", stdin="\n".join(lines) + "\n")
        storage._write(WEB, str(port).encode())
        storage._write(SHOWN, json.dumps(sorted(shown, key=lambda row: (CHAINS.index(row["chain"]), "to-client" in row.get("hotspot", "")))).encode())
    before = _state(ROUTES, {})
    if way or before:
        storage._write(ROUTES, json.dumps(hosts.follow_routes(way, before)).encode())


def _hits(waived=()):
    """How many connections each entry of the walled garden matched. The table loses its counters when it is made again."""
    try:
        base, mark = json.loads(storage._read(HITS))
    except FileNotFoundError:
        base, mark = {}, {}
    now, total = {}, {}
    for item in _objects() if GUARD.exists() else ():
        rule = item.get("rule", {})
        entry = rule.get("comment", "").partition(":")[2].partition(":")[2]
        if rule.get("chain") == "prerouting" and entry:
            count = next((part["counter"]["packets"] for part in rule["expr"] if "counter" in part), 0)
            now[entry] = now.get(entry, 0) + count
    for key in {*base, *now}:
        seen, last = now.get(key, 0), mark.get(key, 0)
        total[key] = 0 if waived is None or key in waived else base.get(key, 0) + (seen - last if seen >= last else seen)
    if (total, now) != (base, mark):
        storage._write(HITS, json.dumps([total, now]).encode())
    return total


def _stored():
    rows = json.loads(storage._read(SESSIONS)) if SESSIONS.exists() else []
    for r in rows:
        r.setdefault("to", r["address"])
    return rows


def _sessions():
    return [r for r in _stored() if r["until"] > time.monotonic()]


def _count_hit(ident):
    """An entry that the portal itself found."""
    _hits()
    base, mark = json.loads(storage._read(HITS)) if HITS.exists() else ({}, {})
    base[ident] = base.get(ident, 0) + 1
    storage._write(HITS, json.dumps([base, mark]).encode())


def _cookies():
    """The browsers and devices that may sign in again by themselves."""
    rows = json.loads(storage._read(KEPT)) if KEPT.exists() else []
    return [r for r in rows if r["until"] > time.monotonic()]


def _call(t, kind, rows):
    """Start the scripts that the profiles of these guests have for a login or a logout."""
    from openros_script_hooks import tell
    devices = {row["name"]: row["interface"] for row in t[BASE]}
    for r in rows:
        group = next((g for g in t[GROUPS] if g["name"] == (_person(t, r).get("profile") or r.get("profile"))), {})
        fields = {"user": r["user"], "username": r["user"], "address": r["to"], "mac-address": r["mac-address"].upper(),
                  "interface": devices.get(r["server"], "")}
        if kind == "guest-logout":
            received, taken, sent, given = r["count"]
            fields.update({"cause": CAUSES.get(r["cause"], "admin reset"), "uptime-secs": int(time.monotonic() - r["since"]),
                           "bytes-in": received, "bytes-out": sent, "bytes-total": received + sent,
                           "packets-in": taken, "packets-out": given})
        tell(kind, group.get("name", ""), group.get("on-" + kind.removeprefix("guest-"), ""),
             {key: str(value) for key, value in fields.items()}, ("guest", r["user"], r["mac-address"]))


def _listed(t, sessions):
    """Keep the signed-in guests in the address lists of their profiles."""
    wanted = {}
    for r in sessions:
        for name in filter(None, _group(t, _person(t, r)).get("address-list", "").split(",")):
            wanted[name, r["to"]] = min(DAY, max(1, int(r["until"] - time.monotonic())))
    marker = RUN / "lists"
    if wanted or marker.exists():
        from openros_dhcp import _lists
        if _lists(wanted, marker.exists(), MARK):
            marker.touch(mode=0o600)
        else:
            marker.unlink(missing_ok=True)


def _tell_names(t):
    """Tell the DNS service the names of the pages. Guests have to find them before they sign in."""
    text = "".join(f"{profile['hotspot-address']} {profile['dns-name'].lower()}\n" for s in _enabled(t)
                   if (profile := _profile(t, s))["dns-name"])
    if (NAMED.read_text() if NAMED.exists() else "") != text:
        net.atomic(NAMED, text)
        NAMED.chmod(0o644)


def _save(t):
    storage._write(DB.path, (json.dumps({"schema": 1, "tables": t}, sort_keys=True) + "\n").encode())


def _commit(t, sessions, save=True, cause=6):
    """Make these the only sessions. What the others consumed goes to their users. cause: why they end, as RADIUS counts it."""
    raw = _counters() if _enabled(t) or SESSIONS.exists() else {}
    counted, met, fresh = {r[".id"]: r for r in _sample(_stored(), raw)}, _meet(t, raw), []
    for r in sessions:
        old = counted.pop(r[".id"], None)
        if old:
            r.update({key: old[key] for key in ("count", "seen", "alive")})
        else:
            fresh.append(r)
        # A user may be gone before the session ends.
        r["profile"] = _person(t, r).get("profile") or r.get("profile", "")
        r["mark"] = [0] * 4
    _policy(t, sessions, raw)
    try:
        storage._write(SESSIONS, json.dumps(sessions).encode())
        storage._write(MET, json.dumps({key: {**row, "mark": [0] * 4} for key, row in met.items()}).encode())
    except OSError:
        _policy(t, [])
        raise
    _listed(t, sessions)
    _tell_names(t)
    if counted:
        for r in counted.values():
            r.setdefault("cause", 5 if r["until"] <= time.monotonic() else cause)
        _call(t, "guest-logout", counted.values())
        _book(t, counted.values())
        if save:
            _save(t)
    _call(t, "guest-login", fresh)


def _neighbors(server):
    dev = server["interface"]
    for item in json.loads(net.command("ip", "-j", "-4", "neigh", "show", "dev", dev)):
        if item.get("lladdr") and item.get("dst"):
            yield str(ip.IPv4Address(item["dst"])), mac(item["lladdr"]), item.get("state", [])


def _healthy():
    return HEART.exists() and time.time() - HEART.stat().st_mtime < 20


def read(path):
    if path == PORTS:
        return [{".id": f"*{n}", "name": name, "ports": v, "protocol": "tcp"}
                for n, (name, v) in enumerate((("http", HTTP), ("https", HTTPS)), 1)]
    with provider.locked("hotspot"):
        t, sessions = DB.load(), _sessions()
        if path in (ACTIVE, USERS):
            _sample(sessions)
        if path in (ACTIVE, COOKIES):
            rows = []
            for r in _cookies() if path == COOKIES else sessions:
                remaining = elapsed(max(0, int(r["until"] - time.monotonic())))
                row = {k:r[k] for k in (".id", "user", "server", "mac-address")}
                if path == ACTIVE:
                    now, user = time.monotonic(), _person(t, r)
                    limits = _limits(_group(t, user))
                    row.update({"address": r["to"], "login-by": r.get("by", "https"), "uptime": elapsed(int(now - r["since"])),
                                **({"domain": r["domain"]} if r.get("domain") else {}), "radius": bool(user.get("radius")),
                                **({"blocked": bool(r.get("held"))} if "next" in r else {}),
                                "idle-time": elapsed(int(now - r["seen"])),
                                **({"session-time-left": remaining} if r["until"] - now < ENDLESS / 2 else {}),
                                **{key: elapsed(value) for key, value in
                                   zip(("idle-timeout", "keepalive-timeout"), limits) if value},
                                **{key: user[key] for key in ("limit-bytes-in", "limit-bytes-out", "limit-bytes-total",
                                                              "comment") if user.get(key)}, **dict(zip(COUNTS, r["count"]))})
                else:
                    row.update({"expires-in": remaining, "mac-cookie": bool(r.get("device"))})
                rows.append(row)
            return rows
        if path == HOST:
            from openros_dhcp import lease_rows
            leases = {(row.get("active-address"), str(row.get("active-mac-address")).lower()) for row in lease_rows(net.load()).values()}
            fixed = {(h["server"], h["address"], h["mac-address"]): h["static"] for h in _hosts()}
            signed = {(r["server"], r["address"], r["mac-address"]): r for r in sessions}
            rows, met, now = [], _meet(t), time.monotonic()
            for s in _enabled(t):
                for to, addr, hw, state in _devices(s):
                    key, known = (s["name"], addr, hw), met.get(f"{s['.id']} {addr} {hw}")
                    if known is None:
                        continue
                    guest = signed.get(key)
                    to = guest["to"] if guest else to
                    limits = _limits(_group(t, _person(t, guest)) if guest else s)
                    rows.append({
                        ".id": "*" + hashlib.sha256(f"{s['.id']} {addr} {hw}".encode()).hexdigest()[:8].upper(),
                        "server": s["name"], "address": addr, "to-address": to, "mac-address": hw, "state": state, "found-by": "ARP",
                        "authorized": guest is not None, "bypassed": _allowed(t, s, addr, hw) == "bypassed",
                        "static": bool(fixed.get(key)), "DHCP": (addr, hw.lower()) in leases, "dynamic": to != addr and not fixed.get(key),
                        "uptime": elapsed(int(now - known["since"])), "idle-time": elapsed(int(now - known["seen"])),
                        "host-dead-time": elapsed(int(now - known["alive"])),
                        **{name: elapsed(value) for name, value in zip(("idle-timeout", "keepalive-timeout"), limits) if value},
                        **dict(zip(COUNTS, known["count"]))})
            return rows
        rows = [DB.public(path, r) for r in t[path]]
        if path == USERS:
            trials = _trials()
            for row in rows:
                row.update({"default": row[".id"] == TRIAL[".id"], "dynamic": False,
                            **({"about": "Set the password again for http-chap"} if _unreadable(t, row) else {})})
            rows += [{".id": _trial_id(name), "name": name, "server": trial["server"], "profile": trial["profile"], "disabled": False,
                      "default": False, "dynamic": True} for name, trial in trials.items()]
        hits = _hits() if path == WALL and rows else {}
        for row in rows:
            if path in (PROFILE, GROUPS):
                row["default"] = row[".id"] == "*1"
            if path == PROFILE and "http-pap" in _ways(row):
                row["about"] = "http-pap sends the passwords of guests without encryption"
            if path == WALL:
                row["hits"] = hits.get(row[".id"][1:], 0)
            if path in (USERS, BASE):
                key = "user" if path == USERS else "server"
                count = sum(r[key] == row["name"] for r in sessions)
                if path == USERS:
                    used = _used(t, row["name"], sessions)
                    if row["default"]:
                        used = [sum(part) for part in zip([0] * 5, *(_used(t, name, sessions) for name in trials))]
                        count = sum(r["user"] in trials for r in sessions)
                    row.update({"active": count, "uptime": elapsed(used[0]), **dict(zip(COUNTS, used[1:]))})
                else:
                    ready = not row["disabled"] and row[".id"] in _guarded()
                    running, profile = ready and _healthy(), _profile(t, row)
                    row.update({"invalid": not row["disabled"] and not ready,
                                "about": _lacking(t, row) if not row["disabled"] and not running else ""})
                    if profile["dns-name"]:
                        row["ip-of-dns-name"] = profile["hotspot-address"]
                    row.update({"active-users": count, "running": running, "https": running and True in _pages(profile),
                                "status": "disabled" if row["disabled"] else "running" if running else
                                          "waiting for portal" if ready else "incomplete"})
        return rows


def _place(t, s):
    """Whether the page can be where the profile wants it."""
    listen = _profile(t, s)["hotspot-address"]
    if management_config().get("OPENROS_LISTEN", "127.0.0.1") in ("0.0.0.0", listen):
        raise ValueError("Move management to a separate interface first")
    dev = s["interface"]
    if (Path("/sys/class/net")/dev/"master").exists():
        raise ValueError("Use the routed interface, not an enslaved port")
    addresses = json.loads(net.command("ip", "-j", "-4", "addr", "show", "dev", dev))
    if not any(a.get("local") == listen for link in addresses for a in link.get("addr_info", [])):
        raise ValueError("Assign the portal address to the guest LAN first")


def _context(t, s):
    _place(t, s)
    p = _profile(t, s)
    sslbase = Path("/etc/openros/certs") / p["ssl-certificate"]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(sslbase)+".crt", str(sslbase)+".key", password=lambda: b"")
    from openros_certificates import complete
    complete(ctx, p["ssl-certificate"])
    return ctx


def _apply(t, old):
    RUN.mkdir(mode=0o700, exist_ok=True)
    before = _guarded()
    if all(s["disabled"] for s in t[BASE]) and not before:
        return
    _admit(t, old)
    if not all(s["disabled"] for s in t[BASE]):
        # The worker also looks whether what a server lacks has come.
        provider.worker(__file__, "hotspot")
    if not before and not _guarded():
        return
    then = old or DB.empty()["tables"]
    kept = [r for r in _cookies() if _rights(t, r) == _rights(then, r)]
    try:
        _commit(t, [r for r in _sessions() if _rights(t, r) == _rights(then, r)], save=False)
        storage._write(KEPT, json.dumps(kept).encode())
    except Exception:
        storage._write(GUARD, json.dumps(before).encode())
        raise


def _rights(t, r):
    """What a session rests on. It ends when any of it changes."""
    def find(path, name):
        row = next((row for row in t[path] if row["name"] == name), {})
        return {key: value for key, value in row.items() if key != "comment"}
    user, server = r.get("own") or find(USERS, r["user"]), find(BASE, r["server"])
    return [user, find(GROUPS, user.get("profile")), server, find(PROFILE, server.get("profile")),
            find(USERS, TRIAL["name"]) if r.get("by") == "trial" else {}]


def _move(path, attrs):
    with provider.locked("hotspot"):
        old, t = DB.load(), DB.load()
        rows = t[path]
        row = next((row for row in rows if row[".id"] == attrs.get(".id")), None)
        place = next((n for n, other in enumerate(rows) if other[".id"] == attrs["destination"]), None)
        if row is None or place is None and attrs["destination"] != "end":
            raise ValueError("No such entry")
        before = rows[place] if place is not None else None
        if before is not row:
            rows.remove(row)
            rows.insert(rows.index(before) if before else len(rows), row)
            _apply(t, old)
            _save(t)
        return {".id": row[".id"]}


def _reset(attrs):
    """Start the counters of one user, or of all of them, again."""
    if attrs.keys() - {".id"}:
        raise ValueError("Select a user")
    with provider.locked("hotspot"):
        t, sessions = DB.load(), _sample(_stored())
        users = {row["name"] for row in t[USERS] if attrs.get(".id") in (None, row[".id"])}
        if not users and attrs:
            raise ValueError("No such entry")
        t[USAGE] = [row for row in t[USAGE] if row["name"] not in users]
        for r in sessions:
            if r["user"] in users:
                r["waived"] = [int(time.monotonic() - r["since"]), *r["count"]]
        if sessions:
            storage._write(SESSIONS, json.dumps(sessions).encode())
        _save(t)
        return attrs or None


def _signin(attrs):
    """Sign a guest in from the console, by the name and the password that belong to the user."""
    if attrs.keys() - {"ip", "user", "password", "mac-address", "domain"} or not {"ip", "user"} <= attrs.keys():
        raise ValueError("Enter the address of the guest and the user")
    with provider.locked("hotspot"):
        t = DB.load()
        found = next(((server, address, hardware) for server in _enabled(t) for to, address, hardware, _ in _devices(server)
                      if attrs["ip"] in (to, address) and attrs.get("mac-address", hardware).upper() == hardware.upper()), None)
        if found is None:
            raise ValueError("unknown host IP " + attrs["ip"])
    _enter(found[0]["name"], *found[1:], {"username": attrs["user"], "password": attrs.get("password", ""), "domain": attrs.get("domain", "")})


def _host(verb, attrs):
    """Forget a device of the guest network, or keep what may be done with it."""
    row = next((row for row in read(HOST) if row[".id"] == attrs.get(".id")), None)
    if row is None or attrs.keys() - {".id"} - ({"type", "comment"} if verb == "make-binding" else set()):
        raise ValueError("Select one host")
    if verb == "make-binding":
        return change(BIND, "add", {"server": row["server"], "address": row["address"], "mac-address": row["mac-address"],
                                    **{key: value for key, value in attrs.items() if key != ".id"}})
    with provider.locked("hotspot"):
        t = DB.load()
        _commit(t, [r for r in _sessions() if (r["server"], r["address"]) != (row["server"], row["address"])])
        dev = next(s["interface"] for s in t[BASE] if s["name"] == row["server"])
        subprocess.run(["ip", "neigh", "del", row["address"], "dev", dev], stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
    return {**attrs, "removed": True}


def change(path, verb, attrs):
    if verb == "move":
        return _move(path, attrs)
    if path == WALL and verb.startswith("reset-counters"):
        with provider.locked("hotspot"):
            _hits(None if verb.endswith("all") or not attrs.get(".id") else {attrs[".id"][1:]})
        return attrs or None
    if verb == "reset-counters":
        return _reset(attrs)
    if path == ACTIVE and verb == "login":
        return _signin(attrs)
    if path == HOST:
        return _host(verb, attrs)
    if path == USERS and attrs.get(".id"):
        trial = next((name for name in _trials() if _trial_id(name) == attrs[".id"]), None)
        if trial:
            if verb != "remove":
                raise ValueError("A trial follows the limits of " + TRIAL["name"])
            with provider.locked("hotspot"):
                _commit(DB.load(), [r for r in _sessions() if r["user"] != trial])
                storage._write(TRIALS, json.dumps({name: row for name, row in _trials().items() if name != trial}).encode())
            return {**attrs, "removed": True}
        if attrs[".id"] == TRIAL[".id"]:
            if verb == "remove":
                raise ValueError("default trial user can not be removed")
            now = next(row for row in DB.read(USERS) if row[".id"] == TRIAL[".id"])
            if verb != "set" or any(key not in LIMITS and value != now.get(key, "") for key, value in attrs.items()):
                raise ValueError("only limits and routes can be changed for default trial user")
    if path in (ACTIVE, COOKIES):
        with provider.locked("hotspot"):
            rows, kept = _sessions(), _cookies()
            chosen = next((x for x in rows + kept if x[".id"] == attrs.get(".id")), None)
            if verb != "remove" or set(attrs) != {".id"} or chosen is None:
                raise ValueError("Select one active session")
            if path == COOKIES or chosen in rows:
                # Who is sent away has to sign in again.
                storage._write(KEPT, json.dumps([x for x in kept if x["token"] != chosen["token"]]).encode())
            _commit(DB.load(), [x for x in rows if x["token"] != chosen["token"]])
            return {**attrs, "removed": True}
    if verb == "remove" and path in (PROFILE, GROUPS) and attrs.get(".id") == "*1":
        raise ValueError("The default profile stays")
    typed = attrs.get("password") if path == USERS else None

    def linked(t, old, row):
        before = next((other.get("name") for other in old[path] if other[".id"] == row[".id"]), None)
        for menu, key in LINKS.get(path, ()) if before else ():
            for other in t[menu]:
                if other[key] == before:
                    other[key] = row["name"]
        if path == USERS:
            t[USAGE] = [used for used in t[USAGE] if any(user["name"] == used["name"] for user in t[USERS])]
        if path in (USERS, PROFILE):
            _keep_readable(t, row["name"] if typed is not None else None, typed)
    return DB.change(path, verb, attrs, apply=_apply, prepare=_prepare, linked=linked)


def boot():
    if DB.path.is_file():
        with provider.locked("hotspot"):
            _apply(DB.load(), None)


def check_detach(devices):
    if DB.path.exists() and any(row["interface"] in devices for row in DB.load()[BASE] if not row["disabled"]):
        raise ValueError("Disable HotSpot on the interface before detaching it")


def _trial_id(name):
    return "*" + hashlib.sha256(name.encode()).hexdigest()[:8].upper()


def _split(profile, text):
    """The name of a user and the domain it is written with, as name@domain or domain\\name."""
    if profile["split-user-domain"]:
        if "\\" in text:
            domain, _, name = text.partition("\\")
            return name, domain
        name, _, domain = text.rpartition("@")
        if name:
            return name, domain
    return text, ""


def _keep_readable(t, name, typed):
    """Keep the passwords of the users for http-chap while a profile has it. name: the user who has just got the password typed.

    When the last profile gives it up, they leave the disk. The memory has them until the next start, like the history of
    the changes, so that an undo or Safe Mode brings back a hotspot that works.
    """
    users = {user["name"]: user for user in t[USERS]}
    wanted = any("http-chap" in _ways(profile) for profile in t[PROFILE])
    kept = {row["name"]: row["password"] for row in t[READABLE] if row["name"] in users and row["name"] != name}
    if typed and wanted:
        kept[name] = typed
    # One that belongs to a password from before counts no more.
    spare = {key: row for key, row in _state(SPARE, {}).items() if (key, row[0]) in {(user[".id"], user["password"]) for user in t[USERS]}}
    if wanted:
        kept = {**{user["name"]: spare[user[".id"]][1] for user in t[USERS] if user[".id"] in spare}, **kept}
    else:
        spare.update({users[key][".id"]: [users[key]["password"], password] for key, password in kept.items()})
        kept = {}
    t[READABLE] = [{".id": f"*{number:X}", "name": key, "password": password} for number, (key, password) in enumerate(kept.items(), 1)]
    if spare or SPARE.exists():
        RUN.mkdir(mode=0o700, exist_ok=True)
        storage._write(SPARE, json.dumps(spare).encode())


def _unreadable(t, user):
    """Whether a user could sign in by http-chap, but its password is known only as a digest."""
    return bool(next((row["password"] for row in t[USERS] if row[".id"] == user[".id"]), "")
                and not any(row["name"] == user["name"] for row in t[READABLE])
                and any("http-chap" in _ways(profile) for s in t[BASE] if user["server"] in ("all", s["name"]) and not s["disabled"]
                        for profile in t[PROFILE] if profile["name"] == s["profile"]))


def _enter(name, address, hardware, credentials, by="https"):
    """Sign a guest in with a name and a password. Nothing waits for the RADIUS server but this guest."""
    with provider.locked("hotspot"):
        t = DB.load()
        server = next(s for s in _enabled(t) if s["name"] == name)
        profile = _profile(t, server)
        user, domain = _split(profile, credentials.get("username", ""))
        domain = credentials.get("domain") or domain
        if any(row["name"] == user for row in t[USERS]) or not profile["use-radius"]:
            return _login(t, server, address, hardware, {**credentials, "username": user}, by)
    return _enter_by_radius(server, profile, address, hardware, user, domain, credentials.get("chap") or credentials.get("password", ""), by)


def _enter_by_radius(server, profile, address, hardware, user, domain, password, by, seen=True):
    """password: the one of the guest, or the number, the challenge and the answer of its browser."""
    ident, realm, proof = "*" + secrets.token_hex(4).upper(), domain or profile["radius-default-domain"], b""
    if isinstance(password, tuple):
        # CHAP-Password and CHAP-Challenge
        proof, password = radius.attribute(3, bytes((password[0],)) + password[2]) + radius.attribute(60, password[1]), None
    if not user or len(user) > 63 or not user.isprintable() or password is not None and len(password.encode()) > 128:
        raise ValueError("Invalid sign-in")
    known = (radius.attribute(1, user) + radius.attribute(61, radius.PORT_TYPES[profile["nas-port-type"]])
             + radius.attribute(31, radius.mac_text(hardware, profile["radius-mac-format"])) + radius.attribute(30, server["name"])
             + radius.attribute(87, server["interface"]) + radius.attribute(32, socket.gethostname()) + radius.attribute(44, ident))
    for kind, value, vendor in ((9, realm, radius.MIKROTIK), (1, profile["radius-location-id"], radius.WISPR),
                                (2, profile["radius-location-name"], radius.WISPR)):
        if value:
            known += radius.attribute(kind, value, vendor)
    given = radius.permit(known + proof + radius.attribute(6, 1) + radius.attribute(10, ip.IPv4Address(address).packed, radius.MIKROTIK), password, realm)
    with provider.locked("hotspot"):
        t = DB.load()
        if not any(s == server and _profile(t, s) == profile for s in _enabled(t)):
            raise ValueError("The hotspot has changed")
        named = given.get("profile", "default")
        if not any(row["name"] == named for row in t[GROUPS]):
            named = "default"
        own = {"name": user, "radius": True, **{key: given[key] for key in (*LIMITS[1:], "rate-limit", "address-list", "address") if key in given},
               "profile": named}
        if own.get("rate-limit"):
            shape(own["rate-limit"])
        for name in filter(None, own.get("address-list", "").split(",")):
            provider.label(name)
        if "idle-timeout" in given:
            own["idle-timeout"] = f"{given['idle-timeout']}s"
        chain, _, way = given.get("filter", "").rpartition(".")
        if way in ("in", "out") and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", chain):
            own["incoming-filter" if way == "in" else "outgoing-filter"] = chain
        # No server may ask for more than one report a minute. This router may.
        every = (given.get("interim") and max(given["interim"], 60) if profile["radius-interim-update"] == "received"
                 else _time(profile["radius-interim-update"])) or 0
        report = {"known": known.hex() + given.get("class", ""), "realm": realm, "every": every}
        return _grant(t, server, address, hardware, own, by, own=own, ident=ident, most=given.get("session-timeout"), domain=domain,
                      report=report if profile["radius-accounting"] else None, seen=seen)


def _try(t, server, address, hardware):
    """Let a device in for the time a trial lasts, until the next one may begin."""
    profile = _profile(t, server)
    if "trial" not in _ways(profile):
        raise ValueError("Invalid sign-in")
    name, trials, now = "T-" + hardware.upper(), _trials(), time.monotonic()
    trial, again = trials.get(name), _time(profile["trial-uptime-reset"])
    if trial is None or again and now - trial["first"] >= again:
        if trial is None and len(trials) >= hosts.MOST:
            raise ValueError("Too many trials")
        trials[name] = {"first": now, "used": [0] * 5}
    trials[name].update({"server": server["name"], "profile": profile["trial-user-profile"]})
    limits = next(row for row in t[USERS] if row[".id"] == TRIAL[".id"])
    lasts = [value for value in (_time(profile["trial-uptime-limit"]), _time(limits["limit-uptime"])) if value]
    own = {"name": name, "profile": profile["trial-user-profile"], **{key: limits[key] for key in LIMITS[1:]},
           "limit-uptime": f"{min(lasts)}s" if lasts else ""}
    storage._write(TRIALS, json.dumps(trials).encode())
    return _grant(t, server, address, hardware, own, "trial", own=own)


def one_time(secret, count):
    """The six digits of a one-time password (RFC 6238) for a period of 30 seconds."""
    raw = secret.rstrip("=")
    digest = hmac.digest(base64.b32decode(raw + "=" * (-len(raw) % 8)), count.to_bytes(8, "big"), "sha1")
    at = digest[-1] & 15
    return f"{(int.from_bytes(digest[at:at + 4], 'big') & 0x7FFFFFFF) % 10 ** 6:06}"


def _once(user, code):
    """Whether these digits are right now. A clock may be half a minute off, and no code counts a second time."""
    used, now = _state(CODES, {}), int(time.time()) // 30
    right = [count for count in (now - 1, now, now + 1) if count > used.get(user[".id"], 0)
             and hmac.compare_digest(one_time(user["otp-secret"], count).encode(), code.encode())]
    if right:
        storage._write(CODES, json.dumps({**used, user[".id"]: right[0]}).encode())
    return bool(right)


def _answered(t, user, ident, challenge, said):
    """Whether this is what the browser of a user makes of the challenge. With a one-time password there are three right answers."""
    password = next((row["password"] for row in t[READABLE] if user and row["name"] == user["name"]), "")
    codes = [""]
    if user and user["otp-secret"]:
        codes = [one_time(user["otp-secret"], int(time.time()) // 30 + n) for n in (-1, 0, 1)]
    right = [code for code in codes if hmac.compare_digest(page.answer(ident, password + code, challenge), said)]
    return bool(user and user["password"] and password and right) and (not user["otp-secret"] or _once(user, right[0]))


def _login(t, server, peer, hardware, credentials, by="https"):
    username, password = credentials.get("username", ""), credentials.get("password", "")
    user = next((r for r in _rules(t, USERS, server) if r["name"] == username), None)
    code = ""
    if "chap" in credentials:
        if not _answered(t, user, *credentials["chap"]):
            raise ValueError("Invalid sign-in")
        return _grant(t, server, peer, hardware, user, by)
    if user and user["otp-secret"]:
        password, code = password[:-6], password[-6:]
    # A user without a password is no one who can sign in with an empty one.
    salt, digest = (user["password"] if user and user["password"] else "00"*16 + ":" + "00"*32).split(":")
    if not hmac.compare_digest(_hash(password.encode(), bytes.fromhex(salt)), digest) or not user or not user["password"]:
        raise ValueError("Invalid sign-in")
    if user["otp-secret"] and not _once(user, code):
        raise ValueError("Invalid sign-in")
    return _grant(t, server, peer, hardware, user, by)


@lru_cache(maxsize=256)
def _opens(stored, password):
    salt, digest = stored.split(":")
    return hmac.compare_digest(_hash(password.encode(), bytes.fromhex(salt)), digest)


def _by_mac(t, server, peer, hardware, seen=False):
    """Sign in a device whose Ethernet address is the name of a user, where the profile allows that."""
    profile = _profile(t, server)
    ways = _ways(profile)
    known = next((r for r in _cookies() if r.get("device") and (r["server"], r["mac-address"]) == (server["name"], hardware)), None)
    user = next((r for r in _rules(t, USERS, server) if known and r["name"] == known["user"]), None)
    if user and "mac-cookie" in ways:
        return _grant(t, server, peer, hardware, user, "mac-cookie", seen=seen)
    if "mac" not in ways:
        return None
    user = next((r for r in _rules(t, USERS, server) if r["name"].replace("-", ":").upper() == hardware.upper()), None)
    if user is None or user["otp-secret"]:
        return None
    password = user["name"] if profile["mac-auth-mode"] == MAC_MODES[1] else profile["mac-auth-password"]
    if password != "" and not user["password"] or user["password"] and not _opens(user["password"], password):
        return None
    return _grant(t, server, peer, hardware, user, "mac", seen=seen)


def _new_address(server, peer, hardware, user, group, sessions):
    """The address a guest has here from the sign-in on: the one of the user, one from the pool of the profile, or the same."""
    now = _as(peer, hardware, server["name"])
    if user.get("address"):
        if any(r["to"] == user["address"] for r in sessions):
            raise ValueError("The address of this user is in use")
        return user["address"]
    if not group["address-pool"] or ip.IPv4Address(now) in hosts.pool_addresses(group["address-pool"]):
        return now
    return hosts.free(group["address-pool"], _taken(sessions, _hosts()))


def _grant(t, server, peer, hardware, user, by, own=None, ident=None, most=None, domain="", report=None, seen=True, plain=False):
    """Start the session of a user who has shown who it is. own: this user is not in the table. most: the seconds it may last.
    seen: the guest has a page of the portal before it. plain: a cookie of the page without encryption brought the guest."""
    username, longest = user["name"], most
    if user.get("mac-address") and user["mac-address"] != hardware:
        raise ValueError("Invalid sign-in")
    group = next(g for g in t[GROUPS] if g["name"] == user["profile"])
    sessions = [r for r in _sessions() if (r["server"], r["address"]) != (server["name"], peer)]
    most = [math.inf if value == "unlimited" else int(value) for value in (group["shared-users"], server["addresses-per-mac"])]
    if (len(sessions) >= 512 or sum(r["user"] == username for r in sessions) >= most[0]
            or sum((r["server"], r["mac-address"]) == (server["name"], hardware) for r in sessions) >= most[1]):
        raise ValueError("Session limit reached")
    used = _used(t, username, _sample(sessions))
    if not _left(user, used):
        raise ValueError("The limit of this user is reached")
    token = secrets.token_hex(32)
    seconds = min(_time(group["session-timeout"]) or ENDLESS, longest or ENDLESS)
    if user.get("limit-uptime"):
        seconds = min(seconds, interval(user["limit-uptime"]) - used[0])
    now = time.monotonic()
    sessions.append({".id": ident or "*" + secrets.token_hex(4).upper(), "server": server["name"], "user": username,
                     "address": peer, "to": _new_address(server, peer, hardware, user, group, sessions),
                     "mac-address": hardware, "since": now, "until": now + seconds, "by": by,
                     "tag": server[".id"][1:], "count": [0] * 4, "mark": [0] * 4, "waived": [0] * 5,
                     "seen": now, "alive": now, "token": hashlib.sha256(token.encode()).hexdigest(),
                     **({"own": own} if own else {}), **({"domain": domain} if domain else {}), **({"report": report} if report else {}),
                     **({"caught": True} if not seen and group["open-status-page"] == "always" else {}),
                     **({"page": 0, "next": now + interval(group["advertise-interval"].split(",")[0])}
                        if group["advertise"] and group["advertise-url"] and group["advertise-interval"] else {})})
    _commit(t, sessions)
    if by in ("https", "cookie", *OPEN):
        profile, plain = _profile(t, server), plain or by in OPEN
        ways, kept = _ways(profile), _cookies()
        for way, device, wanted, lifetime in (("cookie", False, True, profile["http-cookie-lifetime"]),
                                              ("mac-cookie", True, group["add-mac-cookie"], group["mac-cookie-timeout"])):
            if way not in ways or not wanted or device and by == "cookie" or own:
                continue
            kept = [r for r in kept if (r["mac-address"], bool(r.get("device"))) != (hardware, device)][-1022:] + [{
                ".id": "*" + secrets.token_hex(4).upper(), "server": server["name"], "user": username, "mac-address": hardware,
                "until": now + interval(lifetime), "token": sessions[-1]["token"], **({"device": True} if device else {}),
                **({"plain": True} if plain else {})}]
            seconds = seconds if device else interval(lifetime)
        storage._write(KEPT, json.dumps(kept).encode())
    return token, min(seconds, DAY * 365)


# What a guest is told about a sign-in that failed.
FAILED = {"Invalid sign-in": "The username or the password is wrong.", "Session limit reached": "This user is signed in as often as it may be.",
          "The limit of this user is reached": "The time or the traffic of this user is used up.",
          "The address of this user is in use": "Another device has the address of this user."}


class Portal(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _respond(self, form, status=200, cookie=None, again=None, script=""):
        body = ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" '
                'content="width=device-width,initial-scale=1"><title>Guest network</title>'
                '<main><h1>Guest network</h1>' + form + '</main></html>').encode()
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; form-action 'self'"
                         + (f"; script-src 'nonce-{script}'" if script else ""))
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if again:
            self.send_header("Refresh", f"{again}; url=/")
        if cookie:
            name, secure = ("__Host-guest", " Secure;") if self.server.tls else ("guest", "")
            self.send_header("Set-Cookie", f"{name}={cookie[0]}; Path=/; Max-Age={cookie[1]};{secure} HttpOnly; SameSite=Strict")
        self.end_headers()
        self.wfile.write(body)

    def _guest(self, t):
        """The server, the address of its own and the Ethernet address of the device that asks."""
        peer = str(ip.IPv4Address(self.client_address[0]))
        server = next(s for s in _enabled(t) if s == self.server.guest and _profile(t, s) == self.server.profile)
        address, hardware = next((address, hardware) for to, address, hardware, _ in _devices(server) if to == peer)
        return server, address, hardware

    def _plain(self):
        """A request by http: the page that is due, one that the walled garden allows, or the way to the sign-in."""
        target, entries, due = self.server.entrance, [], None
        host = re.sub(r":\d{1,5}$", "", self.headers.get("Host", "").lower()).rstrip(".")
        with provider.locked("hotspot"):
            t = DB.load()
            server, address, hardware = self._guest(t)
            if _allowed(t, server, address, hardware) == "blocked":
                raise ValueError("Access denied")
            sessions = _sessions()
            current = next((r for r in sessions if (r["server"], r["address"], r["mac-address"]) == (server["name"], address, hardware)), None)
            if current and current.get("caught") and self.command == "GET":
                if current.pop("due", None) is not None:
                    group = _group(t, _person(t, current))
                    pages, times = (list(filter(None, group[key].split(","))) for key in ("advertise-url", "advertise-interval"))
                    due = pages[current["page"] % len(pages)]
                    due = due if "://" in due else "http://" + due
                    current["page"] += 1
                    current["next"] = time.monotonic() + interval(times[min(current["page"], len(times) - 1)])
                for key in ("caught", "held"):
                    current.pop(key, None)
                _commit(t, sessions)
            elif not current or current.get("held"):
                entries = [r for r in _rules(t, WALL, server)]
        if due is None and entries and any(map(web.inside, entries)) and self.path.startswith("/") and re.fullmatch(r"[a-z0-9_.-]{1,253}", host):
            # The port the guest wanted, from the connection table of the kernel (SO_ORIGINAL_DST).
            port = int.from_bytes(self.connection.getsockopt(socket.SOL_IP, 80, 16)[2:4], "big")
            if port not in (HTTP, 443):
                row, address = web.find(entries, self.client_address[0], self.command, host, self.path, port)
            else:
                row = address = None
            if row:
                with provider.locked("hotspot"):
                    _count_hit(row[".id"][1:])
            if address and row["action"] == "allow":
                return web.pass_on(self, address, host, port)
        if self.command != "GET":
            return self._respond("Use HTTPS for guest access." if target.startswith("https:") else "Open the sign-in page first.", 403)
        self.send_response(302)
        self.send_header("Location", due or target)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _proof(self, values, ways, guest):
        """What shows that a guest knows the password, and the way it came. An answer to a challenge counts once."""
        if self.server.tls:
            return values, "https"
        challenge, said = self.server.challenges.take(guest), values.get("password", "")
        if "http-chap" in ways and challenge and re.fullmatch("[0-9a-f]{32}", said):
            return {**values, "password": "", "chap": (*challenge, bytes.fromhex(said))}, "http-chap"
        if "http-pap" not in ways:
            raise ValueError("Invalid sign-in")
        return values, "http-pap"

    def _mine(self, server, peer, hardware, token):
        """The session of the device that asks. The page without encryption takes its addresses for enough, the other one wants
        the cookie. A device that is known by its Ethernet address alone has none."""
        return next((r for r in _sessions() if (r["server"], r["address"], r["mac-address"]) == (server["name"], peer, hardware)
                     and (hmac.compare_digest(token, r["token"]) or r.get("by", "").startswith("mac")
                          or not self.server.tls and r.get("by") != "https")), None)

    def _asked(self, path, query):
        """What a guest filled in. The page without encryption also takes a sign-in from an address or from a page elsewhere."""
        if self.command != "POST":
            text = query if path == "/login" and not self.server.tls and len(query) <= 2048 else ""
            return {key: value[0] for key, value in parse_qs(text, max_num_fields=16).items()}
        near = [("https://" if self.server.tls else "http://") + host for host in self.server.hosts]
        if ("Transfer-Encoding" in self.headers or len(self.headers.get_all("Content-Length", [])) != 1
                or self.headers.get_content_type() != "application/x-www-form-urlencoded"
                or (self.server.tls or path != "/login") and self.headers.get("Origin", "").lower() not in near):
            raise ValueError("Invalid form")
        length = net.number(self.headers["Content-Length"], 0, 2048)
        return {key: value[0] for key, value in parse_qs(self.rfile.read(length).decode(), max_num_fields=16).items()}

    def _page(self):
        host, (path, _, query) = self.headers.get("Host", "").lower(), self.path.partition("?")
        if not self.server.tls and not (self.server.open and host in self.server.hosts):
            return self._plain()
        if self.command not in ("GET", "POST"):
            return self._respond("Invalid request.", 405)
        if host not in self.server.hosts:
            return self._respond("Use the configured portal address.", 400)
        if path not in ("/", "/login", "/status", "/logout", "/trial"):
            return self._respond("There is no such page.", 404)
        values, result, failed = self._asked(path, query), None, ""
        cookie = re.search(r"(?:^|;\s*)" + ("__Host-guest" if self.server.tls else "guest") + r"=([a-f0-9]{64})(?:;|$)", self.headers.get("Cookie", ""))
        token = hashlib.sha256(cookie[1].encode()).hexdigest() if cookie else ""
        if self.command == "POST" and path in ("/login", "/trial") or path == "/login" and "username" in values:
            with provider.locked("hotspot"):
                t = DB.load()
                server, peer, hardware = self._guest(t)
                if _allowed(t, server, peer, hardware) == "blocked":
                    raise ValueError("Access denied")
                # Who is signed in stays that until it signs out.
                known, ways = self._mine(server, peer, hardware, token), _ways(_profile(t, server))
                if not known:
                    now, attempts = time.monotonic(), self.server.attempts
                    while attempts and now - attempts[0][0] >= 60:
                        attempts.popleft()
                    if len(attempts) >= 60 or sum(x[1] == peer for x in attempts) >= 5:
                        raise ValueError("Please wait")
                    attempts.append((now, peer))
                    if path == "/trial":
                        result = _try(t, server, peer, hardware)
            if not known and not result:
                try:
                    values, by = self._proof(values, ways, (peer, hardware))
                    result = _enter(server["name"], peer, hardware, values, by)
                except radius.Denied as error:
                    failed = str(error)
                except ValueError as error:
                    failed = FAILED.get(str(error), "The sign-in did not work.")
        with provider.locked("hotspot"):
            t = DB.load()
            server, peer, hardware = self._guest(t)
            if _allowed(t, server, peer, hardware) == "blocked":
                raise ValueError("Access denied")
            if result:
                token = hashlib.sha256(result[0].encode()).hexdigest()
            current = self._mine(server, peer, hardware, token)
            if path == "/logout" and current and (self.command == "POST" or not self.server.tls):
                _commit(t, [r for r in _sessions() if r[".id"] != current[".id"]], cause=1)
                storage._write(KEPT, json.dumps([r for r in _cookies() if r["token"] != current["token"]]).encode())
                current, result = None, ("", 0)
            elif self.command == "GET" and not current and not failed and path != "/logout":
                # A cookie that went over the network readable does not open the page with encryption.
                known = next((r for r in _cookies() if r["server"] == server["name"] and r["mac-address"] == hardware
                              and not r.get("device") and bool(r.get("plain")) == (not self.server.tls) and hmac.compare_digest(token, r["token"])), None)
                user = next((u for u in _rules(t, USERS, server) if known and u["name"] == known["user"]), None)
                if user and "cookie" in _ways(_profile(t, server)):
                    result = _grant(t, server, peer, hardware, user, "cookie", plain=not self.server.tls)
                else:
                    result = _by_mac(t, server, peer, hardware, seen=True)
                if result:
                    current = _sessions()[-1]
            elif self.command == "POST" and not current and not failed:
                raise ValueError("Invalid form")
            ways = _ways(_profile(t, server))
        again, script = None, ""
        if current:
            again = _time(_group(t, _person(t, current))["status-autorefresh"])
            form = ('<p>Connected as ' + escape(current["user"]) + '.</p><form action="/logout" method="post">'
                    '<button name="logout" value="yes">Sign out</button></form>')
        else:
            asked = self.server.challenges.give((peer, hardware)) if not self.server.tls and "http-chap" in ways else None
            form, script = page.sign_in(ways, bool(self.server.tls), asked)
            if failed:
                form = '<p role="alert">' + escape(failed) + "</p>" + form
        self._respond(form, cookie=result, again=again, script=script)

    def do_GET(self):
        try:
            self._page()
        except radius.Denied as error:
            self._respond("<p>" + escape(str(error)) + '</p><p><a href="/">Return to sign-in</a></p>', 403)
        except (ValueError, KeyError, StopIteration, OSError, subprocess.SubprocessError):
            self._respond('<p>Guest access unavailable. <a href="/">Return to sign-in</a></p>', 403)

    do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_GET


class Listener(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, s, profile, context):
        # How many guests are served at the same time.
        self.places = threading.BoundedSemaphore(48)
        self.guest, self.profile, self.tls = s, profile, context
        self.attempts, self.challenges = collections.deque(), page.Challenges()
        address, port, kinds = profile["hotspot-address"], HTTPS if context else HTTP, _pages(profile)
        name = (profile["dns-name"] or address).lower()
        # Where the page of this listener is, whether there is one without encryption, and where a browser that wants another page goes.
        # The router leads the usual ports of the portal address to these.
        self.hosts = [there for host in ({name} if context else {name, address}) for there in (host, f"{host}:{port}")]
        self.open, self.entrance = False in kinds, f"https://{name}/" if True in kinds else f"http://{name}/login"
        super().__init__((profile["hotspot-address"], HTTPS if context else HTTP), Portal, bind_and_activate=False)
        try:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, s["interface"].encode() + b"\0")
            self.server_bind()
            self.server_activate()
        except Exception:
            self.server_close()
            raise

    def get_request(self):
        conn, address = super().get_request()
        conn.settimeout(5)
        return conn, address

    def process_request(self, request, client_address):
        if not self.places.acquire(blocking=False):
            return self.shutdown_request(request)
        try:
            super().process_request(request, client_address)
        except Exception:
            self.places.release()
            raise

    def finish_request(self, request, client_address):
        # One guest that is slow to agree on a key keeps no other one waiting.
        if self.tls:
            with self.tls.wrap_socket(request, server_side=True) as secure:
                super().finish_request(secure, client_address)
        else:
            super().finish_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.places.release()

    def handle_error(self, request, client_address):
        pass


_waiting, _refused = {}, {}


def _moves(t, server):
    """Whether devices of a server can get another address."""
    return bool(server["address-pool"]) or any(r["to-address"] for r in _rules(t, BIND, server))


def _ask_later(server, profile, address, hardware):
    """Ask the RADIUS servers about a device by its Ethernet address, and not again for a minute when they refuse it."""
    key = server["name"], address, hardware
    _refused[key] = time.monotonic() + 60
    user = radius.mac_text(hardware, profile["radius-mac-format"])
    password = user if profile["mac-auth-mode"] == MAC_MODES[1] else profile["mac-auth-password"]

    def ask():
        try:
            _enter_by_radius(server, profile, address, hardware, user, "", password, "mac", seen=False)
        except (ValueError, OSError, KeyError, StopIteration, subprocess.SubprocessError):
            pass
    threading.Thread(target=ask, daemon=True).start()


def _advertise(r, group, now):
    """Whether the next page of a guest is one to look at. Returns True when that changes."""
    if "next" not in r or r["next"] > now:
        return False
    if r.get("caught") and "due" in r:
        if not r.get("held") and now >= r["due"]:
            r["held"] = True
            return True
        return False
    patience = {"immediately": 0, "never": ENDLESS}.get(group["advertise-timeout"])
    r.update({"caught": True, "due": now + (interval(group["advertise-timeout"]) if patience is None else patience)})
    return True


def _watch():
    """Close the sessions that are idle, gone or used up."""
    with provider.locked("hotspot"):
        t, stored = DB.load(), _stored()
        now, keep, states = time.monotonic(), [], {}
        # The web proxy of the router may have got another port, or be off now.
        changed = bool(stored) and any(group["transparent-proxy"] for group in t[GROUPS]) and _state(WEB, 0) != _web_port()
        for key in [key for key, until in _refused.items() if until < now]:
            del _refused[key]
        present, seen = {(r["server"], r["address"]) for r in stored}, set()
        raw = _counters() if stored or _enabled(t) else {}
        met = _meet(t, raw)
        for server in _enabled(t):
            profile, patience = _profile(t, server), _time(server["login-timeout"])
            moves = _moves(t, server) or any(h["server"] == server["name"] for h in _hosts())
            ways = set(_ways(profile))
            by_mac = bool({"mac", "mac-cookie"} & ways)
            homes, (idle, keepalive) = hosts.here(server["interface"]) if moves else [], _limits(server)
            for address, hardware, state in _neighbors(server):
                key = server["name"], address, hardware
                known = met.get(f"{server['.id']} {address} {hardware}")
                if (known and key[:2] not in present and "PERMANENT" not in state
                        and (idle and now - known["seen"] > idle or keepalive and now - known["alive"] > keepalive)):
                    # A device that moves nothing and has not signed in is forgotten until it is heard again.
                    del met[f"{server['.id']} {address} {hardware}"]
                    subprocess.run(["ip", "neigh", "del", address, "dev", server["interface"]], stdin=subprocess.DEVNULL,
                                   capture_output=True, timeout=5)
                    continue
                if "FAILED" not in state:
                    seen.add(key)
                states[key] = state
                if moves and "FAILED" not in state:
                    try:
                        changed |= _learn(t, server, address, hardware, not any(ip.IPv4Address(address) in item.network for item in homes))
                    except ValueError:
                        # The pool is empty. The device waits until an address is free.
                        continue
                if key[:2] in present or _allowed(t, server, address, hardware):
                    _waiting.pop(key, None)
                    continue
                if patience and now - _waiting.setdefault(key, now) > patience:
                    del _waiting[key]
                    seen.discard(key)
                    subprocess.run(["ip", "neigh", "del", address, "dev", server["interface"]], stdin=subprocess.DEVNULL,
                                   capture_output=True, timeout=5)
                    continue
                if by_mac and "REACHABLE" in state:
                    try:
                        if not _by_mac(t, server, address, hardware) and "mac" in ways and profile["use-radius"] and key not in _refused:
                            _ask_later(server, profile, address, hardware)
                    except ValueError:
                        # The limits of the user hold here too.
                        continue
        known = _hosts()
        there = [h for h in known if (h["server"], h["address"], h["mac-address"]) in seen or (h["server"], h["address"]) in present]
        if there != known:
            changed = True
            storage._write(HOSTS, json.dumps(there).encode())
        storage._write(MET, json.dumps(met).encode())
        stored = _stored()
        for r in stored:
            changed |= _advertise(r, _group(t, _person(t, r)), now)
        if not stored:
            if changed:
                _commit(t, [])
            return
        for r in _sample(stored, raw):
            user = _person(t, r)
            idle, keepalive = _limits(_group(t, user))
            if "REACHABLE" in states.get((r["server"], r["address"], r["mac-address"]), ()):
                r["alive"] = now
            over = (5 if r["until"] <= now or not user or not _left(user, _used(t, r["user"], stored)) else
                    4 if idle and now - r["seen"] > idle else 2 if keepalive and now - r["alive"] > keepalive else 0)
            if over:
                r["cause"] = over
                continue
            keep.append(r)
            if keepalive and now - r["alive"] > min(30, keepalive / 3):
                # The kernel asks the guest whether it is still there. An answer makes it reachable again.
                dev = next(s["interface"] for s in t[BASE] if s["name"] == r["server"])
                subprocess.run(["ip", "neigh", "replace", r["address"], "lladdr", r["mac-address"], "dev", dev, "nud", "probe"],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        storage._write(SESSIONS, json.dumps(stored).encode())
        if len(keep) != len(stored) or changed:
            _commit(t, keep)


def _resolve():
    """Keep the addresses of the hosts in the walled garden up to date."""
    last, asked = set(), 0
    while True:
        try:
            with provider.locked("hotspot"):
                t = DB.load()
            hosts = {r["dst-host"] for path in (WALL, IPWALL) for r in t[path] if r["dst-host"] and not r["disabled"]}
            if hosts == last and time.monotonic() - asked < 60:
                time.sleep(3)
                continue
            last, asked = hosts, time.monotonic()
            known = _known()
            names = {}
            for host in hosts:
                try:
                    names[host] = sorted({found[4][0] for found in socket.getaddrinfo(host, None, socket.AF_INET)})
                except OSError:
                    names[host] = known.get(host, [])
            if names != known:
                with provider.locked("hotspot"):
                    storage._write(NAMES, json.dumps(names).encode())
                    _commit(DB.load(), _sessions())
        except (ValueError, OSError, subprocess.SubprocessError):
            time.sleep(3)


def pools_in_use():
    """The addresses that guests have from pools."""
    try:
        t, sessions = DB.load(), _sessions()
        rows = {h["to"]: (h["mac-address"], "") for h in _hosts() if not h["static"]}
        rows |= {r["to"]: (r["mac-address"], r["user"]) for r in sessions if r["to"] != r["address"]}
        for s in _enabled(t):
            hosts_there = set(hosts.pool_addresses(s["address-pool"])) if s["address-pool"] in net.load()["pools"] else ()
            rows |= {r["to"]: (r["mac-address"], r["user"]) for r in sessions if r["server"] == s["name"] and ip.IPv4Address(r["to"]) in hosts_there}
        return rows
    except (OSError, ValueError, KeyError):
        return {}


def renew(before, after):
    """An address pool has another name now."""
    renamed = net.renamed_pools(before, after)
    if not renamed or not DB.path.exists():
        return
    with provider.locked("hotspot"):
        t = DB.load()
        rows = [row for path in (BASE, GROUPS) for row in t[path] if row["address-pool"] in renamed]
        for row in rows:
            row["address-pool"] = renamed[row["address-pool"]]
        if rows:
            _save(t)


def queue_rows(t, sessions):
    """The queues of the guests with a rate limit. That of a whole server takes what is left."""
    rows = []
    for r in sessions:
        group = _group(t, _person(t, r))
        if group.get("rate-limit"):
            kind = group["queue-type"] or "hotspot-default"
            rows.append({"name": f"<hotspot-{r['user']}>", "target": r["to"], "queue": f"{kind}/{kind}", "parent": group["parent-queue"],
                         "before": group["insert-queue-before"], **shape(group["rate-limit"])})
    for s in _enabled(t):
        profile = _profile(t, s)
        if profile["install-hotspot-queue"]:
            rows.append({"name": f"hs-<{s['name']}>", "target": s["interface"], "queue": "hotspot-default/hotspot-default",
                         **shape(profile["rate-limit"] or "0/0")})
    return rows


def filter_rules():
    """The rules that lead guests to the chains of their profiles. They are in the chain hotspot of the filter."""
    try:
        t, rows = DB.load() if SESSIONS.exists() else None, []
        for r in _sessions() if t else ():
            group = _group(t, _person(t, r))
            rows += [{"chain": "hotspot", word: r["to"], "action": "jump", "jump-target": group[key]}
                     for key, word in (("incoming-filter", "src-address"), ("outgoing-filter", "dst-address")) if group.get(key)]
        return rows
    except (OSError, ValueError, KeyError):
        return []


_followed = {"queues": [], "filters": [], "again": 0}


def _follow():
    """Bring the queues and the firewall in line with the sessions. They have locks of their own, so none is held here."""
    if time.monotonic() < _followed["again"]:
        return
    with provider.locked("hotspot"):
        t, sessions = DB.load(), _sessions()
        queues, filters = queue_rows(t, sessions), filter_rules()
    try:
        if queues != _followed["queues"]:
            import openros_qos as qos
            qos.dynamic("hotspot", queues)
            _followed["queues"] = queues
        if filters != _followed["filters"]:
            import openros_firewall as firewall
            firewall.reload()
            _followed["filters"] = filters
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("The limits of the guests do not work:", str(error)[:200], file=sys.stderr)
        _followed["again"] = time.monotonic() + 30


def _message(r, status, now):
    """One accounting message about a session."""
    a = radius.attribute
    text = bytes.fromhex(r["report"]["known"]) + a(8, socket.inet_aton(r["to"])) + a(40, status) + a(55, int(time.time()))
    if status != 1:
        received, received_packets, sent, sent_packets = r["count"]
        text += (a(46, int(now - r["since"])) + a(42, received) + a(52, received >> 32) + a(47, received_packets)
                 + a(43, sent) + a(53, sent >> 32) + a(48, sent_packets))
    return text + (a(49, r.get("cause", 6)) if status == 2 else b"")


def _account():
    """Tell the RADIUS servers how the sessions they granted go on."""
    late = []
    while True:
        time.sleep(2)
        try:
            with provider.locked("hotspot"):
                sessions, over, told = [r for r in _stored() if r.get("report")], _state(ENDED, []), _state(TOLD, {})
                if sessions:
                    sessions = _sample(sessions)
                if over:
                    storage._write(ENDED, b"[]")
            now, plan = time.monotonic(), []
            for r in over + sessions:
                every = r["report"]["every"]
                if r[".id"] not in told:
                    plan.append((r, 1, now))
                    told[r[".id"]] = now + (every or ENDLESS)
                elif r not in over and now >= told[r[".id"]]:
                    plan.append((r, 3, now))
                    told[r[".id"]] = now + (every or ENDLESS)
            for r in over:
                plan.append((r, 2, r["ended"]))
                told.pop(r[".id"], None)
            if plan or over:
                alive = {r[".id"] for r in sessions}
                storage._write(TOLD, json.dumps({key: value for key, value in told.items() if key in alive}).encode())
            late, waiting = [], [*((*item, 0) for item in plan), *(item for item in late if item[3] < 20)]
            for r, status, at, tries in waiting:
                if not radius.report(_message(r, status, at), r["report"]["realm"]) and status == 2:
                    late.append((r, status, at, tries + 1))
            if late:
                time.sleep(15)
        except (ValueError, OSError, KeyError, subprocess.SubprocessError):
            time.sleep(5)


def _learn_now(name):
    """What an ARP request of a device leads to."""
    def learn(address, hardware, foreign):
        try:
            with provider.locked("hotspot"):
                t = DB.load()
                server = next(s for s in _enabled(t) if s["name"] == name)
                if _learn(t, server, address, hardware, foreign):
                    _commit(t, _sessions())
            return True
        except (ValueError, OSError, StopIteration, subprocess.SubprocessError):
            return False
    return learn


def serve():
    instances, checked, renewed, answers = {}, 0, time.monotonic(), {}
    for task in (_resolve, _account):
        threading.Thread(target=task, daemon=True).start()
    lists = {}
    while True:
        try:
            with provider.locked("hotspot"):
                t = DB.load()
                look = time.monotonic() - checked >= 5
                listed = _named_lists(t) if look and _enabled(t) else lists
                if look and _admit(t, t) or time.monotonic() - renewed > DAY / 2 or listed != lists:
                    # What a server lacked is there now, its address or an address list is another one, or the grants would run out.
                    _commit(t, _sessions())
                    renewed, lists = time.monotonic(), listed
            wanted = {(s["name"], s["interface"]) for s in _enabled(t) if _moves(t, s)}
            for key in answers.keys() - wanted:
                answers.pop(key).close()
            for key in wanted - answers.keys():
                answers[key] = hosts.Answers(key[1], _learn_now(key[0]))
            # The one without encryption is always there. Without a page of its own it leads browsers to the other one.
            desired = {(s[".id"], tls): (s, _profile(t, s)) for s in _enabled(t) for tls in {False, *_pages(_profile(t, s))}}
            for key, server in list(instances.items()):
                if desired.get(key) != (server.guest, server.profile):
                    instances.pop(key).server_close()
            for key in desired.keys() - instances.keys():
                s, profile = desired[key]
                instances[key] = Listener(s, profile, (_context if key[1] else _place)(t, s))
            _follow()
            if not instances:
                HEART.unlink(missing_ok=True)
                checked = time.monotonic()
                time.sleep(2 if all(s["disabled"] for s in t[BASE]) else 5)
                continue
            HEART.touch(mode=0o600)
            if time.monotonic() - checked >= 5:
                checked = time.monotonic()
                _watch()
            for source in select.select([*instances.values(), *answers.values()], [], [], 1)[0]:
                source.ready() if isinstance(source, hosts.Answers) else source.handle_request()
        except (ValueError, OSError, subprocess.SubprocessError):
            HEART.unlink(missing_ok=True)
            for answer in answers.values():
                answer.close()
            answers.clear()
            time.sleep(2)


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    serve()
