# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Private PPP and RADIUS configuration with explicit User Manager activation."""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import grp
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

import openros_packages as packages
import openros_subscriber as subscriber
import openros_radius as radius
import openros_storage as storage
from openros_ppp_options import credential, quoted

PROFILE, SECRET, AAA = "ppp/profile", "ppp/secret", "ppp/aaa"
RADIUS, CLIENT, USER = "radius", "user-manager/router", "user-manager/user"
EDIT = "add set remove enable disable"
SCHEMAS = {
    PROFILE: ("add set remove", "*name local-address remote-address dns-server wins-server address-list interface-list rate-limit only-one use-ipv6 session-timeout idle-timeout "
              "incoming-filter outgoing-filter insert-queue-before parent-queue queue-type remote-ipv6-prefix-pool ?remote-ipv6-prefix-reuse "
              "dhcpv6-pd-pool dhcpv6-lease-time ?dhcpv6-use-radius ~on-up ~on-down comment use-encryption"),
    SECRET: (EDIT, "*name *password service caller-id profile local-address remote-address remote-ipv6-prefix routes ipv6-routes #limit-bytes-in #limit-bytes-out "
                   "?disabled comment !password-set"),
    AAA: ("set", "?use-radius ?accounting interim-update !available !provider"),
    RADIUS: (EDIT + " move", "*address secret service protocol #authentication-port #accounting-port timeout ?accounting-backup realm "
             "src-address ?disabled comment !secret-set"),
    CLIENT: (EDIT + " reset-counters", "*name *address secret protocol ?disabled comment !secret-set "
             "?close-on-nas #coa-port !active-sessions !accounting-requests !last-accounting-packet "
             "!disconnect-ack !disconnect-nak !disconnect-timeouts !accounting-failures !sent-from-cache "
             "!access-requests !access-failures !broken-requests !unknown-requests !coa-ack !coa-nak"),
    USER: (EDIT, "*name password otp-secret address session-timeout group caller-id #shared-users attributes ?disabled comment "
           "!password-set !otp-secret-set !total-uptime !total-download !total-upload !active-sessions !active-sub-sessions "
           "!actual-profile !attributes-details !effective-shared-users !quota-reset-time !quota-usage "
           "!quota-remaining !active-limitations !admission"),
    **subscriber.SCHEMAS,
}
SINGLE = {AAA}
SECRET_FIELDS = {SECRET: {"password"}, CLIENT: {"secret"}, USER: {"password", "otp-secret"}, RADIUS: {"secret"}}
HINTS = {
    **subscriber.HINTS,
    PROFILE: "Static PPP peer addressing, up to two DNS servers and session limits. Durations accept seconds or s/m/h/d. "
             "PPTP, SSTP and L2TP links are always encrypted, and PPPoE and serial links never. With use-encryption=required an account cannot sign in over those two.",
    SECRET: "Use a unique remote IPv4 address, or one address or a pool in the account or its profile. An account keeps the "
            "address it gets from a pool. Without an address nobody can log in to it. Applies at the next PPP authentication.",
    AAA: "Controls the pppd RADIUS plug-in for OpenROS authenticator options. Does not affect administrator login.",
    RADIUS: "UDP PPP services use the pppd plug-in. With service hotspot the server is asked about guests, where the profile of the hotspot uses RADIUS. "
            "With service dot1x or wireless hostapd asks it about devices on wired ports and in WPA2 or WPA3 Enterprise networks. It asks the next server when one does not answer, after times of its own. "
            "Service incoming reserves a separate secret for authenticated HotSpot disconnects. A server without a secret is not asked.",
    CLIENT: "Single-host FreeRADIUS clients. Opt in to close-on-nas for authenticated Disconnect-Requests to the configured router's CoA port, default 3799. A missing acknowledgement leaves the session open. A router without a secret gets no answers.",
    USER: "Subscriber totals in seconds and bytes. Optional caller-id requires an exact Calling-Station-Id, and bind takes the one of the first session. Set shared-users to a maximum concurrent session count or zero for unlimited. Admission limits depend on timely NAS accounting. With an OTP secret the six digits of the one-time password follow the password.",
}
STATE = Path("/etc/openros/access.json")
PPP = Path("/etc/ppp")
FREERADIUS = Path("/etc/freeradius/3.0")
CALLER = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}|(?:[0-9]{1,3}\.){3}[0-9]{1,3}")
# What of a profile openros_ppp_follow does for the sessions that are up.
FOLLOWED = {"incoming-filter", "outgoing-filter", "insert-queue-before", "parent-queue", "queue-type", "remote-ipv6-prefix-pool",
            "remote-ipv6-prefix-reuse", "dhcpv6-pd-pool", "dhcpv6-lease-time", "dhcpv6-use-radius"}
SERVICES = ("ppp", "pppoe", "l2tp", "pptp", "sstp")
# What a RADIUS server is asked about, in the order of the reference. One for incoming requests is not asked.
ASKED = ("ppp", "hotspot", "wireless", "dot1x")
# What nothing here asks a server about, and why.
UNASKED = {"login": "administrators sign in with the accounts of this router", "dhcp": "dnsmasq asks no RADIUS server",
           "ipsec": "strongSwan checks its peers itself here"}
# hostapd asks for these. It has one address of its own for all servers, and sends a name as the device gives it.
BY_HOSTAPD = ("dot1x", "wireless")
# Profiles that always exist. Links that encrypt their traffic start with the second one.
BUILT_IN = ("default", "default-encryption")
# The services whose links nothing encrypts.
OPEN = ("ppp", "pppoe")
START, END = b"# BEGIN OpenROS subscriber records\n", b"# END OpenROS subscriber records\n"
DEFAULT = {
    **subscriber.DEFAULTS,
    PROFILE: {}, SECRET: {"service": "any", "profile": "default", "disabled": False},
    AAA: {"use-radius": False, "accounting": True, "interim-update": 0},
    RADIUS: {"service": "ppp", "protocol": "udp", "authentication-port": 1812,
             "accounting-port": 1813, "timeout": 3, "disabled": False},
    CLIENT: {"protocol": "udp", "disabled": False}, USER: {"disabled": False},
}


LOCK = "/run/openros-access.lock"


@contextmanager
def _locked():
    fd = os.open(LOCK, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _initial():
    tables = {path: [] for path in SCHEMAS}
    tables[PROFILE] = [{".id": "*1", "name": "default"}]
    tables[AAA] = [{".id": "*2", **DEFAULT[AAA]}]
    return {"schema": 1, "next": 3, "tables": tables, "outbound": {}}


def _ip(value, local=False):
    """local: a program on this router may be meant."""
    try:
        addr = ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        raise ValueError("Use one IPv4 host address") from None
    if local and addr == ipaddress.IPv4Address("127.0.0.1"):
        return str(addr)
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local or addr.is_reserved:
        raise ValueError("Use a unicast IPv4 address")
    return str(addr)


def _duration(value):
    match = re.fullmatch(r"([0-9]{1,7})([smhd]?)", str(value))
    if not match:
        raise ValueError("Expected seconds or an s/m/h/d duration")
    seconds = int(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[match[2]]
    if seconds > 604800:
        raise ValueError("Duration exceeds one week")
    return seconds


def _label(value, profile=False):
    # DEFAULT is the catch-all entry of the RADIUS users file, so no account may
    # take it. The built-in PPP profile is named default and is never written there.
    if (not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,62}", value)
            or not profile and value.upper() == "DEFAULT"):
        raise ValueError("Use a simple account or profile name")
    return value


def _title(value):
    """The name of a profile, limitation or group. The server never sees it, so it may be a text such as 1 Day."""
    if not isinstance(value, str) or not re.fullmatch(r'[^\s",\\](?:[^",\\]{0,126}[^\s",\\])?', value) or not value.isprintable():
        raise ValueError("Use a name of up to 128 characters without commas, quotes and backslashes")
    return value


# Fields that name a profile, limitation or group.
TITLES = {(subscriber.GROUP, "name"), (subscriber.PLAN, "name"), (subscriber.LIMIT, "name"), (USER, "group"),
          (subscriber.ASSIGN, "profile"), (subscriber.BIND, "profile"), (subscriber.BIND, "limitation")}


def _credential(value, minimum):
    # These files have their own quoting, wildcard and @file semantics. Only
    # accept literal tokens representable identically by all the consumers.
    if (not isinstance(value, str) or not minimum <= len(value) <= 128 or value.startswith("@")
            or not re.fullmatch(r"[A-Za-z0-9!+_,./=@:-]+", value)):
        raise ValueError(f"Use {minimum} to 128 literal characters (letters, digits or !+_,./=@:-). Do not start with @")
    return value


def _normalize(path, values):
    fields = {s.lstrip("*#?~") for s in SCHEMAS[path][1].split() if not s.startswith("!")}
    if values.keys() - fields:
        raise ValueError("Unsupported subscriber attribute")
    clean = {}
    for key, value in values.items():
        if (path, key) in TITLES:
            value = _title(value) if value or key != "group" else ""
        elif key == "user":
            value = _label(value)
        elif key == "rate-limit-priority":
            if not re.fullmatch("[0-8]", str(value)):
                raise ValueError("Use rate priority 1 through 8 or zero to remove it")
            value = int(value)
        elif key == "interim-update":
            value = _duration(value)
            if 0 < value < 60:
                raise ValueError("A PPP link reports to a RADIUS server once a minute at most")
        elif key in ("vendor-id", "type-id"):
            if not re.fullmatch(r"0|[1-9][0-9]{0,7}", str(value)):
                raise ValueError("Expected the number of a RADIUS vendor or type")
            value = int(value)
        elif key == "shared-users":
            if not re.fullmatch("[0-9]{1,3}", str(value)) or int(value) > 512:
                raise ValueError("Use 0..512 simultaneous subscriber sessions")
            value = int(value)
        elif key == "override-shared-users":
            value = str(value)
        elif key in ("attributes", "name-for-users", "outer-auths", "inner-auths", "caller-id", "from-time", "till-time",
                     "weekdays", "download-upload-limit", "transfer-limit", "rx-tx-min-rate-limit", "starts-when",
                     "reset-counters-start-time", "reset-counters-interval", *subscriber.RATES):
            if not isinstance(value, str) or len(value) > 255 or value and not value.isprintable():
                raise ValueError("Expected one short line of subscriber settings")
        elif key == "validity":
            value = subscriber.duration(value)
        elif key == "price":
            value = subscriber.price(value)
        elif key in ("name", "profile"):
            # A device can be a user by its Ethernet address.
            if path != USER or not re.fullmatch(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", str(value)):
                value = _label(value, profile=(path, key) in ((PROFILE, "name"), (SECRET, "profile")))
        elif path == SECRET and key == "caller-id":
            value = str(value).strip()
            if value and not CALLER.fullmatch(value):
                raise ValueError("Expected the Ethernet address of a PPPoE client or the IPv4 address of an L2TP client as the caller-id")
        elif key in ("on-up","on-down"):
            from openros_script_events import validate_lease_script
            value = validate_lease_script(value)
        elif key in ("password", "secret"):
            # Nobody signs in without a password, and no server is asked and no router answered without a secret.
            value = _credential(value, 12 if key == "password" else 16) if value or path == SECRET else ""
        elif key == "otp-secret":
            value = str(value).replace(" ", "").upper()
        elif path == RADIUS and key == "address" and ":" in value:
            value = radius.accounting.unicast(value)
        elif path in (PROFILE, SECRET) and key == "remote-address" and _pool_name(value):
            pass
        elif key in ("address", "remote-address", "local-address", "src-address"):
            value = _ip(value, path in (CLIENT, RADIUS) and key == "address") if value != "" else ""
        elif key == "realm":
            value = _label(value) if value else ""
        elif path == PROFILE and key == "address-list":
            from openros_dhcp import names
            value = names(value) if value else ""
        elif path == PROFILE and key == "rate-limit":
            from openros_dhcp import shape
            if value:
                shape(value)
        elif path == PROFILE and key in ("incoming-filter", "outgoing-filter"):
            from openros_firewall_rules import label
            value = label(value, "chain") if value else ""
        elif path == PROFILE and key == "queue-type":
            if value and (value.count("/") != 1 or not all(map(_words, value.split("/")))):
                raise ValueError("expected value of download-queue")
        elif path == PROFILE and key in ("insert-queue-before", "parent-queue"):
            if value and not _words(value):
                raise ValueError("Choose an existing simple queue")
        elif path == PROFILE and key in ("remote-ipv6-prefix-pool", "dhcpv6-pd-pool"):
            value = _label(value) if value else ""
        elif path == PROFILE and key == "dhcpv6-lease-time":
            from openros_dhcp import interval, number
            if value:
                number(interval(value), 60, 0x7fffffff)
        elif path == PROFILE and key in ("remote-ipv6-prefix-reuse", "dhcpv6-use-radius"):
            value = "" if value in ("", None) else str(value).lower() in ("true", "yes", "1")
            if value and key == "dhcpv6-use-radius":
                raise ValueError("The DHCPv6 server of this router has no way to ask a RADIUS server")
        elif path == SECRET and key == "remote-ipv6-prefix":
            if value:
                block = ipaddress.IPv6Network(value)
                if block.prefixlen == 128 or not (block.is_global or block.is_private) or block.is_link_local or block.is_multicast:
                    raise ValueError("Give the user a unicast IPv6 prefix such as 2001:db8:1:2::/64")
                value = str(block)
        elif key == "only-one":
            if value not in ("default", "no", "yes"):
                raise ValueError("Use default, no or yes for only-one")
        elif key == "use-ipv6":
            if value not in ("default", "no", "yes"):
                raise ValueError("Use default, no or yes for use-ipv6. A link never ends because the other end has no IPv6")
        elif key == "use-encryption":
            if value not in ("default", "no", "yes", "required"):
                raise ValueError("Use default, no, yes or required for use-encryption")
        elif path == SECRET and key == "routes":
            from openros_dhcp import networks_behind
            value = ",".join(" ".join(map(str, item)) for item in networks_behind(value))
        elif path == PROFILE and key == "interface-list":
            # A list that is gone leaves its number.
            if value and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}|\*[0-9A-F]{1,8}", value):
                raise ValueError("Choose an existing interface list")
        elif path == SECRET and key == "ipv6-routes":
            ipv6_behind(value)
            value = ",".join(" ".join(item.split()) for item in value.split(",") if item.strip())
        elif key in ("limit-bytes-in", "limit-bytes-out"):
            if not re.fullmatch("[0-9]{1,20}", str(value)) or int(value) >= 1 << 64:
                raise ValueError("Expected a number of bytes, or 0 for no limit")
            value = int(value)
        elif key in ("dns-server", "wins-server"):
            servers = str(value).split(",") if value else []
            if len(servers) > 2:
                raise ValueError(f"value of {key} should have no more than 2 elements")
            value = ",".join(_ip(x) for x in servers)
        elif key in ("disabled", "use-radius", "close-on-nas", "accounting-backup"):
            if str(value).lower() not in ("true", "yes", "false", "no", "1", "0"):
                raise ValueError("Expected a boolean")
            value = str(value).lower() in ("true", "yes", "1")
        elif key in ("session-timeout", "idle-timeout", "session-limit"):
            value = _duration(value)
        elif key == "coa-port":
            if not re.fullmatch("[0-9]{4,5}", str(value)) or not 1024 <= int(value) <= 65535:
                raise ValueError("Select a nonprivileged CoA port from 1024 to 65535")
            value = int(value)
        elif key == "timeout":
            # Whole seconds, or thousandths of a second as 1100ms.
            match = re.fullmatch(r"([0-9]{1,6})(ms)?", str(value))
            if not match or not 10 <= int(match[1]) * (1 if match[2] else 1000) <= 60000:
                raise ValueError("Use a RADIUS timeout of 10ms to 60s")
            value = str(value) if match[2] and int(match[1]) % 1000 else int(match[1]) // (1000 if match[2] else 1)
        elif key in ("authentication-port", "accounting-port"):
            if not re.fullmatch(r"[0-9]{1,5}", str(value)) or not 1 <= int(value) <= 65535:
                raise ValueError("Invalid RADIUS port")
            value = int(value)
        elif key == "service" and path == RADIUS and value != "incoming":
            names = value.split(",") if isinstance(value, str) else ()
            if not names or set(names) - set(ASKED) or len(set(names)) != len(names):
                raise ValueError("Unsupported service")
            value = ",".join(sorted(names, key=ASKED.index))
        elif key == "service" and path != RADIUS and value not in ("any", "ovpn", *SERVICES):
            raise ValueError("Unsupported service")
        elif key == "protocol" and value != "udp":
            raise ValueError("Only UDP RADIUS is supported")
        elif key == "comment" and (not isinstance(value, str) or len(value) > 255 or not value.isprintable()):
            raise ValueError("Invalid comment")
        clean[key] = value
    return clean


def _words(value):
    """A name as other menus take it, such as that of a queue."""
    return 0 < len(value) <= 64 and value.isprintable() and "/" not in value


def _pool_name(value):
    """True for a remote-address that names a pool."""
    return bool(value) and re.fullmatch(r"(?![0-9.]+$)[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", value) is not None


def _pools(config=None, shared=False):
    """The ranges of each pool, but not of one a DHCP server uses. Two services would hand out the same address.
    shared: of those as well, for who tells the DHCP server what it takes, as PPP does with taken()."""
    import openros_network as net
    config = net.load() if config is None else config
    used = set() if shared else {name for server in config["servers"].values() for name in net.pool_chain(config, server["address-pool"])}
    return {name: net.pool_ranges(value) for name, value in config["pools"].items() if name not in used}


def _reserved():
    """The addresses of this router and those that the DHCP servers keep for a client."""
    import openros_network as net
    config = net.load()
    return {address.split("/")[0] for _, address in config["addresses"]} | {
        row["address"] for row in config["leases"].values() if row.get("address")}


def taken(config=None):
    """The addresses from pools that the PPP accounts have. A DHCP server with such a pool leaves them out.
    config: the network settings that are about to be saved."""
    if not STATE.exists():
        return set()
    return {ipaddress.IPv4Address(address) for address in _leases(_load()["tables"], config).values()}


def _leases(tables, config=None):
    """{secret id: address} for the accounts that take their address from a pool. It follows from the number of the
    account, so that it stays the same for as long as the account and the pool do."""
    profiles = {row["name"]: row.get("remote-address", "") for row in tables[PROFILE]}
    waiting, used = [], {row.get("local-address") for path in (PROFILE, SECRET) for row in tables[path]}
    for secret in tables[SECRET]:
        remote = secret.get("remote-address") or profiles.get(secret["profile"], "")
        if _pool_name(remote):
            waiting.append((int(secret[".id"][1:], 16), secret[".id"], remote))
        else:
            used.add(remote)
    pools, leases = _pools(config, True) if waiting else {}, {}
    if waiting:
        used |= _reserved()
    for number, ident, name in sorted(waiting):
        ranges = pools.get(name, ())
        size = sum(int(last) - int(first) + 1 for first, last in ranges)
        for step in range(min(size, 4096)):
            place = (number + step) % size
            for first, last in ranges:
                if place <= int(last) - int(first):
                    break
                place -= int(last) - int(first) + 1
            address = str(first + place)
            if address not in used:
                used.add(address)
                leases[ident] = address
                break
    return leases


def ipv6_behind(value):
    """The IPv6 networks behind a user, from "2001:db8:1::/48 fe80::9 1", as (network, gateway, distance)."""
    found = []
    for item in filter(None, map(str.strip, value.split(","))):
        words, gateway, distance = item.split(), "", 1
        network = str(ipaddress.IPv6Network(words.pop(0)))
        if words and ":" in words[0]:
            gateway = ipaddress.IPv6Address(words.pop(0))
            if not gateway.is_link_local or gateway.scope_id:
                raise ValueError("The gateway of an IPv6 route of a user is the link-local address of that user")
        if words and re.fullmatch("[0-9]{1,3}", words[0]) and 1 <= int(words[0]) <= 255:
            distance = int(words.pop(0))
        if words or len(found) == 64:
            raise ValueError("Write an IPv6 route of a user as network, gateway and distance")
        found.append((network, str(gateway), distance))
    return found


def follow_list(old, new):
    """The PPP profiles that put their links into an interface list follow its new name."""
    if not STATE.exists():
        return
    with _locked():
        data = _load()
        rows = [row for row in data["tables"][PROFILE] if row.get("interface-list") == old]
        for row in rows:
            row["interface-list"] = new
        if rows:
            _commit({STATE: (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()})


def settled(profile, server=False):
    """What a server or a link takes from a profile when it starts. The rest applies to sessions that are up as well.
    The addresses of the users of a server come with their accounts."""
    live = {"rate-limit", "address-list", "interface-list", "only-one", "comment", *FOLLOWED, *(("remote-address",) if server else ())}
    return {key: value for key, value in (profile or {}).items() if key not in live and value != ""}


def ipv6(profile, profiles):
    """Whether the links of a profile carry IPv6. The word default asks the profile of that name."""
    for row in (profile, next((row for row in profiles if row["name"] == "default"), {})):
        word = (row or {}).get("use-ipv6") or ("yes" if row and row["name"] in BUILT_IN else "default")
        if word != "default":
            break
    kernel = Path("/proc/sys/net/ipv6/conf/default/disable_ipv6")
    return word != "no" and kernel.exists() and kernel.read_text().strip() == "0"


def private_records(service):
    """Refuse to start a server next to accounts that were not made here."""
    path = PPP / "chap-secrets"
    records = storage._read(path) if path.exists() else b""
    others = records.partition(END)[2] if records.startswith(START) else records
    if any(line.strip() and not line.lstrip().startswith(b"#") for line in others.splitlines()):
        raise ValueError(f"Unmanaged CHAP entries conflict with {service} subscriber authentication")


def _effective(secret, tables, leases=None):
    """An account with what its profile adds. Without an address nobody can log in to it."""
    profile = next((row for row in tables[PROFILE] if row["name"] == secret["profile"]), None)
    if not profile:
        raise ValueError("Unknown PPP profile or profile still in use")
    result = dict(profile)
    result.update({k: v for k, v in secret.items() if v != ""})
    if _pool_name(result.get("remote-address", "")):
        result["remote-address"] = (_leases(tables) if leases is None else leases).get(secret[".id"], "")
    if result.get("remote-address") and result["remote-address"] == result.get("local-address"):
        raise ValueError("PPP local and remote addresses must differ")
    return result


def validate_settings(data):
    # Older backups predate the policy tables. Only migrate complete legacy layouts.
    if (isinstance(data, dict) and isinstance(data.get("tables"), dict)
            and data["tables"].keys() == SCHEMAS.keys() - {subscriber.ATTRIBUTE}):
        data["tables"][subscriber.ATTRIBUTE] = []
    if (isinstance(data, dict) and isinstance(data.get("tables"), dict)
            and data["tables"].keys() == SCHEMAS.keys() - subscriber.SCHEMAS.keys()):
        data["tables"].update({path: [] for path in subscriber.SCHEMAS})
    if (not isinstance(data, dict) or data.keys() - {
            "server", "advanced", "radius-incoming", "payments", "ledger-key", "management-aaa", "subscriber-snapshot-key"
    } != {"schema", "tables", "next", "outbound"}
            or type(data["schema"]) is not int or data["schema"] != 1
            or type(data["next"]) is not int or not 3 <= data["next"] <= 0x7fffffff
            or not isinstance(data["tables"], dict) or data["tables"].keys() != SCHEMAS.keys()
            or not isinstance(data["outbound"], dict) or len(data["outbound"]) > 128
            or len(json.dumps(data).encode()) > 2 << 20):
        raise ValueError("Invalid subscriber configuration")
    for device, peer in data["outbound"].items():
        _device(device)
        if not isinstance(peer, dict) or peer.keys() != {"user", "password"}:
            raise ValueError("Invalid PPP client settings")
        credential(peer["user"], "user name")
        credential(peer["password"], "password")
    tables = data["tables"]
    ids = set()
    for path, rows in tables.items():
        if not isinstance(rows, list) or len(rows) > (16 if path == RADIUS else 512):
            raise ValueError("Subscriber table exceeds limits")
        names = set()
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError("Invalid subscriber row")
            ident = row.get(".id", "")
            if (not isinstance(ident, str) or not re.fullmatch(r"\*[1-9A-F][0-9A-F]{0,7}", ident)
                    or ident in ids or int(ident[1:], 16) >= data["next"]):
                raise ValueError("Invalid subscriber ID")
            ids.add(ident)
            attrs = {k: v for k, v in row.items() if k != ".id"}
            if path == subscriber.ASSIGN:
                attrs.pop("_since", None)
                attrs.pop("_queue", None)
                attrs.pop("_closed", None)
            required = {s.lstrip("*#?~") for s in SCHEMAS[path][1].split() if s.startswith("*")}
            clean = _normalize(path, attrs)
            if (not DEFAULT[path].keys() <= attrs.keys() or any(not attrs.get(k) for k in required)
                    or clean != attrs or any(type(clean[k]) is not type(v) for k, v in attrs.items())):
                raise ValueError("Invalid or incomplete subscriber record")
            for k in (("name", "address") if path == CLIENT else ("name",) if path != RADIUS else ("address",)):
                if k in row:
                    key = (k, row[k], row["service"] if path == RADIUS else "")
                    if key in names:
                        raise ValueError("Duplicate subscriber name or server address")
                    names.add(key)
    if (len(tables[AAA]) != 1 or tables[AAA][0][".id"] != "*2" or not tables[PROFILE]
            or tables[PROFILE][0][".id"] != "*1" or tables[PROFILE][0]["name"] != "default"):
        raise ValueError("The default profile and PPP AAA settings are required")
    used = set()
    for secret in tables[SECRET]:
        _calls(secret)
        if secret.get("ipv6-routes") and secret["service"] in ("ovpn", "pptp", "sstp"):
            raise ValueError("The links of a PPTP, SSTP or OpenVPN server carry IPv4 only")
        if secret.get("routes") and secret["service"] == "ovpn":
            raise ValueError("An OpenVPN server has no routes for the networks behind a user. Use another service")
        # What a pool gives to an account is chosen when the accounts are used. An enabled one without any address stays.
        effective = _effective(secret, tables, {})
        remote = effective.get("remote-address")
        if remote and not secret["disabled"]:
            if remote in used:
                raise ValueError("Each enabled PPP account requires a unique remote-address")
            used.add(remote)
    if any(":" in row["address"] and row["service"] != "incoming" for row in tables[RADIUS]):
        raise ValueError("IPv6 RADIUS peers require service=incoming")
    for service in BY_HOSTAPD:
        wanted = _asked(tables, service)
        if any(row.get("realm") for row in wanted):
            raise ValueError(f"A server for service={service} takes no realm. The name of a user is sent as the device gives it")
        if len({row.get("src-address", "") for row in wanted}) > 1:
            raise ValueError(f"All servers for service={service} need the same src-address, because they are asked from one. "
                             "To change it, disable the others first")
    subscriber.validate(tables)
    radius.validate(data)


def _asked(tables, service="ppp"):
    """The RADIUS servers that check the logins of a service, in their order. One that only stands in for the accounting
    comes last."""
    rows = [row for row in tables[RADIUS] if not row["disabled"] and service in row["service"].split(",") and row.get("secret")]
    return sorted(rows, key=lambda row: row.get("accounting-backup", False))


def wanted(names):
    """The services of a server as they are saved. One without any may only close sessions."""
    for name in names:
        if name in UNASKED:
            raise ValueError(f"service={name} is not supported by OpenROS: {UNASKED[name]}")
    return ",".join(names) or "incoming"


def servers(service):
    """The same for another module. The file is replaced as a whole, so this needs no lock and may be asked under any other."""
    return _asked(_load()["tables"], service) if STATE.exists() else []


def _followed():
    """What hostapd uses of the servers."""
    return {service: [[row.get(key) for key in ("address", "src-address", "secret", "authentication-port", "accounting-port")]
                      for row in servers(service)] for service in BY_HOSTAPD}


def _seconds(row):
    """The PPP client waits full seconds."""
    value = str(row["timeout"])
    return -(-int(value[:-2]) // 1000) if value.endswith("ms") else int(value)


def _complete(data):
    """Settings of earlier versions have only the first built-in profile. An own profile of the same name stays."""
    try:
        rows = data["tables"][PROFILE]
        if all(row["name"] != BUILT_IN[1] for row in rows) and len(rows) < 512:
            rows.insert(1, {".id": f"*{data['next']:X}", "name": BUILT_IN[1]})
            data["next"] += 1
        if subscriber.GROUP in data["tables"]:
            data["tables"].setdefault(subscriber.ATTRIBUTE, [])
            subscriber.upgrade(data)
        for row in data["tables"][AAA]:
            row.update({key: value for key, value in DEFAULT[AAA].items() if key not in row})
    except (KeyError, TypeError, ValueError):
        pass  # The check that follows says what is wrong.


def _load():
    data = json.loads(storage._read(STATE)) if STATE.exists() else _initial()
    _complete(data)
    validate_settings(data)
    return data


def _radius_provider():
    return any(Path("/usr/lib/pppd").glob("*/radius.so")) or any(Path("/usr/lib").glob("*-linux-gnu/pppd/*/radius.so"))


# What the PPP client has to know of RFC 2865, 2866, 2869 and 2548: the types of the attributes it sends and takes.
DICTIONARY = {
    "": {"string": "User-Name=1 Password=2 CHAP-Password=3 Filter-Id=11 Reply-Message=18 Framed-Route=22 State=24 Class=25 "
                   "Vendor-Specific=26 Called-Station-Id=30 Calling-Station-Id=31 NAS-Identifier=32 Acct-Session-Id=44 "
                   "Acct-Multi-Session-Id=50 CHAP-Challenge=60 Connect-Info=77 Framed-Pool=88",
         "ipaddr": "NAS-IP-Address=4 Framed-IP-Address=8 Framed-IP-Netmask=9 Login-IP-Host=14",
         "integer": "NAS-Port-Id=5 Service-Type=6 Framed-Protocol=7 Framed-Routing=10 Framed-MTU=12 Framed-Compression=13 "
                    "Session-Timeout=27 Idle-Timeout=28 Termination-Action=29 Acct-Status-Type=40 Acct-Delay-Time=41 "
                    "Acct-Input-Octets=42 Acct-Output-Octets=43 Acct-Authentic=45 Acct-Session-Time=46 Acct-Input-Packets=47 "
                    "Acct-Output-Packets=48 Acct-Terminate-Cause=49 Acct-Link-Count=51 Acct-Input-Gigawords=52 "
                    "Acct-Output-Gigawords=53 NAS-Port-Type=61 Port-Limit=62 Acct-Interim-Interval=85"},
    "Microsoft": {"string": "MS-CHAP-Response=1 MS-CHAP-Error=2 MS-CHAP-Domain=10 MS-CHAP-Challenge=11 MS-CHAP-MPPE-Keys=12 "
                            "MS-MPPE-Send-Key=16 MS-MPPE-Recv-Key=17 MS-CHAP2-Response=25 MS-CHAP2-Success=26",
                  "integer": "MS-MPPE-Encryption-Policy=7 MS-MPPE-Encryption-Types=8",
                  "ipaddr": "MS-Primary-DNS-Server=28 MS-Secondary-DNS-Server=29"},
}


def _client_dictionary():
    lines = ["VENDOR Microsoft 311"]
    for vendor, types in DICTIONARY.items():
        for kind, names in types.items():
            lines += [" ".join(filter(None, ("ATTRIBUTE", *item.split("="), kind, vendor))) for item in names.split()]
    return "\n".join(lines) + "\n"


def _public(path, row):
    secrets = SECRET_FIELDS.get(path, set())
    public = {key: value for key, value in row.items() if key not in secrets}
    public.update({key + "-set": bool(row.get(key)) for key in secrets})
    if path == PROFILE:
        public["use-encryption"] = row.get("use-encryption") or ("yes" if row["name"] == BUILT_IN[1] else "default")
    if path == AAA:
        public["provider"] = "pppd radius.so"
        public["available"] = _radius_provider()
    if path == subscriber.GROUP:
        public["default"] = row["name"] in subscriber.BUILT_IN
    if path == USER:
        public["group"] = row.get("group") or "default"
    return public


def _require(path):
    if path not in SCHEMAS:
        raise ValueError("Unknown access provider")
    if path.startswith("user-manager/"):
        packages.require("user-manager")


def read(path):
    _require(path)
    with _locked():
        data = _load()
        tables = data["tables"]
        if path == subscriber.ASSIGN:
            return radius.accounting.assignments(data)
        if path == subscriber.BIND:
            now = int(time.time())
            return [subscriber.window_view(r, now) for r in tables[path]]
        rows = [_public(path, row) for row in tables[path]]
        if path in (CLIENT, USER):
            radius.accounting.enrich(data, rows, path == CLIENT)
        return rows


def _records(path, lines):
    # Retain pre-existing comments and records, including unrelated outbound
    # PPP credentials. Never follow a symlink, malformed or unclosed marker.
    old = storage._read(path) if path.exists() else b""
    if START in old or END in old:
        if not old.startswith(START) or old.count(START) != 1 or old.count(END) != 1:
            raise ValueError("Managed authentication file has invalid boundaries")
        old = old.partition(END)[2]
    return START + "".join(s + "\n" for s in lines).encode() + END + old if lines else old


def told(secret):
    """The one service an account for any of them is good for when it has a caller-id: the one that tells such a caller."""
    if secret["service"] == "any" and secret.get("caller-id"):
        return "pppoe" if ":" in secret["caller-id"] else "l2tp"
    return secret["service"]


def _calls(secret):
    """What a caller-id asks for: nobody else gets a link with this name and password."""
    caller, service = secret.get("caller-id", ""), told(secret)
    if not caller:
        return []
    if service not in ("pppoe", "l2tp"):
        raise ValueError("A caller-id needs service=any, pppoe or l2tp. The other services do not tell who calls")
    if (":" in caller) != (service == "pppoe"):
        raise ValueError("Expected an Ethernet address such as 02:00:00:00:00:01 as the caller-id for PPPoE" if service == "pppoe" else
                         "Expected an IPv4 address as the caller-id for L2TP")
    return ["set", "OPENROS_CALLER=" + caller.upper(), "ip-pre-up-script", "/usr/local/bin/openros-ppp-caller"]


def _secret_lines(tables, tunnel_config=None):
    from openros_ppp_tunnels import pppd_bindings
    bindings = pppd_bindings(tunnel_config)
    result, leases = [], _leases(tables)
    for secret in tables[SECRET]:
        # SSTP is authenticated by the private per-service concentrator
        # database. Never duplicate that password into general pppd files.
        if secret["disabled"] or secret["service"] in ("sstp", "pptp", "ovpn"):
            continue
        row = _effective(secret, tables, leases)
        remote = row.get("remote-address")
        if not remote:
            continue
        options = _calls(secret)
        if row.get("local-address"):
            options.append(row["local-address"] + ":" + remote)
        for field, option in (("session-timeout", "maxconnect"), ("idle-timeout", "idle")):
            if row.get(field):
                options.extend((option, str(row[field])))
        for field, option in (("dns-server", "ms-dns"), ("wins-server", "ms-wins")):
            for ip in filter(None, row.get(field, "").split(",")):
                options.extend((option, ip))
        services = ("ppp", "pppoe", "l2tp") if told(row) == "any" else (told(row),)
        for service in services:
            if row.get("use-encryption") == "required" and service in OPEN:
                continue
            binding = bindings.get((service, row["name"]), {})
            if binding.get("disabled"):
                continue
            settings = options.copy()
            for field, option in (("session-timeout", "maxconnect"), ("idle-timeout", "idle")):
                seconds = binding.get(field)
                if seconds:
                    if option in settings:
                        i = settings.index(option) + 1
                        settings[i] = str(min(seconds, int(settings[i])))
                    else:
                        settings.extend((option, str(seconds)))
            suffix = " -- " + " ".join(settings) if settings else ""
            result.append(f'"{row["name"]}" "openros-{service}" "{row["password"]}" {remote}{suffix}')
    return result


def _front():
    """The secret between pppd and openros_ppp_radius. It stays while the router runs, because a login may be on its way."""
    path = PPP / "openros-radius.servers"
    known = re.search(r"^127\.0\.0\.1\t([0-9a-f]{32})$", storage._read(path).decode("utf-8", "replace"), re.M) if path.exists() else None
    return known[1] if known else secrets.token_hex(16)


def _client_files(tables):
    """pppd asks openros_ppp_radius on this router, which knows the accounts here and asks the RADIUS servers about others."""
    config = PPP / "openros-radius.conf"
    servers = PPP / "openros-radius.servers"
    dictionary, ports = PPP / "openros-radius.dictionary", PPP / "openros-radius.ports"
    if not tables[AAA][0]["use-radius"]:
        return {config: b"", servers: b""}
    if not _radius_provider():
        raise ValueError("This image has no RADIUS plug-in for PPP")
    from openros_ppp_radius import ACCOUNTING, AUTHENTICATION, HERE, patience
    lines = ["auth_order radius", "login_tries 1", "login_timeout 60", f"authserver {HERE}:{AUTHENTICATION}",
             f"acctserver {HERE}:{ACCOUNTING}", f"servers {servers}", f"dictionary {dictionary}", "seqfile /run/openros-radius.seq",
             f"mapfile {ports}", f"radius_timeout {patience(tables)}", "radius_retries 2", f"bindaddr {HERE}"]
    return {config: ("\n".join(lines) + "\n").encode(), servers: f"{HERE}\t{_front()}\n".encode(),
            dictionary: _client_dictionary().encode(), ports: b"# Lines have no port numbers of their own.\n"}


def _ppp_files(tables, tunnel_config=None):
    records = _secret_lines(tables, tunnel_config)
    files = {PPP / name: _records(PPP / name, records) for name in ("chap-secrets", "pap-secrets")}
    files.update(_client_files(tables))
    for service in SERVICES:
        if service == "sstp":
            continue
        path = PPP / "peers" / ("openros-" + service)
        options = ["auth", "refuse-eap", "name openros-" + service]
        if tables[AAA][0]["use-radius"]:
            options.extend(("plugin radius.so", f"radius-config-file {PPP / 'openros-radius.conf'}"))
        if service in ("pppoe", "l2tp"):
            # The interface of a user with an entry gets the name of the entry before the link goes up.
            options.extend((f"set OPENROS_SERVICE={service}", "net-pre-up-script /usr/local/bin/openros-ppp-name"))
        files[path] = ("\n".join(options) + "\n").encode()
    return files


def _server_files(tables, interim=0, *, require_profiles=False):
    clients = FREERADIUS / "clients.conf"
    users = FREERADIUS / "mods-config/files/authorize"
    if not clients.is_file() or not users.is_file():
        raise ValueError("FreeRADIUS configuration files are unavailable")
    entries = []
    for row in tables[CLIENT]:
        if row["disabled"] or not row.get("secret"):
            continue
        entries.extend((f"client openros_{row['.id'][1:]} {{", f"    ipaddr = {row['address']}",
                        f"    shortname = \"{row['name']}\"", "    proto = udp",
                        f"    secret = \"{row['secret']}\"", "    require_message_authenticator = yes", "}", ""))
    return {clients: _records(clients, entries), users: _records(users, _subscriber_records(tables, interim, require_profiles))}


def _subscriber_records(tables, interim, require_profiles, *, mode="plain", class_key=None, counted=False):
    """The users for one way to sign in. The records for EAP only say who may use which method, and mode accept has the
    answers that follow when such a login is through."""
    accounts = []
    from openros_subscriber_limits import Policies
    constraints = Policies(tables, counted)
    for row in tables[USER]:
        if row["disabled"] or require_profiles and row["name"] not in constraints.assignments:
            continue
        compiled = subscriber.compile_user(row, tables, mode="eap" if mode == "accept" else mode)
        if not compiled:
            continue
        checks, replies = compiled
        if class_key:
            replies.append("Class := 0x" + subscriber.accounting_class(row, tables, class_key).hex())
        if interim:
            replies.append(f"Acct-Interim-Interval := {interim}")
        if constraints.guarded(row):
            checks += ", Tmp-Integer-0 := " + str(int(row[".id"][1:], 16))
        if mode == "accept":
            checks = f'"{row["name"]}"'
        elif mode == "eap":
            replies = []
        accounts.append(checks)
        if replies:
            accounts.append("\t" + ",\n\t".join(replies))
        accounts.append("")
    return accounts


def _server_group():
    for name in ("freerad", "freeradius"):
        try:
            return grp.getgrnam(name).gr_gid
        except KeyError:
            continue
    raise ValueError("FreeRADIUS service group unavailable")


def _commit(files):
    """Publish only validated files. Undo partial writes on an ordinary I/O error."""
    previous = {}
    for path in files:
        if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
            raise ValueError("Unexpected authentication file link")
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.exists():
            info = path.stat()
            previous[path] = (storage._read(path), info.st_uid, info.st_gid, info.st_mode & 0o777)
        else:
            previous[path] = None
    group = _server_group() if any(FREERADIUS in path.parents for path in files) else None
    changed = []
    try:
        for path, contents in files.items():
            changed.append(path)
            if contents is None:
                path.unlink(missing_ok=True)
                storage._flush(path.parent)
                continue
            storage._write(path, contents)
            if FREERADIUS in path.parents:
                os.chown(path, 0, group)
                os.chmod(path, 0o640)
    except OSError:
        failed = False
        for path in reversed(changed):
            try:
                old = previous[path]
                if old is None:
                    path.unlink(missing_ok=True)
                else:
                    contents, uid, gid, mode = old
                    storage._write(path, contents)
                    os.chown(path, uid, gid)
                    os.chmod(path, mode)
            except OSError:
                failed = True
        if failed:
            raise ValueError("Authentication file rollback incomplete. Inspect storage before reloading services") from None
        raise ValueError("Could not save authentication settings") from None


def _save(data, files):
    from openros_pppoe import guard_access, refresh as refresh_server
    from openros_ppp_tunnels import guard_access as guard_tunnel_access
    refresh = guard_tunnel_access(_load()["tables"], data["tables"])
    guard_access(data)
    radius.accounting.start(data)
    # The only persistent source of truth is access.json. Never import a
    # distribution's PPP or FreeRADIUS files from the backup volume.
    files[STATE] = (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()
    _commit(files)
    refresh()
    refresh_server(data)
    from openros_ovpn import refresh as refresh_ovpn
    refresh_ovpn(data["tables"])


def change(path, verb, attrs):
    """A change of the RADIUS servers also reaches the ports and access points that ask them, and one of the PPP accounts
    the DHCP servers with the same pools."""
    if path in (PROFILE, SECRET):
        before = taken()
        result = _change(path, verb, attrs)
        if taken() != before:
            from openros_network import follow_accounts
            follow_accounts()
        return result
    if path != RADIUS:
        return _change(path, verb, attrs)
    before = _followed()
    result = _change(path, verb, attrs)
    after = _followed()
    services = [service for service in BY_HOSTAPD if before[service] != after[service]]
    if services:
        # Without the lock of the accounts, because the WiFi settings have theirs. The change is saved in any case.
        from openros_wifi import renew
        renew(services)
    return result


def _change(path, verb, attrs):
    _require(path)
    if verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported subscriber operation")
    values = dict(attrs)
    ref = values.pop(".id", None)
    if verb in ("enable", "disable", "remove", "activate", "reset-counters") and values:
        raise ValueError("Expected only a subscriber ID")
    with _locked():
        data = _load()
        rows = data["tables"][path]
        previous_profiles = [dict(r) for r in rows] if path == PROFILE else None
        if verb == "add":
            if ref is not None:
                raise ValueError("Subscriber IDs are assigned automatically")
            row = {".id": f"*{data['next']:X}", **DEFAULT[path], **_normalize(path, values)}
            if path == subscriber.ASSIGN:
                if not row.get("user") or not row.get("profile"):
                    raise ValueError("Choose a subscriber and profile")
                subscriber.enqueue(data["tables"], row, int(time.time()))
            data["next"] += 1
            rows.append(row)
        else:
            if path == AAA and ref is None:
                ref = "*2"
            row = next((r for r in rows if r[".id"] == ref), None)
            if not row:
                raise ValueError("No such subscriber record")
            if verb == "reset-counters" and path == CLIENT:
                radius.accounting.reset_router(data, row)
                return {".id": ref, "accounting-requests": 0}
            if path in (USER, CLIENT) and (verb == "remove" or
                    any(k in values and values[k] != row.get(k, "") for k in ("name", "address"))):
                radius.accounting.guard_identity(data, row, path == CLIENT)
            if path == subscriber.ASSIGN and (verb == "activate" or not row.get("_queue")):
                user = next(r for r in data["tables"][USER] if r["name"] == row["user"])
                radius.accounting.guard_identity(data, user, False)
            if path == PROFILE and row["name"] in BUILT_IN and (verb == "remove" or values.get("name", row["name"]) != row["name"]):
                raise ValueError("A built-in profile cannot be removed or renamed")
            if path == subscriber.GROUP and row["name"] in subscriber.BUILT_IN and (
                    verb == "remove" or values.get("name", row["name"]) != row["name"]):
                raise ValueError("A built-in group cannot be removed or renamed")
            if path == USER and verb == "remove":
                # What the user subscribed to goes with it.
                data["tables"][subscriber.ASSIGN] = [item for item in data["tables"][subscriber.ASSIGN] if item["user"] != row["name"]]
            if verb == "set" and values.get("name", row.get("name")) != row.get("name"):
                # What names an item follows its new name.
                for table, key in subscriber.NAMED.get(path, ()):
                    for other in data["tables"][table]:
                        if other.get(key) == row["name"]:
                            other[key] = values["name"]
            if verb == "move":
                other = next((r for r in rows if r[".id"] == values.get("destination")), None)
                if values.keys() != {"destination"} or other is None and values["destination"] != "end":
                    raise ValueError("Select a server and a destination or end")
                if other is not row:
                    rows.remove(row)
                    rows.insert(rows.index(other) if other else len(rows), row)
            elif verb == "remove":
                rows.remove(row)
                if path == subscriber.ASSIGN:
                    subscriber.removed(data["tables"], row, int(time.time()))
            elif verb == "activate" and path == subscriber.ASSIGN:
                subscriber.activate(data["tables"], row, int(time.time()), manual=True)
            elif verb in ("enable", "disable"):
                row["disabled"] = verb == "disable"
            else:
                if not values:
                    raise ValueError("Missing subscriber settings")
                previous_policy = row.get("profile"), row.get("user")
                row.update(_normalize(path, values))
                if path == subscriber.ASSIGN and previous_policy != (row.get("profile"), row.get("user")):
                    if row["user"] != previous_policy[1] or row.get("_queue") == "used":
                        raise ValueError("A subscription cannot change owner or rewrite a used profile")
                    if not row.get("_queue"):
                        row["_since"] = subscriber.start_time(data["tables"], row.get("profile"), int(time.time()))
        if path == PROFILE and verb in ("add", "set") and values.get("interface-list"):
            from openros_sections import _load as sections
            if values["interface-list"] not in {item["name"] for item in sections()["tables"].get("interface/list", ())}:
                raise ValueError("Choose an existing interface list")
        if _pool_name(str(values.get("remote-address", ""))) and values["remote-address"] not in _pools(shared=True):
            raise ValueError("Choose an existing pool, or one address")
        validate_settings(data)
        if path == PROFILE:
            from openros_ovpn import guard_profiles
            from openros_ppp_options import guard_profiles as guard_line_profiles
            guard_profiles(previous_profiles, rows)
            guard_line_profiles(previous_profiles, rows)
        if path.startswith("user-manager/"):
            radius.commit(data, _load(), _server_files(data["tables"]))
        else:
            _save(data, _ppp_files(data["tables"]))
        if verb == "remove":
            return {"removed": True, ".id": ref}
        if path == subscriber.ASSIGN:
            return subscriber.public(row, data["tables"])
        return _public(path, row)


def renew(before, after):
    """Give the PPP servers the addresses that follow from the pools as they are now. An account follows a new name."""
    if not STATE.exists():
        return
    from openros_ovpn import refresh as renew_ovpn
    from openros_ppp_tunnels import renew as renew_tunnels
    from openros_network import renamed_pools
    renamed = renamed_pools(before, after)
    with _locked():
        data = _load()
        tables = data["tables"]
        rows = [row for path in (PROFILE, SECRET) for row in tables[path] if _pool_name(row.get("remote-address", ""))]
        if not rows:
            return
        for row in rows:
            row["remote-address"] = renamed.get(row["remote-address"], row["remote-address"])
        _commit({**_ppp_files(tables), STATE: (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()})
        renew_tunnels(tables)
        renew_ovpn(tables)


def _device(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}", value):
        raise ValueError("Invalid PPP client link")
    return value


def _outbound_file(device):
    return PPP / "peers" / ("openros-client-" + _device(device))


def _outbound_options(device, peer):
    # Credentials belong in a private peer options file. The global
    # pap-secrets and chap-secrets remain scoped to incoming subscribers.
    return (f'plugin rp-pppoe.so\nnic-{device}\nuser {quoted(peer["user"])}\n'
            f'password {quoted(peer["password"])}\nhide-password\nnoauth\n').encode()


def configure_client(device, user, password):
    from openros_pppoe import guard_interface
    guard_interface(device)
    with _locked():
        data = _load()
        peer = {"user": credential(user, "user name"), "password": credential(password, "password")}
        data["outbound"][_device(device)] = peer
        validate_settings(data)
        path = _outbound_file(device)
        _save(data, {path: _outbound_options(device, peer)})
        return {"interface": device, "peer": path.name, "activation": "manual"}


def remove_client(device):
    with _locked():
        data = _load()
        if data["outbound"].pop(_device(device), None) is None:
            raise ValueError("No such PPP client link")
        _save(data, {_outbound_file(device): None})
        return {"interface": device, "removed": True}


def clients():
    with _locked():
        return [{"interface": dev, "user": peer["user"], "peer": _outbound_file(dev).name,
                 "activation": "manual"} for dev, peer in _load()["outbound"].items()]


def configure_server():
    with _locked():
        _commit(_ppp_files(_load()["tables"]))
        return {"peer": "openros-pppoe", "authentication": "configured", "activation": "manual"}


def boot():
    if not STATE.exists():
        return
    with _locked():
        data = _load()
        tables = data["tables"]
        files = {_outbound_file(dev): _outbound_options(dev, peer)
                 for dev, peer in data["outbound"].items()}
        if tables[SECRET] or tables[RADIUS] or tables[AAA][0]["use-radius"]:
            files.update(_ppp_files(tables))
        if (tables[CLIENT] or tables[USER]) and packages.enabled("user-manager"):
            files.update(_server_files(tables))
        _commit(files)
        radius.accounting.start(data)
        if packages.enabled("user-manager") and data.get("server", {}).get("enabled"):
            radius.apply(data)


def pppd_owner(device):
    from openros_ppp_names import born
    device = born(device)
    if not re.fullmatch(r"ppp[0-9]{1,8}", device):
        return None
    return pppd_process(storage._read(Path("/run") / (device + ".pid"), 128).splitlines()[0].decode().strip())


def pppd_process(pid):
    """(service, pid, birth) of a pppd that answers the users of a server of this router, or None."""
    if not re.fullmatch(r"[1-9][0-9]{0,8}", pid):
        return None
    proc = Path("/proc") / pid
    if (proc.stat().st_uid != 0 or not (proc / "exe").samefile("/usr/sbin/pppd")):
        return None
    # Inspect only the selected peer. Process arguments are never returned.
    tokens = storage._read(proc / "cmdline", 16384).decode().split("\0")
    peers = {value for option, value in zip(tokens, tokens[1:]) if option in ("call", "name")}
    files = {value for option, value in zip(tokens, tokens[1:]) if option == "file"}
    matches = {service for service in ("ppp", "pppoe", "l2tp") if "openros-" + service in peers}
    if any(re.fullmatch(r"/run/openros-pppoe/[0-9a-f]{1,8}/options", file) for file in files):
        matches.add("pppoe")
    if "/run/openros-l2tpv2/server/ppp.options" in files:
        matches.add("l2tp")
    if len(matches) != 1:
        return None
    birth = int((proc / "stat").read_text().rsplit(")", 1)[1].split()[19])
    return matches.pop(), int(pid), birth


def caller(owner):
    """Who called the pppd of pppd_owner(): an Ethernet address for PPPoE, an IP address for L2TP, or ""."""
    tokens = storage._read(Path("/proc") / str(owner[1]) / "cmdline", 16384).decode().split("\0")
    wanted = {"pppoe": ("remotenumber", "rp_pppoe_sess"), "l2tp": ("pppol2tp_tunnel_id",)}.get(owner[0], ())
    value = next((value for option, value in zip(tokens, tokens[1:]) if option in wanted), "")
    if owner[0] == "pppoe":
        # The session number stands before the address.
        value = re.sub(r"^[0-9]+:(?=[0-9A-Fa-f]{2}:)", "", value) if value.count(":") == 6 else value
    if owner[0] == "l2tp" and value.isdecimal():
        # Only the kernel knows the other end of the tunnel. It lists all of them, whichever one is asked for.
        import openros_network as net
        found = re.search(rf"^Tunnel {value},.*\n\s+From \S+ to (\S+)", net.command("ip", "l2tp", "show", "tunnel"), re.M)
        value = found[1] if found else ""
    return value.upper() if CALLER.fullmatch(value) else ""


def _uptime(owner):
    start = owner[2] / os.sysconf("SC_CLK_TCK")
    return max(0, int(float(Path("/proc/uptime").read_text().split()[0]) - start))


def enrich_active(rows):
    """Who is at the other end of the links of the PPP servers. A login that openros_ppp_radius has seen is on record, and
    without a RADIUS server the address of the other end tells the account."""
    if not rows or not STATE.exists():
        return rows
    from openros_network import command
    with _locked():
        tables = _load()["tables"]
    from openros_ppp_names import born
    from openros_ppp_radius import login, session_id
    leases = _leases(tables)
    accounts = [row for s in tables[SECRET] if not s["disabled"] and (row := _effective(s, tables, leases)).get("remote-address")]
    try:
        links = json.loads(command("ip", "-j", "-4", "address", "show"))
        peers = {link["ifname"]: {peer.split("/")[0] for addr in link.get("addr_info", [])
                                  if (peer := addr.get("peer") or addr.get("address"))
                                  and peer.split("/")[0] != addr.get("local")} for link in links}
        here = {link["ifname"]: next((addr["local"] for addr in link.get("addr_info", ()) if addr.get("local")), "") for link in links}
    except (OSError, ValueError, subprocess.SubprocessError):
        return rows
    result = []
    tunnels = {}
    if any(re.fullmatch(r"or(?:pptp|sstp)\d+", born(row["interface"])) for row in rows):
        from openros_ppp_tunnels import active_sessions
        tunnels = active_sessions()
    for row in rows:
        device = row["interface"]
        addresses = peers.get(device, set())
        link = tunnels.get(device)
        if link and link["address"] in addresses:
            account = next((a for a in accounts if a["service"] in ("any", link["service"])
                            and a["name"] == link["user"] and a["remote-address"] == link["address"]), None)
            if account:
                result.append({**row, **link, "profile": account["profile"]})
                continue
        if len(addresses) == 1:
            try:
                owner = pppd_owner(device)
                known = owner and login(owner)
                account = owner and next((s for s in accounts if s["service"] in ("any", owner[0])
                                          and s["remote-address"] in addresses), None)
                if known and known["address"] in addresses:
                    row = {**row, "name": known["user"], "profile": known["profile"], "radius": known["radius"], "caller-id": known["caller"]}
                elif account:
                    row = {**row, "name": account["name"], "profile": account["profile"], "radius": False, "caller-id": caller(owner)}
                if "profile" in row:
                    row.update({"service": owner[0], "address": next(iter(addresses)), "uptime": f"{_uptime(owner)}s",
                                "local-address": here.get(device, ""), "session-id": session_id(owner)})
            except (OSError, ValueError, IndexError):
                pass
        result.append(row)
    return result


if __name__ == "__main__":
    if sys.argv[1:] != ["replay"]:
        raise SystemExit("Expected replay")
    try:
        from openros_ppp_options import limit_segments
        limit_segments()
        boot()
    except (ValueError, OSError):
        raise SystemExit("Unable to prepare subscriber files. Check storage and local AAA providers.") from None
