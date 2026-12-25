# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Shared pppd link negotiation settings. No free-form pppd options."""
import re

import openros_network as net

SEGMENTS = "openros_ppp_mss"
# What stands for itself in a pppd file, inside quotes.
LITERAL = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.@-")


def device(name, spare):
    """What Linux calls the interface of a client: the name of its entry, so that a rule or a route can say it. An entry
    with a name that Linux does not take has the other one."""
    from openros_rename import RESERVED
    return name if re.fullmatch(r"(?!(?:ppp|orpptp|orsstp)\d+$)[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", name) and name.lower() not in RESERVED else spare


def credential(value, what):
    """The user name or the password of a client. The other end chose it, so it is any text. Write it with quoted() only."""
    # pppd has room for 255 bytes of it.
    if not isinstance(value, str) or not 1 <= len(value) <= 128 or not value.isprintable() or len(value.encode()) > 255:
        raise ValueError(f"Use 1 to 128 printable characters for the {what}")
    return value


def quoted(value):
    """A word of a pppd file. Every character that could mean something there is written as its number."""
    return '"' + "".join(chr(byte) if byte in LITERAL else f"\\{byte:03o}" for byte in value.encode()) + '"'


def limit_segments():
    """PPP links carry smaller packets than Ethernet, and many networks drop the messages that would say so.
    One rule for each direction limits the TCP segments on every PPP link to what the route has room for."""
    rule = "type ppp tcp flags & (syn|rst) == syn tcp option maxseg size set rt mtu"
    net.command("nft", "-f", "-", stdin=f"table inet {SEGMENTS} {{}}\ndelete table inet {SEGMENTS}\n"
                f"table inet {SEGMENTS} {{\n chain forward {{\n  type filter hook forward priority mangle; policy accept;\n"
                f"  meta oif{rule}\n  meta iif{rule}\n }}\n}}\n")


def profile_lines(row, *, server=False, local=None, tables=None):
    """Resolve saved profile references before starting the selected pppd instance."""
    import openros_access as access
    name = row.get("default-profile") or row.get("profile")
    profile = {}
    if name:
        if tables is None:
            tables = access._load()["tables"]
        profile = next((r for r in tables[access.PROFILE] if r["name"] == name), None)
        if profile is None:
            raise ValueError("Choose an existing PPP profile")
    lines = [] if access.ipv6(profile or None, tables[access.PROFILE] if tables else ()) else ["noipv6"]
    for field, option in (("session-timeout", "maxconnect"), ("idle-timeout", "idle")):
        if profile.get(field):
            lines.append(f"{option} {profile[field]}")
    src, dst = profile.get("local-address", ""), profile.get("remote-address", "")
    if server:
        # A remote address in the profile of a server is for its users. Their accounts have it.
        if src and local and src != local:
            raise ValueError("Use a server profile with a matching local address")
        if src and not local:
            lines.append(src + ":")
        if profile.get("dns-server"):
            lines.extend("ms-dns " + server for server in profile["dns-server"].split(","))
        if profile.get("wins-server"):
            lines.extend("ms-wins " + server for server in profile["wins-server"].split(","))
    else:
        if row.get("remote-address"):
            if dst and dst != row["remote-address"]:
                raise ValueError("The configured PPP peer address and profile disagree")
            dst = access._ip(row["remote-address"])
        if src and src == dst:
            raise ValueError("Use distinct local and remote PPP addresses")
        if src or dst:
            lines.append(src + ":" + dst)
        if row.get("dial-on-demand"):
            # Without addresses pppd takes some of its own until the other end gives the right ones.
            lines.append("demand")
    return lines


def guard_profiles(previous, current):
    """Only for serial links. PPPoE and L2TP take a changed profile at the next connection."""
    import openros_lines as serial
    import openros_access as access
    before, after = ({r["name"]: r for r in profiles} for profiles in (previous, current))
    for db, paths in ((serial.DB, (serial.IN, serial.PPP)),):
        if not db.path.exists():
            continue
        tables = db.load()
        for path in paths:
            for row in tables[path]:
                name = row.get("profile") or row.get("default-profile")
                server = path == serial.IN
                if not name or access.settled(before.get(name), server) == access.settled(after.get(name), server):
                    continue
                if row.get("enabled", False) or not row.get("disabled", True):
                    raise ValueError("Disable the affected PPP link before editing its PPP profile")
                profile_lines(row, server=server, local=row.get("local-address"),
                              tables={access.PROFILE: current})


def helper(program, command, seen):
    """The pppd options for a program that carries a link. When pppd gives a call up it only closes the line of the program,
    which does not look at it while it waits for a silent server. So the program is told, or every call would leave one.
    After a program that ended by itself pppd calls again at once, whatever holdoff says. openros-ppp-dial waits then.
    seen: the file in which it keeps the time of the last call."""
    return [f'pty "exec /usr/local/bin/openros-ppp-dial {seen} {command}"',
            f'disconnect "exec /usr/bin/pkill -TERM -P $PPID -x {program}"']


def keepalive(row):
    """The seconds between two questions whether the other end still answers. 0 asks none."""
    if row["keepalive-timeout"]:
        net.number(row["keepalive-timeout"], 1, 65535)


def options(row):
    lines = []
    if row.get("mrru"):
        value = net.number(row["mrru"], max(row["max-mtu"], row["max-mru"]), 16384)
        lines += ["multilink", f"mrru {value}"]
    if "default-route-distance" in row:
        distance = net.number(row["default-route-distance"], 1, 255)
        if row.get("add-default-route"):
            lines.append(f"defaultroute-metric {distance}")
    if row.get("allow"):
        methods = {"pap": "pap", "chap": "chap", "mschap1": "mschap", "mschap2": "mschap-v2", "eap": "eap"}
        selected = row["allow"].split(",")
        if set(selected) - methods.keys() or len(set(selected)) != len(selected):
            raise ValueError("Select distinct PPP authentication methods")
        lines += ["refuse-" + option for method, option in methods.items() if method not in selected]
    return lines
