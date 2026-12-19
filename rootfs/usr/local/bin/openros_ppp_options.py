# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Shared pppd link negotiation settings. No free-form pppd options."""
import openros_network as net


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
        if profile.get("on-up") or profile.get("on-down"):
            raise ValueError("These dedicated PPP links do not run profile scripts")
    lines = []
    for field, option in (("session-timeout", "maxconnect"), ("idle-timeout", "idle")):
        if profile.get(field):
            lines.append(f"{option} {profile[field]}")
    src, dst = profile.get("local-address", ""), profile.get("remote-address", "")
    if server:
        if dst or src and local and src != local:
            raise ValueError("Use a server profile without a remote address and with a matching local address")
        if src and not local:
            lines.append(src + ":")
        if profile.get("dns-server"):
            lines.extend("ms-dns " + server for server in profile["dns-server"].split(","))
    else:
        if profile.get("dns-server"):
            raise ValueError("Use peer DNS or router DNS for a PPP client")
        if row.get("remote-address"):
            if dst and dst != row["remote-address"]:
                raise ValueError("The configured PPP peer address and profile disagree")
            dst = access._ip(row["remote-address"])
        if src and src == dst:
            raise ValueError("Use distinct local and remote PPP addresses")
        if src or dst:
            lines.append(src + ":" + dst)
        if row.get("dial-on-demand"):
            if not src or not dst or not profile.get("idle-timeout"):
                raise ValueError("Demand dialing requires fixed local and peer addresses and a profile idle timeout")
            lines.append("demand")
    return lines


def guard_profiles(previous, current):
    import openros_lines as serial
    import openros_routing_l2tp as l2tp
    import openros_access as access
    before, after = ({r["name"]: r for r in profiles} for profiles in (previous, current))
    for db, paths in ((serial.DB, (serial.IN, serial.PPP, serial.ETHER)), (l2tp.DB, (l2tp.CLIENT, l2tp.SERVER))):
        if not db.path.exists():
            continue
        tables = db.load()
        for path in paths:
            for row in tables[path]:
                name = row.get("profile") or row.get("default-profile")
                if not name or before.get(name) == after.get(name):
                    continue
                if row.get("enabled", False) or not row.get("disabled", True):
                    raise ValueError("Disable the affected PPP link before editing its PPP profile")
                profile_lines(row, server=path in (serial.IN, l2tp.SERVER), local=row.get("local-address"),
                              tables={access.PROFILE: current})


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
