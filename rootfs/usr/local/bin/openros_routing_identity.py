# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""IPv4 router-ID election from one local kernel snapshot.

The compiler records each elected address together with its criteria. Reopening a
saved FRR block must remain deterministic even when interfaces have disappeared.
"""
import ipaddress as ip
import json
import re

FLAGS = ("any", "lowest", "only-active", "only-loopback", "only-static", "only-vrf")


def criteria(row):
    flags = [part.strip().lower().replace(" ", "-") for part in
             str(row.get("select-dynamic-id", "only-vrf")).split(",")]
    if (len(set(flags)) != len(flags) or set(flags) - set(FLAGS)
            or "any" in flags and set(flags) - {"any", "lowest"}):
        raise ValueError("Use any or combine only-active, only-loopback, only-static and only-vrf, optionally with lowest")
    vrf = row.get("select-from-vrf", "main")
    if not isinstance(vrf, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}", vrf) or vrf in ("all", "any"):
        raise ValueError("Specify a single VRF or main")
    if "select-from-vrf" in row:
        if "only-vrf" not in flags:
            raise ValueError("select-from-vrf requires only-vrf")
        row["select-from-vrf"] = "main" if vrf == "default" else vrf
    if "select-dynamic-id" in row or "id" not in row:
        row["select-dynamic-id"] = ",".join(f for f in FLAGS if f in flags)
    if "id" in row and "dynamic-id" in row:
        raise ValueError("Only an elected router ID may contain dynamic-id")


def snapshot(run):
    links = json.loads(run(["ip", "-j", "-d", "link", "show"]))
    devices = {link["ifname"]: link for link in links}
    vrfs = {name for name, link in devices.items() if link.get("linkinfo", {}).get("info_kind") == "vrf"}
    candidates = []
    for link in json.loads(run(["ip", "-j", "-4", "address", "show"])):
        name = link.get("ifname")
        if name not in devices:
            continue
        device = devices[name]
        master = device.get("master")
        vrf = name if name in vrfs else master if master in vrfs else "main"
        flags = set(device.get("flags", ()))
        active = "UP" in flags and ("LOWER_UP" in flags or device.get("operstate") in ("UP", "UNKNOWN"))
        for info in link.get("addr_info", []):
            if info.get("family") != "inet" or info.get("tentative") or info.get("dadfailed"):
                continue
            addr = ip.IPv4Address(info["local"])
            if (addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_link_local
                    or int(addr) == 0xffffffff or info.get("deprecated")):
                continue
            attrs = set()
            if active:
                attrs.add("only-active")
            if info["prefixlen"] == 32 and not info.get("peer") and "POINTOPOINT" not in flags:
                attrs.add("only-loopback")
            if not info.get("dynamic") and info.get("valid_life_time", 0xffffffff) in (0xffffffff, "forever"):
                attrs.add("only-static")
            candidates.append((addr, vrf, attrs))
    return candidates


def eligible_addresses(row, candidates):
    flags = set(row["select-dynamic-id"].split(","))
    required = flags - {"any", "lowest", "only-vrf"}
    return sorted({address for address, vrf, attrs in candidates if required <= attrs
                   and ("only-vrf" not in flags or vrf == row.get("select-from-vrf", "main"))},
                  reverse="lowest" not in flags)


def election_status(row, candidates):
    if "id" in row:
        return {"election-status": "fixed"}
    if candidates is None:
        return {"election-status": "unavailable"}
    eligible = eligible_addresses(row, candidates)
    result = {"eligible-addresses": len(eligible)}
    if not eligible:
        return {**result, "election-status": "no eligible address"}
    candidate = str(eligible[0])
    status = "current" if candidate == row.get("dynamic-id") else "pending refresh"
    return {**result, "current-candidate": candidate, "election-status": status}


def elect(row, candidates):
    eligible = eligible_addresses(row, candidates)
    if not eligible:
        raise ValueError("No eligible local IPv4 address for router ID " + row["name"])
    row["dynamic-id"] = str(eligible[0])


def refresh(rows, run):
    pending = [row for row in rows if "id" not in row and not row["disabled"]]
    if pending:
        candidates = snapshot(run)
        for row in pending:
            elect(row, candidates)
