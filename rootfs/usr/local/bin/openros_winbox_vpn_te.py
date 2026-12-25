# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The Traffic Eng window: links with reserved bandwidth, paths, tunnels and what is signaled for them."""
import socket
import zlib

import openros_rsvp as te
from openros_winbox_forms import (
    ABOUT, BROKEN, ENABLE, F, INTERFACES, LINE, REMARK, T, W, dynamic, duration, seconds, static, tab)
from openros_winbox_vpn_data import call, on
from openros_winbox_vpn_mpls import VRFS, main_table, maybe, one_interface, saver

PATHS = dynamic(44, 158)


def whole(key):
    """A rate as a plain number, whatever unit the administrator wrote."""
    def read(row):
        return str(te.rate(str(row[key]))) if row.get(key) not in (None, "") else None
    return read


def time_of(key):
    def read(row):
        return str(te.timer(str(row[key]), 0)) if row.get(key) not in (None, "") else None
    return read


def period(key):
    """The menu takes a time with one unit, the client sends several."""
    def read(row):
        return duration(te.timer(str(row[key]), 0)) if row.get(key) not in (None, "") else None

    def write(value, attrs):
        attrs[key] = str(round(seconds(value))) if value else ""
    return {"read": read, "write": write}


def priorities():
    """What a path asks for. A tunnel can ask for something else."""
    return [maybe("Setup Priority", "number", "u2c9e04", "setup-priority", max=7),
            maybe("Holding Priority", "number", "u2c9e05", "holding-priority", max=7),
            maybe("Record Route", "bool", "b2c9e06", "record-route"),
            maybe("Affinity Include All", "number", "u2c9e07", "affinity-include-all"),
            maybe("Affinity Include Any", "number", "u2c9e08", "affinity-include-any"),
            maybe("Affinity Exclude", "number", "u2c9e09", "affinity-exclude"),
            maybe("Reoptimize Interval", "interval", "u2c9e0a", **period("reoptimize-interval"))]


# ---- links ----
def links():
    rows, present = call(te.PORT), {dev for _, dev in socket.if_nameindex()}
    for row in rows:
        row["invalid"] = not on(row.get("disabled")) and row["interface"] not in present
    return rows


def enabled(verb, attrs, row):
    if verb == "add":
        # The client leaves out a switch that nobody touched.
        attrs.setdefault("disabled", "false")


def link(verb, attrs, row):
    enabled(verb, attrs, row)
    if verb in ("add", "set"):
        one_interface(attrs)
    if verb == "add" and not attrs.get("bandwidth"):
        raise ValueError("Set the bandwidth that tunnels can reserve on this link")


# ---- paths ----
def stated(row):
    return ",".join(hop if "/loose" in hop else hop.removesuffix("/32") + "/strict"
                    for hop in map(str.strip, str(row.get("hops") or "").split(",")) if hop)


def stops(value, attrs):
    found = [hop.rpartition("/") for hop in value.split(",") if hop]
    attrs["hops"] = ",".join(hop + "/loose" * (kind == "loose") for hop, _, kind in found)
    # The tunnel may end at an address behind the last hop, such as the loopback address of that router.
    attrs["egress-hop"] = found[-1][0] if found else ""


def way(verb, attrs, row):
    old = row or {}
    if verb == "add" and not attrs.get("hops"):
        attrs.setdefault("use-cspf", "true")
    if verb in ("add", "set") and on(attrs.get("use-cspf")) and not on(old.get("use-cspf")):
        # OSPF knows the links of the other routers once it carries traffic engineering.
        known = any(on(i.get("mpls-te")) and not on(i.get("disabled")) for i in call("routing/ospf/instance"))
        attrs.setdefault("topology-source", "ospf" if known else "manual")
    if verb == "set" and attrs.get("use-cspf") == "false" and old.get("topology-source"):
        attrs["topology-source"] = ""


# ---- tunnels ----
def tunnels():
    rows = call(te.TUNNEL)
    for row in rows:
        row["about"] = str(row.get("last-error") or "")
        row["invalid"] = not on(row.get("disabled")) and row.get("state") == "unavailable"
    return rows


def tunnel(verb, attrs, row):
    enabled(verb, attrs, row)
    if attrs.get("auto-bandwidth-range"):
        # A tunnel changes its size by moving to a new reservation before the old one ends.
        attrs.setdefault("make-before-break", "true")


def share(row):
    """The limit in percent of the bandwidth. One in bit/s is shown when it is a whole share."""
    cap = str(row.get("bandwidth-limit") or "")
    if not cap:
        return None
    if cap in ("0", "disabled", "no") or cap.endswith("%"):
        return "disabled" if cap[0] in "0dn" else cap[:-1]
    size = te.rate(str(row["bandwidth"]))
    part, rest = divmod(te.rate(cap) * 100, size) if size else (0, 1)
    return None if rest else str(part)


def limit(value, attrs):
    attrs["bandwidth-limit"] = value if value in ("", "disabled") else value.removesuffix("%") + "%"


def span(row):
    parts = str(row.get("auto-bandwidth-range") or "").split("-")
    return ",".join(str(te.rate(part)) for part in parts) if len(parts) == 2 else None


def spread(value, attrs):
    low, _, high = value.partition(",")
    attrs["auto-bandwidth-range"] = f"{low or 0}-{high or 0}" if value else ""


def headroom(row):
    value = str(row.get("auto-bandwidth-reserve") or "")
    return value[:-1] if value.endswith("%") else None


def reserve(value, attrs):
    attrs["auto-bandwidth-reserve"] = value.removesuffix("%") + "%" if value else ""


def again(msg, reply, row):
    if row is None:
        raise ValueError("Choose a tunnel first")
    call(te.TUNNEL, "reoptimize", {".id": row[".id"]})


# ---- what is signaled ----
def flows():
    by_id, rows = {row[".id"]: row for row in call(te.TUNNEL)}, call(te.FLOW)
    for row in rows:
        # A second session of one tunnel carries a letter behind the number of the tunnel.
        number, extra = row[".id"][:-1] if row[".id"] not in by_id else row[".id"], row[".id"] not in by_id
        tunnel = by_id.get(number, {})
        if extra:
            row[".id"] = "*%X" % zlib.crc32(row[".id"].encode())
        row["ingress"], row["egress"] = (tunnel.get("role") == role for role in ("ingress", "egress"))
        row["forwarding"] = bool(tunnel.get("forwarding-on")) and on(row.get("resv")) and not extra
        left = f"expires in {row.get('expires-after') or 0}s"
        row["psb"], row["rsb"] = (left if on(row.get(key)) else "" for key in ("psb", "rsb"))
        row["reserved"] = f"{row.get('style')} {row.get('bw')} bps" if on(row.get("resv")) else ""
        row["blocked"] = f"{row['blockade']}s" if str(row.get("blockade") or 0) != "0" else ""
        row["style"] = {"SE": "shared", "FF": "fixed"}.get(row.get("style"), "unknown")
    return rows


TRAFFIC_ENG = W("Traffic Eng", [
    T("Interface", "map", (44, 155), te.PORT, [
        F("Interface", "enm", "u2c9b01", "interface", values=INTERFACES, width=100),
        maybe("Bandwidth", "bigunit", "q2c9b02", "bandwidth", wide=60, postfix="bps", read=whole("bandwidth")),
        maybe("K Factor", "number", "u2c9b03", "k-factor"),
        maybe("Resource Class", "number", "u2c9b04", "resource-class", postfix="hex", radix=16,
              read=lambda row: "%x" % int(row["resource-class"]) if row.get("resource-class") not in (None, "") else None,
              write=lambda value, attrs: attrs.update({"resource-class": str(int(value, 16)) if value else ""})),
        maybe("Refresh Time", "fixedpoint", "u2c9b05", "refresh-time", scale=100, read=time_of("refresh-time")),
        maybe("Use UDP", "bool", "b2c9b06", "use-udp"),
        maybe("Blockade K Factor", "number", "u2c9b07", "blockade-k-factor", opt=1),
        maybe("TE Metric", "number", "u2c9b08", "te-metric", wide=50, opt=1),
        maybe("IGP Flood Period", "fixedpoint", "u2c9b09", scale=100),
        F("Up Flood Thresholds", "multinumber", "U2c9b0a", None, [F("", "number", max=100)], opt=1),
        F("Down Flood Thresholds", "multinumber", "U2c9b0b", None, [F("", "number", max=100)], opt=1),
        LINE,
        F("Remaining Bw.", "bigbitrate", "q2c9b21", "remaining-bw", ro=1, width=80),
        F("Remaining Bw Prios", "multibignumber", "Q2c9b22", "remaining-bw-prios", [F("", "bigbitrate")], ro=1),
        F("LIH", "number", "u2c9b23", "lih", ro=1),
        F("Local Address Ip", "addr", "m2c9b24", "local-address-ip", allow="46", req=1, ro=1),
        F("Local Address Ip6", "addr", "m2c9b25", allow="46", req=1, ro=1),
        REMARK, ENABLE, BROKEN,
    ], name="TE Interface", rows=links, change=saver(te.PORT, link), nameval="Interface"),

    T("Tunnel Path", "map", (44, 158), te.PATH, [
        F("Name", "string", "sfe0010", "name", width=100),
        maybe("Use CSPF", "bool", "b2c9e01", "use-cspf", wide=60), *priorities(),
        F("Hops", "multi", "M2c9e02", "hops", [F("", "tuple", None, None, [
            F("", "addr", "m0", allow="46", req=1), F("", "enm", "u1", values=static("loose", "strict"))], sep="/", separate=1)],
          read=stated, write=stops, opt=1, width=120),
        REMARK, ENABLE,
    ], name="Tunnel Path", change=saver(te.PATH, way), nameval="Name", prefix="tp"),

    T("Tunnel", "map", (44, 157), te.TUNNEL, [
        tab("General"),
        F("Name", "string", "sfe0010", "name", width=60),
        maybe("VRF", "enm", "u2c9d0e", "vrf", wide=60, values=VRFS, **main_table("A tunnel")),
        maybe("From Address", "addr", "m2c9d01", "from-address", wide=60, allow="46", req=1),
        F("To Address", "addr", "m2c9d02", "to-address", allow="46", req=1, width=120),
        maybe("Bandwidth", "bigunit", "q2c9d07", "bandwidth", wide=60, postfix="bps", read=whole("bandwidth")),
        maybe("Primary Path", "enm", "u2c9d03", "primary-path", wide=60, values=PATHS),
        F("Secondary Paths", "multinumber", "U2c9d04", "secondary-paths", [F("", "enm", values=PATHS)], opt=1,
          read=lambda row: str(row.get("secondary-paths") or "").replace(" ", "")),
        maybe("Secondary Standby", "bool", "b2c9d06", "secondary-standby"),
        tab("TE"),
        maybe("Primary Retry Interval", "fixedpoint", "u2c9d05", "primary-retry-interval", scale=100,
              read=time_of("primary-retry-interval")),
        *priorities(),
        tab("Bandwidth"),
        maybe("Bandwidth Limit", "number", "u2c9d08", "bandwidth-limit", postfix="%", values=static("disabled"),
              read=share, write=limit),
        maybe("Auto Bandwidth Range", "tuple", None, "auto-bandwidth-range", postfix="bps", separate=1,
              c=[F("", "bigunit", "q2c9d09"), F("", "bigunit", "q2c9d0a")], read=span, write=spread),
        maybe("Auto Bandwidth Reserve", "number", "u2c9d0b", "auto-bandwidth-reserve", postfix="%", read=headroom, write=reserve),
        maybe("Auto Bandwidth Avg Interval", "fixedpoint", "u2c9d0c", "auto-bandwidth-avg-interval", low=100, scale=100,
              read=time_of("auto-bandwidth-avg-interval")),
        maybe("Auto Bandwidth Update Interval", "fixedpoint", "u2c9d0d", "auto-bandwidth-update-interval", low=6000, scale=100,
              read=time_of("auto-bandwidth-update-interval")),
        tab("Status"),
        F("Forwarding On", "string", "s2c9d32", "forwarding-on", ro=1),
        F("Primary", "string", "s2c9d33", "primary", ro=1),
        F("Primary Pending", "string", "s2c9d34", "primary-pending", ro=1),
        F("Secondary", "string", "s2c9d35", "secondary", ro=1),
        F("Secondary Pending", "string", "s2c9d36", "secondary-pending", ro=1),
        F("Reoptimize", "doit", cmd=1),
        REMARK, ENABLE, ABOUT, BROKEN,
        F("forwarding", "flag", "b2c9d21", "forwarding-on", band=1, hint="F", read=lambda row: bool(row.get("forwarding-on"))),
    ], name="Tunnel", rows=tunnels, change=saver(te.TUNNEL, tunnel), run={1: again}, nameval="Name", nonmovable=1, ordered=1,
        prefix="tunnel"),

    T("Flow", "map", (44, 156), te.FLOW, [
        F("VRF", "enm", "u2c9c09", "vrf", values=VRFS, width=100),
        F("Session", "string", "s2c9c01", "session", width=60),
        F("Sender", "string", "s2c9c02", "sender", width=60),
        F("Label", "number", "u2c9c06", "label", width=60),
        F("Out Labels", "multinumber", "U2c9c07", "out-labels", [F("", "number")], width=60),
        F("Out Nexthop", "addr", "m2c9c08", "out-nexthop", allow="46i", req=1, width=80),
        F("Bw.", "bigbitrate", "q2c9c0a", "bw", width=60),
        F("Style", "enm", "u2c9c0c", "style", values=static("unknown", "shared", "fixed")),
        F("PSB", "string", "s2c9c21", "psb"),
        F("Blockade", "string", "s2c9c22", "blocked"),
        F("Resv.", "string", "s2c9c23", "reserved"),
        F("RSB", "string", "s2c9c24", "rsb"),
        F("ingress", "flag", "b2c9c03", "ingress", band=1, hint="N"),
        F("egress", "flag", "b2c9c04", "egress", band=1, hint="E"),
        F("forwarding", "flag", "b2c9c05", "forwarding", hint="F"),
        F("reservation", "flag", "b2c9c0b", "resv", hint="R"),
    ], name="Flow", rows=flows, nameval="Session", ordered=1, ro=1),
], group="MPLS", prio=110)
