# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The OpenFlow window: switches that a controller programs, their ports, and what they are programmed with."""
import ipaddress
import socket

import openros_extras as extras
from openros_winbox_forms import AUTOMATIC, BROKEN, ENABLE, F, LINE, REMARK, T, W, default, dynamic, static
from openros_winbox_vpn_data import call, on

SWITCH, PORT = "openflow/switch", "openflow/port"
SWITCHES = dynamic(125, 1)
# The number of each version on the wire of OpenFlow.
WIRE = {"1": "1", "1.3": "4", "1.4": "5", "1.5": "6"}
CHECKS = {"if-cert-present": "If Cert. Present"}


def reached(row):
    """Controllers as the client takes them: the protocol, an address that is always IPv6, and the port."""
    result = []
    for target in extras._controllers(str(row.get("controllers") or "none")):
        kind, _, rest = target.partition(":")
        host, _, port = rest.rpartition(":")
        address = ipaddress.ip_address(host.strip("[]"))
        result.append(f"{'tls' if kind == 'ssl' else 'tcp'},{'::ffff:' if address.version == 4 else ''}{address},{port}")
    return ";".join(result)


def reach(value, attrs):
    result = []
    for entry in value.split(";") if value else ():
        kind, host, port = entry.split(",")
        address = ipaddress.IPv6Address(host)
        result.append(f"{kind}/{address.ipv4_mapped or address}/{port}")
    attrs["controllers"] = ",".join(result) or "none"


def checked(value, attrs):
    attrs["verify-peer"] = value.replace(".", "")


def switches():
    rows = call(SWITCH)
    for row in rows:
        if not on(row.get("managed")) and row.get("controllers") == "external":
            row["controllers"] = "none"
    return rows


def switch(verb, attrs, row):
    attrs = dict(attrs)
    if verb == "add":
        attrs.setdefault("disabled", "false")
    if attrs.get("passive-port") == "":
        attrs["passive-port"] = "0"
    return call(SWITCH, verb, {**({".id": row[".id"]} if row else {}), **attrs})


def ports():
    rows = call(PORT)
    for row in rows:
        row["invalid"] = on(row.get("inactive")) or on(row.get("disabled"))
        row["dynamic"] = not on(row.get("managed"))
    return rows


def port(verb, attrs, row):
    attrs = dict(attrs)
    if attrs.get("interface") and attrs["interface"] not in {name for _, name in socket.if_nameindex()}:
        # The menu would take the name for that of a new virtual port.
        raise ValueError(f"{attrs['interface']} is not connected, so a switch cannot take it")
    if verb == "add":
        for key, sentence in (("interface", "Choose an interface"), ("switch", "Choose a switch")):
            if not attrs.get(key):
                raise ValueError(sentence)
        attrs.setdefault("disabled", "false")
        return call(PORT, "add", attrs)
    chosen = {".id": row[".id"]}
    place = {key: attrs.pop(key, "") or row[key] for key in ("interface", "switch")}
    if verb != "set" or all(place[key] == row[key] for key in place):
        return call(PORT, verb, {**chosen, **attrs}) if attrs or verb != "set" else row
    # A port belongs to its switch and its interface, so another one is another port.
    kept = {"comment": row["comment"]} if row.get("comment") else {}
    old = {**{key: str(row[key]) for key in ("interface", "switch")}, **kept}
    state = "true" if on(row.get("disabled")) else "false"
    call(PORT, "remove", chosen)
    try:
        return call(PORT, "add", {"disabled": state, **kept, **place, **attrs})
    except ValueError:
        call(PORT, "add", {**old, "disabled": state})
        raise


def lasted(row):
    return f"{row['duration']}s" if row.get("duration") not in (None, "") else None


OPENFLOW = W("OpenFlow", [
    T("Switches", "map", (125, 1), SWITCH, [
        F("id", "number", "ufe0001", min=4294967295, nonpublic=1, ro=1),
        F("Name", "string", "sfe0010", "name", min=1, width=100),
        F("Datapath ID", "tuple", None, "datapath-id", [F("", "number", "u3", max=65535), F("", "macaddr", "r4")],
          opt=1, sep="/", width=200, read=lambda row: None if row.get("datapath-id") in (None, "", "auto") else row["datapath-id"]),
        F("Version", "enm", "u5", "version", values=static(n0="default", n1="1", n4="1.3"), width=50),
        F("Passive Port", "number", "u1", "passive-port", **{"def": 0}, max=65535, min=1, opt=1, width=80),
        F("Controllers", "multi", "M8", "controllers", [F("", "tuple", None, None, [
            F("", "tuple", None, None, [F("", "enm", "u6", values=static("tcp", "tls")), F("", "ip6addr", "a2", allowipv4=1)], separate=1),
            F("", "number", "u7", max=65535, min=1)], separate=1)], read=reached, write=reach, width=200, _sep=";"),
        F("Certificate", "enm", "u64", "certificate", opt=1, values=default(4294967295, "None", dynamic(19, 1)), width=60),
        F("Verify Peer", "enm", "u65", "verify-peer", alias=CHECKS, write=checked, opt=1, width=100, values=static(
            n0="None", n1="If Cert. Present", n2="Required")),
        LINE,
        # Open vSwitch forwards in the kernel. Nothing passes it on a faster way.
        F("OpenFlow FP Packets", "bignumber", "q3fc", ro=1, width=50, read=lambda row: "0"),
        F("OpenFlow FP Bytes", "bigbytes", "q3fd", ro=1, width=50, read=lambda row: "0"),
        REMARK, ENABLE,
    ], name="OpenFlow Switch", rows=switches, change=switch, nameval="Name", prefix="oflow", refetchonchange=1),

    T("Flows", "map", (125, 3), "openflow/flow", [
        F("Switch", "enm", "u1", "switch", values=SWITCHES, width=80),
        F("Version", "number", "u2", "version", width=40, read=lambda row: WIRE.get(str(row.get("version")))),
        F("Match", "multilinestring", "s3", "match", lines=4, width=100),
        F("Actions", "string", "s4", "actions", cols=10, width=100),
        F("Info", "multilinestring", "s5", "info", lines=4, width=60),
        F("Table ID", "number", "u6", "table-id"),
        LINE,
        F("Bytes", "bigbytes", "q3e9", "bytes", width=60),
        F("Packets", "bigbytes", "q3e8", "packets", width=60),
        F("Duration", "interval", "u3ea", "duration", scale=100, width=80, read=lasted), BROKEN,
    ], name="OpenFlow Flow", autorefresh=2000, nameval="Match", refreshfilter=2, ro=1),

    T("Ports", "map", (125, 2), PORT, [
        F("Interface", "enm", "u2", "interface", values=dynamic(20, 0), width=100),
        F("Switch", "enm", "u1", "switch", values=SWITCHES, width=80),
        LINE,
        F("Port ID", "number", "u3e8", "port-id", max=4294967040, min=1, ro=1, width=40),
        F("Tx Bytes", "bigbytes", "q3e9", "tx-bytes", ro=1, width=80),
        F("Tx Packets", "bigbytes", "q3eb", "tx-packets", ro=1, width=80),
        LINE,
        F("Rx Bytes", "bigbytes", "q3ea", "rx-bytes", ro=1, width=80),
        F("Rx Packets", "bigbytes", "q3ec", "rx-packets", ro=1, width=80),
        ENABLE, BROKEN, AUTOMATIC,
    ], name="OpenFlow Port", rows=ports, change=port, autorefresh=2000, nameval="Interface", refreshfilter=2),

    T("Groups", "map", (125, 4), "openflow/group", [
        F("Switch", "enm", "ua", "switch", values=SWITCHES, width=100),
        F("ID", "number", "ub", "id", width=80),
        F("Type", "enm", "ud", "type", values=static("All", "Select", "Indirect", "FF"), width=100),
        F("Bucket Count", "number", "ue", "bucket-count", width=100),
        F("Flow Count", "number", "u10", "flow-count", width=100),
        F("Buckets", "string", "sf", "buckets", width=100),
        F("Bytes", "bigbytes", "q3ee", "bytes", width=100),
        F("Packets", "bignumber", "q3ed", "packets", width=100),
        F("Duration", "interval", "u3ef", "duration", scale=100, width=100, read=lasted),
        F("Bucket Stats", "string", "s3f0", "bucket-stats", width=100), BROKEN,
    ], name="OpenFlow Groups", autorefresh=2000, nameval="Switch", refreshfilter=2, ro=1),

    T("Meters", "map", (125, 5), "openflow/meter", [
        F("Switch", "enm", "u14", "switch", values=SWITCHES, width=100),
        F("ID", "number", "u15", "id", width=100),
        F("Band Count", "number", "u16", "band-count", width=100),
        F("Bands", "string", "s17", "bands", width=100),
        F("Bytes", "bigbytes", "q3f3", "bytes", width=100),
        F("Packets", "bignumber", "q3f2", "packets", width=100),
        F("Duration", "interval", "u3f4", "duration", scale=100, width=100, read=lasted), BROKEN,
    ], name="OpenFlow Meter", autorefresh=2000, nameval="Switch", refreshfilter=2, ro=1),
], icon=45, prio=110)
