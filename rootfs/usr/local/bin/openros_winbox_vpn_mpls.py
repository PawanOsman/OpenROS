# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The MPLS windows: labels, LDP, pseudowires and the settings of the label table."""
import socket

import openros_ldp as ldp
import openros_mpls as mpls
import openros_mpls_vpls as vpls
import openros_mpls_vpls_bgp as bgp
from openros_mpls_mangle import DIRECTION, MENU as MANGLE, change as mangle_change
from openros_winbox_extra_fields import number_is, slot
from openros_winbox_forms import (
    ABOUT, AUTOMATIC, BROKEN, ENABLE, F, INTERFACES, LINE, REMARK, T, W, dynamic, pair, static, tab)
from openros_winbox_vpn_data import call, on, ref, saver as switched_saver, wires

VRFS, MEMBERS = dynamic(20, 101), pair(INTERFACES, dynamic(20, 90))
ANY_VRF = pair(VRFS, static(n4294967295="any"))
FAMILIES = static("", "ip", "ipv6")
# FRR writes the reserved labels with names of its own.
RESERVED = {"exp-null": "expl-null", "exp-null6": "expl-null6", "imp-null": "impl-null"}
WORDS = {"expl-null": 0, "alert": 1, "expl-null6": 2, "impl-null": 3}
LABELS = static("expl null", "alert", "expl null6", "impl null")
STATES = {"operational": 3, "openrec": 2, "opensent": 2, "initialized": 1, "present": 1, "nonexistent": 1}


def maybe(name, kind, id, key=None, *, wide=None, c=None, read=None, write=None, alias=None, **attrs):
    """A value that the client shows only when it is set."""
    size = {"width": wide} if wide else {}
    return F(name, "opt", None, key, [F("", kind, id, None, c, alias=alias, **attrs)], read=read, write=write, **size)


def saver(menu, prepare=None):
    def change(verb, attrs, row):
        attrs = dict(attrs)
        if prepare:
            prepare(verb, attrs, row)
        return call(menu, verb, {**({".id": row[".id"]} if row else {}), **attrs})
    return change


def only(value, sentence, *others):
    """A setting with one value on OpenROS. Another one is refused, not dropped."""
    def write(chosen, attrs):
        if chosen not in ("", value, *others):
            raise ValueError(sentence)
    return {"read": lambda row: value, "write": write}


def main_table(what, *others):
    return only("main", what + " runs in the main routing table only", *others)


def one_interface(attrs):
    name = attrs.get("interface")
    if name and name not in {dev for _, dev in socket.if_nameindex()}:
        raise ValueError("Choose one interface. An interface list cannot be used here")


def never(sentence):
    """A setting that FRR does not have. No value is shown, and none is taken."""
    def write(chosen, attrs):
        if chosen not in ("", "0", "false"):
            raise ValueError(sentence)
    return {"read": lambda row: None, "write": write}


def in_place(verb, attrs, row):
    if verb == "move":
        raise ValueError("The order of these entries has no effect, so they cannot be moved")


# ---- LDP ----
LOOPS = "FRR does not look for loops of a label path"


def instance(verb, attrs, row):
    if verb == "add" and not attrs.get("lsr-id"):
        raise ValueError("Set the LSR ID")
    if verb in ("add", "set") and "transport-addresses" not in attrs and row is None or attrs.get("transport-addresses") == "":
        # LDP speaks from the LSR ID unless it is given an address.
        attrs["transport-addresses"] = attrs.get("lsr-id") or row["lsr-id"]


def neighbors():
    rows = call(ldp.NEIGHBOR)
    for row in rows:
        # A peer that LDP has not heard of yet is one it waits for.
        state = str(row.get("session-state") or "").replace(" ", "").replace("-", "")
        row["phase"] = 0 if on(row.get("disabled")) else STATES.get(state, 1)
    return rows


def phase(name, number, hint):
    return F(name, "flag", "u2c9221", "phase", band=2, hint=hint, val=number,
             read=lambda row: True if row.get("phase") == number else None)


def peers(id, name, **attrs):
    """LSR IDs with their label space. FRR gives each router one label space, number 0."""
    return F(name, "multi", id, "peers", [F("", "tuple", None, None, [
        F("", "ipaddr", "u1"), F("", "number", "u2")], sep=":")], ro=1, width=120, **attrs)


def spaces(row):
    # FRR names no peer with zeros, for a label that it has not told anybody yet.
    return ",".join(peer + ":0" for peer in str(row.get("peer") or "").split(",") if peer not in ("", "0.0.0.0"))


def filters(title, menu, word):
    def prepare(verb, attrs, row):
        if attrs.get("neighbor"):
            attrs["neighbor"] = attrs["neighbor"].removesuffix("/32").removesuffix("/128")

    def rows():
        # A rule that has no effect must not look like one that works.
        return [{**row, ".about": row["waiting"]} if row.get("waiting") else row for row in call(menu)]
    return T(title, "map", (44, 149 if menu == ldp.ACCEPT else 150), menu, [
        maybe("VRF", "enm", "u2c9501", "vrf", wide=60, values=ANY_VRF, **main_table("LDP", "any")),
        maybe("Prefix", "addr", "m2c9502", "prefix", wide=120, allow="46/", req=1),
        maybe("Neighbor", "addr", "m2c9503", "neighbor", wide=90, allow="46/", req=1),
        maybe(word, "bool", "b2c9504", word.lower(), wide=60),
        REMARK, ENABLE, ABOUT,
    ], name="LDP " + title, rows=rows, change=saver(menu, prepare), nameval="Prefix", ordered=1)


# ---- labels ----
def bindings(menu):
    """The static mappings, then what LDP has agreed on with all of its peers, one row for each prefix and label."""
    rows, merged = [], {}
    for row in call(menu):
        if on(row.get("managed")):
            rows.append(row)
            continue
        label = RESERVED.get(str(row.get("label")), str(row.get("label")))
        key = row.get("dst-address"), label, row.get("peer") if menu == mpls.REMOTE else ""
        if key in merged:
            merged[key]["peer"] += "," + row["peer"]
        else:
            merged[key] = {**row, "label": label, "dynamic": True, "disabled": False, "vrf": "main"}
            rows.append(merged[key])
    return rows


def local_rows():
    rows = bindings(mpls.LOCAL)
    used = {str(key[2]) for key, _ in mpls._routes(mpls.AF_MPLS)} if any(row.get("dynamic") for row in rows) else ()
    for row in rows:
        row["egress"] = row["label"] in RESERVED.values() or row.get("action") == "pop"
        if row.get("dynamic"):
            # A network of this router, or one that another router leads to. The kernel needs a label for the second kind only.
            row.update(local=row["egress"], gateway=not row["egress"], inactive=row["label"] not in used)
        else:
            row["inactive"] = not on(row.get("disabled")) and not on(row.get("active"))
    return rows


def remote_rows():
    rows = bindings(mpls.REMOTE)
    learned = [row for row in rows if row.get("dynamic")]
    hops = {}
    if learned:
        for (_, table, prefix), (_, dev, via, labels, _) in mpls._routes(socket.AF_INET):
            if table == 254 and via:
                hops.setdefault(prefix, via)
    for row in rows:
        if row.get("dynamic"):
            # LDP keeps the label of every peer. The one on the path of the route is in use.
            used = on(row.get("active"))
            row["nexthop"] = hops.get(row["dst-address"], "") if used else ""
            row["inactive"] = not used
        else:
            row["inactive"] = not on(row.get("disabled")) and not on(row.get("active"))
    return rows


def learned(row):
    if row and row.get("dynamic"):
        raise ValueError("LDP made this mapping. Change what LDP accepts and advertises with its filters")


def label_of(attrs):
    if attrs.get("label") in WORDS:
        attrs["label"] = str(WORDS[attrs["label"]])
    if attrs.get("label", "16").isdecimal() and int(attrs.get("label", 16)) < 16:
        raise ValueError("Labels below 16 have a fixed meaning. Use a label from 16")


def local_change(verb, attrs, row):
    learned(row)
    label_of(attrs)
    if attrs.get("vrf") == "main" and not (row or {}).get("vrf"):
        del attrs["vrf"]
    if verb == "add" and not attrs.get("dst-address"):
        raise ValueError("Set the destination that the label stands for")
    if verb == "set" and attrs.get("dst-address") == "":
        raise ValueError("A mapping needs a destination")


def remote_change(verb, attrs, row):
    learned(row)
    label_of(attrs)


def interface_rows():
    """Every port has a row on the console. The window has those that were added to MPLS."""
    return [row for row in call(mpls.INTERFACE) if on(row.get("managed"))]


def interface_change(verb, attrs, row):
    if verb == "add":
        attrs.setdefault("input", "true")


def forwarding():
    rows = call(mpls.FORWARD)
    for row in rows:
        # A label that is removed goes on as the implicit null label.
        label = str(row.get("out-label") or "").split("/")[0] or "impl-null"
        row["paths"] = ",".join((label, row.get("nexthops") or row["interface"], row["interface"]))
    return rows


def reset(verb):
    def run(msg, reply, row):
        if row is None and verb == "reset-counters":
            raise ValueError("Select a rule")
        mangle_change(MANGLE, verb, {".id": row[".id"]} if verb == "reset-counters" else {})
    return run


def settings(verb, attrs, row):
    return call(mpls.SETTINGS, "set", attrs)


NULLS = static(n0="expl-null", n1="alert", n2="expl-null6", n3="impl-null")
MPLS = W("MPLS", [
    T("LDP Instance", "map", (44, 144), ldp.LDP, [
        maybe("LSR ID", "ipaddr", "u2c9001", "lsr-id", wide=60),
        maybe("Path Vector Limit", "number", "u2c9007", "path-vector-limit", wide=80, max=255, **never(LOOPS)),
        maybe("Hop Limit", "number", "u2c9008", "hop-limit", wide=80, max=255, **never(LOOPS)),
        maybe("Loop Detect", "bool", "b2c9006", "loop-detect", wide=60, **never(LOOPS)),
        maybe("Use Explicit Null", "bool", "b2c9009", "use-explicit-null", wide=60),
        maybe("Distribute For Default", "bool", "b2c900a", "distribute-for-default", wide=60, **never(
            "FRR has no setting for the label of the default route")),
        F("Transport Addresses", "multi", "M2c9002", "transport-addresses", [F("", "addr", allow="46", req=1)], opt=1, width=100),
        maybe("VRF", "enm", "u2c900b", "vrf", wide=60, values=VRFS, **main_table("LDP")),
        maybe("AFI", "set", "u2c900c", "afi", wide=60, values=FAMILIES),
        maybe("Preferred AFI", "enm", "u2c900f", "preferred-afi", values=FAMILIES),
        REMARK, ENABLE, BROKEN,
    ], name="LDP Instance", change=saver(ldp.LDP, instance), nameval="LSR ID"),

    T("LDP Interface", "map", (44, 145), ldp.INTERFACE, [
        F("Interface", "enm", "u2c9101", "interface", values=MEMBERS, width=90),
        maybe("Hello Interval", "interval", "u2c9102", "hello-interval", wide=75),
        maybe("Hold Time", "interval", "u2c9103", "hold-time", wide=65),
        F("Transport Addresses", "multi", "M2c9104", "transport-addresses", [F("", "addr", allow="46", req=1)], opt=1, width=100, **never(
            "FRR has one transport address for all interfaces. Set it in the LDP instance")),
        maybe("Accept Dynamic Neighbors", "bool", "b2c9105", "accept-dynamic-neighbors", wide=65, **only(
            "true", "LDP takes every neighbor it finds on the interface. Remove the interface from LDP to stop that")),
        maybe("AFI", "set", "u2c9106", "afi", wide=60, values=FAMILIES),
        REMARK, ENABLE,
    ], name="LDP Interface", change=saver(ldp.INTERFACE), nameval="Interface"),

    T("LDP Neighbor", "map", (44, 146), ldp.NEIGHBOR, [
        F("Transport", "addr", "m2c9201", "transport", allow="46vi", req=1, width=90),
        maybe("Send Targeted", "bool", "b2c9202", "send-targeted", wide=45),
        peers("M2c9224", "Peer", opt=1, read=spaces),
        F("Local Transport", "addr", "m2c9225", "local-transport", allow="46", opt=1, req=1, ro=1, width=90),
        F("Addresses", "multi", "M2c9226", "addresses", [F("", "addr", allow="46", req=1)], opt=1, ro=1, width=120),
        LINE,
        F("Path Vector Limit", "number", "u2c9229", opt=1, ro=1), F("On Demand", "bool", "b2c9228", opt=1, ro=1),
        F("Used AFI", "set", "u2c922a", "used-afi", opt=1, ro=1, values=FAMILIES),
        REMARK, ENABLE, AUTOMATIC, BROKEN,
        phase("operational", 3, "O"), phase("active connect", 2, "C"), phase("passive wait", 1, "W"), phase("throttled", 4, "T"),
        F("sending targeted hello", "flag", "b2c9222", "send-targeted", hint="t"), F("VPLS", "flag", "b2c9223", hint="v"),
        F("passive", "flag", "b2c9227", "passive", hint="p"), F("on demand", "flag", "b2c9228", hint="d"),
    ], name="LDP Neighbor", rows=neighbors, change=saver(ldp.NEIGHBOR), nameval="Transport", nonmovable=1, ordered=1),

    filters("Accept Filter", ldp.ACCEPT, "Accept"), filters("Advertise Filter", ldp.ADVERTISE, "Advertise"),

    T("Local Mapping", "map", (44, 153), mpls.LOCAL, [
        maybe("VRF", "enm", "u2c9401", "vrf", wide=60, values=VRFS, read=lambda row: row.get("vrf") or "main"),
        maybe("Dst. Address", "addr", "m2c9402", "dst-address", wide=120, allow="46/", req=1),
        F("Label", "number", "u2c9403", "label", max=1048576, min=16, values=LABELS, width=60),
        F("Advertised Path", "string", "s2c9421", ro=1, width=120),
        peers("M2c9422", "Peers", read=spaces),
        ENABLE, AUTOMATIC, F("inactive", "flag", "bfe0008", "inactive", hint="I"),
        F("egress", "flag", "b2c9423", "egress", hint="E"), F("gateway", "flag", "b2c9425", hint="G"),
        F("local", "flag", "b2c9424", hint="L"),
    ], name="Local Mapping", rows=local_rows, change=saver(mpls.LOCAL, local_change), nameval="Dst. Address"),

    T("Remote Mapping", "map", (44, 152), mpls.REMOTE, [
        maybe("VRF", "enm", "u2c9301", "vrf", wide=60, values=VRFS, read=lambda row: row.get("vrf") or "main"),
        F("Dst. Address", "addr", "m2c9302", "dst-address", allow="46/", req=1, width=120),
        F("Label", "number", "u2c9304", "label", max=1048576, min=16, values=LABELS, width=60),
        F("Nexthop", "addr", "m2c9303", "nexthop", allow="46", req=1, width=90),
        peers("M2c9321", "Peer", read=spaces),
        F("Path", "string", "s2c9322", "path", ro=1, width=120),
        ENABLE, AUTOMATIC, F("inactive", "flag", "bfe0008", "inactive", hint="I"),
    ], name="Remote Mapping", rows=remote_rows, change=saver(mpls.REMOTE, remote_change), nameval="Dst. Address"),

    T("MPLS Interface", "map", (44, 151), mpls.INTERFACE, [
        F("Interface", "enm", "u2c9701", "interface", values=MEMBERS, width=120),
        maybe("MPLS MTU", "number", "u2c9702", "mpls-mtu", wide=80, max=65535, min=512),
        maybe("Input", "bool", "b2c9703", "input", wide=60),
        REMARK, ENABLE, F("builtin", "flag", "bfe0007", hint="*"),
    ], name="MPLS Interface", rows=interface_rows, change=saver(mpls.INTERFACE, interface_change), nameval="Interface", ordered=1),

    T("MPLS Mangle", "map", (20, 127), MANGLE, [
        F("Chain", "enm", "u1", "chain", values=static("", "forward", "output"), width=50,
          read=lambda row: "forward" if DIRECTION[row["chain"]] == "ingress" else "output"),
        F("Exp", "enm", "u2", "exp", opt=1, width=50, values=static(**{f"n{1 << value}": str(value) for value in range(8)})),
        F("Set Exp", "enm", "u3", "set-exp", opt=1, values=static(*map(str, range(8))), width=50),
        F("Set Mark", "string", "s4", "set-mark", opt=1, values=dynamic(20, 127), width=50,
          read=lambda row: row.get("set-mark") or None),
        F("Packets", "bignumber", "q64", "packets", ro=1, width=50),
        REMARK, ENABLE, F("builtin", "flag", "bfe0007", hint="*"),
        {"name": "Reset Counters", "type": "doit", "cmd": 2}, {"name": "Reset Counters All", "type": "doit", "cmd": 3},
    ], name="MPLS Mangle", change=saver(MANGLE, in_place), run={2: reset("reset-counters"), 3: reset("reset-counters-all")},
        ordered=1),

    T("Forwarding Table", "map", (44, 162), mpls.FORWARD, [
        F("Label", "number", "u2ca201", "label", values=NULLS, width=60),
        F("Type", "enm", "u2ca202", "type", values=static("", "LDP", "VPN", "Traffic Eng.", "VPLS"), width=60),
        F("VRF", "enm", "u2ca207", "vrf", values=VRFS, width=60),
        F("Prefix", "addr", "m2ca208", "prefix", allow="46/", req=1, width=60),
        F("Nexthops", "multi", "M2ca203", "paths", [F("", "tuple", None, None, [
            F("", "enm", "u2ca204", None, [F("", "number")], values=NULLS),
            F("", "tuple", None, None, [F("", "addr", "m2ca205", req=1), F("", "enm", "u2ca206", values=INTERFACES)], separate=1),
        ], separate=1)], width=250, _sep=";"),
        F("TE Sender", "string", "s2ca209", width=60), F("TE Session", "string", "s2ca20a", width=60),
        F("VPLS", "enm", "u2ca20b", opt=1, values=INTERFACES, width=60),
        F("LDP", "flag", "u2ca202", hint="L", val=1), F("VPN", "flag", "u2ca202", hint="P", val=2),
        F("Traffic Eng.", "flag", "u2ca202", hint="T", val=3), F("VPLS", "flag", "u2ca202", hint="V", val=4),
    ], rows=forwarding, ro=1),
], group="MPLS", groupIcon=15, prio=110)

MPLS_SETTINGS = W("Settings", [
    T("MPLS Settings", "item", (44, 161), mpls.SETTINGS, [
        F("Dynamic Label Range", "numberrange", "u2ca101", "dynamic-label-range", highid="u2ca102", max=1048575, min=16),
        F("Propagate TTL", "bool", "b2ca103", "propagate-ttl", inv=1),
        F("Allow Fast Path", "bool", "b2ca104", "allow-fast-path", inv=1, **only(
            "false", "Linux has no separate fast path for labelled packets")),
        LINE,
        F("MPLS Fast Path Packets", "bignumber", "q2ca110", ro=1, read=lambda row: "0"),
        F("MPLS Fast Path Bytes", "bignumber", "q2ca111", ro=1, read=lambda row: "0"),
    ], change=settings, autorefresh=1000),
], group="MPLS")

# ---- pseudowires ----
BRIDGES = dynamic(20, 0, pred=slot("type", number_is(12)))
CARRIED = static(n4="tagged ethernet", n5="raw ethernet", n19="vpls")
CONTROL = static(n0="default", n1="disabled", n2="enabled")
NEEDS = {
    "remote-peer": "Set the LSR ID of the router at the other end",
    "vpls-id": "Set the Cisco Static ID, the number that both ends use for this wire",
}
SERVICE_NEEDS = {
    "name": "Set a name", "bridge": "Choose the bridge that the wires of this service join",
    "route-distinguisher": "Set a route distinguisher", "site-id": "Set the site ID of this router",
    "import-route-targets": "Set the import route targets", "export-route-targets": "Set the export route targets",
}


def numbered(value, attrs):
    if value:
        raise ValueError("LDP tells wires apart by a plain number here. Set the Cisco Static ID on both ends")


def bridging(attrs):
    if attrs.get("bridge-horizon") == "none":
        attrs["bridge-horizon"] = "0"
    for key, empty in (("bridge-pvid", "0"), ("bridge-horizon", "1"), ("bridge-cost", "0")):
        if attrs.get(key) == "":
            attrs[key] = empty


def wire(verb, attrs, row):
    attrs, menu = dict(attrs), (row or {}).get("_from_menu", vpls.PATH)
    if row and on(row.get("dynamic")):
        raise ValueError("BGP made this wire. Change its BGP VPLS entry")
    if verb in ("add", "set"):
        bridging(attrs)
        old = row or {}
        was, told = str(old.get("mtu", 1500)), str(attrs.get("pw-l2mtu", old.get("pw-l2mtu", 1500)))
        size = str(attrs.get("mtu", was)) or "1500"
        if menu == vpls.PATH and size.isdecimal() and int(size) > 1500 and (told == "" or told == "1500" and size != was):
            # The other end hears of 1500 bytes until somebody says something else, as from the original.
            attrs["pw-l2mtu"] = "1500"
    if verb == "add":
        for key, sentence in NEEDS.items():
            if not attrs.get(key):
                raise ValueError(sentence)
        attrs.setdefault("disabled", "false")
    if menu == vpls.PATH:
        made = call(menu, verb, {**({".id": ref(row)} if row else {}), **attrs})
        return {**made, ".id": wire_id(made)} if verb == "add" else made
    return switched_saver(menu)(verb, attrs, row)


def wire_id(row):
    from openros_winbox_vpn_data import fixed
    return fixed(vpls.PATH, row[".id"])


def service(verb, attrs, row):
    if verb in ("add", "set"):
        bridging(attrs)
        attrs.pop("bridge-horizon", None)
    if verb != "add":
        return
    for key, sentence in SERVICE_NEEDS.items():
        if not attrs.get(key):
            raise ValueError(sentence)
    # The labels that this router gives out for the service. The last free block is the farthest from those of LDP.
    size = int(attrs.get("block-size", bgp.DEFAULTS[bgp.SERVICE]["block-size"]))
    last = call(mpls.SETTINGS)[0].get("platform-labels") or mpls.LAST
    taken = [range(other["label-base"], other["label-base"] + other["block-size"]) for other in call(bgp.SERVICE)]
    base = next((low for low in range(int(last) - size, 15, -size)
                 if not any(low < block.stop and block.start < low + size for block in taken)), None)
    if base is None:
        raise ValueError("The label table has no room for this service")
    attrs["label-base"] = str(base)


def shared(cost, horizon=None):
    """Fields of the bridge port and the encapsulation, which a wire and a BGP service have in common."""
    return [maybe("Bridge", "enm", "u2c9a07", "bridge", wide=80, values=BRIDGES),
            maybe("Bridge Cost", "number", "u2c9a08", "bridge-cost", **cost),
            maybe("Bridge Horizon", "number", "u2c9a09", "bridge-horizon", wide=horizon, values=static("none"),
                  read=lambda row: str(row["bridge-horizon"] or "none") if "bridge-horizon" in row else None),
            maybe("Bridge PVID", "number", "u2c9a0a", "bridge-pvid", max=4094, min=1, read=lambda row: row.get("bridge-pvid") or None),
            LINE]


def encapsulation(kind):
    return [maybe("PW Type", "enm", "u2c9a05", "pw-type", values=CARRIED, **only(
                kind, "The wire carries whole Ethernet frames as they are. No other type is available")),
            maybe("PW L2MTU", "number", "u2c9a04", "pw-l2mtu", max=65535, min=32),
            maybe("PW Control Word", "enm", "u2c9a06", "pw-control-word", values=CONTROL, **only(
                "disabled", "The wire has no control word", "default"))]


VPLS = W("VPLS", [
    T("VPLS", "map", None, vpls.PATH, [
        tab("General", combine=1),
        F("MTU", "number", "u10064", "mtu", **{"def": 1500}, max=65535, min=32, override=1),
        F("MAC Address", "macaddr", "r3e9", "mac-address", randomdef=1),
        F("ARP", "enm", "u3ea", "arp", **{"def": 1}, values=static("disabled", "enabled", "proxy-arp", "reply-only", "local-proxy-arp"),
          read=lambda row: row.get("arp") or "enabled"),
        F("ARP Timeout", "interval", "u1003b", "arp-timeout", opt=1, write=lambda text, attrs: attrs.update({
            "arp-timeout": "auto" if text in ("", "0s") else text}),
          read=lambda row: None if row.get("arp-timeout") in (None, "auto") else row["arp-timeout"]),
        LINE,
        F("Remote Peer", "addr", "m2c9a01", "remote-peer", allow="46v", req=1, width=90),
        maybe("VPLS ID", "addr", "m2c9a02", "vpls-id-text", wide=80, allow="R", req=1, read=lambda row: None, write=numbered),
        maybe("Cisco Static ID", "number", "u2c9a03", "vpls-id", wide=60),
        tab("VPLS"),
        *shared({"max": 200000000, "min": 1}), *encapsulation("raw-ethernet"),
        LINE,
        F("BGP VPLS", "enm", "u2c9a22", "bgp-vpls", ro=1, values=dynamic(44, 160), width=100),
        F("BGP VPLS Prefix", "string", "s2c9a27", "bgp-vpls-prefix", ro=1),
        tab("Status", combine=1),
        F("Remote Label", "number", "u2c9a23", "remote-label", opt=1, ro=1),
        F("Local Label", "number", "u2c9a24", "local-label", opt=1, ro=1),
        F("Remote Status", "set", "u2c9a26", ro=1, values=static(
            "", "not forwarding", "attachment circuit rx fault", "attachment circuit tx fault", "pw rx fault", "pw tx fault")),
        F("Remote Group", "number", "u2c9a25", "remote-group", opt=1, ro=1),
        F("BGP signaled", "flag", "u2c9a21", "dynamic", band=2, hint="B", val=1),
        F("Cisco BGP signaled", "flag", "u2c9a21", band=2, hint="C", val=2),
        F("TE Tunnel", "number", "u2c9a28", opt=1, ro=1, values=dynamic(44, 157)),
    ], name="Interface", rows=wires, change=wire, ident="interface", inherit="iface", prefix="vpls", typevalue=47),

    T("BGP VPLS", "map", (44, 160), bgp.SERVICE, [
        maybe("Name", "string", "sfe0010", "name", wide=60),
        maybe("VRF", "enm", "u2ca001", "vrf", wide=60, values=VRFS, **main_table("BGP VPLS")),
        maybe("Route Distinguisher", "addr", "m2ca002", "route-distinguisher", wide=80, allow="R", req=1),
        maybe("Site ID", "number", "u2ca003", "site-id", wide=60, max=65535),
        maybe("Cisco ID", "addr", "m2ca004", wide=60, allow="4R", req=1),
        F("Import Route Targets", "multi", "M2ca005", "import-route-targets", [F("", "addr", allow="R", req=1)], opt=1, width=80),
        F("Export Route Targets", "multi", "M2ca006", "export-route-targets", [F("", "addr", allow="R", req=1)], opt=1, width=80),
        maybe("Local Pref.", "number", "u2ca005", "local-pref"),
        LINE,
        *shared({"wide": 80}, 80), *encapsulation("vpls"),
        REMARK, ENABLE,
        F("inactive", "flag", "bfe0008", "state", hint="I",
          read=lambda row: not on(row.get("disabled")) and not int(row.get("forwarding") or 0)),
    ], name="BGP VPLS", change=switched_saver(bgp.SERVICE, prepare=service), autorefresh=1000, nameval="Name", nonmovable=1,
        ordered=1, refreshfilter=32),
], group="MPLS", prio=110)
