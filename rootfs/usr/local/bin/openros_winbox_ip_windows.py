# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox windows of the IP menu: addresses, routes, name service and the small network services."""
import ipaddress
import re
import threading
import zlib
from pathlib import Path

from openros_winbox_forms import (ABOUT, AUTOMATIC, BROKEN, ENABLE, INTERFACES, LINE, REMARK, F, S, T, W, default, duration,
                                  dynamic, fill, negated, optional, pair, seconds, static, tab, text, Names)

VRFS, LISTS, TABLES, CERTIFICATES = dynamic(20, 101), dynamic(20, 90), dynamic(44, 20), dynamic(19, 1)
FILES = dynamic(72, 5)
PRESET = {"type": "preset"}
YES = {"true", "yes"}
POLL = 0xFE0010


# ---- menus behind the tabs ----
def listed(menu):
    from openros_management import execute
    return execute(menu + "/print", {}, encrypted=True)[0]


def edited(menu, verb, attrs, row=None):
    from openros_management import execute
    if row is not None:
        attrs = {".id": row[".id"], **attrs}
    return execute(menu + "/" + verb, attrs, encrypted=True)[1]


def settled(menu):
    """A settings dialog sends every field it shows. Only what differs from the router's own values is a change."""
    def change(verb, attrs, row):
        if verb != "set":
            return edited(menu, verb, attrs)
        now = listed(menu)[0]
        attrs = {key: value for key, value in attrs.items() if text(now.get(key)) != value}
        return edited(menu, verb, attrs) if attrs else {}
    return change


def lans():
    """The first private IPv4 address of each interface, for menus that serve chosen local networks only."""
    found = {}
    for row in listed("ip/address"):
        address = ipaddress.IPv4Interface(row["address"])
        if address.is_private and not address.is_loopback and not address.is_link_local and text(row.get("disabled")) not in YES:
            found.setdefault(row["interface"], address)
    return found


def fixed(name, kind, id, c=None, *, show=None, allow=(), **attrs):
    """A field that has no property behind it. show is what the router always does, if it can be told. Any
    other value is refused, so that nothing is accepted and then not done."""
    fine = {"", *([show] if show is not None else []), *allow}

    def write(value, _):
        if value not in fine:
            raise ValueError(f"{name} cannot be changed on OpenROS yet")
    return F(name, kind, id, None, c, read=lambda row: show, write=write, **attrs)


# What a list field sends as an empty list. An empty text would leave the field out.
NONE_LISTED = ","


def moment(name, id, key, **attrs):
    """A time in thousandths of a second that the client shows in seconds."""
    def write(value, attrs_):
        attrs_[key] = duration(float(value)) if value else ""
    return F(name, "fixedpoint", id, key, read=lambda row: f"{seconds(row[key]):g}" if row.get(key) else None,
             write=write, scale=1000, postfix="s", **attrs)


def kibibytes(name, kind, id, key, c=None, **attrs):
    """A size the menu keeps in bytes and the client shows in KiB."""
    def write(value, attrs_):
        attrs_[key] = str(int(value) * 1024) if value.isdecimal() else value
    return F(name, kind, id, key, c, read=lambda row: text(int(row[key]) // 1024) if text(row.get(key)).isdecimal() else None,
             write=write, postfix="KiB", **attrs)


def whole(name, id, key, **attrs):
    """A time the menu keeps as a number of seconds."""
    return F(name, "interval", id, key, read=lambda row: text(row.get(key)),
             write=lambda value, attrs_: attrs_.__setitem__(key, str(int(seconds(value))) if value else ""), **attrs)


def either(name, v4, v6, key, *, network=True, **attrs):
    """An address or network of either family. Each family has its own identifiers."""
    kinds = ([F("", "network", v4[0], maskid=v4[1], range=1), F("", "network6", v6[0], maskid=v6[1], deflen=0)] if network
             else [F("", "ipaddr", v4), F("", "ip6addr", v6)])
    return F(name, "union", None, key, kinds, single=1, **attrs)


# ---- routes ----
KINDS = {"connect": 2, "static": 3, "boot": 3, "rip": 4, "ospf": 6, "bgp": 8, "vpn": 9, "dhcp": 10, "ra": 25, "isis": 26, "187": 26}
AFI = static("bad", "ip", "ipv6", "l2vpn", "vpnv4", "vpnv6", "l2vpn cisco", "mip4", "mip6", "link")
OSPF = static("intra area", "inter area", "external type 1", "external type 2", "nssa external type 1", "nssa external type 2")
DETAILS = ("rpki", "aggregator", "as-path", "cluster-list", "communities", "ext-communities", "large-communities",
           "originator-id", "bgp-weight", "local-pref", "igp-metric", "bgp-med", "atomic-aggregate", "origin", "route-tag",
           "ospf-metric", "ospf-type", "isis-metric", "isis-type", "out-label", "route-cost", "offloaded", "metric")


def _described(row, kind):
    """The values both families share."""
    active, disabled = text(row.get("active")) in YES, text(row.get("disabled")) in YES
    waits = not active and text(row.get("inactive")) not in YES
    row["contribution"] = "" if disabled else "active" if active else "best candidate" if waits else "unreachable"
    row["kind"] = KINDS.get(kind, "")
    row["status-flag"] = "4294967295" if disabled else "4" if active else "1"
    row["belongs-to"] = {"connect": "connected", "boot": "static", "ra": "slaac", "187": "isis"}.get(kind, kind)
    return row


def routes():
    """Both families in one table, as the original keeps them."""
    details = {}
    for row in listed("ip/route/routes"):
        details.setdefault((row["dst-address"], row["routing-table"]), []).append(row)
    rows = []
    for row in listed("ip/route"):
        kind = next((name for name in ("connect", "static", "dhcp") if row.get(name) == "true"), "")
        found = details.get((row["dst-address"], row.get("routing-table")), [])
        more = next((r for r in found if row.get("gateway") in (r.get("gateway"), r.get("interface"))), found[0] if found else {})
        extra = {key: more[key] for key in DETAILS if more.get(key) not in (None, "")}
        rows.append(_described({**extra, **row, "rtype": "2", "afi": "ip", "ecmp": row.get("ecmp") == "true"},
                               kind or more.get("belongs-to", "")))
    for row in listed("ipv6/route"):
        kernel = row.get("belongs-to") == "kernel"
        kind = "connect" if kernel and not row.get("gateway") else row.get("belongs-to", "")
        dynamic_ = text(row.get("dynamic")) in YES
        gateway = row.get("gateway") or ""
        # The backend keeps gateway and interface apart. One field shows both.
        device = row.get("interface") or ""
        shown = {".id": f"*{0x40000000 | zlib.crc32(row['.id'].encode()) >> 4:X}", "_ref": row[".id"], "rtype": "3", "afi": "ipv6",
                 "dst-address": row["dst-address"], "gateway": gateway + ("%" + device if gateway and device else "") or device,
                 "immediate-gw": row.get("immediate-gateway"), "routing-table": row.get("routing-table"),
                 "distance": row.get("distance"), "pref-src": row.get("pref-source"), "dynamic": dynamic_,
                 "active": row.get("active"),
                 "inactive": not row.get("active") and not row.get("disabled") and not row.get("candidate"),
                 "disabled": row.get("disabled"), "comment": row.get("comment"), "blackhole": row.get("blackhole") or "",
                 "ecmp": row.get("ecmp")}
        if not dynamic_:
            shown.update({key: row.get(key) for key in ("scope", "target-scope", "check-gateway")})
        rows.append(_described(shown, kind))
    return rows


def _family(value):
    """4 or 6 for an address with whatever follows it, 0 for a device."""
    try:
        return ipaddress.ip_address(re.split(r"[/%@]", value)[0]).version
    except ValueError:
        return 0


def route_change(verb, attrs, row):
    if row is not None and row.get("rtype") == "2" or row is None and _family(attrs.get("dst-address", "")) != 6 \
            and _family(attrs.get("gateway", "")) != 6:
        return edited("ip/route", verb, attrs, row)
    if row is None and "dst-address" not in attrs:
        attrs["dst-address"] = "::/0"
    if row is not None and text(row.get("dynamic")) in YES:
        raise ValueError("This route belongs to the router. Change what created it")
    if "gateway" in attrs:
        gateway, _, device = attrs["gateway"].partition("%")
        if not _family(gateway):
            gateway, device = "", gateway
        attrs["gateway"], attrs["interface"] = gateway, device
        if verb == "add":
            attrs = {key: value for key, value in attrs.items() if value != ""}
    if attrs.pop("vrf-interface", ""):
        raise ValueError("VRF Interface is not available for IPv6 routes on OpenROS yet")
    if "pref-src" in attrs:
        attrs["pref-source"] = attrs.pop("pref-src")
    if attrs.get("distance") == "" and verb == "set":
        attrs["distance"] = "1"
    from openros_winbox_objects import number
    result = edited("ipv6/route", verb, attrs, row and {".id": row["_ref"]})
    if verb != "add":
        return result
    new = next((r[".id"] for r in routes() if r.get("rtype") == "3" and r["dst-address"] == _prefix(attrs["dst-address"])
                and r.get("dynamic") is False), None)
    return {".id": new} if new and number(new) else result


def _prefix(value):
    return str(ipaddress.ip_network(value, strict=False))


def _only(kind, value):
    """Leaves out a condition's tab for routes of another protocol."""
    return {"name": kind, "type": "cond", "hidedynamicly": 1, "c": [{"on": "type", "pred": value}]}


ROUTES = W("Routes", [
    T("All Routes", "map", (44, 21), name="Route", rows=routes, change=route_change, generic="route", typeon="rtype", hide=1,
      nonpublic=1, refetchonchange=1, maxobjs=10000,
      maxobjsmsg="Only a part of the routes is shown. Filter by destination to see others.", colors=[{"color": "#4040ff", "on": "inactive"}],
      nameval={"type": "concat", "first": "Dst. Address", "second": "Gateway", "sep": "->"}, c=[
          F("rtype", "number", "u81", "rtype", nonpublic=1, ro=1),
          F("active", "number", "u22", "status-flag", nonpublic=1, ro=1),
          F("type", "number", "u112", "kind", nonpublic=1, ro=1),
          tab("General"),
          F("Dst. Address", "addr", "m105", "dst-address", allow="46i", req=1, nonpublic=1, width=100),
          F("Gateway", "addr", "m10d", "gateway", allow="46i", req=1, nonpublic=1, width=300),
          AUTOMATIC, ENABLE, REMARK,
          F("", "numflag", "u22", **{"def": 0xFFFFFFFF, "c": {}}),
          F("", "numflag", "u112"),
          F("Hw Offloaded", "flag", "b244", "offloaded", hint="H"),
          F("ECMP", "flag", "b243", "ecmp", hint="+"),
          F("inactive", "flag", "bfe0008", "inactive", hint="I"),
          {"name": "inactive", "type": "cond", "c": [
              {"on": "enable", "pred": {"type": "bool", "value": 1}}, {"on": "inactive", "pred": {"type": "bool", "value": 0}},
              {"on": "active", "pred": {"type": "not", "pred": {"type": "number", "value": [4]}}}]},
      ]),
    T("Routes", "map", None, inherit="route", typevalue=2, c=[
        tab("General", combine=1),
        F("Dst. Address", "addr", "m105", "dst-address", allow="4v/", hardfilter=1, override=1, req=1, width=100),
        F("Gateway", "addr", "m10d", "gateway", allow="46iv", override=1, width=300),
        F("Immediate Gateway", "hyperlink", "u21", "immediate-gw", path=[44, 16], opt=1),
        F("Local Address", "addr", "m12f", "local-address", allow="4iv", req=1, ro=1),
        LINE,
        F("Check Gateway", "opt", None, "check-gateway", [
            F("", "enm", "u10a", values=static("none", "arp", "ping", "bfd"), **{"def": 2})], hide=1),
        F("Suppress Hw Offload", "bool", "b245", on="crs_prestera"),
        LINE,
        F("Distance", "opt", None, "distance", [F("", "number", "u107", min=1, max=255)], width=60),
        F("Scope", "opt", None, "scope", [F("", "number", "u10c", max=255, **{"def": 30})]),
        F("Target Scope", "opt", None, "target-scope", [F("", "number", "u10b", max=255, **{"def": 10})]),
        LINE,
        F("VRF Interface", "opt", None, "vrf-interface", [F("", "enm", "u111", values=INTERFACES)]),
        F("Routing Table", "enm", "u4f", "routing-table", values=TABLES, width=80),
        F("Pref. Source", "opt", None, "pref-src", [F("", "addr", "m106", allow="4", req=1)], width=80),
        LINE,
        F("Blackhole", "bool", "b109", "blackhole"),
        tab("Status"),
        F("Belongs To", "string", "s128", "belongs-to", ro=1),
        F("AFI", "enm", "u29", "afi", values=AFI, opt=1, ro=1),
        F("Contribution", "enm", "u22", "contribution", opt=1, ro=1,
          values=static("filtered", "unreachable", "candidate", "best candidate", "active")),
        LINE,
        F("Route Cost", "bigdecimal", "q1e", "route-cost", ro=1),
        F("Total Cost", "bigdecimal", "q1d", ro=1),
        F("RPKI", "opt", None, "rpki", [F("", "enm", "u12a", values=static("unknown", "valid", "invalid"))], ro=1),
        tab("BGP", on="bgp"),
        F("Session", "hyperlink", "u2c2029", path=[44, 33]),
        F("Aggregator", "string", "s11c", "aggregator", ro=1),
        F("AS Path", "string", "s115", "as-path", ro=1),
        F("Cluster List", "string", "s11e", "cluster-list", ro=1),
        F("Communities", "multistring", "S11a", "communities", [F()], ro=1),
        F("Ext. Communities", "multistring", "S11b", "ext-communities", [F()], ro=1),
        F("Large Communities", "multistring", "Sfb", "large-communities", [F()], ro=1),
        F("Unknown", "multistring", "S11f", c=[F()], ro=1),
        F("Originator ID", "addr", "m11d", "originator-id", allow="4", req=1, ro=1),
        F("Nexthops", "multi", "M100", c=[F("", "addr", allow="4", req=1)], ro=1),
        F("Out Nexthop", "multi", "Mff", c=[F("", "addr", allow="4iv", req=1)], ro=1),
        F("Weight", "integer", "u119", "bgp-weight", opt=1, ro=1),
        F("Local Pref.", "number", "u117", "local-pref", opt=1, ro=1),
        F("IGP Metric", "bigdecimal", "qfd", "igp-metric", ro=1),
        F("BGP MED", "number", "u116", "bgp-med", opt=1, ro=1),
        F("Atomic Aggregate", "opt", None, "atomic-aggregate", [F("", "bool", "b118")], ro=1),
        F("Origin", "opt", None, "origin", [F("", "enm", "u114", values=static("igp", "egp", "incomplete"))], ro=1),
        tab("RIP", on="rip"),
        F("Route Tag", "number", "u125", "route-tag", opt=1, ro=1),
        F("Metric", "number", "u126", read=lambda row: row.get("metric") if row.get("kind") == 4 else None, opt=1, ro=1),
        tab("OSPF", on="ospf"),
        F("OSPF Metric", "number", "u123", "ospf-metric", opt=1, ro=1),
        F("OSPF Type", "enm", "u124", "ospf-type", values=OSPF, opt=1, ro=1, **{"def": 0xFFFFFFFF}),
        tab("MPLS", on="mpls"),
        F("Label", "opt", c=[F("", "number", "u238")], ro=1),
        F("In Label", "opt", c=[F("", "number", "u120")], ro=1),
        F("Out Label", "opt", None, "out-label", [F("", "number", "u121")], ro=1),
        LINE,
        F("LDP Peer ID", "opt", c=[F("", "number", "u190")], ro=1),
        F("LDP Label", "opt", c=[F("", "number", "u191")], ro=1),
        LINE,
        F("VE ID", "opt", c=[F("", "number", "u235")], ro=1),
        F("VE Block Offset", "opt", c=[F("", "number", "u236")], ro=1),
        F("VE Block Size", "opt", c=[F("", "number", "u237")], ro=1),
        tab("ISIS", on="isis"),
        F("ISIS Type", "enm", "u130", "isis-type", values=static("l1", "l2", "l1-inter", "l1-ext", "l2-ext", "l2-inter-ext"), ro=1),
        F("ISIS Metric", "number", "u131", "isis-metric", ro=1),
        {"type": "filter", "filteron": "Routing Table", "values": TABLES},
        _only("isis", {"type": "number", "value": [26]}), _only("rip", {"type": "number", "value": [4]}),
        _only("ospf", {"type": "number", "value": [6]}), _only("bgp", {"type": "number", "value": [8]}),
        _only("mpls", {"type": "or", "pred": [{"type": "number", "value": [14]}, {"type": "number", "value": [13]},
                                              {"type": "number", "value": [21]}]}),
        {"name": "crs_prestera", "type": "cond", "hide": 1, "c": [{"pred": {"type": "syscap", "value": 53}}]},
    ]),
], group="IP", prio=110)

ROUTES6 = W("Routes", [
    T("Routes6", "map", None, inherit="route", typevalue=3, c=[
        tab("General", combine=1),
        F("Dst. Address", "addr", "m105", "dst-address", allow="6iv/", hardfilter=1, override=1, req=1, width=150),
        F("Gateway", "addr", "m10d", "gateway", allow="6iv", override=1, width=300),
        F("Pref. Source", "addr", "m106", "pref-src", allow="6", width=300),
        F("Immediate Gateway", "multi", "M108", "immediate-gw", [F("", "addr", allow="6iv", req=1)], ro=1),
        LINE,
        F("Check Gateway", "opt", None, "check-gateway", [
            F("", "enm", "u10a", values=static(n1="arp", n2="ping", n3="bfd"), **{"def": 2})], hide=1),
        F("Suppress Hw Offload", "bool", "b245", on="crs_prestera"),
        F("Blackhole", "bool", "b109", "blackhole"),
        LINE,
        F("Distance", "opt", None, "distance", [F("", "number", "u107", min=1, max=255)], width=60),
        F("Scope", "opt", None, "scope", [F("", "number", "u10c", max=255, **{"def": 30})]),
        F("Target Scope", "opt", None, "target-scope", [F("", "number", "u10b", max=255, **{"def": 10})]),
        F("VRF Interface", "opt", None, "vrf-interface", [F("", "enm", "u111", values=INTERFACES)]),
        F("Routing Table", "enm", "u4f", "routing-table", values=TABLES),
        LINE,
        F("MTU", "number", "u239", opt=1, ro=1),
        F("Hoplimit", "number", "u23a", opt=1, ro=1),
        tab("RIP", on="rip"),
        F("Route Tag", "number", "u125", "route-tag", opt=1, ro=1),
        F("RIP Metric", "number", "u126", read=lambda row: row.get("metric") if row.get("kind") == 4 else None, opt=1, ro=1),
        tab("OSPF", on="ospf"),
        F("OSPF Metric", "number", "u123", "ospf-metric", opt=1, ro=1),
        F("OSPF Type", "enm", "u124", "ospf-type", values=OSPF, opt=1, ro=1, **{"def": 0xFFFFFFFF}),
        {"type": "filter", "filteron": "Routing Table", "values": TABLES},
        _only("rip", {"type": "number", "value": [4]}), _only("ospf", {"type": "number", "value": [6]}),
        _only("isis", {"type": "number", "value": [26]}), _only("bgp", {"type": "number", "value": [8]}),
        {"name": "crs_prestera", "type": "cond", "hide": 1, "c": [{"pred": {"type": "syscap", "value": 53}}]},
    ]),
], group="IPv6", prio=110)
# The letter each state and each source of a route has in the list.
for _flag, _letters in ((ROUTES["c"][0]["c"][9], {0: "filtered F", 1: "unreachable U", 4: "active A"}),
                        (ROUTES["c"][0]["c"][10], {
                            2: "connect C", 3: "static S", 4: "RIP r", 6: "OSPF o", 7: "BGP NET n", 8: "BGP b", 9: "VPN v",
                            10: "DHCP d", 13: "LDP Mapping l", 14: "LDP Address a", 20: "Modem m", 21: "BGP MPLS VPN y",
                            25: "SLAAC g", 26: "ISIS i", 27: "EVPN e"})):
    _flag["c"] = {str(number): words.rsplit(" ", 1) for number, words in _letters.items()}


# ---- neighbors by address ----
def arp_rows():
    rows = []
    for row in listed("ip/arp"):
        states = row.get("status")
        states = states if isinstance(states, list) else [states or ""]
        rows.append({**row, "status": ",".join(states).lower(), "vrf": "main", "complete": bool(row.get("mac-address"))})
    return rows


def arp_change(verb, attrs, row):
    if verb == "set" and text(row.get("dynamic")) in YES:
        raise ValueError("This entry was learned. Make it static first")
    return edited("ip/arp", verb, attrs, row)


def shortcut(name, group, window, *links):
    """An entry of the context menu that opens another window with values of this row."""
    return F(name, "contextmenu", autostart=1, group=group, open=window[0], tab=window[1],
             link=[dict(link) if isinstance(link, dict) else {"dst": link[0], "src": link[1]} for link in links])


def reach(address="IP Address"):
    ping, telnet = ("Ping", "Ping"), ("Telnet", "Telnet")

    def kind(value):
        return {"conv": "put", "dst": "Type", "val": value}
    return [shortcut("Ping", "Tools", ping, ("Ping To", address)), shortcut("MAC Ping", "Tools", ping, ("Ping To", "MAC Address")),
            shortcut("Telnet", "Tools", telnet, kind(1), ("Address", address)),
            shortcut("MAC Telnet", "Tools", telnet, kind(3), ("MAC Address", "MAC Address")),
            shortcut("Torch", "Tools", ("Torch", "Torch"), ("Interface", "Interface"),
                     {"conv": "u32_network", "dst": "Src. Address", "src": address},
                     {"bool": 1, "conv": "put", "dst": "MAC Protocol ", "val": 0})]


ARP = W("ARP", [T("ARP List", "map", (20, 8), "ip/arp", name="ARP", rows=arp_rows, change=arp_change, autorefresh=5000,
                  nameval="IP Address", refetchonchange=1, c=[
    F("IP Address", "ipaddr", "u1", "address", zeroinvalid=1, width=110),
    optional("MAC Address", "b7", F("", "macaddr", "r2"), "mac-address", width=130),
    F("Interface", "enm", "u3", "interface", values=INTERFACES, width=100),
    F("VRF", "enm", "ua", "vrf", values=VRFS, ro=1, width=90),
    F("Bridge Port", "lookup", path=[16, 3], dst="MAC Address", src="MAC Address", val="Interface", ro=1, width=80),
    F("Host Name", "lookup", path=[23, 1], dst="Active MAC Address", src="MAC Address", val="Active Host Name", ro=1, width=120),
    LINE,
    F("Published", "bool", "b5", "published"),
    F("Status", "string", "s9", "status", opt=1, ro=1, width=100),
    ENABLE, REMARK, ABOUT, BROKEN, AUTOMATIC,
    F("published", "flag", "b5", "published", hint="P", nofilter=1),
    F("complete", "flag", "b6", "complete", hint="C"),
    fixed("DHCP", "flag", "b4", show="false", hint="H"),
    shortcut("Make Static", "IP", ("ARP", "ARP List"), ("IP Address", "IP Address"), ("MAC Address", "MAC Address"),
             ("Interface", "Interface")),
    *reach(),
])], group="IP")


# ---- name service ----
RECORDS = {1: "A", 2: "NS", 3: "MD", 4: "MF", 5: "CNAME", 6: "SOA", 7: "MB", 8: "MG", 9: "MR", 10: "NULL", 11: "WKS",
           12: "PTR", 13: "HINFO", 14: "MINFO", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV"}
KEPT = {**{number: RECORDS[number] for number in (1, 2, 5, 15, 16, 28, 33)}, 65280: "FWD", 65281: "NXDOMAIN"}


def numbered(names):
    return {"type": "static", "map": {str(number): name for number, name in names.items()}}


def of_kind(*kinds, part=None):
    """The data of a cached record for the field that holds records of these kinds."""
    def read(row):
        if row.get("type") not in kinds:
            return None
        data = text(row.get("data"))
        return data if part is None else (data.split(" ") + ["", ""])[part]
    return read


def _adlists(row):
    """The chosen list, or every one that is in use: the buttons of the table work without a choice."""
    rows = [row] if row else [one for one in listed("ip/dns/adlist") if text(one.get("disabled")) not in YES]
    if not rows:
        raise ValueError("There is no adlist in use")
    return rows


def adlists():
    """With the reason above a list that could not be read."""
    return [{**row, ".about": text(row.get("problem"))} for row in listed("ip/dns/adlist")]


def pause_adlist(request, reply, row):
    from openros_resolver import change
    seconds_ = request.get(1) if request.has(1) else 0
    if not 0 <= seconds_ <= 7 * 86400:
        raise ValueError("Pause Duration can be up to seven days")
    for one in _adlists(row):
        change("ip/dns/adlist", "pause", {".id": one[".id"], "pause-duration": seconds_})


def reload_adlist(request, reply, row):
    for one in _adlists(row):
        edited("ip/dns/adlist", "reload", {}, one)


def record_change(verb, attrs, row):
    """The dialog has a pane for each type of record and also sends what the panes it does not show hold."""
    from openros_dns_static import DATA, FIELDS
    kind = attrs.get("type") or (row or {}).get("type", "A")
    return edited("ip/dns/static", verb, {key: value for key, value in attrs.items()
                                          if key not in DATA or key in FIELDS.get(kind, ())}, row)


UNTIL_NEW = {"name": "newfileman", "type": "cond", "hide": 1, "c": [{"pred": {"type": "supportmsgid"}}]}
UNTIL_OLD = {"name": "oldfileman", "type": "cond", "hide": 1, "c": [{"pred": {"type": "not", "pred": {"type": "supportmsgid"}}}]}


def file_field(name, id, key, slot, **attrs):
    """The name of a file or folder. Older clients browse another table, so the field exists once for each."""
    def source(path):
        pred = {} if slot is None else {"pred": {"type": "slot", "pred": {"type": "number", "value": [slot]}, "slot": "type"}}
        return dynamic(*path, **pred)
    return [F("Old " + name, "string", id, key, title=name, on="oldfileman", values=source((72,)), **attrs),
            F(name, "string", id, key, on="newfileman", values=source((72, 5)), **attrs)]


DNS = W("DNS", [
    T("Settings", "item", (14, 2), "ip/dns", name="DNS Settings", change=settled("ip/dns"), autorefresh=3000, c=[
        F("Servers", "multi", "Ma", "servers", [F("", "addr", allow="46v", req=1)]),
        F("Dynamic Servers", "multi", "Mb", "dynamic-servers", [F("", "addr", allow="46v", req=1)], ro=1),
        LINE,
        F("Use DoH Server", "string", "s10", "use-doh-server", opt=1),
        F("Verify DoH Certificate", "bool", "b11", "verify-doh-cert", on="doh"),
        F("DoH Max Server Connections", "number", "u12", "doh-max-server-connections", on="doh"),
        F("DoH Max Concurrent Queries", "number", "u13", "doh-max-concurrent-queries", on="doh"),
        moment("DoH Timeout", "u14", "doh-timeout", on="doh"),
        LINE,
        F("mDNS Repeater Interfaces", "multinumber", "U17", "mdns-repeat-ifaces", [F("", "enm", values=INTERFACES, **{"def": 0})]),
        LINE,
        F("Allow Remote Requests", "bool", "b3", "allow-remote-requests"),
        F("VRF", "enm", "u16", "vrf", values=VRFS),
        F("Max UDP Packet Size", "number", "u9", "max-udp-packet-size", min=50, max=65507, **{"def": 4096}),
        LINE,
        moment("Query Server Timeout", "uc", "query-server-timeout"),
        moment("Query Total Timeout", "ud", "query-total-timeout"),
        LINE,
        F("Max. Concurrent Queries", "number", "ue", "max-concurrent-queries"),
        F("Max. Concurrent TCP Sessions", "number", "uf", "max-concurrent-tcp-sessions"),
        LINE,
        F("Cache Size", "number", "u4", "cache-size", min=64, postfix="KiB", **{"def": 2048}),
        F("Cache Max TTL", "interval", "u6", "cache-max-ttl"),
        F("Cache Used", "number", "u5", "cache-used", postfix="KiB", ro=1),
        LINE,
        F("Address List Extra Time", "interval", "u15", "address-list-extra-time", opt=1),
        {"name": "doh", "type": "cond", "hidedynamicly": 1,
         "c": [{"on": "Use DoH Server", "pred": {"type": "not", "pred": {"type": "string", "value": ""}}}]},
    ]),
    T("Static", "map", (14, 3), "ip/dns/static", name="DNS Static Entry", fulltitle="DNS Static", nameval="Name", ordered=1,
      change=record_change, c=[
        F("Name", "string", "s1", "name", width=100),
        F("Regexp", "string", "s16", "regexp", width=100),
        F("Type", "enm", "u17", "type", values=numbered(KEPT), alias={name: name for name in KEPT.values()}, width=65, **{"def": 1}),
        {"name": "Value", "type": "columnalias", "width": 100},
        F("TTL", "interval", "u4", "ttl", on="notfwd", postfix="s", width=95, **{"def": 86400}),
        F("Match Subdomain", "bool", "b23", "match-subdomain", read=lambda row: text(row.get("match-subdomain")) or "false"),
        F("Address List", "string", "s24", "address-list", opt=1),
        LINE,
        {"type": "deck", "selon": "Type", "panes": [
            {"vals": [1], "c": [F("Address", "ipaddr", "u5", "address", zeroinvalid=1)]},
            {"vals": [28], "c": [F("IPv6 Address", "ip6addr", "a13", "address", zeroinvalid=1)]},
            {"vals": [2], "c": [F("NS", "string", "s1f", "ns", min=1)]},
            {"vals": [5], "c": [F("CName", "string", "s1d", "cname", min=1)]},
            {"vals": [15], "c": [F("MX Preference", "number", "u9", "mx-preference", max=65535),
                                 F("MX Exchange", "string", "sa", "mx-exchange", min=1)]},
            {"vals": [16], "c": [F("Text", "string", "s1e", "text")]},
            {"vals": [33], "c": [F("Srv. Priority", "number", "u19", "srv-priority"), F("Srv. Weight", "number", "u1a", "srv-weight"),
                                 F("Srv. Port", "number", "u1b", "srv-port"), F("Srv. Target", "string", "s1c", "srv-target", min=1)]},
            {"vals": [65280], "c": [F("Forward To", "union", None, "forward-to", [
                F("", "ipaddr", "u20", opt=1), F("", "ip6addr", "a21", opt=1, zeroinvalid=1),
                F("", "enm", "u25", opt=1, values=dynamic(14, 6)), F("", "string", "s22", opt=1)], single=1, opt=1)]},
        ]},
        F("Value", "union", c=[
            F("", "ipaddr", "u5", opt=1, ro=1), F("", "ip6addr", "a13", opt=1, ro=1), F("", "string", "s1f", opt=1, ro=1),
            F("", "string", "s1d", opt=1, ro=1), F("", "string", "s1e", opt=1, ro=1), F("", "ipaddr", "u20", opt=1, ro=1),
            F("", "ip6addr", "a21", opt=1, ro=1), F("", "string", "s22", opt=1, ro=1),
            F("", "enm", "u25", opt=1, ro=1, values=dynamic(14, 6))], nonpublic=1, opt=1, ro=1, single=1),
        ENABLE, REMARK, AUTOMATIC, ABOUT,
        {"name": "notfwd", "type": "cond", "hidedynamicly": 1,
         "c": [{"on": "Type", "pred": {"type": "not", "pred": {"type": "number", "value": [65280]}}}]},
    ]),
    T("Cache", "map", (14, 1), "ip/dns/cache", name="DNS Entry", fulltitle="DNS Cache", nameval="Name", autorefresh=3000, ro=1,
      run={1: "flush-cache"}, c=[
          F("Name", "string", "s1", "name", ro=1, width=150),
          F("Type", "enm", "u2", "type", values=numbered(RECORDS), opt=1, ro=1, width=50),
          F("Data", "union", c=[
              F("", "ipaddr", "u5", read=of_kind("A")), F("", "ip6addr", "a13", read=of_kind("AAAA")),
              F("", "string", "s6", read=of_kind("CNAME", "NS", "PTR")),
              F("", "tuple", c=[F("", "string", "s7", read=of_kind("SOA", part=0)), F("", "string", "s8", read=of_kind("SOA", part=1))]),
              F("", "tuple", c=[F("", "number", "u9", read=of_kind("MX", part=0)), F("", "string", "sa", read=of_kind("MX", part=1))]),
              F("", "tuple", c=[F("", "number", "u1b", read=of_kind("SRV", part=2)), F("", "string", "s1c", read=of_kind("SRV", part=3))]),
              F("", "string", "sb", read=of_kind("TXT"))], ro=1, width=130),
          F("TTL", "age", "u4", "ttl", ro=1, width=95),
          F("static", "flag", "b3", read=lambda row: row.get("source") == "static", hint="S"),
          F("negative", "flag", "b14", read=lambda row: row.get("source") == "negative", hint="N"),
          F("Flush Cache", "doit", path=[14, 1], cmd=1, **{"global": 1}),
      ]),
    T("Adlist", "map", (14, 5), "ip/dns/adlist", rows=adlists, name="DNS Adlist Entry", fulltitle="DNS Adlist", autorefresh=3000,
      run={1: pause_adlist, 2: reload_adlist}, c=[
          *file_field("File", "s1", "file", 0, opt=1, width=80),
          F("URL", "string", "s2", "url", opt=1, width=300),
          F("SSL Verify", "bool", "b6", "ssl-verify", width=80),
          F("Match Count", "integer", "u4", "match-count", ro=1, width=80),
          F("Name Count", "integer", "u5", "name-count", ro=1, width=80),
          F("Pause", "doit", path=[14, 5], cmd=1, c=[F("Pause Duration", "interval", "u1")], **{"global": 1}),
          F("Reload", "doit", path=[14, 5], cmd=2),
          ENABLE, ABOUT, UNTIL_NEW, UNTIL_OLD,
      ]),
    T("Forwarders", "map", (14, 6), "ip/dns/forwarders", name="Forwarders", fulltitle="Forwarders", nameval="Name", c=[
        F("Name", "string", "sfe0010", "name", min=1, width=80),
        F("DNS Servers", "multi", "M3", "dns-servers", [F("", "addr", allow="46D", req=1)], width=80),
        F("DoH Servers", "multistring", "S2", "doh-servers", [F()], width=40),
        F("Verify DoH Certificate", "bool", "b4", "verify-doh-certificate", width=40),
        ENABLE, REMARK,
    ]),
], group="IP")

def pool_change(verb, attrs, row):
    from openros_winbox_objects import DUPLICATE, ObjectError
    if "0.0.0.0" in re.split("[,-]", attrs.get("ranges", "")):
        raise ValueError("0.0.0.0 cannot be in a pool")
    name = attrs.get("name")
    if name and name != (row or {}).get("name") and any(pool["name"] == name for pool in listed("ip/pool")):
        raise ObjectError("Another pool has this name", DUPLICATE)
    return edited("ip/pool", verb, attrs, row)


POOL = W("Pool", [
    T("Pools", "map", (84, 2), "ip/pool", name="IP Pool", change=pool_change, nameval="Name", prefix="pool", autorefresh=5000,
      refreshfilter=2, c=[
        F("Name", "string", "sa", "name", min=1, width=100),
        F("Addresses", "multinetwork", "Ub", "ranges", [F("", "network", range=1)], min=1, width=200),
        F("Next Pool", "enm", "uc", "next-pool", values=default(0, "none", dynamic(84, 2)), opt=1, width=100,
          read=lambda row: row.get("next-pool") or "none"),
        F("Total", "integer", "ud", "total", ro=1, width=50),
        F("Used", "integer", "ue", "used", ro=1, width=50),
        F("Available", "integer", "uf", "available", ro=1, width=60),
        REMARK,
    ]),
    T("Used Addresses", "map", (84, 1), "ip/pool/used", name="IP Pool Address", nameval="Address", ro=1, c=[
        F("Pool", "enm", "u1", "pool", values=dynamic(84, 2), width=100),
        F("Address", "ipaddr", "u2", "address", width=100),
        F("Owner", "string", "s3", "owner", width=100),
        F("Info", "string", "s4", "info", width=100),
    ]),
], group="IP")

FOUND_BY = static(n0="CDP", n1="LLDP", n2="MNDP")
CAPABILITIES = static(n0="other", n1="repeater", n2="bridge", n3="wlan-ap", n4="router", n5="telephone",
                      n6="docsis-cable-device", n7="station-only")


def when(name, field, pred):
    return {"name": name, "type": "cond", "hidedynamicly": 1, "c": [{"on": field, "pred": pred}]}


IS_ON = {"type": "bool", "value": 1}

NEIGHBORS = W("Neighbors", [
    T("Neighbors", "map", (10, 1), "ip/neighbor", name="Neighbour", nameval="MAC Address", alias="Identity", autorefresh=2000, ro=1, c=[
        F("Interface", "enm", "u4", "interface", values=INTERFACES, width=100),
        F("IP Address", "ipaddr", "u1", "address", opt=1, ro=1, width=95),
        F("IPv6 Address", "ip6addr", "ae", "address", opt=1, ro=1, width=140),
        F("MAC Address", "macaddr", "r2", "mac-address", width=105),
        F("Identity", "string", "s6", "identity", cols=10, width=60),
        F("Platform", "string", "s8", "platform", cols=10, width=60),
        F("Version", "version", "s7", "version", width=60),
        F("Board Name", "string", "sc", "board-name", width=60),
        F("Interface Name", "string", "sf", "interface-name"),
        F("Software ID", "string", "sb", "software-id"),
        LINE,
        F("Unpacking", "enm", "u5", values=static("none", "simple", "", "uncompress headers", "", "", "", "uncompress all")),
        F("IPv6", "bool", "bd", "ipv6", opt=1, ro=1, width=40),
        F("Age", "number", "u3", "age", postfix="s", width=50),
        F("Uptime", "interval", "ua", "uptime", width=80),
        F("Discovered By", "set", "u16", "discovered-by", values=FOUND_BY),
        F("Running", "multistring", "S19", c=[F()], opt=1),
        F("System Description", "string", "s10", "system-description"),
        F("System Caps", "multibits", "u11", "system-caps", c=[F("", "enm", values=CAPABILITIES)]),
        F("System Caps Enabled", "multibits", "u12", "system-caps-enabled", c=[F("", "enm", values=CAPABILITIES)]),
        *reach(),
    ]),
    T("Discovery Settings", "item", (20, 17), "ip/neighbor/discovery-settings", change=settled("ip/neighbor/discovery-settings"), c=[
        F("haspoeout", "bool", "b12c", nonpublic=1, ro=1), F("isattiny", "bool", "b12f", nonpublic=1, ro=1),
        F("haspoein", "bool", "b12e", nonpublic=1, ro=1), F("hascrsprestera", "bool", "b12d", nonpublic=1, ro=1),
        F("Discovery Interface List", "not", "b34", "discovery-interface-list", [F("Interface", "enm", "u35", values=LISTS)]),
        F("Discover Interval", "interval", "u31", "discover-interval", min=5, max=32767),
        LINE,
        F("LLDP MED", "bool", "b50", "lldp-med"),
        F("LLDP MED Network Policy VLAN", "number", "u36", on="hasmedenabled", max=4094, opt=1, optval=0xFFFFFFFF,
          read=lambda row: {"disabled": str(0xFFFFFFFF)}.get(row["lldp-med-net-policy-vlan"], row["lldp-med-net-policy-vlan"]),
          write=lambda value, attrs: attrs.__setitem__("lldp-med-net-policy-vlan", "disabled" if value in ("", str(0xFFFFFFFF)) else value),
          **{"def": 1}),
        F("LLDP MAC/PHY Configuration/Status", "bool", "b39", "lldp-mac-phy-config"),
        F("LLDP Maximum Frame Size", "bool", "b3a", "lldp-max-frame-size"),
        F("LLDP VLAN Information", "bool", "b3c", "lldp-vlan-info"),
        fixed("LLDP PoE Out Power", "bool", "b3b", show="false", on="haspoeout"),
        fixed("LLDP PoE In Power", "bool", "b53", show="false", on="haspoein"),
        fixed("LLDP DCBX", "bool", "b46", show="false", on="hascrsprestera"),
        LINE,
        F("Protocol", "set", "u37", "protocol", values=FOUND_BY, columns=3, compact=1),
        F("Mode", "enm", "u38", "mode", values=static("tx and rx", "tx only", "rx only")),
        fixed("Dying Gasp", "bool", "b54", show="false"),
        LINE,
        F("Add DNS Entries", "bool", "b4e", "add-dns-entries"),
        F("Add DNS Entries Suffix", "string", "s4f", "add-dns-entries-suffix", on="hasdnsenabled", min=1, max=64),
        {"name": "haspoeout", "type": "cond", "hidedynamicly": 1, "c": [
            {"on": "haspoeout", "pred": IS_ON}, {"on": "isattiny", "pred": {"type": "bool", "value": 0}}]},
        when("haspoein", "haspoein", IS_ON), when("hascrsprestera", "hascrsprestera", IS_ON),
        when("hasmedenabled", "LLDP MED", IS_ON), when("hasdnsenabled", "Add DNS Entries", IS_ON),
    ]),
], group="IP")


# ---- services of the router itself ----
WEB = [("Home Page", "b1", "home-page"), ("WebFig", "b3", "webfig"), ("Graphs", "b5", "graphs"), ("REST API", "b7", "rest-api"),
       ("CRL", "b9", "crl"), ("SCEP", "ba", "scep"), ("ACME Challenge", "bb", "acme-challenge")]
SECURE = [("Secure Home Page", "b2", "secure-home-page"), ("Secure WebFig", "b4", "secure-webfig"),
          ("Secure Graphs", "b6", "secure-graphs"), ("Secure REST API", "b8", "secure-rest-api")]


NOBODY = "4294967295"


def service_rows():
    """The services, and under each one the sessions on it."""
    rows = listed("ip/service")
    owners = {row["name"]: str(int(row[".id"][1:], 16)) for row in rows if row.get("connection") != "true"}
    for row in rows:
        row["parent"] = NOBODY
        if row.get("connection") == "true":
            address, _, port = row["remote"].rpartition(":")
            row.update({"parent": owners.get(row["name"], NOBODY), "remote-port": port})
            # These fields hold either family, an IPv4 address in its mapped form.
            for key, value in (("remote-address", address), ("local", row["local"])):
                row[key] = value if ":" in value else "::ffff:" + value
    return rows


def service_change(verb, attrs, row):
    # The dialog sends what it shows. A service without encryption has neither a certificate nor TLS versions.
    attrs = {key: value for key, value in attrs.items() if text(row.get(key)) != value}
    return edited("ip/service", verb, attrs, row) if attrs or verb != "set" else {}


NOT_AUTOMATIC = {"name": "nondyn", "type": "cond", "hide": 1, "c": [{"on": "dynamic", "pred": {"type": "bool", "value": 0}}]}
MINE = {"type": "slot", "pred": {"type": "number", "value": [1]}, "slot": "type"}
OWN_CERTIFICATES = dynamic(19, 1, pred=MINE)

SERVICES = W("Services", [
    T("Services", "map", (68, 1), "ip/service", name="IP Service", nameval="Name", rows=service_rows, change=service_change,
      nonaddable=1, refetchonchange=1, treeon="Parent", autorefresh=1000, c=[
          F("Parent", "number", "u13", "parent", nonpublic=1, **{"def": 0xFFFFFFFF}),
          F("Name", "string", "s1", "name", ro=1, width=80),
          F("Port", "number", "u2", "port", min=1, max=65535, width=60),
          F("Available From", "multi", "M6", "available-from", [F("", "union", c=[
              F("", "network", "u1", maskid="u2"), F("", "network6", "a3", maskid="u4", deflen=0)], single=1)], on="nondyn", width=160),
          F("VRF", "enm", "u8", "vrf", values=VRFS, on="nondyn", width=65),
          F("Certificate", "enm", "u5", "certificate", values=default(0, "none", OWN_CERTIFICATES), on="cert", width=100,
            **{"def": 0xFFFFFFFF}),
          F("TLS Version", "enm", "u7", "tls-version", values=static(n0="any", n2="only v1.2"), on="cert", width=55,
            read=lambda row: text(row.get("tls-version")).replace("only-1.2", "only-v1.2"),
            write=lambda value, attrs: attrs.__setitem__("tls-version", value.replace("v1.2", "1.2"))),
          F("Max Sessions", "number", "ua", "max-sessions", min=1, max=1000, on="nondyn", width=55),
          F("Remote", "tuple", c=[F("", "ip6addr", "ad", "remote-address", allowipv4=1), F("", "number", "ue", "remote-port")],
            sep=":", on="conn", ro=1, width=120),
          F("Local", "ip6addr", "a10", "local", allowipv4=1, on="conn", ro=1, width=100),
          F("Protocol", "enm", "ub", "proto", values=static(n6="tcp", n17="udp"), opt=1, ro=1, width=50),
          F("NetNS", "number", "u12", opt=1, ro=1, width=50),
          F("Container", "enm", "uf", values=dynamic(146, 1), opt=1, ro=1, width=100),
          ENABLE, AUTOMATIC, ABOUT, BROKEN,
          F("connection", "flag", "bc", "connection", hint="c"),
          {"name": "cert", "type": "cond", "hide": 1,
           "c": [{"on": "Certificate", "pred": {"type": "not", "pred": {"type": "number", "value": [0xFFFFFFFF]}}}]},
          {"name": "conn", "type": "cond", "hide": 1, "c": [{"on": "connection", "pred": IS_ON}]},
          NOT_AUTOMATIC,
      ]),
    T("Web Server", "item", (70, 2), "ip/service/web-server", change=settled("ip/service/web-server"), autostart=1, c=[
        *(F(name, "bool", id, key, **({"on": "plain-idx"} if key == "home-page" else {})) for name, id, key in WEB),
        LINE,
        *(F(name, "bool", id, key, **({"on": "secure-idx"} if key == "secure-home-page" else {})) for name, id, key in SECURE),
        *({"name": name, "type": "cond", "c": [{"on": field, "pred": {"type": "bool", "value": 0}} for field in fields]}
          for name, fields in (("plain-idx", ("WebFig", "Graphs")), ("secure-idx", ("Secure WebFig", "Secure Graphs")))),
    ]),
], group="IP")


SETTINGS = W("Settings", [
    T("IP Settings", "item", (20, 17), "ip/settings", change=settled("ip/settings"), autorefresh=1000, c=[
        F("IP Forward", "bool", "b12", "ip-forward"),
        LINE,
        F("Send Redirects", "bool", "b13", "send-redirects"),
        F("Accept Redirects", "bool", "b15", "accept-redirects"),
        F("Secure Redirects", "bool", "b16", "secure-redirects"),
        F("Accept Source Route", "bool", "b14", "accept-source-route"),
        # Every packet takes the full path through the kernel here.
        fixed("Allow Fast Path", "bool", "b18", show="false"),
        LINE,
        F("RP Filter", "enm", "u17", "rp-filter", values=static("no", "strict", "loose")),
        F("IPv4 Multipath Hash Policy", "enm", "u2b", "ipv4-multipath-hash-policy", values=static("l3", "l4", "l3-inner")),
        LINE,
        F("TCP SynCookies", "bool", "b10", "tcp-syncookies"),
        F("TCP Timestamps", "enm", "u30", "tcp-timestamps", values=static("disabled", "random-offset", "enabled")),
        LINE,
        F("Max Neighbor Entries", "number", "u1d", "max-neighbor-entries", max=0x7FFFFFFF),
        whole("ARP Timeout", "u19", "arp-timeout"),
        LINE,
        F("ICMP Rate Limit", "number", "u1b", "icmp-rate-limit"),
        F("ICMP Errors Use Inbound Interface Address", "bool", "b2d", "icmp-errors-use-inbound-interface-address"),
        F("IPv4 Fragment Threshold Bytes", "bytes", "ufcf", "ipv4-fragment-threshold-bytes"),
        whole("IPv4 Fragment Timeout", "ufd1", "ipv4-fragment-timeout"),
        LINE,
        fixed("IPv4 Fast Path Active", "bool", "b22", show="false", ro=1),
        fixed("IPv4 Fast Path Packets", "bigdecimal", "q23", show="0", ro=1),
        fixed("IPv4 Fast Path Bytes", "bigbytes", "q24", show="0", ro=1),
        LINE,
        fixed("IPv4 Fasttrack Active", "bool", "b26", show="false", ro=1),
        fixed("IPv4 Fasttrack Packets", "bigdecimal", "q27", show="0", ro=1),
        fixed("IPv4 Fasttrack Bytes", "bigbytes", "q28", show="0", ro=1),
    ]),
], group="IP")


# ---- VRF ----
def vrf_rows():
    """The main table is a VRF of its own on the original, with the number 0."""
    rows = []
    for row in listed("ip/vrf"):
        ports = Path("/sys/class/net", row["name"])
        members = sorted(entry.name.removeprefix("lower_") for entry in ports.glob("lower_*")) if ports.is_dir() else []
        rows.append({**row, "builtin": False, "dynamic": False, "interfaces": ",".join(members) or "none"})
    return [*rows, {".id": "*0", "name": "main", "builtin": True, "dynamic": True, "disabled": False, "interfaces": "all"}]


def vrf_change(verb, attrs, row):
    if row is not None and row["name"] == "main":
        raise ValueError("The main VRF is part of the router and stays as it is")
    if verb == "move":
        return edited("ip/vrf", "move", {"destination": "end" if attrs["destination"] == "*0" else attrs["destination"]}, row)
    members = attrs.pop("interfaces", None)
    wanted = None if members is None else [name for name in members.split(",") if name not in ("", "none")]
    ports = {port["interface"]: port["bridge"] for port in listed("interface/bridge/port")} if wanted else {}
    for name in wanted or ():
        if not Path("/sys/class/net", name).exists():
            raise ValueError("Interface lists cannot be in a VRF on OpenROS yet. Choose interfaces")
        if ports.get(name, (row or {}).get("name")) != (row or {}).get("name"):
            raise ValueError(f"{name} belongs to {ports[name]}. Remove it there first")
    if verb == "add":
        used = {text(r.get("table")) for r in listed("ip/vrf")} | {text(r.get("table")) for r in listed("routing/table")}
        attrs["table"] = next(str(number) for number in range(1001, 65536) if str(number) not in used)
        attrs.setdefault("name", _free("vrf", {r["name"] for r in listed("ip/vrf")}))
        result = edited("ip/vrf", "add", attrs)
        try:
            _members(attrs["name"], [], wanted or [])
        except Exception:
            edited("ip/vrf", "remove", {}, result)
            raise
        return result
    now = [name for name in row["interfaces"].split(",") if name != "none"]
    if verb == "remove":
        _members(row["name"], now, [])
        try:
            return edited("ip/vrf", "remove", {}, row)
        except Exception:
            _members(row["name"], [], now)
            raise
    if wanted is not None:
        _members(row["name"], now, wanted)
    state = attrs.pop("disabled", None)
    if attrs:
        result = edited("ip/vrf", verb, attrs, row)
        if state is None or verb != "set":
            return result
    return edited("ip/vrf", verb if state is None else "disable" if state == "true" else "enable", {}, row) \
        if state is not None or verb != "set" else {}


def _members(name, now, wanted):
    """Moves interfaces into a VRF and out of it. The kernel has one master for an interface, be it a bridge or a VRF."""
    done = []
    try:
        for verb, ports in (("remove", set(now) - set(wanted)), ("add", set(wanted) - set(now))):
            for port in sorted(ports):
                _port(verb, port, name)
                done.append((verb, port))
    except Exception:
        for verb, port in reversed(done):
            _port("add" if verb == "remove" else "remove", port, name)
        raise


def _port(verb, port, master):
    from openros_management import cli
    cli("interface", "bridge", "port", verb, "interface=" + port, *(["bridge=" + master] if verb == "add" else []))


def _free(prefix, used):
    """The first unused name of the kind the original gives to a new item."""
    return next(prefix + str(number) for number in range(1, 10000) if prefix + str(number) not in used)


VRF = W("VRF", [T("VRF", "map", (20, 101), "ip/vrf", name="VRF", nameval="Name", prefix="vrf", ordered=1,
                  rows=vrf_rows, change=vrf_change, c=[
    F("Name", "string", "sfe0010", "name", width=120),
    F("Interfaces", "multi", "M3", "interfaces", [F("", "enm", "u4", values=pair(INTERFACES, LISTS))], width=100),
    ENABLE,
    F("builtin", "flag", "b1", "builtin", hint="*"),
    REMARK,
])], group="IP")


# ---- SSH ----
def new_host_key(request, reply, row):
    import openros_ip_hostkey as hostkey
    hostkey.regenerate()


def entered(request, number):
    value = request.one(S, number, "")
    return value.decode() if isinstance(value, bytes) else value


def export_host_key(request, reply, row):
    import openros_ip_hostkey as hostkey
    hostkey.export(entered(request, 0xA), entered(request, 0xD),
                   lambda name, contents: edited("file", "add", {"name": name, "contents": contents}))


def import_host_key(request, reply, row):
    import openros_ip_hostkey as hostkey
    name = entered(request, 0xC)
    file = next((file for file in listed("file") if file["name"] == name), None)
    if not file:
        raise ValueError("Choose a file from the file list")
    hostkey.replace(edited("file", "get-contents", {}, file)["contents"], entered(request, 0xD))


SSH = W("SSH", [T("SSH", "item", (8, 2), "ip/ssh", name="SSH Settings", change=settled("ip/ssh"),
                  run={3: new_host_key, 4: export_host_key, 5: import_host_key}, c=[
    F("Forwarding Enabled", "enm", "u8", "forwarding-enabled", values=static("no", "local", "remote", "both")),
    F("Password Authentication", "enm", "uc", "password-authentication", values=static("no", "yes", "yes-if-no-key")),
    F("Publickey Authentication Options", "enm", "ud", "publickey-authentication-options",
      values=static("none", "touch-required", "verify-required")),
    F("Strong Crypto", "bool", "b3", "strong-crypto"),
    F("Ciphers", "multinumber", "Ub", "ciphers", [F("", "enm", values=static(
        n0="Auto", n1="AES GCM", n2="AES CTR", n3="AES CBC", n4="3DES CBC", n5="Null"))]),
    F("Host Key Type", "enm", "u9", "host-key-type", values=static(n0="RSA", n3="Ed25519")),
    F("Host Key Size", "enm", "u4", "host-key-size", values=static(n1024="1024", n1536="1536", n2048="2048", n4096="4096", n8192="8192"),
      on="ed25519"),
    F("Regenerate Host Key", "doit", cmd=3, confirm="Make a new host key? SSH clients will warn that the key has changed."),
    F("Export Host Key", "doit", cmd=4, c=[F("Key File Prefix", "string", "sa", min=1), F("Passphrase", "secret", "sd")],
      **{"global": 1}),
    F("Import Host Key", "doit", cmd=5, confirm="Use the key in this file as the host key?",
      c=[*file_field("Private Key File", "sc", None, None, min=1), F("Passphrase", "secret", "sd"), UNTIL_NEW, UNTIL_OLD],
      **{"global": 1}),
    {"name": "ed25519", "type": "cond", "hidedynamicly": 1,
     "c": [{"on": "Host Key Type", "pred": {"type": "not", "pred": {"type": "number", "value": [3]}}}]},
])], group="IP")


# ---- SNMP ----
def trusted():
    """Whether the user who asks may see names that work as passwords: the rule for private keys. A script needs the right too."""
    import openros_system_accounts as accounts
    return accounts.trusted()


def community_name(row):
    """The name of a community lets its reader in like a password, but the original shows it."""
    from openros_snmp import names
    return names().get(row[".id"], "") if trusted() else ""


def communities():
    """With their names, so that Trap Community finds the one it is set to."""
    return [{**row, **({"name": name} if (name := community_name(row)) else {})} for row in listed("snmp/community")]


def community_change(verb, attrs, row):
    """Without security a community has no keys, so the protocols the dialog sends with it mean nothing."""
    if verb == "set" and attrs.get("name") in ("", community_name(row)):
        # Not known to this user, or as it was.
        del attrs["name"]
    security = attrs.get("security") or (row or {}).get("security") or "none"
    if security != "private":
        for key in ("authentication-protocol", "encryption-protocol"):
            attrs.pop(key, None)
    return edited("snmp/community", verb, attrs, row)


def snmp_change(verb, attrs, row):
    if attrs.get("trap-community") in ("", community_name({".id": "trap-community"})):
        del attrs["trap-community"]
    return settled("snmp")(verb, attrs, row)


SNMP = W("SNMP", [
    T("SNMP Settings", "item", (34,), "snmp", change=snmp_change, c=[
        F("Enabled", "bool", "b1", "enabled"),
        F("Contact Info", "string", "s2", "contact-info", cols=20),
        F("Location", "string", "s3", "location", cols=20),
        LINE,
        F("Engine ID suffix", "string", "sa", "engine-id-suffix", opt=1),
        F("Engine ID", "string", "s1e", "engine-id", ro=1),
        LINE,
        F("Trap Target", "multi", "M1a", "trap-target", [either("", "u10", "ae", None, network=False)]),
        F("Trap Community", "enm", "u11", "trap-community", values=dynamic(34, 1),
          read=lambda row: community_name({".id": "trap-community"})),
        F("Trap Version", "enm", "u12", "trap-version", values=static("1", "2", "", "3")),
        F("Trap Generators", "multinumber", "U13", "trap-generators", [F("", "enm", values=dynamic(34, 2))]),
        F("Trap Interfaces", "multi", "M18", c=[F("", "enm", "u19", values=default(0, "all", INTERFACES))]),
        either("Src. Address", "u1b", "a1c", "src-address", network=False),
        fixed("VRF", "enm", "u1d", values=VRFS, show="main"),
    ]),
    T("Communities", "map", (34, 1), "snmp/community", rows=communities, name="SNMP Community", fulltitle="SNMP Communities", nameval="Name",
      change=community_change, c=[
          F("Name", "string", "s5", "name", min=1, width=100, read=community_name),
          F("Addresses", "multi", "M1b", "addresses", [F("", "union", c=[
              F("", "network", "u8", maskid="u9"), F("", "network6", "a16", maskid="u17", deflen=0)], single=1)], width=160),
          F("Security", "enm", "uf", "security", values=static("none", "authorized", "private"), width=60),
          fixed("Read Access", "bool", "b6", show="true", width=60, **{"def": 1}),
          fixed("Write Access", "bool", "b7", show="false", width=60),
          LINE,
          # OpenROS signs with SHA-256 only, a choice the original does not have.
          F("Authentication Protocol", "enm", "u14", "authentication-protocol", values=static("MD5", "SHA1", "SHA256"),
            alias={"SHA-256": "SHA256"}),
          F("Encryption Protocol", "enm", "u15", "encryption-protocol", values=static("DES", "AES"), alias={"AES": "AES"}),
          LINE,
          F("Authentication Password", "secret", "sb", "authentication-password"),
          F("Encryption Password", "secret", "sc", "encryption-password"),
          PRESET, REMARK, ENABLE,
      ]),
    T("Trap Generators", "map", (34, 2), name="Trap", nameval="Name", rows=lambda: [{".id": "*1", "name": "start-trap"}], autostart=1, hide=1, nonpublic=1, ro=1, c=[
        F("Name", "string", "sfe0010", "name"),
    ]),
], group="IP")


# ---- web proxy ----
METHODS = static("GET", "HEAD", "POST", "PUT", "CONNECT", "OPTIONS", "DELETE", "TRACE")


def proxy_rules(title, menu, *path):
    def matcher(name, flag, no, child, key, **attrs):
        return optional(name, flag, negated(no, child), key, **attrs)
    return T(title, "map", path, menu, name="Web Proxy Rule", fulltitle="Web Proxy " + title, ordered=1, autorefresh=5000,
             nameval={"type": "concat", "first": "Src. Address", "second": "Dst. Address", "sep": "->"},
             run={5: "reset-counters", 6: "reset-counters-all"}, c=[
        matcher("Src. Address", "b1a2", "bc8", either("", ("u32", "u33"), ("a65", "u66"), None), "src-address", width=100),
        matcher("Dst. Address", "b1a3", "bca", either("", ("u34", "u35"), ("a67", "u68"), None), "dst-address", width=100),
        matcher("Dst. Port", "b196", "b18", F("", "numberrangelist", "Ubbe", max=65535), "dst-port", width=60),
        matcher("Local Port", "bc8d", "bc29", F("", "number", "ubc5", min=1, max=65535), "local-port"),
        matcher("Dst. Host", "bc84", "bc20", F("", "string", "sbbf"), "dst-host", width=80),
        matcher("Path", "bc85", "bc21", F("", "string", "sbc0"), "path", width=80),
        matcher("Method", "bc86", "bc22", F("", "string", "sbc1", values=METHODS), "method", width=60),
        F("Action", "enm", "ubc6", "action", values=static("allow", "deny", "redirect", "url-append"), width=40),
        {"type": "deck", "selon": "Action", "panes": [
            # Only the access list takes these actions, so the other two refuse a value here.
            {"vals": [2, 3], "c": [F("Action data", "string", "sbc4", "action-data" if menu == "ip/proxy/access" else None, min=1)]}]},
        LINE,
        F("Hits", "number", "u63", "hits", ro=1, width=60),
        ENABLE, REMARK,
        F("Reset Counters", "doit", cmd=5, icon=100), F("Reset All Counters", "doit", cmd=6, icon=100),
    ])


def counter(name, id, key, part):
    """A count of one of the lists beside the settings. decimal here only groups the digits: the number itself travels."""
    return F(name, "decimal", id, read=lambda row: int(row[part][key]) / 10, ro=1)


def kilo(name, id, key):
    return F(name, "decimal", id, read=lambda row: int(row[key]) / 10, postfix="KiB", ro=1)


def proxy_rows():
    """The settings, with what the program counts."""
    return [{**row, **{part: listed("ip/proxy/" + part)[0] for part in ("lookups", "inserts", "refreshes")}} for row in listed("ip/proxy")]


def _parent(value, attrs):
    attrs["parent-proxy"] = "::" if value in ("", "0.0.0.0") else value


# This tab has no title. Nothing here refers to its names.
NAMELESS = T("", "map", (96, 7), nameval="Name", rows=lambda: [], c=[F("Name", "string", "s2", "name")])
del NAMELESS["title"]

PROXY = W("Web Proxy", [
    T("Web Proxy Settings", "item", (96, 1), "ip/proxy", rows=proxy_rows, change=settled("ip/proxy"), autorefresh=1000,
      refreshfilter=262146, run={2: "clear-cache", 7: "reset-html"}, c=[
          tab("General"),
          F("Enabled", "bool", "b1", "enabled"),
          F("Src. Address", "multi", "M1b", "src-address", [either("", "u8", "a17", None, network=False)],
            write=lambda value, attrs: attrs.__setitem__("src-address", "::" if value in ("", "0.0.0.0") else value)),
          F("Port", "multinumber", "U2", "port", [F("", "number", min=1, max=65535)], min=1),
          F("Anonymous", "bool", "b1c", "anonymous"),
          LINE,
          F("Parent Proxy", "union", None, "parent-proxy", [F("", "ipaddr", "u3", opt=1), F("", "ip6addr", "a16", opt=1)],
            write=_parent, opt=1, single=1),
          F("Parent Proxy Port", "number", "u4", "parent-proxy-port", max=65535, opt=1),
          LINE,
          F("Cache Administrator", "string", "s9", "cache-administrator", opt=1),
          F("Max. Cache Size", "enm", "ub", "max-cache-size", [F("", "number")], postfix="KiB",
            values=static(n0="none", n4294967295="unlimited")),
          F("Max Cache Object Size", "number", "u1a", "max-cache-object-size", min=1, postfix="KiB"),
          F("Cache On Disk", "bool", "bd", "cache-on-disk"),
          LINE,
          F("Max. Client Connections", "number", "u5", "max-client-connections", min=1),
          F("Max. Server Connections", "number", "u6", "max-server-connections", min=1),
          F("Max Fresh Time", "interval", "u11", "max-fresh-time"),
          F("Serialize Connections", "bool", "b12", "serialize-connections"),
          F("Always From Cache", "bool", "b13", "always-from-cache"),
          LINE,
          F("Cache Hit DSCP (TOS)", "number", "u18", "cache-hit-dscp", max=63),
          LINE,
          *file_field("Cache Path", "se", "cache-path", 5, cols=10),
          {"type": "statusbar", "c": [F("", "enm", "u14", "status", write=lambda value, attrs: None,
                                        values=static("stopped", "running", "formatting disk", "checking disk", "invalid address",
                                                      "building cache", "passthrough"))]},
          tab("Status"),
          F("Uptime", "age", "u64", "uptime", ro=1, _past=1),
          F("Client Connections", "number", "u7c", "client-connections", ro=1),
          F("Server Connections", "number", "u7d", "server-connections", ro=1),
          F("Requests", "number", "u66", "requests", ro=1),
          F("Hits", "number", "u67", "hits", ro=1),
          LINE,
          kilo("Cache Used", "u6f", "cache-used"), kilo("Total RAM Used", "u71", "total-ram-used"),
          LINE,
          kilo("Received From Servers", "u79", "received-from-servers"), kilo("Sent To Clients", "u7a", "sent-to-clients"),
          kilo("Hits Sent To Clients", "u7b", "hits-sent-to-clients"),
          tab("Lookups"),
          counter("Successes", "u80", "successes", "lookups"), counter("Not Found", "u81", "not-found", "lookups"),
          counter("Non Cachable", "u82", "non-cacheable", "lookups"), counter("Denied", "u83", "denied", "lookups"),
          counter("Expired", "u84", "expired", "lookups"), counter("No Expiration Info", "u85", "no-expiration-info", "lookups"),
          tab("Inserts"),
          counter("Successes", "u100", "successes", "inserts"), counter("Denied", "u101", "denied", "inserts"),
          counter("Too Large", "u102", "too-large", "inserts"), counter("No Memory", "u103", "no-memory", "inserts"),
          counter("Errors", "u104", "errors", "inserts"),
          tab("Refreshes"),
          counter("URL Requests", "u105", "url-requests", "refreshes"),
          counter("Request Max. Age", "u106", "request-max-age", "refreshes"), counter("Expired", "u107", "expired", "refreshes"),
          counter("Response Max. Age", "u108", "response-max-age", "refreshes"),
          counter("Config Max. Fresh", "u109", "config-max-fresh", "refreshes"),
          counter("Heuristic", "u10a", "heuristic", "refreshes"), counter("Other", "u10b", "other", "refreshes"),
          F("Clear Cache", "doit", cmd=2, confirm="Remove everything the proxy has cached?"),
          F("Reset HTML", "doit", cmd=7, confirm="Go back to the built-in error page?"),
          UNTIL_NEW, UNTIL_OLD,
      ]),
    proxy_rules("Access", "ip/proxy/access", 96, 3),
    proxy_rules("Cache", "ip/proxy/cache", 96, 5),
    proxy_rules("Direct", "ip/proxy/direct", 96, 6),
    T("Connections", "map", (96, 1), "ip/proxy/connections", fulltitle="Web Proxy Connections", autorefresh=5000, removable=1, ro=1, c=[
        either("Src. Address", "u3", "ab", "src-address", network=False, width=100),
        either("Dst. Address", "u6", "ac", "dst-address", network=False, width=100),
        F("Last Protocol", "enm", "u5", "last-protocol", values=static("", "HTTP/1.0", "HTTP/1.1", "FTP"), width=60),
        F("State", "enm", "u4", "state", width=60, values=static(
            "rx header", "resolving", "connecting", "waiting", "rx body", "tx header", "tx body", "idle")),
        F("Tx Bytes", "bytes", "u9", "tx-bytes", width=60),
        F("Rx Bytes", "bytes", "ua", "rx-bytes", width=60),
        F("server", "flag", "b1", "server", hint="S"),
        F("client", "flag", "b2", "client", hint="C"),
    ]),
    T("Cache Contents", "map", (96, 8), "ip/proxy/cache-contents", name="Cached URI", fulltitle="Web Proxy Cache Contents",
      nameval="URI", autorefresh=5000, maxobjs=10000, maxobjsmsg="Only a part of the files is shown.", ro=1, c=[
          F("URI", "string", "s1", "uri", cols=10, width=200),
          F("File Size", "kbytes", "u2", "file-size", width=60),
          F("Last Modified", "dateandtime", "u3", "last-modified", width=100),
          F("Last Accessed", "dateandtime", "u4", "last-accessed"),
      ]),
    NAMELESS,
], group="IP")


# ---- SOCKS ----
def socks_change(verb, attrs, row):
    for key in ("src-address", "dst-address"):
        # The menu takes one host and keeps it without a prefix.
        attrs.update({key: attrs[key].removesuffix("/32")} if key in attrs else {})
    if "action" in attrs:
        attrs["action"] = {"accept": "allow"}.get(attrs["action"], attrs["action"])
    return edited("ip/socks/access", verb, attrs, row)


def socks_match(name, flag, no, child, key, **attrs):
    return optional(name, flag, negated(no, child), key, **attrs)


SOCKS = W("Socks", [
    T("Settings", "item", (42, 3), "ip/socks", name="Socks Settings", change=settled("ip/socks"), c=[
        F("Enabled", "bool", "b1", "enabled"),
        F("Port", "number", "u2", "port", min=1, max=65535),
        F("Connection Idle Timeout", "interval", "u3", "connection-idle-timeout"),
        F("Max Connections", "number", "u4", "max-connections", min=1, max=500),
        F("VRF", "enm", "ufeff23", "vrf", values=VRFS),
        F("Version", "enm", "u32", "version", values=static("4", "5")),
        F("Authentication method", "enm", "u33", "authentication-method", values=static("none", "password")),
    ]),
    T("Access", "map", (42, 5), "ip/socks/access", name="Socks Rule", ordered=1, change=socks_change,
      nameval={"type": "concat", "first": "Src. Address", "second": "Dst. Address", "sep": "->"}, c=[
          socks_match("Src. Address", "b16", "ba", either("", ("ub", "u17"), ("a1f", "u20"), None), "src-address", width=100),
          socks_match("Src Port", "b18", "bd", F("", "numberrange", "ue", highid="uf", deflow=0, defhigh=65535, max=65535), "src-port",
                      width=80),
          socks_match("Dst. Address", "b19", "b10", F("", "union", c=[
              F("", "network", "u11", maskid="u1a", range=1), F("", "network6", "a21", maskid="u22", deflen=0),
              F("", "string", "s23")], single=1), "dst-address", width=100),
          socks_match("Dst. Port", "b1b", "b13", F("", "numberrange", "u14", highid="u15", deflow=0, defhigh=65535, max=65535),
                      "dst-port", width=80),
          F("Action", "enm", "u1e", "action", values=static("deny", "accept"), alias={"allow": "accept"}, width=55, **{"def": 1}),
          ENABLE, REMARK,
      ]),
    T("Connections", "map", (42, 4), "ip/socks/connections", name="Socks Connection", autorefresh=5000, removable=1, ro=1,
      change=lambda verb, attrs, row: edited("ip/socks/connections", "disconnect" if verb == "remove" else verb, attrs, row),
      nameval={"type": "concat", "first": "Src. Address", "second": "Dst. Address", "sep": "->"}, c=[
          F("Src. Address", "tuple", c=[either("", "ub", "a1f", "src-address", network=False), F("", "number", "ue", "src-port")],
            sep=":", width=100),
          F("Dst. Address", "tuple", c=[F("", "union", None, "dst-address", [
              F("", "ipaddr", "u11"), F("", "ip6addr", "a21"), F("", "string", "s23")], single=1),
              F("", "number", "u14", "dst-port")], sep=":", width=100),
          F("Type", "enm", "u2a", "type", values=static("", "out", "in"), width=50),
          F("Tx", "number", "u28", "tx", width=60),
          F("Rx", "number", "u29", "rx", width=60),
          F("User", "enm", "u2b", "user", values=dynamic(42, 6), width=60),
      ]),
    T("Users", "map", (42, 6), "ip/socks/users", name="Socks User", nameval="Name", prefix="user", c=[
        ENABLE,
        F("Name", "string", "sfe0010", "name", min=1, max=255, width=100),
        F("Password", "secret", "s3d", "password", min=1, max=255, width=100),
        F("Only One", "bool", "b3e", "only-one", width=60),
        F("Rate Limit", "string", "s3f", "rate-limit", opt=1, width=80),
    ]),
], group="IP")

def socksify_change(verb, attrs, row):
    if verb == "add":
        attrs.setdefault("disabled", "false")
    return edited("ip/socksify", verb, attrs, row)


SOCKSIFY = W("Socksify", [T("Socksify", "map", (164, 0), "ip/socksify", name="Socksify", change=socksify_change, nameval="Name", c=[
    F("Name", "string", "sfe0010", "name", width=80),
    whole("Connection Timeout", "u6b", "connection-timeout", max=3000, width=80),
    F("Port", "number", "u68", "port", min=1, max=65535, width=80),
    F("SOCKS5 Server", "ipaddr", "u66", "socks5-server", width=80),
    F("SOCKS5 Port", "number", "u67", "socks5-port", min=1, max=65535, width=80),
    F("SOCKS5 User", "string", "s69", "socks5-user", width=80),
    F("SOCKS5 Password", "secret", "s6a", "socks5-password"),
    ENABLE, AUTOMATIC, REMARK,
])], group="IP")


# ---- port mapping on request ----
UPNP = W("UPnP", [
    T("UPnP Settings", "item", (28, 0), "ip/upnp", name="UPnP Settings", change=settled("ip/upnp"), c=[
        F("Enabled", "bool", "b1", "enabled"),
        fixed("Allow To Disable External Interface", "bool", "b2", show="false"),
        fixed("Show Dummy Rule", "bool", "b3", show="false"),
    ]),
    T("Interfaces", "map", (28, 0), "ip/upnp/interfaces", name="UPnP", fulltitle="UPnP Interface Settings", nameval="Interface", c=[
        F("Interface", "enm", "u1", "interface", values=INTERFACES, width=120),
        F("Type", "enm", "u2", "type", values=static("", "external", "internal"), radio=1, width=80, **{"def": 2}),
        optional("Forced External IP", "b3", F("", "ipaddr", "u4"), "forced-external-ip", on="external", width=80),
        ENABLE, AUTOMATIC,
        {"name": "external", "type": "cond", "c": [{"on": "Type", "pred": {"type": "number", "value": [1]}}]},
    ]),
], group="IP")

NAT_PMP = W("NAT PMP", [
    T("NAT PMP Settings", "item", (154, 0), "ip/nat-pmp", name="NAT PMP Settings", change=settled("ip/nat-pmp"), c=[
        F("Enabled", "bool", "b65", "enabled"),
    ]),
    T("Interfaces", "map", (154, 0), "ip/nat-pmp/interfaces", name="NAT PMP", fulltitle="NAT PMP Interface Settings",
      nameval="Interface", c=[
          F("Interface", "enm", "uc9", "interface", values=INTERFACES, width=120),
          F("Type", "enm", "uca", "type", values=static(n301="external", n302="internal"), radio=1, width=80, **{"def": 302}),
          optional("Forced External IP", "bcb", F("", "ipaddr", "ucc"), "forced-external-ip", width=80),
      ]),
], group="IP")


# ---- files over the network ----
def _serves(rule):
    return text(rule.get("allow")) in YES and text(rule.get("disabled")) not in YES


def tftp_change(verb, attrs, row):
    """The original answers as soon as a rule allows it. Here the server is a setting of its own, so it follows the rules:
    the first rule that allows something starts it on the network of its addresses, and the last one to go stops it."""
    if verb not in ("add", "set", "enable", "disable", "remove"):
        return edited("ip/tftp", verb, attrs, row)
    if verb == "add":
        for key, label in (("ip-addresses", "IP Addresses"), ("req-filename", "Req. Filename")):
            if not attrs.get(key):
                raise ValueError(label + " is needed. OpenROS gives named files to known local addresses only")
        # The dialog shows a new rule as enabled, and the original answers a request with the file it names.
        attrs = {"disabled": "false", "allow": "false", "read-only": "false", **attrs}
    now = listed("ip/tftp/settings")[0]
    rule = {**(row or {}), **attrs, **({"disabled": verb == "disable"} if verb in ("enable", "disable") else {})}
    others = any(_serves(one) for one in listed("ip/tftp") if row is None or one[".id"] != row[".id"])
    wanted, running = others or verb != "remove" and _serves(rule), text(now["enabled"]) in YES
    if running and not wanted:
        # The next first rule may be for another network, so the choice goes with the last one.
        edited("ip/tftp/settings", "set", {"enabled": "false", "interface": "", "listen-address": ""})
        try:
            return edited("ip/tftp", verb, attrs, row)
        except Exception:
            edited("ip/tftp/settings", "set", {"enabled": "true", "interface": now["interface"],
                                               "listen-address": now["listen-address"]})
            raise
    result = edited("ip/tftp", verb, attrs, row)
    if wanted and not running:
        try:
            edited("ip/tftp/settings", "set", {"enabled": "true", **_tftp_lan(rule, now)})
        except Exception:
            if verb == "add":
                edited("ip/tftp", "remove", {}, result)
            elif verb == "set":
                edited("ip/tftp", "set", {key: text(row.get(key, "")) for key in attrs}, row)
            else:
                edited("ip/tftp", "disable", {}, row)
            raise
    return result


def _tftp_lan(rule, now):
    from openros_exchange import _sources
    _sources(rule, None)

    def holds(address):
        try:
            return bool(_sources(rule, address))
        except ValueError:
            return False
    if now["listen-address"] and holds(ipaddress.ip_interface(now["listen-address"])):
        return {}
    for port, address in lans().items():
        if holds(address):
            return {"interface": port, "listen-address": str(address)}
    raise ValueError("None of the router's private networks holds these addresses")


TFTP = W("TFTP", [
    T("TFTP Rules", "map", (64, 1), "ip/tftp", name="TFTP", nameval="IP Addresses", ordered=1, autorefresh=5000, change=tftp_change, c=[
        F("IP Addresses", "multi", "M9", "ip-addresses", [either("", ("ua", "ub"), ("a7", "u8"), None)], width=160),
        F("Req. Filename", "string", "s2", "req-filename", width=100),
        F("Real Filename", "string", "s3", "real-filename", width=100),
        F("Allow", "bool", "b4", "allow", width=50, **{"def": 1}),
        F("Read Only", "bool", "b5", "read-only", width=50, **{"def": 1}),
        LINE,
        F("Hits", "number", "u6", "hits", ro=1, width=60),
        ENABLE,
    ]),
    T("Settings", "item", (64, 2), "ip/tftp/settings", name="TFTP Settings", change=settled("ip/tftp/settings"), c=[
        F("Max Block Size", "enm", "u1", "max-block-size", [F("", "number", min=512)],
          values=static(n512="512", n1454="1454", n4096="4096", n8192="8192")),
    ]),
], group="IP")


def smb_state(row):
    return "yes" if text(row.get("enable")) in YES else "auto" if text(row.get("automatic")) in YES else "no"


def _switch(value, attrs):
    attrs.update({"enable": "true" if value == "yes" else "false", "automatic": "true" if value == "auto" else "false"})


def smb_change(verb, attrs, row):
    now = listed("ip/smb")[0]
    ports = attrs.get("interfaces", now["interfaces"])
    if ports and ports != "all" and (ports != now["interfaces"] or not now["allowed-address"]):
        # The menu wants the clients' network for each interface. The window has no field for it.
        here = lans()
        for port in ports.split(","):
            if port not in here:
                raise ValueError(f"{port} has no private IPv4 address to share files on")
        attrs["allowed-address"] = ",".join(str(here[port].network) for port in ports.split(","))
    elif ports in ("", "all") and now["allowed-address"]:
        attrs["allowed-address"] = ""
    return settled("ip/smb")(verb, attrs, row)


SHARE_USERS = dynamic(79, 4)
SMB = W("SMB", [
    T("Settings", "item", (79, 5), "ip/smb", name="SMB Settings", change=smb_change, autorefresh=1000, c=[
        F("Enable", "enm", "u6", "enable", values=static("no", "auto", "yes"), write=_switch, read=smb_state),
        F("Domain", "string", "s2", "domain"),
        F("Comment", "string", "s3", "comment"),
        F("Interfaces", "multinumber", "U5", "interfaces", [F("", "enm", values=default(0, "all", INTERFACES))]),
        LINE,
        F("Status", "string", "sb", "status", ro=1),
    ]),
    T("Shares", "map", (79, 3), "ip/smb/shares", name="SMB Share", nameval="Name", prefix="share", c=[
        F("Name", "string", "sfe0010", "name", min=1, width=100),
        *file_field("Directory", "sbb8", "directory", 5, cols=10, width=120),
        F("Read Only", "bool", "bbb9", "read-only"),
        F("Require Encryption", "bool", "bbba", "require-encryption", **{"def": 1}),
        F("Valid Users", "multinumber", "Ubbb", "valid-users", [F("", "enm", values=SHARE_USERS)]),
        F("Invalid Users", "multinumber", "Ubbc", "invalid-users", [F("", "enm", values=SHARE_USERS)]),
        F("read-only", "flag", "bbb9", "read-only", hint="r"),
        F("require-encryption", "flag", "bbba", "require-encryption", hint="c"),
        ENABLE, REMARK, PRESET, AUTOMATIC, UNTIL_NEW, UNTIL_OLD,
    ]),
    T("Users", "map", (79, 4), "ip/smb/users", name="SMB User", nameval="Name", prefix="user", c=[
        F("Name", "string", "sfe0010", "name", min=1, width=100),
        F("Password", "secret", "sfa0", "password", width=100),
        F("Read Only", "bool", "bfa1", "read-only"),
        F("read-only", "flag", "bfa1", "read-only", hint="r"),
        ENABLE, REMARK, PRESET, AUTOMATIC,
    ]),
], group="IP")


# ---- traffic flow ----
# What the exporter puts into its version 9 and IPFIX records. Its templates are fixed.
EXPORTED = [("Last Forwarded", "3ea", 1), ("First Forwarded", "3e9", 1), ("System Init Time", "400", 1), ("Packets", "3eb", 1),
            ("Bytes", "3ec", 1), ("In Interface", "3ed", 1), ("Out Interface", "3ee", 1), ("Src. Address", "3ef", 1),
            ("Dst. Address", "3f0", 1), ("Src. Port", "3f1", 1), ("Dst. Port", "3f2", 1), ("Protocol", "3f3", 1), ("IP ToS", "3f4", 1),
            ("Gateway", "3f5", 0), ("Src. Address Mask", "3f6", 0), ("Dst. Address Mask", "3f7", 0), ("TCP Flags", "3f8", 1),
            ("Dst. MAC Address", "3f9", 0), ("Src. MAC Address", "3fa", 0), ("NAT Src. Address", "3fb", 0),
            ("NAT Dst. Address", "3fc", 0), ("NAT Src. Port", "3fd", 0), ("NAT Dst. Port", "3fe", 0), ("IPv6 Flow Label", "3ff", 0),
            ("TTL", "7d3", 0), ("Is Multicast", "7d2", 0), ("IP Header Length", "7d1", 0), ("IP Total Lenth", "7d4", 0),
            ("UDP Length", "7d7", 0), ("TCP Seq. Number", "7da", 0), ("TCP Ack. Number", "7db", 0), ("TCP Window Size", "7dc", 0),
            ("IGMP Type", "7dd", 0), ("ICMP Type", "7de", 1), ("ICMP Code", "7df", 1)]
FLOWS = {"c": [F("Finished Flows", "number", "u1", "finished-flows"), F("Active Flows", "number", "u2", "active-flows"),
               F("Unmanaged Packets", "number", "u3", "unmanaged-packets")]}


def flow_status(request, reply, row):
    """The counters are asked for apart from the settings, whose fields have the same numbers."""
    return fill(FLOWS, listed("ip/traffic-flow")[0], reply, Names())


def _entries(value, attrs):
    attrs["cache-entries"] = value.lower()


TRAFFIC_FLOW = W("Traffic Flow", [
    T("Traffic Flow Settings", "item", (97, 1), "ip/traffic-flow", change=settled("ip/traffic-flow"), run={POLL: flow_status}, c=[
        tab("General"),
        F("Enabled", "bool", "b1", "enabled"),
        F("Interfaces", "multinumber", "U2", "interfaces", [
            F("", "enm", values=pair(pair(static(n0="local", n4294967295="all"), INTERFACES), LISTS))], min=1, max=16),
        F("Cache Entries", "enm", "u4", "cache-entries", write=_entries, values=numbered(
            {1024 << n: f"{1 << n % 10}{'kM'[n // 10]}" for n in range(16)})),
        F("Active Flow Timeout", "interval", "u6", "active-flow-timeout", min=1),
        F("Inactive Flow Timeout", "interval", "u7", "inactive-flow-timeout", min=1),
        F("Packet Sampling", "bool", "b9", "packet-sampling"),
        F("Packet Sampling Interval", "number", "ua", "packet-sampling-interval", min=1, on="psam"),
        F("Packet Sampling Space", "number", "ub", "packet-sampling-space", min=1, on="psam"),
        tab("IPFIX"),
        *(fixed(name, "bool", "b" + id, show="true" if sent else "false", **{"def": 1}) for name, id, sent in EXPORTED),
        LINE,
        fixed("Log NAT Events", "bool", "b8", show="false"),
        tab("Status"),
        {"type": "status", "path": [97, 1], "c": [
            F("Finished Flows", "number", "u1", ro=1), F("Active Flows", "number", "u2", ro=1), LINE,
            F("Unmanaged Packets", "number", "u3", ro=1), F("Unmanaged Bytes", "number", "u4", ro=1)]},
        when("psam", "Packet Sampling", IS_ON),
    ]),
    T("Targets", "map", (97, 2), "ip/traffic-flow/target", name="Traffic Flow Target", fulltitle="Traffic Flow Targets",
      nameval="Dst. Address", refetchonchange=1,
      change=lambda verb, attrs, row: edited("ip/traffic-flow/target", verb,
                                             {"disabled": "false", **attrs} if verb == "add" else attrs, row), c=[
          F("Src. Address", "union", None, "src-address", [F("", "ipaddr", "u9"), F("", "ip6addr", "aa")], opt=1, single=1, width=100),
          either("Dst. Address", "u1", "a8", "dst-address", network=False, width=100),
          F("Port", "number", "u2", "port", max=65535, width=65, **{"def": 1234}),
          F("Version", "enm", "u3", "version", values=static(n1="1", n5="5", n9="9", n10="IPFIX"), alias={"10": "IPFIX", "ipfix": "IPFIX"}, width=100,
            **{"def": 9}),
          F("v9/IPFIX Template Refresh", "number", "u4", on="v9", min=1, **{"def": 20}),
          F("v9/IPFIX Template Timeout", "number", "u5", on="v9", min=1, **{"def": 1800}),
          ENABLE, ABOUT,
          {"name": "v9", "type": "cond", "c": [{"on": "Version", "pred": {"type": "number", "value": [9, 10]}}]},
      ]),
], group="IP")


# ---- kid control ----
def hours(name, id, key, **attrs):
    """Times of a day, sent as the first and the last second of each part."""
    def read(row):
        value = text(row.get(key))
        if value in ("", "none"):
            return None
        return ",".join("-".join(str(int(seconds(edge))) for edge in part.split("-")) for part in value.split(","))

    def write(value, attrs_):
        parts = ["-".join(f"{int(edge) // 3600:02}:{int(edge) // 60 % 60:02}" for edge in (part.split("-") * 2)[:2])
                 for part in value.split(",") if part]
        attrs_[key] = ",".join(parts) or ("none" if not key.startswith("unlimited") else "")
    edge = F("", "interval", max=86400)
    return F(name, "multinumberrange", id, key, [F("", "tuple", c=[edge, dict(edge)], sep="-")], read=read, write=write, max=32,
             width=100, **attrs)


DAYS = ("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat")

KID_CONTROL = W("Kid Control", [
    T("Kids", "map", (134, 2), "ip/kid-control", name="Kid", nameval="Name", prefix="kid", run={1: "pause", 2: "resume"}, c=[
        F("Name", "string", "sfe0010", "name", width=100),
        *(hours(day, f"U{0xa + n:x}", day.lower()) for n, day in enumerate(DAYS)),
        LINE,
        F("Rate Limit", "string", "s4", "rate-limit", opt=1),
        ABOUT,
        *(hours("Unlimited Rate " + day, f"U{0x14 + n:x}", "unlimited-rate-" + day.lower()) for n, day in enumerate(DAYS)),
        LINE,
        F("Pause Duration", "interval", "u7", "pause-duration", opt=1, ro=1),
        F("Pause Till", "dateandtime", "u8", "pause-till", opt=1, ro=1),
        F("Pause", "doit", cmd=1), F("Resume", "doit", cmd=2),
        ENABLE,
        F("paused", "flag", "b67", "paused", band=1, hint="P"),
        F("blocked", "flag", "b65", "blocked", band=1, hint="B"), F("rate limited", "flag", "b66", "rate-limited", band=1, hint="L"),
    ]),
    T("Devices", "map", (134, 1), "ip/kid-control/device", name="Kid Control Device", nameval="Name", prefix="device",
      autorefresh=1000, run={3: "reset-counters"}, c=[
          F("Name", "string", "sfe0010", "name", width=100),
          F("MAC Address", "macaddr", "r2", "mac-address", width=120),
          F("User", "enm", "u3", "user", values=dynamic(134, 2), width=80),
          F("IP Address", "multi", "M1", "ip-address", [either("", "u1", "a2", None, network=False)], ro=1, width=100),
          F("Rate Up/Down", "tuple", c=[
              F("Rate Up", "bitrate", "uca", read=lambda row: _half(row, "rate-up-down", 0), opt=1, ro=1, width=80),
              F("Rate Down", "bitrate", "uc9", read=lambda row: _half(row, "rate-up-down", 1), opt=1, ro=1, width=80)], separate=1),
          F("Bytes", "tuple", c=[
              F("Bytes Up", "bigdecimal", "qcc", read=lambda row: _tenth(row.get("bytes-up")), opt=1, ro=1, width=80),
              F("Bytes Down", "bigdecimal", "qcb", read=lambda row: _tenth(row.get("bytes-down")), opt=1, ro=1, width=80)], separate=1),
          F("Activity", "string", "s11", "activity", opt=1, ro=1, width=80),
          ENABLE,
          F("blocked", "flag", "b65", "blocked", band=1, hint="B"), F("rate limited", "flag", "b66", "limited", band=1, hint="L"),
          AUTOMATIC,
          F("Reset Counters", "doit", cmd=3, icon=100),
      ]),
], group="IP", prio=110)


def _half(row, key, part):
    halves = text(row.get(key)).split("/")
    return halves[part] if len(halves) == 2 else None


def _tenth(value):
    return None if value in (None, "") else str(value)


# ---- small services ----
def media_change(verb, attrs, row):
    if verb == "add":
        for key, label in (("interface", "Interface"), ("path", "Path"), ("allowed-ip", "Allowed IP")):
            if not attrs.get(key):
                raise ValueError(label + " is needed. OpenROS serves one folder to chosen clients only")
        attrs.setdefault("friendly-name", "OpenROS")
        attrs.setdefault("disabled", "false")
    return edited("ip/media", verb, attrs, row)


def reverse_change(verb, attrs, row):
    if verb == "add":
        for key, label in (("sni", "SNI"), ("ip-address", "IP Address"), ("certificate", "Certificate")):
            if attrs.get(key, "none") == "none":
                raise ValueError(label + " is needed. OpenROS ends the client's connection itself and opens its own to the server")
        here = lans()
        if len(here) != 1:
            raise ValueError("OpenROS must know which local network this rule serves. Add it in the terminal with interface, "
                             "listen-address and allowed-address. It can be edited here then")
        (port, address), = here.items()
        attrs = {"interface": port, "listen-address": str(address.ip), "allowed-address": str(address.network),
                 "upstream-name": attrs["sni"], **attrs}
        attrs.setdefault("disabled", "false")
    return edited("ip/reverse-proxy", verb, attrs, row)


def _thumbnails(value, attrs):
    attrs["thumbnails"] = value or "automatic"


MEDIA = W("Media", [
    T("Media", "map", (28, 1), "ip/media", name="Media", change=media_change, c=[
        F("Interface", "enm", "u1", "interface", values=INTERFACES, width=120),
        F("Path", "string", "s4", "path", opt=1, width=100),
        F("Friendly Name", "string", "s5", "friendly-name", opt=1, width=200),
        F("Allowed IP", "ipaddr", "u6", "allowed-ip", opt=1, width=100),
        F("Allowed Hostname", "string", "s8", "allowed-hostname", opt=1, width=100),
        F("Status", "string", "s7", "status", ro=1, width=150),
        ENABLE, REMARK, AUTOMATIC,
    ]),
    T("Settings", "item", (28, 1), "ip/media/settings", name="Media Settings", change=settled("ip/media/settings"), autorefresh=1000, c=[
        F("Thumbnails", "string", "s1", "thumbnails", opt=1, width=100, write=_thumbnails,
          read=lambda row: "" if row.get("thumbnails", "automatic") == "automatic" else row["thumbnails"]),
    ]),
], group="IP")

SQUEEZE = static("none", "simple", "", "compress headers", "", "", "", "compress all")
PACKING = W("Packing", [T("IP Packing", "map", (10, 2), "ip/packing", name="IP Packer", nameval="Interface", c=[
    F("Interface", "enm", "u4", "interface", values=INTERFACES, width=120),
    F("Packing", "enm", "u1", "packing", values=SQUEEZE, width=60, **{"def": 1}),
    F("Unpacking", "enm", "u2", "unpacking", values=SQUEEZE, width=60, **{"def": 1}),
    F("Aggregated Size", "number", "u3", "aggregated-size", min=20, max=16384, width=60, **{"def": 1500}),
    ENABLE,
])], group="IP")

REVERSE_PROXY = W("Reverse Proxy", [T("Rules", "map", (168, 2), "ip/reverse-proxy", name="Rule",
                                       change=reverse_change, c=[
    F("SNI", "string", "s1", "sni", width=70),
    F("IP Address", "union", None, "ip-address", [F("", "ipaddr", "u2", zeroinvalid=1), F("", "ip6addr", "a5", zeroinvalid=1)],
      single=1, width=100),
    F("Port", "number", "u3", "port", max=65535, width=70),
    F("Certificate", "enm", "u4", "certificate", values=default(0xFFFFFFFF, "none", OWN_CERTIFICATES), width=100,
      **{"def": 0xFFFFFFFF}),
    F("VRF", "enm", "u6", "vrf", values=VRFS, width=65),
    ENABLE, ABOUT, REMARK, AUTOMATIC,
])], group="IP")


# ---- cloud ----
def _ddns(value, attrs):
    attrs["ddns-enabled"] = "true" if value == "true" else "false"


def _home(value, attrs):
    attrs["back-to-home-vpn"] = "true" if value == "enabled" else "false"


def expiry(first, second, **attrs):
    """A moment, or never. The second identifier takes a time from now."""
    def write(value, attrs_):
        attrs_["expires"] = value.replace(" ", "T") + "Z" if re.match(r"\d{4}-", value) else value

    def after(value, attrs_):
        import time
        if value:
            attrs_["expires"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + seconds(value)))
    return F("Expires", "union", c=[
        F("", "enm", first, "expires", [F("", "dateandtime")], values=static(n4294967295="never"), write=write, **{"def": 0xFFFFFFFF}),
        F("", "interval", second, read=lambda row: None, write=after)], single=1, width=80, **attrs)


def cloud_change(verb, attrs, row):
    now = listed("ip/cloud")[0]
    if attrs.get("ddns-enabled") == "true" and not (now.get("server") and now.get("record-name")):
        raise ValueError("OpenROS updates a DNS server of your own. Set server, zone, record-name and the key in the terminal first")
    if attrs.get("back-to-home-vpn") == "true" and not (now.get("interface") and now.get("endpoint")):
        raise ValueError("Set interface and endpoint in the terminal first. Devices connect to that address, without a relay")
    return settled("ip/cloud")(verb, attrs, row)


def home_user_change(verb, attrs, row):
    if verb == "add" and not attrs.get("public-key"):
        raise ValueError("Public key is needed. Make the key pair on the device that will connect, so its private key stays there")
    return edited("ip/cloud/back-to-home-user", verb, attrs, row)


def home_file_change(verb, attrs, row):
    if verb == "add":
        users = [user["name"] for user in listed("ip/cloud/back-to-home-user")]
        if len(users) != 1:
            raise ValueError("OpenROS shares a file with one Back To Home user. "
                             + ("Choose which in the terminal with user" if users else "Add the user first"))
        attrs = {"user": users[0], **attrs}
    try:
        return edited("ip/cloud/back-to-home-file", verb, attrs, row)
    except FileNotFoundError:
        raise ValueError("The router has no file of this name") from None


MODES = {"none": "disabled", "read": "read-only", "read-write": "full"}
VPN = {"on": "hasvpn"}

def _unless_off(status):
    """The original leaves the status of a service that is off empty."""
    return "" if status == "disabled" else status


CLOUD = W("Cloud", [
    T("Cloud", "item", (123, 1), "ip/cloud", change=cloud_change, autorefresh=1000, run={1: "force-update"}, c=[
        tab("Cloud"),
        F("DDNS Enabled", "enm", "b64", "ddns-enabled", values=static(n0="auto", n1="yes"), compact=1, radio=1, write=_ddns,
          read=lambda row: "yes" if row.get("ddns-enabled") else "auto"),
        whole("DDNS Update Interval", "u7d", "ddns-update-interval", min=60, opt=1),
        fixed("Update Time", "bool", "b73", show="false"),
        F("Public Address", "ipaddr", "u71", "public-address", opt=1, ro=1),
        F("Public IPv6 Address", "ip6addr", "a7c", "public-ipv6-address", opt=1, ro=1),
        F("DNS Name", "string", "s70", "dns-name", cols=20, ro=1),
        LINE,
        F("Use Local Address", "bool", "b74", "use-local-address"),
        tab("BTH VPN", **VPN),
        F("Back To Home VPN", "enm", "u7e", "back-to-home-vpn", values=static(n1="revoked and disabled", n2="enabled"), compact=1,
          radio=1, write=_home, read=lambda row: "enabled" if row.get("back-to-home-vpn") else "revoked and disabled", **VPN),
        # The VPN is always reached directly. There are no relays.
        fixed("VPN Prefer Relay Code", "string", "s92", show="", opt=1, **VPN),
        F("VPN DNS Name", "string", "s81", "vpn-dns-name", cols=20, ro=1, **VPN),
        F("VPN Port", "number", "u82", "vpn-port", opt=1, ro=1, read=lambda row: row.get("vpn-port") if row.get("back-to-home-vpn") else 0, **VPN),
        F("VPN Status", "string", "s87", "vpn-status", ro=1, read=lambda row: _unless_off(row.get("vpn-status")), **VPN),
        fixed("VPN Relay IPv4 Status", "string", "s90", show="", ro=1, **VPN),
        fixed("VPN Relay IPv6 Status", "string", "s91", show="", ro=1, **VPN),
        F("VPN Relay RTTs", "multistring", "S8f", c=[F()], opt=1, ro=1, **VPN),
        F("VPN Relay Codes", "multistring", "S8e", c=[F()], opt=1, ro=1, **VPN),
        F("VPN Relay Addresses", "multiipaddr", "U8c", c=[F("", "ipaddr")], opt=1, ro=1, **VPN),
        F("VPN Relay IPv6 Addresses", "multiip6addr", "A8d", c=[F("", "ip6addr")], opt=1, ro=1, **VPN),
        F("VPN Private Key", "secret", "s83", ro=1, **VPN),
        F("VPN Public Key", "string", "s84", "vpn-public-key", ro=1, **VPN),
        F("VPN Peer Private Key", "secret", "s85", ro=1, **VPN),
        F("VPN Peer Public Key", "string", "s86", ro=1, read=lambda row: None if row.get("back-to-home-vpn") else "", **VPN),
        F("VPN Interface", "enm", "u88", "vpn-interface", values=INTERFACES, opt=1, ro=1, **VPN),
        tab("BTH VPN WireGuard", **VPN),
        F("VPN WireGuard Client Config", "multilinestring", "s89", lines=17, opt=1, ro=1, **VPN),
        F("VPN WireGuard Client Config QRCode", "multilinestring", "s8a", lines=80, qr=1, opt=1, ro=1, **VPN),
        {"type": "statusbar", "c": [F("", "string", "s65", "ddns-status", ro=1, read=lambda row: _unless_off(row.get("ddns-status"))),
                                    F("", "string", "s72", ro=1)]},
        ABOUT,
        F("Force Update", "doit", cmd=1),
        dict(shortcut("Back To Home Users", "IP", ("Cloud", "Back To Home Users")), **VPN),
        dict(shortcut("Back To Home Files", "IP", ("Cloud", "Back To Home Files")), **VPN),
        {"name": "hasvpn", "type": "cond", "hide": 1, "c": [{"pred": {"type": "syscap", "value": 68}}]},
    ]),
    T("Back To Home Users", "map", (156, 1), "ip/cloud/back-to-home-user", name="Back To Home User", nameval="Name", prefix="user",
      change=home_user_change,
      hide=1, autorefresh=1000, refreshfilter=65536, c=[
          F("id", "number", "ufe0001", nonpublic=1, ro=1),
          tab("User"),
          F("Name", "string", "sfe0010", "name", width=100),
          LINE,
          F("Allow LAN", "bool", "b3", "allow-lan", width=50),
          expiry("u2", "u8", on="newe"),
          F("Client Address", "multi", "M6", "client-address", [F("", "addr", allow="46/", req=1)], ro=1, width=120),
          LINE,
          F("Private key", "secret", "s4", on="newe", opt=1),
          F("Public key", "string", "s5", "public-key", on="newe"),
          tab("File Access"),
          F("File Access Mode", "enm", "ua", "file-access-mode", values=static("", "disabled", "read-only", "full"), alias=MODES,
            compact=1, radio=1),
          {"type": "deck", "panes": [{"on": node["on"], "c": [dict(node, on="files")]}
                                     for node in file_field("File Access Path", "sb", None, 5)]},
          F("File Access Token", "secret", "sc", on="files", ro=1),
          tab("Config", on="notnew"),
          F("Client Config", "multilinestring", "s3ec", "client-config", lines=12, on="notnew", opt=1, ro=1),
          F("Client QR", "multilinestring", "s3eb", lines=86, on="notnew", qr=1, opt=1, ro=1),
          ENABLE, REMARK,
          F("active", "flag", "b7", "active", band=1, hint="A"),
          UNTIL_NEW, UNTIL_OLD,
          {"name": "newe", "type": "cond", "makero": 1, "c": [{"on": "id", "pred": {"type": "number", "value": [0]}}]},
          when("notnew", "id", {"type": "not", "pred": {"type": "number", "value": [0]}}),
          when("files", "File Access Mode", {"type": "not", "pred": {"type": "number", "value": [1]}}),
          UNTIL_NEW, UNTIL_OLD,
      ]),
    T("Back To Home Files", "map", (156, 2), "ip/cloud/back-to-home-file", name="File Share", hide=1, autorefresh=2000,
      change=home_file_change, c=[
        F("id", "number", "ufe0001", nonpublic=1, ro=1),
        *file_field("Path", "s1", "path", None, width=100),
        LINE,
        expiry("u7", "ua"),
        F("Allow Uploads", "bool", "b9", "allow-uploads", width=50),
        F("File Share Key", "string", "s2", ro=1, width=120),
        F("File Share Url", "string", "s3", "file-share-url", url=1, ro=1),
        F("File Direct Url", "string", "s6", "file-direct-url", url=1, ro=1),
        F("Downloads", "number", "u8", "downloads", ro=1),
        ENABLE, ABOUT, BROKEN, REMARK, AUTOMATIC, UNTIL_NEW, UNTIL_OLD,
    ]),
], group="IP")

ADDRESSES = W("Addresses", [
    T("Address", "map", (20, 1), "ip/address", name="Address", nameval="Address", refetchonchange=1, c=[
        F("Address", "network", "u1", "address", maskid="u3", hostnonzero=1, zeroinvalid=1, width=100),
        F("Network", "ipaddr", "u2", "network", opt=1, width=90),
        F("Interface", "enm", "ua", "interface", values=INTERFACES, width=90),
        F("VRF", "enm", "u6", "vrf", ro=1, values=VRFS, width=90),
        ENABLE, AUTOMATIC, BROKEN, REMARK,
        F("slave", "flag", "bb", "slave", hint="S"),
    ]),
], group="IP", prio=110)

WINDOWS = [ADDRESSES, ROUTES, ROUTES6, ARP, DNS, POOL, NEIGHBORS, SERVICES, SETTINGS, VRF, SSH, SNMP, PROXY, SOCKS, SOCKSIFY, UPNP, NAT_PMP,
           TFTP, SMB, TRAFFIC_FLOW, KID_CONTROL, MEDIA, PACKING, REVERSE_PROXY, CLOUD]
