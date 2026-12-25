# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox windows of the Routing menu. FRR does the work behind them."""
import openros_routing as routing
import openros_routing_filters as filters
import openros_routing_multicast as multicast
import openros_routing_policy as policy
import openros_winbox_routing_data as data
from openros_winbox_forms import (ABOUT, AUTOMATIC, BROKEN, ENABLE, INTERFACES, LINE, REMARK, F, T, W, default, dynamic,
                                  negated, pair, static, tab, text)
from openros_winbox_routing_data import listed, readonly, table

TABLES, VRFS, IDS, LISTS = (dynamic(*path) for path in ((44, 20), (20, 101), (44, 25), (20, 90)))
CHAINS, SELECTS, NUMBERS, NETWORKS = (dynamic(44, n) for n in (80, 82, 84, 86))
COMMUNITIES, EXTENDED, LARGE = (dynamic(44, n) for n in (90, 91, 92))
INSTANCES, TEMPLATES, AREAS, OSPFS, RIPS, PIMS = (dynamic(44, n) for n in (48, 32, 113, 109, 117, 96))
MARKED = dynamic(44, 20, pred={"type": "slot", "slot": "usage",
                               "pred": {"type": "not", "pred": {"type": "number", "value": [2]}}})
PLACES = pair(INTERFACES, LISTS)
SOURCES = {"n2": "connected", "n3": "static", "n4": "rip", "n6": "ospf", "n8": "bgp", "n9": "vpn", "n10": "dhcp",
           "n12": "fantasy", "n20": "modem", "n21": "bgp-mpls-vpn", "n25": "slaac", "n26": "isis"}
AFIS = static(n1="ip", n2="ipv6", n3="l2vpn", n4="vpnv4", n5="vpnv6", n6="l2vpn cisco", n14="evpn")
ORIGINATE = static("never", "if installed", "always")
ORIGINATE_IGP = static(n0="always", n1="never", n2="if installed")
ROLES = static(n1="ibgp", n2="ibgp rr", n63="ebgp", n64="ebgp provider", n65="ebgp rs", n66="ebgp rs client",
               n67="ebgp customer", n68="ebgp peer")
SMALL = {"type": "not", "pred": {"type": "arch", "value": "smips"}}


# ---- fields that many tabs have ----
def opt(name, kind, id, key=None, c=None, *, wide=None, once=False, **attrs):
    """A value that need not be set. once marks the few that can also be hidden from the form."""
    outer = {**({"width": wide} if wide else {}), **({"opt": 1} if once else {})}
    return F(name, "opt", None, None, [F("", kind, id, key, c, **attrs)], **outer)


def name(width=None, **attrs):
    return F("Name", "string", "sfe0010", "name", **({"width": width} if width else {}), **attrs)


def switch(label, id, key=None, wide=None):
    return opt(label, "bool", id, key, wide=wide)


def chosen(label, id, key, values, wide=None):
    """The name of something, with those that exist to choose from."""
    return opt(label, "string", id, key, values=values, wide=wide)


def vrf(id, wide=None, key="vrf", kind="enm"):
    return opt("VRF", kind, id, key, values=VRFS, alias={"default": "main"}, wide=wide,
               read=lambda row: row.get(key, "default"))


def route_table(id, wide=None, key=None, child=True):
    return opt("Routing Table", "enm", id, key, [F("", "number")] if child else None, values=TABLES, wide=wide)


def redistribute(id, key="redistribute", label="Redistribute"):
    return opt(label, "set", id, key, values=static(**SOURCES), compact=1)


def places(label, outer, inner, key="interfaces", **attrs):
    """Interfaces and interface lists."""
    return F(label, "multi", outer, key, [F("", "enm", inner, values=PLACES)], **attrs)


def networks(label, outer, inner, key, allow="46", **attrs):
    return F(label, "multi", outer, key, [F("", "addr", inner, allow=allow, req=1)], **attrs)


def number_pair(label, id, sub, key, wide=60, **attrs):
    """An AS number. The second one, for confederations, has nothing behind it."""
    return F(label, "opt", None, None, [F("", "tuple", None, None, [
        F("AS", "opt", None, None, [F("", "as", id, key)]), F("Sub AS", "opt", None, None, [F("", "as", sub)], opt=1)], separate=1)],
        width=wide, **attrs)


def names_only(path, rows, title=None, **attrs):
    page = T("", "map", path, None, [F("Name", "string", "sfe0010", "name")], nameval="Name", rows=rows, change=readonly, **attrs)
    page.update({"name": ""}, **({"title": title} if title else {}))
    if not title:
        del page["title"]
    return page


def label(value):
    """The filter of a list, by the names in one of its columns."""
    return lambda values: {"type": "filter", "filteron": value, "values": values}


def pane(*vals, c):
    return {"vals": list(vals), "c": list(c)}


# ---- Tables, Rules, Router IDs ----
TABLES_WINDOW = W("Tables", [
    T("Tables", "map", (44, 20), "routing/table", name="Routing Table", nameval="Name", prefix="rtab-", rows=data.table_rows,
      change=data.table_change, c=[
        name(120), F("FIB", "bool", "b2", "fib", width=55), F("usage", "number", "u5", "usage", nonpublic=1, ro=1),
        REMARK, AUTOMATIC, ENABLE, BROKEN, F("used", "flag", "b3", "used", hint="U")]),
], group="Routing", prio=111)

RULES_WINDOW = W("Rules", [
    T("Rules", "map", (44, 18), "routing/rule", name="Policy Routing Rule", icons={"0": 70}, nameval="Routing Mark", ordered=1,
      rows=data.rule_rows, c=[
        opt("Src. Address", "addr", "m1", "src-address", allow="64iv/", req=1, wide=90),
        opt("Dst. Address", "addr", "m2", "dst-address", allow="64iv/", req=1, wide=90),
        opt("Routing Mark", "enm", "u5", "routing-mark", values=MARKED, wide=70),
        opt("Interface", "enm", "u6", "interface", values=INTERFACES, wide=70), LINE,
        opt("Chain", "string", "se", "chain", values=dynamic(44, 19), wide=70),
        F("Action", "enm", "u7", "action", width=70, values=static(
            n0="lookup", n1="unreachable", n2="drop", n3="lookup only in table", n4="mangle")),
        {"type": "deck", "selon": "Action", "panes": [pane(0, 3, c=[
            F("Table", "enm", "ua", "table", values=default(4095, "local", MARKED), width=70)])]},
        opt("Min Prefix", "number", "uc", "min-prefix", opt=1, wide=60), F("VRF", "bool", "bb", "vrf", opt=1, width=40),
        ENABLE, REMARK, BROKEN]),
], group="Routing", prio=111)

IDS_WINDOW = W("Router ID", [
    T("Router IDs", "map", (44, 25), policy.ID, name="Router ID", nameval="Name",
      prefix="id-", rows=data.id_rows, change=data.id_change, c=[
        name(), opt("ID", "ipaddr", "u65", "id", wide=120),
        F("Select Dynamic ID", "set", "u68", "select-dynamic-id", width=60, values=static(
            n1="only static", n2="only loopback", n3="only vrf", n4="only active", n5="any", n6="lowest")),
        opt("Select From VRF", "enm", "u67", "select-from-vrf", values=VRFS, wide=80), LINE,
        F("Dynamic ID", "ipaddr", "u66", "dynamic-id", opt=1, ro=1, width=100), ENABLE, AUTOMATIC, BROKEN, REMARK]),
], group="Routing")


# ---- BGP ----
def identity(address, reference, wide=None):
    return F("Router ID", "opt", None, None, [F("", "union", None, "router-id", [
        F("IP", "ipaddr", address), F("Router ID Name", "enm", reference, values=IDS)], single=1)], **({"width": wide} if wide else {}))


def affinity(label, id, optional=True, ending=()):
    """Which process serves a peer. FRR has one process for all of them, so there is nothing to choose."""
    values = static(n4294967288="remote as", n4294967290="vrf", n4294967291="afi", n4294967292="instance",
                    n4294967293="alone", n4294967294="main")
    if ending:
        values = default(*ending, values)
    make = opt if optional else F
    return make(label, "enm", id, None, [F("", "number")], values=values)


INPUT, OUTPUT = ("Input Affinity", "u2c200b"), ("Output Affinity", "u2c200c")
NLRI = ("Cisco VPLS NLRI Length Format", "enm", "u2c201d", static("auto bits", "auto bytes", "bits", "bytes"))


def peer_times():
    return [opt("Hold Time", "interval", "u2c2016", "hold-time", values=static("infinity"), min=3, max=65535),
            opt("Keepalive Time", "interval", "u2c2015", "keepalive-time", scale=100, min=100, max=180000),
            switch("Use BFD", "b2c201f", "use-bfd", 55), LINE]


def peer_output(blackhole):
    return [redistribute("u2c2027", label="Output Redistribute"),
            opt("Default Originate", "enm", "u2c2028", "default-originate", values=ORIGINATE),
            *([switch("Network Blackhole", "b2c2025", "output-blackhole")] if blackhole else []),
            switch("No Early Cut", "b2c2020"), switch("Keep Sent Attributes", "b2c2038"), LINE,
            affinity(*INPUT), affinity(*OUTPUT, ending=(4294967289, "input"))]


def peer_attributes(**attrs):
    return [tab("Attributes"),
            opt("Nexthop Choice", "enm", "u2c2026", "nexthop-choice", values=static("default", "force self", "propagate")),
            LINE, switch("AS Override", "b2c201c", "as-override"),
            opt("Default Prepend", "number", "u2c2013", "default-prepend", max=255, **attrs), LINE,
            opt("Allow AS In", "number", "u2c2017", "allow-as-in", max=10),
            switch("Ignore AS Path Length", "b2c3008", "ignore-as-path"),
            switch("Remove Private AS", "b2c201b", "remove-private-as"), LINE, opt(*NLRI[:3], values=NLRI[3])]


def peer_filters():
    return [tab("Filter"), chosen("Input Filter", "s2c202a", "input-filter", CHAINS),
            chosen("Input Accept NLRI", "s2c202d", "input-accept-nlri", NETWORKS),
            chosen("Input Accept Communities", "s2c203b", "input-accept-communities", COMMUNITIES),
            chosen("Input Accept Ext Communities", "s2c203c", "input-accept-ext-communities", EXTENDED),
            chosen("Input Accept Large Communities", "s2c203d", "input-accept-large-communities", LARGE),
            chosen("Input Filter Communities", "s2c202e", "input-filter-communities", COMMUNITIES),
            chosen("Input Filter Ext Communities", "s2c202f", "input-filter-ext-communities", EXTENDED),
            chosen("Input Filter Large Communities", "s2c2030", "input-filter-large-communities", LARGE),
            chosen("Input Filter Unknown", "s2c2031", "input-filter-unknown", NUMBERS), LINE,
            chosen("Output Filter", "s2c2019", "output-filter", CHAINS),
            chosen("Output Selection Policy", "s2c2034", "output-selection-policy", SELECTS),
            chosen("Output Network", "s2c201a", "output-network", NETWORKS)]


def parents(label):
    return F(label, "multinumber", "U2c2033", "templates", [F("", "enm", values=TEMPLATES)], opt=1, width=80)


BGP_INSTANCE = [
    name(100, min=1), route_table("u2c3002", 100, "table", child=False), vrf("u2c3001", 100),
    identity("u2c3004", "u2c3003", 100), number_pair("AS", "u2c3005", "u2c3006", "as", 100),
    opt("Cluster ID", "ipaddr", "u2c3007", "cluster-id", wide=100), switch("Ignore AS Path", "b2c3008", "ignore-as-path", 100),
    opt("Multipath", "number", "u2c3009", "multipath", wide=100), ENABLE, BROKEN, ABOUT]

BGP_TEMPLATE = [
    tab("General"), name(100),
    F("AS", "tuple", None, None, [F("", "as", "u2c3005", "as"), F("", "opt", None, None, [F("", "as", "u2c3006")])], opt=1, width=60),
    opt("AFI", "set", "u2c200e", "afi", values=AFIS, compact=1, wide=50), LINE, switch("Multihop", "b2c201e", "multihop", 50), LINE,
    parents("Templates"), tab("Extra"), *peer_times(), route_table("u2c2006", 70), vrf("u2c3001", 70, None), LINE,
    opt("Cluster ID", "ipaddr", "u2c3007", "cluster-id"),
    switch("No Client To Client Reflection", "b2c2002", "no-client-to-client-reflection"), LINE,
    *peer_output(False), *peer_attributes(), *peer_filters(), F("default", "flag", "bfe000d", "default", hint="*"),
    ENABLE, ABOUT, BROKEN, REMARK]
# A template belongs to no instance, so it has no VRF to show.
del BGP_TEMPLATE[next(i for i, node in enumerate(BGP_TEMPLATE) if node.get("name") == "VRF")]["c"][0]["_read"]

BGP_CONNECTION = [
    tab("General"), name(100), F("Instance", "enm", "u2c220a", "instance", values=INSTANCES), parents("Template"),
    number_pair("AS", "u2c3005", "u2c3006", "as"), opt("AFI", "set", "u2c200e", "afi", values=AFIS, compact=1, wide=50),
    opt("Router ID", "ipaddr", "u2c3004", values=IDS, wide=80), LINE,
    opt("Remote Address", "addr", "m2c2202", "remote-address", allow="46i/", req=1, width=100),
    opt("Remote Port", "number", "u2c2209", "remote-port", wide=50), number_pair("Remote AS", "u2c2011", "u2c2012", "remote-as"),
    chosen("Remote Allow AS", "s2c2207", "allowed-as", NUMBERS), LINE,
    opt("Local Address", "addr", "m2c2201", "local-address", allow="46i", req=1), opt("Local Port", "number", "u2c2208"),
    F("Local Role", "enm", "u2c2206", "local-role", values=ROLES, width=60), opt("TCP MD5 Key", "secret", "s2c2203", "tcp-md5-key", max=80),
    LINE, switch("Multihop", "b2c201e", "multihop", 50), opt("Tx TTL", "number", "u2c200f", "tx-ttl", min=1, max=255, wide=50),
    opt("Rx Min TTL", "number", "u2c2010", "remote-ttl", min=1, max=255), LINE,
    switch("Connect", "b2c2204", "connect", 50), switch("Listen", "b2c2205", "listen", 50),
    tab("Extra"), *peer_times(), route_table("u2c2006", 70, "table"), vrf("u2c3001", 70), LINE,
    switch("No Client To Client Reflection", "b2c2002", "no-client-to-client-reflection"), LINE,
    *peer_output(True), *peer_attributes(opt=1), *peer_filters(), AUTOMATIC, ENABLE, BROKEN, REMARK, ABOUT]


def seen(label, id, key, **attrs):
    return F(label, "set", id, key, values=AFIS, **attrs)


def follow(label):
    return {"name": label, "type": "contextmenu", "group": "Routing", "globalbutton": 1, "open": "BGP", "tab": label,
            "link": [{"src": "Remote Address", "dst": "Remote Address"}]}


BGP_SESSION = [
    tab("General"), name(100), F("Prefix Count", "number", "u2c210a", "prefix-count", width=80),
    F("Instance", "enm", "u2c220a", "instance", values=INSTANCES), LINE,
    F("Uptime", "age", "u2c2109", "uptime", scale=100, _past=1, opt=1, ro=1, width=80),
    tab("Remote"), F("Remote Address", "addr", "m2c2202", "remote-address", allow="46iv", req=1, width=80),
    F("Remote AS", "tuple", None, None, [
        F("", "as", "u2c2011", "remote-as"), F("", "opt", None, None, [F("", "as", "u2c2012")])], width=60),
    seen("Remote AFI", "u2c211c", "remote-afi", width=50, **{"def": 2}), F("Remote ID", "ipaddr", "u2c2103", "remote-id", width=80),
    F("Remote Refused Capability", "bool", "b2c2126"),
    F("Remote Capabilities", "set", "u2c2117", "remote-capabilities", width=80, values=static(
        n1="mp", n2="rr", n3="orf", n5="enhe", n6="em", n7="sec", n8="ml", n9="role", n22="fqdn", n24="llgr", n25="err", n26="ap",
        n27="ms", n28="dyn", n30="as4", n31="gr")), LINE,
    F("Remote GR Restart", "bool", "b2c2119", "remote-gr-restart"), F("Remote GR Time", "number", "u2c2118", "remote-gr-time", opt=1),
    seen("Remote GR AFI", "u2c211a", None), seen("Remote GR AFI Fw. Path", "u2c211b", None),
    seen("Remote EOR", "u2c2115", "remote-eor"), F("Remote Last Notification", "raw", "r2c2127"), LINE,
    F("Remote Hold Time", "interval", "u2c2104", values=static("infinity"), min=3, max=65535),
    tab("Local"), F("Local Role", "enm", "u2c2206", "local-role", values=ROLES),
    F("Local Address", "addr", "m2c2201", "local-address", allow="46iv", req=1, width=80),
    seen("Local AFI", "u2c200e", "local-afi", width=50, **{"def": 2}), F("Local ID", "ipaddr", "u64", "local-id", width=80),
    F("Local Capabilities", "set", "u2c2116", "local-capabilities", values=static(n1="mp", n2="rr", n30="as4", n31="gr"), width=80), LINE,
    seen("Local EOR", "u2c2114", "local-eor"), F("Multihop", "bool", "b2c201e", "multihop"), LINE,
    F("Routing Table", "enm", "u2c2006", "table", [F("", "number")], values=TABLES),
    F("VRF", "enm", "u2c3001", "vrf", values=VRFS, alias={"default": "main"}), LINE,
    F("Local Cluster ID", "ipaddr", "u2c3007", "cluster-id", opt=1),
    F("No Client To Client Reflection", "bool", "b2c2002", "no-client-to-client-reflection"), LINE,
    F("Default Originate", "enm", "u2c2028", "default-originate", values=ORIGINATE), F("No Early Cut", "bool", "b2c2020"),
    F("Keep Sent Attributes", "bool", "b2c2038"), F("Local Last Notification", "raw", "r2c2128"), LINE,
    F("Hold Time", "interval", "u2c2016", "hold-time", values=static("infinity")),
    F("Keepalive Time", "interval", "u2c2015", "keepalive-time", scale=100, opt=1), F("Use BFD", "bool", "b2c201f", "use-bfd"), LINE,
    affinity(*INPUT, optional=False), affinity(*OUTPUT, optional=False, ending=(4294967289, "input")),
    tab("Attributes"), F("Nexthop Choice", "enm", "u2c2026", "nexthop-choice", values=static("default", "force self", "propagate")), LINE,
    F("AS Override", "bool", "b2c201c", "as-override"), opt("Default Prepend", "number", "u2c2013", "default-prepend", max=255), LINE,
    F("Allow AS In", "number", "u2c2017", "allow-as-in"), F("Remove Private AS", "bool", "b2c201b", "remove-private-as"), LINE,
    F(*NLRI[:3], values=NLRI[3]),
    tab("Filter"), F("Input Filter", "string", "s2c202a", "input-filter", values=CHAINS, width=80), LINE,
    F("Output Filter", "string", "s2c2019", "output-filter", values=CHAINS, width=80),
    F("Output Selection Policy", "string", "s2c2034", "output-selection-policy", values=SELECTS, width=80),
    F("Output Network", "string", "s2c201a", "output-network", values=NETWORKS),
    tab("Stats"), F("Tx/Rx Messages", "tuple", None, None, [
        F("Tx Messages", "bigdecimal", "q2c210d", "tx-messages", width=55),
        F("Rx Messages", "bigdecimal", "q2c210e", "rx-messages", width=55)], separate=1),
    F("Tx/Rx Bytes", "tuple", None, None, [F("Tx Bytes", "bigbytes", "q2c210b"), F("Rx Bytes", "bigbytes", "q2c210c")], separate=1), LINE,
    F("IBGP", "bool", "b2c212b", "ibgp"), F("EBGP", "bool", "b2c212c", "ebgp"),
    F("Limit Exceeded", "bool", "b2c212d", "limit-exceeded"), F("Stopped", "bool", "b2c212e", "stopped"),
    F("established", "flag", "u2c2108", "established", val=6, hint="E"),
    follow("Resend"), follow("Refresh"), F("Stop", "doit", cmd=6), follow("Clear"), follow("Dump Adv.")]

SESSION = F("Remote Address", "enm", "ufe0001", values=dynamic(44, 33))
ONE_AFI = F("AFI", "enm", "u1", values=static("", "ip", "ipv6", "l2vpn", "vpnv4"), **{"def": 1})
SAVE_TO = F("Save To", "string", "s2c2035")


def session_command(title, number, *fields):
    return T(title, "doit", (44, 33), None, [SESSION, *fields], cmd=number, hide=1)


def target(label, outer, key):
    return F(label, "multi", outer, key, [F("", "addr", "m2c2c01", allow="R", req=1)], opt=1)


def vpn_change(attrs, row):
    if attrs.get("label-allocation-policy", "per-vrf") != "per-vrf":
        raise ValueError("FRR gives one label to each VRF")
    attrs.pop("label-allocation-policy", None)


BGP_VPN = [
    F("Instance", "enm", "u2c2c12", "instance", values=INSTANCES, width=100),
    F("Route Distinguisher", "string", "s2c2c04", "route-distinguisher", min=1, width=100),
    F("VRF", "enm", "u2c2c03", "vrf", values=VRFS, width=100),
    F("Label Allocation Policy", "enm", "u2c2c07", "label-allocation-policy", width=100, read=lambda row: 1,
      values=static("", "per-vrf", "per-prefix")),
    target("Import Route Targets", "M2c2c01", "import-route-targets"), target("Export Route Targets", "M2c2c02", "export-route-targets"),
    chosen("Import Filter", "s2c2c05", "import-filter", CHAINS), chosen("Export Select", "s2c2c06", "export-select", SELECTS),
    chosen("Export Filter", "s2c2c09", "export-filter", CHAINS), redistribute("u2c2c08"), ENABLE, ABOUT, BROKEN]

BGP_WINDOW = W("BGP", [
    T("Instances", "map", (44, 48), policy.INSTANCE, BGP_INSTANCE, name="Instance", nameval="Name",
      **table(policy.INSTANCE, scoped=True, before=lambda attrs, row: data._elected(attrs))),
    T("Templates", "map", (44, 32), policy.TEMPLATE, BGP_TEMPLATE, name="BGP Template", nameval="Name", prefix="temp",
      rows=lambda: data.peer_rows(policy.TEMPLATE), change=table(policy.TEMPLATE, before=data.unhops)["change"]),
    T("Connections", "map", (44, 34), policy.BGP, BGP_CONNECTION, name="BGP Connection", icons={"0": 69}, nameval="Name", prefix="bgp",
      rows=data.peer_rows, change=data.peer_change),
    T("Sessions", "map", (44, 33), None, BGP_SESSION, name="BGP Session", nameval="Name", ro=1, rows=data.session_rows,
      change=readonly, run={1: data.refresh, 2: data.resend, 6: data.stop, 9: data.dump, 10: data.clear}),
    session_command("Resend", 2, ONE_AFI, SAVE_TO), session_command("Refresh", 1, ONE_AFI),
    session_command("Clear", 10, F("Flag", "enm", "u1", values=static(
        n1="refused cap opt", n2="limit exceeded", n3="stopped", n4="input last notification", n5="output last notification"),
        **{"def": 1})),
    session_command("Dump Adv.", 9, SAVE_TO),
    T("VPN", "map", (44, 44), policy.VPN, BGP_VPN, name="BGP VPN", nameval="Route Distinguisher",
      **table(policy.VPN, before=vpn_change)),
], group="Routing", pred=SMALL)


# ---- OSPF ----
WIDTHS = {"icons": {"0": 69}}
OSPF_TYPE = ("broadcast", "nbma", "ptp", "ptp unnumbered", "ptmp")


def interval(label, id, key, kind="interval", least=1, **attrs):
    return F(label, kind, id, key, min=least, max=65535, **attrs)


OSPF_INSTANCE = [
    name(100), F("Version", "enm", "u2c6d04", "version", values=static("2", "3"), width=60),
    F("VRF", "enm", "u2c6d03", "vrf", values=VRFS, alias={"default": "main"}, width=80),
    F("Router ID", "union", None, "router-id", [F("", "ipaddr", "u2c6d01", zeroinvalid=1), F("", "enm", "u2c6d02", values=IDS)],
      single=1, width=120),
    route_table("u2c6d0c", key="table"), LINE, opt("Originate Default", "enm", "u2c6d0d", "originate-default", values=ORIGINATE_IGP),
    redistribute("u2c6d0b"), LINE, chosen("Out Filter Select", "s2c6d05", "out-select", SELECTS),
    chosen("Out Filter", "s2c6d0a", "out-filter", CHAINS), chosen("In Filter", "s2c6d0e", "in-filter", CHAINS), LINE,
    opt("Domain ID", "addr", "m2c6d08", allow="R", req=1), opt("Domain Tag", "number", "u2c6d09", "domain-tag"), LINE,
    opt("MPLS TE Address", "addr", "m2c6d07", "mpls-te-address", allow="64", req=1), opt("MPLS TE Area", "ipaddr", "u2c6d06", "mpls-te-area"),
    REMARK, ENABLE, BROKEN, ABOUT]

OSPF_AREA = [
    name(80), F("Instance", "enm", "u2c7101", "instance", values=OSPFS, width=60), F("Area ID", "ipaddr", "u2c7102", "area-id", width=80),
    F("Type", "enm", "u2c7103", "type", values=static("default", "stub", "nssa"), width=50),
    F("No Summaries", "bool", "b2c7104", "no-summaries"), opt("Default Cost", "number", "u2c7107", "default-cost"),
    opt("NSSA Translator", "enm", "u2c7105", "nssa-translator", values=static(n0="no", n1="yes", n2="candidate")),
    F("Transit Capable", "bool", "b2c7106", ro=1), REMARK, ENABLE, BROKEN, AUTOMATIC,
    F("transit capable", "flag", "b2c7106", hint="T"), ABOUT]

OSPF_RANGE = [
    F("Area", "enm", "u2c7201", "area", values=AREAS, width=100), F("Prefix", "addr", "m2c7202", "prefix", allow="46/", req=1, width=120),
    opt("Cost", "number", "u2c7204", "cost", opt=1, wide=50), F("Advertise", "bool", "b2c7203", "advertise", width=50, **{"def": True}),
    REMARK, ENABLE, BROKEN]

# A new form starts with these values here. The original sends them when the form opens.
OSPF_TEMPLATE = [
    places("Interfaces", "M2c7003", "u2c7016", opt=1, width=100), F("Area", "enm", "u2c7001", "area", values=AREAS, width=80),
    networks("Networks", "M2c7004", "m2c7005", "networks", "46/", opt=1, width=100),
    F("Network Type", "enm", "u2c7006", "network-type", width=80, values=static(
        n0="broadcast", n1="nbma", n2="ptp", n3="ptp unnumbered", n4="ptmp", n7="ptmp broadcast")),
    chosen("Prefix List", "s2c7015", "prefix-list", NETWORKS), F("Instance ID", "number", "u2c7002", "instance-id", max=255), LINE,
    F("Cost", "number", "u2c7007", "cost", min=1, max=65535, width=60),
    F("Priority", "number", "u2c7008", "priority", max=255, width=60, **{"def": 1}),
    F("Passive", "bool", "b2c7009", "passive", opt=1), LINE,
    opt("Authentication", "enm", "u2c7012", "auth", values=static("simple", "md5", "sha1", "sha256", "sha384", "sha512"), wide=60),
    opt("Auth. Key", "secret", "s2c7013", "auth-key"), opt("Auth. ID", "number", "u2c7014", "auth-id", max=255, opt=1),
    switch("Use BFD", "b2c700e", "use-bfd"), LINE,
    interval("Retransmit Interval", "u2c700a", "retransmit-interval", **{"def": 5}),
    interval("Transmit Delay", "u2c700b", "transmit-delay", "number", **{"def": 1}),
    interval("Hello Interval", "u2c700c", "hello-interval", **{"def": 10}),
    interval("Dead Interval", "u2c700d", "dead-interval", **{"def": 40}), REMARK, ENABLE, BROKEN, ABOUT]

OSPF_INTERFACE = [
    opt("Interface", "enm", "u2c7016", "interface", values=INTERFACES, wide=100),
    opt("Address", "addr", "m2c7005", "address", allow="4i", req=1, wide=100), F("Area", "enm", "u2c7001", "area", values=AREAS, width=80),
    F("Instance ID", "number", "u2c7002", "instance-id", max=255, width=60),
    F("State", "enm", "u2c6f01", "state", ro=1, width=60, values=static(
        "down", "loopback", "ptp", "passive", "waiting", "standby", "dr other", "bdr", "dr")),
    F("Type", "enm", "u2c7006", "type", values=static(*OSPF_TYPE, "virtual link")), opt("DR", "ipaddr", "u2c6f02", "dr"),
    opt("BDR", "ipaddr", "u2c6f03", "bdr"), F("Cost", "number", "u2c7007", "cost", min=1, max=65535, width=60),
    F("Priority", "number", "u2c7008", "priority", max=255, width=60), switch("Use BFD", "b2c700e", "use-bfd"), LINE,
    interval("Retransmit Interval", "u2c700a", "retransmit-interval"), interval("Transmit Delay", "u2c700b", "transmit-delay"),
    interval("Hello Interval", "u2c700c", "hello-interval"), interval("Dead Interval", "u2c700d", "dead-interval"), LINE,
    opt("Vlink Transit Area", "enm", "u2c700f", values=AREAS), opt("Vlink Neighbor ID", "ipaddr", "u2c7010"),
    F("Vlink Remote Address", "addr", "m2c6f04", allow="46", req=1, opt=1, ro=1), REMARK, AUTOMATIC, ENABLE, ABOUT]

OSPF_STATIC = [
    F("Area", "enm", "u2c7401", "area", values=AREAS, width=60), F("Address", "addr", "m2c7403", "address", allow="46i", req=1, width=100),
    F("Instance ID", "number", "u2c7402", "instance-id", max=255, width=60),
    F("Poll Interval", "interval", "u2c7404", "poll-interval", width=60, **{"def": 60}), REMARK, ENABLE, BROKEN, ABOUT]


def tally(label, id, key, **attrs):
    return F(label, "number", id, key, opt=1, ro=1, **attrs)


OSPF_NEIGHBOR = [
    F("Instance", "enm", "u2c6e02", "instance", values=OSPFS, width=60), F("Area", "enm", "u2c6e03", "area", values=AREAS, width=60),
    F("Address", "addr", "m2c6e04", "address", allow="46i", req=1, width=100),
    F("Priority", "number", "u2c6e06", "priority", max=255), LINE,
    F("Router ID", "ipaddr", "u2c6e05", "router-id"), F("DR", "ipaddr", "u2c6e07", "dr"), F("BDR", "ipaddr", "u2c6e08", "bdr"), LINE,
    F("State", "string", "s2c6e09", "state", width=100), tally("State Changes", "u2c6e0a", "state-changes", width=80),
    tally("LS Retransmits", "u2c6e0b", "ls-retransmits"), tally("LS Requests", "u2c6e0c", "ls-requests"),
    tally("DB Summaries", "u2c6e0d", "db-summaries"), F("Adjacency", "age", "u2c6e0e", "adjacency", _past=1, opt=1, ro=1),
    REMARK, ENABLE, BROKEN, AUTOMATIC]

OSPF_LSA = [
    F("Instance", "enm", "u2c7301", "instance", values=OSPFS, width=65), F("Area", "enm", "u2c7302", "area", values=AREAS, opt=1, width=65),
    F("Type", "string", "s2c7306", "type", width=60), F("Originator", "ipaddr", "u2c7305", "originator", width=65),
    F("ID", "ipaddr", "u2c7307", "id", width=80), F("Link", "addr", "m2c7303", "link", allow="4i", req=1, width=65),
    F("Link Instance Id", "number", "u2c7304", "link-instance-id", width=45),
    F("Sequence", "number", "u2c7309", read=lambda row: hex(row["sequence"]) if row.get("sequence") else None, radix=16, width=80),
    F("Age", "number", "u2c730a", "age", width=50),
    F("Checksum", "number", "u2c730b", read=lambda row: hex(row["checksum"]) if row.get("checksum") else None, radix=16),
    F("Body", "string", "s2c7308", "body", cols=10), F("self originated", "flag", "b2c730c", "self", band=1, hint="S"),
    F("flushing", "flag", "b2c730d", "flushing", band=1, hint="F"), F("wraparound", "flag", "b2c730e", band=1, hint="W"), AUTOMATIC]


def live(title, path, rows, c, **attrs):
    """A tab with what the daemons have now."""
    return T(title, "map", path, None, c, rows=rows, change=readonly, ro=1, **attrs)


OSPF_WINDOW = W("OSPF", [
    T("Instances", "map", (44, 109), policy.ROUTER, OSPF_INSTANCE, name="OSPF Instance", nameval="Name", prefix="ospf-instance-", **WIDTHS,
      **table(policy.ROUTER, scoped=True, before=data.ospf_router, router_id="main")),
    T("Areas", "map", (44, 113), policy.AREA, OSPF_AREA, name="OSPF Area", nameval="Name", prefix="ospf-area-", **WIDTHS),
    T("Area Ranges", "map", (44, 114), policy.RANGE, OSPF_RANGE, name="OSPF Area Range", **WIDTHS),
    T("Interface Templates", "map", (44, 112), policy.OSPF, OSPF_TEMPLATE, name="OSPF Interface Template", ordered=1, **WIDTHS, **table(
        policy.OSPF, times=("retransmit-interval", "hello-interval", "dead-interval"),
        zero=("cost", "hello-interval", "dead-interval", "retransmit-interval", "transmit-delay"), network_type="broadcast",
        instance_id=0, priority=1, retransmit_interval=5, transmit_delay=1, hello_interval=10, dead_interval=40)),
    live("Interfaces", (44, 111), data.ospf_interface_rows, OSPF_INTERFACE, name="OSPF Interface", nameval="Address", **WIDTHS),
    T("Static Neighbors", "map", (44, 116), policy.STATIC, OSPF_STATIC, name="OSPF Static Neighbor", nameval="Address", **WIDTHS,
      rows=data.static_neighbor_rows, change=table(policy.STATIC, zero=("poll-interval",), before=data.static_neighbor)["change"]),
    live("Neighbors", (44, 110), data.ospf_neighbor_rows, OSPF_NEIGHBOR,
         name="OSPF Neighbor", nameval="Address", autorefresh=3000, **WIDTHS),
    live("LSA", (44, 115), data.lsa_rows, OSPF_LSA, name="OSPF LSA", nameval="ID", **WIDTHS),
    names_only((44, 86), data.address_lists),
], group="Routing")
del OSPF_WINDOW["c"][4]["ro"]  # the original lets virtual links be edited here


# ---- filters ----
WELL_KNOWN = static("internet", "graceful shutdown", "accept own", "route filter xlate 4", "route filter 4", "route filter xlate 6",
                    "route filter 6", "llgr stale", "no llgr", "accept own nh", "blackhole", "no export", "no advertise",
                    "no export subconfed", "no peer")
ATTRIBUTES = static(**{"n0": "distance", "n1": "scope", "n2": "scope target", "n3": "dst len", "n20": "ospf metric", "n21": "ospf tag",
                       "n22": "ospf ext metric", "n23": "ospf ext tag", "n50": "rip metric", "n51": "rip tag", "n52": "rip ext metric",
                       "n53": "rip ext tag", "n70": "bgp weight", "n71": "bgp med", "n72": "bgp local pref", "n73": "bgp path len",
                       "n74": "bgp path prepend", "n75": "bgp path peer prepend", "n77": "bgp out med", "n78": "bgp input local as",
                       "n79": "bgp input remote as", "n80": "bgp output local as", "n81": "bgp output remote as"})
STEP = static("set", "add", "sub")
COMPARE = static(n1="any", n2="any-list", n3="equal", n4="equal-list", n5="includes", n6="includes-list", n7="subset", n8="subset-list")


def plain_community():
    return F("", "union", None, None, [
        F("", "tuple", None, None, [F("", "number", "u2c5706", max=65535), F("", "number", "u2c5707", max=65535)], sep=":"),
        F("", "enm", "u2c5705", values=WELL_KNOWN)], single=1)


def extended_community():
    return F("", "union", None, None, [
        F("", "tuple", None, None, [F("", "enm", "u2c5805", values=static("rt", "soo")),
                                    F("", "addr", "m2c5806", allow="R", req=1)], sep=":"),
        F("", "bignumber", "q2c5807")], single=1)


def large_community():
    return F("", "tuple", None, None, [F("", "number", "u2c5905"), F("", "tuple", None, None, [
        F("", "number", "u2c5906"), F("", "number", "u2c5907")], sep=":")], sep=":")


def community_list(title, path, menu, base, values, child, *order):
    """A list of communities, or a pattern for them."""
    fields = [
        F("Name", "string", f"s{base}01", "name", values=values, width=100),
        F("Type", "enm", f"u{base}03", "type", values=static("value", "regexp"), alias={"communities": "value"}, compact=1, radio=1),
        {"type": "deck", "selon": "Type", "panes": [
            pane(0, c=[F("Communities", "multi", f"M{base}04", "communities", [child()], width=200)]),
            pane(1, c=[F("Regexp", "string", f"s{base}08", "regexp", width=100)])]}]

    def before(attrs, row):
        """Only the values of the chosen type count. The form keeps what was there for the other one."""
        kind = attrs.get("type") or (row or {}).get("type") or "communities"
        other = "regexp" if kind == "communities" else "communities"
        if row and row.get(other):
            attrs[other] = ""
        else:
            attrs.pop(other, None)
    ends = {"filter": label("Name")(values), "comment": REMARK, "enable": ENABLE}
    return T(title, "map", path, menu, [*fields, *(ends[key] for key in order)], name=title, nameval="Name", ordered=1, prefix="set",
             **table(menu, before=before))


def invert(name_, flag, *c):
    """A test of the wizard that can be turned around."""
    return F(name_, "opt", None, None, [negated(flag, c[0] if len(c) == 1 else F("", "union", None, None, c, single=1))])


def between(name_, flag, low, *listed_, key=None, **limits):
    """A number between two others, or in a list of numbers."""
    spread = F("", "numberrange", "u" + low[0], key, highid="u" + low[1], **limits)
    return invert(name_, flag, *([spread, F("", "string", "s" + listed_[0], values=NUMBERS)] if listed_ else [spread]))


def assign(name_, inner, ids, key=None, on=False):
    """An attribute to set, add to or subtract from, by a number or by another attribute."""
    step, number, other = ids
    return F(name_, "opt", None, None, [F("", "tuple", None, key, [
        F("dist-inc" if on else "", "number", step, values=STEP),
        F(inner, "union", None, None, [F("", "number", number, opt=1),
                                       F("", "enm", other, values=ATTRIBUTES, **({"on": "dist-attr"} if on else {}))], single=1)],
        sep="/", separate=1)])


def compared(title, listname, valuename, kind, ids, on, lists, child):
    """How the communities of a route compare with a list or with values."""
    flag, how, name_, values = ids
    return [invert(title, flag, F({"": "comm-match-t", "ext-": "ext-comm-match-t", "large-": "large-comm-match-t"}[kind], "enm", how,
                                  kind + "match", values=COMPARE, opt=1)),
            F(listname, "string", name_, kind + "list", values=lists, on=on + "-list", opt=1),
            F(valuename, "multi", values, kind + "values", [child()], on=on, opt=1),
            {"type": "separator", "on": on}, {"type": "separator", "on": on + "-list"}]


def when(name_, *tests):
    return {"name": name_, "type": "cond", "hidedynamicly": 1, "c": [{"on": on, "pred": pred} for on, pred in tests]}


def is_one(*numbers):
    return {"type": "number", "value": list(numbers)}


YES = {"type": "bool", "value": 1}
WIZARD = [
    tab("Generic"), F("Chain", "string", "s2c5101", "chain", values=CHAINS),
    F("Action", "enm", "ua0", "action", values=static(n1="accept", n2="reject", n3="jump", n4="return"), opt=1),
    {"type": "deck", "selon": "Action", "panes": [pane(3, c=[F("Jump Target", "string", "sa3", values=CHAINS)])]},
    chosen("RPKI Verify", "sa2", None, dynamic(44, 93)), LINE,
    F("Prefix", "opt", None, None, [negated("b66", F("Dst", "union", None, None, [
        F("", "addr", "m85", "prefix", allow="46v/", req=1), F("", "string", "s86", values=NETWORKS)], single=1))]),
    between("Prefix Length", "b67", ("15", "16"), key="length", max=128),
    invert("Match Chain", "b69", F("", "string", "s88", values=CHAINS)),
    invert("Routing Table", "b6d", F("", "string", "s83", values=TABLES)),
    invert("AFI", "b65", F("", "set", "u82", "afi", values=static("", "ip", "ipv6", "l2vpn", "vpnv4", "vpnv6", "l2vpn-cisco"), compact=1)),
    invert("Protocol", "b68", F("", "set", "u87", values=static(**SOURCES), compact=1)),
    invert("RPKI", "b7f", F("", "enm", "u99", "rpki", values=static("unknown", "valid", "invalid"))),
    F("Gateway", "opt", None, None, [negated("b80", F("gw", "union", None, None, [
        F("", "addr", "m9a", allow="46v/", req=1), F("", "string", "s9b", values=NETWORKS)], single=1))]),
    switch("Blackhole", "b98"), F("Suppress Hw Offload", "opt", None, None, [F("", "bool", "b96")], on="crs_prestera"),
    switch("Use TE Nexthop", "b97"), between("Distance", "b6a", ("1f", "20"), "21", min=1, max=255),
    between("Scope", "b6b", ("29", "2a"), "2b", min=1, max=255), between("Scope Target", "b6c", ("33", "34"), "35", min=1, max=255), LINE,
    opt("Set Comment", "string", "se6"), assign("Set Distance", "DistanceSet", ("ucb", "uc9", "uca"), on=True),
    opt("Set Gateway", "addr", "me2", allow="46v/", req=1),
    opt("Set Gateway Check", "enm", "ue1", values=static("none", "arp", "ping", "bfd")),
    F("Set Suppress HW Offload", "opt", None, None, [F("", "bool", "be7")], on="crs_prestera"), switch("Set Blackhole", "be9"),
    assign("Set Scope", "ScopeSet", ("uce", "ucc", "ucd")), assign("Set Scope Target", "ScopeTargetSet", ("ud1", "ucf", "ud0")),
    switch("Set Use TE Nexthop", "be8"),
    tab("OSPF"), invert("OSPF Type", "b78", F("", "enm", "u95", values=static(
        n0="intra", n1="inter", n2="ext1", n3="ext2", n7="nssa1", n8="nssa2"))),
    between("OSPF Metric", "b7b", ("18", "19"), "1a"), between("OSPF Tag", "b7d", ("1b", "1c"), "1d"),
    between("OSPF Ext Tag", "b7e", ("22", "23"), "24"), LINE, assign("Set OSPF Ext Tag", "ExtTagSet", ("ue0", "ude", "udf")),
    tab("BGP"), LINE, between("BGP Weight", "b72", ("3d", "3e"), "3f", max=65535), between("BGP Local Pref", "b70", ("47", "48"), "49"),
    opt("BGP AS-Path", "string", "s8a", "as-path"), between("BGP AS-Path Length", "b79", ("51", "52"), "53"),
    invert("BGP Origin", "b6e", F("", "set", "u84", values=static("igp", "egp", "incomplete"), compact=1)),
    between("BGP MED", "b6f", ("5b", "5c"), "5d"), between("BGP Out MED", "b7c", ("5e", "5f"), "60"),
    switch("BGP Atomic Aggregate", "b89"), switch("BGP Local Origin", "b94"), LINE,
    *compared("Communities Match", "BGP Communities List", "BGP Communities", "", ("b73", "u8d", "s8c", "M8b"), "communities-match",
              COMMUNITIES, plain_community),
    *compared("Extended Communities Match", "BGP Ext Communities List", "BGP Ext Communities", "ext-", ("b74", "u90", "s8f", "M8e"),
              "communities-ext-match", EXTENDED, extended_community),
    *compared("Large Communities Match", "BGP Large Communities List", "BGP Large Communities", "large-", ("b75", "u93", "s92", "M91"),
              "communities-large-match", LARGE, large_community), LINE,
    assign("Set BGP Weight", "WeightSet", ("uda", "ud8", "ud9"), "bgp-weight"),
    assign("Set BGP Local-pref", "LocalprefSet", ("ud7", "ud5", "ud6"), "bgp-local-pref"),
    assign("Set BGP MED", "MedSet", ("ud4", "ud2", "ud3"), "bgp-med"),
    assign("Set BGP Out MED", "OutMedSet", ("udd", "udb", "udc"), "bgp-out-med"), LINE,
    chosen("Set BGP Communities List", "seb", None, COMMUNITIES),
    F("Set BGP Communities", "opt", None, None, [F("communities", "multi", "Mea", "set", [plain_community()])]),
    F("Set BGP Ext Communities", "opt", None, None, [F("ExtCommunities", "multi", "Mec", None, [extended_community()])]),
    F("Set BGP Large Communities", "opt", None, None, [F("LargeCommunities", "multi", "Mee", "large-set", [large_community()], width=200)]),
    when("dist-attr", ("dist-inc", is_one(1))),
    *(when(name_ + end, (title, YES), (how, is_one(*numbers))) for name_, title, how in (
        ("communities-large-match", "Large Communities Match", "large-comm-match-t"),
        ("communities-ext-match", "Extended Communities Match", "ext-comm-match-t"),
        ("communities-match", "Communities Match", "comm-match-t")) for end, numbers in (("", (1, 3, 5, 7)), ("-list", (2, 4, 6, 8)))),
    {"name": "crs_prestera", "type": "cond", "hide": 1, "c": [{"pred": {"type": "syscap", "value": 53}}]}]


PLACES_IN = static("dst", "gw", "pref src", "ospf fwd", "ospf fwd", "bgp input local addr", "bgp input remote addr",
                   "bgp output local addr", "bgp output remote addr")
BEST = static("largest none best", "largest none worst", "smallest none best", "smallest none worst")


def ways(title):
    """What a select rule can do. FRR can only pick the routes that a filter chain accepts."""
    split = {"sep": ">", "separate": 1} if title else {"sep": ">"}
    group = {"values": SELECTS} if title else {}

    def both(label_, *c):
        return F(label_ if title else "", "tuple", None, None, c, **split)
    return [F("Do Where" if title else "", "string", "s2c5304", "do-where" if title else None, **({"values": CHAINS} if title else {})),
            both("Do Group Num", F("", "enm", "u2c5305", values=ATTRIBUTES), F("", "string", "s2c5306", **group)),
            both("Do Group Prfx", F("", "enm", "u2c5307", values=PLACES_IN), F("", "string", "s2c5308", **group)),
            both("Do Select Num", F("", "enm", "u2c5309", values=ATTRIBUTES), F("", "enm", "u2c530a", values=BEST)),
            both("Do Select Prfx", F("", "enm", "u2c530b", values=PLACES_IN), F("", "enm", "u2c530c", values=BEST)),
            F("Do Take", "integer", "u2c530d"), F("Do Jump", "string", "s2c530e", **group)]


SELECT_RULE = [
    chosen("Chain", "s2c5301", "chain", SELECTS, 100),
    F("Type", "enm", "u2c5303", "type", values=static("where", "group num", "group prfx", "select num", "select prfx", "take", "jump"),
      alias={"do-where": "where"}, width=70),
    {"type": "deck", "selon": "Type", "panes": [pane(number, c=[field]) for number, field in enumerate(ways(True))]},
    F("Do", "union", None, None, ways(False), nonpublic=1, ro=1, single=1), {"name": "Do", "type": "columnalias", "width": 200},
    REMARK, ENABLE, BROKEN]


FILTERS_WINDOW = W("Filters", [
    T("Rule", "map", (44, 81), policy.FILTER, [
        F("Chain", "string", "s2c5101", "chain", values=CHAINS, width=80), F("Rule", "script", "s2c5102", "rule", width=400),
        REMARK, ENABLE, BROKEN, label("Chain")(CHAINS)], name="Routing Filter Rule", ordered=1),
    T("Filter Wizard", "doit", (44, 125), None, WIZARD, cmd=1, run={1: data.wizard}),
    T("Select Rule", "map", (44, 83), filters.SELECT, SELECT_RULE, name="Select Rule", nameval="Chain", ordered=1),
    T("Num Set", "map", (44, 85), filters.NUM, [
        F("Set", "string", "s2c5501", "set", values=NUMBERS, width=80),
        F("Range", "tuple", None, "range", [F("", "bignumber", "q2c5504"), F("", "bignumber", "q2c5505")], sep="-", width=200),
        REMARK, ENABLE, label("Set")(NUMBERS)], name="Routing Num Set", ordered=1),
    community_list("Community Set", (44, 87), filters.COMM, "2c57", COMMUNITIES, plain_community, "filter", "comment", "enable"),
    community_list("Community Ext Set", (44, 88), filters.EXT, "2c58", EXTENDED, extended_community, "comment", "enable", "filter"),
    community_list("Community Large Set", (44, 89), filters.LARGE, "2c59", LARGE, large_community, "comment", "enable", "filter"),
    T("Chain", "map", (44, 80), None, [name(100), BROKEN, AUTOMATIC], name="Chain", hide=1, nameval="Name", nonpublic=1, ro=1,
      rows=data.column(policy.FILTER, "chain"), change=readonly),
    T("Select Chain", "map", (44, 82), None, [name(100), BROKEN, AUTOMATIC], name="Select Chain", hide=1, nameval="Name", nonpublic=1,
      ro=1, rows=data.column(filters.SELECT, "chain"), change=readonly),
    names_only((44, 90), data.column(filters.COMM, "name")), names_only((44, 92), data.column(filters.LARGE, "name")),
    names_only((44, 91), data.column(filters.EXT, "name")), names_only((44, 84), data.column(filters.NUM, "set")),
], group="Routing", groupIcon=22, prio=111)


# ---- RIP ----
RIP_ICON = {"icons": {"0": 68}}
RIP_INSTANCE = [
    name(80), vrf("u2c7501", 80), opt("AFI", "enm", "u2c7502", "afi", values=static("", "IPv4", "IPv6"), wide=55), LINE,
    chosen("Input Filter", "s2c7503", "input-filter", CHAINS, 80), chosen("Output Filter", "s2c7505", "output-filter", CHAINS, 80),
    chosen("Select Output Filter", "s2c7504", "out-select", SELECTS, 80), LINE, redistribute("u2c7506"),
    opt("Originate Default", "enm", "u2c750a", "originate-default", values=ORIGINATE_IGP), route_table("u2c750b", key="table"), LINE,
    opt("Route Timeout", "number", "u2c7507", "route-timeout"), opt("Route GC Timeout", "number", "u2c7508", "route-gc-timeout"),
    opt("Update Interval", "number", "u2c7509", "update-interval"), ENABLE, ABOUT]

RIP_TEMPLATE = [
    name(100), F("Instance", "enm", "u2c7601", "instance", values=RIPS, width=80), places("Interfaces", "M2c7602", "u2c7603", opt=1),
    networks("Source Addresses", "M2c7604", "m2c610c", None, opt=1), opt("Cost", "number", "u2c7606", "cost", wide=55),
    switch("Split Horizon", "b2c7607", "split-horizon"), switch("Poison Reverse", "b2c7608", "poison-reverse"),
    opt("Mode", "enm", "u2c760b", "mode", values=static("passive", "strict")), switch("Use BFD", "b2c760c", "use-bfd"), LINE,
    chosen("Key Chain", "s2c7609", "key-chain", dynamic(44, 123), 80), opt("Password", "secret", "s2c760a", "password", max=16),
    ENABLE, ABOUT]


def moment(label_, id, key):
    return F(label_, "dateandtime", id, key, todaydef=1, width=120)


RIP_WINDOW = W("RIP", [
    T("Instance", "map", (44, 117), policy.RIP_INSTANCE, RIP_INSTANCE, name="RIP Instance", nameval="Name", prefix="rip-instance-",
      **RIP_ICON, **table(policy.RIP_INSTANCE, scoped=True)),
    T("Interface Templates", "map", (44, 118), policy.RIP, RIP_TEMPLATE, name="RIP Interface", nameval="Name", prefix="rip-interface-",
      **RIP_ICON, **table(policy.RIP, before=data.rip_template)),
    live("Interface", (44, 119), lambda: routing.read("routing/rip/interface"), [
        F("Instance", "enm", "u2c7701", "instance", values=RIPS, width=100),
        F("Interface", "enm", "u2c7704", "interface", values=INTERFACES, width=50),
        F("Address", "addr", "m2c7702", "address", allow="46", req=1, values=RIPS, width=200)], name="Interface", nameval="Address"),
    live("Neighbors", (44, 120), data.rip_neighbor_rows, [
        F("Instance", "enm", "u2c7801", "instance", values=RIPS, width=80),
        F("Address", "addr", "m2c7802", "address", allow="46i", req=1, width=100), LINE,
        F("Routes", "number", "u2c7803", "routes", width=80), F("Packets Total", "number", "u2c7804", width=80),
        F("Packets Bad", "number", "u2c7805", "packets-bad", width=80), F("Entries Bad", "number", "u2c7806", "entries-bad", width=80),
        F("Last Update", "age", "u2c7807", "last-update", scale=100, _past=1, width=80), AUTOMATIC], name="RIP Active Neighbor",
        nameval="Address", **RIP_ICON),
    T("Static Neighbors", "map", (44, 121), policy.NEIGHBOR, [
        F("Instance", "enm", "u2c7901", "instance", values=RIPS, width=80),
        F("Address", "addr", "m2c7902", "address", allow="46i", req=1, width=100), ENABLE, ABOUT], name="RIP Neighbor", **RIP_ICON),
    T("Keys", "map", (44, 122), policy.KEY, [
        F("Chain", "string", "s2c7a01", "chain", values=dynamic(44, 123), width=100),
        F("Key ID", "number", "u2c7a02", "key-id", max=254, width=55), F("Key", "secret", "s2c7a03", "key", max=16, width=100),
        moment("Valid From", "u2c7a04", "valid-from"), moment("Valid Till", "u2c7a05", "valid-till"), ENABLE, ABOUT,
        label("Chain")(dynamic(44, 123))], name="RIP Key",
      nameval={"type": "concat", "first": "Chain", "second": "Key ID", "sep": ":"}, **RIP_ICON),
    T("", "map", (44, 123), None, [name()], name="RIP Key Chain", nameval="Name", rows=data.key_chains, change=readonly),
], group="Routing", prio=111)
del RIP_WINDOW["c"][-1]["title"]


# ---- BFD ----
def thousandth(name_, id, key, **attrs):
    """A property in milliseconds that travels in microseconds and shows in seconds."""
    def write(value, attrs_):
        attrs_[key] = str(round(float(value) * 1000)) if value else ""
    return F(name_, "fixedpoint", id, key, read=lambda row: f"{float(row[key]) / 1000:g}" if row.get(key) else None, write=write,
             scale=1000000, **attrs)


def timer(label_, id, key):
    return F(label_, "opt", None, None, [thousandth("", id, key, postfix="s", width=60, **{"def": 200000})])


BFD_WINDOW = W("BFD", [
    T("Configuration", "map", (44, 37), policy.BFD, [
        vrf("u2c2508"), places("Interfaces", "M2c2501", "u2c2502", opt=1, width=100),
        F("Addresses", "multi", "M2c2509", "addresses", [F("", "union", None, None, [
            F("", "network", "u2c250c", maskid="u2c250d"), F("", "network6", "a2c250a", maskid="u2c250b", deflen=0)], single=1)], opt=1),
        chosen("Address List", "s2c2503", "address-list", NETWORKS, 100), timer("Min Tx", "u2c2504", "min-tx"), timer("Min Rx", "u2c2505", "min-rx"),
        opt("Multiplier", "number", "u2c2506", "multiplier", min=1, max=100, wide=60, **{"def": 5}),
        switch("Forbid BFD", "b2c2507", "forbid-bfd", 45), ENABLE, REMARK, F("inactive", "flag", "bfe0008", "invalid", hint="I")],
      name="BFD Configuration", ordered=1, **table(policy.BFD)),
    live("Session", (44, 38), data.bfd_rows, [
        F("Remote Address", "addr", "m2c2601", "remote-address", allow="46iv", req=1, width=80),
        F("Local Address", "addr", "m2c2602", "local-address", allow="46iv", req=1, width=80),
        F("State", "enm", "u2c2603", "state", values=static("admin down", "down", "init", "up"), width=60),
        F("State Changes", "number", "u2c2604", "state-changes"), F("Uptime", "age", "u2c2605", "uptime", _past=1, width=60), LINE,
        thousandth("Desired Tx Interval", "u2c2607", "desired-tx"), thousandth("Actual Tx Interval", "u2c2608", "actual-tx", width=60),
        thousandth("Required Min Rx", "u2c2609", "required-rx"), thousandth("Remote Min Rx", "u2c260a", "remote-rx", width=60),
        thousandth("Remote Min Tx", "u2c2610", "remote-tx", width=60), LINE, F("Multiplier", "number", "u2c260b", "multiplier"),
        thousandth("Hold Time", "u2c260c", "hold-time"), LINE, F("Packets Rx", "number", "u2c260d", "packets-rx", width=65),
        F("Packets Tx", "number", "u2c260e", "packets-tx", width=65), F("up", "flag", "u2c2603", "up", val=3, band=1, hint="U"),
        F("inactive", "flag", "bfe0008", band=1, hint="I"), ABOUT], name="BFD Session", autorefresh=2000),
], group="Routing")


# ---- nexthops and RPKI ----
def together(id, key, *children):
    """All columns of one list of messages. The client has a field for each column. This one, which it does not show,
    is what fills the list."""
    return F("", "multi", id, key, [F("", "tuple", None, None, children, sep=" ")], nonpublic=1, ro=1, hide=1)


def part(label_, id, child, width=60):
    return F(label_, "multi", id, None, [child], width=width)


NEXTHOPS_WINDOW = W("Nexthops", [
    live("Nexthops", (44, 16), data.nexthop_rows, [
        opt("AFI", "enm", "ud9", "family", wide=50, values=static(
            "bad", "ip", "ipv6", "l2vpn", "vpnv4", "vpnv6", "l2vpn cisco", "mip4", "mip6", "link")),
        F("Address", "addr", "m10d", "address", allow="46iv", req=1, width=80), LINE, F("Scope", "number", "u10c", "scope", width=45),
        F("Target Scope", "number", "u10b", "target-scope", width=45),
        F("Check Gateway", "enm", "u10a", "check-gateway", values=static("none", "arp", "ping", "bfd"), opt=1, width=65),
        F("Gateway Check Ok", "bool", "b96", "gateway-check-ok"), F("Interface Ok", "bool", "b84", "interface-ok"),
        tab("Immediate Gateway", inline=1), part("Gw. Address", "M93", F("", "addr", "m86", allow="64iv", req=1)),
        part("Weight", "M93", F("", "number", "u87")), part("Flap Count", "M93", F("", "number", "u88")), LINE,
        part("MPLS Peer ID", "M93", F("", "number", "u8a")), part("MPLS Label", "M93", F("", "number", "u20a")),
        F("Unresolved", "flag", "bc3", read=lambda row: text(not row["resolved"]), inv=1, hint="I"),
        F("Reachable", "flag", "ba8", "reachable", hint="R"),
        together("M93", "way", F("", "addr", "m86", allow="64iv"), F("", "number", "u87"))],
      name="Nexthop", nameval="Gw. Address", prefix="nhop-"),
], group="Routing")

RPKI_WINDOW = W("RPKI", [
    T("RPKI", "map", (44, 95), filters.RPKI, [
        chosen("Group", "s2c5f01", "group", dynamic(44, 93), 100), vrf("u2c5f02", 60),
        opt("Address", "addr", "m2c5f03", "address", allow="46", req=1, wide=100),
        opt("Port", "number", "u2c5f05", "port", max=65535, wide=50), vrf("u2c5f02", 50),
        opt("Preference", "number", "u2c5f06", "preference", wide=60), LINE,
        opt("Refresh Interval", "number", "u2c5f07", "refresh-interval", min=1, max=86400),
        opt("Retry Interval", "number", "u2c5f08", "retry-interval", min=1, max=7200),
        opt("Expire Interval", "number", "u2c5f09", "expire-interval", min=600, max=172800), ENABLE, ABOUT],
      name="RPKI", nameval="Group"),
    live("Sessions", (44, 94), data.rpki_rows, [
        F("Group", "enm", "u2c5e01", "group", values=dynamic(44, 93), width=50),
        F("Address", "addr", "m2c5e02", "address", allow="46i", req=1, width=50), F("Port", "number", "u2c5e03", "port", width=50),
        F("State", "enm", "u2c5e04", "state", values=static("idle", "connecting", "prepare", "loading", "sync", "error"), width=50),
        F("Version", "number", "u2c5e05", width=50), F("Session", "number", "u2c5e06", width=50),
        F("Serial", "number", "u2c5e07", width=50),
        F("Expires", "interval", "u2c5e08", width=50)], name="Sessions", nameval="Address"),
    names_only((44, 93), data.column(filters.RPKI, "group")),
], group="Routing")


# ---- IGMP proxy ----
def masks(row):
    """This list holds each network as its address followed by its mask."""
    nets = [routing.ip.ip_network(net, strict=False) for net in str(row.get("alternative-subnets") or "").split(",") if net]
    return ",".join(f"{net.network_address},{net.netmask}" for net in nets)


def unmask(value, attrs):
    parts = value.split(",") if value else []
    attrs["alternative-subnets"] = ",".join(
        str(routing.ip.IPv4Interface(pair_).network) for pair_ in zip(parts[::2], parts[1::2]))


def constant(label_, kind, id, value, **attrs):
    """A value that the program behind the tab does not let anybody change."""
    def write(given, _):
        if given not in ("", value):
            raise ValueError(f"The IGMP proxy always uses {value} for the {label_.lower()}")
    return F(label_, kind, id, read=lambda row: value, write=write, **attrs)


def proxy_settings(verb, attrs, row):
    now = listed(data.PROXY)[0]
    attrs = {key: value for key, value in attrs.items() if text(now.get(key)) != value}
    return data.edited(data.PROXY, "set", attrs) if attrs else {}


def counter(label_, kind, id, key, **attrs):
    # The engine counts a "decimal" in tenths. These tables hold the plain number.
    tenths = {"read": lambda row: int(row[key]) / 10 if row.get(key) is not None else None} if kind == "decimal" else {}
    return F(label_, kind, id, key, ro=1, **tenths, **attrs)


IGMP_WINDOW = W("IGMP Proxy", [
    T("Interface", "map", (80, 2), data.PROXY + "/interface", [
        F("Interface", "enm", "u1", "interface", values=default(0, "all", INTERFACES), width=100),
        F("Threshold", "number", "u4", "threshold", width=65, **{"def": 1}),
        F("Alternative Subnets", "multinetwork", "U5", None, [F("", "network")], read=masks, write=unmask, width=100),
        F("Upstream", "bool", "b2", "upstream", width=50), LINE, F("Querier", "bool", "b6", ro=1),
        F("Source IP Address", "ipaddr", "u7", "source-ip-address", ro=1), LINE, counter("Rx Bytes", "bytes", "u8", "rx-bytes"),
        counter("Rx Packets", "decimal", "ua", "rx-packets", width=70), counter("Tx Bytes", "bytes", "u9", "tx-bytes"),
        counter("Tx Packets", "decimal", "ub", "tx-packets", width=70), ENABLE, REMARK, AUTOMATIC,
        F("inactive", "flag", "bfe0008", "invalid", hint="I"), F("upstream", "flag", "b2", "upstream", hint="U")],
      name="IGMP Proxy Interface", nameval="Interface", autorefresh=2000, refreshfilter=2, rows=data.proxy_rows, change=data.proxy_change),
    T("Settings", "item", (80, 1), data.PROXY, [
        F("Quick Leave", "bool", "b1", "quick-leave"), constant("Query Interval", "interval", "u2", "2m5s", min=1, max=3600),
        constant("Query Response Interval", "interval", "u3", "10s", min=1, max=3600)], change=proxy_settings),
    T("MFC", "map", (80, 3), data.PROXY + "/mfc", [
        F("Group", "ipaddr", "u1", "group", width=100), F("Source", "ipaddr", "u2", "source", width=100),
        F("Upstream Interface", "enm", "u3", "upstream-interface", values=INTERFACES, width=100),
        F("Downstream Interfaces", "multinumber", "U8", None, [F("", "enm", values=INTERFACES)], width=100), LINE,
        F("Active Downstream Interfaces", "multinumber", "U4", "active-downstream-interfaces", [F("", "enm", values=INTERFACES)], ro=1),
        counter("Bytes", "bytes", "u5", "bytes"), counter("Packets", "decimal", "u6", "packets", width=50),
        counter("Wrong Packets", "decimal", "u7", "wrong-packets"), ENABLE, AUTOMATIC, F("active", "flag", "b9", "active", hint="A")],
      name="IGMP Proxy Group", nameval="Group", rows=lambda: [{**row, "dynamic": True, "active": True}
                                                              for row in listed(data.PROXY + "/mfc")], change=readonly),
], group="Routing", prio=111)


# ---- PIM ----
def pim(id):
    return F("Instance", "enm", id, "instance", values=PIMS, width=100)


def host(label_, id, key, allow="46i", width=120, read=None):
    return F(label_, "addr", id, key, read=read, allow=allow, req=1, width=width)


def linked(label_, id, key, *look):
    """An address with its interface."""
    return host(label_, id, None, *look, read=lambda row: data.at(row, key))


def immediate(value, attrs):
    attrs["switch-to-spt"] = {"true": "immediately", "false": "never"}.get(value, "")


PIM_INSTANCE = [
    name(100), vrf("u2c6001", 80), opt("AFI", "enm", "u2c6002", "afi", values=static("", "ipv4", "ipv6"), wide=80), LINE,
    opt("Switch To SPT", "bool", "b2c6003", None, read=lambda row: text(row["switch-to-spt"] == "immediately") if row.get("switch-to-spt")
        else None, write=immediate, wide=50),
    opt("Switch To SPT Interval", "interval", "u2c6004", wide=60), opt("Switch To SPT Bytes", "number", "u2c6005", wide=60), LINE,
    switch("CRP Advertise Contained", "b2c6006", wide=50), switch("BSM Forward Back", "b2c6007", wide=50),
    opt("RP Hash Mask Length", "number", "u2c6008", wide=60), switch("RP Static Override", "b2c6009", wide=50),
    opt("SSM Range", "addr", "m2c600a", "ssm-range", allow="46/", req=1), ENABLE, BROKEN]

PIM_TEMPLATE = [
    pim("u2c6101"), places("Interfaces", "M2c6102", "u2c6103", opt=1, width=60),
    networks("Source Addresses", "M2c610b", "m2c610c", "source-addresses", opt=1), LINE,
    opt("Hello Period", "interval", "u2c6104", "hello-period"), opt("Hello Delay", "interval", "u2c6105"),
    opt("Priority", "number", "u2c6106", "priority"), opt("Join Prune Period", "interval", "u2c6107", "join-prune-period"),
    opt("Propagation Delay", "fixedpoint", "u2c6108", scale=1000), opt("Override Interval", "fixedpoint", "u2c6109", scale=1000),
    switch("Join Tracking Support", "b2c610a"), ENABLE, BROKEN]


def delay(label_, id, key):
    """The value agreed with the neighbors, or the own one as long as there are none."""
    own = key.removeprefix("effective-")
    def read(row):
        value = str(row.get(key) or row.get(own) or "").removesuffix("ms")
        return f"{int(value) / 1000:g}" if value else None
    return F(label_, "fixedpoint", id, scale=1000, width=60, read=read)


PIM_WINDOW = W("PIM SM", [
    T("Instance", "map", (44, 96), multicast.INSTANCE, PIM_INSTANCE, name="PIM Instance", nameval="Name", prefix="pimsm-instance"),
    T("Interface Template", "map", (44, 97), multicast.TEMPLATE, PIM_TEMPLATE, name="Interface Template", nameval="Interfaces",
      **table(multicast.TEMPLATE, times=("hello-period", "join-prune-period"), before=data.pim_template)),
    live("Interface", (44, 99), data.pim_rows("interface"), [
        pim("u2c6301"), F("Interface", "enm", "u2c6304", "interface", values=INTERFACES, width=50),
        linked("Address", "m2c6302", "address", "46", 100), LINE, F("Priority", "number", "u2c6307", "priority", width=60),
        delay("Propogation Delay", "u2c6308", "effective-propagation-delay"),
        delay("Override Interval", "u2c6309", "effective-override-interval"),
        F("DR", "bool", "b2c6303", "dr", width=60), AUTOMATIC, F("designated router", "flag", "b2c6303", "dr", hint="P"),
        F("join tracking", "flag", "b2c6306", hint="J")], name="PIM Interface", nameval="Address", autorefresh=1000),
    live("Neighbor", (44, 101), data.pim_rows("neighbor"), [
        pim("u2c6501"), linked("Address", "m2c6502", "address"), F("Priority", "number", "u2c6504", "priority", width=60),
        F("Timeout", "age", "u2c6505", read=lambda row: f"{data._seconds(row.get('timeout'))}s", scale=100),
        F("Designated Router", "bool", "b2c6503", "designated-router", width=60),
        delay("Propagation Delay", "u2c6507", "propagation-delay"), delay("Override Interval", "u2c6508", "override-interval"),
        F("designated router", "flag", "b2c6503", "designated-router", hint="R"), F("join tracking", "flag", "b2c6509", hint="J")],
        name="PIM Neighbor", nameval="Address", autorefresh=1000),
    T("Static RP", "map", (44, 102), multicast.STATIC, [
        pim("u2c6601"), opt("Group", "addr", "m2c6602", "group", allow="46/", req=1, wide=120),
        host("Address", "m2c6603", "address", "46"), ENABLE, REMARK, BROKEN], name="PIM Static RP", nameval="Address",
      **table(multicast.STATIC, before=data.every_group)),
    live("UIB G", (44, 103), data.pim_rows("uib-g"), [
        pim("u2c6701"), host("Group", "m2c6702", "group"), host("RP", "m2c6703", "rp"), linked("RPF", "m2c6704", "rib-next-hop"),
        F("rp local", "flag", "b2c6705", hint="R")], name="PIM UIB G", nameval="Group", autorefresh=1000),
    live("UIB SG", (44, 104), data.pim_rows("uib-sg", keepalive=lambda row: bool(data._seconds(row.get("keepalive-timer")))), [
        pim("u2c6801"), host("Group", "m2c6802", "group"), host("Source", "m2c6803", "source"), linked("RPF", "m2c6804", "rib-next-hop"),
        F("Register", "enm", "u2c6807", read=lambda row: {"regjoined": "join", "regjoinpend": "join-pending", "regprune": "prune"}.get(
            data._word(row.get("register"))), values=static(n0="join", n1="join pending", n3="prune"), width=100),
        F("keepalive", "flag", "b2c6805", "keepalive", hint="K"), F("spt bit", "flag", "b2c6806", "spt", hint="S")],
        name="PIM UIB SG", nameval="Group", autorefresh=1000),
    live("BSR", (44, 105), data.pim_rows("bsr"), [
        pim("u2c6901"),
        opt("Scope4", "addr", "m2c6902", "scope4", allow="4/", req=1, wide=100), opt("Scope6", "number", "u2c6903", wide=65),
        host("Address", "m2c6904", "address", "46", 100), F("Priority", "number", "u2c6905", "priority", width=65),
        F("Hash Mask Length", "number", "u2c6906", "hash-mask-length", width=65),
        F("State", "enm", "u2c6907", read=lambda row: str(row.get("state")).lower().replace("_", " "), values=static(
            "accept any", "accept preferred", "candidate", "pending", "elected"), width=80), AUTOMATIC,
        {"name": "RP Set", "type": "contextmenu", "autostart": 1, "group": "Routing", "link": [], "open": "PIM SM", "tab": "RP Set"}],
        name="PIM BSR", nameval="Address", autorefresh=1000),
    live("RP Set", (44, 108), data.rp_rows, [
        pim("u2c6c01"), host("Group", "m2c6c02", "group", "46/v", 100),
        part("RP Address", "M2c6c03", F("", "addr", "m2c6c04", allow="46", req=1), 150),
        part("RP Priority", "M2c6c03", F("", "number", "u2c6c05"), 150), part("RP Timeout", "M2c6c03", F("", "interval", "u2c6c06"), 150),
        together("M2c6c03", "points", F("", "addr", "m2c6c04", allow="46"), F("", "number", "u2c6c05"), F("", "interval", "u2c6c06"))],
        name="RP Set", nameval="Instance", autorefresh=1000, hide=1),
    T("Candidate", "map", (44, 106), multicast.BSR, [
        pim("u2c6a01"), host("Address", "m2c6a02", "address"), opt("Scope4", "addr", "m2c6a03", allow="4/", req=1, wide=100),
        opt("Scope6", "number", "u2c6a04", wide=65), opt("Priority", "number", "u2c6a05", "priority", max=255, wide=65),
        opt("Hashmask Length", "number", "u2c6a06", wide=65), ENABLE, BROKEN], name="PIM Candidate", nameval="Address"),
    T("RP Candidate", "map", (44, 107), multicast.RP, [
        pim("u2c6b01"), opt("Group", "addr", "m2c6b02", "group", allow="46/", req=1, wide=100),
        host("Address", "m2c6b03", "address", width=100),
        opt("Priority", "number", "u2c6b04", "priority", max=255, wide=65), opt("Holdtime", "number", "u2c6b05", "holdtime", wide=65),
        ENABLE, BROKEN], name="PIM RP Candidate", nameval="Address", **table(multicast.RP, before=data.every_group)),
], group="Routing", pred=SMALL)

GMP_WINDOW = W("GMP", [
    T("GMP", "map", (44, 126), multicast.GMP, [
        places("Interfaces", "M2c7e01", "u2c7e02", width=100), networks("Group", "M2c7e03", "m2c7e04", "group", width=100),
        F("Exclude", "bool", "b2c7e07", "exclude"), networks("Sources", "M2c7e05", "m2c7e06", "sources", opt=1), ENABLE], name="GMP"),
], group="Routing")


# ---- settings ----
SETTINGS_WINDOW = W("Settings", [
    T("Routing Settings", "item", (44, 47), policy.SETTINGS, [
        F("Single Process", "bool", "b2c2f01", "single-process"), LINE,
        F("Check Gateway Ping Interval", "interval", "u2c2f04", "check-gateway-ping-interval", scale=100, min=1, max=60000),
        F("Check Gateway Ping Timeout", "interval", "u2c2f05", "check-gateway-ping-timeout", scale=1000, min=1, max=1000),
        F("Check Gateway Ping Count", "number", "u2c2f06", "check-gateway-ping-count", max=65535), LINE,
        F("Policy Rules", "multi", "M2c2f07", "order", [F("", "string", "s2c2f08", values=dynamic(44, 19), strict=1)])],
      rows=data.settings_rows, change=data.settings_change),
    names_only((44, 19), lambda: [{".id": f"*{number:X}", "name": name_} for number, name_ in enumerate(data.chains(), 1)],
               title="Chains", hide=1, nonpublic=1, ro=1),
], group="Routing")

WINDOWS = [TABLES_WINDOW, RULES_WINDOW, IDS_WINDOW, BGP_WINDOW, OSPF_WINDOW, FILTERS_WINDOW, RIP_WINDOW, BFD_WINDOW, NEXTHOPS_WINDOW,
           RPKI_WINDOW, IGMP_WINDOW, PIM_WINDOW, GMP_WINDOW, SETTINGS_WINDOW]
