# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Rows, changes and commands behind the Routing windows of WinBox.

The menus of the console hold the configuration. Here are the live tables in the form the windows show them, and the
few edits whose fields do not match one property of a menu.
"""
import ipaddress
import json
import re

import openros_routing as routing
import openros_routing_filters as filters
import openros_routing_multicast as multicast
import openros_routing_policy as policy
import openros_routing_views as views
from openros_winbox_codec import T_BOOL, T_DWORD, T_STRING
from openros_winbox_forms import children, duration, seconds, text

FAMILIES = {"ipv4Unicast": "ip", "ipv6Unicast": "ipv6", "ipv4Vpn": "vpnv4", "ipv6Vpn": "vpnv6", "l2VpnEvpn": "evpn"}
WORDS = {"ip": "ipv4 unicast", "ipv6": "ipv6 unicast", "vpnv4": "ipv4 vpn"}
# In the order of their numbers.
CAPABILITIES = {"multiprotocolExtensions": "mp", "routeRefresh": "rr", "extendedNexthop": "enhe", "extendedMessage": "em",
                "role": "role", "gracefulRestart": "gr", "4byteAs": "as4", "dynamic": "dyn", "addPath": "ap",
                "enhancedRouteRefresh": "err", "longLivedGracefulRestart": "llgr", "hostName": "fqdn"}
BGP_STATES = ("", "Idle", "Connect", "Active", "OpenSent", "OpenConfirm", "Established")
VTYSH = "/usr/bin/vtysh"


# ---- menus ----
def listed(menu):
    from openros_management import execute
    return execute(menu + "/print", {}, encrypted=True)[0]


def edited(menu, verb, attrs, row=None):
    from openros_management import execute
    if row is not None:
        attrs = {".id": row[".id"], **attrs}
    return execute(menu + "/" + verb, attrs, encrypted=True)[1]


def readonly(verb, attrs, row):
    raise ValueError("This table shows the state of the router and cannot be changed")


def scope(row):
    """The VRF of a protocol instance, and the table its routes go to, which is always the one of that VRF."""
    vrf = row.get("vrf", "default")
    return {"vrf": vrf, "table": "main" if vrf == "default" else vrf}


def unscope(attrs, row):
    """Leave out a routing table that says no more than the VRF, and refuse any other."""
    table = attrs.pop("table", "")
    vrf = attrs.get("vrf") or (row or {}).get("vrf") or "default"
    own = "main" if vrf in ("default", "main") else vrf
    if table and table != own:
        raise ValueError(f"The routes of this VRF go to its own table. Select the routing table {own}, or another VRF.")


def table(menu, *, times=(), zero=(), scoped=False, before=None, **defaults):
    """How a tab reads and changes a menu whose rows leave out what is not set.

    defaults are the values that apply then. times are properties in seconds that the client shows as a time. zero are
    numbers that a new form sends as 0 when nobody filled them in. before(attrs, row) adjusts a change."""
    defaults = {key.replace("_", "-"): value for key, value in defaults.items()}

    def rows():
        found = []
        for row in listed(menu):
            row = {**defaults, **row, **(scope(row) if scoped else {})}
            found.append({**row, **{key: duration(row[key]) for key in times if isinstance(row.get(key), int)}})
        return found

    def change(verb, attrs, row):
        attrs = dict(attrs)
        if verb == "add":
            attrs = {key: value for key, value in attrs.items() if value != "" and not (key in zero and value in ("0", "0s"))}
        if verb in ("add", "set"):
            if scoped:
                unscope(attrs, row)
            if before:
                before(attrs, row)
            if verb == "set" and not attrs:
                return {}
        return edited(menu, verb, attrs, row)
    return {"rows": rows, "change": change}


def quiet(work, default=None):
    """What a daemon says, or the default while it is not there to answer."""
    try:
        return work()
    except (OSError, ValueError, KeyError):
        return default


def configured():
    return routing._startup()[3]


def named(names):
    """A table of names only, for the lists that other fields choose from."""
    return [routing._item(name, {"name": name}) for name in sorted({name for name in names if name})]


def column(path, key):
    return lambda: named(row.get(key) for row in configured()[path])


def address_lists():
    from openros_firewall import _load
    return named(row.get("list") for row in _load()["address-list"])


def key_chains():
    data = configured()
    return named([row["chain"] for row in data[policy.KEY]] + [row["name"] for row in data[policy.CHAIN]])


# ---- tables, rules and IDs ----
def table_rows():
    """The table of a VRF has the number that the list of VRFs gives it. Fields of other windows choose from both."""
    vrfs = {row["name"]: row[".id"] for row in listed("ip/vrf")}
    return [{**row, ".id": vrfs.get(row["name"], row[".id"]) if row.get("dynamic") else row[".id"],
             "usage": 0 if row.get("dynamic") else 1 if row.get("fib") else 2} for row in listed("routing/table")]


def table_change(verb, attrs, row):
    if row and row.get("dynamic"):
        raise ValueError("This table is part of the router or of a VRF. Add a table of your own instead.")
    return edited("routing/table", verb, attrs, row)


def rule_rows():
    return [{**row, "invalid": bool(row.get("inactive")) and not row.get("disabled")} for row in listed("routing/rule")]


def id_rows():
    """The IDs of the menu, below the one that FRR picks while nothing else is chosen."""
    rows = [{"select-from-vrf": "main", **row, "dynamic-id": row.get("id") or row.get("dynamic-id"),
             "invalid": not (row.get("disabled") or row.get("id") or row.get("dynamic-id"))} for row in listed(policy.ID)]
    if any(row["name"] == "main" for row in rows):
        return rows
    main = {".id": "*0", "name": "main", "disabled": False, "select-dynamic-id": "only-active,only-vrf", "select-from-vrf": "main"}
    quiet(lambda: routing.identity.refresh([main], routing._run))
    # FRR has the last word while it runs. It prefers an address of the loopback interface.
    said = quiet(lambda: routing._vty("zebra", "show ip router-id") if routing._running("zebra") else "") or ""
    chosen = re.search(r"\b(\d+\.\d+\.\d+\.\d+)\b", said.partition("vrf")[0])
    if chosen and chosen[1] != "0.0.0.0":
        main["dynamic-id"] = chosen[1]
    return [{**main, "dynamic": True, "invalid": "dynamic-id" not in main}, *rows]


def id_change(verb, attrs, row):
    if row and row.get("dynamic"):
        raise ValueError("The main router ID is chosen by the router. Add an ID of your own instead.")
    if attrs.get("select-from-vrf") == "main":
        attrs["select-from-vrf"] = ""  # where an ID comes from when nothing is said
    return edited(policy.ID, verb, attrs, row)


def _elected(attrs, row=None):
    """The ID called main is the automatic one, unless the menu has a row of that name."""
    if attrs.get("router-id") == "main" and not any(row["name"] == "main" for row in configured()[policy.ID]):
        attrs["router-id"] = ""


# ---- BGP ----
def received(value, side):
    """Whether a capability was sent by one side. FRR gives a word, or a table with one entry for each family."""
    if isinstance(value, dict) and "advHostName" in value:
        return value["advHostName" if side == "advertised" else "rcvHostName"] not in (None, "", "n/a")
    if isinstance(value, dict):
        return any(received(item, side) if isinstance(item, (dict, str)) else item is True and side in key.lower()
                   for key, item in value.items())
    return side in str(value).lower()


def families(names):
    return ",".join(FAMILIES[name] for name in names if name in FAMILIES)


def session_rows():
    """One row for each neighbor, with what both ends agreed on."""
    if not routing._running("bgpd"):
        return []
    data = routing._show("bgpd", "show bgp vrf all neighbors json")
    peers = quiet(lambda: policy.Plan(configured()).bgp_effective, {})
    return [session_row(vrf, address, info, peers.get((vrf, address), {}))
            for vrf, found in data.items() if isinstance(found, dict)
            for address, info in found.items() if isinstance(info, dict) and "remoteAs" in info]


def session_row(vrf, address, info, chosen):
    caps, restart = info.get("neighborCapabilities") or {}, info.get("gracefulRestartInfo") or {}
    known, stats = info.get("addressFamilyInfo") or {}, info.get("messageStats") or {}
    state = info.get("bgpState", "Idle")
    link = "%" + chosen["interface"] if chosen.get("interface") else ""

    def ribs(key):
        marks = restart.get(key)
        return families(name for name, done in marks.items() if done) if isinstance(marks, dict) else ""

    def anywhere(key):
        return any(family.get(key) for family in known.values())
    row = {
        **{key: chosen.get(key) for key in ("instance", "input-filter", "output-filter", "output-selection-policy",
                                            "default-originate", "output-network", "cluster-id", "default-prepend",
                                            "no-client-to-client-reflection")},
        "name": chosen["name"] + "-1" if chosen.get("name") else info.get("hostname") or address,
        **scope({"vrf": vrf}), "remote-address": address + link, "remote-as": info.get("remoteAs"), "local-as": info.get("localAs"),
        "last-started": info.get("bgpTimerUpEstablishedEpoch"), "last-stopped": info.get("lastResetTimerMsecs"),
        "met": bool(info.get("connectionsEstablished")) or state in ("OpenSent", "OpenConfirm", "Established"),
        "ends": tuple(info.get(key) for key in ("hostLocal", "portLocal", "hostForeign", "portForeign")),
        "established": state == "Established", "state": BGP_STATES.index(state) if state in BGP_STATES else 0,
        "local-role": chosen.get("local-role", "ibgp" if info.get("nbrInternalLink") else "ebgp"),
        "ibgp": bool(info.get("nbrInternalLink")), "ebgp": bool(info.get("nbrExternalLink")),
        "stopped": bool(info.get("adminShutDown")), "limit-exceeded": bool(info.get("prefixesConfigExceedMax")),
        "multihop": info.get("externalBgpNbrMaxHopsAway", 1) > 1, "use-bfd": bool(chosen.get("use-bfd")),
        "tx-messages": stats.get("totalSent"), "rx-messages": stats.get("totalRecv"), "local-id": info.get("localRouterId"),
        "local-afi": families(known) or None,
        "prefix-count": sum(family.get("acceptedPrefixCounter") or 0 for family in known.values()),
        "as-override": anywhere("overrideASNsInOutboundUpdates"), "remove-private-as":
        anywhere("privateAsNumsRemovedInUpdatesToNbr") or anywhere("privateAsNumsAllRemovedInUpdatesToNbr"),
        "allow-as-in": next((family["allowAsInCount"] for family in known.values() if family.get("allowAsInCount")), None),
        "nexthop-choice": "force-self" if anywhere("routerAlwaysNextHop") else
        "propagate" if anywhere("unchangedNextHopPropogatedToNbr") else "default",
    }
    for key, source in (("hold-time", "bgpTimerHoldTimeMsecs"), ("keepalive-time", "bgpTimerKeepAliveIntervalMsecs")):
        if source in info:
            row[key] = duration(info[source] / 1000)
    if row["established"]:
        row.update({
            "uptime": f"{info.get('bgpTimerUpMsec', 0) // 1000}s", "remote-id": info.get("remoteRouterId"),
            "local-address": info["hostLocal"] + link if info.get("hostLocal") else None,
            "remote-afi": families(name for name, value in (caps.get("multiprotocolExtensions") or {}).items()
                                   if received(value, "received")),
            "remote-capabilities": ",".join(word for name, word in CAPABILITIES.items() if received(caps.get(name), "received")),
            "local-capabilities": ",".join(word for name, word in CAPABILITIES.items() if received(caps.get(name), "advertised")),
            "remote-gr-time": caps.get("gracefulRestartRemoteTimerMsecs", 0) // 1000 or None,
            "remote-gr-restart": bool(restart.get("rBit")),
            "remote-eor": ribs("endOfRibRecv"), "local-eor": ribs("endOfRibSend")})
    return routing._item((vrf, address), row)


def _peer(row, afi=None):
    """The words that name a neighbor, and one of its address families, in a command of FRR."""
    if row is None:
        raise ValueError("Select a BGP session")
    if afi and afi not in (row.get("local-afi") or "").split(","):
        raise ValueError("This session does not carry the address family " + afi)
    address = str(ipaddress.ip_address(row["remote-address"].split("%")[0]))
    return ("" if row["vrf"] == "default" else "vrf " + row["vrf"] + " ") + (WORDS[afi] + " " if afi else ""), address


def _family(msg):
    afi = {0: None, 1: "ip", 2: "ipv6", 4: "vpnv4"}.get(msg.one(T_DWORD, 1, 0), "")
    if afi == "":
        raise ValueError("FRR does not carry this address family")
    return afi


def _file(msg):
    name = msg.one(T_STRING, 0x2C2035, "") or ""
    return name.decode() if isinstance(name, bytes) else name


def _again(row, afi, way):
    routing._run([VTYSH, "-c", "clear bgp {}{} soft {}".format(*_peer(row, afi), way)])


def refresh(msg, reply, row):
    _again(row, _family(msg), "in")


def resend(msg, reply, row):
    _again(row, _family(msg), "out")
    if _file(msg):
        dump(msg, reply, row)


def dump(msg, reply, row):
    save_told(row, _file(msg))


def save_told(row, name):
    """Save what a neighbor was told to a file, as the text FRR shows."""
    import openros_files as files
    if row is None or not name:
        raise ValueError("Select a BGP session and enter the name of the file")
    said = []
    for afi in (row.get("local-afi") or "").split(","):
        if afi in WORDS:
            where, address = _peer(row, afi)
            said.append(f"# {WORDS[afi]}\n" + routing._run(
                [VTYSH, "-c", f"show bgp {where}neighbors {address} advertised-routes"], timeout=30))
    files.save(name if "." in name else name + ".txt", "\n".join(said).encode())


def _saved(row):
    """The row of the console menu for a session. That menu has one row for each address family."""
    _, address = _peer(row)
    found = next((item for item in listed(routing.SESSION) if item["remote-address"] == address and item["vrf"] == row["vrf"]), None)
    if not found:
        raise ValueError("The session is gone")
    return found


def stop(msg, reply, row):
    edited(routing.SESSION, "stop", {}, _saved(row))


def start(row):
    """A stopped session may connect again."""
    edited(routing.SESSION, "clear", {}, _saved(row))


def restart(row):
    """A session that had too many routes begins again."""
    routing._run([VTYSH, "-c", "clear bgp {}{}".format(*_peer(row))])


def clear(msg, reply, row):
    flag = msg.one(T_DWORD, 1, 0)
    if flag == 3:
        start(row)
    elif flag == 2:
        restart(row)
    else:
        raise ValueError("FRR keeps no such flag for a session. Clear works for stopped and for limit exceeded.")


def hops(row):
    """The flag and the TTL of WinBox for the one value of the menu: any distance, or a number of hops."""
    ttl = row.get("multihop")
    return {"multihop": None if ttl is None else True, "tx-ttl": None if ttl in (None, 255) else ttl}


def unhops(attrs, row):
    if "multihop" not in attrs and "tx-ttl" not in attrs:
        return
    on, ttl = attrs.pop("multihop", text((row or {}).get("multihop"))) == "true", attrs.pop("tx-ttl", None)
    if ttl is None:
        ttl = text((row or {}).get("tx-ttl")) if on else ""
    attrs["multihop"] = "" if not on and ttl in ("", "1") else ttl or "255"


def peer_rows(menu=policy.BGP):
    """Connections with the values their instance gives them, or templates."""
    instances = {row["name"]: row for row in configured()[policy.INSTANCE]}
    main = next((row["name"] for row in instances.values() if "vrf" not in row), None)
    rows = []
    for row in listed(menu):
        found = {**row, **hops(row), "templates": row.get("templates") or row.get("template"),
                 **{key: "infinity" if row[key] == 0 else duration(row[key]) for key in ("hold-time", "keepalive-time") if key in row}}
        if menu == policy.BGP:
            found["instance"] = row.get("instance") or main
            found.update(scope(instances.get(found["instance"], {})), listen=True, **{
                "remote-address": row["remote-address"] + ("%" + row["interface"] if row.get("interface") else ""),
                "connect": row.get("connect", True),
                "local-role": row.get("local-role") or ("ibgp" if row.get("as") == row.get("remote-as") else "ebgp")})
        rows.append(found)
    return rows


def peer_change(verb, attrs, row):
    if verb in ("add", "set"):
        attrs = dict(attrs)
        unhops(attrs, row)
        if attrs.pop("listen", "true") != "true":
            raise ValueError("FRR always takes connections from the peers it knows")
        name = attrs.get("instance") or (row or {}).get("instance")
        scoped = scope(next((item for item in configured()[policy.INSTANCE] if item["name"] == name), {}))
        for key in ("vrf", "table"):
            if attrs.pop(key, "") not in ("", scoped[key]):
                raise ValueError("A connection uses the VRF and the routing table of its instance")
        if "remote-address" in attrs:
            address, _, link = attrs["remote-address"].partition("%")
            attrs["remote-address"] = re.sub(r"/(32|128)$", "", address)
            if link or row and row.get("interface"):
                attrs["interface"] = link
        if attrs.get("local-address"):
            attrs["local-address"] = re.sub(r"/(32|128)$", "", attrs["local-address"].split("%")[0])
        if "templates" in attrs and row and row.get("template"):
            attrs["template"] = ""
        if verb == "set" and not attrs:
            return {}
    return edited(policy.BGP, verb, attrs, row)


# ---- OSPF ----
def _areas():
    """The name of an area by the version of its instance and its number."""
    data = configured()
    versions = {row["name"]: row["version"] for row in data[policy.ROUTER]}
    return {(versions.get(row["instance"]), row["area-id"]): row["name"] for row in data[policy.AREA]}


def _instances():
    return {row["version"]: row["name"] for row in configured()[policy.ROUTER] if not row["disabled"]}


def _seconds(value):
    """Seconds of a time that FRR prints as 00:01:02, 1d02h03m or 21.035s."""
    return round(quiet(lambda: seconds(str(value or "0")), 0))


OSPF_STATES = {"down": "down", "loopback": "loopback", "pointtopoint": "ptp", "waiting": "waiting", "standby": "standby",
               "drother": "dr-other", "backup": "bdr", "bdr": "bdr", "dr": "dr"}
OSPF_TYPES = {"broadcast": "broadcast", "nbma": "nbma", "pointopoint": "ptp", "pointtopoint": "ptp", "pointomultipoint": "ptmp",
              "pointtomultipoint": "ptmp", "virtuallink": "virtual-link"}
LSA_TYPES = {"routerlinkstates": "router", "networklinkstates": "network", "summarylinkstates": "inter-area-prefix",
             "asbrsummarylinkstates": "inter-area-router", "asexternallinkstates": "external",
             "nssaexternallinkstates": "nssa", "linklocalopaquelsa": "opaque-link", "arealocalopaquelsa": "opaque-area",
             "asexternalopaquelsa": "opaque-as", "interprefix": "inter-area-prefix", "interrouter": "inter-area-router",
             "asexternal": "external", "type": "nssa", "intraprefix": "intra-area-prefix"}


def _word(value):
    return re.sub(r"[^a-z]", "", str(value or "").lower())


def _router(value):
    return value if value and value != "0.0.0.0" else None


def ospf_interface_rows():
    areas, rows, chosen = _areas(), [], configured()[policy.OSPF]
    for row in routing._ospf_interfaces():
        number = str(row.get("area") or "").split()[:1]
        if not number:
            continue  # known to the daemon, and not part of any area
        area, dev = areas.get((row["version"], number[0])), row["interface"]
        own = next((item for item in chosen if item["area"] == area and not item["disabled"]
                    and dev in (item.get("matched") or item.get("interfaces") or "").split(",")), {})
        address = str(row.get("address") or "").split("/")[0]
        rows.append({**row, "area": area, "dynamic": True, "use-bfd": bool(own.get("use-bfd")),
                     "state": "passive" if row.get("passive") else OSPF_STATES.get(_word(row.get("state"))),
                     "type": OSPF_TYPES.get(_word(row.get("type"))), "address": address + "%" + dev if address else None,
                     "dr": _router(row.get("dr")), "bdr": _router(row.get("bdr"))})
    return rows


def ospf_neighbor_rows():
    areas, instances, rows, ends = _areas(), _instances(), [], {}
    data = quiet(lambda: routing._show("ospfd", "show ip ospf neighbor detail json"), {}) or {}
    me = (quiet(lambda: routing._show("ospfd", "show ip ospf json"), {}) or {}).get("routerId") if data.get("neighbors") else None
    for router, peers in (data.get("neighbors") or {}).items():
        for peer in peers if isinstance(peers, list) else ():
            address, dev = peer.get("ifaceAddress"), str(peer.get("ifaceName")).split(":")[0]
            ends.update({(dev, router): address, (dev, me): peer.get("localIfaceAddress")})
            rows.append(routing._item((router, address, dev), {
                "interface": dev, "version": 2, "timeout": f"{(peer.get('routerDeadIntervalTimerDueMsec') or 0) // 1000}s",
                "instance": instances.get(2), "area": areas.get((2, str(peer.get("areaId")).split()[0])), "router-id": router,
                "address": f"{address}%{dev}", "priority": peer.get("nbrPriority"),
                "dr": _router(peer.get("routerDesignatedId")), "bdr": _router(peer.get("routerDesignatedBackupId")),
                "state": str(peer.get("nbrState")).split("/")[0], "state-changes": peer.get("stateChangeCounter"),
                "ls-retransmits": peer.get("linkStateRetransmissionListCounter"),
                "ls-requests": peer.get("linkStateRequestListCounter"), "db-summaries": peer.get("databaseSummaryListCounter"),
                "adjacency": f"{peer.get('lastPrgrsvChangeMsec', 0) // 1000}s", "dynamic": True}))
    for row in rows:
        # The designated routers of OSPFv2 are known by their addresses.
        row.update({key + "-address": ends.get((row["interface"], row.get(key)), row.get(key)) or "0.0.0.0" for key in ("dr", "bdr")})
    if routing._running("ospf6d") and routing._ospf6_configured():
        for row in quiet(lambda: views.ospf6_neighbors(routing._show, routing._item), []):
            rows.append({**row, "instance": instances.get(3), "area": areas.get((3, row.get("area"))), "dynamic": True,
                         "address": f"{row.get('address')}%{row.get('interface')}", "dr": _router(row.get("dr")),
                         "bdr": _router(row.get("bdr")), "adjacency": f"{_seconds(row.get('adjacency'))}s",
                         "timeout": f"{_seconds(row.get('dead-time'))}s"})
    return rows


def lsa_rows():
    def content(row, kind):
        try:
            return views.lsa_text(row.get("version"), kind, json.loads(row.get("body") or "{}")) or row.get("body")
        except (AttributeError, KeyError, TypeError, ValueError):
            return row.get("body")  # a kind of link state that is not known here, as FRR gives it
    areas, own = _areas(), set()
    for daemon, command in (("ospfd", "show ip ospf json"), ("ospf6d", "show ipv6 ospf6 json")):
        own.add((quiet(lambda: routing._show(daemon, command), {}) or {}).get("routerId"))
    rows = []
    for row in routing.read(views.LSA):
        kind = LSA_TYPES.get(_word(row.get("type")), str(row.get("type")).lower())
        rows.append({**row, "area": areas.get((row.get("version"), row.get("area"))), "dynamic": True, "type": kind, "body": content(row, kind),
                     "self": row.get("originator") in own - {None}, "flushing": (row.get("age") or 0) >= 3600})
    return rows


def ospf_router(attrs, row):
    _elected(attrs)
    if "mpls-te-address" in attrs:
        attrs["mpls-te"] = "yes" if attrs["mpls-te-address"] else "no"


def static_neighbor_rows():
    return [{**row, "address": row["address"] + ("%" + row["interface"] if row.get("interface") else ""), "instance-id":
             row.get("instance-id", 0), "poll-interval": duration(row["poll-interval"])} for row in listed(policy.STATIC)]


def static_neighbor(attrs, row):
    if "address" in attrs:
        attrs["address"], _, link = attrs["address"].partition("%")
        if link or row and row.get("interface"):
            attrs["interface"] = link


# ---- RIP and BFD ----
def rip_template(attrs, row):
    """A template covers interfaces or, from the console, networks. The window has the interfaces only."""
    if row and row.get("networks") and attrs.get("interfaces"):
        attrs["networks"] = ""


def rip_neighbor_rows():
    routes = quiet(routing._rip_routes, [])
    return [{**row, "routes": sum(route.get("gateway") == row["address"] for route in routes),
             "last-update": f"{_seconds(row.get('last-update'))}s", "dynamic": True} for row in routing._rip_neighbors()]


def bfd_rows():
    """The live sessions with the timers of both ends, which FRR gives in milliseconds."""
    def sessions(command):
        found = quiet(lambda: routing._show("bfdd", command), []) or []
        if isinstance(found, dict):
            found = [peer for group in found.values() if isinstance(group, list) for peer in group]
        return {tuple(peer.get(key) for key in ("peer", "local", "vrf", "interface")): peer for peer in found}
    counts, rows = sessions("show bfd peers counters json"), []
    for spot, peer in sessions("show bfd peers json").items():
        packets, link = counts.get(spot, {}), "%" + peer["interface"] if peer.get("interface") else ""
        own, remote = peer.get("receive-interval") or 0, peer.get("remote-transmit-interval") or 0
        state = str(peer.get("status", "down"))
        rows.append(routing._item(spot, {
            "remote-address": peer.get("peer", "") + link, "local-address": peer.get("local"), "up": state == "up",
            "vrf": "main" if peer.get("vrf") in (None, "default") else peer["vrf"],
            "state": {"shutdown": "admin-down"}.get(state, state), "uptime": f"{peer['uptime']}s" if peer.get("uptime") else None,
            "desired-tx": peer.get("transmit-interval"), "required-rx": peer.get("receive-interval"),
            "actual-tx": max(peer.get("transmit-interval") or 0, peer.get("remote-receive-interval") or 0) or None,
            "remote-rx": peer.get("remote-receive-interval"), "remote-tx": peer.get("remote-transmit-interval"),
            "multiplier": peer.get("detect-multiplier"),
            "hold-time": max(own, remote) * (peer.get("remote-detect-multiplier") or 0) or None,
            "state-changes": packets["session-up"] + packets["session-down"] if {"session-up", "session-down"} <= packets.keys()
            else None, "packets-rx": packets.get("control-packet-input"), "packets-tx": packets.get("control-packet-output")}))
    return rows


# ---- nexthops, RPKI, settings ----
def nexthop_rows():
    """Every way out of the router once, however many routes use it: gateways, and interfaces with a network of their own."""
    from openros_route_check import states
    found, watched = {}, {}
    for (method, gateway, device, _), answers in states().items():
        watched.setdefault(gateway, []).append((device, method, answers))
    for row in listed(policy.HOP):
        way = row["gateway"] + "%" + row["interface"]
        if way not in found or "gateway-check-ok" in row:
            # A gateway that no route has checked is good as far as anyone knows, as on the original.
            method, good = next(((method, good) for device, method, good in watched.get(row["gateway"], ())
                                 if device in ("", row["interface"])), ("none", row.get("gateway-check-ok", True)))
            found[way] = {**row, "address": row["gateway"], "way": f"{way} {row.get('weight') or 1}",
                          "family": "ipv6" if ":" in row["gateway"] else "ip", "scope": 30, "target-scope": 10,
                          "check-gateway": method, "gateway-check-ok": good}
    # The gateway of a route that left the table is in none of the kernel's routes.
    for gateway, checks in watched.items():
        for device, method, good in checks:
            way = gateway + "%" + device if device else gateway
            if not good and not any(row["address"] == gateway for row in found.values()):
                found[way] = routing._item(("watched", way), {
                    "address": gateway or device, "way": way + " 1", "scope": 30, "target-scope": 10, "interface-ok": True,
                    "family": "ipv6" if ":" in gateway else "ip" if gateway else "link",
                    "check-gateway": method, "gateway-check-ok": False})
    for family in ("-4", "-6"):
        said = quiet(lambda: routing._run(["ip", "-j", family, "route", "show", "table", "all", "proto", "kernel"]), "")
        for route in json.loads(said or "[]"):
            dev = route.get("dev")
            if dev and dev not in found and "gateway" not in route and route.get("type", "unicast") == "unicast":
                found[dev] = routing._item(("link", dev), {
                    "address": dev, "way": dev + " 1", "family": "link", "scope": 10, "target-scope": 5,
                    "check-gateway": "none", "gateway-check-ok": True,
                    "interface-ok": not {"linkdown", "dead"} & set(route.get("flags", []))})
    return [{**row, "reachable": row["interface-ok"] and row["gateway-check-ok"], "resolved": True} for row in found.values()]


def rpki_rows():
    words = {"connected": "sync", "disabled": "idle"}
    return [{**row, "state": words.get(row.get("state"), "connecting")} for row in routing.read(filters.SESSION)]


def chains():
    """The chains that a policy rule can name: those in the order, and those that rules name so far."""
    from openros_routing_rules import BUILT_IN, RULE, arrangement
    from openros_sections import _load
    tables = _load()["tables"]
    return [*dict.fromkeys([*arrangement(tables), *BUILT_IN, *(row["chain"] for row in tables.get(RULE, []) if row.get("chain"))])]


def settings_rows():
    from openros_routing_rules import arrangement
    from openros_sections import _load
    row = dict(listed(policy.SETTINGS)[0])
    return [{**row, "order": ",".join(arrangement(_load()["tables"])), "single-process": False,
             **{key: duration(seconds(str(row[key]))) for key in ("check-gateway-ping-interval", "check-gateway-ping-timeout")}}]


def settings_change(verb, attrs, row):
    now = settings_rows()[0]
    attrs = {key: value for key, value in attrs.items() if text(now.get(key)) != value}
    if "single-process" in attrs:
        raise ValueError("FRR runs each routing protocol in a process of its own")
    order = attrs.pop("order", None)
    if order is not None:
        from openros_routing_rules import arrange
        arrange(order)
    return edited(policy.SETTINGS, "set", attrs) if attrs else {}


# ---- multicast ----
PROXY = "routing/igmp-proxy"


def proxy_rows():
    return [{**row, "invalid": not row.get("disabled") and not row.get("running")} for row in listed(PROXY + "/interface")]


def proxy_change(verb, attrs, row):
    """The original runs its proxy as soon as it has interfaces. Here the service is switched on when it has one upstream
    and a downstream, and off before a change takes one of them away."""
    path = PROXY + "/interface"

    def fit(rows):
        live = [item for item in rows if not item.get("disabled")]
        return sum(bool(item.get("upstream")) for item in live) == 1 and len(live) > 1
    after = [dict(item) for item in listed(path) if not item.get("dynamic")]
    given = {key: str(attrs[key]) in ("true", "yes") for key in ("upstream", "disabled") if key in attrs}
    for item in after:
        if row and item[".id"] == row[".id"]:
            item.update({"disabled": True} if verb in ("remove", "disable") else {"disabled": False} if verb == "enable" else given)
    if verb == "add":
        after.append(given)
    running = bool(listed(PROXY)[0].get("enabled"))
    if running and not fit(after):
        edited(PROXY, "set", {"enabled": "no"})
        running = False
    result = edited(path, verb, attrs, row)
    if not running and fit([item for item in listed(path) if not item.get("dynamic")]):
        try:
            routing.release_multicast()
            edited(PROXY, "set", {"enabled": "yes"})
        except ValueError:
            # Something else has the multicast routes. The change that asked for the proxy goes with it.
            if verb == "add":
                edited(path, "remove", {}, result)
            elif row:
                edited(path, "set", {key: "yes" if row.get(key) is True else "no" if row.get(key) is False else row.get(key) or ""
                                     for key in ("interface", "threshold", "upstream", "alternative-subnets", "disabled")}, row)
            raise
    return result


def _afi(name):
    return next((item.get("afi", "ipv4") for item in configured()[multicast.INSTANCE] if item["name"] == name), "ipv4")


def pim_template(attrs, row):
    """An interface with PIM also asks for group members, as on the original. The menu can turn that off."""
    if row is None:
        attrs["mld" if _afi(attrs.get("instance")) == "ipv6" else "igmp"] = "yes"


def every_group(attrs, row):
    """Without a group, a rendezvous point serves all of them."""
    if row is None and not attrs.get("group") or row and attrs.get("group") == "":
        attrs["group"] = "ff00::/8" if _afi(attrs.get("instance") or (row or {}).get("instance")) == "ipv6" else "224.0.0.0/4"


def pim_rows(path, **extra):
    """A live PIM table, with columns that WinBox forms from several values."""
    def rows():
        return [{**row, "dynamic": True, **{key.replace("_", "-"): work(row) for key, work in extra.items()}}
                for row in routing.read(multicast.BASE + "/" + path)]
    return rows


def at(row, key):
    """An address with the interface it is on."""
    value = row.get(key)
    return value + "%" + row["interface"] if value and row.get("interface") else value


def rp_rows():
    """The rendezvous points that the bootstrap router has announced for each group, in one row."""
    groups = {}
    for row in routing.read(multicast.BASE + "/rp-set"):
        if row.get("rp-priority") is None:
            continue  # set by hand
        entry = groups.setdefault((row["instance"], row["group"]), {"instance": row["instance"], "group": row["group"], "points": []})
        entry["points"].append(f"{row['rp-address']} {row['rp-priority']} {_seconds(row.get('rp-timeout'))}")
    return [routing._item(key, {**entry, "points": ",".join(entry["points"])}) for key, entry in groups.items()]


# ---- the filter wizard ----
STEPS = {"set": "", "add": "+", "sub": "-"}


def rule_text(form):
    """The rule for the values of the form, in the language of the filter rules."""
    tests = []
    if form.get("prefix") or form.get("length"):
        prefix, length = form.get("prefix"), form.get("length")
        if not prefix:
            prefix = "::/0" if form.get("afi") == "ipv6" else "0.0.0.0/0"
        net = ipaddress.ip_network(prefix, strict=False)
        if form.get("afi") not in (None, "", "ip" if net.version == 4 else "ipv6"):
            raise ValueError("The address family does not match the prefix")
        tests.append(f"dst in {net} && dst-len in {length if '-' in length else length + '-' + length}" if length else f"dst == {net}")
    elif form.get("afi"):
        raise ValueError("Give a prefix or a prefix length together with the address family")
    if form.get("rpki"):
        tests.append("rpki == " + form["rpki"])
    if form.get("as-path"):
        if not re.fullmatch(r"\^?\[\[:[^][:]+:\]\]\$?", form["as-path"]):
            raise ValueError("Write the AS path as [[:NAME:]], where NAME is a number set. ^ and $ around it stand for its ends.")
        tests.append("bgp-as-path " + form["as-path"])
    for kind in ("", "ext-", "large-"):
        how, values, name = (form.get(kind + key) for key in ("match", "values", "list"))
        if how:
            chosen = name if how.endswith("-list") else values
            if not chosen:
                raise ValueError("Give the communities to compare with")
            tests.append(f"bgp-{kind}communities {how} {chosen}")
    if len(tests) > 1:
        raise ValueError("One rule tests one thing: a prefix, RPKI, the AS path or communities")
    steps = []
    for key in ("bgp-weight", "bgp-local-pref", "bgp-med", "bgp-out-med"):
        if form.get(key):
            step, _, number = form[key].partition("/")
            if step not in STEPS or not number.isdecimal():
                raise ValueError("Set, add or subtract a number. A value cannot be taken from another attribute.")
            steps.append(f"set {key} {STEPS[step]}{number}")
    steps += [f"set bgp-{kind}communities {form[kind + 'set']}" for kind in ("", "large-") if form.get(kind + "set")]
    action = form.get("action") or ""
    if action not in ("", "accept", "reject"):
        raise ValueError("A chain can only accept or reject. It cannot jump to another chain or return.")
    if action == "reject" and steps:
        raise ValueError("A rejected route has no attributes to set")
    if not action and not steps:
        raise ValueError("Choose an action or an attribute to set")
    body = "; ".join([*steps, *([action] if action else [])])
    return f"if ({tests[0]}) {{ {body} }}" if tests else body


def turned_around(node, msg, name=""):
    """The first test of the form that is to match what it does not say. Its flag is apart from the value."""
    for child in children(node):
        name_ = child.get("name") or name
        if child["type"] == "not" and msg.one(T_BOOL, int(child["id"][1:], 16), False):
            return name_
        if found := turned_around(child, msg, name_):
            return found


def wizard(msg, reply, row):
    from openros_winbox_forms import Names, request_attrs, tables
    page = tables()[(44, 125)][0]
    if name := turned_around(page, msg):
        raise ValueError(f"A rule cannot match everything but this: {name}. Put a rule with the opposite action before it.")
    form = request_attrs(page, msg, Names())
    if not form.get("chain"):
        raise ValueError("Enter the name of a chain")
    edited(policy.FILTER, "add", {"chain": form["chain"], "rule": rule_text(form)})
