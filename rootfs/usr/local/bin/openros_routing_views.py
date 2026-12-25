# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Read FRR operational views and probe one explicit kernel next hop."""
import ctypes
import fcntl
import ipaddress as ip
import json
import math
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import time

from openros_storage import _read, _write

RIP = "routing/rip/interface"
LSA = "routing/ospf/lsa"
HOP = "routing/nexthop"
SCHEMAS = {
    RIP: ("", "!instance !afi !interface !address !prefix-length !scope !state !?passive !send-version !receive-version "
          "!key-chain !update-interval !next-update !route-timeout !route-gc-timeout"),
    LSA: ("", "!instance !version !area !link !link-instance-id !scope !type !originator !id !sequence !age !checksum "
          "!length !duration !link-count !network !~body"),
    HOP: ("check-gateway", "!afi !gateway !address !interface !scope !protocol !table !weight !dst-address "
          "!check-gateway !?gateway-check-ok !?interface-ok !last-check !status"),
}
CACHE = Path("/run/openros-gateway-checks.json")
PIDFD_GETFD = 438  # the number of the system call, on every processor
ROUTE_ATTRIBUTES = (
    " !contribution !route-cost !route-tag !uptime !kernel-metric !?offloaded !selection-reason"
    " !ospf-metric !ospf-type !ospf-area !isis-metric !isis-type !out-label !nexthop-group-id"
    " !rpki !session !aggregator !as-path !cluster-list !communities !ext-communities !large-communities"
    " !originator-id !bgp-weight !local-pref !igp-metric !bgp-med !?atomic-aggregate !origin"
    " !check-gateway !?gateway-check-ok !last-check")


def _attribute(value):
    if isinstance(value, dict):
        value = value.get("string", value.get("list"))
    if isinstance(value, list):
        if not all(isinstance(token, (int, str)) for token in value):
            return None
        value = ",".join(map(str, value))
    if isinstance(value, (int, str)) and value != "":
        return value


def _bgp_attributes(entry):
    paths = entry.get("paths") if isinstance(entry, dict) else entry
    if not isinstance(paths, list):
        return {}
    def best(path):
        status = path.get("bestpath")
        return (status.get("overall") if isinstance(status, dict) else status) is True
    choices = [p for p in paths if isinstance(p, dict) and best(p) and not p.get("removed") and p.get("valid", True)]
    if len(choices) != 1:
        return {}
    path = choices[0]
    fields = {"aspath": "as-path", "path": "as-path", "metric": "bgp-med", "locPrf": "local-pref",
              "weight": "bgp-weight", "atomicAggregate": "atomic-aggregate", "origin": "origin",
              "originatorId": "originator-id", "clusterList": "cluster-list", "community": "communities",
              "extendedCommunity": "ext-communities", "largeCommunity": "large-communities",
              "rpkiValidationState": "rpki", "remoteLabel": "out-label", "remoteLabels": "out-label"}
    result = {target: value for field, target in fields.items() if (value := _attribute(path.get(field))) is not None}
    peer = path.get("peer", path)
    if isinstance(peer, dict) and peer.get("peerId"):
        result["session"] = peer["peerId"]
    if path.get("aggregatorAs") and path.get("aggregatorId"):
        result["aggregator"] = f'{path["aggregatorAs"]}@{path["aggregatorId"]}'
    for hop in path.get("nexthops") or []:
        if isinstance(hop, dict) and hop.get("used") and "metric" in hop:
            result["igp-metric"] = hop["metric"]
            break
    return result


def _route_attrs(route, bgp):
    fields = {"distance": "distance", "metric": "route-cost", "tag": "route-tag",
              "uptime": "uptime", "offloaded": "offloaded", "nexthopGroupId": "nexthop-group-id",
              "asPath": "as-path", "communities": "communities", "largeCommunities": "large-communities",
              "selectionReason": "selection-reason", "ospfPathType": "ospf-type",
              "ospfAreaId": "ospf-area", "ospfTag": "route-tag", "isisType": "isis-type"}
    attrs = {target: value for field, target in fields.items() if (value := _attribute(route.get(field))) is not None}
    protocol = route["protocol"]
    if protocol in ("ospf", "isis") and "metric" in route:
        attrs[protocol + "-metric"] = route["metric"]
    if protocol == "bgp":
        extra = _bgp_attributes(bgp)
        # Zebra and bgpd snapshots are separate. Avoid joining a newer path
        # to the previous RIB entry if both snapshots expose different AS paths.
        if not (attrs.get("as-path") and extra.get("as-path") and attrs["as-path"] != extra["as-path"]):
            attrs.update(extra)
    attrs["contribution"] = ("failed" if route.get("failed") else "queued" if route.get("queued") else
                             "installed" if route.get("installed") else "selected" if route.get("selected") else "candidate")
    return attrs


def _route_snapshot(show, daemon, command):
    try:
        data = show(daemon, command)
    except (ValueError, OSError):
        return {}
    return data if isinstance(data, dict) else {}


def offers(show, family):
    """Every route that zebra knows, the ones it does not use too: (table, network, route)."""
    found = []
    for vrf, prefixes in _route_snapshot(show, "zebra", f"show {family} route vrf all json").items():
        for prefix, candidates in prefixes.items() if isinstance(prefixes, dict) else ():
            for route in candidates if isinstance(candidates, list) else ():
                if isinstance(route, dict):
                    found.append(("main" if vrf == "default" else vrf, prefix, route))
    return found


def distances(offered):
    """The distance of every route that FRR installed: {(table, network): number}. Linux has one metric for them all."""
    return {(table, prefix): str(route["distance"]) for table, prefix, route in offered
            if route.get("installed") and str(route.get("distance", "")).isdecimal()}


# The protocols by their names in zebra, and as openros_network.route_rows calls them.
SOURCES = {"bgp": "bgp", "rip": "rip", "ripng": "rip", "ospf": "ospf", "ospf6": "ospf", "isis": "isis"}
# More networks than this are listed without the paths that BGP itself did not choose.
WHOLE = 8192


def _hops(route):
    """The ways of a route: (gateway, interface, what the gateway leads to). BGP names routers that lie behind others.
    A gateway that nothing leads to is a way without the last part."""
    ways = []
    for hop in route.get("nexthops") or ():
        if not isinstance(hop, dict) or hop.get("duplicate"):
            continue
        way = hop.get("ip") or "", hop.get("interfaceName") or ""
        if hop.get("resolver"):
            if ways and ways[-1][2] is not None:
                ways[-1][2].append(way)
        else:
            # zebra finds no way to a gateway in a network that the route itself is for. An interface leads there all the same.
            ways.append((*way, [] if hop.get("active") or way[1] else None))
    return ways


def _through(way):
    return "%".join(filter(None, way))


def recursive(offered):
    """The routers that the routes of BGP name, where these are not neighbors: {(table, network): {way out: router}}."""
    found = {}
    for table, prefix, route in offered:
        if route.get("protocol") == "bgp" and route.get("installed"):
            for gateway, _, behind in _hops(route):
                for way in behind or ():
                    found.setdefault((table, prefix), {})[_through(way)] = gateway
    return found


def losing(offered):
    """The routes of the protocols that wait behind a better one, one row for each way, as openros_network.route_rows."""
    rows = []
    for table, prefix, route in offered:
        source = SOURCES.get(route.get("protocol"))
        if not source or route.get("installed") or route.get("failed"):
            continue
        ways = _hops(route)
        for gateway, device, behind in ways:
            if route["protocol"] == "ospf" and gateway in ("", "0.0.0.0"):
                continue  # ospfd offers the networks of this router as well.
            through = "" if behind is None else _through(behind[0] if behind else (gateway, device))
            rows.append(_waiting(table, prefix, source, route.get("distance"), gateway, device, through, len(ways) > 1))
    return rows


def _waiting(table, prefix, source, distance, gateway, device, through, several=False):
    return {".id": f"waits {table} {prefix} {source} {gateway}%{device}", "dst-address": prefix, "gateway": gateway,
            "interface": device, "immediate-gateway": through, "routing-table": table, "belongs-to": source,
            "told-distance": str(distance), "distance": distance, "ecmp": several, "dynamic": True, "active": False,
            "candidate": bool(through), "nexthops": through}


def unchosen(show, family, offered, connected):
    """The paths of peers that bgpd did not choose, so that zebra never hears of them. connected: gives the interface
    whose network an address is in."""
    if len(offered) > WHOLE:
        return []
    rows = []
    data = _route_snapshot(show, "bgpd", f"show bgp vrf all {'ipv4' if family == 'ip' else 'ipv6'} unicast json")
    for vrf, table in data.items():
        for prefix, paths in (table.get("routes") or {}).items() if isinstance(table, dict) else ():
            for path in paths if isinstance(paths, list) else ():
                if path.get("bestpath") or path.get("multipath") or not path.get("valid") or path.get("peerId") in (None, "", "(unspec)"):
                    continue
                gateway = next((hop["ip"] for hop in path.get("nexthops") or () if hop.get("used") and hop.get("ip")), "")
                if gateway in ("", "0.0.0.0", "::"):
                    continue
                name = "main" if vrf == "default" else vrf
                device = connected(name, gateway)
                rows.append(_waiting(name, prefix, "bgp", 20 if path.get("pathFrom") == "external" else 200, gateway, "",
                                     _through((gateway, device)) if device else gateway))  # bgpd calls it valid, so a route leads there.
    return rows


def heard(show, family):
    """What the peers of BGP say about their routes: {(table, network, next hop, peer): path}. Nothing for a large table."""
    found, data = {}, _route_snapshot(show, "bgpd", f"show bgp vrf all {'ipv4' if family == 'ip' else 'ipv6'} unicast json")
    for vrf, table in data.items():
        routes = (table.get("routes") or {}) if isinstance(table, dict) else {}
        for prefix, paths in routes.items() if len(routes) <= WHOLE else ():
            for path in paths if isinstance(paths, list) else ():
                for hop in path.get("nexthops") or ():
                    if path.get("peerId") not in (None, "", "(unspec)") and hop.get("ip"):
                        found["main" if vrf == "default" else vrf, prefix, hop["ip"], path["peerId"]] = path
    return found


def route_table(rows, show, item):
    """Enrich kernel routes and include protocol candidates that lost selection."""
    from collections import defaultdict
    slots = defaultdict(list)
    try:
        history = _load()
        checks = {tuple(map(str, d["identity"])): d for d in history.values() if isinstance(d, dict) and "identity" in d}
    except (OSError, AttributeError, TypeError, ValueError):
        checks = {}
    for row in rows:
        table = row["routing-table"]
        proto = {"187": "isis", "zebra": "zebra", "11": "zebra"}.get(row["belongs-to"], row["belongs-to"])
        if row["active"] and row["dynamic"]:
            slots[table, row["dst-address"], proto].append(row)
        if row.get("gateway") and row["active"]:
            key = (row["gateway"], row["interface"], str(table), row["dst"], row["belongs-to"])
            check = checks.get(key)
            if (check and check.get("status") in ("reply", "incomplete") and check.get("link")
                    and check["link"] == _gateway_link(row["interface"])):
                row.update({"check-gateway": "ping", "gateway-check-ok": check["status"] == "reply",
                            "last-check": check.get("time")})
    by_vrf = _route_snapshot(show, "zebra", "show ip route vrf all json")
    # Protocol attributes come from one table dump per VRF, never a
    # subprocess per route. Large tables retain Zebra's compact attributes.
    budget = 16
    for vrf, prefixes in by_vrf.items():
        if (not isinstance(prefixes, dict) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}", vrf)
                or vrf in ("all", "main")):
            continue
        table = "main" if vrf == "default" else vrf
        bgp = {}
        if budget and len(prefixes) <= 8192 and any(
                route.get("protocol") == "bgp" for values in prefixes.values() if isinstance(values, list)
                for route in values if isinstance(route, dict)):
            budget -= 1
            scope = "" if vrf == "default" else f" vrf {vrf}"
            data = _route_snapshot(show, "bgpd", f"show bgp{scope} ipv4 unicast json detail")
            if data.get("vrfName", vrf) == vrf and isinstance(data.get("routes"), dict):
                bgp = data["routes"]
        for prefix, candidates in prefixes.items():
            if not isinstance(candidates, list):
                continue
            for route in candidates:
                if (not isinstance(route, dict) or route.get("vrfName", vrf) != vrf
                        or route.get("prefix", prefix) != prefix):
                    continue
                proto = route.get("protocol")
                if proto not in ("bgp", "rip", "ospf", "isis", "eigrp", "babel", "nhrp", "ospf6", "openfabric"):
                    continue
                hops = [h for h in route.get("nexthops") or [] if isinstance(h, dict)]
                via = [h.get("ip", "") + ("%" if h.get("ip") and h.get("interfaceName") else "")
                       + h.get("interfaceName", "") for h in hops]
                attrs = _route_attrs(route, bgp.get(prefix))
                if route.get("installed") and not route.get("failed"):
                    known = slots.get((table, prefix, proto), []) or slots.get((table, prefix, "zebra"), [])
                    # Do not guess between competing kernel routes or reuse a
                    # gateway after a next-hop transition.
                    matched = [r for r in known if not r.get("gateway") or
                               any(h.get("ip") == r["gateway"] and h.get("interfaceName", r["interface"]) == r["interface"]
                                   for h in hops)]
                    if len(matched) == 1 and "contribution" not in matched[0]:
                        row = matched[0]
                        row.update(attrs, **{"belongs-to": proto, "kernel-metric": row["metric"]})
                        if "metric" in route:
                            row["metric"] = route["metric"]
                        if "distance" in route:
                            row["distance"] = route["distance"]
                    continue
                ident = ("rib", vrf, prefix, proto, route.get("instance"), route.get("distance"), route.get("metric"), via)
                first = hops[0] if len(hops) == 1 else {}
                entry = item(ident, {**attrs, "dst-address": prefix, "dst": "default" if prefix == "0.0.0.0/0" else prefix,
                                     "gateway": first.get("ip"), "interface": first.get("interfaceName"),
                                     "nexthops": ",".join(filter(None, via)), "routing-table": table, "afi": "ip",
                                     "belongs-to": proto, "metric": route.get("metric"), "active": False, "dynamic": True,
                                     "managed": False, "status": attrs["contribution"]})
                # Keep protocol-only IDs outside the managed static ID namespace.
                entry[".id"] = "*R" + entry[".id"][1:]
                rows.append(entry)
    return rows


def traffic(process):
    """What the TCP connections of a program carried: {(own address, port, address of the peer, port): (bytes sent, bytes
    received)}. The kernel tells that only to one that holds the connection, so each is borrowed for a moment."""
    found = {}
    if not process or socket.getdefaulttimeout() is not None:
        return found  # Python would change how the connection waits, for its owner too.
    try:
        handle = os.pidfd_open(int(process))
    except OSError:
        return found
    try:
        call = ctypes.CDLL(None, use_errno=True).syscall
        for entry in list(Path(f"/proc/{process}/fd").iterdir()):
            try:
                number = call(PIDFD_GETFD, handle, int(entry.name), 0) if os.readlink(entry).startswith("socket:") else -1
                if number < 0:
                    continue
                with socket.socket(fileno=number) as link:
                    if link.type == socket.SOCK_STREAM and link.family in (socket.AF_INET, socket.AF_INET6):
                        ends = [part for end in (link.getsockname(), link.getpeername()) for part in (_plain(end[0]), end[1])]
                        info = link.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 232)
                        if len(info) >= 216:
                            received, sent, again = (struct.unpack_from("=Q", info, place)[0] for place in (128, 200, 208))
                            found[tuple(ends)] = sent - again, received
            except OSError:
                continue  # one that listens, or that was closed meanwhile
    except OSError:
        pass
    finally:
        os.close(handle)
    return found


def _plain(address):
    """An address without its interface. IPv4 has a form of its own in a program that serves both families."""
    address = ip.ip_address(address.partition("%")[0])
    return str(getattr(address, "ipv4_mapped", None) or address)


def _marks(text):
    """The options of a link state, the lowest bit first."""
    return "|".join(re.sub("[^A-Za-z0-9]", "", word) for word in reversed(str(text or "").split("|")) if re.search("[A-Za-z]", word))


def _dotted(value):
    return str(int(ip.IPv4Address(value))) if re.fullmatch(r"\d+(\.\d+){3}", str(value)) else str(value)


# The kinds of links in a router link state.
_LINKS = {"anotherrouterpointtopoint": "point-to-point", "pointtopoint": "point-to-point", "atransitnetwork": "network",
          "transitnetwork": "network", "stubnetwork": "stub", "avirtuallink": "virtual-link", "virtuallink": "virtual-link"}


def lsa_text(version, kind, body):
    """The contents of an OSPF link state in lines of name=value, as the reference writes them. None for a kind it does not have."""
    def line(depth=0, **values):
        return "    " * depth + " ".join(f"{key.replace('_', '-')}={value}" for key, value in values.items() if value is not None) + "\n"

    def linked(entry):
        return _LINKS.get(re.sub("[^a-z]", "", str(entry.get("linkType", entry.get("type"))).lower()), "unknown")
    alone, v6 = lambda prefix: str(prefix).removesuffix("/128"), version == 3
    options, metric = _marks(body.get("options")), body.get("tos0Metric", body.get("metric"))
    if kind == "router":
        flags = body.get("flags") or 0
        bits = _marks("|".join(str(body.get("bits") or ""))) if v6 else "|".join(
            word for bit, word in ((1, "B"), (2, "E"), (4, "V"), (16, "Nt")) if isinstance(flags, int) and flags & bit)
        text = line(options=options, bits=bits or None)
        if v6:
            for entry in body.get("lsaDescription") or ():
                text += line(1, type=linked(entry), iface_id=_dotted(entry.get("interfaceId")), neighbor_iface_if=_dotted(
                    entry.get("neighborInterfaceId")), neighbor_router_id=entry.get("neighborRouterId"), metric=entry.get("metric"))
            return text
        links = body.get("routerLinks") or {}
        for name in sorted(links, key=lambda name: int(re.sub("[^0-9]", "", name) or 0)):
            entry = links[name]
            text += line(1, type=linked(entry), id=next((entry[key] for key in (
                "designatedRouterAddress", "neighborRouterId", "networkAddress") if key in entry), None),
                data=entry.get("networkMask", entry.get("routerInterfaceAddress")), metric=entry.get("tos0Metric"))
        return text
    mask = str(ip.ip_network(f"0.0.0.0/{body['networkMask']}").netmask) if str(body.get("networkMask", "")).isdecimal() else None
    if kind == "network":
        routers = body.get("attachedRouter") if v6 else body.get("attachedRouters")
        return line(**({"options": options} if v6 else {"netmask": mask})) + "".join(line(1, router_id=router) for router in routers or ())
    if kind == "inter-area-prefix":
        return line(**({"prefix": alone(body.get("prefix"))} if v6 else {"netmask": mask})) + line(metric=metric)
    if kind == "inter-area-router":
        return (line(router_id=body.get("destinationRouterId")) + line(metric=metric) + line(options=options)) if v6 else f"metric={metric}"
    if kind in ("external", "nssa"):
        second = "E" in str(body.get("bits") or "") if v6 else body.get("metricType") == "E2"
        cost = line(metric=f"{metric} type-{2 if second else 1}")
        if v6:
            forward = body.get("forwardingAddress")
            return (line(prefix=alone(body.get("prefix"))) + (line(forwarding_address=forward) if forward not in (None, "::") else "")
                    + cost + line(tag=body.get("externalRouteTag", body.get("tag", 0))))
        return ((line(options=options) if kind == "external" else "") + line(netmask=mask)
                + line(forwarding_address=body.get("forwardAddress", body.get("nssaForwardAddress", "0.0.0.0"))) + cost
                + line(route_tag=body.get("externalRouteTag", 0)))
    if kind == "link" and v6:
        return (line(options=options) + line(address=body.get("linkLocalAddress")) + line(priority=body.get("priority")) + "prefixes=\n"
                + "".join(f"    {alone(entry.get('prefix'))}\n" for entry in body.get("prefix") or ()))
    if kind == "intra-area-prefix":
        return (line(ref_type=str(body.get("reference", "")).lower()) + line(ref_id=body.get("referenceId"))
                + line(ref_router_id=body.get("referenceAdv")) + "".join(
                    line(1, prefix=alone(entry.get("prefix")), options=_marks(entry.get("prefixOption")) or None)
                    for entry in body.get("prefix") or ()))
    return None


def _lsa_properties(entry):
    headers = {"linkStateId", "advertisingRouter", "lsId", "advRouter", "advertisedRouter", "lsSequenceNumber",
               "seqNum", "lsaSeqNumber", "sequenceNumber", "checksum", "age", "lsaAge", "length", "duration",
               "interface", "instanceId", "type", "lsaType", "lsaFlags", "flag", "lock", "reTxCount"}
    body = {k: v for k, v in entry.items() if k not in headers}
    if "attchedRouters" in body:  # FRR 10.6 spelling
        body["attachedRouters"] = body.pop("attchedRouters")
    attrs = {"age": entry.get("lsaAge", entry.get("age")), "length": entry.get("length"),
             "duration": entry.get("duration"), "link-count": entry.get("numOfLinks", entry.get("numOfRouterLinks")),
             "network": entry.get("networkAddress", entry.get("route", entry.get("summaryAddress")))}
    if body:
        attrs["body"] = json.dumps(body, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    for target, names, mask in (("sequence", ("lsaSeqNumber", "lsSequenceNumber", "sequenceNumber", "seqNum"), 0xffffffff),
                                ("checksum", ("checksum",), 0xffff)):
        value = next((entry[k] for k in names if k in entry), None)
        if isinstance(value, str) and re.fullmatch(r"(?i)(?:0x)?[0-9a-f]{1,8}", value):
            value = int(value, 16)
        if type(value) is int:
            attrs[target] = value & mask
    return attrs


def _ospf_buckets(data):
    # Detail nests area lists under types. Summary nests types under areas.
    for kind, bucket in data.items():
        if isinstance(bucket, list):
            yield "", kind, bucket
        elif isinstance(bucket, dict):
            if kind == "areas":
                for area, types in bucket.items():
                    if isinstance(types, dict):
                        for name, entries in types.items():
                            if isinstance(entries, list):
                                yield area, name, entries
            elif isinstance(bucket.get("areas"), dict):
                for area, entries in bucket["areas"].items():
                    if isinstance(entries, list):
                        yield area, kind, entries


def ospf(show, item, instance):
    try:
        data = show("ospfd", "show ip ospf database detail json")
    except ValueError:
        data = show("ospfd", "show ip ospf database json")
    rows = []
    for area, kind, entries in _ospf_buckets(data):
        scope = "link" if kind == "linkLocalOpaqueLsa" else "area" if area else "as"
        for row in entries:
            if not isinstance(row, dict):
                continue
            ident = row.get("linkStateId", row.get("lsId"))
            origin = row.get("advertisingRouter", row.get("advertisedRouter"))
            if ident is None or origin is None:
                continue
            key = (instance, area, kind, ident, origin)
            if scope == "link" and row.get("interface"):
                key += (row["interface"],)
            rows.append(item(key, {"instance": instance, "version": 2, "area": area, "scope": scope, "type": kind,
                              "originator": origin, "id": ident, "link": row.get("interface"), **_lsa_properties(row)}))
    return rows


def ospf6_lsa(show, item, instance):
    data = show("ospf6d", "show ipv6 ospf6 database detail json")
    links = {}
    if data.get("interfaceScopedLinkStateDb"):
        try:
            links = show("ospf6d", "show ipv6 ospf6 interface json")
        except ValueError:
            pass
    result = []
    for field, scope in (("areaScopedLinkStateDb", "area"), ("interfaceScopedLinkStateDb", "link"),
                         ("asScopedLinkStateDb", "as")):
        for block in data.get(field, []):
            if not isinstance(block, dict):
                continue
            area, dev = block.get("areaId"), block.get("interface")
            link = links.get(dev, {}) if dev else {}
            iid = link.get("instanceId") if isinstance(link, dict) and link.get("areaId", area) == area else None
            for entry in block.get("lsa", []):
                if not isinstance(entry, dict):
                    continue
                lsid = entry.get("linkStateId", entry.get("lsId"))
                router = entry.get("advertisingRouter", entry.get("advRouter"))
                if lsid is None or router is None:
                    continue
                kind = entry.get("type")
                result.append(item((3, instance, scope, area, dev, kind, lsid, router),
                                   {"instance": instance, "version": 3, "scope": scope, "area": area,
                                    "link": dev, "link-instance-id": iid, "type": kind,
                                    "originator": router, "id": lsid, **_lsa_properties(entry)}))
    return result


def ospf6_interfaces(show, item):
    data = show("ospf6d", "show ipv6 ospf6 interface json")
    rows = []
    fields = {"instanceId": "instance-id", "areaId": "area", "priority": "priority", "cost": "cost",
              "dr": "dr", "bdr": "bdr", "timerIntervalsConfigHello": "hello-interval",
              "timerIntervalsConfigDead": "dead-interval", "timerIntervalsConfigRetransmit": "retransmit-interval",
              "transmitDelaySec": "transmit-delay", "timerPassiveIface": "passive"}
    for dev, row in data.items():
        if not isinstance(row, dict) or "interfaceId" not in row:
            continue
        addresses = []
        for addr in row.get("internetAddress", []):
            if isinstance(addr, dict) and ":" in str(addr.get("address", "")):
                addresses.append(addr["address"])
        values = {dest: row.get(src) for src, dest in fields.items()}
        rows.append(item((3, dev), {**values, "interface": dev, "version": 3, "address": ",".join(addresses),
                         "state": row.get("ospf6InterfaceState", row.get("status")),
                         "type": row.get("operatingAsType", row.get("type"))}))
    return rows


def ospf6_neighbors(show, item):
    records = show("ospf6d", "show ipv6 ospf6 neighbor json")
    detail = show("ospf6d", "show ipv6 ospf6 neighbor detail json")
    rows = []
    for neighbor in records.get("neighbors", []):
        if not isinstance(neighbor, dict) or not neighbor.get("neighborId") or not neighbor.get("interfaceName"):
            continue
        dev, rid = neighbor["interfaceName"], neighbor["neighborId"]
        info = detail.get(rid + "%" + dev, {})
        rows.append(item((3, rid, dev), {"router-id": rid, "interface": dev, "version": 3,
                         "priority": neighbor.get("priority"), "state": neighbor.get("state"),
                         "dead-time": neighbor.get("deadTime"), "adjacency": neighbor.get("duration"),
                         "area": info.get("area"), "address": info.get("linkLocalAddress"),
                         "dr": info.get("neighborDRouter"), "bdr": info.get("neighborBdRouter"),
                         "ls-requests": info.get("requestListCount"), "ls-retransmits": info.get("reTransListCount"),
                         "db-summaries": info.get("summaryListCount")}))
    return rows


def rip_neighbors(text, item, instance, afi):
    # RIPng prints a separate address line to accommodate full IPv6 literals.
    rows, address = [], None
    for line in text.splitlines():
        fields = line.split()
        if afi == "ipv6" and len(fields) == 1:
            try:
                address = str(ip.IPv6Address(fields[0]))
            except ValueError:
                address = None
            continue
        if len(fields) >= 5:
            try:
                addr = ip.ip_address(fields.pop(0))
                address = str(addr) if afi == "ipv" + str(addr.version) else None
            except ValueError:
                address = None
        if address and len(fields) == 4 and all(s.isdecimal() for s in fields[:3]):
            rows.append(item((instance, afi, address), {"address": address, "instance": instance, "afi": afi,
                             "packets-bad": int(fields[0]), "entries-bad": int(fields[1]),
                             "distance": int(fields[2]), "last-update": fields[3]}))
        address = None
    return rows


def rip(vty, run, item, instance, afi="ipv4"):
    v6 = afi == "ipv6"
    text = vty("ripngd", "show ipv6 ripng status") if v6 else vty("ripd", "show ip rip status")
    if not text:
        return []
    addresses = json.loads(run(["ip", "-6" if v6 else "-4", "-j", "address", "show"]))
    by_dev = {row["ifname"]: row for row in addresses}
    intervals = {}
    for name, pattern in (("update-interval", r"Sending updates every (\d+) seconds"),
                          ("next-update", r"next due in (\d+) seconds"),
                          ("route-timeout", r"Timeout after (\d+) seconds"),
                          ("route-gc-timeout", r"garbage collect after (\d+) seconds")):
        match = re.search(pattern, text)
        if match:
            intervals[name] = int(match[1])
    interfaces, passive = {}, set()
    table = None
    for line in text.splitlines():
        words = line.split()
        if words[:3] == ["Interface", "Send", "Recv"]:
            table = "interfaces"
        elif line.strip() == "Passive Interface(s):":
            table = "passive"
        elif line.strip().endswith(":"):
            table = None
        elif table == "interfaces" and len(words) >= 3:
            interfaces[words[0]] = words[1:]
        elif table == "passive" and len(words) == 1:
            passive.add(words[0])
    rows = []
    for dev, versions in interfaces.items():
        state = by_dev.get(dev)
        if state is None:
            continue  # The interface may have been removed between the two reads.
        chain = versions[2].removeprefix("ORK_") if len(versions) > 2 else ""
        usable = [a for a in state.get("addr_info", []) if a.get("local") and
                  not (a.get("tentative") or a.get("dadfailed") or a.get("valid_life_time") == 0)]
        for address in usable or [{}]:
            local = address.get("local", "")
            rows.append(item((instance, dev, local), {"instance": instance, "interface": dev, "afi": afi,
                        "address": local, "send-version": versions[0], "receive-version": versions[1],
                        "key-chain": chain, "scope": address.get("scope"), "prefix-length": address.get("prefixlen"),
                        "state": state.get("operstate"), "passive": dev in passive if not v6 else None, **intervals}))
    return rows


def _load():
    if not CACHE.exists():
        return {}
    return json.loads(_read(CACHE, 128 * 1024))


def _gateway_link(dev):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}", dev):
        return None
    try:
        return [(Path("/sys/class/net") / dev / field).read_text().strip()
                for field in ("ifindex", "address", "carrier_changes")]
    except OSError:
        return None


def nexthops(item):
    from openros_runtime import _routes
    cache = _load()
    results = {}
    for route in _routes():
        for hop in route.get("nexthops") or [route]:
            gateway = hop.get("gateway")
            if not gateway:
                continue
            address = ip.ip_address(gateway)
            dev = hop.get("dev", "")
            table = route.get("table", "main")
            dst = route.get("dst", "")
            proto = route.get("protocol", "")
            key = (str(address), dev, table, dst, proto)
            row = item(key, {"address": str(address), "gateway": str(address), "interface": dev,
                             "scope": route.get("scope", ""), "protocol": proto, "table": table,
                             "weight": hop.get("weight", 1), "dst-address": dst, "afi": "ipv" + str(address.version),
                             "interface-ok": not ({"linkdown", "dead"} & set(hop.get("flags", [])))})
            last = cache.get(row[".id"])
            if last and last["identity"] == list(key) and last.get("link") and last["link"] == _gateway_link(dev):
                row.update({"check-gateway": "ping", "last-check": last["time"], "status": last["status"]})
                if last["status"] in ("reply", "incomplete"):
                    row["gateway-check-ok"] = last["status"] == "reply"
            results[row[".id"]] = row
    return list(results.values())


def policy_rules(run, details=None):
    """Summarize the actual Linux RPDB in kernel evaluation order."""
    rules = []
    for family in ("4", "6"):
        raw = json.loads(run(["ip", "-j", "-" + family, "rule", "show"]))
        for entry in raw[:64]:
            action = entry.get("table", entry.get("action", entry.get("type", "rule")))
            rules.append(f"ipv{family}/{entry.get('priority', '-')}/{action}")
            if details is not None:
                details.append(f"ipv{family} " + json.dumps(entry, sort_keys=True, separators=(",", ":")))
        if len(raw) > 64:
            rules.append(f"ipv{family}/+{len(raw)-64}")
            if details is not None:
                details.append(f"ipv{family} omitted {len(raw)-64} further rules")
    return ",".join(rules)


def probe(attrs, item, cfg):
    if attrs.keys() != {".id"}:
        raise ValueError("Select a current kernel gateway")
    with Path("/run/openros-diagnostic.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("A diagnostic is already in progress") from None
        row = next((r for r in nexthops(item) if r[".id"] == attrs[".id"]), None)
        if not row:
            raise ValueError("Gateway is no longer installed")
        dev, addr = row["interface"], ip.ip_address(row["gateway"])
        if (not re.fullmatch("[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}", dev) or "%" in str(addr)
                or addr.is_loopback or addr.is_unspecified or addr.is_multicast or int(addr) == 0xffffffff):
            raise ValueError("Select a unicast next hop with an output interface")
        interval, timeout, count = (cfg["check-gateway-ping-" + k] for k in ("interval", "timeout", "count"))
        def seconds(value):
            return int(value[:-2]) / 1000 if str(value).endswith("ms") else int(value)
        interval, timeout = seconds(interval), seconds(timeout)
        # Someone waits for this answer. The check of a route takes its time, this one is over within 12 seconds.
        interval, count = min(interval, 2), min(count, 5)
        deadline = math.ceil(interval * (count - 1) + timeout)
        link = _gateway_link(dev)
        if not link or not row["interface-ok"]:
            raise ValueError("Gateway interface is unavailable")
        try:
            cp = subprocess.run(["ping", "-" + str(addr.version), "-n", "-I", dev,
                                 "-i", str(interval), "-W", str(timeout), "-c", str(count),
                                 "-w", str(deadline), str(addr)], timeout=deadline + 1,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env={"PATH": "/usr/bin:/bin:/usr/sbin", "LC_ALL": "C"})
        except (OSError, subprocess.TimeoutExpired):
            raise ValueError("Gateway probe unavailable or timed out") from None
        if cp.returncode not in (0, 1):
            raise ValueError("Gateway probe failed to run")
        # iputils ping with a deadline and count succeeds only if all replies arrive.
        ok = cp.returncode == 0
        if _gateway_link(dev) != link or not any(r[".id"] == row[".id"] and r["interface-ok"] for r in nexthops(item)):
            raise ValueError("Gateway route or link changed during the check")
        cache = _load()
        now = int(time.time())
        status = "reply" if ok else "incomplete"
        cache[row[".id"]] = {"time": now, "status": status, "link": link, "identity": [
            row["gateway"], dev, row["table"], row["dst-address"], row["protocol"]]}
        cache = dict(sorted(cache.items(), key=lambda p: p[1]["time"])[-256:])
        _write(CACHE, json.dumps(cache).encode())
        return {**row, "check-gateway": "ping", "gateway-check-ok": ok, "status": status, "last-check": now}
