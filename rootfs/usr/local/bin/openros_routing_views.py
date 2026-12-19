# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Read FRR operational views and probe one explicit kernel next hop."""
import fcntl
import ipaddress as ip
import json
import math
from pathlib import Path
import re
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
