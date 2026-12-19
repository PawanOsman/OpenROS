# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Read the local FRR OSPFv2 TE database. Never configure a daemon here.

The graph is keyed by ingress addresses, not the router ID: a router
entered via any advertised numbered interface can choose one of its other
outgoing edges. Only a reciprocal adjacency can be used as a strict hop.
https://docs.frrouting.org/en/stable-8.4/ospfd.html#traffic-engineering
https://github.com/FRRouting/frr/blob/stable/8.4/lib/link_state.c
"""
import hashlib
import json
import math

from openros_rsvp_wire import address


def _uint(value):
    if type(value) is not int or not 0 <= value <= 0xffffffff:
        raise ValueError("Invalid TE integer")
    return value


def _bits(value):
    if type(value) not in (int,float) or not 0 <= value <= 1250000100000 or not math.isfinite(value):
        raise ValueError("Invalid TE bandwidth")
    return int(value * 8)


def _vertex(value):
    # FRR versions using json_object_int_add can expose signed 32-bit IDs.
    if type(value) is int and -(1<<31) <= value < 0:
        return value & 0xffffffff
    return _uint(value)


def _edge(raw):
    data = raw["edge-attributes"]
    if str(raw.get("status","")).lower() in ("delete","deleted","orphan","orphaned","down"):
        raise ValueError("Inactive edge")
    local, remote = address(data["local-address"]),address(data["remote-address"])
    here, there = _vertex(raw["local-vertex-id"]),_vertex(raw["remote-vertex-id"])
    if local == remote or here == there:
        raise ValueError("Self reference")
    maximum = _bits(data["max-resv-link-bandwidth"])
    if "max-link-bandwidth" in data:
        maximum = min(maximum,_bits(data["max-link-bandwidth"]))
    levels = data.get("unreserved-bandwidth")
    if not isinstance(levels,list) or len(levels) != 8:
        raise ValueError("Missing TE priority budgets")
    free = tuple(min(maximum, _bits(levels[i][f"class-type-{i}"])) for i in range(8))
    group = data.get("admin-group",0)
    if type(group) is int and -(1<<31) <= group < 0:
        group &= 0xffffffff
    metric = _uint(data.get("te-metric") or raw.get("metric"))
    if not metric:
        raise ValueError("Missing TE metric")
    return {"local-address":local,"remote-address":remote,"local-vertex":here,"remote-vertex":there,
            "te-metric":metric,"resource-class":_uint(group),"bandwidth":maximum,"free":free}


class Database:
    def __init__(self):
        self.edges = {}
        self.next_poll = 0
        self.status = "disabled"
        self.generation = 0

    def refresh(self, enabled, now):
        if not enabled:
            self.status = "disabled"
            self.next_poll = 0
            self.edges.clear()
            return
        if now < self.next_poll:
            return
        self.next_poll = now + 10
        from openros_routing import _run, _running
        edges = {}
        try:
            if not _running("ospfd"):
                raise ValueError("OSPF daemon is inactive")
            text = _run(["/usr/bin/vtysh","-d","ospfd","-c","show ip ospf mpls-te database edge json"],timeout=2)
            if len(text)>4*1024*1024:
                raise ValueError("Excessive TED size")
            raw = json.loads(text)
            if not isinstance(raw,dict):
                raise ValueError("Invalid TED")
            rows = raw.get("edges")
            if not isinstance(rows,list) or len(rows)>4096:
                raise ValueError("OSPF TE database unavailable")
            duplicate = set()
            for item in rows:
                if not isinstance(item,dict) or not isinstance(item.get("edge-attributes"),dict):
                    continue
                try:
                    edge = _edge(item)
                except (ValueError,KeyError,TypeError,OverflowError):
                    continue
                key = edge["local-address"]
                if key in edges:
                    duplicate.add(key)
                edges[key] = edge
            for addr in duplicate:
                edges.pop(addr,None)
            self.status = "available" if edges else "no numbered TE links"
        except (ValueError,OSError,RecursionError):
            self.status = "OSPF TE database unavailable"
            edges = {}
        # Discard unilateral links and inconsistent endpoint information.
        valid = {}
        for addr,edge in edges.items():
            other = edges.get(edge["remote-address"])
            if (other and other["remote-address"] == addr and
                    other["local-vertex"] == edge["remote-vertex"] and
                    other["remote-vertex"] == edge["local-vertex"]):
                valid[addr] = edge
        if edges and not valid:
            self.status = "no reciprocal numbered TE links"
        if self.edges != valid:
            self.generation += 1
            self.edges = valid

    def graph(self, priority):
        if not self.edges:
            raise ValueError(self.status)
        grouped = {}
        for edge in self.edges.values():
            grouped.setdefault(edge["local-vertex"],[]).append(edge)
        pairs = 0
        for entries in grouped.values():
            pairs += len(entries) * (len(entries)-1)
            if pairs > 32768:
                raise ValueError("Excessive OSPF adjacency count")
            for inbound in entries:
                for outbound in entries:
                    if inbound is outbound:
                        continue
                    yield inbound["local-address"],outbound["remote-address"],outbound,outbound["free"][priority]

    def rows(self):
        for key,edge in sorted(self.edges.items()):
            item = dict(edge)
            item[".id"] = "*" + hashlib.sha256(key.encode()).hexdigest()[:12].upper()
            item["remaining-bw-prios"] = ",".join(map(str,item.pop("free")))
            yield item
