# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Opt-in, explicitly provisioned RSVP-TE adjacencies and IPv4 tunnel policies."""
import ipaddress as ip
import heapq
import json
from pathlib import Path
import re
import socket
import time

import openros_network as net
import openros_provider as provider
from openros_rsvp_wire import address

BASE = "mpls/traffic-eng/"
PORT, PATH, TUNNEL, FLOW = (BASE + key for key in ("interface","tunnel-path","tunnel","flow"))
TOPOLOGY = BASE + "topology"
OSPF = BASE + "ospf"
RUN = Path("/run/openros-rsvp")
STATUS = RUN / "status.json"
WORKER = Path(__file__).with_name("openros_rsvp_engine.py")
SINGLE = set()
# Menus whose numbers and switches can be emptied. cleared() puts the default in their place.
CLEARS = (PORT, PATH, TUNNEL)
SCHEMAS = {
    PORT: (provider.EDIT, "*+interface local-address-ip peer-address *bandwidth refresh-time #te-metric "
           "#resource-class #k-factor #blockade-k-factor hello-interval ?use-udp #udp-port "
           "?preemption ?disabled comment !remaining-bw !reserved-bw "
           "!remaining-bw-prios !lih !state !hello-state !last-hello"),
    PATH: (provider.EDIT, "*+name hops egress-hop ?use-cspf #setup-priority #holding-priority ?record-route "
           "#affinity-include-all #affinity-include-any #affinity-exclude topology-source reoptimize-interval ?disabled comment"),
    OSPF: ("","!local-address !remote-address !local-vertex !remote-vertex !te-metric !resource-class "
              "!bandwidth !remaining-bw-prios"),
    TOPOLOGY: (provider.EDIT, "*+from-address *+to-address *bandwidth #te-metric #resource-class ?disabled comment"),
    TUNNEL: (provider.EDIT + " reoptimize",
             "*+name from-address *to-address #tunnel-id role bandwidth primary-path secondary-paths "
             "incoming-interface #local-label dst-address primary-retry-interval reoptimize-interval "
             "bandwidth-limit auto-bandwidth-range auto-bandwidth-reserve auto-bandwidth-avg-interval "
             "auto-bandwidth-update-interval !measured-bw !offered-bytes !dropped-bytes !peak-bw !target-bw "
             "!active-bw !pending-bw !last-bandwidth-change "
             "egress-hop bypass-tunnel ?local-protection #protection-hop-limit ?secondary-standby "
             "?make-before-break ?shared-explicit #affinity-include-all #affinity-include-any #affinity-exclude "
             "!primary-pending !secondary-pending !pending-lsp-id !pending-hops !last-reoptimization !shared-lsp-id "
             "!protection-state !repair-count !last-repair !?recovery-pending !protected-hops !recorded-labels "
             "#setup-priority #holding-priority ?record-route ?disabled comment "
             "!state !primary !secondary !forwarding-on !out-labels !recorded-route !actual-hops !last-error"),
    FLOW: ("", "!vrf !session !sender !tunnel !lsp-id !label !out-labels !out-nexthop !bw !style "
           "!psb !rsb !resv !blockade !state !expires-after !recorded-route"),
}
HINTS = {
    PORT: "Unicast IPv4 RSVP on trusted adjacent links only. Protocol 46 by default, or explicit symmetric UDP "
            "on port 1698 or 1699. One peer per interface. "
            "Both addresses follow from the interface when its network has room for one neighbor only. "
            "Bandwidth controls admission. Optional hello-interval uses 1s to 60s or disabled. "
            "Enabling preemption can interrupt lower priority sessions.",
    PATH: "Specify strict IPv4 hops ending at egress-hop or to-address, or use-cspf=yes on ingress for a computed route. "
          "Choose manual topology or FRR OSPF TE. Reoptimization uses a timer in seconds, or disabled.",
    OSPF: "Reciprocal numbered links from the local OSPFv2 traffic engineering database. Rates are in bits/s. "
          "The database is polled only for active computed OSPF paths.",
    TOPOLOGY: "Remote directed edges for CSPF. Use the incoming IPv4 address at each hop and its available "
              "downstream bandwidth. First hops are derived from local RSVP links. No automatic IGP updates.",
    TUNNEL: "Configure a matching tunnel ID and endpoints on each participating router. The head end chooses "
            "them itself when they are left out. Ingress uses a path "
            "and optional new destination prefix. Transit requires an incoming interface, local label and path "
            "suffix. Use egress-hop for a numbered final link to a router with a separate to-address. "
            "For local repair choose a dedicated pre-reserved bypass-tunnel to the same egress, enable "
            "secondary-standby here and local-protection at the head end. Use make-before-break at ingress. "
            "For automatic resizing set make-before-break, dst-address and auto-bandwidth-range (e.g. 2M-50M). "
            "Enable shared-explicit along the path. Optional bandwidth-limit is an ingress policer in bit/s, "
            "or in percent of bandwidth.",
    FLOW: "Live path and reservation soft state. Forwarding is reported separately from signaling.",
}
DEFAULTS = {PORT: {"refresh-time":"30s","te-metric":1,"resource-class":0,"disabled":True},
            PATH: {"setup-priority":7,"holding-priority":7,"record-route":False,"disabled":False,"use-cspf":False,
                   "hops":"","affinity-include-all":0,"affinity-include-any":0,"affinity-exclude":0},
            TOPOLOGY: {"te-metric":1,"resource-class":0,"disabled":True},
            TUNNEL: {"role":"ingress","primary-path":"","secondary-paths":"","incoming-interface":"",
                     "dst-address":"","primary-retry-interval":"60s","disabled":True}}


def rate(text):
    match = re.fullmatch(r"(\d{1,13})([kKmMgG]?)(?:bps)?",text)
    if not match:
        raise ValueError("Specify a bandwidth in bit/s, k, M or G")
    value = int(match[1]) * {"":1,"k":1000,"m":10**6,"g":10**9}[match[2].lower()]
    if value > 10**12:
        raise ValueError("Bandwidth exceeds 1 Tbit/s")
    return value


def interval(text, minimum=2, maximum=180):
    match = re.fullmatch(r"(\d{1,5})(s|m|h|d)?", text)
    if not match:
        raise ValueError("Use a duration in seconds, minutes, hours or days")
    return net.number(int(match[1]) * {"s":1,"m":60,"h":3600,"d":86400}[match[2] or "s"],minimum,maximum)


def hops(path):
    return tuple(address(x.strip().removesuffix("/32")) for x in path["hops"].split(","))


def stops(path):
    """The hops that a computed way has to pass, each with the word whether the one before has to be next to it."""
    found = []
    for text in filter(None, (x.strip() for x in path.get("hops", "").split(","))):
        loose = text.endswith("/loose")
        found.append((address(text.removesuffix("/loose").removesuffix("/strict").removesuffix("/32")), not loose))
    return tuple(found)


def paths(row):
    return [x.strip() for x in (row["primary-path"] + "," + row["secondary-paths"]).split(",") if x.strip()]


def timer(value, minimum=5, maximum=86400):
    return 0 if value in ("","disabled","0","0s") else interval(value,minimum,maximum)


def metering(row):
    """Parse optional head-end controls. Keep old databases valid without new defaults."""
    cap = row.get("bandwidth-limit","")
    if re.fullmatch(r"[0-9]{1,4}%",cap):
        limit = rate(row["bandwidth"])*int(cap[:-1])//100
        if int(cap[:-1]) and not limit:
            raise ValueError("Set the bandwidth that the limit is a share of")
    else:
        limit = 0 if cap in ("","0","disabled","no") else rate(cap)
    if limit and not 8000 <= limit <= 32_000_000_000:
        raise ValueError("Set bandwidth-limit between 8k and 32G, or disabled")
    span = row.get("auto-bandwidth-range","")
    automatic = span not in ("","disabled","0","0-0")
    if (automatic or limit) and (row["role"] != "ingress" or not row["dst-address"]):
        raise ValueError("Bandwidth metering requires an ingress destination prefix")
    if (automatic or limit) and row.get("secondary-standby"):
        raise ValueError("Use metering without a local standby bypass")
    headroom = row.get("auto-bandwidth-reserve") or "10%"
    if headroom.endswith("%"):
        if not re.fullmatch(r"(?:[0-9]{1,2}|100)%",headroom):
            raise ValueError("Use 0% through 100% headroom or a fixed bandwidth")
        pct,extra = int(headroom[:-1]),0
    else:
        pct,extra = 0,rate(headroom)
    avg = interval(row.get("auto-bandwidth-avg-interval") or "30s",5,3600)
    update = interval(row.get("auto-bandwidth-update-interval") or "5m",max(avg,15),86400)
    if update % avg:
        raise ValueError("Use a whole number of averaging periods per bandwidth update")
    if not automatic:
        return (limit,None) if limit else None
    pair = span.split("-")
    if len(pair) != 2:
        raise ValueError("Specify auto-bandwidth-range as minimum-maximum, for example 2M-50M")
    low,high = map(rate,pair)
    if not 0 < low <= rate(row["bandwidth"]) <= high or low == high:
        raise ValueError("Use a positive auto-bandwidth range containing the initial bandwidth")
    if not row.get("make-before-break") or row.get("local-protection"):
        raise ValueError("Automatic bandwidth requires make-before-break without local protection")
    return limit,(low,high,pct,extra,avg,update//avg)


def effective(path,row):
    return {**path, **{k:row[k] for k in ("setup-priority","holding-priority","record-route","reoptimize-interval",
                                           "affinity-include-all","affinity-include-any","affinity-exclude")
                       if k in row and row[k] != ""}}


def affinity(path):
    return tuple(path.get(k,0) for k in ("affinity-exclude","affinity-include-any","affinity-include-all"))


def matches(resource, masks):
    exclude,any_of,include = masks
    return not resource & exclude and (resource & include) == include and (not any_of or bool(resource & any_of))


def compute(source, destination, required, constraints, links, topology, ted, ident):
    """Dijkstra on authorized first hops and directed edges from one topology."""
    masks = affinity(constraints)
    graph = {}
    def edge(start, end, data, available):
        mask = data["resource-class"]
        if available < required or not matches(mask,masks):
            return
        graph.setdefault(start,[]).append((end,data["te-metric"]))
    priority = constraints["setup-priority"]
    ospf = constraints.get("topology-source") == "ospf"
    for link in links.values():
        if not link.ready():
            continue
        available = link.available(priority,ident)
        if ospf:
            advertised = ted.edges.get(link.local,{})
            if advertised.get("remote-address") != link.peer:
                continue
            available = min(available,advertised["free"][priority])
        edge(source,link.peer,link.row,available)
    if ospf:
        for start,end,record,available in ted.graph(priority):
            if start != source:
                edge(start,end,record,available)
    else:
        for record in topology:
            if not record["disabled"] and record["from-address"] != source:
                edge(record["from-address"],record["to-address"],record,rate(record["bandwidth"]))
    def places(wanted):
        # An address can be the router ID of a router, reached by any of its links.
        return {wanted} | {edge["local-address"] for edge in ted.edges.values()
                           if ospf and edge["local-vertex"] == int(ip.IPv4Address(wanted))}
    goals = places(destination)
    stages = [(places(hop), strict) for hop, strict in stops(constraints)]
    queue = [(0, (), source, 0)]
    visited = set()
    while queue:
        metric, seq, here, done = heapq.heappop(queue)
        if (here, done) in visited:
            continue
        visited.add((here, done))
        if here in goals and done == len(stages):
            return seq
        if len(seq) < 24:
            for addr,cost in graph.get(here,[]):
                nodes, strict = stages[done] if done < len(stages) else ((), False)
                if addr not in seq and addr != source and (addr in nodes or not strict):
                    heapq.heappush(queue,(metric+cost,(*seq,addr),addr,done + (addr in nodes)))
    raise ValueError("No constrained path to destination")


def _validate(t):
    if len(t[PORT]) > 64 or len(t[PATH]) > 256 or len(t[TUNNEL]) > 128:
        raise ValueError("Limit of 64 RSVP links, 256 paths and 128 sessions")
    if (any(not r.get(k) for r in t[PORT] for k in ("local-address-ip","peer-address"))
            or any(not r.get(k) for r in t[TUNNEL] for k in ("from-address","tunnel-id","bandwidth"))):
        raise ValueError("RSVP links and tunnels need both of their addresses")
    interfaces, peers, routes = {}, {}, {}
    for r in t[PORT]:
        dev, local, peer = net.name(r["interface"]), address(r["local-address-ip"]), address(r["peer-address"])
        if dev in ("lo","all","default") or dev in interfaces or peer in peers or peer == local or not rate(r["bandwidth"]):
            raise ValueError("Use a distinct RSVP device and peer with positive capacity")
        interfaces[dev], peers[peer] = r, r
        interval(r["refresh-time"])
        timer(r.get("hello-interval",""),1,60)
        net.number(r.get("k-factor",3),1,20)
        net.number(r.get("blockade-k-factor",3),1,20)
        if "udp-port" in r:
            net.number(r["udp-port"],1698,1699)
            if not r.get("use-udp"):
                raise ValueError("Select use-udp to set a UDP port")
        net.number(r["te-metric"],1,16777215)
        net.number(r["resource-class"],0,0xffffffff)
    edges = set()
    for edge in t[TOPOLOGY]:
        pair = address(edge["from-address"]),address(edge["to-address"])
        if pair[0] == pair[1] or pair in edges:
            raise ValueError("Use one topology edge per directed pair of distinct hops")
        edges.add(pair)
        rate(edge["bandwidth"])
        net.number(edge["te-metric"],1,16777215)
        net.number(edge["resource-class"],0,0xffffffff)
    for path in t[PATH]:
        if path.get("egress-hop"):
            address(path["egress-hop"])
        if path.get("topology-source","manual") not in ("manual","ospf") or (
                not path["use-cspf"] and path.get("topology-source") == "ospf"):
            raise ValueError("OSPF topology requires a computed path")
        timer(path.get("reoptimize-interval",""))
        for key in ("affinity-include-all","affinity-include-any","affinity-exclude"):
            net.number(path[key],0,0xffffffff)
        if path["use-cspf"]:
            excluded = path["affinity-exclude"]
            any_of = path["affinity-include-any"]
            if path["affinity-include-all"] & excluded or any_of and not any_of & ~excluded:
                raise ValueError("Use compatible affinity masks for CSPF")
            seq = [hop for hop, _ in stops(path)]
            if len(seq) > 24 or len(set(seq)) != len(seq):
                raise ValueError("Use up to 24 distinct IPv4 hops")
        else:
            if any(path[k] for k in ("affinity-include-all","affinity-include-any","affinity-exclude")):
                raise ValueError("Affinity masks require a computed path")
            if "/loose" in path["hops"]:
                raise ValueError("Set use-cspf=yes to have the way to a loose hop computed")
            seq = hops(path)
            if not 1 <= len(seq) <= 24 or len(set(seq)) != len(seq):
                raise ValueError("Use up to 24 distinct strict IPv4 hops")
        for key in ("setup-priority","holding-priority"):
            net.number(path[key],0,7)
        routes[path["name"]] = path
    seen, labels, prefixes = {}, set(), []
    meters = 0
    for r in t[TUNNEL]:
        source, dest, tid = address(r["from-address"]), address(r["to-address"]), net.number(r["tunnel-id"],1,65535)
        role = r["role"]
        final = address(r.get("egress-hop") or dest)
        if final == source:
            raise ValueError("Final hop cannot be the ingress")
        if r.get("local-protection") and role != "ingress":
            raise ValueError("Request local protection at the head end")
        if "protection-hop-limit" in r:
            net.number(r["protection-hop-limit"],0,255)
        if source == dest or role not in ("ingress","transit","egress"):
            raise ValueError("Use unique RSVP endpoints and tunnel ID with ingress, transit or egress role")
        # Separate egress interfaces can accept disjoint old and new LSPs
        # under a common SESSION. Never accept ambiguous inbound policies.
        group = seen.setdefault((source,dest,tid),[])
        for prior in group:
            common = (role=="transit" and len(group)==1 and r.get("shared-explicit") and prior.get("shared-explicit")
                      and prior["primary-path"]==r["primary-path"] and rate(prior["bandwidth"])==rate(r["bandwidth"])
                      and not (prior.get("secondary-standby") or r.get("secondary-standby")))
            if (prior["role"] != role or role!="egress" and not common
                    or prior["incoming-interface"] == r["incoming-interface"]):
                raise ValueError("Duplicate RSVP policy without separate authorized incoming links")
        group.append(r)
        if role != "ingress" and (r.get("make-before-break") or any(affinity(r))):
            raise ValueError("Set path transition and affinity at ingress")
        if r.get("make-before-break") and r.get("secondary-standby"):
            raise ValueError("Use dedicated local repair or make-before-break for this tunnel")
        rate(r["bandwidth"])
        interval(r["primary-retry-interval"],5,86400)
        timer(r.get("reoptimize-interval",""))
        for key in ("setup-priority","holding-priority"):
            if key in r:
                net.number(r[key],0,7)
        if role != "ingress" and (r.get("record-route") or timer(r.get("reoptimize-interval",""))):
            raise ValueError("Only ingress can request a recorded route or periodic reoptimization")
        if r["dst-address"]:
            prefix = ip.IPv4Network(r["dst-address"])
            if (role != "ingress" or str(prefix) != r["dst-address"] or not prefix.prefixlen or
                    prefix.is_multicast or prefix.is_loopback or prefix.is_reserved or
                    any(prefix.overlaps(p) for p in prefixes) or
                    any(ip.IPv4Address(a) in prefix for a in (*peers, source, dest))):
                raise ValueError("Use an independent, canonical IPv4 ingress prefix outside the signaling path")
            prefixes.append(prefix)
        if metering(r) and not r["disabled"]:
            meters += 1
            if meters > 16:
                raise ValueError("Enable at most 16 metered RSVP prefixes")
        inbound = interfaces.get(r["incoming-interface"])
        if role != "ingress":
            if not inbound or not r["disabled"] and inbound["disabled"]:
                raise ValueError("Select an enabled incoming RSVP interface")
            if role == "egress" and inbound["local-address-ip"] != final:
                raise ValueError("Select the egress interface that owns the final hop")
        elif r["incoming-interface"]:
            raise ValueError("Ingress does not use an incoming interface")
        if role == "transit":
            label = net.number(r.get("local-label"),16,1048574)
            if label in labels:
                raise ValueError("Duplicate incoming RSVP label")
            labels.add(label)
        elif "local-label" in r:
            raise ValueError("Only transit policies use a local label")
        names = paths(r)
        if (role == "egress" and names or role != "egress" and not r["primary-path"]
                or role != "ingress" and r["secondary-paths"] or len(names) > 8 or len(set(names)) != len(names)):
            raise ValueError("Choose one primary path for ingress or transit and optional ingress backups")
        for name in names:
            p = routes.get(name)
            if not p:
                raise ValueError("Select an existing tunnel path")
            chosen = effective(p,r)
            excluded,any_of,required = affinity(chosen)
            if excluded & required or (any_of and not any_of & ~excluded):
                raise ValueError("Conflicting tunnel affinity masks")
            end = p.get("egress-hop") or final
            if end == source:
                raise ValueError("Final path hop cannot be the ingress")
            if chosen["setup-priority"] < chosen["holding-priority"]:
                raise ValueError("Setup priority cannot outrank holding priority")
            if p["use-cspf"]:
                if role != "ingress" or (p["disabled"] and not r["disabled"]):
                    raise ValueError("Select an enabled computed path on ingress only")
                continue
            seq = hops(p)
            port = peers.get(seq[0])
            if role=="transit" and r.get("shared-explicit") and len(group)>1 and len(seq)!=1:
                raise ValueError("Distinct inbound paths may share only the final link")
            if seq[-1] != end or source in seq or not port or port == inbound:
                raise ValueError("Path must start at a separate peer and end at the selected egress hop")
            if not matches(port["resource-class"],affinity(chosen)):
                raise ValueError("First hop does not meet the requested resource affinities")
            if not r["disabled"] and (p["disabled"] or port["disabled"]):
                raise ValueError("Activate the path and its first link before enabling a tunnel")
    tunnels = {r["name"]:r for r in t[TUNNEL]}
    claimed = set()
    for row in t[TUNNEL]:
        standby = row.get("bypass-tunnel","")
        if not row.get("secondary-standby"):
            continue
        backup = tunnels.get(standby)
        if (not backup or backup is row or standby in claimed or backup["role"] != "ingress"
                or backup["dst-address"] or backup.get("secondary-standby") or backup.get("local-protection")
                or row["role"] == "egress" or row["secondary-paths"] or backup["secondary-paths"]
                or row["to-address"] != backup["to-address"] or rate(backup["bandwidth"]) < rate(row["bandwidth"])
                or not row["disabled"] and backup["disabled"]):
            raise ValueError("Choose a separate, dedicated signaling-only LSP to the same egress with sufficient bandwidth")
        if row["role"] == "ingress" and not (row.get("local-protection") and row["dst-address"]):
            raise ValueError("Enable local protection and supply a protected ingress prefix")
        primary,alternate = (routes[r["primary-path"]] for r in (row,backup))
        if primary["use-cspf"] or alternate["use-cspf"]:
            raise ValueError("Pre-reserved protection requires two strict paths")
        first,second = hops(primary),hops(alternate)
        if row["role"] == "ingress":
            if len(second)-1 > row.get("protection-hop-limit",255):
                raise ValueError("Bypass exceeds the requested protection hop limit")
            if any(effective(primary,row)[k] != effective(alternate,backup)[k]
                   for k in ("setup-priority","holding-priority")):
                raise ValueError("Use matching setup and holding priorities on protected and standby tunnels")
        if set(first) & set(second) or peers[second[0]]["interface"] == row["incoming-interface"]:
            raise ValueError("Use distinct numbered hops and keep the bypass off the incoming interface")
        if row["from-address"] in second or backup["from-address"] in first:
            raise ValueError("The repair path cannot lead back through an ingress")
        claimed.add(standby)


DB = provider.Database("rsvp", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _live():
    try:
        data = json.loads(STATUS.read_text())
        if 0 <= time.monotonic()-data["seen"] < 6:
            return data
    except (OSError,KeyError,ValueError):
        pass
    return {}


def read(path):
    state = _live()
    if path == FLOW:
        return state.get("flows",[])
    if path == OSPF:
        return state.get("ospf",[])
    rows = DB.read(path)
    if path == PORT:
        for row in rows:
            r = state.get("links",{}).get(row["interface"],{})
            reserved = r.get("reserved",0)
            row.update({"state":"disabled" if row["disabled"] else r.get("state","waiting"),
                        "remaining-bw":rate(row["bandwidth"])-reserved, "reserved-bw":reserved, "lih":r.get("lih",""),
                        "remaining-bw-prios":r.get("remaining-bw-prios",""),
                        "hello-state":r.get("hello-state",""),"last-hello":r.get("last-hello","")})
    if path == TUNNEL:
        for row in rows:
            row["state"] = "disabled" if row["disabled"] else "waiting"
            if not row["disabled"]:
                row.update(state.get("sessions",{}).get(row[".id"],{}))
    return rows


def check_detach(devices):
    if DB.path.exists() and any(p["interface"] in devices for p in DB.load()[PORT]):
        raise ValueError("Remove dependent RSVP interfaces before detaching this link")


def check_route(prefix,table):
    if int(table) == 254 and DB.path.exists() and any(
            not r["disabled"] and r["dst-address"] == prefix for r in DB.load()[TUNNEL]):
        raise ValueError("The prefix is reserved for an RSVP tunnel")


def check_mpls(tables, policies=None):
    """Protect reserved labels and prefixes even while signaling is down.

    Called with the network lock held, before either service applies an edit.
    """
    if policies is None and not DB.path.exists():
        return
    import openros_mpls as mpls
    active = [r for r in (policies if policies is not None else DB.load())[TUNNEL] if not r["disabled"]]
    inputs = mpls.inputs(tables)
    maximum = tables[mpls.SETTINGS][0].get("platform-labels",0)
    static = {r["label"] for r in tables[mpls.LOCAL] if not r["disabled"]}
    import openros_mpls_vpls_bgp as bgp_vpls
    static.update(bgp_vpls.reserved_labels())
    prefixes = {r["dst-address"] for r in tables[mpls.REMOTE] if not r["disabled"] and r["vrf"] == "main"}
    for row in active:
        if row["dst-address"] in prefixes:
            raise ValueError("RSVP and a static MPLS mapping cannot own the same destination")
        if row["role"] == "ingress":
            continue
        if row["incoming-interface"] not in inputs:
            raise ValueError("Enable managed MPLS input before activating a receiving RSVP tunnel")
        if row.get("local-label",0) >= maximum:
            raise ValueError("The MPLS label table must include every enabled RSVP transit label")
        if row.get("local-label") in static:
            raise ValueError("RSVP and a static mapping cannot reserve the same incoming label")


def link_ends(dev, peer=""):
    """The own address and the neighbor of a link. Only a network with room for one neighbor names it."""
    found = json.loads(net.command("ip","-j","-4","address","show","dev",net.name(dev)))
    nets = [ip.IPv4Interface(f"{a['local']}/{a['prefixlen']}") for link in found for a in link.get("addr_info",())]
    if peer:
        own = next((str(n.ip) for n in nets if ip.IPv4Address(address(peer)) in n.network),"")
        if not own:
            raise ValueError("The peer address is not in a network of this interface")
        return own,peer
    pairs = [(str(n.ip),str(other)) for n in nets if n.network.prefixlen >= 30 for other in n.network.hosts() if other != n.ip]
    if len(pairs) != 1:
        raise ValueError("The network of this interface has room for more than one neighbor, or for none. "
                         "Set peer-address in the console menu " + PORT)
    return pairs[0]


def complete(path, attrs, tables):
    """Fill in what the head end of a tunnel, or the interface of a link, already says."""
    if path == PORT and not (attrs.get("local-address-ip") and attrs.get("peer-address")) and attrs.get("interface"):
        own,peer = link_ends(attrs["interface"],attrs.get("peer-address",""))
        attrs["local-address-ip"] = attrs.get("local-address-ip") or own
        attrs["peer-address"] = peer
    if path != TUNNEL:
        return
    attrs["bandwidth"] = attrs.get("bandwidth") or "0"
    if attrs.get("role","ingress") != "ingress":
        if not attrs.get("from-address") or not attrs.get("tunnel-id"):
            raise ValueError("Set the same from-address and tunnel-id as on the head end")
        return
    if not attrs.get("from-address") and attrs.get("to-address"):
        found = json.loads(net.command("ip","-j","-4","route","get",address(attrs["to-address"])))
        attrs["from-address"] = found[0].get("prefsrc","") if found else ""
    if not attrs.get("tunnel-id"):
        used = {r["tunnel-id"] for r in tables[TUNNEL]}
        attrs["tunnel-id"] = next(n for n in range(1,65536) if n not in used)


def cleared(tables, previous, row):
    """An emptied value goes back to its default."""
    for path,rows in tables.items():
        if any(r is row for r in rows):
            for key in [k for k,v in row.items() if v == ""]:
                if key in DEFAULTS[path]:
                    row[key] = DEFAULTS[path][key]
                else:
                    del row[key]


def _start(tables, previous=None):
    if any(not r["disabled"] for r in tables[PORT]) or previous and any(not r["disabled"] for r in previous[PORT]):
        RUN.mkdir(mode=0o700,parents=True,exist_ok=True)
        provider.worker(WORKER,"rsvp")


def change(path,verb,attrs):
    with provider.locked("network"):
        if verb == "reoptimize":
            with provider.locked("rsvp"):
                tables = DB.load()
                row = next((r for r in tables[TUNNEL] if r[".id"] == attrs.get(".id")),None)
                if set(attrs) - {".id","primary-path"} or not row or row["role"] != "ingress" or row["disabled"]:
                    raise ValueError("Select one enabled ingress tunnel")
                target = attrs.get("primary-path",row["primary-path"])
                if target not in paths(row) or (target != row["primary-path"] and not row.get("make-before-break")):
                    raise ValueError("Choose the primary or a configured make-before-break alternative")
                _start(tables)
                net.atomic(RUN / ("restart-" + row[".id"][1:]), target)
                return {".id":row[".id"],"requested":True}
        def apply(tables, previous):
            if path == TUNNEL and verb in ("set","enable","add") and any(
                    not r["disabled"] and r not in previous[TUNNEL] for r in tables[TUNNEL]):
                import openros_mpls as mpls
                check_mpls(mpls.DB.load(),tables)
            for p in tables[PORT]:
                if not p["disabled"] and p not in previous[PORT]:
                    socket.if_nametoindex(p["interface"])
            _start(tables, previous)
        if verb == "add":
            attrs = dict(attrs)
            complete(path,attrs,DB.load())
        return DB.change(path,verb,attrs,apply=apply,linked=cleared)


def boot():
    if DB.path.exists():
        _start(DB.load())
