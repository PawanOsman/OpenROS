# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Aggregate independent BGP VPLS paths using end-to-end LACP.

The access PEs each carry exactly one transparent link. The far-end PE runs
one 802.3ad aggregator on the PW veths. It admits just that aggregate
to the service bridge. There is no bridge replication across the members.

https://docs.kernel.org/networking/bonding.html
https://github.com/torvalds/linux/blob/v6.1/net/bridge/br_sysfs_if.c
https://github.com/torvalds/linux/blob/v6.1/net/bridge/br_input.c
"""
from pathlib import Path
import json
import re
import subprocess

import openros_mpls_pw as pw
import openros_mpls_vpls_lag as lag
import openros_mpls_vpls_wire as wire
import openros_network as net
import openros_storage as storage

FIELDS = ("bundle-mode bundle-peers bundle-sites bundle-rds bundle-system-id bundle-partner-id "
          "#bundle-min-links attachment-mac !bundle-interface !bundle-state !bundle-forwarding !bundle-members "
          "!bundle-target !bundle-missing !?bundle-degraded")
BOND = "aggregator"
EDGE = "access"
ERRORS = (OSError, ValueError, subprocess.SubprocessError)
MASK = 1 << 2  # 01:80:c2:00:00:02 slow protocols only


def _config(s):
    names, sites, rds = (s.get("bundle-"+key,"").split(",") for key in ("peers","sites","rds"))
    count = len(names) if s["bundle-mode"]==BOND else 1
    if s["bundle-mode"] == BOND and not 2 <= count <= 8:
        raise ValueError("A distributed aggregate requires two to eight access PEs")
    if any(len(items)!=count or len(set(items))!=count or "" in items for items in (names,sites,rds)):
        raise ValueError("Supply matching distinct bundle peers, sites and RDs in the same order")
    result = {}
    for name,site,rd in zip(names,sites,rds):
        if not re.fullmatch("[1-9][0-9]{0,4}",site):
            raise ValueError("Use canonical positive site IDs")
        site = net.number(site,1,65535)
        if (site==s["site-id"] or wire.target(rd)==wire.target(s["route-distinguisher"])
                or not 0<=site-s["block-offset"]<s["block-size"]):
            raise ValueError("Select remote site IDs inside the local label block and distinct remote RDs")
        result[name] = (site,rd)
    return result


def validate(services,peers):
    actors = set()
    for s in services:
        mode = s.get("bundle-mode","")
        if not mode:
            if s.get("attachment-mac") or any(k.startswith("bundle-") and v!="" for k,v in s.items()):
                raise ValueError("Select bundle-mode before setting a distributed attachment")
            continue
        if (mode not in (EDGE,BOND) or s.get("lacp-all-active") or s.get("multihoming-peer")
                or s.get("allow-isolated-df") or "df-hold-time" in s or "ce-id" in s or s["bridge-pvid"]
                or s["import-route-targets"] != s["export-route-targets"]
                or len(wire.targets(s["import-route-targets"])) != 1):
            raise ValueError("Choose access or aggregator on a dedicated unfiltered bridge with one symmetric RT")
        choices = _config(s)
        if mode == EDGE:
            dev = net.name(s.get("attachment"))
            if (dev in ("all","default","lo",s["bridge"]) or dev.startswith(("orbv","orbp","orba"))
                    or any(p["interface"]==dev for p in peers) or s.get("bundle-system-id")
                    or s.get("bundle-partner-id") or "bundle-min-links" in s):
                raise ValueError("Use a dedicated attachment and MAC on each access PE")
            pw._mac(s.get("attachment-mac"))
        else:
            actor = pw._mac(s.get("bundle-system-id"))
            partner = pw._mac(s.get("bundle-partner-id"))
            if actor==partner or not int(actor[:2],16)&2 or s.get("attachment") or s.get("attachment-mac"):
                raise ValueError("Use a locally administered aggregator MAC, a separate CE MAC and no attachment")
            net.number(s.get("bundle-min-links",1),1,len(choices))
            if not s["disabled"]:
                if actor in actors:
                    raise ValueError("Each aggregator needs a distinct system MAC")
                actors.add(actor)
        if s["disabled"]:
            continue
        if any(other is not s and not other["disabled"] and (other["bridge"]==s["bridge"] or
               mode==EDGE and other.get("attachment")==s["attachment"]) for other in services):
            raise ValueError("A distributed attachment requires a dedicated bridge")
        candidates = [p for p in peers if not p["disabled"] and wire.permitted(p,s)]
        if (set(choices)!={p["name"] for p in candidates} or len({p["interface"] for p in candidates})!=len(choices)
                or any(wire.external(p) or p.get("next-hop-prefix") or not p.get("peer-mac")
                       or not p.get("services") for p in candidates)):
            raise ValueError("Enable exactly the named direct iBGP peers on separate transports with services and peer-mac")


def permitted(s,peer,item,info,status):
    """Prevent an extra site, route reflector or changed RD from joining a bond."""
    return (_config(s).get(peer["name"])==(item["site-id"],item["route-distinguisher"])
            and item["route-type"]=="ve" and item["next-hop"]==peer["remote-address"]
            and item["pe-id"]==status.get("remote-id") and not info["originator"]
            and info["targets"]==set(wire.targets(s["import-route-targets"])))


def name(s):
    return "orba"+s[".id"][1:].lower()


def _mask(dev):
    return int(pw._text(dev,"brport/group_fwd_mask"),0)


def _set_mask(dev,value):
    (pw.SYS/dev/"brport/group_fwd_mask").write_text(str(value)+"\n")
    if _mask(dev)!=value:
        raise ValueError("Bridge did not accept slow protocol forwarding")


def _unaddressed(dev):
    rows = json.loads(net.command("ip","-j","address","show","dev",dev))
    if len(rows)!=1 or any(a.get("scope")!="link" or a.get("family")!="inet6"
                             for a in rows[0].get("addr_info",[])):
        raise ValueError("Use a dedicated unnumbered attachment and bridge")


def _edge_identity(dev,mac,bridge):
    return (lag._master(dev)==bridge and pw._text(dev,"address").lower()==mac
            and pw._text(dev,"brport/hairpin_mode")=="0" and pw._text(dev,"brport/isolated")=="0"
            and pw._text(dev,"brport/multicast_flood")!="0" and pw._text(dev,"brport/unicast_flood")!="0")


def access_ready(s,ports,reason):
    if reason:
        return reason
    dev,b = s["attachment"],s["bridge"]
    try:
        own = [p for p in ports.values() if p["_service"]==s[".id"]]
        if len(own)>1 or (own and not own[0].get("_access")):
            return "Unexpected access pseudowire"
        if not _edge_identity(dev,pw._mac(s["attachment-mac"]),b):
            return "Access port identity or policy changed"
        if _mask(dev)!=(MASK if own else 0) or int(pw._text(b,"bridge/group_fwd_mask"),0)!=0:
            return "Unexpected reserved multicast policy"
        if pw._text(b,"bridge/stp_state")!="0" or int(pw._text(dev,"mtu"))<s["pw-l2mtu"]:
            return "Use an appropriately sized two-port bridge with STP off"
        for link in (dev,b):
            _unaddressed(link)
    except ERRORS:
        return "Access bridge or member unavailable"
    return ""


def bind(row,s):
    if s.get("bundle-mode")==EDGE:
        dev = s["attachment"]
        row.update(_access=dev,_access_index=pw._text(dev,"ifindex"),_access_mac=pw._mac(s["attachment-mac"]))
    elif s.get("bundle-mode")==BOND:
        row.update(_bond=name(s),_actor=pw._mac(s["bundle-system-id"]),
                   _partner=pw._mac(s["bundle-partner-id"]),_minimum=s.get("bundle-min-links",1))


def _path(bond):
    if not re.fullmatch("orba[0-9a-f]{1,8}",bond):
        raise ValueError("Bad aggregate identifier")
    return Path("/run")/("openros-vpls-aggregate-"+bond+".json")


def _record(row):
    bond = row["_bond"]
    path = _path(bond)
    if path.is_symlink() or path.stat().st_uid!=0:
        raise ValueError("Invalid aggregate journal")
    data = json.loads(storage._read(path,2048))
    if (data["bond"]!=bond or data["bridge"]!=row["bridge"] or data["index"]!=pw._text(bond,"ifindex")
            or data["alias"]!=pw._text(bond,"ifalias") or data["actor"]!=row["_actor"]
            or data["actor"]!=pw._text(bond,"address").lower() or data["owner"]!=row["_controller"]
            or data["bridge-index"]!=pw._text(row["bridge"],"ifindex")
            or lag._master(bond) not in ("",row["bridge"])):
        raise ValueError("VPLS aggregator ownership changed")
    return data


def _new(row):
    bond = row["_bond"]
    actor = row["_actor"]
    alias = "OpenROS-VPLS-"+row["_controller"]+"-"+bond
    if (bond in net.load()["links"] or any(pw._text(p.name,"address").lower()==actor for p in pw.SYS.iterdir())):
        raise ValueError("Aggregate name or system ID is in use")
    net.command("ip","link","add","name",bond,"address",actor,"mtu",row["mtu"],"type","bond",
                "mode","802.3ad","miimon","100","lacp_rate","fast","xmit_hash_policy","layer2+3",
                "min_links",row["_minimum"],"ad_actor_system",actor)
    try:
        net.command("ip","link","set","dev",bond,"alias",alias)
        ipv6 = Path("/proc/sys/net/ipv6/conf")/bond/"disable_ipv6"
        if ipv6.exists():
            ipv6.write_text("1\n")
        net.command("ip","link","set","dev",bond,"up")
        storage._write(_path(bond),json.dumps({"bond":bond,"alias":alias,"index":pw._text(bond,"ifindex"),
            "owner":row["_controller"],"bridge":row["bridge"],"bridge-index":pw._text(row["bridge"],"ifindex"),
            "actor":actor}).encode())
    except Exception:
        net.command("ip","link","del","dev",bond,"type","bond")
        raise


def _bond_policy(row):
    dev = row["_bond"]
    _record(row)
    cfg = {"attachment":dev,"min-links":row["_minimum"]}
    return (lag._profile(cfg) and lag._read_options(cfg)==lag._options(cfg)
            and pw._text(dev,"mtu")==str(row["mtu"])
            and pw._text(dev,"bonding/ad_actor_system").lower()==row["_actor"])


def admit(row):
    if row.get("_bond"):
        bond = row["_bond"]
        if not (pw.SYS/bond).exists():
            _new(row)
        if not _bond_policy(row):
            raise ValueError("Unexpected LACP actor or bond settings")
        net.command("ip","link","set","dev",row["name"],"master",bond)
        return
    pw._admit(row)
    if row.get("_access"):
        dev = row["_access"]
        if (not _edge_identity(dev,row["_access_mac"],row["bridge"])
                or pw._text(dev,"ifindex")!=row["_access_index"] or _mask(dev)!=0 or _mask(row["name"])!=0):
            raise ValueError("Access reserved multicast policy changed")
        _set_mask(row["name"],MASK)
        try:
            _set_mask(dev,MASK)
        except Exception:
            release_access(row)
            raise


def valid(row):
    if row.get("_bond"):
        return _bond_policy(row) and lag._master(row["name"])==row["_bond"]
    if row.get("_access"):
        if _mask(row["name"])!=MASK or _mask(row["_access"])!=MASK:
            return False
    return pw._admitted(row,pw._port_state(row))


def release_access(row):
    dev = row.get("_access")
    if (dev and pw._text(dev,"ifindex")==row["_access_index"] and lag._master(dev)==row["bridge"]
            and pw._text(dev,"address").lower()==row["_access_mac"] and _mask(dev)==MASK):
        _set_mask(dev,0)


def cleanup(owner=None):
    """After withdrawal, drop empty aggregates only with original identity."""
    for path in Path("/run").glob("openros-vpls-aggregate-orba*.json"):
        if path.is_symlink() or path.stat().st_uid!=0:
            continue
        data = json.loads(storage._read(path,2048))
        if owner and data["owner"]!=owner:
            continue
        bond = data["bond"]
        if _path(bond)!=path:
            continue
        if (pw.SYS/bond).exists():
            if pw._text(bond,"bonding/slaves"):
                continue
            _record({"_bond":bond,"_actor":data["actor"],"bridge":data["bridge"],"_controller":data["owner"]})
            net.command("ip","link","del","dev",bond,"type","bond")
        path.unlink(missing_ok=True)

def _aggregate(service,bindings):
    bond = name(service)
    view = {"bundle-interface":bond,"bundle-forwarding":False,"bundle-state":"Awaiting pseudowires",
            "active-links":0,"distributing":"","bundle-members":len(bindings)}
    if not bindings:
        # No authorized PW remains. An externally attached slave must
        # never keep an otherwise empty managed aggregate on the bridge.
        if _path(bond).exists() and (pw.SYS/bond).exists() and lag._master(bond):
            saved = json.loads(storage._read(_path(bond),2048))
            _record({"_bond":bond,"_actor":pw._mac(service["bundle-system-id"]),
                     "bridge":service["bridge"],"_controller":saved["owner"]})
            net.command("ip","link","set","dev",bond,"nomaster")
        return view, []
    row = bindings[0]
    _record(row)
    authorized = {b["name"] for b in bindings}
    reported = set(pw._text(bond,"bonding/slaves").split())
    master = lag._master(bond)
    port = {"name":bond,"bridge":row["bridge"],"mac-address":row["_actor"],"bridge-horizon":1}
    if "bridge-cost" in service:
        port["bridge-cost"] = service["bridge-cost"]
    group = lag._number(bond,"bonding/ad_aggregator")
    partner = pw._text(bond,"bonding/ad_partner_mac").lower()
    partner_key = lag._number(bond,"bonding/ad_partner_key")
    observed = lag.negotiated_members({"name":service["name"],"attachment":bond},
                                      sorted(authorized & reported),group,partner,partner_key)
    ready = [m for m in observed if m["selected"]]
    view.update({"partner-system":partner,"partner-key":partner_key,
                 "aggregator":group,"distributing":",".join(m["interface"] for m in ready),
                 "active-links":len(ready),"active-capacity-mbps":sum(m["speed"] for m in ready),
                 "transmit-hash-policy":"layer2+3"})
    reason = ""
    if reported!=authorized or not _bond_policy(row):
        reason = "Unexpected members or bond policy"
    elif partner!=row["_partner"]:
        reason = "Waiting for the authorized CE system ID"
    elif any(m.get("identity-confirmed") is False for m in observed):
        reason = "Unconfirmed or duplicate LACP port identity"
    elif (not group or len(ready)<row["_minimum"] or pw._text(bond,"carrier")!="1"
            or len({m["speed"] for m in ready}) != 1
            or any(m["distributing"] and not m["selected"] for m in observed)):
        reason = "Waiting for synchronized LACP members"
    elif master and (not pw._admitted(port,pw._port_state(port)) or pw._text(bond,"brport/hairpin_mode")!="0"):
        reason = "Bridge membership settings changed"
    if reason:
        if master:
            net.command("ip","link","set","dev",bond,"nomaster")
        view["bundle-state"] = reason
        return view,observed
    if not master:
        try:
            pw._admit(port)
        except Exception:
            if lag._master(bond)==row["bridge"]:
                net.command("ip","link","set","dev",bond,"nomaster")
            raise
    forwarding = pw._text(bond,"brport/state")=="3"
    view.update({"bundle-forwarding":forwarding,"bundle-state":"Bridge not forwarding" if not forwarding else
                 f"{len(ready)} of {len(_config(service))} paths distributing"})
    return view,observed


def reconcile(services,ports,routes,roles):
    """Never count a present but unselected member as forwarding."""
    rows = []
    by_name = {item["name"]:item for item in routes if item.get("running") and "name" in item}
    for s in services:
        mode = s.get("bundle-mode")
        if not mode:
            continue
        members = [p for p in ports.values() if p["_service"]==s[".id"]]
        status = roles.setdefault(s[".id"],{})
        if mode==EDGE:
            if members:
                p = members[0]
                up = (len(members)==1 and valid(p) and pw._text(p["name"],"brport/state")=="3")
                status.update({"bundle-state":"Relaying LACP and frames" if up else "Waiting for bridge",
                               "bundle-forwarding":up,"bundle-members":len(members)})
                if not up and p["name"] in by_name:
                    by_name[p["name"]].update(state="Waiting for bridge",running=False)
            continue
        view, live = _aggregate(s,members)
        status.update(view)
        expected = set(_config(s))
        distributing = set()
        for binding in members:
            route = by_name.get(binding["name"])
            if route:
                route.update(running=False,state=view["bundle-state"])
        for m in live:
            route = by_name.get(m["interface"])
            if not route:
                continue
            m[".id"] = "*L"+route[".id"][2:]
            m.update(peer=route["peer"], **{"remote-site":route["site-id"]})
            active = bool(view["bundle-forwarding"] and m["selected"])
            if active:
                distributing.add(route["peer"])
            route.update(running=active,state="LACP distributing" if active else
                         "Member not selected" if view["bundle-forwarding"] else view["bundle-state"])
            rows.append(m)
        status.update({"bundle-target":len(expected),"bundle-missing":",".join(sorted(expected-distributing)),
                       "bundle-degraded":distributing != expected})
    cleanup()
    return rows
