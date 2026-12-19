# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Inventory and bounded diagnostics restricted to locally managed devices."""
import ipaddress
import json
from pathlib import Path
import re
import time

import openros_board_peer as board
import openros_discovery as discovery
import openros_files as files
import openros_network as net
import openros_provider as provider
import openros_routeros_rest as ros
import openros_storage as storage

SCAN = "tool/ip-scan"
ECHO = "tool/flood-ping"
DISCOVER = "tool/romon/discovery"
PING = "tool/romon/ping"
SINGLE = {ECHO,PING}
SCHEMAS = {
    SCAN: ("refresh", "!address !mac-address !time !dns !interface !state !source !identity !conflict"),
    DISCOVER: ("refresh", "!address !identity !version !board !uptime !source !last-refresh !status !serial-number"),
    PING: ("set", "*board *target #count !seq !host !time !reply-size !status !packets-sent !packets-received !~output"),
    ECHO: ("set", "*address #count !packets-sent !packets-received !minimum-rtt !average-rtt !maximum-rtt !status"),
}
HINTS = {
    SCAN: "Current ARP, NDP and enrolled discovery observations. Time is age in seconds. No active address probes.",
    ECHO: "Rate-limited ICMP timing for loopback or a configured private management peer. One to five ordinary pings. No flood mode.",
    DISCOVER: "Read RoMON IDs, software and uptime from enrolled, certificate-pinned boards. Refresh visits the least recently queried profiles first. No broadcast search.",
    PING: "Select two enabled and recently refreshed boards with distinct active RoMON IDs. Origin runs one to three RoMON pings.",
}
RUN = Path("/run/openros-instruments")
ID = re.compile(r"(?:[A-F0-9]{2}:){5}[A-F0-9]{2}")


def _neighbors():
    known = {}
    for name,r in net.load().get("dns-static",{}).items():
        if isinstance(r,dict) and r.get("address") and not r.get("disabled"):
            known.setdefault(r["address"], r.get("name",name))
    rows, macs = [], {}
    for n in discovery.neighbors(independent=True)[:2048]:
        addr,dev,mac,source = n["address"],n["interface"],n["mac-address"],n.get("discovered-by","mndp")
        pair = (dev,addr)
        macs.setdefault(pair,set()).add(mac)
        r = {".id":files._id(SCAN,"/".join((dev,addr,mac,source))),"address":addr,"interface":dev,
             "mac-address":mac,"source":source,"identity":n.get("identity",""),"state":n.get("state",""),
             "dns":known.get(addr,"")}
        if "age" in n:
            r["time"] = n["age"]
        rows.append(r)
    for row in rows:
        row["conflict"] = len(macs[row["interface"],row["address"]])>1
    return rows


def _boards():
    for row in board.DB.load()[board.BASE]:
        if row["disabled"] or not row.get("include-network-controls"):
            continue
        snap = board._snapshot(row)
        entries = snap.get(board.ROMON,[])
        if len(entries)!=1 or not snap.get("_leaf"):
            continue
        entry = entries[0]
        key = str(entry.get("current-id") or entry.get("id","")).upper()
        if not ID.fullmatch(key) or key=="00:00:00:00:00:00" or int(key[:2],16)&1:
            continue
        enabled = entry.get("enabled") is True
        status = "stale" if not board._fresh(snap,board.ROMON) else "enabled" if enabled else "disabled"
        yield row,snap,{".id":row[".id"],"address":key,"board":snap["info"].get("model",""),**snap.get("_romon_resource",{}),
                        "identity":row["name"],"serial-number":row["serial-number"],"source":"profile",
                        "status":status,"last-refresh":board._clock(snap,board.ROMON)["stamp"]}


def _peer(row,snapshot):
    return ros.Client({**row,"certificate-fingerprint":snapshot["_leaf"]}, bind_leaf=True)


def _refresh_discovery():
    with provider.locked(board.DB.name,wait=False):
        eligible = []
        for row in board.DB.load()[board.BASE]:
            if row["disabled"] or not row.get("include-network-controls"):
                continue
            snap = board._snapshot(row)
            if snap.get("_leaf"):
                eligible.append((row,snap))
        if not eligible:
            raise ValueError("Refresh an enabled board with network controls first")
        RUN.mkdir(mode=0o700,exist_ok=True)
        progress = RUN/"queried"
        try:
            seen = json.loads(storage._read(progress,65536))
        except FileNotFoundError:
            seen = {}
        if time.monotonic()-max(seen.values(),default=-10)<5:
            raise ValueError("Allow five seconds between board refreshes")
        seen = {r[".id"]:seen.get(r[".id"],0) for r,_ in eligible}
        eligible.sort(key=lambda pair:seen[pair[0][".id"]])
        failed = []
        for row,snap in eligible[:4]:
            seen[row[".id"]] = time.monotonic()
            try:
                with _peer(row,snap) as client:
                    board._identity(client,row)
                    table = board._collect(client,row,board.ROMON)
                    resource = client.print("system/resource","version,uptime")
                    if len(resource)!=1:
                        raise ValueError("Unexpected resource table")
                    snap["_romon_resource"] = {k:board._scalar(resource[0][k]) for k in ("version","uptime")
                                               if resource[0].get(k)}
                    board._publish_table(row,snap,board.ROMON,table)
            except (ValueError,OSError,RuntimeError):
                failed.append(row["name"])
                snap.pop("_romon_resource",None)
                snap.setdefault("_clocks",{})[board.ROMON] = {"time":-1000, "stamp":0, "changes":{}}
                board.atomic(board._file(row),json.dumps(snap))
        storage._write(progress,json.dumps(seen).encode())
        if failed:
            raise ValueError("RoMON refresh failed for "+", ".join(failed))
        return [v for _,_,v in _boards()]


def _confirm(client, row, observed):
    board._identity(client,row)
    fresh = board._collect(client,row,board.ROMON)
    if len(fresh)!=1 or not fresh[0].get("enabled") or str(
            fresh[0].get("current-id") or fresh[0].get("id","")).upper()!=observed["address"]:
        raise ValueError("RoMON identity changed. Refresh both profiles")


def _romon(args):
    if set(args)-{"board","target","count"}:
        raise ValueError("Specify board, target and count")
    count = net.number(args.get("count",1),1,3)
    with provider.locked(board.DB.name):
        devices = list(_boards())
        def choose(name):
            match = [(r,s,v) for r,s,v in devices if v["identity"]==name and v["status"]=="enabled"]
            if len(match)!=1 or sum(v["address"]==match[0][2]["address"] for _,_,v in devices)!=1:
                raise ValueError("Choose one fresh, enabled and unambiguous RoMON peer")
            return match[0]
        a,sa,va = choose(args.get("board"))
        b,sb,vb = choose(args.get("target"))
        if a["serial-number"]==b["serial-number"]:
            raise ValueError("Choose distinct physical boards")
        with _peer(b,sb) as client:
            _confirm(client,b,vb)
        with _peer(a,sa) as client:
            _confirm(client,a,va)
            response = client.request("POST", "tool/romon/ping", {"id":vb["address"],"count":str(count)})
    if not isinstance(response,list) or not 1<=len(response)<=count+1:
        raise ValueError("Unknown RoMON response")
    rows = []
    for item in response:
        if not isinstance(item,dict):
            raise ValueError("Invalid RoMON response")
        if "seq" not in item and "sent" in item:
            continue
        result = {k:board._scalar(item[k]) for k in ("seq","host","time","reply-size","status")
                  if item.get(k) not in ("",None)}
        if not result or result.get("host",vb["address"]).upper()!=vb["address"]:
            raise ValueError("Unexpected RoMON responder")
        rows.append(result)
    if not rows or len(rows)>count:
        raise ValueError("Missing RoMON samples")
    received = sum("time" in row for row in rows)
    return {**args,**rows[-1],"count":count,"packets-sent":len(rows),"packets-received":received,
            "status":rows[-1].get("status","reply" if "time" in rows[-1] else "no reply"),
            "output":json.dumps(rows,separators=(",",":"))}


def _echo(args):
    from openros_runtime import _diagnostic
    if set(args)-{"address","count"}:
        raise ValueError("Specify address and count")
    address = ipaddress.ip_address(args.get("address",""))
    if not address.is_loopback and not (address.is_private and any(
            not row["disabled"] and row["address"]==str(address) for row in board.DB.read(board.BASE))):
        raise ValueError("Select a local or managed endpoint")
    count = net.number(args.get("count",3),1,5)
    data = _diagnostic("tool/ping",{"address":str(address),"count":count},publish=False)
    summary = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", data["output"])
    rtt = re.search(r"(?:rtt|round-trip).*? = ([\d.]+)/([\d.]+)/([\d.]+)", data["output"])
    result = {"address":str(address),"count":count,"status":data["status"]}
    if summary:
        result.update({"packets-sent":int(summary[1]),"packets-received":int(summary[2])})
    if rtt:
        for k,v in zip(("minimum-rtt","average-rtt","maximum-rtt"),rtt.groups()):
            result[k] = v+"ms"
    return result


def read(path):
    if path==SCAN:
        return _neighbors()
    if path==DISCOVER:
        with provider.locked(board.DB.name):
            return [v for _,_,v in _boards()]
    try:
        return [json.loads(storage._read(RUN/path.split("/")[-1],8192))]
    except FileNotFoundError:
        return [{".id":"*1","status":"idle"}]


def change(path,verb,attrs):
    if path not in SINGLE and verb=="refresh" and not attrs:
        return _refresh_discovery() if path==DISCOVER else read(path)
    args = dict(attrs)
    if path not in SINGLE or verb!="set" or args.pop(".id","*1")!="*1":
        raise ValueError("Specify one diagnostic")
    with provider.locked("managed-diagnostics",wait=False):
        RUN.mkdir(mode=0o700,exist_ok=True)
        stamp = RUN/"last"
        if stamp.exists() and time.monotonic()-float(storage._read(stamp,64))<10:
            raise ValueError("Allow ten seconds between diagnostics")
        storage._write(stamp,str(time.monotonic()).encode())
        result = {".id":"*1",**(_romon(args) if path==PING else _echo(args))}
        storage._write(RUN/path.split("/")[-1],json.dumps(result).encode())
        return result
