# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Per-route IPv4 offered load and optional policing at the RSVP head end.

The route carries a destination realm. Both hooks feed one counter and one
token bucket before the MPLS lightweight tunnel can redirect dst_output.
Nothing here rewrites marks, accepts packets, or changes a user chain.
"""
import ipaddress as ip
import json
import re
import secrets
import subprocess
import time

import openros_network as net
import openros_rsvp as te
import openros_rsvp_wire as wire


ERRORS = (OSError, ValueError, subprocess.SubprocessError)
# Reserve the low 16 bits of dst.tclassid. A source realm can coexist.
REALM = 0xF17E


def _nft(*args, data=None):
    try:
        result = subprocess.run(["nft", "-a", "-n", "-j", *args] if data is None
                                else ["nft","-f","-"],input=data,capture_output=True,
                                text=True,timeout=1.5)
    except (OSError,subprocess.SubprocessError) as exc:
        raise ValueError("RSVP needs the nftables userspace tool and a responsive kernel") from exc
    if result.returncode:
        raise ValueError("RSVP meter unavailable, check nftables route, counter and limit support")
    if data is not None:
        return
    return json.loads(result.stdout)["nftables"]


def _snapshot(table,token):
    objects = _nft("list","table","ip",table)
    counters,handles = {},[]
    chains = set()
    for entry in objects:
        if "metainfo" in entry:
            continue
        kind,obj = next(iter(entry.items()))
        if obj.get("family") != "ip" or obj.get("table",obj.get("name")) != table:
            raise ValueError("Unexpected RSVP meter identity")
        if kind == "chain" and obj.get("name") in ("rsout","rsfwd","rscount"):
            chains.add(obj["name"])
        elif kind == "rule" and obj.get("comment","") in (token+k for k in ("o","f","b","d")):
            key = obj["comment"][-1]
            if key in ("b","d"):
                counter = next((part["counter"] for part in obj["expr"] if "counter" in part),None)
                if not isinstance(counter,dict) or type(counter.get("bytes")) is not int:
                    raise ValueError("Invalid RSVP counter")
                counters[key] = counter["bytes"]
        elif kind != "table":
            raise ValueError("Foreign object found in RSVP meter")
        handles.append((kind,obj.get("name",obj.get("comment","")),obj.get("handle")))
    if chains != {"rsout","rsfwd","rscount"} or "b" not in counters or len(handles) != 6+len(counters):
        raise ValueError("Incomplete RSVP meter")
    return sorted(handles),counters


def _remove(marker):
    token = marker.name.removeprefix("meter-").split("-",1)[0]
    if not re.fullmatch("[a-f0-9]{24}",token):
        raise ValueError("Invalid RSVP meter journal")
    table = "orsvp_"+token
    existing = _nft("list","tables")
    if any(obj.get("table",{}).get("name") == table and obj["table"].get("family") == "ip" for obj in existing):
        handles,_ = _snapshot(table,token)
        pinned = json.loads(marker.read_text())
        if pinned and pinned != [list(x) for x in handles]:
            raise ValueError("RSVP meter changed, leaving it intact")
        _nft(data=f"delete table ip {table}\n")
    marker.unlink(missing_ok=True)


def recover():
    for marker in te.RUN.glob("meter-*"):
        try:
            _remove(marker)
        except ERRORS:
            continue


class Meter:
    def __init__(self,row):
        self.limit,self.auto = te.metering(row)
        self.prefix = str(ip.IPv4Network(row["dst-address"]))
        self.suffix = self.prefix.replace("/","_")
        self.marker = None
        self.target = self.sample = self.peak = self.total = self.drops = 0
        self.last = ""

    def start(self):
        self.stop()
        # A stale or externally modified table may still match this realm.
        # Refuse overlapping traffic until ownership can be established.
        for other in te.RUN.glob("meter-*"):
            old = other.name.rsplit("-",1)[-1].replace("_","/")
            if ip.IPv4Network(old).overlaps(ip.IPv4Network(self.prefix)):
                _remove(other)
        self.token = secrets.token_hex(12)
        self.marker = te.RUN / ("meter-"+self.token+"-"+self.suffix)
        self.table = table = "orsvp_"+self.token
        rules = [f"create table ip {table}",f"add chain ip {table} rscount"]
        for hook,chain,suffix in (("forward","rsfwd","f"),("output","rsout","o")):
            rules.append(f"add chain ip {table} {chain} {{ type filter hook {hook} priority 90; policy accept; }}")
            rules.append(f"add rule ip {table} {chain} ip daddr {self.prefix} "
                         f'rt classid & 0x0000ffff == {REALM} jump rscount comment "{self.token}{suffix}"')
        rules.append(f'add rule ip {table} rscount counter comment "{self.token}b"')
        if self.limit:
            rules.append(f"add rule ip {table} rscount limit rate over {self.limit//8} bytes/second "
                         f'burst 65535 bytes counter drop comment "{self.token}d"')
        net.atomic(self.marker,"[]")
        _nft(data="\n".join(rules)+"\n")
        self.handles,counts = _snapshot(table,self.token)
        if bool(self.limit) != ("d" in counts):
            raise ValueError("Missing RSVP bandwidth policer")
        net.atomic(self.marker,json.dumps(self.handles))
        self.baseline = self.stamp = None
        self.next_poll = self.windows = self.peak = 0
        self.target = self.sample = self.total = self.drops = 0

    def stop(self):
        if self.marker is not None:
            _remove(self.marker)
            self.marker = None

    def observe(self,session,now):
        if self.marker is None or now < self.next_poll:
            return
        self.next_poll = now+2
        handles,counts = _snapshot(self.table,self.token)
        if self.handles != handles:
            raise ValueError("RSVP bandwidth meter changed")
        self.total,self.drops = counts["b"],counts.get("d",0)
        now = time.monotonic()
        seconds = self.auto[4] if self.auto else 5
        if session.resv_until <= now or session.trial.out or session.requested is not None:
            self.baseline = self.stamp = None
            self.windows = self.peak = 0
            return
        if self.baseline is None or self.total < self.baseline or now-self.stamp > seconds+5:
            self.baseline,self.stamp = self.total,now
            self.windows = self.peak = 0
            return
        if now - self.stamp < seconds:
            # Avoid accumulating 2s of polling error on every odd interval.
            self.next_poll = min(self.next_poll,self.stamp+seconds)
            return
        self.sample = round((self.total-self.baseline)*8/(now-self.stamp))
        self.baseline,self.stamp = self.total,now
        if not self.auto:
            return
        low,high,pct,extra,_,windows = self.auto
        self.peak = max(self.peak,self.sample)
        self.windows += 1
        if self.windows < windows:
            return
        demand = (self.peak*(100+pct)+99)//100 + extra
        self.target = wire.wire_rate(max(low,min(high,demand)))
        self.windows = self.peak = 0
        # Ignore small decreases, while admitting sustained growth promptly.
        if self.target > session.rate or self.target*100 <= session.rate*95:
            session.trial.resize(session,self.target,now)
            self.last = session.trial.result

    def report(self):
        return {"measured-bw":self.sample,"peak-bw":self.peak,"target-bw":self.target,
                "offered-bytes":self.total,"dropped-bytes":self.drops,
                "last-bandwidth-change":self.last}
