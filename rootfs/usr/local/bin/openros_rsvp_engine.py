# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""IPv4 RSVP-TE soft state on explicitly authorized point-to-point peers."""
import ipaddress as ip
import json
from pathlib import Path
import random
import secrets
import select
import signal
import socket
import subprocess
import sys
import time

import openros_mpls as mpls
import openros_network as net
import openros_provider as provider
import openros_rsvp as te
import openros_rsvp_wire as wire
import openros_rsvp_ospf as ospf
import openros_rsvp_repair as repair
from openros_rsvp_transition import Transition
import openros_rsvp_shared as shared
import openros_rsvp_bandwidth as bandwidth

# An independent route protocol plus a volatile journal identify routes on
# restart. Never replace or delete a route owned by another service.
PROTO = 243
ERRORS = (OSError, ValueError, subprocess.SubprocessError)


def _route(key, shape, add, *, replacing=False):
    family, table, dest = key
    proto, dev, via, stack, _, *realm = shape
    if family == socket.AF_INET:
        if realm and realm != [bandwidth.REALM]:
            raise ValueError("Unexpected RSVP route realm")
        labels = ["encap","mpls","/".join(map(str,stack))] if stack else []
        net.command("ip","-4","route","replace" if replacing else "add" if add else "del",dest,*labels,
                    "via",via,"dev",dev,"table",table,"proto",proto,*(["realm",realm[0]] if realm else []))
    else:
        mpls._route(key, shape, add, replacing=replacing)


def _snapshot(keys):
    """Include RTA_FLOW for IPv4. A changed route realm invalidates ownership."""
    result = {}
    labels = [k for k in keys if k[0] == mpls.AF_MPLS]
    if labels:
        result.update(mpls._snapshot(labels))
    if len(labels) == len(keys):
        return result
    result.update({k:[] for k in keys if k[0]==socket.AF_INET})
    for raw in mpls._dump(socket.AF_INET):
        attrs = mpls._attrs(raw[12:])
        table = mpls._number(attrs[15]) if 15 in attrs else raw[4]
        prefix = str(ip.IPv4Network((attrs.get(1,bytes(4)),raw[1]),strict=False))
        key = socket.AF_INET,table,prefix
        if key in result:
            direct = raw[7] == 1 and not any(k in attrs for k in (9,30))
            shape = (raw[5],*mpls._hop(attrs),direct)
            if 11 in attrs:
                shape += (mpls._number(attrs[11]),)
            result[key].append(shape)
    return result


def _shape(raw):
    return (*raw[:3],tuple(raw[3]),True,*raw[5:])


def _clear(marker):
    if not marker.exists():
        return
    key, shape = json.loads(marker.read_text())
    key, shape = tuple(key), _shape(shape)
    if (shape[0] != PROTO or key[0] not in (socket.AF_INET,mpls.AF_MPLS) or key[1] != 254):
        raise ValueError("Invalid RSVP route journal")
    if _snapshot([key])[key] == [shape]:
        _route(key, shape, False)
    marker.unlink(missing_ok=True)


def _install(marker, row, link, label):
    if row["role"] == "transit":
        key = (mpls.AF_MPLS,254,row["local-label"])
    elif row["dst-address"]:
        key = (socket.AF_INET,254,row["dst-address"])
    else:
        return
    shape = (PROTO,link.dev,link.peer,() if label == 3 else (label,),True)
    if te.metering(row):
        shape += (bandwidth.REALM,)
    with provider.locked("network"):
        live = _snapshot([key])[key]
        if live:
            journal = json.loads(marker.read_text()) if marker.is_file() else None
            if len(live) != 1 or live[0][0] != PROTO or journal != json.loads(json.dumps([key,live[0]])):
                raise ValueError("RSVP route or label already in use")
            if live == [shape]:
                return
        # Rename the pending journal after the kernel accepts the entry.
        # On interruption the supervisor considers both exact route images.
        pending = marker.with_name(marker.name+"-pending")
        net.atomic(pending,json.dumps([key,shape]))
        try:
            _route(key,shape,True,replacing=bool(live))
            observed = _snapshot([key])[key]
            if len(shape)==6 and observed==[shape[:5]]:
                # Some kernels accept RTA_FLOW without retaining it. The
                # successful command and exact untagged route identify this
                # attempt. Do not leave it forwarding outside the meter.
                if live:
                    _route(key,live[0],True,replacing=True)
                else:
                    _route(key,shape[:5],False)
                raise ValueError("Kernel did not retain the RSVP route realm")
            if observed != [shape]:
                raise ValueError("RSVP route rejected by kernel")
            pending.replace(marker)
        except Exception:
            # A failed journal rename or readback can occur after the
            # kernel has switched the prefix. Restore only an exact image
            # that this operation installed. Leave both journals on doubt.
            current = _snapshot([key])[key]
            if live and current == [shape]:
                _route(key,live[0],True,replacing=True)
                if _snapshot([key])[key] != live:
                    raise ValueError("RSVP forwarding rollback incomplete")
            _clear(pending)
            raise


def _addresses():
    result = {}
    for dev in json.loads(net.command("ip","-j","-4","address","show")):
        for entry in dev.get("addr_info",[]):
            local = entry["local"]
            subnet = ip.IPv4Interface(f'{local}/{entry["prefixlen"]}').network
            result[dev["ifname"],local] = subnet
    return result


class Link:
    def __init__(self, row, subnet):
        self.row = row
        self.dev, self.local, self.peer = row["interface"],row["local-address-ip"],row["peer-address"]
        self.interval = te.interval(row["refresh-time"])
        self.lifetime = (row.get("k-factor",3) + .5) * 1.5
        self.hello_interval = te.timer(row.get("hello-interval",""),1,60)
        self.restart_hello()
        self.owners = {}
        self.capacity, self.used = te.rate(row["bandwidth"]), {}
        self.lih = socket.if_nametoindex(self.dev)
        self.carrier = repair.carrier(self.dev)
        neighbor = ip.IPv4Address(self.peer)
        if not subnet or neighbor not in subnet or (subnet.prefixlen < 31 and neighbor in
                                                   (subnet.network_address,subnet.broadcast_address)):
            raise ValueError("Peer must be directly connected")
        self.port = row.get("udp-port",1698) if row.get("use-udp") else 0
        self.sock = (socket.socket(socket.AF_INET,socket.SOCK_DGRAM) if self.port
                     else socket.socket(socket.AF_INET,socket.SOCK_RAW,46))
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.dev.encode()+b"\0")
            self.sock.bind((self.local,self.port))
            if self.port:
                self.sock.connect((self.peer,self.port))
            self.sock.setblocking(False)
            self.sock.setsockopt(socket.IPPROTO_IP,socket.IP_TTL,wire.TTL)
        except Exception:
            self.sock.close()
            raise

    def restart_hello(self):
        self.instance = secrets.randbelow(0xffffffff) + 1
        self.neighbor = self.heard = self.next_hello = self.wrong = 0
        self.confirmed = False

    def ready(self):
        return self.carrier and (not self.hello_interval or self.confirmed)

    def send_hello(self,ack):
        self.sock.setsockopt(socket.IPPROTO_IP,socket.IP_OPTIONS,b"")
        self.sock.setsockopt(socket.IPPROTO_IP,socket.IP_TTL,1)
        try:
            self.sock.sendto(wire.hello(self.instance,self.neighbor,ack),(self.peer,self.port))
        finally:
            self.sock.setsockopt(socket.IPPROTO_IP,socket.IP_TTL,wire.TTL)

    def hello(self,now,msg=None):
        # Return False on an adjacency reset so the engine can retract all
        # signaling and forwarding dependent on this exact neighbor.
        if not self.hello_interval or not self.carrier:
            return True
        lost = False
        if self.heard and now-self.heard >= 3.5 * self.hello_interval:
            self.restart_hello()
            lost = True
        if msg:
            src, dst = msg["source"], msg["destination"]
            if (not src or self.neighbor not in (0,src) or msg["ack"] and dst != self.instance):
                self.restart_hello()
                lost = True
                if not src or msg["ack"]:
                    return False
            self.neighbor = src
            if dst not in (0,self.instance):
                self.wrong = self.wrong or now
                if now-self.wrong >= 3.5 * self.hello_interval:
                    self.restart_hello()
                    lost = True
                    self.neighbor = src
            else:
                self.wrong = 0
                self.heard = now
                self.confirmed = True
            if not msg["ack"]:
                self.send_hello(True)
                self.next_hello = now+self.hello_interval
        elif now >= self.next_hello:
            self.next_hello = now+self.hello_interval
            self.send_hello(False)
        return not lost

    def available(self, priority, ident=None, request=None):
        return shared.available(self,priority,ident,request)

    def victims(self,session):
        return shared.victims(self,session)

    def reserve(self,session,victims,now):
        for victim in victims:
            reason = "Preempted by a higher priority reservation"
            # A local repair keeps the upstream reservation. Do not send an
            # upstream PATH_ERR for a suffix we successfully switched away from.
            protected = victim.repair(reason, now)
            if victim.inbound and not protected:
                try:
                    victim.reject_path(victim.state,2,0)
                except ERRORS:
                    pass
            try:
                self.send(wire.RESV_ERR,victim.state,error=(self.local,2,0))
            except ERRORS:
                pass
            if not protected:
                victim.fail(reason,now)
        self.used[session.ident] = session.second.rate(session)
        self.owners[session.ident] = session

    def send(self, kind, state, *, lih=None, **kwargs):
        data = wire.packet(kind,state,self.local,self.lih if lih is None else lih,self.interval,**kwargs)
        self.sock.setsockopt(socket.IPPROTO_IP,socket.IP_OPTIONS,
                             b"\x94\x04\x00\x00" if not self.port and kind in (wire.PATH,wire.PATH_TEAR) else b"")
        self.sock.sendto(data,(self.peer,self.port))

    def receive(self):
        packet, (sender,port) = self.sock.recvfrom(4160)
        if sender != self.peer or (self.port and port != self.port):
            return None
        off = 0
        if not self.port:
            if len(packet)<28 or packet[0] >> 4 != 4:
                return None
            off = (packet[0] & 15) * 4
            if off<20 or packet[16:20] != socket.inet_aton(self.local):
                return None
        message = wire.decode(packet[off:])
        return message if message["kind"] in (wire.PATH_ERR,wire.HELLO) or message["hop"] == self.peer else None


class Session:
    def __init__(self,row,links,paths,local,topology,ted):
        self.ted = ted
        self.protection = repair.Protection(row)
        self.trial = Transition()
        self.row, self.role, self.ident = row,row["role"],row[".id"]
        self.src,self.dst,self.tid = row["from-address"],row["to-address"],row["tunnel-id"]
        self.final = row.get("egress-hop") or self.dst
        if self.role == "egress" and self.dst not in local:
            raise ValueError("The egress must own the tunnel destination")
        self.rate = wire.wire_rate(te.rate(row["bandwidth"]))
        self.meter = bandwidth.Meter(row) if te.metering(row) else None
        self.retired = {}
        self.inbound = links.get(row["incoming-interface"])
        self.marker = te.RUN / ("route-" + self.ident[1:])
        self.restart = te.RUN / ("restart-" + self.ident[1:])
        self.choices = []
        self.links, self.topology = links, topology
        self.error = ""
        if self.role != "ingress":
            if not self.inbound:
                raise ValueError("Incoming link unavailable")
            dev = self.inbound.dev
            if mpls._sys(mpls.SYS / "conf" / dev / "input") != 1:
                raise ValueError("Enable MPLS input on incoming link")
            if mpls._sys(mpls.SYS / "platform_labels") <= row.get("local-label",0):
                raise ValueError("Increase MPLS platform label space")
        elif self.src not in local:
            raise ValueError("Ingress address unavailable")
        for name in te.paths(row):
            path = paths[name]
            if path["use-cspf"]:
                self.choices.append((None,path,()))
                continue
            seq = te.hops(path)
            link = next((p for p in links.values() if p.peer == seq[0]),None)
            self.choices.append((link,path,seq))
        self.choice = 0
        self.retry = te.interval(row["primary-retry-interval"],5,86400)
        self.reset()

    def reset(self):
        self.rate = wire.wire_rate(te.rate(self.row["bandwidth"]))
        self.protection.clear()
        self.second = shared.SecondFilter()
        self.in_records,self.out_records = {},{}
        self.state = None
        self.path_until = self.resv_until = self.next_path = self.next_resv = 0
        self.out = None
        self.label = None
        self.upstream_lih = None
        self.rro, self.downstream = (),()
        self.active_path = ""
        self.hops = ()
        self.recheck = 0
        self.requested = None
        self.blockade_until = 0
        self.generation = self.ted.generation
        self.since = time.monotonic()

    def stop(self, reason="", *, downstream=True, upstream=True):
        if self.trial.out:
            self.trial.abort("Active path released")
        if self.state:
            if self.out and downstream:
                try:
                    self.out.send(wire.PATH_TEAR,self.state)
                    if self.second.msg:
                        self.out.send(wire.PATH_TEAR,self.second.msg)
                except ERRORS:
                    pass
            if self.inbound and (self.resv_until or self.protection.active) and upstream:
                try:
                    self.inbound.send(wire.RESV_TEAR,self.state,lih=self.upstream_lih)
                    if self.second.msg:
                        self.inbound.send(wire.RESV_TEAR,self.second.msg,lih=self.upstream_lih)
                except ERRORS:
                    pass
        if self.out:
            self.out.used.pop(self.ident,None)
            self.out.owners.pop(self.ident,None)
        if self.marker.exists():
            with provider.locked("network"):
                _clear(self.marker)
        if self.meter:
            try:
                self.meter.stop()
            except ERRORS:
                reason = "RSVP meter cleanup pending"
        self.error = reason
        self.reset()

    def resolve(self,index,rate=None):
        link, path, seq = self.choices[index]
        path = te.effective(path,self.row)
        if path["use-cspf"]:
            # A way over given hops goes on to the end of the tunnel.
            end = not path.get("hops") and path.get("egress-hop") or self.final
            seq = te.compute(self.src,end,self.rate if rate is None else rate,path,self.links,self.topology,self.ted,self.ident)
            link = next((candidate for candidate in self.links.values() if candidate.peer == seq[0]),None)
        return path,link,seq

    def descriptor(self,path,seq):
        lsp = secrets.randbelow(65535)+1
        blocked = {k[4] for k in self.retired}
        if self.state:
            blocked.add(self.state["key"][4])
        while lsp in blocked:
            lsp = lsp % 65535 + 1
        flags = 11 if self.row.get("local-protection") else 0
        if self.row.get("shared-explicit") or self.row.get("make-before-break"):
            flags |= 4
        state = {"key":(self.dst,self.tid,int(ip.IPv4Address(self.src)),self.src,lsp),
                 "rate":self.rate,"name":self.row["name"],"setup":path["setup-priority"],
                 "holding":path["holding-priority"],"recording":path["record-route"] or bool(flags & 1),
                 "flags":flags,"hops":seq,"affinity":te.affinity(path)}
        if flags & 1:
            excluded,any_of,required = state["affinity"]
            state["fast"] = wire.PROTECTION.pack(state["setup"],state["holding"],
                    self.row.get("protection-hop-limit",255),0,self.rate/8,any_of,excluded,required)
        return state

    def retire(self,state,now):
        # A reordered refresh must not resurrect a sender already removed
        # during a merge. Also avoid reusing its ID for the next attempt.
        if len(self.retired)>=64:
            self.retired.pop(next(iter(self.retired)))
        self.retired[state["key"]] = (now+max(60,self.retry,6*self.out.interval if self.out else 0),
                                      state["rate"])

    def originate(self, now):
        path,self.out,seq = self.resolve(self.choice)
        if path["use-cspf"]:
            interval = te.timer(path.get("reoptimize-interval",""))
            self.recheck = now+interval if interval else 0
            self.generation = self.ted.generation
        if not self.out or not self.out.ready():
            raise ValueError("Outbound link unavailable")
        if self.rate > self.out.available(path["setup-priority"],self.ident):
            raise ValueError("Insufficient reservable bandwidth")
        if self.meter:
            self.meter.start()
        self.hops = seq
        self.active_path = path["name"]
        self.state = self.descriptor(path,seq)
        self.since = now
        self.refresh_path(now)

    def refresh_path(self, now):
        if not self.out.ready():
            raise ValueError("Outgoing RSVP link unavailable")
        record = (self.out.local,*self.rro) if self.state["recording"] else ()
        details = dict(self.in_records)
        details[self.out.local] = (self.protection.flags(self,now),
                                   self.label if self.state.get("flags",0) & 2 else None)
        self.out.send(wire.PATH,self.state,hops=self.hops,record=record,details=details)
        self.protection.path_sent(self)
        self.next_path = now + self.out.interval * random.uniform(.75,1.25)

    def refresh_resv(self, now):
        if self.blockade_until > now:
            self.next_resv = self.blockade_until
            return
        self.blockade_until = 0
        downstream = self.protection.backup if self.protection.active else self
        record = (self.inbound.local,*downstream.downstream) if self.state["recording"] else ()
        details = dict(downstream.out_records)
        details[self.inbound.local] = (self.protection.flags(self,now),
            self.row.get("local-label",0) if self.state.get("flags",0)&2 else None)
        self.inbound.send(wire.RESV,{**self.state,"rate":self.second.rate(self)},lih=self.upstream_lih,
                          label=self.row.get("local-label",0),record=record,details=details,
                          second_lsp=self.second.descriptor())
        self.next_resv = now + self.inbound.interval * random.uniform(.75,1.25)

    def reject_path(self, msg, code, value):
        self.error = wire.PATH_ERRORS[code,value]
        self.inbound.send(wire.PATH_ERR,msg,error=(self.inbound.local,code,value))

    def incoming(self, link, msg, now):
        dst,tid,ext,src,_ = msg["key"]
        if (src,dst,tid) != (self.src,self.dst,self.tid) or ext not in (0,int(ip.IPv4Address(src))):
            return
        filters = (msg,msg["additional"]) if "additional" in msg else (msg,)
        if link is self.trial.out and self.trial.state:
            candidate = next((m for m in filters if m["key"]==self.trial.state["key"]),None)
            if candidate:
                self.trial.receive(self,candidate,now,_install,filters)
                return
        if len(filters)==2:
            # A single SE message carries one FILTER_SPEC per live sender.
            # Never borrow another filter's label or route record.
            if not self.state or link is not self.out:
                return
            if self.second.receive(self,filters,now):
                return
            current = next((m for m in filters if m["key"]==self.state["key"]),None)
            if not current:
                return
            other = next(m for m in filters if m is not current)
            if other["key"] in self.retired and current["lih"]==link.lih:
                # Lost PathTear. Retransmit it when both filters return.
                try:
                    link.send(wire.PATH_TEAR,{"key":other["key"],"rate":self.retired[other["key"]][1]})
                except ERRORS:
                    pass
                return
            if not self.row.get("shared-explicit"):
                return
            msg = current
        if link is self.out and msg["kind"] == wire.RESV_TEAR and self.second.withdraw(self,msg,now):
            return
        if self.second.msg and msg["key"]==self.second.msg["key"] and link is self.out:
            if msg["kind"]==wire.PATH_ERR and msg["rate"]==self.second.msg["rate"]:
                self.second.reject(self,now,*msg["error"][1:])
            elif msg["kind"]==wire.RESV_TEAR and msg["lih"]==link.lih and msg["style"]==18:
                self.second.reject(self,now,24,5)
            return
        if "style" in msg and (not self.state or msg["style"] != wire.style(self.state)):
            return
        if msg["kind"] == wire.RESV_ERR:
            if (not self.state or link is not self.inbound or msg["key"] != self.state["key"]
                    or msg["rate"] != self.state["rate"] or msg["lih"] != self.upstream_lih):
                return
            node,code,value = msg["error"]
            self.error = f"{wire.PATH_ERRORS[code,value]} at {node}"
            if code == 1:
                self.blockade_until = now + link.row.get("blockade-k-factor",3)*link.interval
                self.next_resv = self.blockade_until
            if self.out:
                self.out.send(wire.RESV_ERR,self.state,error=msg["error"])
            return
        if msg["kind"] == wire.PATH_ERR:
            if (link is not self.out or not self.state or msg["key"] != self.state["key"]
                    or msg["rate"] != self.state["rate"]):
                return
            node,code,value = msg["error"]
            reason = f"{wire.PATH_ERRORS[code,value]} at {node}"
            if self.repair(reason,now):
                return
            if self.inbound:
                self.error = reason
                self.inbound.send(wire.PATH_ERR,self.state,error=msg["error"])
            else:
                self.fail(reason,now)
            return
        if msg["kind"] in (wire.PATH,wire.PATH_TEAR):
            if link is not self.inbound:
                return
            if msg["kind"] == wire.PATH_TEAR:
                if self.state and msg["lih"] != self.upstream_lih:
                    return
                if self.second.remove(self,msg["key"],now):
                    return
                if self.state and msg["key"] == self.state["key"]:
                    self.stop(downstream=True,upstream=False)
                return
            if msg["key"] in self.retired:
                return
            # Only the operator-approved suffix can drive a downstream PATH.
            seq = self.choices[0][2] if self.choices else ()
            if msg["hops"] != (link.local,*seq) and not (not seq and not msg["hops"]):
                return self.reject_path(msg,24,2)
            if link.local in msg["record"]:
                return self.reject_path(msg,24,7)
            if msg["rate"] > self.rate:
                return self.reject_path(msg,1,2)
            if self.row.get("shared-explicit") and wire.style(msg)!=18:
                return self.reject_path(msg,2,0)
            # A peer cannot escalate beyond the locally provisioned ceiling.
            if (msg["setup"] < self.row.get("setup-priority",7)
                    or msg["holding"] < self.row.get("holding-priority",7)
                    or msg["setup"] < msg["holding"]):
                return self.reject_path(msg,2,0)
            self.second.expire(self,now)
            unchanged = self.state and all(msg[k] == self.state[k] for k in
                                           ("key","rate","setup","holding","flags","fast","affinity"))
            if (self.state and self.state["key"] != msg["key"] and self.state["flags"] & 4
                    and msg["flags"] & 4 and self.path_until > now):
                if self.second.accept(self,msg,now):
                    if self.second.resv_until:
                        self.refresh_resv(now)
                    return
                return self.reject_path(msg,2,0)
            if self.state and not unchanged and self.path_until>now and self.state.get("flags",0)&4:
                # An unsupported replacement must not dislodge the live SE
                # reservation. A fresh sender requires a tear or expiry.
                return self.reject_path(msg,2,0)
            if self.second.msg and not unchanged:
                return self.reject_path(msg,2,0)
            if unchanged and self.protection.active:
                self.rro,self.in_records,self.upstream_lih = msg["record"],msg["details"],msg["lih"]
                self.path_until = now + link.lifetime * msg["interval"]
                if not self.protection.eligible(self,now):
                    self.stop("Bypass is no longer usable")
                    return
                self.refresh_resv(now)
                return
            if self.role == "transit":
                target = self.choices[0][0]
                if not target or not target.ready():
                    return self.reject_path(msg,24,5)
                if target.local in msg["record"]:
                    return self.reject_path(msg,24,7)
                if not te.matches(target.row["resource-class"],msg["affinity"]):
                    return self.reject_path(msg,2,0)
                if any(other is not self and other.state["key"]==msg["key"] for other in target.owners.values()):
                    return self.reject_path(msg,2,0)
                if msg["rate"] > target.available(msg["setup"],self.ident,msg):
                    return self.reject_path(msg,1,2)
            if self.state and not unchanged:
                self.stop()
            self.state,self.rro,self.upstream_lih = msg,msg["record"],msg["lih"]
            self.in_records = msg["details"]
            self.path_until = now + link.lifetime * msg["interval"]
            if self.role == "egress":
                self.refresh_resv(now)
                self.resv_until = self.path_until
            else:
                self.out,path,_ = self.choices[0]
                self.hops = seq
                if not self.out:
                    raise ValueError("Downstream peer unavailable")
                self.active_path = path["name"]
                self.refresh_path(now)
            self.error = ""
        elif link is self.out and self.state and msg["key"] == self.state["key"] and msg["lih"] == link.lih:
            if msg["kind"] == wire.RESV_TEAR:
                self.fail("Downstream reservation withdrawn",now,downstream=False)
                return
            if msg["kind"] != wire.RESV or not self.protection.may_revert(self):
                return
            if msg["rate"] != self.state["rate"] or link.local in msg["record"]:
                return
            if self.second.msg and msg["label"]!=self.label:
                self.second.reject(self,now,2,0)
            try:
                victims = link.victims(self)
            except ValueError:
                self.error = "Insufficient bandwidth on reservation"
                link.send(wire.RESV_ERR,self.state,error=(link.local,1,2))
                if self.protection.active and self.repair(self.error, now):
                    return
                if self.inbound:
                    self.reject_path(self.state,1,2)
                else:
                    self.fail(self.error,now)
                return
            if self.label != msg["label"] or self.protection.active:
                _install(self.marker,self.row,link,msg["label"])
            link.reserve(self,victims,now)
            self.protection.clear()
            self.out_records = msg["details"]
            self.label,self.downstream = msg["label"],msg["record"]
            self.resv_until = now + link.lifetime * msg["interval"]
            self.error = ""
            if self.inbound:
                self.refresh_resv(now)

    def repair(self,reason,now):
        if not (self.out and self.state and (self.resv_until or self.protection.active)):
            return False
        try:
            if not self.protection.select(self,now,reason,_install):
                return False
            self.protection.recovery = None
            self.out.used.pop(self.ident,None)
            self.out.owners.pop(self.ident,None)
            self.resv_until,self.label = 0,None
            self.error = reason
            self.next_path = now + min(5,self.retry)
            if self.inbound:
                self.refresh_resv(now)
            return True
        except ERRORS:
            return False

    def fail(self,reason,now,*,downstream=True):
        if self.repair(reason,now):
            return
        if self.role == "ingress" and self.state:
            self.retire(self.state,now)
        self.stop(reason,downstream=downstream)
        if self.role == "ingress":
            self.choice = (self.choice+1) % len(self.choices)
            self.next_path = now + (1 if self.choice else min(10,self.retry))

    def tick(self,now):
        self.retired = {k:v for k,v in self.retired.items() if v[0]>now}
        if self.restart.exists():
            requested = self.restart.read_text()
            self.restart.unlink()
            target = next((n for n,(_,p,_) in enumerate(self.choices) if p["name"]==requested),0)
            if self.row.get("make-before-break") and self.resv_until > now:
                self.trial.request(self,target,now)
            else:
                self.stop()
                self.choice = target
        self.trial.tick(self,now)
        self.second.expire(self,now)
        if self.path_until and now >= self.path_until:
            self.stop("PATH expired")
        if self.protection.active:
            if not self.protection.select(self,now,self.error,_install):
                self.stop("Bypass reservation lost")
                return
            if self.out.ready() and now >= self.next_path:
                self.refresh_path(now)
            if self.inbound and now >= self.next_resv:
                self.refresh_resv(now)
            return
        if self.resv_until and now >= self.resv_until:
            self.fail("RESV expired",now)
            if self.protection.active:
                return
        if self.role == "ingress":
            if self.meter:
                self.meter.observe(self,now)
            if self.requested is not None and not self.trial.out:
                self.trial.resize(self,self.requested,now)
                self.requested = None
            if self.state:
                path = te.effective(self.choices[self.choice][1],self.row)
                ospf_changed = path.get("topology-source") == "ospf" and self.ted.generation != self.generation
                if (self.recheck and now >= self.recheck) or ospf_changed:
                    self.generation = self.ted.generation
                    if self.recheck:
                        period = te.timer(path.get("reoptimize-interval",""))
                        self.recheck = now + period if period else 0
                    if self.row.get("make-before-break") and self.resv_until:
                        self.trial.request(self,self.choice,now)
                    elif self.resolve(self.choice)[2] != self.hops:
                        self.stop()
            if self.choice and self.resv_until and now-self.since >= self.retry:
                if self.row.get("make-before-break"):
                    if now >= self.trial.retry_at:
                        self.trial.request(self,0,now)
                else:
                    self.stop()
                    self.choice = 0
            if not self.state and now >= self.next_path:
                self.originate(now)
            if self.state and not self.resv_until and now-self.since > self.retry:
                self.fail("Reservation timeout",now)
        if self.state and self.out and now >= self.next_path:
            self.refresh_path(now)
        if self.inbound and self.resv_until and now >= self.next_resv:
            self.refresh_resv(now)

    def report(self, now):
        selected = self.protection.backup if self.protection.active else self
        active = bool(selected and selected.resv_until > now)
        records = selected.out_records or self.in_records
        recorded = ",".join(selected.downstream or self.rro)
        forwarding = selected.out.dev if active and self.marker.exists() and selected.out else ""
        item = {"state":"repair" if self.protection.active else "reserved" if active else "path" if self.state else "waiting",
                "out-labels":selected.label if selected.label is not None else "", "recorded-route":recorded,
                "primary":self.active_path if not self.choice else "",
                "secondary":selected.active_path if self.protection.active or self.choice else "", "last-error":self.error,
                "shared-lsp-id":self.second.msg["key"][4] if self.second.msg else "",
                "active-bw":self.state["rate"] if self.state and active else "",
                "forwarding-on":forwarding,"actual-hops":",".join(selected.hops),
                "protected-hops":",".join(h+("*" if f&2 else "") for h,(f,l) in records.items() if f&1),
                "recorded-labels":",".join(h+"="+str(l) for h,(f,l) in records.items() if l is not None),
                **self.protection.report(self,now),**self.trial.report(),
                **(self.meter.report() if self.meter else {})}
        if not self.state:
            return item,None
        expiry = min([t for t in (self.path_until,selected.resv_until) if t] or [self.since+self.retry])
        flow = {".id":self.ident, "tunnel":self.row["name"],"session":f"{self.dst}:{self.tid}",
                "blockade":max(0,int(self.blockade_until-now)),
                "sender":self.src,"lsp-id":self.state["key"][4],"vrf":"main",
                "style":"SE" if wire.style(self.state)==18 else "FF",
                "label":self.row.get("local-label",0 if self.inbound else ""),"out-labels":item["out-labels"],
                "out-nexthop":selected.out.peer if selected.out else "","bw":self.state["rate"],"state":item["state"],
                "psb":True,"resv":active,"rsb":active,"expires-after":max(0,int(expiry-now)),"recorded-route":recorded}
        return item,flow


class Engine:
    def __init__(self):
        self.links, self.sessions, self.bad, self.errors = {}, {}, {}, {}
        self.ted = ospf.Database()
        self.events = repair.LinkEvents()
        self.exiting = False

    def configure(self, tables, addresses):
        wanted = {r["interface"]:r for r in tables[te.PORT] if not r["disabled"]}
        paths = {r["name"]:r for r in tables[te.PATH] if not r["disabled"]}
        planned = {r[".id"]:r for r in tables[te.TUNNEL] if not r["disabled"]}
        self.ted.refresh(any(paths[p].get("topology-source") == "ospf"
                             for row in planned.values() for p in te.paths(row)),time.monotonic())
        local = {a for _,a in addresses}
        self.bad, self.errors = {}, {}
        for name, link in list(self.links.items()):
            self.carrier(link,time.monotonic())
            if (link.row != wanted.get(name) or (name,link.local) not in addresses or
                    link.peer in local or ip.IPv4Address(link.peer) not in addresses[name,link.local]):
                for ident, s in list(self.sessions.items()):
                    if s.trial.out is link:
                        s.trial.abort("Replacement link changed")
                    if s.inbound is link or s.out is link:
                        s.stop("Link changed")
                        del self.sessions[ident]
                link.sock.close()
                del self.links[name]
        for name, row in wanted.items():
            if name in self.links:
                continue
            try:
                if row["peer-address"] in local:
                    raise ValueError("RSVP peer address is local")
                self.links[name] = Link(row,addresses.get((name,row["local-address-ip"])))
            except ERRORS:
                self.bad[name] = {"state":"peer or local interface unavailable"}
        by_peer = {link.peer:link for link in self.links.values()}
        for ident, s in list(self.sessions.items()):
            # Loss of a spare link must not tear down the working LSP.
            s.choices = [(by_peer.get(seq[0]) if seq else None,path,seq) for _,path,seq in s.choices]
            desired = planned.get(ident)
            if (desired and s.role=="ingress" and s.row.get("make-before-break")
                    and not s.row.get("local-protection") and s.row != desired
                    and {**s.row,"bandwidth":desired["bandwidth"]}==desired
                    and s.resv_until > time.monotonic()):
                # Apply a bandwidth-only edit without the ordinary destructive
                # reconfigure. On refusal keep the working rate until a new
                # explicit request, failover, or automatic adjustment.
                s.row = desired
                s.requested = wire.wire_rate(te.rate(desired["bandwidth"]))
            if (s.row != planned.get(ident) or (s.role == "ingress" and s.src not in local)
                    or (s.role == "egress" and s.dst not in local)
                    or any(path != paths.get(path["name"]) for _,path,_ in s.choices)):
                s.stop()
                del self.sessions[ident]
            elif s.topology != tables[te.TOPOLOGY]:
                s.topology = tables[te.TOPOLOGY]
                if s.role=="ingress" and s.state and s.choices[s.choice][1]["use-cspf"]:
                    s.recheck = time.monotonic()
        # Check the kernel view in one dump per family. A stale journal
        # never counts as working forwarding after a route is withdrawn.
        installed = {}
        for s in self.sessions.values():
            if not (s.resv_until or s.protection.active) or not s.out or not (s.row["dst-address"] or s.role == "transit"):
                continue
            if not s.marker.is_file():
                s.stop("Forwarding record missing")
                continue
            key, shape = json.loads(s.marker.read_text())
            installed[tuple(key)] = (s,_shape(shape))
        if installed:
            snapshot = _snapshot(installed)
            for key,(s,shape) in installed.items():
                if snapshot.get(key) != [shape]:
                    s.stop("Forwarding entry changed")
        for ident, row in planned.items():
            if ident not in self.sessions:
                try:
                    self.sessions[ident] = Session(row,self.links,paths,local,tables[te.TOPOLOGY],self.ted)
                except ERRORS as exc:
                    self.errors[ident] = {"state":"unavailable","last-error":str(exc)[:160]}
        sessions = {s.row["name"]:s for s in self.sessions.values()}
        for s in self.sessions.values():
            s.protection.backup = sessions.get(s.protection.name)

    def publish(self, now):
        data = {"seen":now,"links":dict(self.bad),"sessions":dict(self.errors),"flows":[],
                "ospf":list(self.ted.rows())}
        for name, link in self.links.items():
            data["links"][name] = {"state":"listening" if link.ready() else "waiting",
                "reserved":link.capacity-link.available(7),"lih":link.lih,
                "remaining-bw-prios":",".join(str(link.available(p)) for p in range(8)),
                "hello-state":("disabled" if not link.hello_interval else "up" if link.ready() else "waiting"),
                "last-hello":f"{max(0,int(now-link.heard))}s" if link.heard else ""}
        for ident, session in self.sessions.items():
            item,flow = session.report(now)
            data["sessions"][ident] = item
            if flow:
                data["flows"].append(flow)
                if session.second.msg:
                    other = session.second.msg
                    reserved = min(session.second.until,session.second.resv_until)>now
                    data["flows"].append({**flow,".id":ident+"E","lsp-id":other["key"][4],
                        "recorded-route":",".join(session.second.downstream or other["record"]),
                        "out-labels":flow["out-labels"] if reserved else "",
                        "bw":other["rate"],"rsb":reserved,"resv":reserved,
                        "state":"reserved" if reserved else "pending",
                        "expires-after":max(0,int(min(session.second.until,session.second.resv_until or session.second.until)-now))})
                if session.trial.state:
                    trial = session.trial
                    data["flows"].append({**flow,".id":ident+"F","lsp-id":trial.state["key"][4],
                        "out-nexthop":trial.out.peer,"out-labels":"","recorded-route":"","bw":trial.state["rate"],
                        "rsb":False,"resv":False,"state":"pending","expires-after":max(0,int(trial.expires-now))})
        net.atomic(te.STATUS, json.dumps(data))

    def carrier(self,link,now):
        up = repair.carrier(link.dev)
        if link.carrier == up:
            return
        link.carrier = up
        link.restart_hello()
        for s in self.sessions.values():
            if link is s.out and up:
                s.next_path = now
            elif not up and s.state and link in (s.out,s.inbound):
                s.fail("Carrier lost on "+link.dev,now)
        if not up:
            self.reconcile_repairs()

    def reconcile_repairs(self):
        """Propagate standby loss or a label replacement before waiting on another packet."""
        for session in self.sessions.values():
            active = session.protection.active
            if not active:
                continue
            now = time.monotonic()
            try:
                available = session.protection.select(session, now, session.error, _install)
                if available and session.inbound and session.protection.active != active:
                    session.refresh_resv(now)
            except ERRORS:
                available = False
            if not available:
                session.stop("Bypass reservation or forwarding lost")

    def hello(self,link,now,msg=None):
        try:
            if link.hello(now,msg):
                return
        except OSError:
            link.restart_hello()
            link.next_hello = now + link.hello_interval
        for session in self.sessions.values():
            if link in (session.inbound,session.out) and session.state:
                session.fail("RSVP HELLO adjacency lost",now)
        self.reconcile_repairs()

    def poll(self):
        sockets = {p.sock:p for p in self.links.values()}
        ready = select.select([self.events.sock,*sockets],[],[],.25)[0]
        if self.events.sock in ready:
            changed = self.events.drain()
            for link in self.links.values():
                if changed is None or link.lih in changed:
                    self.carrier(link,time.monotonic())
            ready.remove(self.events.sock)
        for sock in ready:
            link = sockets[sock]
            for _ in range(16):
                try:
                    msg = link.receive()
                except OSError:
                    break
                except ValueError:
                    continue
                if not msg:
                    continue
                if msg["kind"] == wire.HELLO:
                    self.hello(link,time.monotonic(),msg)
                    continue
                if not link.ready():
                    continue
                for s in self.sessions.values():
                    if link not in (s.inbound,s.out,s.trial.out):
                        continue
                    try:
                        s.incoming(link,msg,time.monotonic())
                    except ERRORS as exc:
                        if (link is s.trial.out and s.trial.state and
                                (s.trial.state["key"]==msg["key"] or
                                 msg.get("additional",{}).get("key")==s.trial.state["key"])):
                            s.trial.abort(str(exc)[:160])
                        else:
                            s.fail(str(exc)[:160],time.monotonic())
                self.reconcile_repairs()

    def serve(self):
        te.RUN.mkdir(mode=0o700,parents=True,exist_ok=True)
        with provider.locked("network"):
            for marker in te.RUN.glob("route-*"):
                _clear(marker)
        bandwidth.recover()
        refresh = reporting = 0
        signal.signal(signal.SIGTERM, lambda *_: setattr(self,"exiting",True))
        try:
            while not self.exiting:
                now = time.monotonic()
                if now >= refresh:
                    with provider.locked("rsvp"):
                        tables = te.DB.load()
                    self.configure(tables,_addresses() if tables[te.PORT] else {})
                    now = time.monotonic()
                    refresh = now + 2
                for link in self.links.values():
                    self.hello(link,now)
                for session in self.sessions.values():
                    try:
                        # An earlier session might have blocked on a kernel route update.
                        session.tick(time.monotonic())
                    except ERRORS as exc:
                        session.fail(str(exc)[:160],time.monotonic())
                self.reconcile_repairs()
                if now >= reporting:
                    self.publish(now)
                    reporting = now + 1
                self.poll()
        finally:
            self.events.sock.close()
            for s in self.sessions.values():
                try:
                    s.stop()
                except ERRORS:
                    pass
            for link in self.links.values():
                link.sock.close()
            te.STATUS.unlink(missing_ok=True)


def supervise():
    """Hold the singleton lock and retract stale forwarding after child failure."""
    te.RUN.mkdir(mode=0o700,parents=True,exist_ok=True)
    stopping = []
    signal.signal(signal.SIGTERM,lambda *_: stopping.append(True))
    while not stopping:
        started = time.monotonic()
        child = subprocess.Popen([sys.executable,"-B",str(Path(__file__).resolve()),"--signal"],
                                 stdin=subprocess.DEVNULL,close_fds=True)
        try:
            while child.poll() is None and not stopping:
                time.sleep(1)
                try:
                    beat = float(json.loads(te.STATUS.read_text())["seen"])
                except (OSError,KeyError,ValueError):
                    beat = started
                if time.monotonic() - max(beat,started) > 15:
                    break
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            te.STATUS.unlink(missing_ok=True)
            with provider.locked("network"):
                for file in te.RUN.glob("route-*"):
                    try:
                        _clear(file)
                    except ERRORS:
                        # Preserve the journal so the next start retries.
                        continue
            bandwidth.recover()
        if not stopping:
            time.sleep(3)


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        supervise()
    elif sys.argv[1:] == ["--signal"]:
        Engine().serve()
