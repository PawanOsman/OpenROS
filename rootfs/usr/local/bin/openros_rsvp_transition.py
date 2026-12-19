# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""IPv4 RSVP make-before-break (RFC 3209 sections 2.5 and 4.6).

The installed reservation stays in the ordinary Session. A trial owns no
kernel entry, has an independent sender template, and cannot withdraw the
working LSP. Route changes may share the final link. Bandwidth changes
share the complete ERO, using a merged SE FLOWSPEC until the old tear.
"""
import random
import subprocess
import time

import openros_rsvp as te
import openros_rsvp_wire as wire

ERRORS = (ValueError, OSError, subprocess.SubprocessError)


class Transition:
    def __init__(self):
        self.out = self.state = None
        self.result = ""
        self.retry_at = 0
        self.resizing = False
        self.meter = None
        self.owner = None

    def abort(self, reason):
        link, state = self.out, self.state
        self.out = self.state = None
        self.result = reason
        if self.meter:
            self.meter.last = reason
        self.meter = None
        self.resizing = False
        if link and state:
            if self.owner:
                self.owner.retire(state,time.monotonic())
            self.owner = None
            try:
                link.send(wire.PATH_TEAR,state)
            except ERRORS:
                pass  # Soft state expires if the link is gone.

    def _send(self,now):
        if not self.out.ready() or self.out.instance != self.adjacency:
            raise ValueError("Replacement link unavailable")
        record = (self.out.local,) if self.state["recording"] else ()
        self.out.send(wire.PATH,self.state,hops=self.state["hops"],record=record)
        self.next_path = now + self.out.interval * random.uniform(.75,1.25)

    def request(self,s,index,now):
        if self.out:
            return
        self.retry_at = now + s.retry
        try:
            path, link, seq = s.resolve(index)
            if s.hops == seq:
                desired = wire.wire_rate(te.rate(s.row["bandwidth"]))
                if index==s.choice and s.rate!=desired and not (s.meter and s.meter.auto):
                    self.resize(s,desired,now)
                    return
                self.result = "Selected route already active"
                return
            if not link or not link.ready():
                raise ValueError("Replacement first hop unavailable")
            overlap = set(seq).intersection(s.hops)
            if s.out is link or (overlap and not (seq[-1] == s.hops[-1] and
                    len(overlap)==1 and min(len(seq),len(s.hops))>=2)):
                raise ValueError("Only the final link may be shared during replacement")
            if s.rate > link.available(7) or s.ident in link.owners:
                raise ValueError("Replacement needs free capacity on its first link")
            self.path,self.index = path,index
            self.state = s.descriptor(path,seq)
            self.owner = s
            self.out = link
            self.adjacency = link.instance
            self.expires = now + s.retry
            self.generation = s.ted.generation
            self._send(now)
            self.result = "Awaiting replacement reservation"
        except ERRORS as exc:
            self.abort(str(exc)[:160])

    def resize(self,s,rate,now):
        if self.out or rate == s.rate:
            return
        self.meter = s.meter
        try:
            if (not s.state or not s.out or s.resv_until <= now or not s.out.ready()
                    or not s.row.get("make-before-break") or s.state.get("flags",0) != 4
                    or s.out.owners.get(s.ident) is not s):
                raise ValueError("Bandwidth replacement requires an active unprotected SE path")
            path,link,seq = s.resolve(s.choice,rate)
            if link is not s.out or seq != s.hops:
                raise ValueError("Reoptimize the changed path before resizing")
            if rate > link.available(7,s.ident):
                raise ValueError("Insufficient free capacity for bandwidth replacement")
            self.resizing = True
            self.path,self.index = path,s.choice
            self.state = {**s.descriptor(path,seq),"rate":rate}
            self.owner = s
            self.out = link
            self.adjacency = link.instance
            self.expires = now+s.retry
            self.generation = s.ted.generation
            self._send(now)
            self.result = "Awaiting shared reservation at "+str(rate)+" bit/s"
        except ERRORS as exc:
            self.abort(str(exc)[:160])

    def tick(self,s,now):
        if not self.out:
            return
        if (not self.out.ready() or self.out.instance != self.adjacency or now >= self.expires or s.resv_until <= now
                or s.links.get(self.out.dev) is not self.out):
            self.abort("Replacement timeout or adjacency lost")
            return
        try:
            if now >= self.next_path:
                self._send(now)
        except ERRORS as exc:
            self.abort(str(exc)[:160])

    def receive(self,s,msg,now,install,filters=()):
        link, state = self.out,self.state
        if not state or msg["key"] != state["key"]:
            return
        if link.instance != self.adjacency:
            self.abort("Replacement adjacency restarted")
            return
        if msg["kind"] == wire.PATH_ERR:
            node,code,value = msg["error"]
            self.abort(f"{wire.PATH_ERRORS[code,value]} at {node}")
            return
        if msg.get("lih") != link.lih or msg.get("style") != wire.style(state):
            return
        if msg["kind"] == wire.RESV_TEAR:
            self.abort("Replacement withdrawn")
            return
        if msg["kind"] != wire.RESV or link.local in msg["record"]:
            return
        if self.resizing:
            # Receiving only the new filter could mean the old reservation
            # has disappeared. Never infer a successful SE merge from it.
            if not s.state or len(filters)!=2 or {f["key"] for f in filters}!={state["key"],s.state["key"]}:
                return
            if (msg["rate"] != max(s.rate,state["rate"])
                    or any(f["label"] != s.label or link.local in f["record"] for f in filters)):
                self.abort("Replacement requires the merged rate and the existing common label")
                return
        elif msg["rate"] != state["rate"]:
            return
        # Recheck the topology and both lifetimes after the signaling round trip.
        try:
            if (not s.state or s.resv_until <= now or now >= self.expires or not link.ready()
                    or (link.owners.get(s.ident) is not s if self.resizing else s.ident in link.owners)
                    or link.available(7,s.ident if self.resizing else None) < state["rate"]
                    or s.resolve(self.index,state["rate"])[1:] != (link,state["hops"])):
                raise ValueError("Replacement no longer admissible")
            install(s.marker,s.row,link,msg["label"])
        except ERRORS as exc:
            self.abort(str(exc)[:160])
            return
        old, previous = s.out, s.state
        s.retire(previous,now)
        link.used[s.ident],link.owners[s.ident] = state["rate"],s
        s.out,s.state,s.hops,s.choice = link,state,state["hops"],self.index
        s.rate = state["rate"]
        s.active_path,s.label = self.path["name"],msg["label"]
        s.downstream,s.out_records = msg["record"],msg["details"]
        s.since,s.error,s.next_path = now,"",now
        s.resv_until = now + link.lifetime * msg["interval"]
        interval = te.timer(self.path.get("reoptimize-interval","")) if self.path["use-cspf"] else 0
        s.recheck = now + interval if interval else 0
        s.generation = self.generation
        self.out = self.state = None
        self.owner = None
        self.result = "Reserved "+str(s.rate)+" bit/s" if self.resizing else "Switched to " + s.active_path
        if self.meter:
            self.meter.last = self.result
        self.meter = None
        self.resizing = False
        self.retry_at = now + s.retry
        if old is not link:
            old.used.pop(s.ident,None)
            old.owners.pop(s.ident,None)
        try:
            old.send(wire.PATH_TEAR,previous)
        except ERRORS:
            self.result += " (old path awaiting expiry)"

    def report(self):
        result = {"last-reoptimization":self.result}
        if self.state:
            result.update({"secondary-pending" if self.index else "primary-pending":self.path["name"],
                           "pending-lsp-id":self.state["key"][4],"pending-bw":self.state["rate"],
                           "pending-hops":",".join(self.state["hops"])})
        return result
