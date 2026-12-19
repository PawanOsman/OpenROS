# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Two-filter SE sharing for merged final hops and same-path resizing."""
from collections import defaultdict
import random
import subprocess

import openros_rsvp_wire as wire

ERRORS = (ValueError,OSError,subprocess.SubprocessError)


def group(state, ident):
    if state and wire.style(state) == 18:
        return ("SE",*state["key"][:4],state["setup"],state["holding"],state["rate"])
    return ("FF",ident)


def reservations(link):
    groups = defaultdict(list)
    for ident,session in link.owners.items():
        groups[group(session.state,ident)].append(session)
    return groups


def available(link, priority, ident=None, request=None):
    if request is None and ident in link.owners:
        request = link.owners[ident].state
    exempt = group(request,ident) if ident is not None else None
    used = 0
    for key,owners in reservations(link).items():
        if key == exempt:
            continue
        if link.row.get("preemption") and owners[0].state["holding"] > priority:
            continue
        used += max(link.used[s.ident] for s in owners)
    return link.capacity-used


def victims(link,session):
    state, ident = session.state,session.ident
    priority = state["setup"]
    if any(other is not session and other.state["key"]==state["key"] for other in link.owners.values()):
        raise ValueError("Duplicate RSVP sender")
    if not link.ready() or state["rate"] > available(link,priority,ident,state):
        raise ValueError("Insufficient reservable bandwidth")
    need = state["rate"] - available(link,7,ident,state)
    result = []
    if need > 0:
        groups = sorted(reservations(link).items(),key=lambda g:g[1][0].state["holding"],reverse=True)
        for key,owners in groups:
            if key == group(state,ident) or owners[0].state["holding"] <= priority:
                continue
            # Displacing only one member of an SE reservation frees no bandwidth.
            result.extend(owners)
            need -= max(link.used[s.ident] for s in owners)
            if need <= 0:
                break
        if need > 0:
            raise ValueError("Insufficient preemptible bandwidth")
    return result


def compatible(one,two):
    return (wire.style(one)==wire.style(two)==18 and one["key"] != two["key"]
            and one["key"][:4]==two["key"][:4]
            and all(one[k]==two[k] for k in ("lih","recording","flags","setup","holding","hops","affinity","fast"))
            and (one["rate"]==two["rate"] or one["flags"]==4 and not one["fast"]))


class SecondFilter:
    def __init__(self):
        self.msg = None
        self.until = self.resv_until = self.next_path = 0
        self.downstream, self.out_records = (), {}

    def rate(self,s):
        if self.msg and self.resv_until:
            return max(s.state["rate"],self.msg["rate"])
        return s.state["rate"]

    def _send(self,s,now):
        link = s.out
        record = (link.local,*self.msg["record"]) if self.msg["recording"] else ()
        link.send(wire.PATH,self.msg,hops=s.hops,record=record,details=self.msg["details"])
        self.next_path = now+link.interval*random.uniform(.75,1.25)

    def accept(self,s,msg,now):
        if (not s.row.get("shared-explicit") or not compatible(s.state,msg)
                or s.resv_until<=now or s.blockade_until>now
                or self.msg and (self.msg["key"]!=msg["key"] or self.msg["rate"]!=msg["rate"])):
            return False
        if s.role=="transit":
            # Sharing an identical downstream path needs no second LFIB
            # entry. Mixing it with another incoming branch would require
            # three filters. Never preempt to obtain a tentative increase.
            link = s.out
            if (not link or not link.ready() or msg["flags"]!=4 or msg["fast"]
                    or s.protection.name or link.owners.get(s.ident) is not s
                    or link.local in msg["record"] or msg["rate"]>link.available(7,s.ident)
                    or any(x is not s and x.state["key"][:4]==msg["key"][:4] for x in link.owners.values())):
                return False
        self.msg = msg
        self.until = now+s.inbound.lifetime*msg["interval"]
        if s.role=="egress":
            self.resv_until = self.until
        else:
            try:
                self._send(s,now)
            except ERRORS:
                self.remove(s,msg["key"],now)
                return False
        return True

    def receive(self,s,filters,now):
        """Consume only a confirmed SE pair on our common downstream link."""
        if not self.msg or not s.out:
            return False
        keys = {m["key"] for m in filters}
        if keys != {s.state["key"],self.msg["key"]}:
            return False
        first = next(m for m in filters if m["key"]==s.state["key"])
        link = s.out
        if first["lih"]!=link.lih or first["style"]!=18:
            return True
        rate = max(s.state["rate"],self.msg["rate"])
        if (not link.ready() or s.resv_until <= now or self.until <= now
                or rate > link.available(7,s.ident) or first["rate"] != rate
                or any(m["label"]!=s.label or link.local in m["record"] for m in filters)):
            self.reject(s,now,1,2)
            return True
        link.used[s.ident] = rate
        self.resv_until = s.resv_until = now + link.lifetime*first["interval"]
        s.downstream,s.out_records = first["record"],first["details"]
        second = next(m for m in filters if m["key"] == self.msg["key"])
        self.downstream,self.out_records = second["record"],second["details"]
        s.refresh_resv(now)
        return True

    def withdraw(self,s,msg,now):
        """A downstream ResvTear for one SE filter need not release its sibling."""
        link = s.out
        if (not self.msg or not s.state or not link or not s.inbound or s.role != "transit"
                or msg["kind"] != wire.RESV_TEAR or msg["lih"] != link.lih or msg["style"] != 18
                or msg["key"] not in (s.state["key"], self.msg["key"])
                or min(self.until,self.resv_until,s.path_until,s.resv_until) <= now
                or not link.ready() or not s.inbound.ready() or s.label is None
                or link.owners.get(s.ident) is not s or link.used.get(s.ident) != self.rate(s)
                or s.protection.active):
            return False
        # Both senders were confirmed on the same outgoing label. Keep the
        # existing LFIB entry and reduce the merged charge to the survivor.
        withdrawn = s.state if s.state["key"] == msg["key"] else self.msg
        if not self.remove(s, withdrawn["key"], now):
            return False
        try:
            s.inbound.send(wire.RESV_TEAR,withdrawn,lih=withdrawn["lih"])
        except ERRORS:
            # The retired sender cannot refresh its reservation. Let its
            # upstream soft state expire without releasing the other sender.
            pass
        s.refresh_resv(now)
        return True

    def reject(self,s,now,code,value):
        try:
            s.reject_path(self.msg,code,value)
        except ERRORS:
            pass
        self.remove(s,self.msg["key"],now)

    def remove(self,s,key,now):
        """Drop one sender, promoting the survivor without an upstream tear."""
        if not self.msg:
            return False
        if self.msg["key"]==key:
            old = self.msg
        elif s.state["key"]==key and min(self.until,self.resv_until)>now:
            old,s.state = s.state,self.msg
            s.path_until,s.resv_until = self.until,self.resv_until
            s.rro,s.in_records = s.state["record"],s.state["details"]
            s.downstream,s.out_records = self.downstream,self.out_records
            s.upstream_lih = s.state["lih"]
            s.next_path = now
        else:
            return False
        s.retire(old,now)
        if s.out:
            if s.out.owners.get(s.ident) is s:
                s.out.used[s.ident] = s.state["rate"]
            try:
                s.out.send(wire.PATH_TEAR,old)
            except ERRORS:
                pass
        self.__init__()
        s.next_resv = now
        return True

    def expire(self,s,now):
        if self.msg and (self.until<=now or self.resv_until and self.resv_until<=now):
            self.remove(s,self.msg["key"],now)
        if self.msg and s.path_until<=now:
            self.remove(s,s.state["key"],now)
        if self.msg and s.out and now>=self.next_path:
            try:
                self._send(s,now)
            except ERRORS:
                self.reject(s,now,24,5)

    def descriptor(self):
        return self.msg["key"][4] if self.msg and self.resv_until else None
