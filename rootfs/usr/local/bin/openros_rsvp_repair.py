# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Local IPv4 RSVP repair over an independently reserved suffix to the egress.

RouterOS-facing settings are in openros_rsvp. No bypass is inferred from a
learned label. The backup is explicitly authorized by name and its own
signaling policy. See RFC 4090 sections 4.3, 4.4 and 5 on protection flags.
"""
import socket
import struct
from pathlib import Path

import openros_rsvp_wire as wire


def carrier(dev):
    try:
        return (Path("/sys/class/net")/dev/"carrier").read_text().strip() == "1"
    except OSError:
        return False


class LinkEvents:
    """Kernel link notifications are wakeups only. Re-read local carrier."""
    def __init__(self):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
        self.sock.bind((0,1))  # RTMGRP_LINK
        self.sock.setblocking(False)

    def drain(self):
        indexes = set()
        for _ in range(16):
            try:
                data,_,flags,source = self.sock.recvmsg(65536)
            except BlockingIOError:
                break
            except OSError:
                return None
            if source[0]:
                continue
            if flags & socket.MSG_TRUNC:
                return None
            while len(data)>=16:
                length,kind = struct.unpack_from("=IH",data)
                if length<16 or length>len(data):
                    return None
                if kind in (16,17) and length>=32:  # RTM_NEWLINK, RTM_DELLINK
                    indexes.add(struct.unpack_from("=i",data,20)[0])
                data = data[(length+3)&~3:]
        return indexes


class Protection:
    def __init__(self,row):
        self.name = row.get("bypass-tunnel","") if row.get("secondary-standby") else ""
        self.backup = None
        self.count = 0
        self.last = ""
        self.clear()

    def clear(self):
        self.active = None
        self.recovery = None

    def path_sent(self, primary):
        if self.active:
            self.recovery = primary.out, primary.out.instance, primary.state["key"]

    def may_revert(self, primary):
        # A delayed RESV from before the failure must not immediately pull
        # forwarding off a live bypass. First send PATH on the new adjacency.
        return not self.active or (primary.out.ready() and self.recovery == (
            primary.out, primary.out.instance, primary.state["key"]))

    def eligible(self,primary,now):
        other = self.backup
        if not (self.name and primary.state and other and other.state and other.out and other.out.ready()
                and other.resv_until > now and other.label is not None and other.dst == primary.dst
                and other.out is not primary.out and other.out is not primary.inbound
                and other.rate >= primary.rate and other.out.owners.get(other.ident) is other
                and other.out.used.get(other.ident, -1) >= primary.state["rate"]
                and not other.protection.active
                and (primary.state.get("flags",0) & 1 or primary.state.get("fast"))):
            return False
        if primary.state.get("fast"):
            setup,hold,limit,_,bw,any_of,excluded,required = wire.PROTECTION.unpack(primary.state["fast"])
            # This implementation cannot verify the remote link colors of a
            # strict standby. Never advertise protection for unknown filters.
            if (any_of or excluded or required or len(other.hops)-1>limit
                    or round(bw*8)>other.rate or other.state["setup"]!=setup or other.state["holding"]!=hold):
                return False
        if primary.inbound and (not primary.inbound.ready() or primary.path_until <= now):
            return False
        # The first path is strict on both legs. Never send traffic back
        # through a recorded upstream node, even after a reconfiguration.
        if set(other.hops) & (set(primary.hops) | set(primary.rro)):
            return False
        return True

    def flags(self,primary,now):
        if not self.eligible(primary,now):
            return 0
        return 1 | (2 if self.active else 0) | (4 if primary.state.get("flags",0)&8 else 0)

    def select(self,primary,now,reason,install):
        if not self.eligible(primary,now):
            return False
        backup = self.backup
        via = (backup.out,backup.label)
        if self.active != via:
            install(primary.marker,primary.row,*via)
            if not self.active:
                self.count += 1
                self.last = reason
            self.active = via
        return True

    def report(self,primary,now):
        state = ("in-use" if self.active else "available" if self.eligible(primary,now)
                 else "waiting" if self.name else "disabled")
        return {"protection-state":state,"repair-count":self.count,"last-repair":self.last,
                "recovery-pending":bool(self.active and self.recovery)}
