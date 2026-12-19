# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Receive kernel-accepted recursive DNS server options on explicitly trusted links."""
import ipaddress
import re
from pathlib import Path
import socket
import struct
import time

POLICY = Path("/run/openros-ra-dns-links")
RTM_NEWNDUSEROPT = 68
RTNLGRP_ND_USEROPT = 20


def links(row):
    value = row.get("ra-dns-interfaces", "none")
    if value == "none":
        return []
    from openros_ipv6 import _device
    names = [_device(dev) for dev in value.split(",")]
    if len(names) > 8 or len(set(names)) != len(names):
        raise ValueError("Choose up to eight different trusted interfaces or none")
    return [] if "dns" in row.get("ra-ignored-options", "").split(",") else names


def publish(row):
    from openros_storage import _write
    names = links(row)
    if not names:
        POLICY.unlink(missing_ok=True)
        return
    _write(POLICY, (("!search\n" if row.get("ra-use-search") else "")+"\n".join(names)).encode())
    POLICY.chmod(0o644)


def listener():
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
    try:
        s.bind((0, 1 << (RTNLGRP_ND_USEROPT - 1)))
        s.setblocking(False)
        return s
    except Exception:
        s.close()
        raise


def _search_names(data):
    """DNSSL uses uncompressed DNS labels followed by zero alignment padding."""
    names = []
    pos = 0
    while pos < len(data) and data[pos]:
        start = pos
        labels = []
        while pos<len(data) and data[pos]:
            n = data[pos]
            pos += 1
            label = data[pos:pos+n].lower()
            if not 1<=n<=63 or len(label)!=n or not re.fullmatch(rb"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",label):
                return []
            labels.append(label.decode("ascii"))
            pos += n
        if pos>=len(data) or pos-start>254 or len(names)>=16:
            return []
        names.append(".".join(labels))
        pos += 1
    return names if len(data)-pos<=7 and not any(data[pos:]) else []


def _options(frame):
    length, kind = struct.unpack_from("=IH", frame)
    if kind != RTM_NEWNDUSEROPT or not 32 <= length <= len(frame):
        return
    family, _, size, index, msg, code = struct.unpack_from("=BBHiBB", frame, 16)
    if family != socket.AF_INET6 or msg != 134 or code or size > length - 32 or index <= 0:
        return
    offset, stop = 32, 32 + size
    while offset + 8 <= stop:
        tag, units, _, lifetime = struct.unpack_from("!BBHI", frame, offset)
        end = offset + units * 8
        if not units or end > stop:
            return
        if tag == 25 and units >= 3 and units % 2:
            for pos in range(offset + 8, end, 16):
                addr = ipaddress.IPv6Address(frame[pos:pos+16])
                if not (addr.is_multicast or addr.is_unspecified or addr.is_loopback or addr.ipv4_mapped):
                    yield index, str(addr) + ("%" + str(index) if addr.is_link_local else ""), lifetime, False
        elif tag == 31 and units>=2:
            for suffix in _search_names(frame[offset+8:end]):
                yield index, suffix, lifetime, True
        offset = end


class Learned:
    """Only used under the resolver lock. A policy change drops the old leases."""
    def __init__(self):
        self.leases = {}
        self.domains = {}
        self.use_search = False
        self.revision = None
        self.names = []

    def current(self):
        try:
            st = POLICY.stat()
            if st.st_uid or st.st_mode & 0o022:
                raise ValueError
            rev = (st.st_ino, st.st_mtime_ns)
            if self.revision != rev:
                self.names = POLICY.read_text().splitlines()
                self.use_search = self.names[:1]==["!search"]
                if self.use_search:
                    self.names.pop(0)
                self.revision = rev
                self.leases.clear()
                self.domains.clear()
        except (OSError, ValueError):
            self.names, self.revision = [], None
            self.use_search = False
            self.leases.clear()
            self.domains.clear()
        self._expire(self.leases)
        self._expire(self.domains)
        return tuple(dict.fromkeys(addr for _, _, addr in self.leases))

    def _expire(self,table):
        now = time.monotonic()
        for key, until in list(table.items()):
            name, index, addr = key
            try:
                active = socket.if_nametoindex(name) == index
            except OSError:
                active = False
            if until <= now or not active:
                del table[key]

    def search(self):
        self.current()
        return list(dict.fromkeys(suffix for _,_,suffix in self.domains))

    def receive(self, sock):
        frame, sender = sock.recvfrom(65535)
        if sender[0] != 0:
            return
        self.current()
        if not self.names:
            return
        for index, addr, lifetime, is_domain in _options(frame):
            dev = socket.if_indextoname(index)
            if dev not in self.names:
                continue
            key = dev, index, addr
            table = self.domains if is_domain else self.leases
            if not lifetime:
                table.pop(key, None)
            elif len(table) < 16 or key in table:
                table[key] = time.monotonic() + lifetime
