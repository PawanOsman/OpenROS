# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Look at the routing templates again when something they name has changed.

A template can name a network, an interface list or an address list, and what is behind the name changes with every
address, link, lease or list entry, whoever makes the change. The kernel tells about addresses and links itself, and
the lists are in files, with those that Detect Internet fills in two of its own. Nothing here holds a lock while it waits, so a change is never held up by it.
"""
from __future__ import annotations

import ctypes
import errno
import socket
import struct
import syslog
import time

import openros_firewall
import openros_ipv6
import openros_routing_detect
import openros_rsvp
import openros_sections

GROUPS = 0x1 | 0x10 | 0x100 | 0x40 | 0x400  # links, IPv4 addresses, IPv6 addresses, IPv4 routes, IPv6 routes
SO_ATTACH_FILTER = 26
QUIET, LATEST = 0.5, 3.0


def _rematch():
    import openros_interfaces
    import openros_redundancy
    from openros_engine import WRITE_LOCK
    from openros_routing import rematch
    from openros_safemode import consistent
    with consistent(), WRITE_LOCK:
        openros_interfaces.new_ports()
        rematch()
        openros_redundancy.follow()


def _sieve(origins=(4, 16, 248)):
    """A filter for the socket. Of the messages about routes it lets those about static, DHCP and VPN routes pass only,
    as a routing protocol can change thousands of its own in a second. Byte 4 is the kind and 21 the origin of a route."""
    load, equal, answer = 0x30, 0x15, 0x06
    # The two numbers in the middle say how many steps to leave out when a test holds, and when it does not.
    steps = [(load, 0, 0, 4), (equal, 1, 0, 24), (equal, 0, len(origins) + 2, 25), (load, 0, 0, 21),
             *((equal, len(origins) - place, 0, origin) for place, origin in enumerate(origins)),
             (answer, 0, 0, 0), (answer, 0, 0, 0xffffffff)]
    return b"".join(struct.pack("=HBBI", *step) for step in steps), len(steps)


def _listen():
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_CLOEXEC, socket.NETLINK_ROUTE)
    code, count = _sieve()
    held = ctypes.create_string_buffer(code, len(code))
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, struct.pack("HP", count, ctypes.addressof(held)))
    sock.setblocking(False)
    sock.bind((0, GROUPS))
    return sock


class Follower:
    def __init__(self, work=_rematch, listen=_listen, clock=time.monotonic):
        self.work, self.listen, self.clock = work, listen, clock
        self.sock, self.task, self.warned = None, None, None
        self.stamps = self._stamps()
        # What happened before this began is not known, so the first look needs no event.
        self.first = self.last = clock()

    def _stamps(self):
        found = []
        detect = openros_routing_detect
        for path in (openros_sections.STORE, openros_firewall.STATE, openros_ipv6.STATE, openros_rsvp.DB.path, detect.CACHE, detect.DB.path):
            try:
                info = path.stat()
                found.append((info.st_mtime_ns, info.st_ino, info.st_size))
            except OSError:
                found.append(None)
        return found

    def _heard(self):
        """Whether the kernel said something. What it said does not matter, the hook compares for itself."""
        if self.sock is None:
            self.sock = self.listen()
            return True
        heard = False
        while True:
            try:
                self.sock.recv(65536)
                heard = True
            except BlockingIOError:
                return heard
            except OSError as exc:
                if exc.errno != errno.ENOBUFS:
                    self.sock.close()
                    self.sock = None
                    return True
                heard = True  # Messages were lost, so there were some.

    def poll(self, pool):
        now, stamps = self.clock(), self._stamps()
        if self._heard() or stamps != self.stamps:
            self.first, self.last, self.stamps = now if self.first is None else self.first, now, stamps
        if self.task is not None:
            if not self.task.done():
                return
            failure, self.task = self.task.exception(), None
            if failure and (self.warned is None or now >= self.warned):
                syslog.syslog(syslog.LOG_WARNING, f"Routing templates were not matched again ({type(failure).__name__})")
                self.warned = now + 60
        if self.first is not None and (now - self.last >= QUIET or now - self.first >= LATEST):
            self.first = None
            self.task = pool.submit(self.work)
