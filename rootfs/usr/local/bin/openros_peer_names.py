# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Look up the host names of WireGuard peers.

The kernel knows addresses only, and wg waits for the name while the router still starts and has no DNS server. A peer
is therefore set without its endpoint, and the scheduler adds the address as soon as there is one. When the other side is
silent for longer than a session lasts, the name may have another address now, so it is looked up again."""
import fcntl
import ipaddress
from pathlib import Path
import socket
import syslog
import time

import openros_network as net

LOCK = Path("/run/openros-network.lock")
# After this many seconds without a new handshake a session is over. A peer that sends has made a new one long before.
SILENT = 180
AGAIN = (1, 2, 5, 10, 30)


def host_name(peer):
    """(name, port) of a peer that is called by a name, or None."""
    host, _, port = str(peer.get("endpoint", "")).rpartition(":")
    if not host or host.startswith("[") or peer.get("responder") == "true":
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host, int(port)
    return None


def wanted(config):
    return {(peer["interface"], peer["public-key"]): name for peer in config["peers"].values() if (name := host_name(peer))}


def states():
    """{(interface, public key): (endpoint, time of the last handshake)} of the peers that run."""
    found = {}
    for line in net.command("wg", "show", "all", "dump").splitlines():
        parts = line.split("\t")
        if len(parts) == 9:
            found[parts[0], parts[1]] = parts[3], int(parts[5])
    return found


def look_up(host, port):
    try:
        address = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0][4]
    except (OSError, UnicodeError):
        return None
    return f"[{address[0]}]:{port}" if ":" in address[0] else f"{address[0]}:{port}"


def call(which, name, endpoint):
    """Give a peer its address, unless it was changed meanwhile. wg would add one that is gone."""
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if wanted(net.load()).get(which) == name:
            net.command("wg", "set", which[0], "peer", which[1], "endpoint", endpoint)


class Names:
    def __init__(self, load=net.load, states=states, look_up=look_up, call=call, clock=time.time):
        self.load, self.states, self.look_up, self.call, self.clock = load, states, look_up, call, clock
        self.stamp, self.peers = None, {}
        self.next, self.tries = {}, {}

    def read(self):
        """The settings are read again only when they changed."""
        try:
            info = net.STATE.stat()
            stamp = info.st_ino, info.st_mtime_ns, info.st_size
        except FileNotFoundError:
            stamp = None
        if stamp != self.stamp:
            peers = wanted(self.load())
            for which in [which for which in self.next if peers.get(which) != self.peers.get(which)]:
                del self.next[which]
                self.tries.pop(which, None)
            self.stamp, self.peers = stamp, peers

    def look(self):
        self.read()
        now = self.clock()
        due = [which for which in self.peers if self.next.get(which, 0) <= now]
        if not due:
            return
        running = self.states()
        for which in due:
            endpoint, shaken = running.get(which, (None, 0))
            if endpoint is None:
                # The interface is not there or is turned off.
                self.next[which] = now + 5
                continue
            if endpoint != "(none)" and now - shaken < SILENT:
                self.next[which], self.tries[which] = now + 30, 0
                continue
            found = self.look_up(*self.peers[which])
            if found and found != endpoint:
                self.call(which, self.peers[which], found)
            tries = self.tries.get(which, 0)
            # An address was found, so the other side has half a minute to answer.
            self.next[which] = self.clock() + (AGAIN[-1] if found else AGAIN[min(tries, len(AGAIN) - 1)])
            self.tries[which] = 0 if found else tries + 1


def run():
    names, warned = Names(), None
    while True:
        try:
            names.look()
        except (OSError, ValueError, KeyError) as failure:
            if warned is None or time.monotonic() >= warned:
                syslog.syslog(syslog.LOG_WARNING, f"The host names of WireGuard peers could not be looked up ({type(failure).__name__})")
                warned = time.monotonic() + 600
        time.sleep(1)
