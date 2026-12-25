# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Give an interface that is new, renamed or just turned on its queues and its place in the rules of the firewall and in
the entries of MPLS at once, and a link that connects again its addresses and routes.

The scheduler looks at both every half minute as well. That is too late for a tunnel, a session or a bridge that comes up
between two looks: until then what leaves through it is not shaped, and no rule for an interface list knows it. The kernel
tells about links by itself, so this waits for it and costs nothing until then. It holds no lock while it waits."""
import errno
from pathlib import Path
import socket
import syslog
import time

LINKS = Path("/sys/class/net")
# A change of many links is one look, and one that does not end is looked at in between.
QUIET, LATEST = 0.2, 0.8


def seen():
    """What queues and rules look at, of every interface. The kernel also tells about much that does not matter here."""
    found = set()
    for path in LINKS.iterdir():
        try:
            found.add((path.name, (path / "ifindex").read_text(), int((path / "flags").read_text(), 16) & 1,
                       (path / "master").resolve().name if (path / "master").exists() else ""))
        except (OSError, ValueError):
            continue
    return found


def work():
    import openros_firewall
    import openros_mpls
    import openros_ppp_follow
    import openros_ppp_names
    import openros_qos
    failed = []
    for step in (openros_ppp_names.settle, openros_ppp_follow.refresh, openros_firewall.refresh_interfaces, openros_qos.refresh, openros_mpls.refresh):
        try:
            step()
        except (OSError, ValueError, KeyError, TypeError) as failure:
            failed.append(f"{step.__module__}: {type(failure).__name__}")
    return failed


def listen():
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_CLOEXEC, socket.NETLINK_ROUTE)
    sock.bind((0, 1))
    return sock


def heard(sock, wait):
    """Whether the kernel said something within a time. What it said does not matter."""
    sock.settimeout(wait)
    try:
        return bool(sock.recv(65536))
    except TimeoutError:
        return False
    except OSError as failure:
        if failure.errno == errno.ENOBUFS:
            # Messages were lost, so there were some.
            return True
        raise


class Follower:
    def __init__(self, work=work, seen=seen):
        self.work, self.seen, self.known, self.warned = work, seen, None, None

    def look(self):
        now = self.seen()
        if now == self.known:
            return False
        self.known = now
        failed = self.work()
        if failed and (self.warned is None or time.monotonic() >= self.warned):
            syslog.syslog(syslog.LOG_WARNING, f"A changed interface did not get its queues or rules yet ({', '.join(failed)})")
            self.warned = time.monotonic() + 60
        return True

    def follow(self, sock):
        self.look()
        while True:
            heard(sock, None)
            until = time.monotonic() + LATEST
            while (left := until - time.monotonic()) > 0 and heard(sock, min(left, QUIET)):
                pass
            self.look()


def run():
    follower = Follower()
    while True:
        try:
            with listen() as sock:
                follower.follow(sock)
        except OSError:
            time.sleep(5)
