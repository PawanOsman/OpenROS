# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Signing in with a password, for every service that takes the accounts of /user and is not WinBox.

FTP and Telnet send the password over a network that others can read along. An address that gives them wrong passwords
has to wait, and both services count together. The count is in memory of the router only. The API, REST and the web
interface ask seat() instead.
"""
import fcntl
import hmac
import ipaddress
import json
import os
from pathlib import Path
import syslog
import threading
import time

import openros_accounts
import openros_system_accounts as accounts

COUNTS = Path("/run/openros-sign-in.json")
# Wrong passwords in one connection, and of one address before it has to wait.
TRIES, FAILURES, PAUSE = 3, 6, 600
ADDRESSES = 4096
# Before the sign-in: the bytes of one connection, the connections of one address and those of a service.
BEFORE, EACH, ALL = 4096, 3, 10
VERIFYING, PLACING = threading.Lock(), threading.Lock()
PLACES, SAID = {}, [None]


def say(level, text):
    # The log takes the topic from the first word. A name is what a stranger typed, so it is cleaned.
    syslog.syslog(level, "account: " + "".join(c if c.isprintable() else "?" for c in text)[:300])


class Place:
    """A connection that has not signed in yet. There are few places for those, so that a stranger who only connects
    does not take all sessions of a service. held: whether this one got a place."""

    def __init__(self, address):
        self.address, now = address, time.monotonic()
        with PLACING:
            self.held = sum(PLACES.values()) < ALL and PLACES.get(address, 0) < EACH
            if self.held:
                PLACES[address] = PLACES.get(address, 0) + 1
            quiet = self.held or SAID[0] is not None and now - SAID[0] < 60
            if not quiet:
                SAID[0] = now
        if not quiet:
            say(syslog.LOG_WARNING, f"too many connections wait for a sign-in, one from {address} was closed")

    def leave(self):
        with PLACING:
            if self.held:
                self.held = False
                PLACES[self.address] -= 1
                if not PLACES[self.address]:
                    del PLACES[self.address]


def _counts(change=None):
    """The failures by address, each with its count and the end of the waiting time. change: what to do with them."""
    fd = os.open(COUNTS, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "r+") as file:
        fcntl.flock(file, fcntl.LOCK_EX)
        now = time.clock_gettime(time.CLOCK_BOOTTIME)
        try:
            found = {address: (count, until) for address, (count, until) in json.load(file).items() if until > now}
        except (ValueError, TypeError, AttributeError):
            found = {}
        if change:
            change(found, now)
            file.seek(0)
            file.write(json.dumps(dict(list(found.items())[-ADDRESSES:])))
            file.truncate()
        return found


def barred(address):
    return _counts().get(address, (0, 0))[0] >= FAILURES


def failed(name, address, via):
    """Note a wrong password. Returns whether the address has to wait now."""
    def add(found, now):
        # The latest one goes to the end. The first ones leave when there are too many.
        found[address] = found.pop(address, (0, 0))[0] + 1, now + PAUSE
    count = _counts(add)[address][0]
    refused(name, address, via)
    if count == FAILURES:
        say(syslog.LOG_WARNING, f"ftp and telnet take no sign-in from {address} for {PAUSE // 60} minutes, there were {FAILURES} failures")
    return count >= FAILURES


def cleared(address):
    if address in _counts():
        _counts(lambda found, now: found.pop(address, None))


def allowed(name, address, policy):
    """The record and the policies of an account that may use a service from an address, or None."""
    data = openros_accounts.records()
    record = data.get(name) if name != accounts.GROUPS else None
    if not isinstance(record, dict) or not record.get("salt") or record.get("disabled") or record.get("expired"):
        return None
    policies = accounts.held(name, data)
    source = ipaddress.ip_address(address)
    networks = [ipaddress.ip_network(net) for net in (record.get("address") or "").split(",") if net]
    if policy not in policies or networks and not any(source.version == net.version and source in net for net in networks):
        return None
    return record, policies


def proved(name, password, found):
    """Whether the password is the one of an account that allowed() found. Any other name takes as long."""
    record = found[0] if found else {}
    if len(password) > 256:
        return False
    try:
        with VERIFYING:
            result = openros_accounts.verifier(name, password, record.get("salt") or "00" * 16)["xg"]
    except (ValueError, UnicodeError):
        return False
    return bool(found) and hmac.compare_digest(result, record.get("xg", ""))


class Seat:
    """An account that gave its password to the API, REST or the web interface. It holds a place there until the
    password, the account or its rights change."""

    def __init__(self, name, address, policy, proof):
        self.name, self.address, self.policy, self.proof = name, address, policy, proof

    def lasts(self, address=None):
        if self.name == accounts.ADMIN:
            from openros_management import account_revision
            return account_revision() == self.proof
        found = allowed(self.name, address or self.address, self.policy)
        return found is not None and found[0].get("xg") == self.proof


def seat(name, password, address, policy):
    """The seat of who gives this name and password to a service, None when that is wrong or not allowed. policy: what the
    group needs for the service. A name that nobody has takes as long as a wrong password."""
    from openros_management import account_revision, verify_password
    # The administrator of the router and of its Linux are one.
    name, password = accounts.ADMIN if name == "root" else str(name or "")[:64], str(password or "")
    if name == accounts.ADMIN:
        proof = account_revision()
        if proof is not None and verify_password("root", password):
            return Seat(name, address, policy, proof)
    else:
        found = allowed(name, address, policy)
        if proved(name, password, found):
            return Seat(name, address, policy, found[0]["xg"])
    return None


def refused(name, address, via):
    say(syslog.LOG_WARNING, f"login failure for user {str(name or '')[:64]} from {address} via {via}")


class Visit:
    """A session of an account, which ends with the account, its rights, its password or its row in /user active."""

    def __init__(self, name, address, via, found, still=lambda policies: True):
        self.name, self.address, self.via, self.still = name, address, via, still
        self.proof, self.policies, self.seen = found[0].get("xg"), found[1], time.monotonic()
        cleared(address)
        self.entry = accounts.enter(via, name, address)
        say(syslog.LOG_INFO, f"user {name} logged in from {address} via {via}")

    def lasts(self, now=False):
        """Whether the session goes on. It asks for the rights at most once a second, unless they are needed now."""
        if self.entry is not None and not self.entry.exists():
            return False
        if now or time.monotonic() - self.seen >= 1:
            found = allowed(self.name, self.address, self.via)
            if found is None or found[0].get("xg") != self.proof or not self.still(found[1]):
                return False
            self.policies, self.seen = found[1], time.monotonic()
        return True

    def leave(self):
        if self.entry is not None:
            self.entry.unlink(missing_ok=True)
        say(syslog.LOG_INFO, f"user {self.name} logged out from {self.address} via {self.via}")
