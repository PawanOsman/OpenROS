# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Tunnels that call their other end by a DNS name.

The settings keep the name as it was written. Nobody who changes, lists or starts a tunnel looks it up, because a DNS server
may answer late or not at all. They take the address that was found last from a file in /run, and a tunnel whose name has
none yet waits. The scheduler looks the names up, tries again until there is an answer, and tells the tunnels when an
address moved.

A tunnel with an ipsec-secret must not send anything in the clear while it moves. Its new address is protected first, then
the tunnel goes there, and the protection of the former address ends last."""
from concurrent.futures import ThreadPoolExecutor
import fcntl
import hashlib
import importlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import syslog
import tempfile
import time

ETC = Path("/etc/openros")
FILE = Path("/run/openros-names.json")
TROUBLE = Path("/run/openros-names-trouble.json")
NAME = re.compile(r"(?=.{1,253}\.?$)(?!-)[A-Za-z0-9_-]{1,63}(?:\.(?!-)[A-Za-z0-9_-]{1,63})*\.?")
# The settings with such tunnels and the module that applies them. The one that protects the others comes first.
USERS = (("ipsec.json", "openros_ipsec"), ("network.json", "openros_interfaces"), ("eoip.json", "openros_eoip"),
         ("routing-l2tp.json", "openros_routing_l2tp"), ("l2tp.json", "openros_l2tp"), ("ovpn.json", "openros_ovpn"),
         ("routing-sstp.json", "openros_routing_sstp"), ("ppp-tunnels.json", "openros_ppp_tunnels"),
         ("pppoe.json", "openros_pppoe"), ("lines.json", "openros_lines"))
GUARD = "openros_ipsec"
# Seconds until the next look at a name that has an address, and at one that has none.
EVERY, AGAIN = 30, (1, 2, 5, 10, 30)
# So long the former address of a tunnel stays protected.
SETTLE = 10
# So long the address of a name is kept that no tunnel has any more. A tunnel that gets another name is off for a moment.
KEEP = 60
ERRORS = (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError)


# ---- for the modules of the tunnels ----
def is_name(value):
    """Whether a value is a DNS name. A mistyped address, such as 10.0.0.300, is none."""
    return isinstance(value, str) and NAME.fullmatch(value) is not None and not value.rstrip(".").rpartition(".")[2].isdecimal()


def checked(value):
    if not is_name(value):
        raise ValueError(f"{value} is neither an address nor a DNS name")
    return value


def _key(name, family):
    return f"{name.lower().rstrip('.')}/{family}"


_seen = {}


def _load(file):
    try:
        info = file.stat()
        stamp = info.st_ino, info.st_mtime_ns, info.st_size
        if _seen.get(file, (None,))[0] != stamp:
            _seen[file] = stamp, json.loads(file.read_text())
        return _seen[file][1]
    except (OSError, ValueError):
        return {}


def _save(file, data):
    fd, temporary = tempfile.mkstemp(prefix=f".{file.name}.", dir=file.parent)
    try:
        with os.fdopen(fd, "w") as out:
            json.dump(data, out)
        os.replace(temporary, file)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def current(value, family=4):
    """The address of the other end: value itself, or what was found for the name. None while there is nothing.

    family: 4, 6, or 0 for a tunnel that takes both. That one prefers IPv4."""
    if not is_name(value):
        return value
    return _load(FILE).get(_key(value, family), {}).get("now")


def former(value, family=4):
    """The other address of a name that is just moving: the next one, and then the one before."""
    return _load(FILE).get(_key(value, family), {}).get("other") if is_name(value) else None


def nowhere(dev, family=4):
    """An address for the device of a tunnel that has none yet. The kernel sends nothing to it and takes nothing from it."""
    a, b, c = hashlib.sha256(dev.encode()).digest()[:3]
    return f"127.{a | 128}.{b}.{c % 254 + 1}" if family == 4 else f"fe80::{a << 8 | b:x}:{c + 1:x}"


def place(dev, value, family=4):
    """The address that the kernel gets for the other end."""
    return str(ipaddress.ip_address(current(value, family) or nowhere(dev, family)))


def why(value, family=4, item=None):
    """What keeps a tunnel from running, in words, or None. item: the name that tell() knows it by."""
    if is_name(value) and current(value, family) is None:
        return f"the address of {value} is not known yet"
    return _load(TROUBLE).get(item)


def tell(item, text=None):
    """Keep in words why a tunnel cannot use the address of its name. Without text there is no trouble any more."""
    if _load(TROUBLE).get(item) == text:
        return
    with TROUBLE.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        table = {key: old for key, old in _load(TROUBLE).items() if key != item}
        _save(TROUBLE, {**table, item: text} if text else table)


def failed(item, failure, otherwise="its program does not start"):
    """Keep why a tunnel did not start. Only the text of our own refusals is fit to be shown."""
    text = str(failure) if isinstance(failure, ValueError) and str(failure) else otherwise
    tell(item, text if text[1:2].isupper() else text[0].lower() + text[1:])


# ---- for the scheduler ----
def usable(address):
    found = ipaddress.ip_address(address)
    return not (found.is_unspecified or found.is_loopback or found.is_link_local or found.is_multicast or found.is_reserved)


def look_up(name, family):
    from openros_firewall import _lookup
    for version in (family,) if family else (4, 6):
        found = [address for address in _lookup(name.lower().rstrip("."), version) if usable(address)]
        if found:
            return found
    return []


def _statics():
    """The addresses in the router's own DNS table, which count from the moment they are there."""
    from openros_network import load
    found = {}
    for row in load().get("dns-static", {}).values():
        if row.get("type") in ("A", "AAAA") and not row.get("disabled") and row.get("name"):
            found.setdefault(row["name"].lower(), set()).add(row.get("address"))
    return found


def _stamp(path):
    try:
        info = path.stat()
        return info.st_ino, info.st_mtime_ns, info.st_size
    except FileNotFoundError:
        return None


class Names:
    """One look a second. A slow DNS server keeps neither the other names nor anything else waiting."""

    def __init__(self, users=USERS, look_up=look_up, statics=_statics, load=importlib.import_module, clock=time.monotonic,
                 submit=None, log=None):
        self.users, self.look_up, self.statics, self.load, self.clock = users, look_up, statics, load, clock
        self.submit = submit or ThreadPoolExecutor(8, thread_name_prefix="names").submit
        self.log = log or (lambda text: syslog.syslog(syslog.LOG_WARNING, text))
        self.stamps, self.wanted, self.fixed, self.unread, self.unused = {}, {}, {}, set(), {}
        self.asked, self.next, self.tries = {}, {}, {}
        # Who has to apply an address: {module: (when, how often it failed)}.
        self.due, self.said = {}, {}
        self.table = {key: dict(entry) for key, entry in _load(FILE).items()}
        self.moved = {key: clock() for key, entry in self.table.items() if entry.get("other")}

    def look(self):
        self.read()
        self.ask()
        self.answers()
        self.follow()
        self.rest()

    def read(self):
        """The names in the settings, which are read again only when they changed."""
        for file, module in self.users:
            stamp = _stamp(ETC / file)
            if file in self.stamps and stamp == self.stamps[file]:
                continue
            names = {}
            if stamp is not None:
                try:
                    names = {_key(*item): item for item in self.load(module).called()}
                except ERRORS as failure:
                    self.report(module, "could not be read", failure)
                    self.unread.add(module)
                    continue
            self.unread.discard(module)
            if names or self.wanted.get(module) or stamp and hasattr(self.load(module), "REDIAL"):
                self.due[module] = 0, 0
            self.stamps[file], self.wanted[module] = stamp, names
            if file == "network.json" and stamp is not None:
                self.fresh()
        if self.unread:
            # Nobody knows yet which names those settings have, so none is forgotten.
            return
        wanted = self.all()
        for known in (self.next, self.tries, self.asked):
            for key in known.keys() - wanted.keys():
                del known[key]
        self.unused = {key: self.unused.get(key, self.clock()) for key in self.table.keys() - wanted.keys()}
        gone = [key for key, since in self.unused.items() if self.clock() - since >= KEEP]
        for key in gone:
            del self.table[key]
            self.moved.pop(key, None)
        if gone:
            _save(FILE, self.table)

    def fresh(self):
        """Look at a name at once when the router's own DNS table gives it another address."""
        fixed = self.statics()
        for name in fixed.keys() | self.fixed.keys():
            if fixed.get(name) != self.fixed.get(name):
                for family in (0, 4, 6):
                    self.next.pop(_key(name, family), None)
        self.fixed = fixed

    def all(self):
        return {key: item for names in self.wanted.values() for key, item in names.items()}

    def ask(self):
        now = self.clock()
        for key, item in self.all().items():
            if key not in self.asked and self.next.get(key, now) <= now:
                self.asked[key] = self.submit(self.look_up, *item)

    def answers(self):
        found = {}
        for key, task in list(self.asked.items()):
            if not task.done():
                continue
            del self.asked[key]
            try:
                addresses = task.result()
            except ERRORS:
                addresses = []
            tries = self.tries.get(key, 0)
            self.next[key] = self.clock() + (EVERY if addresses else AGAIN[min(tries, len(AGAIN) - 1)])
            self.tries[key] = 0 if addresses else tries + 1
            # A name with several addresses keeps the one it has. Without an answer nothing changes either.
            if addresses and self.table.get(key, {}).get("now") not in addresses:
                found[key] = addresses[0]
        if found:
            self.move(found)

    def move(self, found):
        users = {module for module, names in self.wanted.items() if names.keys() & found.keys()}
        former = {key: self.table.get(key, {}).get("now") for key in found}
        if GUARD in users:
            self.table.update({key: {"now": former[key], "other": address} for key, address in found.items()})
            _save(FILE, self.table)
            self.apply(GUARD)
        self.table.update({key: {"now": address, "other": former[key]} for key, address in found.items()})
        _save(FILE, self.table)
        self.moved.update(dict.fromkeys(found, self.clock()))
        self.due.update(dict.fromkeys(users, (0, 0)))

    def follow(self):
        for _, module in self.users:
            when, tries = self.due.get(module, (None, 0))
            if when is None or when > self.clock():
                continue
            del self.due[module]
            if not self.apply(module):
                self.due[module] = self.clock() + AGAIN[min(tries, len(AGAIN) - 1)], tries + 1
            elif hasattr(self.load(module), "REDIAL"):
                # A client whose program ended is started again.
                self.due[module] = self.clock() + self.load(module).REDIAL, 0

    def apply(self, module):
        try:
            self.load(module).follow()
            return True
        except ERRORS as failure:
            self.report(module, "did not follow the names", failure)
            return False

    def rest(self):
        """Let go of the former addresses when every tunnel has moved."""
        done = [key for key, since in self.moved.items() if self.clock() - since >= SETTLE]
        if not done or any(tries for _, tries in self.due.values()):
            return
        for key in done:
            del self.moved[key]
            self.table[key] = {"now": self.table[key]["now"]}
        _save(FILE, self.table)
        if self.wanted.get(GUARD):
            self.apply(GUARD)

    def report(self, module, what, failure):
        """Once in ten minutes. The text of an error may come from a program, so only its kind is told."""
        text = f"{module.removeprefix('openros_')} {what} ({type(failure).__name__})"
        if self.said.get(text, float("-inf")) <= self.clock():
            self.said[text] = self.clock() + 600
            self.log(text)


def run():
    names, warned = None, None
    while True:
        try:
            names = names or Names()
            names.look()
        except ERRORS as failure:
            if warned is None or time.monotonic() >= warned:
                syslog.syslog(syslog.LOG_WARNING, f"The names of tunnels could not be looked up ({type(failure).__name__})")
                warned = time.monotonic() + 600
        time.sleep(1)
