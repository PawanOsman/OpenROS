# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The entries of the address lists.

A list may hold thousands of entries, and a file or a script makes them one after the other. Each change is checked by
itself. Those made together are saved and given to the kernel once.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import math
import threading

import openros_firewall as firewall
import openros_firewall_rules as rules

_open = threading.local()


def given(values):
    return {key: value for key, value in values.items() if value not in ("", None)}


class Lists:
    """The IPv4 lists while they change."""
    family, prefix, tables, unknown = 4, "addr_", firewall.TABLES, "the router keeps this entry itself"

    def __init__(self):
        self.before = self.load()
        self.next, self.rows = self.before["next_id"], {row[".id"]: row for row in self.saved()}
        self.marks = {self.mark(row) for row in self.rows.values()}
        every = firewall._timed()
        self.others = [row for row in every if row["family"] != self.family]
        # The entries that are not saved: those with a time to live, and those that somebody made dynamic.
        self.timed = {row.get("id") or firewall.entry_id(row["list"], row["address"]): row
                      for row in every if row["family"] == self.family}
        self.passing = {(row["list"], row["address"]) for row in self.timed.values()}
        self.first, self.first_timed, self.learned = dict(self.rows), dict(self.timed), None

    # ---- what differs between the two families ----
    @staticmethod
    @contextmanager
    def locked(verb):
        from openros_safemode import guard
        from openros_sections import remember_native
        path = ["ip", "firewall", "address-list", verb]
        with guard(path), firewall.STATE.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield
            remember_native(path)

    def load(self):
        return firewall._load()

    def saved(self):
        return self.before["address-list"]

    def finished(self, ident, row, off):
        """An entry as it is saved, when it is in order."""
        row = {".id": ident, **row, **({"disabled": True} if off else {})}
        firewall._entry(row)
        return row

    def mark(self, row):
        """What no other entry may be."""
        return row["list"], firewall._meaning(row["address"])

    def networks(self, row):
        """The networks of an entry, or None for a DNS name."""
        entry = firewall._meaning(row["address"])
        return None if isinstance(entry, str) else entry

    def entries(self):
        """What rules put in the lists."""
        return firewall._live()[1]

    def gone(self, ident, row):
        return row

    def store(self):
        state = {**self.before, "next_id": self.next, "address-list": list(self.rows.values())}
        firewall._commit(state, self.before, self.joined)

    # ---- the changes ----
    def change(self, verb, attrs, ident=None):
        """Make one change. Returns the entry."""
        attrs = firewall.lasting({key: value for key, value in attrs.items() if key != ".id"})
        if verb == "add":
            row = self.put(given(attrs), f"*{self.next:X}")
            self.next += 1
            return row
        if verb in ("enable", "disable"):
            attrs = {"disabled": verb == "disable"}
        elif verb not in ("set", "remove"):
            raise ValueError("an address list keeps no order")
        old = self.rows.get(ident)
        if old is None:
            return self.replace(verb, attrs, ident)
        self.marks.discard(self.mark(old))
        if verb == "remove":
            return self.gone(ident, self.rows.pop(ident))
        try:
            return self.put(given({**old, **attrs}), ident)
        except ValueError:
            self.marks.add(self.mark(old))
            raise

    def replace(self, verb, attrs, ident):
        """Change an entry that is not saved. Without its time to live, or with dynamic=no, it becomes a saved one."""
        old, entries = self.timed.pop(ident, None), None
        if old:
            self.passing.discard((old["list"], old["address"]))
            left = firewall.ends(old["until"] - firewall.boot_time())
            row = {**old, **({"timeout": rules.duration(math.ceil(left))} if left else {})}
        else:
            if self.learned is None:
                entries = self.entries()
                self.learned = entries, {row[".id"]: row for row in firewall.passing(self.family, entries)}
            entries, rows = self.learned
            if ident not in rows:
                raise ValueError(self.unknown)
            row = rows[ident]
        result = self.gone(ident, {".id": ident, "list": row["list"], "address": row["address"]})
        if verb != "remove":
            kept = {key: row[key] for key in ("list", "address", "timeout", "comment") if row.get(key)}
            if "timeout" not in kept:
                kept["dynamic"] = True
            # An entry of the user's keeps its number. One that a rule made gets the next one.
            own = int(ident[1:], 16) < self.next
            try:
                result = self.put(given({**kept, **attrs}), ident if own else f"*{self.next:X}")
            except ValueError:
                if old:
                    self.timed[ident] = old
                    self.passing.add((old["list"], old["address"]))
                raise
            self.next += not own
        if entries is not None:
            firewall.forget(self.family, ident, entries)
        return result

    def put(self, row, ident):
        """Take in an entry under a number."""
        row.pop(".id", None)
        off = firewall._disabled(row.pop("disabled", False))
        if firewall.passes(row):
            if off:
                raise ValueError("an entry that is not saved cannot be disabled")
            if row.keys() - {"list", "address", "timeout", "comment", "dynamic"}:
                raise ValueError("unsupported address list parameter")
            found = firewall.lasts(self.family, row.get("list", ""), row.get("address", ""), row.get("timeout"),
                                   row.get("comment", ""), ident)
            place = found["list"], found["address"]
            if place in self.passing:
                raise ValueError("address already in list")
            self.rows.pop(ident, None)
            self.timed[ident] = found
            self.passing.add(place)
            return {".id": ident, **row, "dynamic": True}
        row.pop("dynamic", None)
        row = self.finished(ident, row, off)
        mark = self.mark(row)
        if mark in self.marks:
            raise ValueError("address already in list")
        self.marks.add(mark)
        self.rows[ident] = row
        return row

    # ---- the end ----
    def joined(self):
        """Put new entries into the sets that are there, where they are all that is new. False when the tables have to be
        written: the kernel takes no part of a range that is in a set, and a new list needs a set first."""
        fresh = [row for ident, row in self.rows.items() if ident not in self.first]
        lasting = [row for ident, row in self.timed.items() if ident not in self.first_timed]
        if (not fresh and not lasting or any(row.get("disabled") for row in fresh)
                or any(self.rows.get(ident) is not row for ident, row in self.first.items())
                or any(self.timed.get(ident) is not row for ident, row in self.first_timed.items())
                or fresh and {self.mark(row) for row in fresh} & {self.mark(row) for row in self.timed.values()}
                or not self.marks.isdisjoint(self.mark(row) for row in lasting)):
            return False
        groups = {}
        for row in fresh:
            nets = self.networks(row)
            if nets is None:
                return False
            groups.setdefault(row["list"], ([], []))[0].extend(nets)
        now = firewall.boot_time()
        for row in lasting:
            groups.setdefault(row["list"], ([], []))[1].append((firewall.network(row["address"]), row["until"] - now))
        lines = [f"add element {table} {rules.set_name(name, self.prefix)} {{ {', '.join(firewall.elements(*members))} }}\n"
                 for table in self.tables for name, members in groups.items()]
        try:
            firewall._nft("-f", "-", data="".join(lines))
        except ValueError:
            return False
        return True

    def save(self):
        moved = self.timed != self.first_timed
        if not moved and self.next == self.before["next_id"] and self.rows == self.first:
            return
        if moved:
            firewall._write(firewall.TIMED, [*self.others, *self.timed.values()])
        try:
            self.store()
        except BaseException:
            if moved:
                firewall._write(firewall.TIMED, [*self.others, *self.first_timed.values()])
            raise


class Lists6(Lists):
    """The IPv6 lists. They are saved with the other IPv6 settings."""
    family, prefix, tables, unknown = 6, "v6_", ("ip6 openros_ipv6",), "no such address list entry"

    @staticmethod
    @contextmanager
    def locked(verb):
        import openros_ipv6 as ipv6
        with ipv6._lock():
            yield

    def load(self):
        import openros_ipv6 as ipv6
        return ipv6._load()

    def saved(self):
        return self.before["tables"].get("ipv6/firewall/address-list", [])

    def finished(self, ident, row, off):
        import openros_ipv6 as ipv6
        return ipv6._row(ipv6.LIST, {".id": ident, **row, "disabled": off})

    def mark(self, row):
        return row["list"], row["address"].lower().rstrip(".")

    def networks(self, row):
        import openros_ipv6 as ipv6
        entry = ipv6._entry(row["address"])
        return None if isinstance(entry, str) else (entry,)

    def entries(self):
        import openros_ipv6 as ipv6
        return ipv6._snapshot6()[2]

    def gone(self, ident, row):
        return {".id": ident, "removed": True}

    def store(self):
        import openros_ipv6 as ipv6
        tables = {**self.before["tables"], ipv6.LIST: list(self.rows.values())}
        ipv6.store(self.before, {"next_id": self.next, "tables": tables}, self.joined)


FAMILIES = {4: Lists, 6: Lists6}


@contextmanager
def together(verb="add", family=4):
    """Around several changes of the lists of one family. The tables are written once, when the block ends. What was changed
    before an error stays changed."""
    held = _open.__dict__.setdefault("lists", {})
    if family in held:
        yield held[family]
        return
    with FAMILIES[family].locked(verb):
        lists = held[family] = FAMILIES[family]()
        try:
            yield lists
        finally:
            del held[family]
            lists.save()


def change(verb, attrs, ident=None, family=4):
    with together(verb, family) as lists:
        return lists.change(verb, attrs, ident)
