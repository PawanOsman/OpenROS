# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Many changes of address lists at once, with a stand-in for the sets of the kernel."""
import ipaddress
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"), str(Path(__file__).resolve().parent)]
import sandbox  # noqa: E402,F401
import openros_address_lists as lists  # noqa: E402
import openros_firewall as firewall  # noqa: E402
import openros_ipv6 as ipv6  # noqa: E402
import openros_script as language  # noqa: E402
import openros_scripts as scripts  # noqa: E402
from test_engine_firewall import Console  # noqa: E402

FAMILIES = ((4, "ip", "192.0.2.", "/32"), (6, "ipv6", "2001:db8::", "/128"))


class Kernel:
    """The sets of our tables, filled by the text that nft gets."""

    def __init__(self):
        self.sets, self.loads, self.joins = {}, 0, 0

    def feed(self, text):
        lines = text.splitlines()
        whole = any(line.startswith(("destroy table", "delete table", "create table")) for line in lines)
        now = {} if whole else {name: dict(members) for name, members in self.sets.items()}
        if whole:
            # The tables of the other family stay.
            six = any("ip6" in line.split()[:4] for line in lines)
            now = {name: members for name, members in self.sets.items() if name.startswith("ip6 ") != six}
        for line in lines:
            if found := re.match(r"add set (\S+ \S+ \S+) \{ type ipv\d_addr; flags interval(,timeout)?; \}", line):
                now[found[1]] = {"timeout": bool(found[2])}
            elif found := re.match(r"add element (\S+ \S+ \S+) \{ (.*) \}", line):
                if found[1] not in now:
                    raise ValueError("No such file or directory")
                for part in found[2].split(", "):
                    net, _, left = part.partition(" timeout ")
                    net = ipaddress.ip_network(net)
                    if left and not now[found[1]]["timeout"]:
                        raise ValueError("Operation not supported")
                    if any(net.overlaps(other) for other in now[found[1]] if other != "timeout" and other != net):
                        raise ValueError("interval overlaps with an existing one")
                    now[found[1]][net] = bool(left)
        self.sets = now
        self.loads, self.joins = self.loads + whole, self.joins + (not whole)

    def held(self):
        return {name: {net: left for net, left in members.items() if net != "timeout"} for name, members in self.sets.items()}


class Lists(Console):
    def setUp(self):
        whole4, whole6 = firewall._apply, ipv6._apply_firewall
        super().setUp()
        self.kernel = Kernel()
        self.mock(firewall, "_nft", lambda *words, data="": self.kernel.feed(data) or "")
        self.mock(ipv6, "command", lambda *words, stdin="": self.kernel.feed(stdin) or "")
        self.mock(firewall, "_apply", whole4)
        self.mock(ipv6, "_apply_firewall", whole6)
        for name in ("_routes", "_remember"):
            self.mock(firewall, name)
        self.mock(firewall, "complete", lambda family, tables, load: load())

    def same(self):
        """The kernel holds what it would hold after a restart."""
        held = self.kernel.held()
        firewall.reload()
        ipv6.refresh()
        self.assertEqual(held, self.kernel.held())
        return held

    def test_new_entries_go_into_the_sets_that_are_there(self):
        for family, place, prefix, end in FAMILIES:
            with self.subTest(family=family):
                menu = f"/{place}/firewall/address-list"
                self.run_line(f"{menu} add list=lab address={prefix}1")
                loads = self.kernel.loads
                for number in range(2, 6):
                    self.run_line(f"{menu} add list=lab address={prefix}{number}")
                self.assertEqual(self.kernel.loads, loads)
                self.assertGreaterEqual(self.kernel.joins, 4)
                # The first with a time needs another kind of set, the next one does not.
                self.run_line(f"{menu} add list=lab address={prefix}6 timeout=1h")
                self.run_line(f"{menu} add list=lab address={prefix}7 timeout=1h")
                self.assertEqual(self.kernel.loads, loads + 1)
                self.same()
                # A range that another entry is in, a new list, a disabled entry and a name need the tables written.
                loads = self.kernel.loads
                for given in (f"list=lab address={prefix}0/{24 if family == 4 else 64}", f"list=other address={prefix}1",
                              f"list=lab address={'10.0.0.1' if family == 4 else '2001:db9::1'} disabled=yes", "list=lab address=host.lab"):
                    self.run_line(f"{menu} add {given}")
                    loads += 1
                    self.assertEqual(self.kernel.loads, loads, given)
                self.same()

    def test_a_command_for_many_items_writes_the_tables_once(self):
        for family, place, prefix, end in FAMILIES:
            with self.subTest(family=family):
                menu = f"/{place}/firewall/address-list"
                for number in range(1, 9):
                    self.run_line(f"{menu} add list=lab address={prefix}{number} comment=c{number}" + " timeout=1h" * (number > 6))
                before = self.rows(menu[1:])
                loads = self.kernel.loads
                self.run_line(f"{menu} set 0,1,2 list=moved")
                self.assertEqual(self.kernel.loads, loads + 1)
                self.run_line(f"{menu} set 0,3 disabled=yes")
                self.assertEqual(self.kernel.loads, loads + 2)
                with self.assertRaisesRegex(ValueError, "already have such entry"):
                    # The second cannot be what the first is now. The first stays changed.
                    self.run_line(f"{menu} set 4,5 address={prefix}77")
                rows = self.rows(menu[1:])
                self.assertEqual([row["address"].removesuffix(end) for row in rows], [f"{prefix}{n}" for n in (1, 2, 3, 4, 77, 6, 7, 8)])
                self.assertEqual([row[".id"] for row in rows], [row[".id"] for row in before])
                self.assertEqual([row["list"] for row in rows], ["moved"] * 3 + ["lab"] * 5)
                self.same()
                loads = self.kernel.loads
                self.run_line(f"{menu} remove 1,2,5,7")
                self.assertEqual(self.kernel.loads, loads + 1)
                self.assertEqual([row["comment"] for row in self.rows(menu[1:])], ["c1", "c4", "c5", "c7"])
                self.same()

    def test_an_entry_keeps_its_number_with_and_without_a_time(self):
        for family, place, prefix, end in FAMILIES:
            with self.subTest(family=family):
                saved = lists.change("add", {"list": "lab", "address": prefix + "1"}, None, family)
                lists.change("set", {"timeout": "1h"}, saved[".id"], family)
                self.assertEqual([(row["address"], row["id"]) for row in firewall._timed() if row["family"] == family], [(prefix + "1", saved[".id"])])
                lists.change("set", {"timeout": ""}, saved[".id"], family)
                self.assertEqual([row for row in firewall._timed() if row["family"] == family], [])
                with self.assertRaisesRegex(ValueError, "cannot be disabled"):
                    lists.change("set", {"timeout": "1h", "disabled": "yes"}, saved[".id"], family)
                with self.assertRaises(ValueError):
                    lists.change("set", {"address": "a..b"}, saved[".id"], family)
                with self.assertRaises(ValueError):
                    lists.change("set", {"comment": "x"}, "*8FFFFFFF", family)
                self.assertEqual([row["address"] for row in self.rows(f"{place}/firewall/address-list")], [prefix + "1" + (end if family == 6 else "")])

    def test_an_entry_that_a_rule_made_can_be_kept(self):
        for family, place, prefix, end in FAMILIES:
            with self.subTest(family=family), patch.object(lists.FAMILIES[family], "entries", lambda self: {"seen": {prefix + "9": (3600, 3000)}}), \
                    patch.object(firewall, "forget") as forget:
                ident = firewall.entry_id("seen", prefix + "9")
                kept = lists.change("set", {"timeout": ""}, ident, family)
                self.assertLess(int(kept[".id"][1:], 16), 1 << 31)
                forget.assert_called_once()
                state = firewall._load()["address-list"] if family == 4 else ipv6.saved()[ipv6.LIST]
                self.assertEqual([(row[".id"], row["address"]) for row in state], [(kept[".id"], prefix + "9")])

    def test_nothing_changes_when_the_kernel_refuses(self):
        for family, place, prefix, end in FAMILIES:
            with self.subTest(family=family):
                lists.change("add", {"list": "lab", "address": prefix + "1"}, None, family)
                lists.change("add", {"list": "lab", "address": prefix + "2", "timeout": "1h"}, None, family)
                files = [path.read_text() for path in (firewall.STATE, ipv6.STATE, firewall.TIMED) if path.exists()]
                with patch.object(self.kernel, "feed", side_effect=ValueError("no room")), self.assertRaisesRegex(ValueError, "no room"), \
                        lists.together("add", family) as held:
                    held.change("add", {"list": "lab", "address": prefix + "3"})
                    held.change("add", {"list": "lab", "address": prefix + "4", "timeout": "1h"})
                self.assertEqual([path.read_text() for path in (firewall.STATE, ipv6.STATE, firewall.TIMED) if path.exists()], files)

    def test_an_import_gives_the_lines_that_follow_each_other_at_once(self):
        for family, place, prefix, end in FAMILIES:
            with self.subTest(family=family):
                menu, loads = f"{place}/firewall/address-list", self.kernel.loads + self.kernel.joins
                lines = [f"/{place} firewall address-list", *(f'add address={prefix}{n} comment="number {n}" list=lab' for n in range(1, 60)),
                         f"add address={prefix}61 list=lab timeout=1d"]
                self.load(lines)
                rows = self.rows(menu)
                self.assertEqual(len(rows), 60)
                self.assertEqual([row["comment"] for row in rows[:59]], [f"number {n}" for n in range(1, 60)])
                self.assertEqual([int(row[".id"][1:], 16) for row in rows], list(range(1, 61)))
                self.assertEqual(self.kernel.loads + self.kernel.joins, loads + 1)
                self.same()
                # The line with a mistake says what is wrong with it. Those before it count.
                with self.assertRaisesRegex(language.ScriptError, "already have such entry"):
                    self.load([lines[0], *(f"add address={prefix}{n} list=lab" for n in (70, 71, 72, 73, 5, 74, 75))])
                self.assertEqual([row["address"].removesuffix(end) for row in self.rows(menu) if "timeout" not in row][-4:], [f"{prefix}{n}" for n in (70, 71, 72, 73)])
                self.same()

    def load(self, lines):
        """Run a file of commands as /import does."""
        router = self.router

        def command(words):
            return router.command(words)
        command.look, command.properties, command.several = scripts.look, scripts.properties, router.several
        interpreter = language.Interpreter(command, {}, lambda text: None, 1000000, 5, 60)
        interpreter.import_file("\n".join(lines), language.ImportMode(False))


if __name__ == "__main__":
    unittest.main()
