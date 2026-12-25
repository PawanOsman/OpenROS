# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Items that only the command engine has, in the windows of WinBox and the web page."""
from contextlib import nullcontext
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin")]
import engine_fixture as fixture
import openros_engine as engine
import openros_logging as logs
import openros_safemode as safe
import openros_winbox_forms as forms
import openros_winbox_system_windows as system
import openros_winbox_waiting as waiting
from openros_winbox_codec import M2, STD_ID, T_BOOL as B, T_DWORD as U, T_STRING as S

PEERS, MODES, LINKS = (85, 4), (85, 6), (20, 0)
GRE, PPPOE = (0x10001, 55), (0x10001, 18)


class Peers(engine.Memory):
    """A backend that takes an item only when it has an address."""

    def add(self, values):
        if not values.get("address"):
            raise engine.Incomplete("missing value(s) of argument(s) address")
        return super().add(values)


class Modes(engine.Memory):
    def rows(self):
        return [{"_key": "request-only", "name": "request-only", "default": "true", "responder": "false"}]


class Waiting(unittest.TestCase):
    def setUp(self):
        self.run_ = fixture.router()
        self.machine = self.run_.engine
        self.backend = Peers()
        self.machine.stores.update({"ip/ipsec/peer": self.backend, "ip/ipsec/mode-config": Modes()})
        for where, name, value in ((engine, "live", lambda: self.machine), (engine, "STORE", self.machine.path), (waiting, "_seen", (None, {})),
                                   (safe, "consistent", nullcontext), (forms, "printed", lambda page: [])):
            self.enterContext(patch.object(where, name, value))

    def ask(self, path, cmd, *items):
        msg = M2()
        for item in items:
            msg.add(*item)
        return forms.handle(path, cmd, msg, M2())

    def listed(self, path):
        return [(record.id, record.data) for record in forms.records(path) if "_waits" in record.data]

    def test_an_item_that_lacks_a_value_is_kept_and_handed_over_once_it_is_complete(self):
        number = self.ask(PEERS, forms.ADD, (S, forms.NAME, "west"), (S, forms.COMMENT, "office")).one(U, STD_ID)
        (ident, row), = self.listed(PEERS)
        self.assertEqual((ident, row["name"], row["comment"]), (number, "west", "office"))
        self.assertGreaterEqual(number, waiting.FIRST)
        self.assertIn("west", self.run_("/ip ipsec peer print")[0])
        self.ask(PEERS, forms.SET, (U, STD_ID, number), (S, forms.COMMENT, "branch"))
        self.assertEqual(self.listed(PEERS)[0][1]["comment"], "branch")
        self.run_("/ip ipsec peer set west address=192.0.2.1/32")
        self.assertEqual((self.listed(PEERS), [row["name"] for row in self.backend.rows()]), ([], ["west"]))

    def test_it_can_be_removed_but_has_no_place_and_no_commands(self):
        self.run_("/ip ipsec peer add name=west")
        number = self.listed(PEERS)[0][0]
        with self.assertRaisesRegex(ValueError, "not in use yet"):
            self.ask(PEERS, forms.MOVE, (U, STD_ID, number))
        self.ask(PEERS, forms.REMOVE, (U, STD_ID, number))
        self.assertEqual(self.listed(PEERS), [])

    def test_a_refusal_for_another_reason_stays_a_refusal(self):
        self.run_("/ip ipsec peer add name=west")
        with self.assertRaisesRegex(ValueError, "Enter the address"):
            self.ask(PEERS, forms.ADD, (S, forms.NAME, "west"))
        self.assertEqual(len(self.listed(PEERS)), 1)

    def test_a_menu_that_takes_no_unfinished_items_is_not_asked(self):
        page = next(page for page in forms.tables()[(20, 3)] if page["type"] == "map")
        with patch.object(engine, "live", side_effect=AssertionError):
            self.assertIsNone(waiting.add(page, {"action": "accept"}))

    def test_presets_that_nothing_uses_are_listed(self):
        self.assertEqual([row["name"] for _, row in self.listed(MODES)], ["request-only"])

    def test_items_of_two_menus_in_one_table_have_numbers_of_their_own(self):
        self.assertNotEqual(waiting.number("interface/gre", "*1"), waiting.number("interface/pppoe-client", "*1"))
        self.assertLess(waiting.number(list(engine.menus())[-1], "*3FFFF"), 0x80000000)

    def test_the_menu_of_each_kind_of_interface(self):
        found = {page["_type"]: waiting.menu(page) for page in forms.tables()[LINKS] if "_type" in page}
        self.assertEqual((found[GRE], found[PPPOE]), ("interface/gre", "interface/pppoe-client"))
        listed = {waiting.menu(page) for pages in forms.tables().values() for page in pages}
        self.assertEqual(waiting.KEEPS - listed, set(), "each of them has a window")
        for name in (*waiting.TABLES.values(), *waiting.KINDS.values(), *waiting.NAMES.values(), *waiting.PRESETS):
            self.assertIn(name, engine.menus())

    def test_no_file_and_no_items_need_no_engine(self):
        with patch.object(engine, "STORE", Path("/nowhere/engine.json")), patch.object(engine, "live", side_effect=AssertionError):
            self.assertEqual(self.listed(PEERS), [])


class LogRules(unittest.TestCase):
    def test_a_rule_without_topics_does_not_empty_the_window(self):
        rows = [{".id": "*1", "topics": "info,!debug", "state": "active"}, {".id": "*9", "state": "active"}]
        with patch.object(logs, "read", return_value=rows):
            self.assertEqual([(row["_with"], row["_without"]) for row in system._log_rules()], [("info", "debug"), ("", "")])


if __name__ == "__main__":
    unittest.main()
