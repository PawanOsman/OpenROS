# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The identity that SNMPv3 managers see, and the end of it that an administrator chooses."""
from contextlib import nullcontext
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_snmp as snmp  # noqa: E402

USER = {".id": "*0000000A", "name": "watcher", "disabled": False, "security": "private", "addresses": "10.0.0.0/8",
        "authentication-password": "one-long-passphrase", "encryption-password": "two-long-passphrase", **snmp.AUTH}


class Engine(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("STATE", "ENGINE"):
            self.enterContext(patch.object(snmp, name, self.root / name))
        self.enterContext(patch.object(snmp, "_running", lambda: False))
        self.enterContext(patch.object(snmp, "_locked", nullcontext))
        self.enterContext(patch.object(snmp.storage, "status", lambda: {"persistent": True}))

    def started(self, suffix="", boots=1):
        """What the file has after the agent ran with a suffix."""
        engine = snmp._reserve_engine(suffix)
        native = "0x" + snmp.PREFIX + engine["suffix"].encode().hex()
        state = {**engine, "id": native, "boots": engine["boots"] + boots}
        snmp.ENGINE.write_text(json.dumps(state))
        return state

    def test_a_chosen_suffix_and_back(self):
        own = self.started()
        self.assertRegex(own["suffix"], "^[0-9a-f]{24}$")
        self.assertEqual(snmp._engine(), own)
        named = snmp._engine("ab12")
        # The counter never goes back, whichever identity is in use.
        self.assertEqual((named["id"], named["boots"]), ("0x80001f880461623132", own["boots"]))
        named = self.started("ab12")
        self.assertGreater(named["boots"], own["boots"])
        self.assertIn("engineID ab12\noldEngineID 0x80001f880461623132\nengineBoots %d\n" % named["boots"],
                      snmp._agent_config({"settings": {**snmp.DEFAULT, "src-address": "10.0.0.1"}, "communities": [USER]}, named).decode())
        again = snmp._engine()
        self.assertEqual((again["id"], again["boots"]), (own["id"], named["boots"]))

    def test_a_file_of_an_older_version_keeps_its_identity(self):
        old = {"suffix": "0123456789abcdef01234567", "id": "0x80001f8804303132", "boots": 7}
        snmp.ENGINE.write_text(json.dumps(old))
        self.assertEqual(snmp._engine(), {**old, "own": old["suffix"]})
        for wrong in ({"suffix": "a b"}, {"own": "x"}, {"boots": 0}, {"more": 1}):
            snmp.ENGINE.write_text(json.dumps({**old, **wrong}))
            with self.subTest(wrong), self.assertRaises(ValueError):
                snmp._engine()

    def test_the_setting(self):
        shown = snmp.read(snmp.SNMP)[0]
        self.assertEqual((shown["engine-id-suffix"], shown["engine-id"], shown["engine-boots"]), ("", "", ""))
        shown = snmp.change(snmp.SNMP, "set", {"engine-id-suffix": "ab12"})
        self.assertEqual((shown["engine-id-suffix"], shown["engine-id"]), ("ab12", "80001f880461623132"))
        for wrong in ("a b", "x" * 28, 'a"b', "a\nb"):
            with self.subTest(wrong), self.assertRaisesRegex(ValueError, "engine-id-suffix"):
                snmp.change(snmp.SNMP, "set", {"engine-id-suffix": wrong})
        own = self.started()
        self.assertEqual(snmp.change(snmp.SNMP, "set", {"engine-id-suffix": ""})["engine-id"], own["id"].removeprefix("0x"))

    def test_only_v3_starts_again_for_it(self):
        def agent(row, suffix):
            return snmp._agent({"settings": {**snmp.DEFAULT, "engine-id-suffix": suffix}, "communities": [row]})
        plain = {".id": "*0000000B", "name": "a-long-community-name", "disabled": False, "security": "none", "addresses": "10.0.0.0/8"}
        self.assertEqual(agent(plain, "a"), agent(plain, "b"))
        self.assertNotEqual(agent(USER, "a"), agent(USER, "b"))


if __name__ == "__main__":
    unittest.main()
