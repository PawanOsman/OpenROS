# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The clock and the NTP client."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
sys.dont_write_bytecode = True
import openros_engine as engine
import openros_time as clock


class Zones(unittest.TestCase):
    def test_every_zone_the_reference_offers_is_taken(self):
        wrong = engine.Engine({})
        for name in ("Africa/Abidjan", "Asia/Qyzylorda", "Asia/Tokyo", "Europe/Berlin", "Pacific/Auckland", "UTC", "Asia/Calcutta", "manual"):
            with self.subTest(name=name):
                self.assertEqual(wrong.checked("system/clock", "time-zone-name", name), name)
        with self.assertRaises(engine.EngineError):
            wrong.checked("system/clock", "time-zone-name", "Europe/Atlantis")

    def test_no_list_of_words_ends_where_the_recording_stopped(self):
        source = Path(__file__).resolve().parents[1] / "tools/reference_inventory.py"
        limit = int(source.read_text(encoding="utf-8").partition('record["w"] = words[:')[2].partition("]")[0])
        for menu, spec in engine.menus().items():
            for key, prop in spec["props"].items():
                self.assertNotIn(len(prop.get("w", ())), (300, limit), f"{menu} {key}")


class Client(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name, path in (("RUN", root / "time"), ("STATE", root / "time.json"), ("LEARNED", root / "learned.json"),
                           ("PID", root / "time/daemon/chronyd.pid")):
            self.enterContext(patch.object(clock, name, path))
        self.data = {**clock._initial(), "enabled": True}

    def test_a_client_without_a_server_waits_for_one(self):
        self.assertFalse(clock._wanted({**self.data, "servers": []}))
        self.assertEqual(clock._status("system/ntp/client", {**self.data, "servers": []})[0]["status"], "waiting")
        row = {**clock.DEFAULTS, "address": "192.0.2.1", ".id": "*1"}
        self.assertTrue(clock._wanted({**self.data, "servers": [row]}))
        self.assertFalse(clock._wanted({**self.data, "servers": [{**row, "disabled": True}]}))
        self.assertFalse(clock._wanted({**self.data, "servers": [row], "enabled": False}))
        clock.LEARNED.write_text(json.dumps(["192.0.2.9"]))
        self.assertTrue(clock._wanted({**self.data, "servers": []}))
        self.assertTrue(clock._wanted({**self.data, "servers": [], "enabled": False, "server": {**self.data["server"], "enabled": True}}))

    def test_the_program_reaches_its_folder_below_ours(self):
        # The command line works with a strict umask, and chronyd has no rights of its own.
        before = os.umask(0o077)
        self.addCleanup(os.umask, before)
        with clock._locked():
            self.assertEqual(clock.RUN.stat().st_mode & 0o777, 0o755)


if __name__ == "__main__":
    unittest.main()
