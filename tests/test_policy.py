# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The hours of Kid Control."""
from contextlib import nullcontext
from datetime import datetime
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))

import openros_firewall_rules as rules
import openros_policy as policy

HOURS = dict.fromkeys(policy.DAYS, "00:00-24:00")


def child(**given):
    return {".id": "*1", "name": "kid", "disabled": False, "paused": False, **HOURS, **{key.replace("_", "-"): value for key, value in given.items()}}


class Schedule(unittest.TestCase):
    def rules_for(self, user):
        tables = {policy.CHILD: [user], policy.DEVICE: [{".id": "*2", "name": "pad", "mac-address": "02:00:00:00:00:01", "user": "kid", "disabled": False}],
                  policy.HELPER: [], policy.MAPPING: []}
        head = "add rule inet openros_family client_up_1 "
        return [line.removeprefix(head) for line in policy._parental(tables) if line.startswith(head)]

    def test_hours_of_unlimited_rate_open_nothing(self):
        user = child(thu="08:00-20:00", rate_limit="1M", unlimited_rate_thu="06:00-09:00")
        self.assertEqual(policy._unlimited(user, "thu"), [(28800, 32400)])
        for hour, wanted in ((7, (True, False)), (8, (False, False)), (10, (False, True)), (21, (True, False))):
            with self.subTest(hour=hour):
                self.assertEqual(policy.state(user, datetime(2026, 12, 24, hour)), wanted)
        with patch.object(rules, "utc_offset", return_value=0):
            thursday = [rule for rule in self.rules_for(user) if "day { 4 }" in rule]
        self.assertEqual(thursday, ["meta day { 4 } meta hour 28800-32399 return", "meta day { 4 } meta hour 28800-71999 goto cap_up_1"])
        self.assertIn("hours of the day", policy._profile(user)["about"])
        self.assertNotIn("about", policy._profile(child(unlimited_rate_thu="06:00-09:00")))

    def test_the_hours_are_local_ones(self):
        with patch.object(rules, "utc_offset", return_value=3 * 3600):
            found = self.rules_for(child(**dict.fromkeys(policy.DAYS, "none"), **{}) | {"thu": "01:00-04:00"})
        self.assertEqual(found, ["meta day { 4 } meta hour 0-3599 return", "meta day { 3 } meta hour 79200-86399 return", "drop"])

    def test_removing_a_child_answers_with_its_number(self):
        gone = {".id": "*1", "removed": True}
        with patch.object(policy.provider, "locked", return_value=nullcontext()), patch.object(policy.DB, "change", return_value=gone):
            self.assertEqual(policy.change(policy.CHILD, "remove", {".id": "*1"}), gone)

    def test_a_pause_blocks(self):
        self.assertEqual(policy.state(child(paused=True)), (True, False))
        self.assertEqual(policy.state(child(paused=True, pause_until=1)), (False, False))
        self.assertEqual(self.rules_for(child(paused=True)), ["drop"])


class Devices(unittest.TestCase):
    def test_how_long_a_device_sent_nothing(self):
        import json
        kept, clock = {}, [100.0]

        def look(up, down):
            row = {".id": "*2", "mac-address": "02:00:00:00:00:01"}
            with patch.object(policy, "_seen", return_value=None), patch.object(policy.time, "monotonic", lambda: clock[0]), \
                    patch.object(policy, "_counters", return_value={"mac_2": {"bytes": up}, "down_2": {"bytes": down}}), \
                    patch.object(policy.storage, "_read", lambda path: kept.get(path, b"{}")), \
                    patch.object(policy.storage, "_write", lambda path, data: kept.update({path: data})):
                policy._devices([row], {})
            return row.get("idle-time"), row["rate-up-down"]
        self.assertEqual(look(0, 0), (None, "0/0"))
        clock[0] += 10
        self.assertEqual(look(100, 0), (policy.elapsed(0), "80/0"))
        clock[0] += 5
        self.assertEqual(look(100, 0), (policy.elapsed(5), "0/0"))
        # A look right after another keeps the numbers that the speed is made from, and still sees the packet.
        clock[0] += .2
        self.assertEqual(look(150, 0)[0], policy.elapsed(0))
        self.assertEqual(json.loads(kept[policy.SAMPLES])["2"][:3], [115.0, 100, 0])

    def test_every_device_next_to_the_router_is_listed(self):
        import json
        neighbors = {"-4": [{"dst": "10.0.0.5", "dev": "ether2", "lladdr": "02:00:00:00:00:01"}, {"dst": "10.0.0.6", "dev": "ether2"},
                            {"dst": "10.0.0.7", "dev": "ether2", "lladdr": "02:00:00:00:00:07"}],
                     "-6": [{"dst": "fe80::5", "dev": "ether2", "lladdr": "02:00:00:00:00:01"},
                            {"dst": "ff02::1", "dev": "ether2", "lladdr": "33:33:00:00:00:01"}]}
        tables = {policy.CHILD: [child(name="kid")], policy.DEVICE: [
            {".id": "*2", "name": "pad", "mac-address": "02:00:00:00:00:07", "user": "kid", "disabled": False}]}
        seen = {"02:00:00:00:00:01": (100, 2), "10.0.0.5": (30, 1), "fe80::5": (12, 1), "02:00:00:00:00:07": (7, 1)}
        with patch.object(policy.net, "command", lambda *words: json.dumps(neighbors[words[2]])), \
                patch.object(policy, "_seen", return_value=seen), patch.object(policy.storage, "_read", return_value=b"{}"), \
                patch.object(policy.storage, "_write"), patch.object(policy.provider, "locked"), \
                patch.object(policy.DB, "load", lambda: tables):
            kept, found = policy.read(policy.DEVICE)
            tables[policy.CHILD] = [child(name="kid", disabled=True)]
            self.assertEqual([row["name"] for row in policy.read(policy.DEVICE)], ["pad"])
            tables[policy.DEVICE] = []
            self.assertEqual(policy.read(policy.DEVICE), [])
        self.assertEqual((kept["name"], kept["dynamic"], kept["ip-address"], kept["bytes-up"], kept["bytes-down"]), ("pad", False, "10.0.0.7", 7, 0))
        self.assertEqual((found["name"], found["dynamic"], found["mac-address"], found["ip-address"], found["bytes-up"], found["bytes-down"]),
                         ("", True, "02:00:00:00:00:01", "fe80::5,10.0.0.5", 100, 42))

    def test_a_name_keeps_a_found_device(self):
        found = {".id": "*D0000001", "mac-address": "02:00:00:00:00:01"}
        with patch.object(policy, "_found", return_value=[found]), patch.object(policy, "_neighbors", return_value={}), \
                patch.object(policy.provider, "locked"), patch.object(policy.DB, "load", lambda: {policy.DEVICE: []}), \
                patch.object(policy.DB, "change", return_value={".id": "*9"}) as change:
            with self.assertRaisesRegex(ValueError, "name is required"):
                policy.change(policy.DEVICE, "set", {".id": "*D0000001", "user": "kid"})
            self.assertEqual(policy.change(policy.DEVICE, "set", {".id": "*D0000001", "name": "pad", "user": "kid"}), {".id": "*9"})
        self.assertEqual(change.call_args.args, (policy.DEVICE, "add", {"mac-address": "02:00:00:00:00:01", "name": "pad", "user": "kid"}))


if __name__ == "__main__":
    unittest.main()
