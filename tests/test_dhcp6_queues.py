# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The queues of clients of the DHCPv6 server, and the script that hears of their leases."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "rootfs/usr/local/bin"), str(ROOT / "tests")]
import sandbox  # noqa: E402,F401
import openros_dhcp6 as server  # noqa: E402
import openros_dhcp6_events as events  # noqa: E402
import openros_engine_firewall as menus  # noqa: E402
import openros_qos as qos  # noqa: E402
import openros_script_bindings as bindings  # noqa: E402

FIRST, OTHER = "00:03:00:01:02:00:00:00:cc:01", "00:02:00:00:ab:cd:01:02"
MAC = "02:00:00:00:CC:01"


def lease(address, duid=FIRST, name="lan"):
    return {"server": name, "duid": duid, "binding-type": "prefix" if "/" in address else "address", "address": address}


class Clients(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for name, path in (("STATE", "dhcp6.json"), ("RUN", "run"), ("LEASES", "run/leases6.csv")):
            self.enterContext(patch.object(server, name, Path(folder.name) / path))
        self.enterContext(patch.object(server, "_activate"))
        self.enterContext(patch.object(server, "_configuration", return_value=("", {})))
        self.enterContext(patch.object(server, "settle"))
        self.held = []
        self.enterContext(patch.object(server, "_held", lambda tables: [(row, 600) for row in self.held]))
        self.server = self.add(server.SERVER, name="lan", interface="ether1", disabled="no")

    def add(self, path, **values):
        return server.change(path, "add", {key.replace("_", "-"): value for key, value in values.items()})[".id"]

    def bind(self, address, duid=FIRST, **values):
        return self.add(server.BINDING, address=address, duid=duid, server="lan", **values)

    def test_the_hardware_address_in_a_duid(self):
        self.assertEqual(server.hardware(FIRST), MAC)
        self.assertEqual(server.hardware("00:01:00:01:2f:00:11:22:02:00:00:00:cc:01"), MAC)
        for duid in (OTHER, "00:03:00:06:02:00:00:00:cc:01", "00:03:00:01:02"):
            self.assertEqual(server.hardware(duid), "")

    def test_a_queue_for_a_lease_with_a_rate_limit(self):
        self.bind("2001:db8::5", rate_limit="3M/6M")
        self.bind("2001:db8:7::/56", rate_limit="1M/2M 2M/4M 1M/1M 10s 5")
        self.bind("2001:db8::6", duid=OTHER, rate_limit="4M", queue_type="mine", insert_queue_before="first", parent_queue="all")
        self.assertEqual(events._queues(), [])
        self.held = [lease("2001:db8::5"), lease("2001:db8:7::/56"), lease("2001:db8::6", OTHER), lease("2001:db8::7", OTHER, "gone")]
        address, prefix, other = events._queues()
        self.assertEqual((address["name"], address["target"], address["max-limit"], address["shared"]),
                         (f"dhcp-ds<{MAC}>", "2001:db8::5/128", "3000000/6000000", "ds " + MAC))
        self.assertEqual((prefix["target"], prefix["burst-limit"], prefix["priority"], prefix["shared"]),
                         ("2001:db8:7::/56", "2000000/4000000", "5/5", "ds " + MAC))
        self.assertEqual((other["name"], other["queue"], other["before"], other["parent"], "shared" in other),
                         ("dhcp<2001:db8::6>", "mine/mine", "first", "all", False))

    def test_the_binding_beats_the_server(self):
        server.change(server.SERVER, "set", {".id": self.server, "parent-queue": "all", "insert-queue-before": "bottom", "allow-dual-stack-queue": "no"})
        self.held = [lease("2001:db8::5")]
        ident = self.bind("2001:db8::5", rate_limit="3M/6M")
        row, = events._queues()
        self.assertEqual((row["name"], row["parent"], row["before"], "shared" in row), (f"dhcp<{MAC}>", "all", "bottom", False))
        server.change(server.BINDING, "set", {".id": ident, "parent-queue": "none", "insert-queue-before": "first", "allow-dual-stack-queue": "yes"})
        row, = events._queues()
        self.assertEqual((row["parent"], row["before"], "shared" in row), ("", "first", True))
        server.change(server.BINDING, "set", {".id": ident, "allow-dual-stack-queue": ""})
        self.assertNotIn("shared", events._queues()[0])
        for path, which in ((server.BINDING, ident), (server.SERVER, self.server)):
            server.change(path, "disable", {".id": which})
            self.assertEqual(events._queues(), [])
            server.change(path, "enable", {".id": which})
        self.assertEqual(len(events._queues()), 1)

    def test_wrong_values(self):
        for values in ({"rate_limit": "abc"}, {"rate_limit": "1M/2M 3M/4M 1M/1M 10s 9"}):
            with self.subTest(values=values), self.assertRaises(ValueError):
                self.bind("2001:db8::5", **values)
        # As on the reference, what is wrong with a script shows when it runs.
        server.change(server.SERVER, "set", {".id": self.server, "binding-script": "{ x"})

    def test_the_queues_are_made_only_when_there_are_some(self):
        with patch.object(qos, "dynamic") as made, patch.object(qos, "_made", return_value={"owners": {}, "numbers": {}}):
            events.limit()
            made.assert_not_called()
            self.bind("2001:db8::5", rate_limit="3M/6M")
            self.held = [lease("2001:db8::5")]
            events.limit()
            self.assertEqual([(call.args[0], len(call.args[1])) for call in made.call_args_list], [("dhcp6", 1)])
        with patch.object(qos, "dynamic") as made, patch.object(qos, "_made", return_value={"owners": {"dhcp6": [{}]}, "numbers": {}}):
            self.held = []
            events.limit()
            made.assert_called_once_with("dhcp6", [])

    def test_a_queue_with_a_new_name(self):
        server.change(server.SERVER, "set", {".id": self.server, "parent-queue": "all", "insert-queue-before": "guests"})
        ident = self.bind("2001:db8::5", rate_limit="3M/6M", queue_type="mine", parent_queue="guests")
        with patch.object(events, "limit") as limit:
            server.follow_name(("parent-queue", "insert-queue-before"), "guests", "visitors")
            server.follow_name(("queue-type",), "mine", "ours")
            self.assertEqual(limit.call_count, 2)
            server.follow_name(("queue-type",), "nobody", "ours")
            self.assertEqual(limit.call_count, 2)
        row, = server._load()["tables"][server.SERVER]
        self.assertEqual((row["parent-queue"], row["insert-queue-before"]), ("all", "visitors"))
        row, = server._load()["tables"][server.BINDING]
        self.assertEqual((row[".id"], row["parent-queue"], row["queue-type"]), (ident, "visitors", "ours"))

    def test_the_script_of_a_server(self):
        script = ':log info "$bindingBound"\n:put $bindingAddress'
        looks = bindings.Bindings()
        self.assertEqual(looks._server6(), [])
        server.change(server.SERVER, "set", {".id": self.server, "binding-script": script})
        self.held = [lease("2001:db8::1")]
        self.assertEqual(looks._server6(), [])  # it was there before the script
        self.held += [lease("2001:db8::5"), lease("2001:db8:7::/56", OTHER)]
        self.assertEqual(looks._server6(), [])  # nothing was written
        server.LEASES.parent.mkdir(exist_ok=True)
        server.LEASES.write_text("address\n")
        # Who asked for the prefix is written down a moment later.
        self.assertEqual(looks._server6(), [])
        with patch("openros_dhcp6_events.clients", return_value={"2001:db8:7::/56": {"client": "fe80::1"}}):
            prefix, address = looks._server6()  # in the order of the DUIDs
        kind, name, action, fields = address
        self.assertEqual((kind, name, action), ("binding6", "lan", script))
        self.assertEqual(fields, {"bindingBound": "1", "bindingServerName": "lan", "bindingDUID": "0003000102000000cc01",
                                  "bindingAddress": "2001:db8::5"})
        self.assertEqual((prefix[3]["bindingPrefix"], prefix[3]["bindingAddress"]), ("2001:db8:7::/56", "fe80::1"))
        self.held = self.held[1:]
        looks.lease_end = 0  # the time of one is over
        (_, _, _, fields), = looks._server6()
        self.assertEqual((fields["bindingBound"], fields["bindingAddress"]), ("0", "2001:db8::1"))
        server.change(server.SERVER, "disable", {".id": self.server})
        self.held = []
        self.assertEqual(looks._server6(), [])

    def test_a_switch_that_is_taken_away_is_neither_on_nor_off(self):
        row = {**server._bindings(server._load()["tables"])[0]} if self.bind("2001:db8::5") else {}
        self.assertEqual((menus.binding6(row)["allow-dual-stack-queue"], menus.binding6(row)["rate-limit"]), (None, None))
        self.assertIsNone(menus.server6({"interface": "nowhere", "allow-dual-stack-queue": True})["allow-dual-stack-queue"])
        self.assertEqual(menus.server6({"interface": "nowhere", "allow-dual-stack-queue": False})["allow-dual-stack-queue"], "no")


if __name__ == "__main__":
    unittest.main()
