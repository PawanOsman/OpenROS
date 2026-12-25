# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""check-gateway of static routes and routes in the tables of /routing/table."""
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).parents[1] / "rootfs/usr/local/bin"))
import openros_network as net
import openros_route_check as check
import openros_sections as sections

ROUTE = {".id": "*000000000001", "dst-address": "198.51.100.0/24", "gateway": "192.0.2.1", "check-gateway": "ping"}
ASKED = ("ping", "192.0.2.1", "", "main")


class Base(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for module, name, file in ((check, "STATE", "gateways.json"), (check, "SETTINGS", "frr.conf"),
                                   (net, "STATE", "network.json"), (sections, "STORE", "sections.json")):
            self.enterContext(patch.object(module, name, self.root / file))
        self.now = 100.0

    def watch(self):
        return check.Watch(lambda: self.now)


class Checks(Base):
    def test_what_a_route_asks(self):
        self.assertEqual(check.target(ROUTE), ASKED)
        for change in ({"check-gateway": "none"}, {"disabled": True}, {"blackhole": True, "gateway": ""}, {"gateway": ""}):
            self.assertIsNone(check.target({**ROUTE, **change}))

    def test_a_silent_gateway_keeps_its_route_out_of_the_table(self):
        config = {"links": {}, "routes": [ROUTE]}
        with patch.object(check, "start") as start, patch.object(net, "command", return_value="[]") as run:
            check.STATE.write_text(json.dumps({"|".join(ASKED): False}))
            self.assertFalse(net.route(ROUTE, config=config))
            run.assert_not_called()
            start.assert_called_once()
            check.STATE.write_text(json.dumps({"|".join(ASKED): True}))
            with patch("openros_mpls.check_route"):
                self.assertTrue(net.route(ROUTE, config=config))
            self.assertIn("add", run.call_args.args)

    def test_two_misses_and_one_answer(self):
        watch, item, changed = self.watch(), check.Target(ASKED, True, 0), []
        self.assertEqual((watch.interval, watch.timeout, watch.count), (10.0, 1.0, 2))
        for answered, up in ((False, True), (True, True), (False, True), (False, False), (False, False), (True, True)):
            watch.conclude(item, answered, changed)
            self.assertEqual(item.up, up)
        self.assertEqual(len(changed), 2)

    def test_a_device_that_is_made_again_gets_a_new_socket(self):
        watch, numbers = self.watch(), {"ether1": 3, "ppp0": 7}
        with patch.object(check.socket, "socket", side_effect=lambda *args: Mock()), \
                patch.object(check.socket, "if_nametoindex", numbers.__getitem__), \
                patch.object(check.socket, "if_nameindex", lambda: [(number, name) for name, number in numbers.items()]):
            other, old = watch.opened("arp", "ether1"), watch.opened("arp", "ppp0")
            self.assertIs(watch.opened("arp", "ppp0"), old)
            numbers["ppp0"] = 9
            self.assertIsNot(watch.opened("arp", "ppp0"), old)
            old.close.assert_called_once()
            self.assertIs(watch.opened("arp", "ether1"), other)
            other.close.assert_not_called()

    def test_the_routing_settings_time_the_checks(self):
        check.SETTINGS.write_text('!\n! OpenROS row ["routing/settings",{".id":"*1","check-gateway-ping-count":3,'
                                  '"check-gateway-ping-interval":4,"check-gateway-ping-timeout":"250ms"}]\n')
        self.assertEqual(check.settings(), (4.0, 0.25, 3))

    def test_a_session_counts_after_it_was_up_once(self):
        watch, item, changed = self.watch(), check.Target(("bfd", *ASKED[1:]), True, 0), []
        for state, up in (("down", True), (None, True), ("up", True), ("down", False), ("up", True), ("down", False), (None, True)):
            watch.session(item, {("192.0.2.1", "main"): state} if state else {}, changed)
            self.assertEqual(item.up, up, state)

    def test_answers(self):
        token = bytes(range(8))
        reply = struct.pack("!BBHHH", 0, 0, 0, 7, 9) + token
        self.assertEqual(check.Watch.read("4", b"\x45" + bytes(19) + reply, ("192.0.2.1", 0)), ("ping", "192.0.2.1", token, 9))
        self.assertEqual(check.Watch.read("6", b"\x81" + reply[1:], ("fe80::1%eth0", 0, 0, 2)), ("ping", "fe80::1", token, 9))
        arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + bytes(6) + bytes([192, 0, 2, 1]) + bytes(10)
        self.assertEqual(check.Watch.read("arp", bytes(14) + arp + bytes(18), None), ("arp", "192.0.2.1"))
        for kind, data in (("4", b""), ("4", b"\x45" + bytes(3)), ("6", b"\x81"), ("arp", bytes(20)), ("6", b"\x88\0")):
            self.assertIsNone(check.Watch.read(kind, data, ("192.0.2.1", 0)))

    def test_checksum(self):
        packet = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + bytes(range(8))
        full = packet[:2] + struct.pack("!H", check.checksum(packet)) + packet[4:]
        self.assertEqual(check.checksum(full), 0)

    def test_nobody_to_ask_on_an_interface_with_many_neighbours(self):
        with patch.object(check, "SYS", self.root):
            for name, flags in (("eth9", "0x1003"), ("ppp9", "0x11d1")):
                (self.root / name).mkdir()
                (self.root / name / "flags").write_text(flags)
            row = {key: value for key, value in ROUTE.items() if key != "gateway"}
            for name, alone in (("ppp9", False), ("eth9", True), ("gone", False)):
                self.assertEqual(check.nobody({**row, "interface": name}), alone)
                check.checked({**row, "interface": name})
            self.assertFalse(check.nobody({**row, "interface": "eth9", "check-gateway": "none"}))
            self.assertFalse(check.nobody({**row, "interface": "eth9", "gateway": "10.9.9.1"}))
            with self.assertRaisesRegex(ValueError, "bfd needs the address"):
                check.checked({**row, "interface": "eth9", "check-gateway": "bfd"})
            # The question is never sent, which counts like one without an answer.
            asked = check.target({**row, "interface": "eth9"})
            watch, changed = check.Watch(lambda: 0.0), []
            item = check.Target(asked, True, 0.0)
            with patch.object(check, "way") as way:
                for _ in range(watch.count):
                    watch.ask(item)
                    watch.conclude(item, item.heard, changed)
                way.assert_not_called()
            self.assertEqual((item.up, changed), (False, [item]))

    def test_a_blackhole_keeps_its_preferred_source(self):
        row = net._route_record({"links": {}}, {"dst-address": "198.51.100.0/24", "blackhole": "yes", "pref-source": "10.9.9.2"})
        self.assertEqual(row, {"dst-address": "198.51.100.0/24", "blackhole": True, "pref-source": "10.9.9.2"})
        net.validate_routes({"links": {}, "routes": [{**row, ".id": "*0000000000AB"}]})
        live = {"type": "blackhole", "protocol": "static", "prefsrc": "10.9.9.2", "flags": []}
        self.assertTrue(net._same_route({**row, ".id": "*1"}, live))
        self.assertFalse(net._same_route({**row, ".id": "*1"}, {**live, "prefsrc": ""}))
        # It goes with the address, and comes back with it.
        with patch.object(net, "route") as put:
            net.settle_routes({"routes": [row, {"dst-address": "192.0.2.0/24", "blackhole": True}]})
        self.assertEqual([call.args[0] for call in put.call_args_list], [row])


class Tables(Base):
    def setUp(self):
        super().setUp()
        sections.STORE.write_text(json.dumps({"tables": {"routing/table": [{".id": "*1A", "name": "lab", "table": "700"}]}}))

    def test_a_route_names_a_table(self):
        config = {"links": {}, "routes": []}
        self.assertEqual(net._route_record(config, {**ROUTE, "routing-table": "lab"})["routing-table"], "lab")
        with self.assertRaisesRegex(ValueError, "routing/table"):
            net._route_record(config, {**ROUTE, "routing-table": "gone"})
        with self.assertRaises(ValueError):
            net._route_record(config, {**ROUTE, "routing-table": "a b"}, kept=True)

    def test_a_kept_route_of_a_missing_table_is_in_no_table(self):
        config = {"links": {}, "routes": [{**ROUTE, "routing-table": "gone", "check-gateway": "none"}]}
        net.validate_routes(config)
        with patch.object(net, "command") as run:
            self.assertFalse(net.route(config["routes"][0], config=config))
            run.assert_not_called()

    def test_a_configuration_without_the_new_settings_is_unchanged(self):
        row = {key: value for key, value in ROUTE.items() if key != "check-gateway"}
        self.assertEqual(net._route_record({"links": {}}, row), row)


if __name__ == "__main__":
    unittest.main()
