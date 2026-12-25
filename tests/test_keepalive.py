# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The keepalive of the IP tunnels: its packets, when a far end counts as gone, and what that does to the routes."""
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rootfs/usr/local/bin"))
import openros_interfaces as links
import openros_keepalive as alive
import openros_network as net

NEAR, FAR, NEAR6, FAR6 = "192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"
ROUTE = {".id": "*000000000001", "dst-address": "198.51.100.0/24", "interface": "gre1"}


def ends(kind):
    return (NEAR6, FAR6) if alive.WIRE[kind][0] == 6 else (NEAR, FAR)


class Packets(unittest.TestCase):
    def test_one_end_answers_what_the_other_asks(self):
        for kind, core in (("gre", b"\0\0\0\0"), ("ipip", b""), ("ip6gre", b"\0\0\x86\xdd"), ("ip6tnl", b"")):
            near, far = ends(kind)
            with self.subTest(kind=kind):
                asked = alive.request(kind, far, near)
                self.assertEqual(alive.answer(kind, near, far, asked), core)
                self.assertLessEqual(len(asked) + (20 if alive.WIRE[kind][0] == 4 else 0), alive.LONGEST)
                # An answer is no question, so two routers do not send it to and fro.
                self.assertIsNone(alive.answer(kind, near, far, core))

    def test_a_request_holds_a_packet_for_its_sender(self):
        packet = alive.request("gre", NEAR, FAR)
        self.assertEqual((packet[:4], packet[4], len(packet)), (b"\0\0\x08\0", 0x45, 28))
        self.assertEqual((packet[16:20], packet[20:24], packet[24:]), (bytes((192, 0, 2, 2)), bytes((192, 0, 2, 1)), bytes(4)))
        total = sum(struct.unpack("!10H", packet[4:24]))
        self.assertEqual((total >> 16) + (total & 0xFFFF), 0xFFFF)

    def test_nothing_else_gets_an_answer(self):
        good = alive.request("gre", FAR, NEAR)
        for name, data in (("other target", alive.request("gre", "192.0.2.9", NEAR)), ("other source", alive.request("gre", FAR, "192.0.2.9")),
                           ("longer", good + b"\0"), ("a flag", b"\x20" + good[1:]), ("content", good[:-1] + b"\1"),
                           ("other protocol", good[:13] + b"\x06" + good[14:]), ("short", good[:10]), ("empty", b"")):
            with self.subTest(name):
                self.assertIsNone(alive.answer("gre", NEAR, FAR, data))

    def test_a_6to4_tunnel_has_no_answer(self):
        self.assertEqual(alive.request("sit", NEAR, FAR), bytes(40))
        self.assertIsNone(alive.answer("sit", NEAR, FAR, bytes(40)))

    def test_the_length_of_the_reference_in_gre6(self):
        asked = alive.request("ip6gre", FAR6, NEAR6)
        self.assertEqual(asked[8:10], b"\0\4")
        self.assertEqual(alive.answer("ip6gre", NEAR6, FAR6, asked[:8] + b"\4\0" + asked[10:]), b"\0\0\x86\xdd")

    def test_times(self):
        self.assertEqual((alive.timer("10s,10"), alive.timer("1m30s,3"), alive.timer(""), alive.timer(None)), ((10, 10), (90, 3), None, None))
        for wrong in ("0s,3", "often", "10s,0", "10s,x"):
            with self.subTest(wrong), self.assertRaises(ValueError):
                alive.timer(wrong)


class Router(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(alive, "STATE", self.root / "keepalive.json"))
        self.enterContext(patch.object(net, "STATE", self.root / "network.json"))
        self.enterContext(patch.object(alive, "SYS", self.root / "sys"))
        self.folder = self.root / "sys/gre1"
        (self.folder / "statistics").mkdir(parents=True)
        for name, value in (("flags", "0x91"), ("ifindex", "7"), ("operstate", "unknown"), ("link_mode", "0"), ("statistics/rx_packets", "0")):
            (self.folder / name).write_text(value + "\n")

    def tunnel(self, now=0, **before):
        return alive.Tunnel("gre1", "gre", NEAR, FAR, (10, 3), 7, before, now)

    def test_a_far_end_that_was_never_heard(self):
        item = self.tunnel()
        self.assertFalse(item.up)
        self.assertFalse(item.turn(500))
        self.assertEqual(item.downs, 0)

    def test_a_far_end_that_falls_silent_and_comes_back(self):
        item = self.tunnel()
        self.assertTrue(item.said(1))
        self.assertFalse(item.said(2))
        self.assertEqual([item.turn(now) for now in (12, 31.9, 32)], [False, False, True])
        self.assertEqual((item.up, item.downs, sorted(item.seen)), (False, 1, ["down", "up"]))
        # Any packet that comes through the tunnel says that the far end is there.
        (self.folder / "statistics/rx_packets").write_text("1\n")
        self.assertTrue(item.turn(40))
        self.assertTrue(item.up)

    def test_what_the_kernel_is_told(self):
        with patch.object(net, "command") as run:
            self.tunnel().mark()
            self.assertEqual(run.call_args.args, ("ip", "link", "set", "dev", "gre1", "mode", "dormant", "state", "dormant"))
            (self.folder / "link_mode").write_text("1\n")
            (self.folder / "operstate").write_text("dormant\n")
            run.reset_mock()
            self.tunnel().mark()
            run.assert_not_called()
            self.tunnel(up=True).mark()
            self.assertEqual(run.call_args.args[-2:], ("state", "up"))
            alive.Tunnel("gre1", "gre", NEAR, FAR, None, 7, {}, 0).mark()
            self.assertEqual(run.call_args.args[-4:], ("mode", "default", "state", "up"))

    def test_which_tunnels_are_looked_after(self):
        link = {"kind": "tunnel", "proto": "gre", "name": "gre1", "remote": FAR, "local": NEAR, "options": {"keepalive": "10s,3"}}
        many = {"kind": "tunnel", "proto": "sit", "name": "sit1", "local": NEAR}
        with patch.object(net, "load", side_effect=lambda: json.loads(net.STATE.read_text())):
            net.STATE.write_text(json.dumps({"links": {"gre1": link, "sit1": many, "br1": {"kind": "bridge"}}}))
            watch = alive.Watch()
            self.assertEqual(watch.wanted(), {"gre1": ("gre", NEAR, FAR, (10, 3), 7)})
            (self.folder / "flags").write_text("0x90\n")
            self.assertEqual(watch.wanted(), {})

    def test_the_routes_through_a_silent_tunnel(self):
        inside = {**ROUTE, "interface": "", "gateway": "10.0.0.2"}
        outside = {**ROUTE, "interface": "", "gateway": "10.0.1.2"}
        self.assertFalse(alive.lost(ROUTE))
        alive.STATE.write_text(json.dumps({"gre1": {"up": False, "nets": ["10.0.0.0/30"], "downs": 1}}))
        self.assertEqual([alive.lost(row) for row in (ROUTE, inside, outside, {**ROUTE, "interface": "gre2"}, {"blackhole": True})],
                         [True, True, False, False, False])
        with patch.object(net, "command", return_value="[]") as run:
            self.assertFalse(net.route(ROUTE, config={"links": {}, "routes": [ROUTE]}))
            run.assert_not_called()

    def test_a_change_moves_the_routes(self):
        other = {**ROUTE, "interface": "ether1"}
        silent, heard = ({"gre1": {"up": up, "nets": [], "downs": 0}} for up in (False, True))
        with patch.object(net, "load", return_value={"routes": [ROUTE, other]}), patch.object(net, "route") as route:
            alive.Watch.routes(heard, silent)
            self.assertEqual([call.args for call in route.call_args_list], [(ROUTE, True)])
            route.reset_mock()
            alive.Watch.routes(silent, heard)
            self.assertEqual([call.args for call in route.call_args_list], [(ROUTE, False)])
            route.reset_mock()
            alive.Watch.routes(heard, heard)
            route.assert_not_called()

    def test_the_row_of_a_tunnel(self):
        info = {"remote": FAR, "local": NEAR}
        config = {"settings": {}, "links": {}}

        def row(keepalive):
            found = {"name": "gre1", "kind": "gre", "running": True, "keepalive": keepalive, "last-link-up": 5}
            links._tunnel_row(found, {}, info, config)
            return found
        self.assertTrue(row("")["running"])
        # A tunnel is not running before its far end was heard.
        self.assertFalse(row("10s,10")["running"])
        alive.STATE.write_text(json.dumps({"gre1": {"up": True, "nets": [], "downs": 2, "seen": {"up": 9.5}}}))
        found = row("10s,10")
        self.assertEqual((found["running"], found["link-downs"], found["last-link-up"]), (True, "2", 9.5))


if __name__ == "__main__":
    unittest.main()
