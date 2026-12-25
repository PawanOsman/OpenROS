# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""A WireGuard peer with a host name is set at once, and its name is looked up when there is a DNS server."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "rootfs/usr/local/bin"), str(ROOT / "tests")]
import sandbox  # noqa: E402,F401
import openros_network as net  # noqa: E402
import openros_peer_names as names  # noqa: E402

KEY = "A" * 43 + "="


def peer(endpoint="vpn.example:51820", **more):
    return {"interface": "wg0", "public-key": KEY, "allowed-address": "10.6.0.2/32", "endpoint": endpoint, **more}


class Peers(unittest.TestCase):
    def test_what_is_a_name(self):
        for endpoint, found in (("vpn.example:51820", ("vpn.example", 51820)), ("192.0.2.1:5", None), ("[2001:db8::1]:5", None)):
            with self.subTest(endpoint=endpoint):
                self.assertEqual(names.host_name(peer(endpoint)), found)
        self.assertIsNone(names.host_name(peer(responder="true")))
        self.assertIsNone(names.host_name({"interface": "wg0"}))

    def test_wg_gets_no_name(self):
        for endpoint, given in (("vpn.example:51820", False), ("192.0.2.1:5", True)):
            with self.subTest(endpoint=endpoint), patch.object(net, "command") as command:
                net.apply_peer(peer(endpoint, **{"persistent-keepalive": 25}))
            self.assertEqual("endpoint" in command.call_args.args, given)
            self.assertIn("persistent-keepalive", command.call_args.args)

    def test_a_command_that_hangs_is_an_error_without_its_words(self):
        with patch.object(net.subprocess, "run", side_effect=subprocess.TimeoutExpired(["wg", "secret"], 20)):
            with self.assertRaisesRegex(ValueError, "^wg did not answer within 20 seconds$"):
                net.command("wg", "secret")


class Looks(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        mock = patch.object(net, "STATE", Path(folder.name) / "network.json")
        mock.start()
        self.addCleanup(mock.stop)
        self.now, self.running, self.dns, self.asked, self.called = 1000.0, {("wg0", KEY): ("(none)", 0)}, None, [], []
        self.save(peer())
        self.names = names.Names(states=lambda: self.running, look_up=self.look_up, call=self.call, clock=lambda: self.now)

    def save(self, *peers):
        net.STATE.write_text(json.dumps({"peers": {f"{at}": row for at, row in enumerate(peers)}}))
        # Two changes in one tick of the clock have the same time.
        self.saved = getattr(self, "saved", 0) + 10 ** 9
        os.utime(net.STATE, ns=(self.saved, self.saved))

    def look_up(self, host, port):
        self.asked.append((self.now - 1000, host))
        return self.dns and f"{self.dns}:{port}"

    def call(self, which, name, endpoint):
        self.called.append((which, name, endpoint))
        self.running[which] = endpoint, self.running[which][1]

    def run_for(self, seconds):
        for _ in range(seconds):
            self.names.look()
            self.now += 1

    def test_it_asks_until_there_is_an_address(self):
        self.run_for(20)
        self.assertEqual([when for when, _ in self.asked], [0, 1, 3, 8, 18])
        self.dns = "192.0.2.7"
        self.run_for(30)
        self.assertEqual(self.called, [(("wg0", KEY), ("vpn.example", 51820), "192.0.2.7:51820")])

    def test_one_that_answers_is_left_alone_and_a_silent_one_is_looked_up_again(self):
        self.dns = "192.0.2.7"
        self.names.look()
        self.running["wg0", KEY] = "198.51.100.9:4", self.now  # the other side moved, and the kernel followed
        self.run_for(names.SILENT)
        self.assertEqual(len(self.asked), 1)
        self.dns = "192.0.2.8"
        self.run_for(60)
        self.assertEqual(self.called[-1][2], "192.0.2.8:51820")
        self.assertEqual(len(self.called), 2)

    def test_a_changed_peer_is_looked_up_at_once(self):
        self.run_for(20)
        self.save(peer("other.example:1"))
        self.names.look()
        self.assertEqual(self.asked[-1], (20, "other.example"))
        self.save(peer("192.0.2.1:1"))
        self.run_for(40)
        self.assertEqual(self.asked[-1], (20, "other.example"))

    def test_one_that_does_not_run_is_not_asked_for(self):
        self.running.clear()
        self.run_for(10)
        self.assertEqual(self.asked, [])

    def test_a_peer_that_changed_meanwhile_gets_nothing(self):
        with patch.object(names, "LOCK", net.STATE.with_name("lock")), patch.object(net, "command") as command:
            names.call(("wg0", KEY), ("old.example", 51820), "192.0.2.7:51820")
            command.assert_not_called()
            names.call(("wg0", KEY), ("vpn.example", 51820), "192.0.2.7:51820")
        self.assertEqual(command.call_args.args, ("wg", "set", "wg0", "peer", KEY, "endpoint", "192.0.2.7:51820"))


if __name__ == "__main__":
    unittest.main()
