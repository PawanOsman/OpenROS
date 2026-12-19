# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Run with python3 -m unittest discover -s oss/tests -p test_firewall.py on Linux.

All nft invocations are mocked. Test state is isolated in a temporary directory.
"""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_firewall as fw


class FirewallTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        state = patch.object(fw, "STATE", Path(folder.name) / "firewall.json")
        state.start()
        self.addCleanup(state.stop)
        nft = patch.object(fw.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", ""))
        self.nft = nft.start()
        self.addCleanup(nft.stop)

    def cli(self, *words, **flags):
        opts = dict(w.split("=", 1) for w in words if "=" in w)
        args = [w for w in words if "=" not in w]
        verb = args.pop(0) if args else "print"
        a = SimpleNamespace(action=verb, _verb=verb, action_kw=args, kv=opts, json=True, **flags)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            fw.dispatch(a)
        return json.loads(out.getvalue())

    def transaction(self):
        self.assertEqual(self.nft.call_args.args[0], ["nft", "-f", "-"])
        return self.nft.call_args.kwargs["input"]

    def test_flat_filter_and_scoped_nat(self):
        self.cli("add", "forward", "drop", protocol="icmp")
        nat = self.cli("nat", "add", "chain=srcnat", "out-interface=lanB", "action=masquerade")
        data = self.transaction()
        self.assertNotIn("flush ruleset", data)
        self.assertIn("type nat hook postrouting priority 100", data)
        self.assertIn('oifname "lanB" counter masquerade', data)
        self.assertIn("meta l4proto icmp counter drop", data)
        self.assertEqual(self.cli("nat", "print"), [nat])
        self.assertEqual(len(self.cli()["rules"]), 2)
        self.assertIn("nftables", self.cli())
        self.cli("nat", "remove", "numbers=0")
        self.assertNotIn("masquerade", self.transaction())
        self.assertEqual(len(self.cli("filter")), 1)

    def test_dnat_and_replay(self):
        fw.replay()
        self.nft.assert_not_called()
        row = self.cli("nat", "add", "chain=dstnat", "action=dst-nat", "protocol=tcp",
                       "dst-port=443", "to-addresses=192.0.2.7", "to-ports=8443")
        data = self.transaction()
        self.assertIn("type nat hook prerouting priority -100", data)
        self.assertIn("tcp dport 443 counter dnat to 192.0.2.7:8443", data)
        fw.replay()
        self.assertEqual(data, self.transaction())
        self.cli("remove", "id=" + row[".id"])
        self.assertEqual(self.cli("nat"), [])

    def test_scoped_flush_and_state_match(self):
        self.cli("add", "chain=srcnat", "action=src-nat", "to-addresses=192.0.2.3")
        self.cli("filter", "add", "chain=forward", "connection-state=established,related", "action=accept")
        self.assertIn("ct state established,related counter accept", self.transaction())
        self.cli("filter", "flush")
        self.assertIn("snat to 192.0.2.3", self.transaction())
        self.assertEqual(self.cli("filter"), [])
        self.cli("flush")
        self.assertEqual(self.cli()["rules"], [])

    def test_address_list_membership_and_replay(self):
        entry = self.cli("address-list", "add", "list=lan.a", "address=192.0.2.2")
        self.cli("address-list", "add", "list=lan-a", "address=198.51.100.0/24")
        self.assertEqual(self.cli("address-list")[0], entry)
        self.assertEqual(self.cli()["address-list"][0][".id"], entry[".id"])
        self.cli("filter", "add", "chain=forward", "src-address-list=lan.a", "action=drop")
        self.cli("nat", "add", "chain=srcnat", "dst-address-list=lan-a", "action=masquerade")
        tx = self.transaction()
        self.assertNotEqual(fw._set_name("lan.a"), fw._set_name("lan-a"))
        self.assertIn("ip saddr @" + fw._set_name("lan.a"), tx)
        self.assertIn("ip daddr @" + fw._set_name("lan-a"), tx)
        self.assertIn("192.0.2.2/32", tx)
        self.cli("address-list", "remove", "id=" + entry[".id"])
        tx = self.transaction()
        self.assertNotIn("192.0.2.2", tx)
        self.assertIn("ip saddr @" + fw._set_name("lan.a"), tx)
        fw.replay()
        self.assertEqual(tx, self.transaction())

    def test_bad_inputs_never_reach_nft(self):
        for words in (
            ("filter", "add", "chain=srcnat", "action=masquerade"),
            ("address-list", "add", "list=bad;name", "address=192.0.2.1"),
            ("address-list", "add", "list=lab", "address=no"),
            ("filter", "add", "src-address-list=bad name"),
            ("nat", "add", "chain=dstnat", "action=dst-nat"),
            ("add", "src-address=invalid"),
            ("add", "dst-port=65536"),
            ("add", "protocol=icmp", "dst-port=80"),
            ("add", "action=drop", "comment=bad\nvalue"),
            ("add", "in-interface=bad;name"),
            ("add", "chain=unknown"),
            ("add", "unsupported=yes"),
            ("mangle", "add"),
            ("remove", "7"),
            ("flush", "unknown=value"),
        ):
            with self.subTest(words=words), self.assertRaises(SystemExit):
                self.cli(*words)
        self.nft.assert_not_called()
        self.assertFalse(fw.STATE.exists())

    def test_failed_transaction_preserves_saved_rules(self):
        self.cli("add", "chain=forward", "action=drop")
        before = fw.STATE.read_bytes()
        self.nft.return_value = subprocess.CompletedProcess([], 1, "", "kernel rejected transaction")
        with self.assertRaisesRegex(SystemExit, "kernel rejected transaction"):
            self.cli("flush")
        self.assertEqual(fw.STATE.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
