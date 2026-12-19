# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Scripting device adapter tests. No call reaches a real router or CLI."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
from openros_script import run, ScriptError
import openros_script_commands as adapter


class ScriptCommandTests(unittest.TestCase):
    def setUp(self):
        network = patch("openros_network.load", return_value={
            "addresses": [["lanA", "192.0.2.1/24"]], "routes": []})
        self.network = network.start()
        self.addCleanup(network.stop)
        mock = patch.object(adapter.management, "cli")
        self.cli = mock.start()
        self.addCleanup(mock.stop)
        # No accidental host subprocess calls, even through alternative paths.
        proc = patch.object(adapter.management.subprocess, "run", side_effect=AssertionError("unexpected subprocess"))
        proc.start()
        self.addCleanup(proc.stop)
        self.rows = {
            ("interface", "print"): [
                {"name": "lanA", "mtu": "1500", "type": "ether", "state": "up"},
                {"name": "lanB", "mtu": "1400", "type": "ether", "state": "down"},
                {"name": "br0", "mtu": "1400", "type": "bridge", "state": "up"}],
            ("system", "identity"): {"name": "lab"},
            ("system", "resource"): {"version": "0.2"},
            ("ip", "address", "print"): [
                {"interface": "lanA", "address": "192.0.2.1/24"},
                {"interface": "lanA", "address": "2001:db8::1/64"}],
            ("ip", "firewall", "filter", "print"): [
                {".id": "*A", "chain": "input", "action": "drop", "comment": "bad"}],
            ("ip", "pool", "print"): [{"name": "lanPool", "ranges": "192.0.2.10-192.0.2.30"}],
            ("ip", "dhcp-server", "print"): [{"interface": "lanA", "name": "server", "disabled": False}],
            ("ip", "dhcp-server", "lease", "print"): [
                {"mac-address": "02:00:00:00:00:07", "address": "192.0.2.7", "server": "server"}],
            ("interface", "wireguard", "print"): [{"name": "wg1", "type": "wireguard"}],
            ("queue", "simple", "print"): [{"name": "egress", "target": "lanA", "max-limit": "5M/5M"}],
        }
        self.cli.side_effect = lambda *args: self.rows.get(args)
        self.out = []

    def execute(self, source):
        return run(source, adapter.command, output=self.out.append)

    def test_singletons(self):
        self.execute(':put [/system/identity/get name]; :put [/system resource get value-name=version]')
        self.assertEqual(self.out, ["lab", "0.2"])
        self.execute('/system identity set name="box-2"')
        self.cli.assert_called_with("system", "identity", "set", "box-2")
        self.assertRegex(self.execute("/system clock get time"), r"^\d\d:\d\d:\d\d$")

    def test_queries(self):
        self.execute('''
            :put [/interface print count-only where mtu >= 1450]
            :put [:len [/interface find where name~"^lan" running=no]]
            :put [/interface get [find where name=lanB] mtu]
            :put [/ip address get [find interface=lanA] address]
            :put [/interface bridge print count-only]
        ''')
        self.assertEqual(self.out, ["1", "1", "1400", "192.0.2.1/24", "1"])
        rows = self.execute("/interface print as-value where name=lanB or name=br0")
        self.assertEqual([row["name"] for row in rows], ["lanB", "br0"])

    def test_select_and_update(self):
        self.execute('/interface set [find where name=lanB] mtu=1472')
        self.cli.assert_called_with("interface", "set", "lanB", "mtu=1472")
        self.execute('/interface disable [find where type=ether]')
        self.cli.assert_any_call("interface", "set", "lanA", "down")
        self.cli.assert_any_call("interface", "set", "lanB", "down")
        self.execute('/interface enable 0')
        self.cli.assert_called_with("interface", "set", "lanA", "up")
        self.execute('/ip firewall filter remove [find comment="bad"]')
        self.cli.assert_called_with("ip", "firewall", "filter", "remove", "id=*A")

    def test_where_patterns(self):
        self.execute(r'''
            :put [:len [/interface find where name~"^lan[A-Z]+\$"]]
            :put [/interface print count-only where name !~ "^lan.*"]
        ''')
        self.assertEqual(self.out, ["2", "1"])
        with self.assertRaisesRegex(ScriptError, "unsupported regular expression"):
            self.execute('/interface disable [find where name~"(a+)+"]')
        self.assertTrue(all(c.args == ("interface", "print") for c in self.cli.call_args_list))

    def test_typed_results_and_subnets(self):
        self.execute(r'''
            :put [/ip address print count-only where address in 192.0.2.0/24]
            :put [/ip address print count-only where address in 198.51.100.0/24]
            :put [:typeof [/ip address get 0 address]]
            :put [:typeof ([:pick [/interface find] 0])]
            :put [:typeof [/system clock get time]]
            :put [/interface print count-only where name~"^(lan|br)[A-Z0-9]{1,2}\$"]
        ''')
        self.assertEqual(self.out, ["1", "0", "ip-prefix", "id", "time", "3"])

    def test_network_commands(self):
        self.execute('/interface vlan add name=tag20 interface=lanA vlan-id=20')
        self.cli.assert_called_with("interface", "vlan", "add", "name=tag20", "interface=lanA", "vlan-id=20")
        self.execute('/ip address add interface=lanA address=192.0.2.4/24')
        self.cli.assert_called_with("ip", "address", "add", "lanA", "192.0.2.4/24")
        self.execute('/ip address remove [find where address="192.0.2.1/24"]')
        self.cli.assert_called_with("ip", "address", "remove", "lanA", "192.0.2.1/24")
        self.execute('/ipv6 address add interface=lanA address=2001:db8::1/64')
        self.cli.assert_called_with("ipv6", "address", "add", "interface=lanA", "address=2001:db8::1/64")
        self.execute('/ip dns set servers=192.0.2.1 allow-remote-requests=yes')
        self.cli.assert_called_with("ip", "dns", "set", "servers=192.0.2.1", "allow-remote-requests=yes")
        self.execute('/ip firewall nat add chain=srcnat action=masquerade out-interface=lanB')
        self.cli.assert_called_with("ip", "firewall", "nat", "add", "chain=srcnat", "action=masquerade",
                                    "out-interface=lanB")

    def test_dhcp_and_queue(self):
        self.execute('/ip pool set [find name=lanPool] ranges=192.0.2.20-192.0.2.40')
        self.cli.assert_called_with("ip", "pool", "set", "ranges=192.0.2.20-192.0.2.40", "name=lanPool")
        self.execute('/ip dhcp-server disable [find where disabled=no]')
        self.cli.assert_called_with("ip", "dhcp-server", "disable", "interface=lanA")
        self.execute('/ip dhcp-server lease remove [find address=192.0.2.7]')
        self.cli.assert_called_with("ip", "dhcp-server", "lease", "remove", "mac-address=02:00:00:00:00:07")
        self.execute('/queue simple set [find name=egress] max-limit=8M/8M')
        self.cli.assert_called_with("queue", "simple", "add", "target=lanA", "name=egress", "max-limit=8M/8M")

    def test_unsupported_selector_does_not_mutate(self):
        for source in ("/interface disable [find name=missing]", "/interface disable 88",
                       "/interface set [find name=lanA] name=other mtu=1400"):
            with self.subTest(source=source), self.assertRaises(ScriptError):
                self.execute(source)
        self.assertTrue(all(c.args == ("interface", "print") for c in self.cli.call_args_list))

    def test_dynamic_address_cannot_be_removed_by_id(self):
        self.network.return_value["addresses"].clear()
        with self.assertRaisesRegex(ScriptError, "dynamic or unmanaged"):
            self.execute('/ip address remove [find where interface=lanA]')
        self.assertTrue(all(c.args == ("ip", "address", "print") for c in self.cli.call_args_list))

    def test_rejected_before_subprocess(self):
        for words in (["/system", "reboot"], ["/system", "shutdown"], ["!id"], ["sh", "id"],
                      ["/user", "print"], ["/tool", "fetch", "url=http://example.test"],
                      ["/interface", "pppoe-server", "add", "name=foo"],
                      ["/interface", "wireguard", "add", "name=wg0", "private-key=value"],
                      ["/interface", "wireguard", "add", "name=wg0", "key=value"],
                      ["/ip", "address", "add", "interface=lanA", "address=bad"],
                      ["/ip", "route", "add", "dst-address=::/0", "gateway=2001:db8::1"],
                      ["/system", "identity", "set", "name=a", "name=b"],
                      ["/system", "identity", "set", "name=a;reboot"],
                      ["/ip", "dns", "set", "arbitrary=1"]):
            with self.subTest(words=words), self.assertRaises(ValueError):
                adapter.command(words)
        self.cli.assert_not_called()


if __name__ == "__main__":
    unittest.main()
