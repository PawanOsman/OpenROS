# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Scripting device adapter tests. No call reaches a real router or CLI."""
import sys
import tempfile
import unittest
from importlib.util import find_spec
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
from openros_script import run, ScriptError
import openros_script_commands as adapter
import openros_scripts as scripts


class ScriptCommandTests(unittest.TestCase):
    def setUp(self):
        # The clock's lock is a file of the running router.
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch("openros_time.RUN", folder))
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
            ("ip", "pool", "print"): [{"name": "lanPool", "ranges": "192.0.2.10-192.0.2.30"}],
            ("ip", "dhcp-server", "print"): [
                {".id": "*5", "interface": "lanA", "name": "server", "disabled": False}],
            ("ip", "dhcp-server", "lease", "print"): [
                {".id": "*7", "mac-address": "02:00:00:00:00:07", "address": "192.0.2.7", "server": "server"}],
            ("interface", "wireguard", "print"): [{"name": "wg1", "type": "wireguard"}],
        }
        self.cli.side_effect = lambda *args: self.rows.get(args)
        # The DHCP tables are read without a command of their own.
        self.enterContext(patch.object(adapter.management, "dhcp_rows", side_effect=lambda base: self.rows[(*base.split("/"), "print")]))
        # The rows of the DHCP menus are read without a command.
        self.enterContext(patch.object(adapter.management, "dhcp_rows", side_effect=lambda base: self.rows.get((*base.split("/"), "print"), [])))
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

    def test_a_condition_compares_with_an_expression(self):
        self.execute('''
            :global x "A"; :global n 100
            :put [/interface print count-only where name="lan".$x]
            :put [/interface print count-only where mtu=$n+1300]
            :put [/interface print count-only where name="lan".$x or name="br"."0"]
            :put [/interface print count-only where mtu=$n*14 type="ether"]
            :put [/interface print count-only where mtu=1300 + $n && !(type="ether")]
            :put [/interface get [find name="lan".$x] mtu]
        ''')
        self.assertEqual(self.out, ["1", "2", "2", "1", "1", "1500"])

    def test_select_and_update(self):
        self.execute('/interface set [find where name=lanB] mtu=1472')
        self.cli.assert_called_with("interface", "set", "lanB", "mtu=1472")
        self.execute('/interface disable [find where type=ether]')
        self.cli.assert_any_call("interface", "set", "lanA", "down")
        self.cli.assert_any_call("interface", "set", "lanB", "down")
        self.execute('/interface enable 0')
        self.cli.assert_called_with("interface", "set", "lanA", "up")
        with patch("openros_firewall.shown", return_value=[{".id": "*A", "chain": "input", "action": "drop", "comment": "bad"}]), \
             patch("openros_firewall.change", return_value={".id": "*A"}) as change:
            self.execute('/ip firewall filter remove [find comment="bad"]')
            change.assert_called_with("filter", "remove", {}, "*A")

    def test_where_patterns(self):
        self.execute(r'''
            :put [:len [/interface find where name~"^lan[A-Z]+\$"]]
            :put [/interface print count-only where name !~ "^lan.*"]
        ''')
        self.assertEqual(self.out, ["2", "1"])
        with self.assertRaisesRegex(ScriptError, "regular expression|regex"):
            self.execute(r'/interface disable [find where name~"(a)\\1"]')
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
        # As in RouterOS 7.24, the address property of /ip address is text.
        self.assertEqual(self.out, ["1", "0", "str", "id", "time", "3"])

    def test_network_commands(self):
        self.execute('/interface vlan add name=tag20 interface=lanA vlan-id=20')
        self.cli.assert_called_with("interface", "vlan", "add", "name=tag20", "interface=lanA", "vlan-id=20")
        self.execute('/ip address add interface=lanA address=192.0.2.4/24')
        self.cli.assert_called_with("ip", "address", "add", "lanA", "192.0.2.4/24")
        self.execute('/ip address remove [find where address="192.0.2.1/24"]')
        self.cli.assert_called_with("ip", "address", "remove", "lanA", "192.0.2.1/24")
        with patch("openros_ipv6_address.change", return_value={".id": "*1"}) as change:
            self.execute('/ipv6 address add interface=lanA address=2001:db8::1/64')
            change.assert_called_with("add", {"interface": "lanA", "address": "2001:db8::1/64"})
        self.execute('/ip dns set servers=192.0.2.1 allow-remote-requests=yes')
        self.cli.assert_called_with("ip", "dns", "set", "servers=192.0.2.1", "allow-remote-requests=yes")
        with patch("openros_firewall.change", return_value={".id": "*1"}) as change:
            self.execute('/ip firewall nat add chain=srcnat action=masquerade out-interface=lanB')
            change.assert_called_with("nat", "add", {"chain": "srcnat", "action": "masquerade", "out-interface": "lanB"}, None)

    def test_dhcp_and_queue(self):
        self.execute('/ip pool set [find name=lanPool] ranges=192.0.2.20-192.0.2.40')
        self.cli.assert_called_with("ip", "pool", "set", "ranges=192.0.2.20-192.0.2.40", "name=lanPool")
        self.execute('/ip dhcp-server disable [find where disabled=no]')
        # Servers are selected by the ID that the DHCP table itself assigned.
        self.cli.assert_called_with("ip", "dhcp-server", "disable", "numbers=*5")
        self.execute('/ip dhcp-server lease remove [find address=192.0.2.7]')
        self.cli.assert_called_with("ip", "dhcp-server", "lease", "remove", "numbers=*7")

    def test_queues(self):
        with patch("openros_qos.read", return_value=[{".id": "*3", "name": "egress", "target": "lanA", "max-limit": "5000000/5000000"}]), \
             patch("openros_qos.change", return_value={".id": "*3"}) as change, patch("openros_admin.record"):
            self.execute('/queue simple set [find name=egress] max-limit=8M/8M')
            change.assert_called_with("queue/simple", "set", {".id": "*3", "max-limit": "8M/8M"})
            self.execute('/queue simple add target=192.0.2.0/24')
            change.assert_called_with("queue/simple", "add", {"target": "192.0.2.0/24"})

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


@unittest.skipUnless(find_spec("dns"), "needs dnspython")
class Names(unittest.TestCase):
    """:resolve with names, addresses and a server of its own."""

    def setUp(self):
        self.enterContext(patch("openros_network.load", return_value={"dns-static": {"1": {"name": "own.lab", "address": "192.0.2.7"}}}))
        self.asked = []

        def ask(resolver, name, kind, **_):
            self.asked.append((resolver.nameservers, resolver.port, name, kind))
            return [SimpleNamespace(target="host.lab.", address="192.0.2.9")]
        self.enterContext(patch("dns.resolver.Resolver.resolve", ask))

    def test_an_address_gives_its_name(self):
        self.assertEqual(scripts._resolve("192.0.2.9", "any", network=True), "host.lab.")
        self.assertEqual(self.asked, [(["127.0.0.1"], 53, "9.2.0.192.in-addr.arpa.", "PTR")])
        with self.assertRaisesRegex(ValueError, "no address"):
            scripts._resolve("2001:db8::1", "any", network=True)

    def test_a_server_of_its_own(self):
        self.assertEqual(str(scripts._resolve("far.lab", "ipv4", "192.0.2.53", "5353", network=True)), "192.0.2.9")
        self.assertEqual(self.asked, [(["192.0.2.53"], 5353, "far.lab.", "A")])
        for server, port in (("ns.lab", "53"), ("224.0.0.1", "53"), ("0.0.0.0", "53"), ("192.0.2.53", "0"), ("192.0.2.53", "70000")):
            with self.subTest(server=server, port=port), self.assertRaises(ValueError):
                scripts._resolve("far.lab", "ipv4", server, port, network=True)

    def test_without_the_right_to_test_only_own_names(self):
        self.assertEqual(str(scripts._resolve("own.lab", "any", network=False)), "192.0.2.7")
        for name in ("far.lab", "192.0.2.9"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "policy"):
                scripts._resolve(name, "any", network=False)
        self.assertEqual(self.asked, [])


if __name__ == "__main__":
    unittest.main()
