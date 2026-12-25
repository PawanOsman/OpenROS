# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The logic behind the firewall, queue and IPv6 windows."""
import ipaddress
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))

import openros_conntrack as conntrack
import openros_dhcp6 as dhcp6
import openros_dhcp6_client as client
import openros_dhcp6_events as events
import openros_dhcp_edge as edge
import openros_ipv6_address as address
import openros_ppp_dns as dns
import openros_qos as qos
import openros_winbox_firewall_data as data
import openros_winbox_firewall_windows as windows

TCP = ("ipv4     2 tcp      6 431999 ESTABLISHED src=10.0.0.2 dst=192.0.2.1 sport=40000 dport=80 packets=5 bytes=400 "
       "src=192.0.2.1 dst=203.0.113.9 sport=80 dport=40000 packets=4 bytes=900 [ASSURED] mark=0 use=1 id=77")
LEASE = {"QUERY6_REMOTE_ADDR": "fe80::2", "QUERY6_IFACE_NAME": "lan0", "LEASES6_SIZE": "2", "DELETED_LEASES6_SIZE": "0",
         "LEASES6_AT0_ADDRESS": "2001:db8::10", "LEASES6_AT0_TYPE": "IA_NA", "LEASES6_AT0_PREFIX_LEN": "128", "LEASES6_AT0_SUBNET_ID": "1",
         "LEASES6_AT0_VALID_LIFETIME": "100", "LEASES6_AT1_ADDRESS": "2001:db8:5::", "LEASES6_AT1_TYPE": "IA_PD",
         "LEASES6_AT1_PREFIX_LEN": "56", "LEASES6_AT1_SUBNET_ID": "1", "LEASES6_AT1_VALID_LIFETIME": "100"}


class SplitTest(unittest.TestCase):
    def test_every_split_property_comes_back(self):
        for key, value in (("limit", "10/60s,5:packet"), ("dst-limit", "1,5,dst-address/100s"), ("time", "8h-17h,mon,tue"), ("time", "!8h-17h,mon,tue"),
                           ("psd", "21,3s,3,1"), ("connection-limit", "100,32"), ("tos", "0x10/0xf0"), ("icmp-options", "3:1"),
                           ("headers", "!hop,dst:contains"), ("new-ttl", "set:64")):
            self.assertEqual(data.joined(key, data.split(key, value)), value, key)

    def test_what_was_not_sent_stays(self):
        self.assertEqual(data.gathered({"limit/burst": "9"}, {"limit": "10/60s,5:bit"}), {"limit": "10/60s,9:bit"})
        self.assertEqual(data.gathered({"limit": ""}, {"limit": "10,5:packet"}), {"limit": ""})
        self.assertEqual(data.gathered({"limit": "true"}, {}), {"limit": "1,5:packet"})

    def test_icmp_types_by_number(self):
        self.assertEqual(data.numbered("!echo request:0", {"type": "static", "map": {"8": "echo request"}}), "!8:0")

    def test_a_matcher_without_a_use_is_refused(self):
        write = data.refused("Randomise Ports", "Linux has no full cone NAT")["write"]
        write("", {})
        write("false", {})
        with self.assertRaisesRegex(ValueError, "Randomise Ports is not available on OpenROS: Linux has no full cone NAT"):
            write("true", {})

    def test_the_fields_of_every_matcher_come_back(self):
        import openros_winbox_forms as forms
        from openros_winbox_codec import M2
        row = {"content": "!abc", "tls-host": "*.example.com", "ingress-priority": "!5", "hotspot": "auth,!to-client",
               "sniff-target": "192.0.2.9", "sniff-target-port": "99", "sniff-id": "7"}
        page = next(tab for window in windows.WINDOWS for tab in window["c"] if tab.get("_menu") == "ip/firewall/mangle")
        found, names = {}, forms.Names()
        for node in forms.bindings(page):
            read = node.get("_read") or (lambda values, key=node["_key"]: values.get(key))
            if node.get("name") in ("Content", "TLS Host", "Ingress Priority", "Hotspot", "Sniff Target", "Sniff Target Port", "Sniff ID"):
                msg = M2()
                self.assertTrue(forms.encode(node, read(row), msg, names), node["name"])
                value = forms.decode(node, msg, names)
                node["_write"](value, found) if "_write" in node else found.__setitem__(node["_key"], value)
        self.assertEqual(found, row)

    def test_a_zero_says_not_set(self):
        attrs = {}
        data.chosen("sniff-target")["write"]("0.0.0.0", attrs)
        data.chosen("socks5-port")["write"]("0", attrs)
        self.assertEqual(attrs, {"sniff-target": "", "socks5-port": ""})


class SocksifyTest(unittest.TestCase):
    """The name of a Socksify item in a NAT rule: by number in WinBox and in the web client, by name in its form."""

    def test_the_pane_names_an_item(self):
        import openros_winbox_forms as forms
        from openros_winbox_codec import M2, T_DWORD
        page = next(tab for window in windows.WINDOWS for tab in window["c"] if tab.get("_menu") == "ip/firewall/nat")
        nodes = [node for item in page["c"] if item.get("type") == "deck" for pane in item["panes"] if pane["vals"] == [27] for node in pane["c"]]
        service, server, port = nodes
        self.assertEqual((service["_key"], service["values"]["path"]), ("socksify-service", [164, 0]))
        self.assertEqual([node["_read"]({"socks5-server": "192.0.2.1", "socks5-port": "1080"}) for node in (server, port)], ["192.0.2.1", "1080"])
        names, msg = forms.Names(), M2()
        with patch.object(names, "table", return_value=({5: "out", 6: "other"}, {"out": 5, "other": 6})):
            forms.encode(service, "other", msg, names)
            self.assertEqual(forms.sent(msg, T_DWORD, 0x3F3), 6)
            self.assertEqual(forms.decode(service, msg, names), "other")

    def test_the_form_offers_the_items(self):
        import openros_sections as sections
        fields = {entry["key"]: entry for entry in sections.registry()["ip/firewall/nat"]["fields"]}
        self.assertEqual(fields["socksify-service"].get("reference"), "ip/socksify")
        self.assertNotIn("socksify-service", {entry["key"] for entry in sections.registry()["ip/firewall/mangle"]["fields"]})
        self.assertNotIn("socksify-service", {entry["key"] for entry in sections.registry()["ipv6/firewall/nat"]["fields"]})


class TrackingTest(unittest.TestCase):
    def test_one_connection(self):
        row = conntrack.parse(TCP)
        self.assertEqual((row[".id"], row["protocol"], row["tcp-state"], row["orig-bytes"], row["repl-bytes"]), ("*4D", "tcp", "established", 400, 900))
        self.assertTrue(row["srcnat"] and row["assured"] and row["seen-reply"])
        self.assertFalse(row["dstnat"] or row["fasttrack"])
        self.assertIsNone(conntrack.parse("ipv4 2 tcp 6"))
        row = conntrack.parse("ipv4 2 gre 47 179 src=192.0.2.9 dst=192.0.2.1 srckey=0x700 dstkey=0x0 src=192.0.2.1 dst=192.0.2.9 "
                              "srckey=0x0 dstkey=0x0 [ASSURED] mark=0 use=1 id=9")
        self.assertEqual((row["protocol"], row["gre-key"]), ("gre", 0x700))

    def test_what_a_helper_waited_for(self):
        parent = TCP.replace("use=1 id=77", "helper=ftp use=1 id=5")

        def lines(family, *more):
            return [TCP] if more else [parent, TCP]
        with patch.object(conntrack, "_lines", side_effect=lines):
            rows = conntrack.read("ip/firewall/connection")
        self.assertEqual([(row["uses-helper"], row.get("connection-type"), row["expected"]) for row in rows], [(True, "ftp", False), (False, None, True)])
        with patch.object(conntrack, "_lines", return_value=[TCP]) as asked:
            conntrack.read("ip/firewall/connection")
        asked.assert_called_once_with(4)

    def test_saved_timeouts_win(self):
        with patch.object(conntrack, "_saved", return_value={"icmp-timeout": "30s"}), patch.object(conntrack, "_apply") as apply, \
                patch.object(conntrack, "KERNEL", conntrack.Path("/nowhere")):
            conntrack.boot()
        used = apply.call_args.args[0]
        self.assertEqual((used["icmp-timeout"], used["tcp-established-timeout"]), ("30s", "1d"))


class QueueTest(unittest.TestCase):
    def test_halves_of_a_pair(self):
        up, down = data.half("max-limit", 0), data.half("max-limit", 1)
        self.assertEqual((up["read"]({"max-limit": "1M/2M"}), down["read"]({"max-limit": "1M/2M"})), ("1M", "2M"))
        attrs = {}
        down["write"]("5M", attrs)
        self.assertEqual(attrs, {"max-limit/1": "5M"})

    def test_targets(self):
        self.assertEqual(qos._target("10.0.0.5, lan0,2001:db8::/64"), "10.0.0.5/32,lan0,2001:db8::/64")
        for wrong in ("10.0.0.0/33", "a b", "lan0,lan0", "lan0;reboot"):
            with self.assertRaises(ValueError, msg=wrong):
                qos._target(wrong)


class PoolTest(unittest.TestCase):
    POOL = ipaddress.IPv6Network("2001:db8:0:10::/60")

    def row(self, **more):
        return {"address": "::1/64", "from-pool": "wan", "from-pool-policy": "recommended", "actual": "", "eui-64": False, **more}

    def test_first_free_block(self):
        taken = [ipaddress.IPv6Network("2001:db8:0:10::/64"), ipaddress.IPv6Network("2001:db8:0:12::/64")]
        self.assertEqual(str(address.free_block(self.POOL, 64, taken)), "2001:db8:0:11::/64")
        self.assertEqual(str(address.free_block(self.POOL, 62, taken)), "2001:db8:0:14::/62")
        self.assertIsNone(address.free_block(self.POOL, 60, taken))

    def test_policies(self):
        pools, taken = {"wan": self.POOL}, [ipaddress.IPv6Network("2001:db8:0:10::/64")]
        self.assertEqual(address.place(self.row(), pools, taken), "2001:db8:0:11::1/64")
        self.assertEqual(address.place(self.row(**{"from-pool-policy": "strict"}), pools, taken), "")
        self.assertEqual(address.place(self.row(**{"from-pool-policy": "without-acquire"}), pools, taken), "2001:db8:0:10::1/64")
        self.assertEqual(address.place(self.row(), {}, []), "")


class LeaseTest(unittest.TestCase):
    """The server is told by environment variables, whose values come from the network."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.enterContext(patch.object(dhcp6, "RUN", self.folder))
        self.enterContext(patch.object(events, "CLIENTS", self.folder / "clients.json"))
        self.command = self.enterContext(patch.object(events, "command", return_value="[]"))
        self.server = {".id": "*1", "name": "srv", "interface": "lan0", "disabled": False, "route-distance": 7}
        self.enterContext(patch.object(dhcp6, "_load", side_effect=lambda: {"tables": {dhcp6.SERVER: [self.server]}}))

    def test_only_a_prefix_gets_a_route(self):
        events.committed(LEASE)
        self.assertEqual([call.args for call in self.command.call_args_list], [
            ("ip", "-6", "route", "replace", "2001:db8:5::/56", "via", "fe80::2", "dev", "lan0", "metric", "7", "proto", "dhcp")])
        self.assertEqual({row["client"] for row in events.clients().values()}, {"fe80::2"})
        events.ended({"LEASE6_ADDRESS": "2001:db8:5::", "LEASE6_TYPE": "IA_PD", "LEASE6_PREFIX_LEN": "56"})
        self.assertEqual(self.command.call_args.args[3], "del")
        self.assertEqual(list(events.clients()), ["2001:db8::10/128"])

    def test_values_that_are_not_addresses(self):
        for key, value in (("QUERY6_REMOTE_ADDR", "fe80::2; reboot"), ("QUERY6_IFACE_NAME", "../x"), ("LEASES6_AT1_ADDRESS", "default"),
                           ("LEASES6_AT1_PREFIX_LEN", "129"), ("LEASES6_SIZE", "9999")):
            with self.assertRaises((ValueError, KeyError), msg=key):
                events.committed({**LEASE, key: value})
        self.assertFalse(any("reboot" in str(call) or "default" in call.args for call in self.command.call_args_list))

    def test_routes_follow_the_leases(self):
        events.committed(LEASE)
        self.command.reset_mock()
        lease = {"address": "2001:db8:5::/56", "server": "srv"}
        with patch.object(dhcp6, "_live", return_value=[lease]):
            events.settle({dhcp6.SERVER: [self.server]})
            self.assertEqual(list(events.clients()), ["2001:db8:5::/56"])
            self.assertIn("replace", self.command.call_args.args)
            events.settle({dhcp6.SERVER: [{**self.server, "disabled": True}]})
        self.assertEqual(events.clients(), {})
        self.assertTrue(any("del" in call.args for call in self.command.call_args_list))


class ClientTest(unittest.TestCase):
    def test_identity_from_the_settings(self):
        self.assertEqual(data.in_hex(client.own_duid({"interface": "wan", "custom-client-duid": "00:03:00:01:02:00:00:00:00:01"}).hex()),
                         "0x00030001020000000001")
        self.assertEqual(dhcp6._duid("0x00030001020000000001"), dhcp6._duid("00:03:00:01:02:00:00:00:00:01"))

    def test_dns_of_a_client_on_a_new_interface_is_not_used(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            (folder / "lo").write_text("1 2001:db8::53 fe80::1\n")
            (folder / "gone0").write_text("9 2001:db8::54\n")
            with patch.object(dns, "FOLDER", folder / "none"), patch.object(dns, "DHCP6", folder):
                self.assertNotIn("2001:db8::54", dns.servers())
                self.assertNotIn("fe80::1", dns.servers())

    def test_hidden_fields_of_a_request_do_not_count(self):
        with patch.object(data, "answered") as answered:
            data.client6_change("set", {"request": "address", "pool-name": "wan", "pool-prefix-length": "64"}, {"pool-name": "wan"})
        self.assertEqual(answered.call_args.args[2], {"request": "address", "pool-name": "", "pool-prefix-length": ""})

    def test_relay_servers_and_their_interface(self):
        with patch.object(data, "answered") as answered:
            data.relay6_change("add", {"servers": "2001:db8::1%up0,2001:db8::2%up0"}, None)
            self.assertEqual(answered.call_args.args[2], {"dhcp-server": "2001:db8::1,2001:db8::2", "upstream-interface": "up0"})
            with self.assertRaisesRegex(ValueError, "one interface"):
                data.relay6_change("add", {"servers": "2001:db8::1%up0,2001:db8::2%up1"}, None)

    def test_the_built_in_relay_option_cannot_change(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(edge, "RUN", Path(folder)), \
                patch.object(edge, "_load", return_value={"next_id": 1, "tables": {path: [] for path in edge.SCHEMAS}}):
            with self.assertRaisesRegex(ValueError, "built in"):
                edge.change(edge.RELAY_OPTION, "set", {".id": edge.CLIENT_MAC[".id"], "value": "'x'"})


class WindowTest(unittest.TestCase):
    def test_windows_describe_themselves(self):
        self.assertEqual(len(windows.WINDOWS), 12)
        json.dumps([window["name"] for window in windows.WINDOWS])


if __name__ == "__main__":
    unittest.main()
