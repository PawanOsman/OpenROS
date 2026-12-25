# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Network transaction checks that every management client relies on. No system commands."""
import base64
from contextlib import contextmanager, redirect_stderr
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_dhcp as dhcp
import openros_dhcp_client as client
import openros_engine_menus as menus
import openros_firewall as firewall
import openros_network as network
import openros_provider as provider
import openros_sections as sections


class NetworkTransactions(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(network, "KEYS", root / "keys"))
        self.enterContext(patch.object(network, "STATE", root / "network.json"))
        # Detach checks consult other services' tables: keep those and their locks private too.
        self.enterContext(patch.object(provider, "ETC", root))
        self.enterContext(patch.object(provider, "RUN", root))
        # The worker would outlive the tests.
        self.enterContext(patch("openros_route_check.start"))
        self.enterContext(patch.object(firewall, "STATE", root / "firewall.json"))
        self.enterContext(patch.object(sections, "STORE", root / "sections.json"))
        self.root = root
        self.restart = self.enterContext(patch.object(network, "restart_dns"))
        self.commands = []
        self.enterContext(patch.object(network, "command", side_effect=self.fake_command))
        self.state = network.load()

    def fake_command(self, *args, stdin=None):
        self.commands.append(args)
        # The kernel has no routes, so nothing here is live or foreign.
        return "[]" if "-j" in args else ""

    def edit(self, *words, **fields):
        return network.edit(self.state, list(words), {k.replace("_", "-"): v for k, v in fields.items()})

    def changes(self):
        return [args for args in self.commands if "-j" not in args]

    def test_address_kept_off_its_interface(self):
        self.enterContext(patch("openros_pppoe.guard_interface"))
        where = {"interface": "lan", "address": "192.0.2.1/24"}
        self.assertEqual(self.edit("ip", "address", "add", disabled="yes", **where), {**where, "disabled": True})
        self.assertEqual((self.state["addresses"], self.state["addresses-off"], self.changes()),
                         ([], [["lan", "192.0.2.1/24"]], []))
        self.edit("ip", "address", "enable", **where)
        self.assertEqual(self.changes(), [("ip", "addr", "replace", "192.0.2.1/24", "dev", "lan")])
        self.assertEqual((self.state["addresses"], self.state["addresses-off"]), ([["lan", "192.0.2.1/24"]], []))
        self.commands.clear()
        self.assertEqual(self.edit("ip", "address", "disable", **where), {**where, "disabled": True})
        self.assertEqual(self.changes(), [("ip", "addr", "del", "192.0.2.1/24", "dev", "lan")])
        self.assertEqual((self.state["addresses"], self.state["addresses-off"]), ([], [["lan", "192.0.2.1/24"]]))
        # An address that is off is on no interface: taking it away or turning it off again runs nothing.
        self.commands.clear()
        self.edit("ip", "address", "disable", **where)
        self.edit("ip", "address", "remove", **where)
        self.assertEqual((self.state["addresses"], self.state["addresses-off"], self.changes()), ([], [], []))
        for action in ("enable", "disable"):
            with self.subTest(action=action), self.assertRaisesRegex(ValueError, "no such address"):
                self.edit("ip", "address", action, **where)
        # Adding an address that is kept off turns it on.
        self.edit("ip", "address", "add", disabled="yes", **where)
        self.edit("ip", "address", "add", **where)
        self.assertEqual((self.state["addresses"], self.state["addresses-off"]), ([["lan", "192.0.2.1/24"]], []))

    def test_an_address_towards_the_other_end_of_a_link(self):
        self.enterContext(patch("openros_pppoe.guard_interface"))
        where = {"interface": "lan", "address": "192.0.2.1/32"}
        self.edit("ip", "address", "add", network="198.51.100.9", **where)
        self.assertEqual(self.changes(), [("ip", "addr", "replace", "192.0.2.1", "peer", "198.51.100.9/32", "dev", "lan")])
        self.assertEqual((self.state["addresses"], self.state["address-peers"]), ([["lan", "192.0.2.1/32"]], {"lan": {"192.0.2.1/32": "198.51.100.9"}}))
        # Linux holds the same address towards another place for another address.
        self.commands.clear()
        self.edit("ip", "address", "add", network="198.51.100.10", **where)
        self.assertEqual(self.changes(), [("ip", "addr", "del", "192.0.2.1", "peer", "198.51.100.9/32", "dev", "lan"),
                                          ("ip", "addr", "replace", "192.0.2.1", "peer", "198.51.100.10/32", "dev", "lan")])
        self.assertEqual(self.state["addresses"], [["lan", "192.0.2.1/32"]])
        self.commands.clear()
        self.edit("ip", "address", "disable", **where)
        self.edit("ip", "address", "enable", **where)
        self.assertEqual([args[2:6] for args in self.changes()], [("del", "192.0.2.1", "peer", "198.51.100.10/32"), ("replace", "192.0.2.1", "peer", "198.51.100.10/32")])
        self.edit("ip", "address", "remove", **where)
        self.assertEqual((self.state["addresses"], self.state["address-peers"]), ([], {}))
        # The network of any other address follows from it.
        self.edit("ip", "address", "add", network="198.51.100.9", interface="lan", address="192.0.2.1/24")
        self.assertEqual((self.changes()[-1], self.state["address-peers"]), (("ip", "addr", "replace", "192.0.2.1/24", "dev", "lan"), {}))
        with self.assertRaises(ValueError):
            self.edit("ip", "address", "add", network="lan", interface="lan", address="192.0.2.1/32")

    def test_route_kept_out_of_the_table(self):
        self.enterContext(patch("openros_pppoe.guard_interface"))
        # No way out, or a gateway to look up below the scope of a connected network: kept, in no table.
        self.edit("ip", "route", "add", dst_address="198.51.100.0/24")
        low = self.edit("ip", "route", "add", dst_address="198.51.101.0/24", gateway="192.0.2.1",
                        scope="20", target_scope="5")
        self.assertEqual((self.changes(), low["scope"], low["target-scope"], len(self.state["routes"])), ([], 20, 5, 2))
        wanted = ("ip", "-4", "route", "add", "198.51.101.0/24", "table", 254, "proto", "static", "metric", 0,
                  "via", "192.0.2.1")
        self.edit("ip", "route", "set", numbers=low[".id"], target_scope="10")
        self.assertEqual(self.changes(), [wanted])
        for value in ("256", "-1", "x"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.edit("ip", "route", "set", numbers=low[".id"], scope=value)
        self.edit("ip", "route", "set", numbers=low[".id"], gateway="")
        self.assertNotIn("gateway", self.state["routes"][1])

        # A gateway on none of the router's networks: the kernel refuses the route and it is kept.
        def refuse(*args, stdin=None):
            if args[:4] == ("ip", "-4", "route", "add"):
                raise ValueError("Error: Nexthop has invalid gateway.")
            return self.fake_command(*args, stdin=stdin)
        with patch.object(network, "command", side_effect=refuse):
            far = self.edit("ip", "route", "add", dst_address="198.51.102.0/24", gateway="203.0.113.1")
        self.assertEqual(self.state["routes"][2], far)
        # An address that reaches the gateway puts the route in the table.
        self.commands.clear()
        self.edit("ip", "address", "add", interface="lan", address="203.0.113.2/24")
        self.assertIn(("ip", "-4", "route", "add", "198.51.102.0/24", "table", 254, "proto", "static", "metric", 0,
                       "via", "203.0.113.1"), self.changes())
        # Any other failure of the kernel is the user's to see.
        def broken(*args, stdin=None):
            if args[:4] == ("ip", "-4", "route", "add"):
                raise ValueError("RTNETLINK answers: Operation not permitted")
            return self.fake_command(*args, stdin=stdin)
        with patch.object(network, "command", side_effect=broken), self.assertRaisesRegex(ValueError, "not permitted"):
            self.edit("ip", "route", "add", dst_address="198.51.103.0/24", gateway="203.0.113.1")
        self.assertEqual(len(self.state["routes"]), 3)

    def test_scope_of_a_route_is_the_one_it_was_given(self):
        self.enterContext(patch("openros_pppoe.guard_interface"))
        self.edit("ip", "route", "add", dst_address="198.51.100.0/24", interface="lan")
        self.edit("ip", "route", "add", dst_address="198.51.101.0/24", interface="lan", scope="20")
        # The kernel gives a route through a device its own scope, 253. That is not the route's.
        live = [{"dst": dst, "dev": "lan", "table": "254", "protocol": protocol, "scope": 253, "type": "unicast"}
                for dst, protocol in (("198.51.100.0/24", "static"), ("198.51.101.0/24", "static"),
                                      ("192.0.2.0/24", "kernel"))]
        with patch.object(network, "_kernel_routes", return_value=live), \
                patch.object(network, "load", return_value=self.state):
            rows = {row["dst-address"]: (row["managed"], row["scope"]) for row in network.route_rows(4)}
        self.assertEqual(rows, {"198.51.100.0/24": (True, ""), "198.51.101.0/24": (True, "20"),
                                "192.0.2.0/24": (False, "253")})

    def test_the_routes_of_a_ppp_session_are_nobody_elses(self):
        self.enterContext(patch("openros_pppoe.guard_interface"))
        saved = self.edit("ip", "route", "add", dst_address="198.51.100.0/24", interface="lan", distance="3")
        raw = [{"dst": "198.51.100.0/24", "dev": "lan", "protocol": "248", "metric": 3, "scope": "253", "type": "unicast"},
               {"dst": "198.51.101.0/24", "dev": "lan", "protocol": "248", "metric": 7, "scope": "253", "type": "unicast"}]
        with patch.object(network, "command", side_effect=lambda *args, **more: json.dumps(raw)), \
                patch.object(network, "load", return_value=self.state), patch.object(network, "routing_tables", return_value={}):
            rows = network.route_rows(4)
        # The route that a user added for the same network is not in the table of Linux. The one of the session is.
        self.assertEqual([(row["dst-address"], row["belongs-to"], row["dynamic"], row["active"], row["distance"]) for row in rows],
                         [("198.51.100.0/24", "vpn", True, True, 3), ("198.51.101.0/24", "vpn", True, True, 7),
                          ("198.51.100.0/24", "static", False, False, 3)])
        with patch.object(menus.Routes, "listed", return_value=rows):
            shown = menus.Routes().rows()
        self.assertEqual([(row.get("vpn"), row.get("static"), row["distance"]) for row in shown],
                         [("true", None, "3"), ("true", None, "7"), (None, "true", "3")])
        self.commands.clear()
        self.edit("ip", "route", "remove", numbers=saved[".id"])
        self.assertFalse([args for args in self.changes() if "248" in args])
        self.assertEqual(self.state["routes"], [])

    def kernel(self, *routes):
        """Linux has these routes from now on."""
        rows = [{"table": "254", "type": "unicast", "protocol": "static", "metric": 3, **route} for route in routes]
        self.enterContext(patch.object(network, "_kernel_routes", return_value=rows))
        self.enterContext(patch.object(network, "load", return_value=self.state))

    def test_a_route_that_drops_packets_keeps_its_gateway(self):
        where = {"dst_address": "198.51.100.0/24"}
        row = self.edit("ip", "route", "add", gateway="192.0.2.1", blackhole="yes", **where)
        kernel = ("ip", "-4", "route", "add", "blackhole", "198.51.100.0/24", "table", 254, "proto", "static", "metric", 0)
        self.assertEqual(self.changes(), [kernel])
        self.kernel({"dst": "198.51.100.0/24", "type": "blackhole", "metric": 0, "flags": []})
        self.assertEqual([(row["gateway"], row["blackhole"], row["active"]) for row in network.route_rows(4)], [("192.0.2.1", True, True)])
        self.commands.clear()
        self.edit("ip", "route", "set", numbers=row[".id"], blackhole="no")
        self.assertIn(("ip", "-4", "route", "del", "blackhole"), [change[:5] for change in self.changes()])
        self.assertEqual((self.changes()[-1][4], self.changes()[-1][-2:]), ("198.51.100.0/24", ("via", "192.0.2.1")))

    def test_routes_to_one_destination_are_one_route_with_several_ways(self):
        self.enterContext(patch("openros_pppoe.guard_interface"))
        where = {"dst_address": "198.51.100.0/24", "distance": "3"}
        self.edit("ip", "route", "add", gateway="192.0.2.1", **where)
        one, two = ({"gateway": f"192.0.2.{last}", "dev": "lan", "flags": []} for last in (1, 2))
        self.kernel({"dst": "198.51.100.0/24", **one})
        self.commands.clear()
        second = self.edit("ip", "route", "add", gateway="192.0.2.2", **where)
        self.assertEqual(self.changes(), [("ip", "-4", "route", "replace", "198.51.100.0/24", "table", 254, "proto", "static", "metric", 3,
                                           "nexthop", "via", "192.0.2.1", "dev", "lan", "nexthop", "via", "192.0.2.2")])
        self.kernel({"dst": "198.51.100.0/24", "nexthops": [one, two]})
        self.assertEqual([(row["gateway"], row["active"], row["ecmp"]) for row in network.route_rows(4)],
                         [("192.0.2.1", True, True), ("192.0.2.2", True, True)])
        self.commands.clear()
        self.edit("ip", "route", "remove", numbers=second[".id"])
        self.assertEqual(self.changes(), [("ip", "-4", "route", "replace", "198.51.100.0/24", "table", 254, "proto", "static", "metric", 3,
                                           "via", "192.0.2.1", "dev", "lan")])

    def test_many_routes_are_looked_up_at_once(self):
        """An address that comes back tries all of them again. With thousands of routes each question takes long."""
        for last in (1, 2, 3):
            self.edit("ip", "route", "add", dst_address=f"198.51.10{last}.0/24", gateway="192.0.2.1")
        there = {f"198.51.10{last}.0/24": {"dst": f"198.51.10{last}.0/24", "table": "254", "type": "unicast", "protocol": "static",
                                           "metric": 0, "gateway": "192.0.2.1", "flags": []} for last in (1, 3)}
        with patch.object(network, "_kernel_routes", side_effect=lambda version, prefix=None: list(there.values())) as asked:
            self.commands.clear()
            network.settle_routes(self.state)
        self.assertEqual([change[:5] for change in self.changes()], [("ip", "-4", "route", "add", "198.51.102.0/24")])
        self.assertEqual(asked.call_count, 1)

    def test_several_tunnels_to_one_address_have_equal_routes(self):
        tunnel = {"dst": "10.7.0.1/32", "protocol": "kernel", "metric": 0, "flags": []}
        self.kernel({**tunnel, "dev": "pe1"}, {**tunnel, "dev": "ss1"}, {**tunnel, "dst": "10.8.0.0/24", "dev": "lan"})
        self.assertEqual([(row["interface"], row["active"], row["ecmp"]) for row in network.route_rows(4)],
                         [("pe1", True, True), ("ss1", True, True), ("lan", True, False)])

    def test_a_way_of_somebody_else_is_never_replaced(self):
        self.enterContext(patch("openros_pppoe.guard_interface"))
        for foreign in ({"gateway": "192.0.2.9", "dev": "lan"}, {"gateway": "192.0.2.9", "dev": "lan", "protocol": "bgp"},
                        {"nexthops": [{"gateway": "192.0.2.1", "dev": "lan", "flags": []}, {"gateway": "192.0.2.9", "dev": "lan", "flags": []}]}):
            with self.subTest(foreign=foreign):
                self.kernel({"dst": "198.51.100.0/24", **foreign})
                self.commands.clear()
                self.state["routes"].clear()
                with self.assertRaisesRegex(ValueError, "conflicting"):
                    self.edit("ip", "route", "add", dst_address="198.51.100.0/24", distance="3", gateway="192.0.2.1")
                self.assertEqual(self.changes(), [])

    def test_a_longer_distance_waits(self):
        self.enterContext(patch("openros_pppoe.guard_interface"))
        for distance in ("3", "5"):
            self.edit("ip", "route", "add", dst_address="198.51.100.0/24", gateway="192.0.2." + distance, distance=distance)
        self.kernel(*({"dst": "198.51.100.0/24", "gateway": f"192.0.2.{metric}", "dev": "lan", "metric": metric} for metric in (3, 5)))
        self.assertEqual([(row["distance"], row["active"], row.get("candidate", False)) for row in network.route_rows(4)],
                         [(3, True, False), (5, False, True)])

    def test_kept_routes_are_tried_again(self):
        """One that still cannot be there keeps none of the others away."""
        routes = [{".id": "*1", "gateway": "bad"}, {".id": "*2", "gateway": "192.0.2.1"}, {".id": "*3", "blackhole": True},
                  {".id": "*4", "gateway": "192.0.2.1", "disabled": True}]
        with patch.object(network, "route", side_effect=[ValueError("no way"), True]) as tried:
            network.settle_routes({"routes": routes})
        self.assertEqual([call.args[0][".id"] for call in tried.call_args_list], ["*1", "*2"])

    def test_only_saved_static_routes_can_be_selected(self):
        v4 = self.edit("ip", "route", "add", dst_address="198.51.100.0/24", gateway="192.0.2.1")
        v6 = self.edit("ipv6", "route", "add", dst_address="2001:db8:10::/64", gateway="2001:db8::1")
        self.assertRegex(v4[".id"], r"^\*[0-9A-F]{12}$")
        self.assertEqual(self.changes(), [
            ("ip", "-4", "route", "add", "198.51.100.0/24", "table", 254, "proto", "static", "metric", 0,
             "via", "192.0.2.1"),
            ("ip", "-6", "route", "add", "2001:db8:10::/64", "table", 254, "proto", "static", "metric", 1,
             "via", "2001:db8::1")])
        saved = [dict(row) for row in self.state["routes"]]
        self.commands.clear()
        # REST, the API and WinBox forward a selector unchanged. A connected or
        # learned route has no saved record, so no selector can ever match it.
        for action, fields, reason in (
                ("remove", {"numbers": "*0123456789AB"}, "No unique managed static route"),
                ("remove", {"dst_address": "192.0.2.0/24"}, "No unique managed static route"),
                ("remove", {}, "Select a managed static route by ID"),
                ("disable", {"numbers": "*0123456789AB"}, "No unique managed static route"),
                ("set", {"numbers": v4[".id"], "dynamic": "no"}, "Unsupported route action or field"),
                ("set", {"numbers": v4[".id"]}, "Specify one or more route fields"),
                ("remove", {"numbers": v4[".id"], "gateway": "192.0.2.1"}, "Unexpected route action arguments"),
                ("add", {"numbers": v4[".id"], "dst_address": "203.0.113.0/24"}, "assigned automatically")):
            with self.subTest(action=action, fields=fields), self.assertRaisesRegex(ValueError, reason):
                self.edit("ip", "route", action, **fields)
        with self.assertRaisesRegex(ValueError, "wrong address family"):
            self.edit("ip", "route", "remove", numbers=v6[".id"])
        self.assertEqual(self.changes(), [])
        self.assertEqual(self.state["routes"], saved)
        removed = self.edit("ip", "route", "remove", numbers=v4[".id"])
        self.assertEqual(removed, {".id": v4[".id"], "dst-address": "198.51.100.0/24", "removed": True})
        self.assertEqual([row[".id"] for row in self.state["routes"]], [v6[".id"]])

    def test_dhcp_networks_reject_duplicates(self):
        added = self.edit("ip", "dhcp-server", "network", "add", address="192.0.2.0/24", gateway="192.0.2.1")
        self.assertEqual({k: v for k, v in added.items() if k != ".id"},
                         {"address": "192.0.2.0/24", "gateway": "192.0.2.1"})
        self.assertEqual(self.restart.call_count, 1)
        for fields, reason in (({"address": "192.0.2.0/24", "gateway": "192.0.2.254"}, "duplicate DHCP entry"),
                               ({"address": "192.0.2.7/24"}, "duplicate DHCP entry")):
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, reason):
                self.edit("ip", "dhcp-server", "network", "add", **fields)
        # A refused edit neither changes the table nor restarts the service.
        self.assertEqual(self.restart.call_count, 1)
        self.assertEqual(self.edit("ip", "dhcp-server", "network", "print"), [added])
        self.assertEqual(self.commands, [])

    def test_dns_server_list_starts_and_stays_empty(self):
        # A new router has no server of its own, as on the reference.
        self.assertEqual(self.edit("ip", "dns", "print")["servers"], [])
        self.edit("ip", "dns", "set", servers="192.0.2.53,192.0.2.54")
        self.assertEqual(self.state["dns"]["servers"], ["192.0.2.53", "192.0.2.54"])
        self.edit("ip", "dns", "set", servers="")
        self.assertEqual(self.state["dns"]["servers"], [])
        self.assertEqual(self.edit("ip", "dns", "print")["servers"], [])
        with self.assertRaisesRegex(ValueError, "IPv4 or IPv6 address"):
            self.edit("ip", "dns", "set", servers="192.0.2.300")
        # With no server of its own and none learned, the resolver file is empty and DHCP sends no DNS option.
        peers = self.root / "resolv.conf"
        with patch.object(client, "PEER_DNS", peers), patch.object(client, "dynamic_dns", return_value=[]):
            client._write_dns(self.state)
            self.assertEqual(peers.read_text(), "")
            client._write_dns({**self.state, "dns": {}})
            self.assertEqual(peers.read_text(), "")
            client._write_dns({**self.state, "dns": {"servers": ["192.0.2.53"]}})
            self.assertEqual(peers.read_text(), "nameserver 192.0.2.53\n")
        self.assertEqual(dhcp.network_options(self.state, {}, {})[0][6], ("", False))
        self.assertEqual(dhcp.network_options({**self.state, "dns": {}}, {}, {})[0][6], ("", False))

    def test_pool_with_several_ranges(self):
        self.edit("ip", "pool", "add", name="one", ranges="192.0.2.10-192.0.2.20")
        self.edit("ip", "pool", "add", name="old", ranges="192.0.2.30,192.0.2.39")
        self.edit("ip", "pool", "add", name="many", ranges="192.0.2.50,192.0.2.60-192.0.2.69,192.0.2.80-192.0.2.80")
        # One range is kept as it always was. Several are joined, and listed as they are written.
        self.assertEqual(self.state["pools"], {"one": "192.0.2.10,192.0.2.20", "old": "192.0.2.30,192.0.2.39",
                                               "many": "192.0.2.50,192.0.2.50;192.0.2.60,192.0.2.69;"
                                                       "192.0.2.80,192.0.2.80"})
        self.assertEqual({row["name"]: row["ranges"] for row in self.edit("ip", "pool", "print")},
                         {"one": "192.0.2.10-192.0.2.20", "old": "192.0.2.30-192.0.2.39",
                          "many": "192.0.2.50-192.0.2.50,192.0.2.60-192.0.2.69,192.0.2.80-192.0.2.80"})
        for ranges in ("192.0.2.20-192.0.2.10", "192.0.2.1-192.0.2.300", "192.0.2.1-192.0.2.9,", ""):
            with self.subTest(ranges=ranges), self.assertRaises(ValueError):
                self.edit("ip", "pool", "set", name="one", ranges=ranges)
        # A DHCP server hands out every range, lowest first, and joins the ones that overlap.
        self.state["pools"]["mixed"] = "192.0.2.60,192.0.2.69;192.0.2.50,192.0.2.50;192.0.2.65,192.0.2.72"
        self.assertEqual([(str(low), str(high)) for low, high in dhcp.spans(self.state, "mixed")],
                         [("192.0.2.50", "192.0.2.50"), ("192.0.2.60", "192.0.2.72")])
        self.state["addresses"].append(["eth9", "192.0.2.1/24"])
        first, last, subnet = dhcp.span(self.state, "eth9", "many")
        self.assertEqual((str(first), str(last), str(subnet)), ("192.0.2.50", "192.0.2.80", "192.0.2.0/24"))
        server = {"interface": "eth9", "name": "lab", "address-pool": "many", "lease-time": "10m"}
        lines = dhcp.server_config(self.state, server, 0, [], [], [])
        self.assertEqual([line.split(",")[2:4] for line in lines if line.startswith("dhcp-range=")],
                         [["192.0.2.50", "192.0.2.50"], ["192.0.2.60", "192.0.2.69"], ["192.0.2.80", "192.0.2.80"]])

    def test_vlan_tag_and_names_change_in_place(self):
        self.edit("interface", "bridge", "add", name="br-lab")
        self.edit("interface", "vlan", "add", name="vl-lab", interface="br-lab", **{"vlan-id": "100"})
        self.edit("interface", "set", "vl-lab", mtu="1400")
        self.edit("ip", "address", "add", interface="vl-lab", address="192.0.2.1/24")
        self.commands.clear()
        # The kernel fixes a VLAN's tag when it makes the device. It is made again and gets back what it had.
        self.edit("interface", "vlan", "set", "vl-lab", **{"vlan-id": "200"})
        self.assertEqual(self.state["links"]["vl-lab"]["vlan-id"], "200")
        self.assertEqual(self.changes(), [
            ("ip", "link", "del", "dev", "vl-lab"),
            ("ip", "link", "add", "link", "br-lab", "name", "vl-lab", "type", "vlan", "id", 200),
            ("ip", "link", "set", "dev", "vl-lab", "up"),
            ("ip", "link", "set", "dev", "vl-lab", "mtu", 1400),
            ("ip", "addr", "replace", "192.0.2.1/24", "dev", "vl-lab")])
        self.commands.clear()
        self.edit("interface", "vlan", "set", "vl-lab", **{"vlan-id": "200"}, mtu="1400")
        self.assertEqual(self.changes(), [("ip", "link", "set", "dev", "vl-lab", "mtu", 1400)])
        with self.assertRaisesRegex(ValueError, "1..4094"):
            self.edit("interface", "vlan", "set", "vl-lab", **{"vlan-id": "5000"})
        with self.assertRaisesRegex(ValueError, "existing parent"):
            self.edit("interface", "vlan", "set", "vl-lab", interface="no-such-dev")
        # Another name comes first to openros_rename, with the other settings of the command. Nothing here is locked then.
        done = []
        with patch("openros_rename.rename", side_effect=lambda old, new, others: done.append((old, new, bool(others)))), \
                patch("builtins.print"):
            network.dispatch(["interface", "vlan", "set", "vl-lab", "name=vl-new"])
            network.dispatch(["interface", "set", "br-lab", "name=br-new", "mtu=1400"])
        self.assertEqual(done, [("vl-lab", "vl-new", False), ("br-lab", "br-new", True)])

    def test_a_removed_peer_takes_its_secrets_along(self):
        import openros_interfaces as interfaces
        keys = {name: base64.b64encode(bytes([at]) * 32).decode() for at, name in enumerate(("kept", "gone", "off"), 1)}
        self.state["links"]["wg1"] = {"name": "wg1", "kind": "wireguard", "options": {
            "peers-off": {keys["off"]: {"interface": "wg1", "public-key": keys["off"]}}}}
        for name in ("kept", "gone"):
            self.state["peers"]["wg1/" + keys[name]] = {"interface": "wg1", "public-key": keys[name], "allowed-address": ""}
        files = {name: interfaces._secrets("wg1", public)["preshared-key"] for name, public in keys.items()}
        network.KEYS.mkdir()
        for file in files.values():
            file.write_text("secret")
        self.enterContext(patch("openros_serial_access.check_detach"))
        self.edit("interface", "wireguard", "peers", "remove", interface="wg1", public_key=keys["gone"])
        self.assertEqual({name: file.exists() for name, file in files.items()}, {"kept": True, "gone": False, "off": True})
        self.enterContext(patch.object(network, "check_features"))
        self.enterContext(patch.object(network, "check_clients"))
        self.edit("interface", "wireguard", "remove", "wg1")
        self.assertFalse(any(file.exists() for file in files.values()))
        self.assertEqual((self.state["peers"], self.state["links"]), ({}, {}))

    def test_a_peer_may_have_no_allowed_address(self):
        first, second = (base64.b64encode(bytes([at]) * 32).decode() for at in (1, 2))
        self.state["links"]["wg1"] = {"name": "wg1", "kind": "wireguard"}
        self.enterContext(patch("openros_serial_access.check_detach"))
        self.edit("interface", "wireguard", "peers", "add", interface="wg1", public_key=first)
        self.assertEqual(self.changes()[-1], ("wg", "set", "wg1", "peer", first, "allowed-ips", ""))
        self.edit("interface", "wireguard", "peers", "add", interface="wg1", public_key=second, allowed_address="192.0.2.0/24")
        self.edit("interface", "wireguard", "peers", "set", interface="wg1", public_key=first, allowed_address="192.0.2.9")
        self.assertEqual(self.changes()[-1], ("wg", "set", "wg1", "peer", first, "allowed-ips", "192.0.2.9/32"))

    def test_a_network_stays_with_the_first_peer_that_names_it(self):
        first, second = (base64.b64encode(bytes([at]) * 32).decode() for at in (1, 2))
        self.state["links"]["wg1"] = {"name": "wg1", "kind": "wireguard"}
        self.enterContext(patch("openros_serial_access.check_detach"))
        self.enterContext(patch("openros_interfaces.drop_secrets"))
        for public, networks in ((first, "192.0.2.0/24"), (second, "192.0.2.0/24,198.51.100.0/24")):
            self.edit("interface", "wireguard", "peers", "add", interface="wg1", public_key=public, allowed_address=networks)
        put = ("wg", "set", "wg1", "peer")
        self.assertEqual(self.changes()[-2:], [(*put, first, "allowed-ips", "192.0.2.0/24"), (*put, second, "allowed-ips", "198.51.100.0/24")])
        self.edit("interface", "wireguard", "peers", "remove", interface="wg1", public_key=first)
        self.assertEqual(self.changes()[-1], (*put, second, "allowed-ips", "192.0.2.0/24,198.51.100.0/24"))

    def test_what_is_kept_for_a_device_that_is_not_there(self):
        self.state["links"]["vl1"] = {"name": "vl1", "kind": "vlan", "link": "usb0", "vlan-id": "7"}
        self.state["settings"] = {"lo": {}, "usb0": {"mtu": "1400"}, "vl1": {"mtu": "1400"}}
        self.state["ports"] = {"lo": "br-usb"}
        self.state["addresses"] = [["usb1", "192.0.2.1/24"]]
        self.state["dhcp"] = {"usb2": True}
        self.state["routes"] = [{"dst-address": "192.0.2.0/24", "interface": "usb3"}, {"dst-address": "0.0.0.0/0", "gateway": "192.0.2.9"}]
        # A link of OpenROS's own that could not be made is a fault, not a device that was unplugged.
        self.assertEqual(network.absent(self.state), {"usb0", "br-usb", "usb1", "usb2", "usb3"})


class Ports(unittest.TestCase):
    """Ethernet ports that nobody configured are on, as on the reference."""

    def setUp(self):
        import openros_interfaces as links
        import openros_ports
        self.links = links
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.sys, self.conf = Path(folder.name) / "net", Path(folder.name) / "conf"
        self.done, self.taken, self.saved = [], set(), {}
        for number, dev in enumerate(("ether1", "ether2", "ether3"), 2):
            self.card(dev, number)
        for name in ("default", "ether1", "ether2", "ether3", "ether4"):
            (self.conf / name).mkdir(parents=True)
            (self.conf / name / "accept_ra").write_text("1\n")
        for place, name, value in ((links, "SYS", self.sys), (links, "ADVERTS", self.conf), (links, "_ports", None),
                                   (links.net, "command", lambda *words: self.done.append(words)),
                                   (links, "_taken", lambda dev: dev in self.taken),
                                   (openros_ports, "ports", lambda: sorted((path.name, path.name) for path in self.sys.iterdir()))):
            change = patch.object(place, name, value)
            change.start()
            self.addCleanup(change.stop)
        change = patch("openros_ipv6.saved", lambda: {"ipv6/settings": [self.saved]})
        change.start()
        self.addCleanup(change.stop)

    def card(self, dev, number, flags="0x1002"):
        (self.sys / dev).mkdir(parents=True)
        (self.sys / dev / "flags").write_text(flags + "\n")
        (self.sys / dev / "ifindex").write_text(f"{number}\n")

    def on(self, settings=(), **more):
        self.done.clear()
        self.links.raise_ports({"settings": dict(settings), "links": {}}, **more)
        return [words[4] for words in self.done if words[-1] == "up"]

    def heard(self):
        return {path.parent.name for path in self.conf.glob("ether*/accept_ra") if path.read_text().strip() == "1"}

    def test_all_but_those_that_are_off_or_belong_to_a_service(self):
        self.taken = {"ether3"}
        self.assertEqual(self.on({"ether1": {"disabled": "yes"}}), ["ether2"])
        # Saved by an older version: other settings, and a port that was turned on by hand.
        self.taken = set()
        self.assertEqual(self.on({"ether1": {"mtu": "1400"}, "ether2": {"disabled": "no"}}), ["ether1", "ether2", "ether3"])
        (self.sys / "ether2/flags").write_text("0x1003\n")
        self.assertEqual(self.on(), ["ether1", "ether3"])

    def test_only_a_port_in_use_learns_from_router_advertisements(self):
        self.on({"ether1": {"disabled": "no"}}, clients=("ether2",))
        self.assertEqual(self.heard(), {"ether1", "ether2", "ether4"})
        self.links.hear("ether3")
        self.assertIn("ether3", self.heard())

    def test_a_choice_for_all_interfaces_stays(self):
        self.saved = {"accept-router-advertisements": "yes"}
        self.on()
        self.assertEqual(self.heard(), {"ether1", "ether2", "ether3", "ether4"})

    def test_a_card_that_does_not_start_leaves_the_others(self):
        def broken(*words):
            self.done.append(words)
            if words[4] == "ether1":
                raise ValueError("no firmware")
        with patch.object(self.links.net, "command", broken), redirect_stderr(io.StringIO()) as said:
            self.assertEqual(self.on(), ["ether1", "ether2", "ether3"])
        self.assertIn("ether1 does not turn on", said.getvalue())

    def test_a_card_that_comes_later(self):
        @contextmanager
        def network():
            yield {"settings": {"ether5": {"disabled": "yes"}}, "links": {}, "dhcp": {}}
        with patch.object(self.links, "network", network):
            self.links.new_ports()
            self.assertEqual(self.done, [])  # What was there before is not touched, also when it is down.
            self.card("ether4", 9)
            self.card("ether5", 10)
            self.links.new_ports()
            self.links.new_ports()
        self.assertEqual([words[4] for words in self.done], ["ether4"])


class ProviderDns(unittest.TestCase):
    def test_which_clients_take_the_servers_of_their_provider(self):
        lease = {"address": "192.0.2.9/24", "expires": 1 << 40, "dns": ["192.0.2.53"]}
        with (tempfile.TemporaryDirectory() as folder, patch.object(client, "RUN", Path(folder)),
              patch.object(client, "_state", return_value=lease)):
            for saved, used in (({}, True), ({"ether1": {}}, True), ({"ether1": {"use-peer-dns": True}}, True),
                                ({"ether1": {"use-peer-dns": False}}, False)):
                with self.subTest(saved=saved):
                    c = {"dhcp": {"ether1": True}, "dhcp-clients": saved}
                    self.assertEqual((client.peer_mode(c), client.dynamic_dns(c)), (used, ["192.0.2.53"] if used else []))
            c = {"dhcp": {"ether1": False}, "dhcp-clients": {}}
            self.assertEqual((client.peer_mode(c), client.dynamic_dns(c)), (False, []))
            # A client that runs without an entry of its own, as on a router from before 0.5.
            (Path(folder) / "client-ether1.json").write_text("{}")
            for saved, used in (({}, True), ({"ether1": {"use-peer-dns": False}}, False)):
                self.assertEqual(client.peer_mode({"dhcp": {}, "dhcp-clients": saved}), used)
            self.assertFalse(client.peer_mode(c))


if __name__ == "__main__":
    unittest.main()
