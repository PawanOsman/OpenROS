# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What the Routing windows work out themselves: rules of the wizard, BFD settings of a peer, states of FRR."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_routing as routing
import openros_routing_filters as filters
import openros_routing_match as match
import openros_routing_multicast as multicast
import openros_routing_policy as policy
import openros_winbox_routing_data as data
import openros_winbox_routing_windows as windows


def links(*rows):
    """The answer of ip address show for (name, master, address, length)."""
    return lambda args: json.dumps([
        {"ifname": name, **({"master": master} if master else {"linkinfo": {"info_kind": "vrf"}} if name == "red" else {}),
         "addr_info": [{"local": address, "prefixlen": length}] if address else []} for name, master, address, length in rows])


class WizardTest(unittest.TestCase):
    def test_one_test_and_its_steps_become_one_rule(self):
        for form, text in (
                ({"prefix": "10.0.0.0/8", "action": "accept"}, "if (dst == 10.0.0.0/8) { accept }"),
                ({"prefix": "10.0.0.0/8", "length": "24", "action": "reject"},
                 "if (dst in 10.0.0.0/8 && dst-len in 24-24) { reject }"),
                ({"length": "8-16", "afi": "ipv6", "action": "accept"}, "if (dst in ::/0 && dst-len in 8-16) { accept }"),
                ({"match": "equal", "values": "65000:1", "bgp-med": "add/5"},
                 "if (bgp-communities equal 65000:1) { set bgp-med +5 }"),
                ({"bgp-local-pref": "set/200", "action": "accept"}, "set bgp-local-pref 200; accept")):
            with self.subTest(form=form):
                self.assertEqual(data.rule_text(form), text)

    def test_what_a_rule_cannot_say_is_refused(self):
        for form in ({"prefix": "10.0.0.0/8", "rpki": "valid", "action": "accept"}, {"prefix": "10.0.0.0/8", "afi": "ipv6"},
                     {"action": "reject", "bgp-med": "set/5"}, {"action": "jump"}, {"prefix": "10.0.0.0/8"},
                     {"as-path": ".*65000", "action": "accept"}, {"match": "equal", "action": "accept"}):
            with self.subTest(form=form), self.assertRaises(ValueError):
                data.rule_text(form)


class PeerLinkTest(unittest.TestCase):
    def rows(self, **peer):
        return {**{path: [] for path in policy.SPECS},
                policy.INSTANCE: [{".id": "*1", "name": "main", "disabled": False}, {".id": "*2", "name": "red", "vrf": "red", "disabled": False}],
                policy.TEMPLATE: [{".id": "*1", "name": "fast", "use-bfd": True, "disabled": False}],
                policy.BFD: [{".id": "*1", "interfaces": "ether1", "disabled": False}],
                policy.BGP: [{".id": "*1", "name": "peer", "instance": "main", "remote-address": "10.0.0.2", "disabled": False, **peer}]}

    def reach(self, rows, *found):
        match.reach(rows, links(*found))
        return rows[policy.BGP][0].get("link")

    def test_the_most_specific_connected_network_of_the_vrf_counts(self):
        found = (("ether1", None, "10.0.0.1", 24), ("ether2", None, "10.1.0.1", 8), ("red", None, None, 0), ("ether3", "red", "10.0.0.1", 30))
        self.assertEqual(self.reach(self.rows(**{"use-bfd": True}), *found), "ether1")
        self.assertEqual(self.reach(self.rows(templates="fast", instance="red"), *found), "ether3")

    def test_nothing_is_kept_without_need(self):
        found = (("ether1", None, "10.0.0.1", 24),)
        self.assertIsNone(self.reach(self.rows(link="ether1"), *found))
        self.assertIsNone(self.reach(self.rows(templates="fast", **{"use-bfd": False}), *found))
        self.assertIsNone(self.reach(self.rows(**{"use-bfd": True, "remote-address": "192.0.2.1"}), *found))
        rows = self.rows(**{"use-bfd": True})
        rows[policy.BFD][0] = {".id": "*1", "addresses": "10.0.0.0/8", "disabled": False}
        self.assertIsNone(self.reach(rows, *found))


class StateTest(unittest.TestCase):
    def test_a_key_makes_a_chain_of_its_own(self):
        key = {".id": "*1", "chain": "lone", "key-id": 3, "disabled": False}
        keys, chains = routing._key_status([key], [])
        self.assertEqual((keys["*1"]["valid-now"], chains["lone"]["send-key-id"]), (True, 3))

    def test_the_time_left_of_rp_candidates(self):
        text = "RP/Group             NHT  Prio  Uptime    Hold\n10.0.0.1              UP    40       136   139\n> 239.0.0.0/8\n> 238.0.0.0/8\n"
        self.assertEqual(multicast._candidates(text), {("239.0.0.0/8", "10.0.0.1"): 139, ("238.0.0.0/8", "10.0.0.1"): 139})

    def test_community_patterns_of_earlier_releases_are_known(self):
        new = "bgp community-list expanded ORC_x permit _65000:1_\nneighbor 10.0.0.1 description _a_\n"
        self.assertEqual(filters.older_patterns(new),
                         "bgp community-list expanded ORC_x permit (^| )65000:1($| )\nneighbor 10.0.0.1 description _a_\n")

    def test_every_window_of_the_menu_is_there(self):
        self.assertEqual([window["name"] for window in windows.WINDOWS],
                         ["Tables", "Rules", "Router ID", "BGP", "OSPF", "Filters", "RIP", "BFD", "Nexthops", "RPKI", "IGMP Proxy",
                          "PIM SM", "GMP", "Settings"])


if __name__ == "__main__":
    unittest.main()
