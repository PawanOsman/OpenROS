# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""DHCP snooping, the RA guard and the reserved addresses of a bridge: which rules they give, and when they are loaded."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rootfs/usr/local/bin"))
import openros_engine_interfaces as menus
import openros_interfaces as links
import openros_network as net
import openros_snooping as snooping
import openros_switching as switching


def config(bridge=None, **ports):
    """One bridge with these options, and ports with theirs."""
    return {"links": {"br1": {"name": "br1", "kind": "bridge", "options": bridge or {}}}, "ports": dict.fromkeys(ports, "br1"),
            "options": {dev: {"bridge-port": {"bridge": "br1", "options": own}} for dev, own in ports.items() if own}}


def drops(text, chain):
    return [line.strip() for line in text.partition(f"chain {chain} ")[2].partition(" }\n")[0].split("\n") if line.endswith(" drop")]


class Rules(unittest.TestCase):
    def test_none_without_an_option(self):
        self.assertEqual(snooping.script(config(p1={"trusted": "true"})), "")

    def test_a_port_is_closed_until_it_is_trusted(self):
        text = snooping.script(config({"dhcp-snooping": "true"}, p1={}, p2={}))
        self.assertEqual(len(drops(text, "taken")), 1)
        self.assertNotIn("ifname !=", text)

    def test_each_option_has_a_trust_of_its_own(self):
        trust = {"p1": {"trusted": "true"}, "p2": {"trusted-ra": "true"}, "p3": {"trusted-dhcpv6": "true"}}
        for option, port, clients in (("dhcp-snooping", "p1", 1), ("ra-guard", "p2", 0), ("dhcpv6-snooping", "p3", 1)):
            with self.subTest(option):
                text = snooping.script(config({option: "true"}, **trust))
                line, = drops(text, "taken")
                self.assertTrue(line.startswith(f'meta ibrname "br1" iifname != {{ "{port}" }} '), line)
                self.assertEqual(len(drops(text, "passed")), clients)

    def test_a_port_for_untagged_frames_takes_no_tag_where_the_bridge_looks_at_them(self):
        ports = {"p1": {"frame-types": snooping.UNTAGGED}, "p2": {"frame-types": "admit-only-vlan-tagged"}, "p3": {}}
        self.assertEqual(snooping.script(config(**ports)), "")
        line, = drops(snooping.script(config(**ports), {"br1"}), "taken")
        self.assertEqual(line, 'meta ibrname "br1" iifname { "p1" } ether type 8021q vlan id != 0 drop')
        self.assertIn(" ether type 8021ad vlan id ", snooping.script(config({"ether-type": "0x88a8"}, **ports), {"br1"}))

    def test_a_name_that_is_none_does_not_reach_the_rules(self):
        with self.assertRaises(ValueError):
            snooping.script(config({"dhcp-snooping": "true"}, **{'p" }; flush ruleset; #': {"trusted": "true"}}))


class Loading(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.port = root / "sys/br1/brif/p1"
        (root / "sys/br1/bridge").mkdir(parents=True)
        self.port.mkdir(parents=True)
        (self.port / "group_fwd_mask").write_text("0x0\n")
        self.tree = root / "sys/br1/bridge/stp_state"
        self.tree.write_text("0\n")
        self.enterContext(patch.object(snooping, "SYS", root / "sys"))
        self.enterContext(patch.object(snooping, "LOADED", root / "loaded"))
        self.command = self.enterContext(patch.object(net, "command", return_value=""))

    def test_only_what_changed_is_loaded_and_in_one_step(self):
        wanted = config({"ra-guard": "true"}, p1={})
        snooping.settle(wanted)
        snooping.settle(wanted)
        call, = self.command.call_args_list
        self.assertEqual(call.args, ("nft", "-f", "-"))
        self.assertIn("delete table bridge openros_snooping\ntable bridge openros_snooping {", call.kwargs["stdin"])
        snooping.settle(config({}, p1={}))
        self.assertTrue(self.command.call_args.kwargs["stdin"].endswith("delete table bridge openros_snooping\n"))
        self.assertFalse(snooping.LOADED.exists())

    def test_filtering_that_is_turned_on_or_off_brings_the_rule(self):
        wanted = config(p1={"frame-types": snooping.UNTAGGED})
        for saved, changed, loaded in (((), None, False), ((), {"br1": True}, True), (("br1",), None, True), (("br1",), {"br1": False}, False)):
            with self.subTest(saved=saved, changed=changed), patch.object(snooping, "_filtering", return_value=set(saved)):
                snooping.settle(wanted, changed)
                self.assertEqual(snooping.LOADED.exists(), loaded)
        with patch.object(snooping, "_filtering", side_effect=AssertionError("the settings are read for nothing")):
            snooping.settle(config(p1={}))

    def test_rules_that_were_refused_are_tried_again(self):
        self.command.side_effect = ValueError("no")
        for _ in range(2):
            with self.assertRaises(ValueError):
                snooping.settle(config({"ra-guard": "true"}, p1={}))
        self.assertEqual(self.command.call_count, 2)

    def test_reserved_addresses_only_without_a_spanning_tree(self):
        wanted = config({"forward-reserved": "true"}, p1={})
        for tree, calls in (("2", 0), ("1", 0), ("0", 1)):
            with self.subTest(tree):
                self.tree.write_text(tree)
                self.command.reset_mock()
                snooping.settle(wanted)
                self.assertEqual(self.command.call_count, calls)
        self.assertEqual(self.command.call_args.args[-2:], ("group_fwd_mask", "0xfffd"))


class Together(unittest.TestCase):
    """The reserved addresses and a spanning tree do not go together, whichever comes last."""

    def test_the_bridge_refuses_them_with_a_tree(self):
        with patch.object(links, "_text", return_value="1"), self.assertRaisesRegex(ValueError, "STP mode"):
            links._bridge({"links": {}, "ports": {}}, "br1", {"forward-reserved": "true"})

    def test_a_tree_does_not_start_with_them(self):
        with patch.object(net, "load", return_value=config({"forward-reserved": "true"})), patch.object(net, "command") as command, \
                self.assertRaisesRegex(ValueError, "STP mode"):
            switching._settings("br1", {"stp": True, "rstp": False})
        command.assert_not_called()

    def test_both_in_one_command(self):
        store, order = menus.Bridge(), []
        values = {"protocol-mode": "rstp", "forward-reserved-addresses": "false"}
        with patch.object(menus.Bridge, "options", lambda self, dev, values, names: order.append(sorted(names))), \
                patch.object(menus.Optioned, "set", lambda self, key, values, changed: order.append(sorted(changed)) or key):
            store.set("br1", values, frozenset(values))
            self.assertEqual(order, [["forward-reserved-addresses"], ["protocol-mode"]])
            order.clear()
            store.set("br1", {"protocol-mode": "none", "forward-reserved-addresses": "true"}, frozenset(values))
            self.assertEqual(order, [sorted(values)])


if __name__ == "__main__":
    unittest.main()
