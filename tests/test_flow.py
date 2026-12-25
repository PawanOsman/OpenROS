# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Traffic Flow: which interfaces are measured, and which exporters run for them."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import sandbox  # noqa: E402,F401
import openros_firewall_rules as rules  # noqa: E402
import openros_flow as flow  # noqa: E402

LINKS = [
    {"ifindex": 1, "ifname": "lo", "flags": ["UP"], "link_type": "loopback"},
    {"ifindex": 2, "ifname": "ether1", "flags": ["UP"], "link_type": "ether"},
    {"ifindex": 3, "ifname": "ether2", "flags": ["UP"], "link_type": "ether", "master": "bridge1"},
    {"ifindex": 4, "ifname": "bridge1", "flags": ["UP"], "link_type": "ether", "linkinfo": {"info_kind": "bridge"}},
    {"ifindex": 5, "ifname": "ether3", "flags": ["UP"], "link_type": "ether", "master": "red"},
    {"ifindex": 6, "ifname": "red", "flags": ["UP"], "link_type": "ether", "linkinfo": {"info_kind": "vrf"}},
    {"ifindex": 7, "ifname": "ether4", "flags": [], "link_type": "ether"},
    {"ifindex": 8, "ifname": "wg1", "flags": ["UP"], "link_type": "none", "linkinfo": {"info_kind": "wireguard"}},
    {"ifindex": 9, "ifname": "gre1", "flags": ["UP"], "link_type": "gre"},
]


class Exporters(unittest.TestCase):
    def setUp(self):
        self.run = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.links, self.lists = list(LINKS), {"interface/list": [{"name": "WAN"}]}
        self.members = {"all": {row["ifname"] for row in LINKS}, "WAN": {"ether1"}, "none": set()}
        self.broken, self.routed = set(), True
        for name, value in (("RUN", self.run), ("FAILED", self.run / "failed.json"), ("_runtime", lambda: None),
                            ("_lists", lambda: self.lists), ("_launch", self.launch), ("_stop", self.stop),
                            ("_alive", lambda name: (self.run / (name + ".ctl")).read_text() != "dead"),
                            ("_route", self.route)):
            self.enterContext(patch.object(flow, name, value))
        self.enterContext(patch.object(flow.net, "command", lambda *_args: json.dumps(self.links)))
        self.enterContext(patch.object(rules, "members", lambda names: {name: self.members[name] for name in names}))
        self.enterContext(patch.object(flow.socket, "if_nametoindex", self.number))
        self.enterContext(patch("openros_fabric.owns", lambda dev: False))

    def number(self, name):
        for row in self.links:
            if row["ifname"] == name:
                return row["ifindex"]
        raise OSError("no such interface")

    def launch(self, name, dev, _args):
        if dev in self.broken:
            raise ValueError("Flow exporter rejected interface " + dev)
        (self.run / (name + ".ctl")).write_text(dev)

    def stop(self, name):
        (self.run / (name + ".ctl")).unlink(missing_ok=True)

    def route(self, _row):
        if not self.routed:
            raise ValueError("No route to the flow collector")
        return {"out-interface": "ether1"}

    def tables(self, targets=1, **settings):
        return {flow.BASE: [{**flow.DEFAULTS[flow.BASE], "enabled": True, **settings}],
                flow.TARGET: [{"dst-address": f"192.0.2.{n + 1}", "port": 2055, "version": "9", "disabled": False}
                              for n in range(targets)]}

    def measured(self):
        return sorted(path.read_text() for path in self.run.glob("*.ctl"))

    def test_a_new_router_measures_every_interface_once_it_has_a_target(self):
        self.assertEqual(flow.DEFAULTS[flow.BASE]["interfaces"], "all")
        tables = self.tables(0)
        flow._validate(tables)
        self.assertFalse(flow._reconcile(tables))
        flow._reconcile(self.tables(), True)
        # A port of a bridge counts through the bridge, one of a VRF by itself.
        self.assertEqual(self.measured(), ["bridge1", "ether1", "ether3", "wg1"])
        flow._reconcile(self.tables(enabled=False), True)
        self.assertEqual(self.measured(), [])

    def test_exporters_follow_the_interfaces(self):
        flow._reconcile(self.tables(), True)
        before = {path.name for path in self.run.glob("*.ctl")}
        self.assertFalse(flow._reconcile(self.tables()))
        self.links = [row for row in self.links if row["ifname"] != "wg1"]
        self.assertTrue(flow._reconcile(self.tables()))
        self.assertEqual(self.measured(), ["bridge1", "ether1", "ether3"])
        # The others went on. Their share of the cache is the same.
        self.assertLess({path.name for path in self.run.glob("*.ctl")}, before)
        next(self.run.glob("*.ctl")).write_text("dead")
        self.assertTrue(flow._reconcile(self.tables()))
        self.assertEqual(self.measured(), ["bridge1", "ether1", "ether3"])

    def test_a_collector_waits_for_its_route(self):
        self.routed = False
        flow._reconcile(self.tables(), True)
        self.assertEqual(self.measured(), [])
        self.routed = True
        self.assertTrue(flow._reconcile(self.tables(interfaces="ether1")))
        self.assertEqual(self.measured(), ["ether1"])

    def test_lists_and_names_may_be_mixed(self):
        flow._reconcile(self.tables(interfaces="bridge1,WAN"), True)
        self.assertEqual(self.measured(), ["bridge1", "ether1"])
        self.assertEqual(flow._named(self.tables(interfaces="bridge1,WAN,none")), {"bridge1"})
        for wrong in ("lo", "WAN,WAN", ",".join(f"e{n}" for n in range(17))):
            with self.assertRaises(ValueError, msg=wrong):
                flow._validate(self.tables(interfaces=wrong))

    def test_only_an_interface_that_was_named_must_work(self):
        self.broken = {"wg1"}
        flow._reconcile(self.tables(), True)
        self.assertEqual(self.measured(), ["bridge1", "ether1", "ether3"])
        with patch.object(flow, "_launch", side_effect=AssertionError("tried again")):
            self.assertFalse(flow._reconcile(self.tables()))
        with self.assertRaisesRegex(ValueError, "rejected interface wg1"):
            flow._reconcile(self.tables(interfaces="wg1"), True)

    def test_a_change_that_fails_brings_the_old_exporters_back(self):
        self.enterContext(patch.object(flow.Path, "exists", lambda _path: True))
        self.broken = {"wg1"}
        before = self.tables(interfaces="ether1")
        flow._reconcile(before, True)
        with self.assertRaises(ValueError):
            flow._transition(self.tables(interfaces="ether1,wg1"), before)
        self.assertEqual(self.measured(), ["ether1"])

    def test_exporters_share_the_cache(self):
        cache = {entries: flow._cache({"cache-entries": entries}) for entries in ("1k", "128k", "32M")}
        self.assertEqual(cache, {"1k": 1024, "128k": 1 << 17, "32M": 1 << 25})
        whole = self.tables()[flow.BASE][0]
        self.assertEqual([flow._share(whole, count) for count in (1, 2, 3, 4, 5, 32)], [1 << 17, 1 << 16, 1 << 15, 1 << 15, 1 << 14, 1 << 12])
        self.assertEqual(flow._share({"cache-entries": "32M"}, 1), 1 << 17)
        for wrong in ("3k", "64M", "1024", ""):
            with self.assertRaises(ValueError, msg=wrong):
                flow._cache({"cache-entries": wrong})

    def test_a_renamed_list_keeps_its_place(self):
        saved = self.tables(interfaces="bridge1,WAN")
        with patch.object(flow, "DB") as store, patch.object(flow, "change") as change, patch.object(flow, "refresh") as refresh:
            store.load.return_value = saved
            flow.follow_list("WAN", "outside")
            change.assert_called_once_with(flow.BASE, "set", {"interfaces": "bridge1,outside"})
            flow.follow_list("WAN", "")
            change.assert_called_with(flow.BASE, "set", {"interfaces": "bridge1"})
            flow.follow_list("", "")
            refresh.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
