#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Ports of a mesh, VLANs of a bridge and the kinds of links that detect-internet tells apart, without a kernel."""
import contextlib
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rootfs/usr/local/bin"))
import openros_engine_interfaces as menus
import openros_fabric as fabric
import openros_flow
import openros_interfaces as links
import openros_lines
import openros_network as net
import openros_routing_detect as detect
import openros_runtime
import openros_switching as switching
import openros_wifi_ports

EMPTY = {"links": {}, "ports": {}, "settings": {}, "addresses": [], "routes": [], "dhcp": {}, "dhcp-clients": {},
         "servers": {}, "queues": {}}


class Case(unittest.TestCase):
    def replace(self, where, **names):
        for name, value in names.items():
            self.enterContext(patch.object(where, name, value))


class Mesh(Case):
    def setUp(self):
        self.sys, self.config, self.command = Path(self.enterContext(tempfile.TemporaryDirectory())), dict(EMPTY), Mock(return_value="")
        for name in ("ether5", "br1"):
            (self.sys / name).mkdir()
            for key, value in (("type", 1), ("mtu", 1500), ("ifindex", 7), ("uevent", "")):
                (self.sys / name / key).write_text(f"{value}\n")
        (self.sys / "br1/bridge").mkdir()
        self.replace(fabric, SYS=self.sys)
        self.replace(net, load=lambda: self.config, command=self.command)
        self.replace(openros_wifi_ports, reserved=lambda dev: False)
        self.replace(openros_lines, owns=lambda dev: False)
        self.replace(openros_flow, check_detach=Mock())

    def test_an_ethernet_port_is_free_for_a_mesh(self):
        plan = {"params": {"mtu": 1500}}
        fabric._free("ether5", "mesh1", plan)
        for port, why in (("ether9", "no interface ether9"), ("br1", "no Ethernet frames")):
            with self.subTest(port), self.assertRaisesRegex(ValueError, why):
                fabric._free(port, "mesh1", plan)
        self.config["ports"] = {"ether5": "br1"}
        with self.assertRaisesRegex(ValueError, "port of another interface"):
            fabric._free("ether5", "mesh1", plan)

    def test_a_mesh_that_may_not_split_its_frames_needs_room_for_them(self):
        with self.assertRaisesRegex(ValueError, "mesh overhead"):
            fabric._free("ether5", "mesh1", {"params": {"mtu": 1500, "fragmentation": False}})

    def test_loop_avoidance_is_for_a_mesh_in_a_bridge(self):
        for ports, params, expected in (({}, {}, 0), ({"mesh1": "br1"}, {}, 1), ({}, {"bridge-loop-avoidance": True}, 1),
                                        ({"mesh1": "br1"}, {"bridge-loop-avoidance": False}, 0)):
            fabric._loops("mesh1", params, {**EMPTY, "ports": ports})
            self.assertEqual(self.command.call_args.args[-2:], ("bridge_loop_avoidance", expected))

    def test_a_mesh_in_use_is_not_removed(self):
        self.replace(net, check_features=Mock())
        fabric._unused("mesh1", EMPTY)
        for used in ({"addresses": [["mesh1", "10.5.0.1/24"]]}, {"ports": {"mesh1": "br1"}}, {"links": {"v1": {"link": "mesh1"}}}):
            with self.subTest(used), self.assertRaisesRegex(ValueError, "Remove the addresses"):
                fabric._unused("mesh1", {**EMPTY, **used})


class Lent(Case):
    """A VXLAN that names its bridge itself."""

    def setUp(self):
        self.config = {**EMPTY, "ports": {}, "links": {"br1": {"kind": "bridge"}, "br2": {"kind": "bridge"}, "vx1": {"kind": "vxlan"}}}
        self.told = Mock()

        def edit(config, words, attrs):
            if words[-1] == "add":
                config["ports"][attrs["interface"]] = attrs["bridge"]
            else:
                del config["ports"][attrs["interface"]]
        self.replace(net, edit=edit)
        self.replace(links, _exists=lambda dev: True, _port=self.told, wires=dict, _wired=lambda dev: False, network=lambda: contextlib.nullcontext(self.config))
        self.replace(links.openros_fabric, bridged=Mock())

    def test_its_port_goes_with_the_setting(self):
        links.set_options(self.config, "vx1", "vxlan", {"bridge": "br1", "bridge-pvid": "7"})
        self.assertEqual((self.config["ports"], links.lent(self.config, "vx1")), ({"vx1": "br1"}, True))
        self.assertEqual(links.port_options(self.config, "vx1"), {"edge": "yes", "point-to-point": "yes", "pvid": "7"})
        for verb in ("set", "remove", "disable"):
            with self.subTest(verb), self.assertRaisesRegex(ValueError, "its own setting"):
                links.change_port(verb, "vx1", {})
        links.set_options(self.config, "vx1", "vxlan", {"bridge": "br2"})
        self.assertEqual(self.config["ports"], {"vx1": "br2"})
        links.set_options(self.config, "vx1", "vxlan", {"bridge": ""})
        self.assertEqual((self.config["ports"], links.lent(self.config, "vx1")), ({}, False))

    def test_an_entry_of_its_own_goes_first(self):
        links.change_port("add", None, {"interface": "vx1", "bridge": "br1"})
        links.set_options(self.config, "vx1", "vxlan", {"bridge": "br1", "bridge-pvid": "9"})
        self.assertFalse(links.lent(self.config, "vx1"))
        self.assertEqual(links.port_options(self.config, "vx1"), {}, "the VLAN of the entry")
        links.change_port("set", "vx1", {"pvid": "3"})
        self.assertFalse(links.lent(self.config, "vx1"))
        self.assertEqual(links.port_options(self.config, "vx1"), {"pvid": "3"})
        # Without the entry the setting counts.
        links.change_port("remove", "vx1", {})
        self.assertEqual((self.config["ports"], links.lent(self.config, "vx1")), ({"vx1": "br1"}, True))
        self.assertEqual(links.port_options(self.config, "vx1")["pvid"], "9")


class Members(Case):
    """VLANs of a bridge br1 with the port ether2, as the kernel would hold them."""

    def setUp(self):
        self.sys = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.sys / "br1").mkdir()
        (self.sys / "ether2").mkdir()
        (self.sys / "ether2/master").symlink_to(self.sys / "br1")
        self.kernel, self.heard = {}, set()
        self.replace(switching, SYS=self.sys, _join=self.join, _vlan_map=self.map)
        self.replace(switching.openros_mvrpd, learned=lambda bridge: set(self.heard))

    def join(self, bridge, changed, modes, pvids):
        for dev, vid in changed:
            if (dev, vid) in modes:
                self.kernel[dev, vid] = modes[dev, vid]
            else:
                self.kernel.pop((dev, vid), None)

    def map(self, cfg, pvids=None):
        found = {}
        for (dev, vid), mode in self.kernel.items():
            found.setdefault(("br1", vid), {})[dev] = mode
        return found

    def change(self, before, after):
        rows = [{"bridge": "br1", "vlan-ids": ids, "tagged": "ether2", "untagged": ""} if ids else None for ids in (before, after)]
        switching._vlans({**EMPTY, "ports": {"ether2": "br1"}}, "br1", *rows)

    def test_an_entry_takes_over_what_a_neighbour_asked_for(self):
        self.kernel = {("ether2", 300): "tagged"}
        with self.assertRaisesRegex(ValueError, "conflicts with the running"):
            self.change(None, "300")
        self.heard = {("ether2", 300)}
        self.change(None, "300,301")
        self.assertEqual(self.kernel, {("ether2", 300): "tagged", ("ether2", 301): "tagged"})

    def test_only_the_difference_changes(self):
        self.change(None, "10-12")
        self.change("10-12", "11-13")
        self.assertEqual({vid for _, vid in self.kernel}, {11, 12, 13})
        self.change("11-13", None)
        self.assertEqual(self.kernel, {})


class Modes(Case):
    def test_a_region_name_survives_another_protocol_mode(self):
        """Only mstp lists it. The way into another mode does not take it away, and neither does an undo."""
        store, options = menus.Bridge(), Mock()
        self.replace(menus.Bridges, set=lambda self, key, values, changed: key)
        self.replace(links, options=options, forget=Mock())
        hidden = next(name for name in ("region-name", "max-hops") if "when" in store.spec["props"][name])
        store.set("br1", {"name": "br1", "protocol-mode": "rstp"}, {"protocol-mode", hidden})
        self.assertNotIn(hidden, {name for call in options.call_args_list for name in call.args[2]})
        self.assertEqual([store.told(hidden, {"protocol-mode": mode}) for mode in ("mstp", "rstp")], [True, False])
        # Where the mode lists it, its absence means the usual value.
        store.set("br1", {"name": "br1", "protocol-mode": "mstp"}, {hidden})
        self.assertIn(hidden, options.call_args.args[2])


class Detection(Case):
    def test_the_kind_of_a_link_tells_where_it_leads(self):
        sys_, ifaces = Path(self.enterContext(tempfile.TemporaryDirectory())), []
        real = Path

        def add(name, kind=1, carrier=True, disabled=False, master="", uevent=""):
            (sys_ / name).mkdir()
            (sys_ / name / "type").write_text(f"{kind}\n")
            (sys_ / name / "uevent").write_text(uevent)
            if master:
                (sys_ / name / "master").symlink_to(sys_ / master)
            ifaces.append({".id": name, "name": name, "carrier": carrier, "disabled": disabled, "address": "", "mac-address": ""})
        add("br1", uevent="DEVTYPE=bridge\n")
        add("red", uevent="DEVTYPE=vrf\n")
        add("ether1")
        add("ether2")
        add("ether3", master="br1")
        add("ether4", master="red")
        add("ether5", carrier=False)
        add("ether6", disabled=True)
        add("wg1", 65534, uevent="DEVTYPE=wireguard\n")
        add("gre1", 778)
        routes = [{"dst": "default", "dev": "ether1", "gateway": "10.0.2.2", "flags": []}, {"dst": "10.0.0.0/8", "dev": "ether2"}]
        self.replace(openros_runtime, _ifaces=lambda: ifaces, _json=lambda *words: routes if words[2] == "-4" else [])
        self.replace(detect, Path=lambda path: sys_ if str(path) == "/sys/class/net" else real(path))
        rows = detect._snapshot({**detect.DEFAULTS, "detect-interface-list": "all"}, {})
        self.assertEqual({row["interface"]: row["state"] for row in rows},
                         {"br1": "lan", "red": "lan", "ether1": "wan", "ether2": "lan", "ether3": "slave", "ether4": "lan", "ether5": "no-link",
                          "ether6": "no-link", "wg1": "wan", "gre1": "wan"})
        self.assertTrue(all(row["selected"] for row in rows))

    def test_one_list_may_take_every_kind(self):
        usual = {**detect.DEFAULTS, "detect-interface-list": "all"}
        detect._validate({detect.BASE: [{**usual, **dict.fromkeys(detect.OUTPUTS, "all")}]})
        with self.assertRaisesRegex(ValueError, "static and dynamic"):
            detect._validate({detect.BASE: [{**usual, "lan-interface-list": "dynamic"}]})


if __name__ == "__main__":
    unittest.main()
