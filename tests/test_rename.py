# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""An interface gets another name, and only the settings that mean the interface follow."""
from contextlib import nullcontext
import importlib
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

BIN = Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"
sys.path.insert(0, str(BIN))
import openros_network as net  # noqa: E402
import openros_ports as ports  # noqa: E402
import openros_rename as rename  # noqa: E402
import openros_routing as routing  # noqa: E402
import openros_routing_policy as policy  # noqa: E402
import openros_sections as sections  # noqa: E402
from openros_provider import Database  # noqa: E402

INTERFACE = re.compile(r"(^|-)(interfaces?|vrf|bridge|slaves?|uplink|parent|master)$")
SWITCHED = re.compile(r"(^|-)(switch|ports?|source|target)$")
# Fields with such a name that never hold an interface of this router.
OTHERS = {
    "interface/wifi/capsman/routeros/ap interface", "interface/wifi/capsman/routeros/cap interface",  # on another router
    "system/routerboard/peer network-interface", "dude/links/link-type interface", "dude/snmp-profiles interface",
    "disk parent", "disk raid-master",  # disks
    "interface/ethernet/switch/rule src-port", "interface/ethernet/switch/rule dst-port",  # of TCP and UDP
    "interface/ethernet/switch/mirror source-port", "interface/ethernet/switch/mirror target-port",  # numbers of the chip
}
# Menus with an interface whose rows are in one of FILES, in the routing configuration, or in the table of another menu.
KEPT = set("""
    caps-man/access-list caps-man/configuration caps-man/datapath caps-man/manager caps-man/manager/interface
    interface/bridge/port interface/dot1x/client interface/dot1x/server interface/macvlan interface/vlan interface/vpls/ldp
    interface/vxlan interface/wifi interface/wifi/access-list interface/wifi/configuration interface/wifi/datapath
    interface/wifi/network interface/wireguard/peers interface/wireless/access-list interface/wireless/cap
    interface/wireless/connect-list interface/wireless/w60g interface/wireless/wireless-alignment-settings
    interface/ethernet/switch/fdb/multicast-fdb interface/ethernet/switch/fdb/unicast-fdb interface/ethernet/switch/host
    interface/ethernet/switch/qos/priority-flow-control interface/ethernet/switch/qos/shaper
    interface/ethernet/switch/settings interface/ethernet/switch/vlan interface/ethernet/switch/vlan/eg-vlan-tag
    ip/address ip/dhcp-client ip/dhcp-server ip/dhcp-server/alert ip/dns ip/firewall/filter ip/firewall/nat ip/route
    ip/route/routes ip/service ip/vrf ipv6/route openflow/port queue/simple queue/tree
    routing/bfd/configuration routing/bgp/connection routing/bgp/instance routing/bgp/vpn routing/bgp/evpn routing/gmp routing/id
    routing/isis/instance routing/isis/interface-template
    routing/isis/instance routing/isis/interface-template
    routing/ospf/instance routing/ospf/interface-template routing/ospf/static-neighbor routing/pimsm/instance
    routing/pimsm/interface-template routing/rip/instance routing/rip/interface-template routing/rpki mpls/ldp/interface
    system/ntp/client system/ntp/server
    """.split())
# Parts of the network configuration without the name of an interface.
PLAIN = {"dhcp-client-options", "dhcp-matchers", "dhcp-option-sets", "dhcp-options", "dns-static", "leases", "networks",
         "pool-next", "pools"}
# These start something with an interface and save nothing about it, or work on another router.
COMMANDS = {"disk/btrfs/transfer", "ip/dhcp-server/setup", "ip/packing", "ppp/pppoe-scan", "tool/romon/port", "tool/wol"}


def databases():
    for file in sorted(BIN.glob("openros_*.py")):
        if "Database(" in file.read_text():
            for value in vars(importlib.import_module(file.stem)).values():
                if isinstance(value, Database):
                    yield value


def held(menu, fields):
    """The fields of a menu that can hold an interface, by their names."""
    return {field["key"] for field in fields if not field["ro"] and field["type"] == "string"
            and f"{menu} {field['key']}" not in OTHERS and (
                INTERFACE.search(field["key"]) or menu.startswith("interface/ethernet/switch") and SWITCHED.search(field["key"]))}


class Tables(unittest.TestCase):
    """A failure here means that a setting would keep the old name of an interface. Add its field to openros_rename."""

    def test_every_field_for_an_interface_is_listed(self):
        listed = {}
        for tables in rename.TABLES.values():
            for menu, fields in tables.items():
                listed.setdefault(menu, set()).update(field.lstrip("^~") for field in fields.split())
        own = set()
        for database in databases():
            for menu in database.defaults:
                own.add(menu)
                missing = held(menu, sections.fields(database.schemas[menu][1])) - listed.get(menu, set())
                self.assertFalse(missing, f"{menu} of {database.name}.json")
        for menu, page in sections.registry().items():
            if menu in own | KEPT | COMMANDS or menu.startswith("quick-set") or not {"add", "set"} & set(page["actions"]):
                continue
            missing = held(menu, page["fields"]) - listed.get(menu, set())
            self.assertFalse(missing, menu)
        for menu, spec in policy.SPECS.items():
            self.assertFalse(held(menu, sections.fields(spec)) - set(rename.ROUTING), menu)

    def test_every_part_of_the_network_configuration_is_known(self):
        with patch.object(net, "STATE", Path("/nonexistent")):
            parts = {*net.load(), *re.findall(r'keep\(c, "([\w-]+)"', Path(net.__file__).read_text())}
        self.assertFalse(parts - PLAIN - {steps.split(".")[0] for steps in rename.FILES["network"]})

    def test_every_service_can_be_validated_and_found(self):
        for menu, file in rename.SERVICES.items():
            self.assertIn("name", rename.TABLES[file][menu].split())
        self.assertFalse(rename.JOBS.keys() - rename.TABLES.keys() - rename.FILES.keys())


class Rewriting(unittest.TestCase):
    def rewrite(self, name, data, old="ether1", new="WAN", vrf=False):
        return rename.rewrite(data, rename.places(name), old, new, vrf)

    def test_the_routing_templates_follow(self):
        before = {"routing/isis/instance": [{"name": "ether1", "vrf": "ether1"}],
                  "routing/isis/interface-template": [{"instance": "ether1", "interfaces": "lan,ether1,ether10", "matched": "br1,ether1"}]}
        after, _ = self.rewrite("frr", before)
        self.assertEqual(after["routing/isis/interface-template"], [{"instance": "ether1", "interfaces": "lan,WAN,ether10",
                                                                     "matched": "br1,WAN"}])
        self.assertEqual(self.rewrite("frr", before, vrf=True)[0]["routing/isis/instance"], [{"name": "ether1", "vrf": "WAN"}])

    def test_lists_and_marks(self):
        word = rename._word("ether1")
        for old, new in (("ether1", "WAN"), ("!ether1", "!WAN"), ("a,ether1,ether10", "a,WAN,ether10"), ("fe80::1%ether1", "fe80::1%WAN"),
                         ("10.0.0.1@ether1", "10.0.0.1@WAN"), ("ether1.20", "ether1.20"), ("my-ether1", "my-ether1")):
            self.assertEqual(word.sub("WAN", old), new)

    def test_only_the_interface_changes(self):
        before = {"rules": [{"in-interface": "!ether1", "out-interface": "br1", "in-interface-list": "ether1",
                             "src-address-list": "ether1", "comment": "ether1"}]}
        after, menus = self.rewrite("firewall", before)
        self.assertEqual(after, {"rules": [{**before["rules"][0], "in-interface": "!WAN"}]})
        self.assertEqual((menus, before["rules"][0]["in-interface"]), (["rules"], "!ether1"))
        self.assertEqual(self.rewrite("firewall", before, "ether2"), (before, []))

    def test_keys_and_entries_of_the_network(self):
        before = {"links": {"ether1.5": {"name": "ether1.5", "kind": "vlan", "link": "ether1"}},
                  "settings": {"ether1": {"mtu": "1400"}, "WAN": {"mtu": "9000"}}, "ports": {"ether1": "br1"},
                  "pools": {"ether1": "10.0.0.2,10.0.0.9"}, "addresses": [["ether1", "10.0.0.1/24"]],
                  "servers": {"ether1": {"name": "ether1", "interface": "ether1", "address-pool": "ether1"}},
                  "routes": [{"dst-address": "0.0.0.0/0", "gateway": "10.0.0.9%ether1", "routing-table": "ether1"}]}
        after = self.rewrite("network", before)[0]
        # What was left of another interface called WAN is gone.
        self.assertEqual(after["settings"], {"WAN": {"mtu": "1400"}})
        self.assertEqual(after["ports"], {"WAN": "br1"})
        self.assertEqual(after["links"], {"ether1.5": {"name": "ether1.5", "kind": "vlan", "link": "WAN"}})
        self.assertEqual(after["pools"], before["pools"])
        self.assertEqual(after["servers"], {"WAN": {"name": "ether1", "interface": "WAN", "address-pool": "ether1"}})
        self.assertEqual(after["addresses"], [["WAN", "10.0.0.1/24"]])
        self.assertEqual(after["routes"][0], {"dst-address": "0.0.0.0/0", "gateway": "10.0.0.9%WAN", "routing-table": "ether1"})
        self.assertEqual(self.rewrite("network", before, vrf=True)[0]["routes"][0]["routing-table"], "WAN")

    def test_item_numbers_stay(self):
        before = {"interface": {"ids": {"lo": 1, "ether1": 2}}, "interface/veth": {"extra": {"ether1": {"comment": "ether1"}}},
                  "ip/address": {"ids": {"*1": 4}}, "next": {"interface": 3}}
        after = self.rewrite("engine", before)[0]
        self.assertEqual(after["interface"], {"ids": {"lo": 1, "WAN": 2}})
        self.assertEqual(after["interface/veth"], {"extra": {"WAN": {"comment": "ether1"}}})

    def test_the_engine_goes_on_with_what_it_holds(self):
        # A number under a key that is no name, such as the one of a VRF, moves only after the rename.
        engine = type("Engine", (), {"open": {"ip/vrf": {"ids": {"*A": 7}}, "interface/veth": {"ids": {"ether1": 3}, "extra": {}}},
                                     "printed": {"interface/veth": ["ether1", "x"]}})
        vrf, veth = engine.open["ip/vrf"], engine.open["interface/veth"]
        rename.Change("ether1", "WAN", engine=engine)._open("ether1", "WAN")
        vrf["ids"]["*B"] = vrf["ids"].pop("*A")
        veth["extra"]["WAN"] = {"comment": "x"}
        self.assertEqual(engine.open, {"ip/vrf": {"ids": {"*B": 7}}, "interface/veth": {"ids": {"WAN": 3}, "extra": {"WAN": {"comment": "x"}}}})
        self.assertEqual(engine.printed, {"interface/veth": ["WAN", "x"]})

    def test_the_vrf_of_a_dhcp_relay(self):
        row = {"name": "red", "interface": "br1", "dhcp-server": "192.0.2.1", "dhcp-server-vrf": "red"}
        after = self.rewrite("dhcp-edge", {"schema": 1, "tables": {"ip/dhcp-relay": [row]}}, "red", "blue", True)[0]
        self.assertEqual(after["tables"]["ip/dhcp-relay"], [{**row, "dhcp-server-vrf": "blue"}])

    def test_a_virtual_router_with_and_without_an_interface(self):
        def row(name, interface, address="", leader=""):
            return {"name": name, "interface": interface, "address": address, "group-authority": leader}
        before = {"tables": {rename.VRRP: [row("gw", "ether1", leader="self"), row("gw2", "br1", leader="gw"),
                                           row("ether1", "ether1", "10.0.0.9")]}}
        # The name of an item with address= is not the name of an interface.
        after, menus = rename._renamed("redundancy", before, "ether1", "WAN")
        self.assertEqual(after["tables"][rename.VRRP], [row("gw", "WAN", leader="self"), row("gw2", "br1", leader="gw"),
                                                        row("ether1", "WAN", "10.0.0.9")])
        self.assertEqual(menus, [rename.VRRP])
        after = rename._renamed("redundancy", before, "gw", "vip")[0]["tables"][rename.VRRP]
        self.assertEqual(after, [row("vip", "ether1", leader="self"), row("gw2", "br1", leader="vip"), row("ether1", "ether1", "10.0.0.9")])
        alone = {"tables": {rename.VRRP: [row("br5", "ether1", "10.0.0.9")]}}
        self.assertEqual(rename._renamed("redundancy", alone, "br5", "br6"), (alone, []))
        self.assertTrue(rename.owns(rename.VRRP, before["tables"][rename.VRRP][0]))
        self.assertFalse(rename.owns(rename.VRRP, alone["tables"][rename.VRRP][0]))

    def test_a_queue_below_a_queue_of_the_same_name(self):
        tree = [{"name": "ether1", "parent": "global"}, {"name": "a", "parent": "ether1"}]
        self.assertEqual(self.rewrite("qos", {"tree": tree})[0]["tree"], tree)
        self.assertEqual(self.rewrite("qos", {"tree": tree[1:]})[0]["tree"], [{"name": "a", "parent": "WAN"}])


class Folder(unittest.TestCase):
    """Settings in a folder of their own, and no device."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.etc = Path(folder.name)
        for name in ("run", "sys"):
            (self.etc / name).mkdir()
        self.device = []
        config = {"links": {"br1": {"name": "br1", "kind": "bridge"}}, "peers": {}, "addresses": [["ether1", "10.0.0.1/24"]], "routes": []}
        for target, key, value in (
                (rename, "ETC", self.etc), (rename, "RUN", self.etc / "run"), (rename, "SYS", self.etc / "sys"),
                (ports, "STORE", self.etc / "ports.json"), (ports, "ports", lambda: [("slot", "ether1")]),
                (net, "load", lambda: config), (routing, "CONFIG", self.etc / "frr.conf"),
                (rename, "_locked", lambda *names: nullcontext()), (rename, "_daemons", lambda: None),
                (rename, "_device", lambda *names: self.device.append(names))):
            self.enterContext(patch.object(target, key, value))
        self.files = {"network.json": config, "ports.json": {"style": "ether", "ports": {"slot": "ether1"}},
                      "firewall.json": {"rules": [{"in-interface": "ether1", "comment": "ether1"}]},
                      "qos.json": {"simple": [], "tree": [{"name": "q", "parent": "ether1"}], "interfaces": {}}}
        for name, data in self.files.items():
            (self.etc / name).write_text(json.dumps(data, sort_keys=name == "ports.json") + "\n")

    def saved(self):
        return {name: (self.etc / name).read_bytes() for name in self.files}

    def change(self, jobs):
        change = rename.Change("ether1", "WAN")
        change.read()
        with patch.object(rename, "JOBS", jobs):
            rename._carry_out(change, None)

    def test_a_rename_reaches_every_file_and_the_programs(self):
        seen = []
        self.change({"firewall": rename.Job(lambda *states: seen.append(tuple(state["rules"][0]["in-interface"] for state in states)))})
        texts = {name: json.loads(text) for name, text in self.saved().items()}
        self.assertEqual(texts["network.json"]["addresses"], [["WAN", "10.0.0.1/24"]])
        self.assertEqual(texts["firewall.json"]["rules"], [{"in-interface": "WAN", "comment": "ether1"}])
        self.assertEqual(texts["qos.json"]["tree"], [{"name": "q", "parent": "WAN"}])
        self.assertEqual(texts["ports.json"], {"style": "ether", "ports": {"slot": "WAN"}, "first": {"slot": "ether1"},
                                               "numbers": {"WAN": "ether1"}})
        self.assertEqual((self.device, seen), ([("ether1", "WAN")], [("WAN", "ether1")]))

    def test_a_step_that_fails_leaves_nothing_changed(self):
        before, seen = self.saved(), []

        def job(now, then):
            seen.append(now["tree"][0]["parent"])
            if len(seen) == 1:
                raise ValueError("no queue today")
        with self.assertRaisesRegex(ValueError, "^The interface keeps its name. queue: no queue today$"):
            self.change({"qos": rename.Job(job)})
        self.assertEqual((self.saved(), self.device, seen), (before, [("ether1", "WAN"), ("WAN", "ether1")], ["WAN", "ether1"]))

    def test_a_file_that_cannot_be_written(self):
        before, write = self.saved(), rename._replace

        def full(path, data):
            if path.name == "qos.json":
                raise OSError("disk full")
            write(path, data)
        with patch.object(rename, "_replace", full), self.assertRaisesRegex(ValueError, "disk full$"):
            self.change({})
        self.assertEqual(self.saved(), before)

    def test_the_next_start_ends_a_rename(self):
        self.enterContext(patch.object(rename, "_keys", lambda *names: []))
        (self.etc / "firewall.json").write_text(json.dumps({"rules": [{"in-interface": "WAN", "comment": "ether1"}]}))
        rename.finish("ether1", "WAN")
        self.assertEqual(json.loads((self.etc / "qos.json").read_text())["tree"][0]["parent"], "WAN")
        self.assertEqual(json.loads((self.etc / "network.json").read_text())["addresses"][0][0], "WAN")

    def test_names(self):
        (self.etc / "sys/dummy0").mkdir()
        for name in ("WAN", "br-lan", "eth_1.20", "A" * 15):
            rename.check(name)
        for name, message in (("", "empty name"), ("A" * 16, "at most 15"), ("my wan", "Use letters"), ("a/b", "Use letters"),
                              ("-a", "Use letters"), ("all", "another meaning"), ("10.0", "another meaning"),
                              ("br1", "already have interface with name br1"), ("dummy0", "already have")):
            with self.assertRaisesRegex(ValueError, message):
                rename.check(name)


class Ports(unittest.TestCase):
    def test_a_port_remembers_its_first_name_and_number(self):
        def moved(data, old, new):
            with patch.object(ports, "ports", lambda: list(data["ports"].items())):
                return ports.moved(data, old, new)
        first = {"style": "ether", "ports": {"a": "ether1", "b": "ether2"}}
        wan = moved(first, "ether1", "WAN")
        self.assertEqual((wan["first"], wan["numbers"]), ({"a": "ether1"}, {"WAN": "ether1"}))
        self.assertEqual(moved(moved(wan, "WAN", "DSL"), "DSL", "ether1"), first)
        # Another card does not get the first name of a port that is still there.
        self.assertEqual(ports.assign([("c", "eth0"), ("a", "eth1")], wan["ports"], wan["first"].values()), {"a": "WAN", "c": "ether2"})


if __name__ == "__main__":
    unittest.main()
