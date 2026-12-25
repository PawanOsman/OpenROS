# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Ethernet ports are ether1, ether2 ..., radios are wifi1, wifi2 ..., and saved configurations follow."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_ports as ports  # noqa: E402


class Names(unittest.TestCase):
    def test_ports_count_from_one_and_keep_their_names(self):
        first = [("a", "eth0"), ("b", "eth1")]
        self.assertEqual(ports.assign(first, {}), {"a": "ether1", "b": "ether2"})
        # A card in an earlier slot comes first for the kernel. The known ports stay what they were.
        self.assertEqual(ports.assign([("new", "eth0"), ("a", "eth1"), ("b", "eth2")], {"a": "ether1", "b": "ether2"}),
                         {"a": "ether1", "b": "ether2", "new": "ether3"})
        # A replaced card takes the name that is free.
        self.assertEqual(ports.assign([("c", "eth0")], {"a": "ether1"}), {"c": "ether1"})
        self.assertEqual(ports.assign([("a", "eth0"), ("x", "enp3s0")], {"a": "uplink"}), {"a": "uplink", "x": "ether1"})
        self.assertEqual(ports.assign([("a", "ether1")], {"a": "ether1"}), {"a": "ether1"})

    def test_boot_renames_only_what_differs_and_remembers(self):
        with tempfile.TemporaryDirectory() as folder:
            net, store = Path(folder, "net"), Path(folder, "ports.json")
            for name in ("ether1", "eth1"):
                (net / name).mkdir(parents=True)
            with (patch.object(ports, "NET", net), patch.object(ports, "STORE", store),
                  patch.object(ports, "ports", lambda: [("a", "ether1"), ("b", "eth1")]),
                  patch.object(ports.subprocess, "run") as run):
                ports.boot()
                self.assertEqual([call.args[0] for call in run.call_args_list],
                                 [["ip", "link", "set", "dev", "eth1", "name", "ether2"]])
                self.assertEqual(json.loads(store.read_text()),
                                 {"style": "ether", "radios": "wifi", "ports": {"a": "ether1", "b": "ether2"}})
                store.write_text('{"style": "kernel", "ports": {}}')
                run.reset_mock()
                ports.boot()
                run.assert_not_called()


    def test_radios_have_names_of_their_own(self):
        self.assertEqual(ports.assign([("a", "wlan0"), ("b", "wlp3s0")], {}, kind="radios"), {"a": "wifi1", "b": "wifi2"})
        self.assertEqual(ports.assign([("new", "wlan0"), ("a", "wlan1")], {"a": "wifi1"}, kind="radios"), {"a": "wifi1", "new": "wifi2"})
        with tempfile.TemporaryDirectory() as folder:
            net, store = Path(folder, "net"), Path(folder, "ports.json")
            for number, (name, device, phy) in enumerate((("wlan1", "usb", 1), ("extra", "pci", 0), ("wlan0", "pci", 0), ("eth0", "nic", None))):
                (net / name).mkdir(parents=True)
                (net / name / "type").write_text("1")
                (net / name / "ifindex").write_text(str(9 - number))
                (net / name / "device").mkdir()
                if phy is not None:
                    (net / name / "phy80211").mkdir()
                    (net / name / "phy80211/index").write_text(str(phy))
            real = ports.os.path.realpath
            with (patch.object(ports, "NET", net), patch.object(ports, "STORE", store), patch.object(ports.subprocess, "run") as run,
                  patch.object(ports.os.path, "realpath", lambda path: "/sys/devices/" + Path(path).parent.name.replace("extra", "wlan0")
                               if Path(path).name == "device" else real(path))):
                self.assertEqual(ports.radios(), [("wlan0#0", "wlan0"), ("wlan1#0", "wlan1")])
                self.assertEqual(ports.physical()[:3], ["eth0", "wlan0", "wlan1"])
                # A name of an interface that comes later is not free.
                Path(folder, "network.json").write_text('{"links": {"wifi2": {"kind": "bridge"}}}')
                ports.boot()
                self.assertEqual(json.loads(store.read_text())["ports"], {"eth0#0": "ether1", "wlan0#0": "wifi1", "wlan1#0": "wifi3"})
                self.assertEqual([call.args[0][4::2] for call in run.call_args_list], [["eth0", "ether1"], ["wlan0", "wifi1"], ["wlan1", "wifi3"]])
                # Radios stay as they are for a configuration that nothing brought in step.
                store.write_text('{"style": "ether", "ports": {}}')
                run.reset_mock()
                ports.boot()
                self.assertEqual([call.args[0][4] for call in run.call_args_list], ["eth0"])


class Migration(unittest.TestCase):
    def test_radios_follow_also_in_a_configuration_with_named_ports(self):
        wifi = {"interfaces": [{"name": "wlan0", "bridge": "eth0"}], "ssid": "wlan0",
                "configuration": [{"name": "wifi1", "ssid": "wlan1"}], "access-list": [{"interface": "wlan1"}]}
        files = {ports.SAVED: b'{"ports": {"a": "ether1"}, "style": "ether"}', "openros/wifi.json": json.dumps(wifi).encode(),
                 "openros/network.json": b'{"ports": {"wlan0": "bridge1", "wlan0.7": "bridge1"}}', "dnsmasq.d/dhcp-wlan0.conf": b"interface=wlan0\n"}
        result = ports.migrate(files)
        fresh = json.loads(result["openros/wifi.json"])
        self.assertEqual(fresh, {**wifi, "interfaces": [{"name": "wifi1", "bridge": "eth0"}], "access-list": [{"interface": "wifi2"}]})
        self.assertEqual(json.loads(result["openros/network.json"]), {"ports": {"wifi1": "bridge1", "wifi1.7": "bridge1"}})
        self.assertEqual(result["dnsmasq.d/dhcp-wifi1.conf"], b"interface=wifi1\n")
        self.assertEqual(json.loads(result[ports.SAVED]), {"ports": {"a": "ether1"}, "radios": "wifi", "style": "ether"})
        self.assertIs(ports.migrate(result), result)
        files["openros/network.json"] = b'{"links": {"wifi1": {}}, "ports": {"wlan0": "wifi1"}}'
        result = ports.migrate(files)
        self.assertEqual({name: raw for name, raw in result.items() if name != ports.SAVED},
                         {name: raw for name, raw in files.items() if name != ports.SAVED})
        self.assertEqual(json.loads(result[ports.SAVED])["radios"], "kernel")

    def test_every_reference_to_a_port_follows(self):
        files = {
            "openros/network.json": json.dumps({
                "dhcp": {"eth0": True}, "addresses": [["eth1", "192.0.2.1/24"]],
                "links": {"vlan10": {"parent": "eth0"}, "veth0": {"peer": "my-eth0"}}}).encode(),
            "openros/scripts.json": json.dumps({"scripts": [{
                "source": ":put x\neth0\n/ip address add address=10.0.0.1/24 interface=eth0\n/ping 10.0.0.2%eth1"}]}).encode(),
            "openros/wifi.json": json.dumps({"passphrase": "eth0", "secret-key": "eth0", "bridge": "eth10"}).encode(),
            "openros/note.txt": b"eth0 is the uplink", "auth.json": b'{"eth0": 1}',
            "frr/frr.conf": b"interface eth0\n ip ospf area 0\n!\ninterface eth0.100\n",
            "dnsmasq.d/dhcp-eth0.conf": b"interface=eth0\n", "openros/certs/web.key": b"eth0"}
        result = ports.migrate(files)
        network = json.loads(result["openros/network.json"])
        self.assertEqual((network["dhcp"], network["addresses"][0][0]), ({"ether1": True}, "ether2"))
        # The defaults of that time are written down, so the router resolves names and routes as it did.
        self.assertEqual(network["dhcp-clients"], {"ether1": {"use-peer-dns": False, "use-peer-ntp": False,
                                                              "default-route-distance": 100, "dhcp-options": ""}})
        self.assertEqual(network["dns"], {"servers": ["1.1.1.1", "9.9.9.9"]})
        self.assertEqual(network["links"], {"vlan10": {"parent": "ether1"}, "veth0": {"peer": "my-eth0"}})
        self.assertEqual(json.loads(result["openros/scripts.json"])["scripts"][0]["source"],
                         ":put x\nether1\n/ip address add address=10.0.0.1/24 interface=ether1\n/ping 10.0.0.2%ether2")
        self.assertEqual(json.loads(result["openros/wifi.json"]),
                         {"passphrase": "eth0", "secret-key": "eth0", "bridge": "ether11"})
        self.assertEqual(result["frr/frr.conf"], b"interface ether1\n ip ospf area 0\n!\ninterface ether1.100\n")
        self.assertEqual(result["dnsmasq.d/dhcp-ether1.conf"], b"interface=ether1\n")
        self.assertNotIn("dnsmasq.d/dhcp-eth0.conf", result)
        for name in ("openros/note.txt", "auth.json", "openros/certs/web.key"):
            self.assertEqual(result[name], files[name])
        # A power cut before the ports are named must not make the new names look like somebody else's.
        self.assertEqual(json.loads(result[ports.SAVED]), {"ports": {}, "radios": "wifi", "style": "ether"})
        self.assertIs(ports.migrate(result), result)

    def test_a_configuration_from_after_the_change_is_left_alone(self):
        files = {ports.SAVED: b'{"ports": {}, "radios": "wifi", "style": "ether"}', "openros/network.json": b'{"links": {"eth0": {}}}'}
        self.assertIs(ports.migrate(files), files)

    def test_names_stay_when_one_is_taken(self):
        for data in ({"links": {"ether1": {"kind": "bridge"}}}, {"rows": [{"name": "ether2"}]}):
            files = {"openros/network.json": json.dumps({**data, "dhcp": {"eth0": True}}).encode()}
            result = ports.migrate(files)
            self.assertEqual(json.loads(result.pop(ports.SAVED))["style"], "kernel")
            network = json.loads(result["openros/network.json"])
            self.assertEqual((network["dhcp"], list(network["dhcp-clients"])), ({"eth0": True}, ["eth0"]))
            self.assertEqual({key: network[key] for key in data}, data)

    def test_settings_the_owner_chose_are_kept(self):
        network = {"dhcp": {"eth0": True, "eth1": False}, "dns": {"servers": []},
                   "dhcp-clients": {"eth0": {"default-route-distance": 7}}}
        ports.settle(network)
        self.assertEqual(network["dns"], {"servers": []})
        self.assertEqual([network["dhcp-clients"][port]["default-route-distance"] for port in ("eth0", "eth1")], [7, 100])
        for network, clients in (({}, ["eth0"]), ({"addresses": [["eth0", "2001:db8::1/64"]]}, ["eth0"]),
                                 ({"addresses": [["eth0", "192.0.2.1/24"]]}, []), ({"servers": {"eth0": {}}}, []),
                                 ({"ports": {"eth0": "br"}}, []), ({"dhcp-client-removed": ["eth0"]}, [])):
            # The first port had a client of its own unless something else used it.
            ports.settle(network)
            self.assertEqual((list(network["dhcp-clients"]), network["dns"]), (clients, {"servers": ["1.1.1.1", "9.9.9.9"]}))
        network = {"dhcp": {"eth0": True}, "dhcp-clients": {"eth0": {"use-peer-dns": True}}}
        ports.settle(network)
        self.assertEqual(network["dns"], {})
        # Rules that were made for bridged frames go on seeing them.
        self.assertEqual(network["options"], {"bridge/firewall": {"use-ip-firewall": "true"}})
        network = {"options": {"bridge/firewall": {"use-ip-firewall": "false"}}}
        ports.settle(network)
        self.assertEqual(network["options"]["bridge/firewall"], {"use-ip-firewall": "false"})


if __name__ == "__main__":
    unittest.main()
