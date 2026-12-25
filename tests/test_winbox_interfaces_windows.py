# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The logic behind the Interfaces, Bridge, WireGuard and Mesh windows."""
import sys
import unittest
from contextlib import nullcontext
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))

import openros_bridge_rules as frames
import openros_interfaces as links
import openros_interfaces_qr as qr
import openros_winbox_interfaces_windows as windows

# Rules as OpenROS 0.4 saved them, and the text it made of them.
SAVED = {
    frames.FILTER: [
        {".id": "*1", "chain": "forward", "action": "drop", "in-interface": "ether2", "out-interface": "ether3",
         "src-mac-address": "02:AA:00:00:00:01", "dst-mac-address": "02:00:00:00:00:02", "mac-protocol": "ip",
         "disabled": False, "comment": "x"},
        {".id": "*2", "chain": "input", "action": "accept", "mac-protocol": "vlan", "vlan-id": 20, "disabled": False},
        {".id": "*3", "chain": "output", "action": "passthrough", "mac-protocol": "pppoe-discovery", "disabled": False},
        {".id": "*4", "chain": "forward", "action": "accept", "vlan-id": 7, "disabled": True},
        {".id": "*A", "chain": "forward", "action": "accept", "mac-protocol": "mpls-unicast", "disabled": False}],
    frames.NAT: [
        {".id": "*B", "chain": "srcnat", "action": "src-nat", "out-interface": "ether3",
         "to-src-mac-address": "02:00:00:00:00:0A", "disabled": False},
        {".id": "*C", "chain": "dstnat", "action": "dst-nat", "in-interface": "ether2",
         "to-dst-mac-address": "02:00:00:00:00:0B", "disabled": False}]}
WRITTEN = """delete table bridge handle 17
create table bridge openros_bridge
add chain bridge openros_bridge openros_bridge_owner_v1
add chain bridge openros_bridge filter_forward { type filter hook forward priority -200; policy accept; }
add chain bridge openros_bridge filter_input { type filter hook input priority -200; policy accept; }
add chain bridge openros_bridge filter_output { type filter hook output priority -200; policy accept; }
add chain bridge openros_bridge nat_dstnat { type filter hook prerouting priority -300; policy accept; }
add chain bridge openros_bridge nat_srcnat { type filter hook postrouting priority 300; policy accept; }
add rule bridge openros_bridge filter_forward iifname "ether2" oifname "ether3" ether saddr 02:aa:00:00:00:01 ether daddr \
02:00:00:00:00:02 ether type 0x0800 counter packets 5 bytes 300 drop comment "openros-l2-1"
add rule bridge openros_bridge filter_input ether type 0x8100 vlan id 20 counter packets 0 bytes 0 accept comment "openros-l2-2"
add rule bridge openros_bridge filter_output ether type 0x8863 counter packets 0 bytes 0 comment "openros-l2-3"
add rule bridge openros_bridge filter_forward ether type 0x8847 counter packets 0 bytes 0 accept comment "openros-l2-A"
add rule bridge openros_bridge nat_srcnat oifname "ether3" counter packets 0 bytes 0 ether saddr set 02:00:00:00:00:0a accept \
comment "openros-l2-B"
add rule bridge openros_bridge nat_dstnat iifname "ether2" counter packets 0 bytes 0 ether daddr set 02:00:00:00:00:0b accept \
comment "openros-l2-C"
"""


def text(path=frames.FILTER, **row):
    row = {".id": "*1", "chain": "forward", "action": "accept", **{key.replace("_", "-"): value for key, value in row.items()}}
    return frames.rule(path, frames.clean(path, row))


class BridgeRules(unittest.TestCase):
    def test_saved_rules_of_older_versions_stay_the_same(self):
        tables = {path: [frames.clean(path, row) for row in rows] for path, rows in SAVED.items()}
        self.assertEqual(frames.script(tables, 17, {"*1": (5, 300)}), WRITTEN)

    def test_saved_rules_pass_the_store(self):
        import openros_ipv6 as store
        tables = store.validate_settings({"next_id": 13, "tables": SAVED})["tables"]
        self.assertEqual(frames.script(tables, 17, {"*1": (5, 300)}), WRITTEN)

    def test_a_rule_never_loses_a_matcher(self):
        self.assertIn("ether saddr != 02:00:00:00:00:01 ", text(src_mac_address="!02:00:00:00:00:01"))
        self.assertIn("ether daddr & ff:ff:00:00:00:00 != 02:01:00:00:00:00 ", text(dst_mac_address="!02:01:03:00:00:00/FF:FF:00:00:00:00"))
        for wrong in ({"ip_protocol": "tcp"}, {"dst_port": "80", "mac_protocol": "ip"}, {"src_address": "10.0.0.1", "mac_protocol": "arp"},
                      {"src_mac_address": "02:00"}, {"time": "1h-2h"}, {"chain": "input", "out_interface": "ether1"},
                      {"chain": "a b"}):
            with self.subTest(wrong), self.assertRaises(ValueError):
                text(**wrong)

    def test_a_value_the_action_does_not_take_is_kept_out_of_sight(self):
        import openros_ipv6 as store
        row = frames.clean(frames.FILTER, {".id": "*1", "chain": "forward", "action": "accept", "jump-target": "mine", "disabled": True})
        self.assertEqual(row["idle"], {"jump-target": "mine"})
        self.assertNotIn("mine", frames.rule(frames.FILTER, {**row, "disabled": False}))
        self.assertNotIn("mine", frames.script({frames.FILTER: [{**row, "disabled": False}]}))
        with patch.object(store, "_lock", nullcontext), patch.object(store, "_load", lambda: {"tables": {frames.FILTER: [dict(row)]}}):
            shown = store.read(frames.FILTER)[0]
        self.assertFalse({"idle", "jump-target"} & shown.keys())

    def test_jump_makes_the_chain(self):
        rows = [frames.clean(frames.FILTER, {".id": "*1", "chain": "forward", "action": "jump", "jump-target": "mine"})]
        written = frames.script({frames.FILTER: rows})
        self.assertIn("add chain bridge openros_bridge filter_mine\n", written)
        self.assertIn(" jump filter_mine ", written)
        self.assertEqual(frames.chains(frames.FILTER, rows), ["input", "forward", "output", "mine"])

    def test_the_old_target_comes_back_with_its_action(self):
        row = {"action": "drop", "jump-target": "mine", "chain": "forward"}
        frames.settle(row, {"action": "drop"})
        self.assertEqual(row, {"action": "drop", "chain": "forward", "idle": {"jump-target": "mine"}})
        row["action"] = "jump"
        frames.settle(row, {"action": "jump"})
        self.assertEqual(row, {"action": "jump", "chain": "forward", "jump-target": "mine"})
        row.update({"action": "mark-packet", "new-packet-mark": "a", "jump-target": "other"})
        frames.settle(row, {"action": "mark-packet", "new-packet-mark": "a", "jump-target": "other"})
        self.assertEqual(row["idle"], {"jump-target": "other"})


class RuleForm(unittest.TestCase):
    """A box of the form sends its flag and its fields apart."""

    def test_a_box_that_is_off_makes_no_matcher(self):
        # The flag of a box that is off does not reach a new rule, but the defaults of its fields do.
        attrs = {"chain": "input", "mac-protocol/value": "ip", "limit/rate": "1/sec", "limit/burst": "5"}
        self.assertEqual(windows.gathered(attrs, None), {"chain": "input"})
        self.assertEqual(windows.gathered({"limit": "", "limit/burst": "5"}, {"limit": "1/1s,5"}), {"limit": ""})

    def test_a_change_keeps_the_other_fields(self):
        row = {"limit": "5/1m,3", "src-mac-address": "!02:00:00:00:00:00/FF:FF:FF:00:00:00"}
        self.assertEqual(windows.gathered({"limit/burst": "9"}, row), {"limit": "5/60s,9"})
        self.assertEqual(windows.gathered({"src-mac-address/value": "02:00:00:00:00:01"}, row),
                         {"src-mac-address": "02:00:00:00:00:01/FF:FF:FF:00:00:00"})
        self.assertEqual(windows.gathered({"src-mac-address/mask": "FF:FF:FF:FF:FF:FF"}, row), {"src-mac-address": "!02:00:00:00:00:00"})


class Interfaces(unittest.TestCase):
    def test_every_kind_shows_its_comment_in_the_common_window(self):
        rows = [{"name": "ether1", "kind": "ethernet", "comment": "uplink"}, {"name": "br0", "kind": "bridge"}, {"name": "v5", "kind": "vlan"},
                {"name": "eo1", "kind": "eoip"}, {"name": "macsec-ether2", "kind": "macsec"}, {"name": "dsl", "kind": "ppp"}, {"name": "lo", "kind": "loopback"}]
        menus = {"interface/bridge": [{"name": "br0", "comment": "office"}], "interface/vlan": [{"name": "v5", "comment": "guests"}],
                 "interface/macsec": [{"interface": "ether2", "comment": "ring", "disabled": False}]}

        def menu(path):
            return menus[path]
        with patch.object(windows, "everything", lambda: rows), patch.object(windows, "menu", menu), \
                patch.object(windows.links, "view", lambda: ([], {})), patch("openros_winbox_vpn_data.remarks", lambda: {"dsl": "provider", "lo": ""}):
            # The menu of the EoIP tunnel fails here, and the others are still listed.
            shown = {row["name"]: row.get("comment", "") for row in windows.overview()}
            # A comment that is taken away is gone at once.
            menus["interface/bridge"][0]["comment"] = ""
            self.assertEqual(next(row for row in windows.overview() if row["name"] == "br0").get("comment", ""), "")
        self.assertEqual(shown, {"ether1": "uplink", "br0": "office", "v5": "guests", "eo1": "", "macsec-ether2": "ring", "dsl": "provider", "lo": ""})
        self.assertNotIn("comment", rows[1])

    def test_settings_are_kept_only_for_lasting_devices(self):
        # A saved setting of a device that is missing at the next start would stop the network replay.
        config = {"links": {"vlan1": {}}}
        self.assertTrue(links.lasting(config, "vlan1"))
        self.assertTrue(links.lasting(config, "lo"))
        self.assertFalse(links.lasting(config, "no-such-device"))

    def test_a_pseudowire_is_one_interface_of_its_own_kind(self):
        config = {"links": {}, "ports": {}, "settings": {}, "dhcp": {}, "addresses": []}

        def link(name, alias=None):
            return {"ifname": name, "linkinfo": {"info_kind": "veth"}, **({"ifalias": alias} if alias else {})}
        self.assertEqual(links.kind(link("wire", "OpenROS-pw-A835C0FA"), config), "vpls")
        self.assertFalse(links.unused(link("wire", "OpenROS-pw-A835C0FA"), config, set()))
        for name in ("orvda835c0fa", "orpwa835c0fa", "orbpa835c0fa"):
            self.assertTrue(links.unused(link(name, "OpenROS-pw-A835C0FA"), config, set()))
        for name, alias in (("orpw1", None), ("orpwire", None), ("orpw1", "uplink")):
            self.assertEqual(links.kind(link(name, alias), config), "veth")
            self.assertFalse(links.unused(link(name, alias), config, set()))

    def test_a_tunnel_has_the_addresses_of_its_kind(self):
        self.assertEqual(links.ends("sit", {"local": "192.0.2.1", "remote": ""}), {"local": "192.0.2.1"})
        self.assertEqual(links.ends("ip6gre", {"remote": "2001:DB8::2", "local": "::"}), {"remote": "2001:db8::2"})
        for kind, link in (("sit", {}), ("gre", {"local": "192.0.2.1"}), ("ip6tnl", {"remote": "192.0.2.2"}), ("ipip", {"remote": "2001:db8::2"}),
                           ("ip6gre", {"remote": "fe80::1"}), ("sit", {"remote": "224.0.0.1"})):
            with self.subTest(kind=kind, link=link), self.assertRaises(ValueError):
                links.ends(kind, link)

    def test_the_class_of_a_tunnel_is_what_the_kernel_says(self):
        for info, dscp in (({}, "0"), ({"tos": "0x1"}, "inherit"), ({"tos": "0x28"}, "10"), ({"tclass": "0x28"}, "10"),
                           ({"ip6_tnl_f_use_orig_tclass": True}, "inherit")):
            row = {"name": "t", "kind": "ip6gre"}
            links._tunnel_row(row, {}, info, {"settings": {}, "links": {}})
            self.assertEqual(row["dscp"], dscp)

    def test_every_tunnel_has_its_options_and_its_window(self):
        tabs = {tab["typevalue"]: tab for window in windows.WINDOWS for tab in window["c"] if "typevalue" in tab}
        for kind, number in (("ipip", 21), ("gre", 55), ("sit", 43), ("ip6tnl", 56), ("ip6gre", 59)):
            self.assertIn(kind, links.TUNNELS)
            self.assertIs(links.APPLY[kind], links._tunnel)
            with patch.object(links, "view", return_value=([{"name": "a", "kind": kind}, {"name": "b", "kind": "vlan"}], {})):
                self.assertEqual(tabs[number]["_rows"](), [{"name": "a", "kind": kind}])

    def test_the_peer_file_holds_what_the_client_needs(self):
        config = {"links": {"wg1": {"listen-port": 13231}}}
        row = {"interface": "wg1", "private-key": "SECRET", "client-address": "10.9.0.2/24", "client-endpoint": "2001:db8::1", "client-keepalive": "25s"}
        with patch.object(links, "_public", return_value="PUBLIC"):
            text = links.client_config(config, row)
            self.assertEqual("", links.client_config(config, {**row, "private-key": ""}))
        self.assertEqual(text.splitlines(), ["[Interface]", "ListenPort = 51820", "PrivateKey = SECRET", "Address = 10.9.0.2/24", "", "[Peer]",
                                             "PublicKey = PUBLIC", "AllowedIPs = 0.0.0.0/0, ::/0", "Endpoint = [2001:db8::1]:13231",
                                             "PersistentKeepalive = 25"])

    def test_private_keys_need_the_policy(self):
        peer = {"interface": "wg1", "private-key": "A", "preshared-key": "B", "client-address": "10.0.0.2/32"}
        with patch.object(links, "peers", side_effect=lambda config: [dict(peer)]), patch.object(links.net, "load", return_value={"links": {}}), \
                patch.object(links, "client_config", return_value="A"):
            with patch.object(windows, "trusted", return_value=False):
                self.assertEqual(windows.wireguard_peers(), [{"interface": "wg1", "client-address": "10.0.0.2/32"}])
            with patch.object(windows, "trusted", return_value=True):
                self.assertEqual({"private-key", "preshared-key", "client-config", "client-qr"} - windows.wireguard_peers()[0].keys(), set())


class Codes(unittest.TestCase):
    def test_the_drawing_reads_back(self):
        # Undo the drawing: mask off, bytes in order. Version 1 has one block, so the data comes first.
        text = "OpenROS"
        for mask in range(8):
            rows = qr.draw(text, mask)
            size, fixed = qr._frame(1)
            qr._format(fixed, size, mask)
            self.assertEqual({place: rows[place[1]][place[0]] == "1" for place in fixed}, fixed)
            bits = ""
            for right in (20, 18, 16, 14, 12, 10, 8, 5, 3, 1):
                upward = right in (20, 16, 12, 8, 3)
                for step in range(size):
                    y = size - 1 - step if upward else step
                    for x in (right, right - 1):
                        if (x, y) not in fixed:
                            bits += str(int((rows[y][x] == "1") != (qr.MASKS[mask](x, y) == 0)))
            self.assertEqual(bits[:12], f"{4:04b}{len(text):08b}")
            self.assertEqual(bytes(int(bits[i:i + 8], 2) for i in range(12, 12 + 8 * len(text), 8)).decode(), text)

    def test_the_size_grows_with_the_text(self):
        self.assertEqual([len(qr.draw("x" * length)) for length in (17, 18, 330, 2953)], [21, 25, 65, 177])
        with self.assertRaises(ValueError):
            qr.draw("x" * 2954)


if __name__ == "__main__":
    unittest.main()
