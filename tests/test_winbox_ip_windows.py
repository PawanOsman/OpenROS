# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The IP menu's WinBox windows: what they do between the client's fields and the menus."""
import sys
import tempfile
import time
import unittest
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

BIN = Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"
sys.path.insert(0, str(BIN))
import openros_engine_menus as menus  # noqa: E402
import openros_flow as flow  # noqa: E402
import openros_ip_hostkey as hostkey  # noqa: E402
import openros_listeners as listeners  # noqa: E402
import openros_network as network  # noqa: E402
import openros_resolver as resolver  # noqa: E402
import openros_shares as shares  # noqa: E402
import openros_socks as socks  # noqa: E402
import openros_winbox_forms as forms  # noqa: E402
import openros_winbox_ip_windows as windows  # noqa: E402


class Menus:
    """Records what a window asks of the menus. refuse names the calls that fail."""

    def __init__(self, tables, refuse=()):
        self.tables, self.refuse, self.calls = tables, refuse, []

    def listed(self, menu):
        return [dict(row) for row in self.tables.get(menu, [])]

    def edited(self, menu, verb, attrs, row=None):
        self.calls.append((menu, verb, dict(attrs)))
        if (menu, verb) in self.refuse:
            raise ValueError("refused")
        return {".id": "*9", **attrs}


class Changes(unittest.TestCase):
    def menus(self, tables, refuse=()):
        menus = Menus(tables, refuse)
        self.enterContext(patch.object(windows, "listed", menus.listed))
        self.enterContext(patch.object(windows, "edited", menus.edited))
        return menus

    def test_a_settings_dialog_changes_only_what_differs_and_passes_commands_on(self):
        menus = self.menus({"ip/x": [{"port": 80, "enabled": False}]})
        change = windows.settled("ip/x")
        change("set", {"port": "80", "enabled": "false"}, None)
        self.assertEqual(menus.calls, [])
        change("set", {"port": "81", "enabled": "false"}, None)
        change("force-update", {}, None)
        self.assertEqual(menus.calls, [("ip/x", "set", {"port": "81"}), ("ip/x", "force-update", {})])

    def test_only_private_enabled_addresses_count_as_local_networks(self):
        self.menus({"ip/address": [
            {"address": "192.168.1.1/24", "interface": "lan"}, {"address": "10.9.0.1/24", "interface": "lan"},
            {"address": "8.8.8.8/24", "interface": "wan"}, {"address": "127.0.0.1/8", "interface": "lo"},
            {"address": "169.254.1.1/16", "interface": "auto"}, {"address": "10.0.0.1/24", "interface": "off", "disabled": True}]})
        self.assertEqual({name: str(address) for name, address in windows.lans().items()}, {"lan": "192.168.1.1/24"})

    def test_file_sharing_serves_the_network_of_the_chosen_interface(self):
        address = {"address": "192.168.1.1/24", "interface": "lan"}
        menus = self.menus({"ip/smb": [{"enable": False, "interfaces": "", "allowed-address": ""}], "ip/address": [address]})
        windows.smb_change("set", {"enable": "true", "interfaces": "lan"}, None)
        self.assertEqual(menus.calls[0][2], {"enable": "true", "interfaces": "lan", "allowed-address": "192.168.1.0/24"})
        with self.assertRaisesRegex(ValueError, "wan has no private"):
            windows.smb_change("set", {"interfaces": "wan"}, None)

    def test_a_narrower_network_set_in_the_terminal_stays(self):
        menus = self.menus({"ip/smb": [{"enable": False, "interfaces": "lan", "allowed-address": "192.168.1.0/28"}]})
        windows.smb_change("set", {"enable": "true", "interfaces": "lan"}, None)
        self.assertEqual(menus.calls, [("ip/smb", "set", {"enable": "true"})])

    def test_a_new_item_starts_unless_it_is_disabled(self):
        new = {"interface": "lan", "path": "music", "allowed-ip": "192.168.1.9"}
        menus = self.menus({})
        windows.media_change("add", dict(new), None)
        windows.media_change("add", {**new, "disabled": "true"}, None)
        windows.socksify_change("add", {"name": "a"}, None)
        self.assertEqual([(call[1], call[2]["disabled"]) for call in menus.calls],
                         [("add", "false"), ("add", "true"), ("add", "false")])

    def test_a_reverse_proxy_rule_needs_one_clear_local_network(self):
        rule = {"sni": "a.example.org", "ip-address": "192.168.1.5", "certificate": "web"}
        menus = self.menus({"ip/address": [{"address": "192.168.1.1/24", "interface": "lan"}]})
        windows.reverse_change("add", dict(rule), None)
        self.assertEqual(menus.calls[0][2], {**rule, "interface": "lan", "listen-address": "192.168.1.1", "disabled": "false",
                                             "allowed-address": "192.168.1.0/24", "upstream-name": "a.example.org"})
        menus.tables["ip/address"].append({"address": "10.0.0.1/24", "interface": "lan2"})
        with self.assertRaisesRegex(ValueError, "which local network"):
            windows.reverse_change("add", dict(rule), None)

    def test_the_tftp_server_follows_its_rules(self):
        rule = {"ip-addresses": "192.168.1.0/24", "req-filename": "boot.bin", "allow": "true"}
        off = {"enabled": False, "interface": "", "listen-address": ""}
        tables = {"ip/tftp": [], "ip/tftp/settings": [off], "ip/address": [{"address": "192.168.1.1/24", "interface": "lan"}]}
        menus = self.menus(tables)
        windows.tftp_change("add", dict(rule), None)
        self.assertEqual(menus.calls[1], ("ip/tftp/settings", "set", {
            "enabled": "true", "interface": "lan", "listen-address": "192.168.1.1/24"}))
        menus.calls.clear()
        with self.assertRaisesRegex(ValueError, "None of the router's"):
            windows.tftp_change("add", {**rule, "ip-addresses": "10.0.0.5"}, None)
        self.assertEqual([call[:2] for call in menus.calls], [("ip/tftp", "add"), ("ip/tftp", "remove")])
        # A wide source is served on the network of the router that it covers.
        for wide in ("192.168.0.0/16", "192.168.0.250-192.168.3.9", "192.168.1.7,192.168.0.0/16"):
            menus.calls.clear()
            windows.tftp_change("add", {**rule, "ip-addresses": wide}, None)
            self.assertEqual(menus.calls[1][2].get("listen-address"), "192.168.1.1/24", wide)
        menus.calls.clear()
        windows.tftp_change("add", {**rule, "allow": "false"}, None)
        self.assertEqual([call[:2] for call in menus.calls], [("ip/tftp", "add")])
        saved = {".id": "*1", **rule, "allow": True, "disabled": False}
        tables.update({"ip/tftp": [saved], "ip/tftp/settings": [{**off, "enabled": True, "interface": "lan"}]})
        menus.calls.clear()
        windows.tftp_change("disable", {}, saved)
        self.assertEqual([call[:2] for call in menus.calls], [("ip/tftp/settings", "set"), ("ip/tftp", "disable")])

    def test_tftp_sources_are_private_networks(self):
        import ipaddress
        import openros_exchange as exchange
        lan = ipaddress.IPv4Interface("10.1.2.1/24")
        for value, found in (("10.0.0.0/8", ["10.0.0.0/8"]), ("10.1.2.0-10.1.3.255", ["10.1.2.0/23"]), ("10.1.2.7, 10.1.0.0/16", ["10.1.2.7/32", "10.1.0.0/16"])):
            self.assertEqual(exchange._sources({"ip-addresses": value}, lan), found)
        for value, why in (("0.0.0.0/0", "private"), ("172.0.0.0/8", "private"), ("8.8.8.0/24", "private"), ("10.2.0.0/16", "selected LAN"),
                           ("10.1.2.9-10.1.2.1", "lower"), ("10.1.2.1", "client address")):
            with self.subTest(value), self.assertRaisesRegex(ValueError, why):
                exchange._sources({"ip-addresses": value}, lan)

    def test_a_block_list_that_cannot_be_read_says_why(self):
        row = {".id": "*1", "url": "https://lists.example.test/a", "disabled": False, "match-count": 0, "name-count": 0}
        self.menus({"ip/dns/adlist": [{**row, "problem": "The server does not answer"}, {**row, "problem": ""}]})
        page = next(page for page in next(w for w in windows.WINDOWS if w["title"] == "DNS")["c"] if page["title"] == "Adlist")
        notes = [forms.fill(page, item, forms.M2(), forms.Names()).get(forms.NOTES) for item in windows.adlists()]
        self.assertEqual(notes, [["The server does not answer"], None])

    def test_a_vrf_gives_its_ports_back_when_the_change_fails(self):
        self.menus({})
        done = []

        def port(verb, name, master):
            if name == "bad":
                raise ValueError("refused")
            done.append((verb, name))
        with patch.object(windows, "_port", port), self.assertRaises(ValueError):
            windows._members("guest", ["ether1"], ["bad"])
        self.assertEqual(done, [("remove", "ether1"), ("add", "ether1")])

    def test_ipv6_routes_go_to_their_own_menu(self):
        menus = self.menus({})
        windows.route_change("add", {"dst-address": "2001:db8::/32", "gateway": "fe80::1%ether1", "distance": "5"}, None)
        self.assertEqual(menus.calls, [("ipv6/route", "add", {"dst-address": "2001:db8::/32", "gateway": "fe80::1",
                                                              "interface": "ether1", "distance": "5"})])
        with self.assertRaisesRegex(ValueError, "VRF Interface"):
            windows.route_change("add", {"dst-address": "::/0", "gateway": "fe80::1", "vrf-interface": "red"}, None)


class Vrf(unittest.TestCase):
    """The console command. Interfaces named with it are in the VRF afterwards, or nothing has changed."""

    def setUp(self):
        self.state = {"links": {}, "ports": {}, "settings": {}}
        self.commands, self.refuse = [], set()

        def command(*args, stdin=None):
            if args[4:5] and args[4] in self.refuse:
                raise ValueError("refused")
            self.commands.append(args)
            return ""
        self.enterContext(patch.object(network, "command", command))
        self.enterContext(patch.object(network, "_free_table", lambda c: "1001"))
        self.enterContext(patch("openros_pppoe.guard_interface"))
        self.enterContext(patch("openros_switching.check_detach"))
        self.enterContext(patch("openros_ppp_tunnels.check_detach"))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("lan1", "lan2", "lan3"):
            (root / name).mkdir()
        self.enterContext(patch.object(network, "Path", lambda *parts: root if parts == ("/sys/class/net",) else Path(*parts)))

    def vrf(self, *words, **fields):
        return network.edit(self.state, ["ip", "vrf", *words], fields)

    def test_interfaces_join_and_leave(self):
        self.vrf("add", "red", interfaces="lan1,lan2")
        self.assertEqual((self.state["links"]["red"]["table"], self.state["ports"]), ("1001", {"lan1": "red", "lan2": "red"}))
        self.assertIn(("ip", "link", "set", "dev", "lan2", "master", "red"), self.commands)
        self.assertEqual(self.vrf("set", "red", interfaces="lan2,lan3"), {"name": "red", "interfaces": "lan2,lan3"})
        self.assertEqual(self.state["ports"], {"lan2": "red", "lan3": "red"})
        self.vrf("set", "red", interfaces="")
        self.assertEqual(self.state["ports"], {})

    def test_a_new_vrf_is_the_first_and_a_move_leaves_the_other_links(self):
        self.state["links"].update({name: {"kind": "bond" if name == "bond1" else "vrf", "table": table}
                                    for name, table in (("red", "1001"), ("bond1", ""), ("green", "1002"))})
        self.enterContext(patch.object(network, "_free_table", return_value="1003"))
        self.vrf("add", "blue")
        self.assertEqual(network.vrf_names(self.state), ["blue", "green", "red"])
        for name, before, order in (("red", "blue", ["red", "blue", "green"]), ("red", "", ["blue", "green", "red"]),
                                    ("green", "blue", ["green", "blue", "red"]), ("green", "green", ["green", "blue", "red"])):
            with self.subTest(name=name, before=before):
                self.vrf("move", name, before=before)
                self.assertEqual((network.vrf_names(self.state), list(self.state["links"]).index("bond1")), (order, 1))
        for fields in ({"before": "bond1"}, {}, {"before": "red", "interfaces": "lan1"}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.vrf("move", "blue", **fields)

    def test_what_cannot_be_done_is_refused_and_leaves_nothing(self):
        self.state["ports"]["lan3"] = "bridge1"
        for fields, reason in (({"interfaces": "lan3"}, "belongs to bridge1"), ({"interfaces": "nolist"}, "no interface nolist"),
                               ({"interfaces": "lan1,lan1"}, "once"), ({"comment": "x\ny"}, "one line"), ({"mtu": "9"}, "takes name")):
            with self.subTest(fields), self.assertRaisesRegex(ValueError, reason):
                self.vrf("add", "red", **fields)
        self.assertEqual((self.commands, self.state["links"]), ([], {}))
        self.refuse.add("lan2")
        with self.assertRaisesRegex(ValueError, "refused"):
            self.vrf("add", "red", interfaces="lan1,lan2")
        self.assertEqual((self.state["links"], self.state["ports"]), ({}, {"lan3": "bridge1"}))
        self.assertEqual(self.commands[-2:], [("ip", "link", "set", "dev", "lan1", "nomaster"), ("ip", "link", "del", "dev", "red")])
        with self.assertRaisesRegex(ValueError, "no VRF blue"):
            self.vrf("set", "blue", interfaces="lan1")


class Values(unittest.TestCase):
    def sent(self, title, tab, row):
        """What a settings tab sends for a row of its menu, by label."""
        page = next(page for window in windows.WINDOWS if window["title"] == title for page in window["c"] if page["title"] == tab)
        message = forms.fill(page, row, forms.M2(), forms.Names())
        return {node.get("name"): message.get(forms.wire(node)[1]) for node in forms.bindings(page)
                if forms.wire(node) and forms.holds(message, *forms.wire(node))}

    def test_what_the_router_does_not_do_is_shown_as_off(self):
        for vlan, sent in (("disabled", 0xFFFFFFFF), ("100", 100)):
            found = self.sent("Neighbors", "Discovery Settings", {"lldp-med": True, "lldp-med-net-policy-vlan": vlan})
            self.assertEqual((found["LLDP MED"], found["Dying Gasp"], found["LLDP MED Network Policy VLAN"]), (True, False, sent))
        self.enterContext(patch("openros_snmp._locked", nullcontext))
        found = self.sent("SNMP", "SNMP Settings", {"trap-target": "", "trap-generators": "", "trap-version": "1"})
        self.assertEqual((found.get("Trap Target"), found.get("Trap Generators"), found["Trap Version"]), (None, None, 0))
        found = self.sent("SNMP", "SNMP Settings", {"trap-target": "10.0.0.1,10.0.0.2", "trap-generators": "start-trap", "trap-version": "2"})
        self.assertEqual((len(found["Trap Target"]), found["Trap Generators"], found["Trap Version"]), (2, [1], 1))
        self.assertFalse(self.sent("Settings", "IP Settings", {})["Allow Fast Path"])

    def test_a_service_that_is_off_has_no_port_and_no_status(self):
        row = {"back-to-home-vpn": False, "vpn-port": 51821, "vpn-status": "disabled"}
        found = self.sent("Cloud", "Cloud", row)
        self.assertEqual((found["VPN Port"], found["VPN Status"]), (0, ""))
        found = self.sent("Cloud", "Cloud", {**row, "back-to-home-vpn": True, "vpn-status": "running"})
        self.assertEqual((found["VPN Port"], found["VPN Status"]), (51821, "running"))

    def test_sampling_is_checked_when_it_is_used(self):
        tables = {path: [dict(row)] for path, row in flow.DEFAULTS.items() if path == flow.BASE} | {flow.TARGET: []}
        flow._validate(tables)
        tables[flow.BASE][0]["packet-sampling"] = True
        with self.assertRaisesRegex(ValueError, "interval of 1"):
            flow._validate(tables)
        tables[flow.BASE][0].update({"packet-sampling-interval": 1, "packet-sampling-space": 9})
        flow._validate(tables)

    def test_saved_file_sharing_settings_keep_their_values(self):
        saved = {".id": "*1", "enable": False, "domain": "WORKGROUP", "interfaces": "", "allowed-address": ""}
        shares.validate_settings({"schema": 1, "tables": {shares.SERVER: [saved], shares.SHARE: [], shares.USER: []}})
        fresh = shares.DB.empty()
        shares.validate_settings(fresh)
        self.assertEqual((fresh["tables"][shares.SERVER][0]["domain"], fresh["tables"][shares.SERVER][0]["comment"]), ("MSHOME", "OpenROS"))

    def test_times_of_a_day(self):
        node, attrs = windows.hours("Mon", "Uc", "mon"), {}
        node["_write"]("28800-43200,46800-86400", attrs)
        self.assertEqual(attrs, {"mon": "08:00-12:00,13:00-24:00"})
        node["_write"]("", attrs)
        self.assertEqual(attrs, {"mon": "none"})

    def test_a_mapping_without_destination_keeps_the_redirected_one(self):
        class Sock:
            def getsockopt(self, level, name, size):
                return bytes.fromhex("0002" "01bb" "0a000005") + bytes(8)

            def getsockname(self):
                return own
        own = ("127.0.0.1", 1090)
        self.assertEqual(socks._target({}, Sock()), ("10.0.0.5", 443))
        self.assertEqual(socks._target({"dst-address": "10.0.0.9", "dst-port": 8443}, Sock()), ("10.0.0.9", 8443))
        own = ("10.0.0.5", 443)
        with self.assertRaisesRegex(ValueError, "No redirect rule"):
            socks._target({}, Sock())

    def test_socks_idle_timeout(self):
        for value, expected in (("2m", 120), ("90", 90), ("1m30s", 90), ("1h", 3600)):
            self.assertEqual(socks._timeout({"connection-idle-timeout": value}), expected)
        for value in ("", "2x", "1h1s", "4s"):
            with self.assertRaises(ValueError):
                socks._timeout({"connection-idle-timeout": value})


class Lists(unittest.TestCase):
    def test_a_pause_ends_at_its_time_and_an_open_one_does_not(self):
        rows = [{".id": "*0000000A", "file": "a", "_names": ["a.example"], "disabled": False},
                {".id": "*0000000B", "file": "b", "_names": ["b.example"], "disabled": False}]
        config = {resolver.KEY: {resolver.AD: rows, resolver.FWD: []}}
        with patch.object(resolver.net, "load", lambda: config), patch.object(resolver, "_commit") as commit, \
                patch.object(resolver.provider, "locked"), patch.object(resolver, "_marker"):
            resolver.change(resolver.AD, "pause", {".id": "*0000000A", "pause-duration": 60})
            resolver.change(resolver.AD, "pause", {".id": "*0000000B"})
            commit.reset_mock()
            resolver._resume()
            self.assertEqual([row["disabled"] for row in rows], [True, True])
            commit.assert_not_called()
            with patch.object(resolver.time, "time", return_value=time.time() + 61):
                resolver._resume()
            self.assertEqual([row["disabled"] for row in rows], [False, True])
            commit.assert_called_once()


class HostKey(unittest.TestCase):
    def test_an_exported_key_comes_back_only_with_its_passphrase(self):
        from cryptography.hazmat.primitives.asymmetric import ed25519
        with tempfile.TemporaryDirectory() as folder, patch.object(hostkey, "DIRECTORY", Path(folder)), \
                patch.object(listeners, "PATH", Path(folder, "listeners.json")), patch.object(hostkey.provider, "locked"), \
                patch.object(hostkey, "_reload"):
            hostkey._install(ed25519.Ed25519PrivateKey.generate())
            public, saved = Path(folder, "ssh_host_ed25519_key.pub"), {}
            first = public.read_text()
            hostkey.export("spare", "correct horse", lambda name, data: saved.__setitem__(name, data))
            self.assertIn("spare_ed25519.pem", saved)
            private = saved["spare_ed25519.pem"]
            self.assertIn("ENCRYPTED", private)
            hostkey.regenerate()
            self.assertNotEqual(public.read_text(), first)
            with self.assertRaises(ValueError):
                hostkey.replace(private, "wrong")
            hostkey.replace(private, "correct horse")
            self.assertEqual(public.read_text(), first)

    def test_the_console_commands_need_the_right_to_change_the_router(self):
        store = menus.Ssh()
        store.engine = SimpleNamespace(permit=Mock(side_effect=PermissionError))
        with patch.object(hostkey, "regenerate") as new, patch.object(hostkey, "export") as out, patch.object(hostkey, "replace") as back:
            for command, _ in store.commands.values():
                with self.assertRaises(PermissionError):
                    command({"key-file-prefix": "k", "private-key-file": "k.pem"}, None)
            for work in (new, out, back):
                work.assert_not_called()


if __name__ == "__main__":
    unittest.main()
