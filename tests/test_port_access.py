# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Who is asked when a device signs in at a wired port or at a network: the servers of /radius, or those of an own profile.
How such a port stays closed, and what User Manager takes from it. No daemon, no radio and no system command."""
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_access as access
import openros_accounting as accounting
import openros_interfaces as interfaces
import openros_radius as radius
import openros_wifi as wifi
import openros_wifi_ports as ports
import openros_wifi_profiles as profiles

SECRET = "only-a-test-value-01"
MAC = "02:00:00:00:00:07"


def server(address="192.0.2.1", **more):
    return {"address": address, "src-address": "", "secret": SECRET, "authentication-port": 1812, "accounting-port": 1813, **more}


class Servers(unittest.TestCase):
    """The list of /radius."""
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(access, "STATE", root / "access.json"))
        self.enterContext(patch.object(access, "_locked", contextlib.nullcontext))
        self.enterContext(patch.object(access, "_require", lambda path: None))
        self.enterContext(patch.object(access, "_save", lambda data, files: access.STATE.write_text(json.dumps(data))))
        self.enterContext(patch.object(access, "_ppp_files", lambda tables: {}))
        self.renew = self.enterContext(patch.object(wifi, "renew"))

    def add(self, **attrs):
        return access.change(access.RADIUS, "add", {"address": "192.0.2.1", "secret": SECRET, **attrs})[".id"]

    def test_every_mix_of_services_is_saved_in_one_order(self):
        for given, saved in ((["dot1x"], "dot1x"), (["wireless"], "wireless"), (["dot1x", "wireless", "hotspot", "ppp"], "ppp,hotspot,wireless,dot1x"),
                             (["dot1x", "ppp"], "ppp,dot1x"), ([], "incoming")):
            with self.subTest(given):
                self.assertEqual(access._normalize(access.RADIUS, {"service": access.wanted(given)}), {"service": saved})
        for wrong in ("dot1x,dot1x", "incoming,dot1x", "telnet"):
            with self.subTest(wrong), self.assertRaises(ValueError):
                access._normalize(access.RADIUS, {"service": wrong})

    def test_a_service_that_asks_nobody_says_why(self):
        for service, reason in (("login", "accounts of this router"), ("dhcp", "dnsmasq"), ("ipsec", "strongSwan")):
            with self.subTest(service), self.assertRaisesRegex(ValueError, f"service={service} is not supported by OpenROS: .*{reason}"):
                access.wanted(["ppp", service])

    def test_only_servers_that_can_be_asked_count(self):
        self.assertEqual(access.servers("dot1x"), [])
        self.add(service="dot1x")
        self.add(service="ppp,dot1x", address="192.0.2.2", disabled=True)
        self.add(service="dot1x", address="192.0.2.3", secret="")
        self.add(service="wireless", address="192.0.2.4")
        self.assertEqual([row["address"] for row in access.servers("dot1x")], ["192.0.2.1"])
        self.assertEqual([row["address"] for row in access.servers("wireless")], ["192.0.2.4"])

    def test_what_hostapd_cannot_do_is_refused(self):
        first = self.add(service="dot1x", **{"src-address": "192.0.2.9"})
        with self.assertRaisesRegex(ValueError, "same src-address"):
            self.add(service="dot1x", address="192.0.2.2")
        with self.assertRaisesRegex(ValueError, "no realm"):
            access.change(access.RADIUS, "set", {".id": first, "realm": "example.org"})
        self.add(service="wireless", address="192.0.2.2")

    def test_ports_and_networks_hear_of_a_change_that_concerns_them(self):
        first = self.add(service="dot1x")
        self.renew.assert_called_once_with(["dot1x"])
        self.renew.reset_mock()
        access.change(access.RADIUS, "set", {".id": first, "comment": "office"})
        access.change(access.RADIUS, "set", {".id": first, "timeout": "500ms"})
        self.add(service="ppp", address="192.0.2.2")
        self.assertFalse(self.renew.called)
        access.change(access.RADIUS, "set", {".id": first, "service": "wireless"})
        self.renew.assert_called_once_with(["dot1x", "wireless"])
        self.renew.reset_mock()
        access.change(access.RADIUS, "remove", {".id": first})
        self.renew.assert_called_once_with(["wireless"])


class Lines(unittest.TestCase):
    """What hostapd is told about the servers."""
    PORT = {"name": "ether2", "mac-address": MAC}

    def lines(self, rows, profile=None, **more):
        with patch.object(access, "servers", return_value=rows), patch.object(profiles, "_towards", return_value="192.0.2.50"):
            return profiles.radius(profile or {}, **more)

    def test_without_a_server_nobody_gets_in(self):
        lines = self.lines([], {"accounting": True}, binding=self.PORT, service="dot1x")
        self.assertIn("eap_server=1", lines)
        self.assertFalse([line for line in lines if line.startswith(("auth_server", "acct_server", "own_ip_addr", "eap_user"))])

    def test_the_servers_are_asked_in_their_order(self):
        lines = self.lines([server(), server("192.0.2.2", **{"authentication-port": 1645, "accounting-port": 1646})], {"accounting": True})
        self.assertEqual([line for line in lines if "server_addr" in line or "server_port" in line], [
            "auth_server_addr=192.0.2.1", "auth_server_port=1812", "auth_server_addr=192.0.2.2", "auth_server_port=1645",
            "acct_server_addr=192.0.2.1", "acct_server_port=1813", "acct_server_addr=192.0.2.2", "acct_server_port=1646"])
        self.assertNotIn("eap_server=1", lines)
        self.assertFalse([line for line in self.lines([server()]) if line.startswith("acct_")])

    def test_the_source_address_is_set_only_when_it_was_asked_for(self):
        self.assertIn("own_ip_addr=192.0.2.50", self.lines([server()]))
        self.assertFalse([line for line in self.lines([server()]) if line.startswith("radius_client_addr")])
        lines = self.lines([server(**{"src-address": "192.0.2.9"})])
        self.assertLess({"own_ip_addr=192.0.2.9", "radius_client_addr=192.0.2.9"}, set(lines))

    def test_a_wired_port_says_what_it_is(self):
        lines = self.lines([server()], {"accounting": True}, binding=self.PORT, service="dot1x")
        name, address = b"ether2".hex(), b"02-00-00-00-00-07".hex()
        for kind in ("auth", "acct"):
            for value in ("61:d:15", "87:x:" + name, "30:x:" + address):
                self.assertIn(f"radius_{kind}_req_attr={value}", lines)
        self.assertFalse([line for line in self.lines([server()], binding=self.PORT, ssid="net") if "61:d" in line])

    def test_an_own_profile_goes_before_the_list(self):
        own = {"address": "198.51.100.1", "src-address": "198.51.100.9", "secret": "another-test-value-1", "nas-identifier": "office"}
        lines = self.lines([server()], own)
        self.assertLess({"auth_server_addr=198.51.100.1", "nas_identifier=office", "own_ip_addr=198.51.100.9"}, set(lines))
        self.assertNotIn("auth_server_addr=192.0.2.1", lines)
        self.assertIn("nas_identifier=office", self.lines([server()], {"nas-identifier": "office"}))
        with self.assertRaisesRegex(ValueError, "needs the address"):
            self.lines([server()], {"secret": "another-test-value-1"})


class Folder(unittest.TestCase):
    """Two ports in a folder instead of /sys/class/net."""
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.net, self.run = root / "net", root / "run"
        for number, dev in enumerate(("ether2", "ether3"), 2):
            self.write(dev, address=f"02:00:00:00:00:0{number}", ifindex=number, carrier=1, carrier_down_count=0)
        self.run.mkdir()
        self.asked, self.batches, self.commands = [server()], [], []
        for name, value in (("NET", self.net), ("RUN", self.run), ("WIFI", root / "wifi.json"), ("_nft", self.batches.append),
                            ("command", lambda *words: self.commands.append(words)), ("network", lambda: {"settings": {}})):
            self.enterContext(patch.object(ports, name, value))
        self.enterContext(patch.object(ports.provider, "locked", lambda *args, **more: contextlib.nullcontext()))
        self.enterContext(patch.object(access, "servers", lambda service: self.asked if service == "dot1x" else []))

    def write(self, dev, **values):
        (self.net / dev).mkdir(parents=True, exist_ok=True)
        for name, value in values.items():
            (self.net / dev / name).write_text(f"{value}\n")

    @staticmethod
    def row(**more):
        return {".id": "*0A0B0C0D", "interface": "ether2", "disabled": False, "local-mac": "02:00:00:00:00:02", **more}

    def data(self, *rows):
        return {"interfaces": [], "aaa": [], "ports": {ports.SERVER: list(rows)}}


class Ports(Folder):
    def test_a_port_needs_neither_a_bridge_nor_a_profile(self):
        ports.validate(self.data(self.row()), set())
        self.assertEqual(ports._wired_aaa(self.data(), self.row()), {"accounting": True})
        self.assertFalse(ports._wired_aaa(self.data(), self.row(accounting=False)).get("accounting"))
        with self.assertRaisesRegex(ValueError, "PVID"):
            ports.validate(self.data(self.row(**{"access-vlan-id": 7})), set())
        with self.assertRaises(ValueError):
            ports.validate(self.data(self.row(aaa="missing")), set())

    def test_a_port_without_a_server_says_that_it_is_closed(self):
        with patch.object(ports, "_running", return_value=True):
            about = ports.read(self.data(self.row()), ports.SERVER)[0]["about"]
            self.assertEqual(about, "")
            self.asked = []
            self.assertIn("no server with service=dot1x", ports.read(self.data(self.row()), ports.SERVER)[0]["about"])
            self.assertEqual(ports.read(self.data(self.row(disabled=True)), ports.SERVER)[0]["about"], "")
        self.asked = [server()]
        self.assertIn("does not run", ports.read(self.data(self.row()), ports.SERVER)[0]["about"])
        self.write("ether2", **{})
        (self.net / "ether2/brport").mkdir()
        (self.net / "ether2/brport/group_fwd_mask").write_text("0x8\n")
        self.assertIn("forward-reserved-addresses=no", ports._closed(self.row(), True))

    def test_the_rules_are_replaced_in_one_step(self):
        (self.run / "0A0B0C0D").mkdir()
        ports._install(self.run / "0A0B0C0D", "ether2", "", self.row())
        batch, = self.batches
        table = "openros_dot1x_0A0B0C0D"
        self.assertEqual(batch.splitlines()[:3], [f"{verb} table netdev {table}" for verb in ("add", "delete", "create")])
        self.assertEqual(batch.count("policy drop"), 2)
        self.assertIn("ether daddr and 01:00:00:00:00:00 @outgoing accept", batch)

    def test_a_port_is_closed_before_the_network_starts(self):
        ports.protect()
        rows = [self.row(), self.row(**{".id": "*0A0B0C0E", "interface": "ether3", "disabled": True}),
                self.row(**{".id": "*0A0B0C0F", "interface": "ether9"}), self.row(**{".id": "*0A0B0C10", "interface": "ether3", "bridge": "lan"})]
        ports.WIFI.write_text(json.dumps(self.data(*rows)))
        ports.protect()
        self.assertEqual(len(self.batches), 1)
        self.assertIn('device "ether2"', self.batches[0])
        with patch.object(ports, "_nft", side_effect=ValueError("no rules")), patch("sys.stderr"):
            ports.protect()
        self.assertEqual(self.commands, [("ip", "link", "set", "dev", "ether2", "down")])
        ports.WIFI.write_text("{")
        with patch("sys.stderr"):
            ports.protect()

    def test_who_else_may_use_such_a_port(self):
        ports.WIFI.write_text(json.dumps(self.data(self.row(), self.row(**{".id": "*0A0B0C0E", "interface": "ether3", "bridge": "lan"}))))
        self.assertEqual([(ports.guarded(dev), ports.reserved(dev)) for dev in ("ether2", "ether3", "ether4")],
                         [(True, False), (True, True), (False, False)])
        with patch.object(interfaces, "SYS", self.net):
            self.assertEqual([interfaces._taken(dev) for dev in ("ether2", "ether4")], [True, False])

    def test_a_new_start_never_opens_the_port(self):
        row, directory = self.row(), self.run / "0A0B0C0D"
        with patch.object(ports, "_owned_port"), patch.object(ports, "_launch"), patch.object(ports.provider, "worker"), \
                patch.object(ports, "_authorize"), patch.object(ports, "_halt"), patch.object(profiles, "_towards", return_value=""):
            ports._operate(self.data(row), ports.SERVER, row, True)
            self.assertIn("auth_server_addr=192.0.2.1", (directory / "config").read_text())
            self.assertIn(("ip", "link", "set", "dev", "ether2", "up"), self.commands)
            self.batches.clear()
            self.asked = [server("192.0.2.2")]
            with patch.object(ports, "_running", return_value=True):
                ports._operate(self.data(row), ports.SERVER, row, True, renew=True)
            self.assertIn("auth_server_addr=192.0.2.2", (directory / "config").read_text())
            self.assertEqual([batch.split()[0] for batch in self.batches], ["add"])
            self.batches.clear()
            with patch.object(ports, "_launch", side_effect=ValueError), self.assertRaises(ValueError):
                ports._operate(self.data(row), ports.SERVER, row, True, renew=True)
            self.assertFalse([batch for batch in self.batches if batch.startswith("delete")])
            ports._operate(self.data(row), ports.SERVER, row, False)
        self.assertEqual(self.batches[-1], "delete table netdev openros_dot1x_0A0B0C0D\n")

    def test_only_ports_without_an_own_profile_follow_the_list(self):
        rows = [self.row(), self.row(**{".id": "*0A0B0C0E", "interface": "ether3", "aaa": "own"}), self.row(**{".id": "*0A0B0C0F", "disabled": True})]
        with patch.object(ports, "_begin") as begin:
            ports.renew(self.data(*rows))
        self.assertEqual([call.args[1][".id"] for call in begin.call_args_list], ["*0A0B0C0D"])

    def test_a_port_that_cannot_start_stays_closed(self):
        with patch.object(ports, "_operate", side_effect=ValueError), patch.object(ports, "_shut") as shut, patch("sys.stderr"):
            ports._begin(self.data(self.row()), self.row())
        self.assertEqual(shut.call_args.args[1][".id"], "*0A0B0C0D")

    def test_a_cable_that_was_out_ends_the_login(self):
        directory = self.run / "0A0B0C0D"
        directory.mkdir()
        (directory / "watch").write_text("1")
        (directory / "config").write_text("driver=wired\n")
        (directory / "active").write_text(json.dumps({"mac": MAC}))
        ports._install(directory, "ether2", "", self.row())
        invited, allowed = [], []
        with patch.object(ports, "_launch") as launch, patch.object(ports, "_halt"), patch.object(ports, "_running", return_value=True), \
                patch.object(ports, "_station", return_value={"mac": MAC}), \
                patch.object(ports, "_authorize", lambda _directory, station: allowed.append(bool(station))), \
                patch.object(ports, "_invite", lambda row, address: invited.append(address)):
            ports._refresh(directory)
            self.assertEqual((allowed, launch.called), ([True], False))
            self.write("ether2", carrier=0, carrier_down_count=1)
            ports._refresh(directory)
            self.assertEqual((allowed[-1], launch.called, invited), (False, True, []))
            launch.reset_mock()
            ports._refresh(directory)
            self.assertEqual((allowed[-1], launch.called, invited), (False, False, []))
            # The device is asked once, and only when the cable is back.
            self.write("ether2", carrier=1)
            ports._refresh(directory)
            ports._refresh(directory)
        self.assertEqual((invited, allowed[-1]), ([MAC], True))

    def test_a_port_joins_a_bridge_without_a_new_login(self):
        directory = self.run / "0A0B0C0D"
        directory.mkdir()
        (directory / "watch").write_text("1")
        ports._install(directory, "ether2", "", self.row())
        (self.net / "lan").mkdir()
        try:
            os.symlink(self.net / "lan", self.net / "ether2/master", target_is_directory=True)
        except OSError:
            self.skipTest("no links here")
        with patch.object(ports, "_running", return_value=True), patch.object(ports, "_station", return_value={"mac": MAC}), \
                patch.object(ports, "_authorize"), patch.object(ports, "_begin_again") as again:
            ports._refresh(directory)
        self.assertFalse(again.called or (directory / "link-lost").exists())
        self.assertTrue((directory / "active").exists())


class Networks(unittest.TestCase):
    """The access points."""
    ENTERPRISE = {"name": "corp", "authentication-types": "wpa2-eap"}

    def test_reports_are_a_matter_of_the_security(self):
        data = {"aaa": [{"name": "own", "address": "198.51.100.1", "interim-update": 600}, {"name": "names", "nas-identifier": "office"}]}
        login = wifi._login_servers
        self.assertEqual(login(data, {}, self.ENTERPRISE), {})
        self.assertEqual(login(data, {}, {**self.ENTERPRISE, "eap-accounting": True}), {"accounting": True, "interim-update": 300})
        # The older menus have a time of their own, and it is off.
        self.assertEqual(login(data, {}, {**self.ENTERPRISE, "eap-accounting": True, "menu": "interface/wireless/security-profiles"}), {"accounting": True})
        self.assertNotIn("interim-update", login(data, {"aaa": "own"}, self.ENTERPRISE))
        self.assertTrue(login(data, {"aaa": "own"}, {**self.ENTERPRISE, "eap-accounting": True})["accounting"])
        self.assertEqual(login(data, {"aaa": "names"}, self.ENTERPRISE)["nas-identifier"], "office")

    def test_which_networks_ask_the_list(self):
        data = {"aaa": [{"name": "own", "address": "198.51.100.1"}, {"name": "names"}], "access-list": []}
        self.assertTrue(wifi._asks(data, {}, self.ENTERPRISE))
        self.assertTrue(wifi._asks(data, {"aaa": "names"}, self.ENTERPRISE))
        self.assertFalse(wifi._asks(data, {"aaa": "own"}, self.ENTERPRISE))
        self.assertFalse(wifi._asks(data, {}, {"authentication-types": "wpa2-psk"}))
        self.assertTrue(wifi._asks({**data, "access-list": [{"action": "query-radius"}]}, {}, {"authentication-types": "wpa2-psk"}))

    def test_the_history_gets_the_key_of_an_interface(self):
        entry = {"name": "wlan0", "mac-address": MAC, "disabled": False, "passphrase": "only-a-test-value"}
        with patch.object(wifi, "_locked", lambda: contextlib.nullcontext({"interfaces": [entry]})):
            self.assertEqual(wifi.secrets_of(wifi.BASE, wifi._identity(entry)), {"passphrase": "only-a-test-value"})
            self.assertEqual(wifi.secrets_of(wifi.BASE, "*0"), {})


def number(value):
    return int(value).to_bytes(4, "big")


class Reports(unittest.TestCase):
    """What User Manager takes from a router that is not OpenROS."""
    PEER = {".id": "*1", "name": "switch", "address": "192.0.2.7"}

    def setUp(self):
        self.rows = accounting._History()
        self.data = {"tables": {"user-manager/user": [{".id": "*5", "name": "ann", "disabled": False}]}}
        for name, value in (("_rows", lambda data: self.rows), ("_save", lambda data, rows: None), ("_expire", lambda *args: None)):
            self.enterContext(patch.object(accounting, name, value))
        self.enterContext(patch.object(accounting.limits, "charge", lambda *args: None))

    def report(self, kind, at, called="", session="s1", **more):
        attrs = {40: number(kind), 55: number(at), 32: b"switch", **({30: called.encode()} if called else {}), **more.pop("extra", {})}
        if kind < 7:
            attrs.update({1: b"ann", 44: session.encode(), 46: number(more.get("seconds", 0))})
        accounting._account(self.data, self.PEER, attrs, at)

    def test_a_port_that_starts_ends_only_its_own_sessions(self):
        self.report(1, 1000, "port-a", "s1")
        self.report(1, 1001, "port-b", "s2")
        self.report(7, 1010, "port-a")
        self.assertEqual([bool(row["ended"]) for row in self.rows], [True, False])
        self.report(3, 1011, "port-b", "s2", seconds=10)
        self.assertEqual(self.rows.epochs, {})
        # A whole router ends them all, and nothing older counts after that.
        self.report(7, 1020)
        self.assertEqual([bool(row["ended"]) for row in self.rows], [True, True])
        with self.assertRaisesRegex(ValueError, "Stale"):
            self.report(1, 1015, "port-a", "s3")

    def test_a_port_that_counts_no_bytes(self):
        self.report(1, 1000)
        self.report(3, 1060, seconds=60)
        self.assertEqual((self.rows[0]["upload"], self.rows[0]["uptime"]), (0, 60))
        self.report(3, 1120, seconds=120, extra={42: number(700), 43: number(900)})
        self.report(2, 1180, seconds=180)
        self.assertEqual((self.rows[0]["upload"], self.rows[0]["download"], self.rows[0]["ended"]), (700, 900, 1180))

    def test_a_router_names_itself(self):
        self.report(1, 1000)
        for extra in ({4: bytes((192, 0, 2, 8))}, {4: b"xx"}):
            with self.subTest(extra), self.assertRaises(ValueError):
                self.report(1, 1001, session="s2", extra=extra)
        with self.assertRaisesRegex(ValueError, "NAS mismatch"):
            accounting._account(self.data, self.PEER, {40: number(1), 55: number(1002), 1: b"ann", 44: b"s3"}, 1002)


class Digest(unittest.TestCase):
    """The proof that a report comes from who knows the secret, over whole packets as hostapd and switches send them."""
    PEER = {".id": "*1", "name": "switch", "address": "192.0.2.7", "secret": SECRET, "disabled": False}
    HERE = ("", 1813)

    def setUp(self):
        self.rows, self.cache = accounting._History(), {}
        self.data = {"server": {"enabled": True, "accounting-enabled": True, "src-address": "", "accounting-port": 1813},
                     "tables": {"user-manager/user": [{".id": "*5", "name": "ann", "disabled": False}], "user-manager/router": [self.PEER]}}
        self.enterContext(patch.object(access, "_locked", contextlib.nullcontext))
        self.enterContext(patch.object(access, "_load", lambda: self.data))
        self.enterContext(patch.object(accounting.packages, "enabled", lambda name: True))
        for name, value in (("_rows", lambda data: self.rows), ("_save", lambda data, rows: None), ("_expire", lambda *args: None)):
            self.enterContext(patch.object(accounting, name, value))
        for name in ("charge", "publish"):
            self.enterContext(patch.object(accounting.limits, name, lambda *args: None))
        self.now = int(accounting.time.time())

    def packet(self, kind=1, at=0, secret=SECRET, sign=False, session="s1", seconds=0, extra=()):
        """A report with the digest of RFC 2866, and with a Message-Authenticator when sign is set."""
        body = b"".join(bytes((key, len(value) + 2)) + value for key, value in (
            (40, number(kind)), (1, b"ann"), (44, session.encode()), (55, number(self.now + at)), (32, b"switch"), (46, number(seconds)), *extra))
        head = bytes((4, 7)) + (len(body) + (38 if sign else 20)).to_bytes(2, "big")
        if sign:
            body += b"\x50\x12"
            body += hmac.digest(secret.encode(), head + bytes(16) + body + bytes(16), "md5")
        return head + hashlib.md5(head + bytes(16) + body + secret.encode()).digest() + body

    def process(self, raw):
        return accounting._process(accounting.SESSION, self.HERE, self.PEER, raw, {}, self.cache)

    def failures(self):
        return self.rows.totals.get("*1/switch", {}).get("accounting-failures", 0)

    def test_a_valid_digest_is_enough(self):
        raw = self.packet()
        answer = self.process(raw)
        self.assertEqual((answer[0], answer[1]), (5, raw[1]))
        self.assertEqual(answer[4:20], hashlib.md5(answer[:4] + raw[4:20] + answer[20:] + SECRET.encode()).digest())
        self.process(self.packet(session="s2", sign=True))
        self.assertEqual([(row["user"], row["status"]) for row in self.rows], [("ann", "active")] * 2)
        self.process(self.packet(2, 30, seconds=30))
        self.assertEqual([row["status"] for row in self.rows], ["closed", "active"])
        self.assertEqual(self.failures(), 0)

    def test_nothing_is_taken_from_who_does_not_know_the_secret(self):
        good = self.packet()
        name = good.index(b"ann")
        signed = self.packet(sign=True)
        mark = signed.index(b"\x50\x12") + 2
        body = signed[20:mark] + bytes(16) + signed[mark + 16:]
        wrong = signed[:4] + hashlib.md5(signed[:4] + bytes(16) + body + SECRET.encode()).digest() + body
        for what, raw, reason in (
                ("another secret", self.packet(secret="only-a-test-value-02"), "Request Authenticator"),
                ("another secret, signed", self.packet(secret="only-a-test-value-02", sign=True), "Request Authenticator"),
                ("no digest", good[:4] + bytes(16) + good[20:], "Request Authenticator"),
                ("an altered name", good[:name] + b"bob" + good[name + 3:], "Request Authenticator"),
                ("an altered number", good[:1] + b"\x08" + good[2:], "Request Authenticator"),
                ("cut off", good[:-1], "length"),
                ("a wrong Message-Authenticator", wrong, "Message-Authenticator")):
            with self.subTest(what), self.assertRaisesRegex(ValueError, reason):
                self.process(raw)
        self.assertEqual((list(self.rows), self.rows.totals), ([], {}))

    def test_a_report_counts_once(self):
        start = self.packet()
        answer = self.process(start)
        self.assertEqual(self.process(start), answer)
        update = self.packet(3, 60, seconds=60, extra=((42, number(500)),))
        self.process(update)
        self.cache.clear()
        # Again after the answer was forgotten, and out of its order.
        self.process(update)
        self.process(start)
        self.assertEqual([(row["uptime"], row["upload"], row["status"]) for row in self.rows], [(60, 500, "active")])
        with self.assertRaisesRegex(ValueError, "out-of-order"):
            self.process(self.packet(3, 30, seconds=30, extra=((42, number(900)),)))
        self.process(self.packet(2, 90, seconds=90, extra=((42, number(700)),)))
        self.cache.clear()
        for raw in (start, update):
            with contextlib.suppress(ValueError):
                self.process(raw)
        self.assertEqual([(row["uptime"], row["upload"], row["status"]) for row in self.rows], [(90, 700, "closed")])
        with self.assertRaisesRegex(ValueError, "Stale"):
            self.process(self.packet(at=-accounting.SKEW - 5, session="s9"))

    def test_an_administrator_may_ask_for_more(self):
        self.assertFalse(accounting.ADV_DEFAULT["require-message-authenticator"])
        self.data["advanced"] = {**accounting.ADV_DEFAULT, "require-message-authenticator": True}
        with self.assertRaisesRegex(ValueError, "Missing Message-Authenticator"):
            self.process(self.packet())
        self.assertEqual((list(self.rows), self.failures()), ([], 1))
        self.process(self.packet(sign=True))
        self.assertEqual(len(self.rows), 1)

    def test_a_login_needs_the_message_authenticator_whatever_is_set(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        clients, users = folder / "clients.conf", folder / "mods-config/files/authorize"
        users.parent.mkdir(parents=True)
        for file in (clients, users):
            file.write_text("")
        row = dict(radius.DEFAULT)
        self.enterContext(patch("openros_userman_counts.FILE", folder / "counts"))
        with patch.object(access, "FREERADIUS", folder), patch.object(access, "_subscriber_records", lambda *args: []):
            found = access._server_files({access.CLIENT: [self.PEER], access.USER: []})[clients]
        for text in (found if isinstance(found, str) else found.decode(), radius._config(row, "")):
            # Once for the servers' clients and, in the second text, once for the router that asks for the counters.
            asked = re.findall(r"require_message_authenticator = (\S+)", text)
            self.assertGreater(len(asked), 0)
            self.assertEqual(set(asked), {"yes"})
            self.assertNotIn("require_message_authenticator = no", text)

    def test_what_counts_sessions_needs_the_listener_and_no_more(self):
        class Policies:
            required = staticmethod(lambda tables: True)
        data = {"tables": {"user-manager/user": []}, "server": {**radius.DEFAULT, "enabled": True, "accounting-enabled": True, "require-class": True}}
        with patch.object(accounting, "validate", lambda data: None), patch.object(radius.aaa, "validate", lambda data: None), \
                patch.object(radius.limits, "policies", lambda data: Policies):
            radius.validate(data)
            for require in (True, False):
                data["server"].update({"accounting-enabled": False, "require-class": require})
                with self.subTest(require), self.assertRaisesRegex(ValueError, "accounting"):
                    radius.validate(data)


if __name__ == "__main__":
    unittest.main()
