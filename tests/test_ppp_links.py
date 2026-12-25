# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Logins of PPP users with RADIUS, the links of the clients as interfaces, and what the lists tell of a session.
No daemon and no system command."""
import contextlib
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "rootfs/usr/local/bin"), str(ROOT / "tests")]
import openros_access as access
import openros_engine_interfaces as interfaces
import openros_engine_menus as console
import openros_engine_vpn as menus
import openros_ipsec as ipsec
import openros_lines as lines
import openros_network as net
import openros_ovpn as ovpn
import openros_ppp_follow as follow
import openros_ppp_options as options
import openros_ppp_radius as front
import openros_pppoe as pppoe
import openros_provider as provider
import openros_rename as rename
import openros_winbox_vpn_data as data

SECRET = "only-a-test-value"
# The example of RFC 2759, section 9.2.
NAME, WORD = b"User", "clientPass"
CHALLENGE = bytes.fromhex("5B5D7C7D7B3F2F3E3C2C602132262628")
RESPONSE = (b"\x07\x00" + bytes.fromhex("21402324255E262A28295F2B3A337C7E") + bytes(8)
            + bytes.fromhex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF"))


class Files(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for target, attribute, value in (
                (access, "STATE", self.root / "access.json"), (access, "_locked", contextlib.nullcontext),
                (access, "_ppp_files", lambda *args: {}), (net, "STATE", self.root / "network.json"),
                (net, "command", lambda *args, **more: "[]"), (provider, "ETC", self.root), (provider, "RUN", self.root),
                (follow, "SYS", self.root / "net"), (follow, "STATE", self.root / "sessions.json"), (follow, "LEFT", self.root / "left.json"),
                (front, "LOGINS", self.root / "logins.json"), (front, "HOSTS", self.root / "hosts")):
            self.enterContext(patch.object(target, attribute, value))
        (self.root / "net").mkdir()

    def store(self, file, **tables):
        (self.root / f"{file}.json").write_text(json.dumps({"schema": 1, "tables": {path.replace("_", "/"): rows for path, rows in tables.items()}}))


class Proof(unittest.TestCase):
    def test_md4(self):
        for text, wanted in ((b"", "31d6cfe0d16ae931b73c59d7e0c089c0"), (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
                             (b"1234567890" * 8, "e33b4ddc9c38f2199c3e7b164fcc0536")):
            self.assertEqual(front.md4(text).hex(), wanted)

    def test_the_example_of_the_standard(self):
        self.assertEqual(front.proof(NAME, WORD, CHALLENGE, RESPONSE), b"\x07S=407A5589115FD0D6209F510FE9C04566932CDA56")
        self.assertEqual(front.proof(b"OFFICE\\User", WORD, CHALLENGE, RESPONSE), front.proof(NAME, WORD, CHALLENGE, RESPONSE))
        for user, password, challenge, response in ((NAME, WORD + "x", CHALLENGE, RESPONSE), (b"user", WORD, CHALLENGE, RESPONSE),
                                                    (NAME, WORD, CHALLENGE[:4], RESPONSE), (NAME, WORD, CHALLENGE, RESPONSE[:30])):
            self.assertIsNone(front.proof(user, password, challenge, response))


class Logins(Files):
    OWNER = ("l2tp", 4321, 99)

    def setUp(self):
        super().setUp()
        self.asked, self.replies, self.logged = [], {}, []
        def talk(server, port, code, packet, password, wanted):
            self.asked.append((server["address"], port, front._read(bytes((code, 0)) + (20 + len(packet)).to_bytes(2, "big") + bytes(16) + packet)))
            return self.replies.get((server["address"], code))
        for target, attribute, value in (
                (front.wire, "_talk", talk), (access, "caller", lambda owner: "192.0.2.9"), (front, "_birth", lambda pid: 99),
                (front.syslog, "syslog", lambda level, text: self.logged.append(text)), (front, "_held", {}),
                (access, "_pools", lambda **more: {"pp": [(front.ip.IPv4Address("10.7.0.10"), front.ip.IPv4Address("10.7.0.11"))]}),
                (access, "_reserved", lambda: set()), (front, "_servers", lambda: self.servers)):
            self.enterContext(patch.object(target, attribute, value))
        self.servers = [{"address": address, "authentication-port": 1812, "accounting-port": 1813, "timeout": "1s"}
                        for address in ("192.0.2.50", "192.0.2.51")]
        self.tables = access._initial()["tables"]
        self.tables[access.PROFILE].append({"name": "lab", "local-address": "10.7.0.1", "remote-address": "pp", "dns-server": "10.7.0.1",
                                            "session-timeout": 600})
        self.tables[access.SECRET] = [{".id": "*1", "name": "User", "password": WORD, "service": "any", "profile": "lab", "disabled": False,
                                       "remote-address": "10.7.0.10"}]
        self.enterContext(patch.object(front, "_profile", lambda tables, owner: next(row for row in tables[access.PROFILE] if row["name"] == "lab")))

    def login(self, user=NAME, response=RESPONSE):
        packet = front._packed([(1, user), (front.CHALLENGE, CHALLENGE), (front.RESPONSE, response)])
        code, found = front.admit(b"\x01\x05" + (20 + len(packet)).to_bytes(2, "big") + bytes(16) + packet, 0, self.tables, self.OWNER)
        return code, dict(found)

    def test_a_secret_of_this_router_comes_first(self):
        code, found = self.login()
        self.assertEqual((code, self.asked), (2, []))
        self.assertEqual((found[8], found[27], found[front.SUCCESS]), (bytes((10, 7, 0, 10)), front._number(600), front.proof(NAME, WORD, CHALLENGE, RESPONSE)))
        self.assertFalse(front.login(self.OWNER)["radius"])
        # It is a login of this program only, and not of the next one with the same number.
        self.assertIsNone(front.login(("l2tp", 4321, 100)))
        self.assertNotIn(WORD, (self.root / "logins.json").read_text())

    def test_a_wrong_password_does_not_reach_a_server(self):
        code, _ = self.login(response=RESPONSE[:-1] + b"\0")
        self.assertEqual((code, self.asked), (3, []))
        self.assertIn("PPP login failure for user User from 192.0.2.9", self.logged[0])

    def test_a_secret_for_another_caller(self):
        self.tables[access.SECRET][0].update({"service": "l2tp", "caller-id": "192.0.2.8"})
        self.assertEqual((self.login()[0], self.asked), (3, []))

    def test_an_unknown_user_is_asked_for_and_gets_a_free_address(self):
        self.replies["192.0.2.51", 1] = 2, [
            ((front.MIKROTIK, 8), b"1M/2M"), ((front.MICROSOFT, 16), b"key"), (front.SUCCESS, b"\x07S=0")]
        code, found = self.login(b"guest")
        self.assertEqual((code, [entry[:2] for entry in self.asked]), (2, [("192.0.2.50", 1812), ("192.0.2.51", 1812)]))
        # The first address of the pool is the one of a secret.
        self.assertEqual((found[8], found[27]), (bytes((10, 7, 0, 11)), front._number(600)))
        self.assertNotIn((front.MICROSOFT, 16), found)
        kept = front.login(self.OWNER)
        self.assertEqual((kept["radius"], kept["address"], kept["rate-limit"], kept["profile"]), (True, "10.7.0.11", "1M/2M", "lab"))
        about = dict(self.asked[0][2])
        self.assertEqual((about[1], about[31], about[44]), (b"guest", b"192.0.2.9", front.session_id(self.OWNER).encode()))
        # The pool is empty now.
        self.assertEqual(self.login(b"guest2")[0], 3)

    def test_an_address_and_a_profile_from_the_server(self):
        self.tables[access.PROFILE].append({"name": "gold", "remote-address": "", "local-address": ""})
        self.replies["192.0.2.50", 1] = 2, [(8, bytes((10, 1, 2, 3))), ((front.MIKROTIK, 3), b"gold"), (27, front._number(60))]
        code, found = self.login(b"guest")
        self.assertEqual((code, found[8], found[27]), (2, bytes((10, 1, 2, 3)), front._number(60)))
        self.assertEqual(front.login(self.OWNER)["profile"], "gold")

    def test_nobody_answers(self):
        self.assertEqual(self.login(b"guest")[0], 3)
        self.assertIn("no RADIUS server answers", self.logged[-1])

    def report(self, *found):
        packet = front._packed([(40, front._number(1)), (44, b"of-pppd"), *found])
        with patch.object(access, "_load", lambda: {"tables": self.tables}):
            return front.report(b"\x04\x05" + (20 + len(packet)).to_bytes(2, "big") + bytes(16) + packet, 0, self.OWNER)

    def test_only_sessions_of_the_servers_are_reported(self):
        self.login()
        self.assertIsNone(self.report())
        self.replies["192.0.2.50", 1] = 2, [(8, bytes((10, 1, 2, 3)))]
        self.login(b"guest")
        told = front._read(bytes((4, 0)) + (20 + len(self.report()(self.servers[0]))).to_bytes(2, "big") + bytes(16) + self.report()(self.servers[0]))
        self.assertEqual([value for kind, value in told if kind == 44], [front.session_id(self.OWNER).encode()])
        self.assertTrue({1, 55} <= {kind for kind, _ in told})
        self.tables[access.AAA][0]["accounting"] = False
        self.assertIsNone(self.report())

    def test_after_a_start_the_servers_forget_the_old_sessions(self):
        slept = []
        def sleep(seconds):
            slept.append(seconds)
            self.replies["192.0.2.51", 4] = 5, []
        self.replies["192.0.2.50", 4] = 5, []
        with patch.object(front.time, "sleep", sleep), patch.object(front.time, "time", lambda: 5000000.0), \
                patch.object(Path, "read_text", lambda path: "120.5 300.0\n"):
            front._returned()
        # The one that did not answer is asked again, and the other one is not.
        self.assertEqual(([address for address, *_ in self.asked], slept), (["192.0.2.50", "192.0.2.51", "192.0.2.51"], [10]))
        self.assertEqual([dict(found)[kind] for _, _, found in self.asked[:1] for kind in (40, 55)], [front._number(7), front._number(4999879)])

    def test_the_router_knows_its_own_name(self):
        hosts = self.root / "hosts"
        hosts.write_text("127.0.0.1 localhost\n127.0.0.1 former # the name of this router\n")
        with patch.object(front.socket, "gethostname", lambda: "lab-a"):
            front._resolvable()
            text = hosts.read_text()
            self.assertEqual(text, "127.0.0.1 localhost\n127.0.0.1 lab-a # the name of this router\n")
            front._resolvable()
        self.assertEqual(hosts.read_text(), text)


class Links(Files):
    """The interfaces of the clients, which are there only while a link is up."""

    def setUp(self):
        super().setUp()
        self.store("routing-l2tp", **{"interface_l2tp-client": [{"name": "l21"}]})
        self.store("ppp-tunnels", **{"interface_pptp-client": [{"name": "pt1"}], "interface_pptp-server": [{"name": "in-one"}]})
        self.store("lines", **{"interface_pppoe-client": [{"name": "pe1"}, {"name": "pe2"}]})
        self.config = {"addresses": [["l21", "10.98.1.1/24"], ["ether2", "10.9.0.1/24"]], "links": {}, "ports": {}, "routes": [
            {".id": "*1", "dst-address": "10.99.1.0/24", "interface": "l21"}, {".id": "*2", "dst-address": "10.99.2.0/24", "gateway": "10.98.1.9"},
            {".id": "*3", "dst-address": "10.99.3.0/24", "gateway": "10.9.0.9"}, {".id": "*4", "dst-address": "10.99.4.0/24", "gateway": "10.7.0.1"}]}
        self.enterContext(patch.object(net, "load", lambda: self.config))

    def up(self, name):
        (self.root / "net" / name).mkdir()

    def test_what_the_router_dials(self):
        # An entry for a user of a server counts too, so that a rule can wait for the user.
        self.assertEqual(follow.dialed(), {"l21", "pt1", "pe1", "pe2", "in-one"})

    def test_a_link_that_is_back_gets_its_addresses_and_routes(self):
        done = []
        there = [{"ifname": "l21", "addr_info": [{"local": "10.7.0.10", "prefixlen": 32, "address": "10.7.0.1"}]}]
        with patch.object(net, "command", lambda *args, **more: json.dumps(there)), patch.object(net, "address", lambda *args: done.append(args)), \
                patch.object(net, "settle_routes", lambda config, rows: done.append([row[".id"] for row in rows])):
            follow.refresh()
            self.assertEqual(done, [])
            self.up("l21")
            follow.refresh()
            self.assertEqual(done, [("l21", "10.98.1.1/24"), ["*1", "*2", "*4"]])
            del done[:]
            there[0]["addr_info"].append({"local": "10.98.1.1", "prefixlen": 24})
            follow.refresh()
            self.assertEqual(done, [["*1", "*2", "*4"]])

    def test_addresses_and_routes_can_name_a_link_that_is_down(self):
        self.enterContext(patch.object(pppoe, "_taken", lambda name: False))
        self.assertEqual(net.address("l21", "10.98.1.1/24"), ["l21", "10.98.1.1/24"])
        self.assertFalse(net.route({**self.config["routes"][0], ".id": "*0123456789AB"}, config=self.config, new=True))
        with patch.object(net, "command", side_effect=ValueError("Cannot find device")), self.assertRaises(ValueError):
            net.address("nothing0", "10.98.1.1/24")

    def test_the_console_lists_them(self):
        listed = []
        class Backend:
            address_peers = staticmethod(dict)
            addresses_off = staticmethod(list)
            rows_for = staticmethod(lambda path: listed)
        with patch.object(console, "management", lambda: Backend), patch("openros_vrrp.rows", lambda: []):
            self.assertEqual([(row["_key"], "dynamic" in row) for row in console.Addresses().rows()], [("l21 10.98.1.1/24", False)])
            listed.append({"interface": "l21", "address": "10.98.1.1/24", "dynamic": False})
            self.assertEqual(len(console.Addresses().rows()), 1)

    def test_the_name_of_an_interface(self):
        for name, wanted in (("office", "office"), ("a.b-c_1", "a.b-c_1"), ("ppp7", "spare"), ("orsstp0", "spare"), ("sixteen-letters-", "spare"), ("two words", "spare"),
                             ("all", "spare"), ("-x", "spare")):
            self.assertEqual(options.device(name, "spare"), wanted)
        self.assertEqual([ovpn._device(path, {".id": "*AB", "name": "office"}) for path in (ovpn.CLIENT, ovpn.SERVER)], ["office", "office"])

    def test_the_users_of_an_openvpn_server_share_its_name(self):
        self.enterContext(patch.object(ovpn, "RUN", self.root / "ovpn"))
        self.enterContext(patch.object(rename, "ETC", self.root))
        servers = [{".id": f"*{number}", "name": name} for number, name in enumerate(("work", "l21", "two words", "guests"), 1)]
        self.store("ovpn", **{"interface_ovpn-server_server": servers, "interface_ovpn-client": [{".id": "*1", "name": "guests"}]})
        with patch.object(ovpn.DB, "load", lambda: json.loads((self.root / "ovpn.json").read_text())["tables"]):
            # Another interface has the second and the fourth name, and Linux does not take the third.
            self.assertEqual(ovpn.served(), {"work": "work", "ovs2": "l21", "ovs3": "two words", "ovs4": "guests"})
            self.assertEqual(ovpn.shared(), {"ovs3": "two words"})
            self.assertEqual(follow._shared(), {"work", "ovs2", "ovs3", "ovs4"})
            self.assertIn("work", follow.dialed())
            # One that runs keeps the interface it started with.
            (self.root / "ovpn/ovs1").mkdir(parents=True)
            with patch.object(ovpn.storage, "_read", lambda path, most: b'{"device": "ovs1"}' if path.parent.name == "ovs1" else (self.root / "none").read_bytes()):
                self.assertEqual(ovpn._device(ovpn.SERVER, servers[0]), "ovs1")

    def test_a_renamed_client_takes_everything_along(self):
        for menu, file in (("interface/l2tp-client", "routing-l2tp"), ("interface/ovpn-client", "ovpn")):
            self.assertEqual(rename.SERVICES[menu], file)
            self.assertEqual(rename.TABLES[file][menu], "name")


class PppoeOnAPort(Files):
    def port(self, name, **more):
        folder = self.root / "net" / name
        folder.mkdir()
        for file, text in {"type": "1", "mtu": "1500", "ifindex": "3", "address": "02:00:00:00:00:01", **more}.items():
            (folder / file).write_text(text)
        return folder

    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(pppoe, "NET", self.root / "net"))
        self.enterContext(patch.object(pppoe, "_taken", lambda name: name == "ether9"))

    def test_a_port_with_other_services_is_fine(self):
        self.port("ether2")
        self.assertEqual(pppoe.room("ether2"), 1492)
        self.port("ether3", mtu="1400")
        self.assertEqual(pppoe.room("ether3"), 1392)

    def test_what_cannot_carry_it_says_why(self):
        self.port("ether9")
        self.port("wg1", type="65534")
        self.port("ether4")
        (self.port("bridge1") / "bridge").mkdir()
        (self.root / "net/ether4/master").symlink_to(self.root / "net/bridge1")
        for name, why in (("ether9", "belongs to a MACsec"), ("wg1", "is no Ethernet interface"), ("ether4", "is a port of bridge1.*Use bridge1 itself"),
                          ("ether8", "There is no interface ether8")):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, why):
                pppoe.room(name)

    def test_two_clients_can_share_a_port(self):
        row = {**lines.DEFAULTS[lines.ETHER], "interfaces": "ether2", "user": "anna", "password": SECRET, "disabled": False}
        tables = {**lines.DB.empty()["tables"], lines.ETHER: [{**row, ".id": "*1", "name": "pe1"}, {**row, ".id": "*2", "name": "pe2"}]}
        lines._validate(tables)
        tables[lines.ETHER][1]["name"] = "pe1"
        with self.assertRaisesRegex(ValueError, "name of its own"):
            lines._validate(tables)

    def test_a_server_needs_no_range_and_no_address(self):
        row = {**pppoe.DEFAULTS, ".id": "*1", "interface": "ether2", "accept-untagged": True}
        pppoe._validate({pppoe.SERVER: [row]})
        self.assertEqual(pppoe._pool(row, [{"name": "default"}]), (None, None, None))
        self.assertEqual(str(pppoe._pool({**row, "default-profile": "lab"}, [{"name": "lab", "local-address": "10.7.0.1"}])[0]), "10.7.0.1")
        text = pppoe._options(row, {"ipv6": True, "dns-server": "10.7.0.1", "session-timeout": 60}, "10.7.0.1").splitlines()
        self.assertTrue({"10.7.0.1:", "maxconnect 60", "ms-dns 10.7.0.1", "require-mschap-v2"} <= set(text))
        self.assertNotIn("noipv6", text)


class Lists(Files):
    """What the lists say of the sessions."""

    ESP = """src 192.0.2.1 dst 192.0.2.2
\tproto esp spi 0xc1 reqid 7 mode transport
\taead rfc4106(gcm(aes)) 128
src 192.0.2.1 dst 192.0.2.3
\tproto esp spi 0xc2 reqid 8 mode tunnel
\taead rfc4106(gcm(aes)) 128
src 192.0.2.1 dst 192.0.2.4
\tproto esp spi 0xc3 reqid 9 mode transport
\tauth-trunc hmac(sha256) 128
\tenc cbc(aes)
"""

    def test_what_a_link_agreed_on(self):
        self.enterContext(patch.object(data, "_shields", (0.0, {})))
        self.enterContext(patch.object(net, "command", lambda *args, **more: self.ESP))
        self.enterContext(patch.object(data, "devices", lambda: {"ether2": {"mtu": 1500}}))
        self.enterContext(patch.object(data, "call", lambda menu, *args: [{"use-ipsec": True, "require-ipsec": True}]))
        self.enterContext(patch.object(data, "l2tp_sealed", lambda row: "required"))
        self.assertEqual(data._agreed("l2tp-in", {"link-caller": "192.0.2.2"})["encoding"], "rfc4106(gcm(aes))")
        # A tunnel of the administrator is another agreement.
        self.assertEqual(data._agreed("l2tp-in", {"link-caller": "192.0.2.3"})["encoding"], "")
        self.assertEqual(data._agreed("l2tp-in", {"link-caller": "192.0.2.4"})["encoding"], "cbc(aes) + hmac(sha256)")
        self.assertEqual(data._agreed("pppoe-out", {"interfaces": "ether2", "max-mru": 1492}), {"encoding": "", "mru": 1492})
        self.assertEqual(data._agreed("pptp-in", {"max-mru": 1450}), {"encoding": "MPPE128 stateless", "mru": 1450})
        # Nothing tells the cipher of SSTP, so there is no value at all.
        self.assertNotIn("encoding", data._agreed("sstp-in", {}))

    def test_the_numbers_of_the_sessions(self):
        own = front.session_id(("l2tp", 1, 2))
        self.assertRegex(own, "^81[0-9A-F]{6}$")
        self.assertEqual(data._number({"session-id": own}), own)
        other = data._number({"session-id": "0123456789abcdef"})
        self.assertRegex(other, "^81[0-9A-F]{6}$")
        self.assertNotEqual(other, data._number({"session-id": "0123456789abcdee"}))

    def session(self, user, service="l2tp", address="10.7.0.10", profile=None, **more):
        return {"user": user, "service": service, "interface": "ppp0", "menu": "interface/l2tp-server", "id": "*1", "name": f"<{service}-{user}>",
                "local": "10.7.0.1", "address": address, "caller": "192.0.2.9", "bytes": [0, 0], "ipv6": False,
                "profile": profile or {"name": "lab", "remote-address": "pp"}, "secret": {}, **more}

    def test_the_list_of_users_is_in_the_order_they_came(self):
        rows = [{".id": f"*{n}", "name": name, "service": "l2tp", "uptime": "60s", "session-id": number, "encoding": None}
                for n, (name, number) in enumerate((("zoe", "81C10847"), ("anna", "8112C5AF")), 1)]
        with patch.object(data, "sessions", lambda: rows):
            found = menus.Sessions("ppp/active").rows()
        self.assertEqual([(row["name"], row["_id"], row["session-id"]) for row in found],
                         [("zoe", "*80C10847", "0x81C10847"), ("anna", "*8012C5AF", "0x8112C5AF")])
        self.assertNotIn("encoding", found[0])

    def test_the_addresses_in_use_of_a_pool(self):
        rows = [self.session("um1"), self.session("two", "pppoe", "10.7.0.11", caller="02:00:00:00:00:01"),
                self.session("own", address="10.7.0.12", secret={"remote-address": "10.7.0.12"}), self.session("four", "ovpn", "10.7.0.13")]
        with patch.object(follow, "sessions", lambda tables, dialed: rows):
            self.assertEqual(follow.in_pools(), [("pp", "10.7.0.10", "L2TP<192.0.2.9>", "um1"), ("pp", "10.7.0.11", "PPPoE<02:00:00:00:00:01>", "two"),
                                                 ("pp", "10.7.0.13", "PPP<192.0.2.9>", "four")])

    def test_a_queue_guarantees_what_it_allows(self):
        queue = follow.wanted([self.session("one", profile={"name": "lab", "rate-limit": "1M/2M"})])["queues"][0]
        self.assertEqual((queue["name"], queue["limit-at"]), ("<l2tp-one>", queue["max-limit"]))

    def test_when_a_user_left(self):
        look = follow.Follower()
        look.tables = {access.SECRET: [{"name": "one"}, {"name": "two"}]}
        with patch.object(follow.time, "time", lambda: 86400.0):
            for users in ({"one", "two"}, {"two"}, {"one", "two"}):
                look._gone(users)
            self.assertEqual(follow.left(), {"one": 86400})
            self.assertEqual(data.logged_out({"name": "one"}), "1970-01-02 00:00:00")
            self.assertIsNone(data.logged_out({"name": "two"}))
            # Nothing stays of a secret that is gone.
            look.tables[access.SECRET].pop(0)
            look._gone(set())
        self.assertEqual(follow.left(), {"two": 86400})

    def test_the_keys_of_a_tunnel(self):
        child = {"state": "INSTALLED", "spi-in": "01f0a84c", "spi-out": "c361d4a2", "encr-alg": "AES_GCM_16", "encr-keysize": "256", "packets-in": "3",
                 "bytes-in": "252", "life-time": "1700", "rekey-time": "1500", "install-time": "100", "mode": "TUNNEL", "protocol": "ESP"}
        found = {7: {"name": "openros-00000001", "state": "ESTABLISHED", "local-host": "192.0.2.1", "remote-host": "192.0.2.2", "initiator-spi": "9af75",
                     "responder-spi": "1d5af138879e0eb0", "nat-any": "yes", "child-sas": {"a": child}}}
        with patch.object(ipsec, "_sessions", lambda: found):
            rows = {row["spi"]: row for row in ipsec._installed()}
            peer = ipsec._active()[0]
        # The reference writes them in this way, without zeros in front.
        self.assertEqual(set(rows), {"0x1F0A84C", "0xC361D4A2"})
        self.assertEqual([rows["0x1F0A84C"][key] for key in ("current-packets", "current-bytes", "replay-window", "src-address")],
                         [3, 252, ipsec.REPLAY, "192.0.2.2"])
        self.assertEqual((peer["initiator-spi"], peer["responder-spi"], peer["natt-peer"], peer["ppk"]),
                         ("000000000009af75", "1d5af138879e0eb0", True, False))

    def test_an_interface_that_openvpn_users_share(self):
        entry = {"name": "<ovpn-four>", "disabled": False, "running": True, "dynamic": True, "_ref": "x", "actual-mtu": 1500, "link-uptime": "20s",
                 "rx-bytes": 700, "tx-bytes": 300}
        store = interfaces.Interfaces()
        store.engine = type("Engine", (), {"open": {}, "rows": lambda *args: []})()
        with patch.object(interfaces, "windows", lambda: type("Windows", (), {"everything": staticmethod(list)})), patch.object(interfaces, "KINDS", {}), \
                patch.object(interfaces, "numbered", lambda engine, names: {name: "*1" for name in names}), \
                patch.object(interfaces.links, "_uptime", lambda: 100.0), \
                patch.object(interfaces.Interfaces, "dialed", staticmethod(lambda: [("interface/ovpn-server", "ovpn-in", entry)])):
            row = store.rows()[0]
            self.assertEqual((row["type"], row["mtu"], row["actual-mtu"], row["rx-byte"], row["tx-byte"]), ("ovpn-in", "1500", "1500", "700", "300"))
            self.assertRegex(row["last-link-up-time"], r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$")
            entry["link-uptime"] = None
            self.assertIsNone(store.rows()[0]["last-link-up-time"])

    def test_a_script_reads_which_item_was_watched(self):
        got = []
        class Store:
            commands = {}
            raw = staticmethod(lambda: [{".id": 3, "running": True, "link-uptime": "61s", "encoding": ""}])
        def sample(read):
            got.append(dict(read()))
            return (lambda values, rows: "",)
        with patch.object(menus, "sample", sample):
            run = menus.watched(Store, lambda row, item: menus.session(row)).commands["monitor"][0]
            run({"once": ""}, [{"_key": "3", ".id": "*3"}])
            run({}, [{"_key": "3", ".id": "*3"}])
        self.assertEqual(got, [{".id": "*3", "uptime": "1m1s", "encoding": ""}, {"uptime": "1m1s", "encoding": ""}])


class OpenVpnUsers(Files):
    def binding(self, **more):
        return ovpn.DB.change(ovpn.BIND, "add", {"name": "os1", "user": "wq", "server": "ov1", "disabled": False, **more})

    def test_a_name_for_a_user_needs_no_address(self):
        ovpn.DB.change(ovpn.SERVER, "add", {"name": "ov1", "user-authentication-method": "mschap2", "network": "10.77.0.0/24",
                                            "certificate": "srv", "ca-certificate": "ca", "local-address": ovpn.ALL})
        self.binding()
        row = ovpn.DB.load()[ovpn.BIND][0]
        self.assertEqual((row["user"], row["disabled"], row.get("address")), ("wq", False, None))
        for more in ({"password": SECRET * 2}, {"routes": "10.1.0.0/16"}):
            with self.subTest(more=list(more)), self.assertRaises(ValueError) as caught:
                self.binding(name="os2", user="wx", **more)
            self.assertNotIn(SECRET, str(caught.exception))


if __name__ == "__main__":
    unittest.main()
