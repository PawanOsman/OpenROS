# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Tunnels whose other end has a DNS name. The DNS server, the clock and the tunnels are stand-ins."""
import ipaddress
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "rootfs/usr/local/bin"), str(ROOT / "tests")]
import openros_eoip as eoip  # noqa: E402
import openros_interfaces as links  # noqa: E402
import openros_l2tp as sessions  # noqa: E402
import openros_names as names  # noqa: E402
import openros_network as net  # noqa: E402
import openros_ovpn as ovpn  # noqa: E402
import openros_ppp_tunnels as pptp  # noqa: E402
import openros_provider as provider  # noqa: E402
import openros_routing_l2tp as l2tp  # noqa: E402
import openros_routing_sstp as sstp  # noqa: E402


class Question:
    """A question to a DNS server that is answered when the test says so."""

    def __init__(self, name, family):
        self.item, self.answer = (name, family), None

    def done(self):
        return self.answer is not None

    def result(self):
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


class Files(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for attribute, value in (("ETC", self.root), ("FILE", self.root / "names.json"), ("TROUBLE", self.root / "trouble.json")):
            self.enterContext(patch.object(names, attribute, value))

    def table(self, **known):
        """What the scheduler found: peer="192.0.2.2" or peer=("192.0.2.2", "192.0.2.3") while the name moves."""
        names._save(names.FILE, {key + ".lab/4": dict(zip(("now", "other"), (value,) if isinstance(value, str) else value))
                                 for key, value in known.items()})


class Helper(Files):
    def test_what_is_a_name(self):
        for value in ("peer.example.com", "Peer.Example.com.", "router", "a-b_c.lab", "1.2.3.4.lab", "x" * 63 + ".lab"):
            with self.subTest(value=value):
                self.assertEqual(names.checked(value), value)
        for value in ("", "192.0.2.1", "10.0.0.300", "2001:db8::1", "a..b", "-a.lab", "a b", "a.lab;x", "a.lab\n", "$(id)", "x" * 64 + ".lab",
                      ".".join(["abcdefgh"] * 29), "7", None, 7):
            with self.subTest(value=value):
                self.assertFalse(names.is_name(value))
        with self.assertRaisesRegex(ValueError, "neither an address nor a DNS name"):
            names.checked("10.0.0.300")

    def test_an_address_stands_for_itself(self):
        self.assertEqual((names.current("192.0.2.1"), names.former("192.0.2.1"), names.why("192.0.2.1")), ("192.0.2.1", None, None))
        self.assertEqual(names.place("t1", "2001:DB8::1", 6), "2001:db8::1")

    def test_a_name_has_the_address_that_was_found(self):
        self.assertIsNone(names.current("peer.lab"))
        self.assertEqual(names.why("peer.lab"), "the address of peer.lab is not known yet")
        self.table(peer=("192.0.2.2", "192.0.2.3"))
        for value in ("peer.lab", "PEER.lab", "peer.lab."):
            self.assertEqual((names.current(value), names.former(value), names.why(value)), ("192.0.2.2", "192.0.2.3", None))
        # An address of the other family is no address for this tunnel.
        self.assertIsNone(names.current("peer.lab", 6))
        names.FILE.write_text("{")
        self.assertIsNone(names.current("peer.lab"))

    def test_a_device_without_an_address_reaches_nobody(self):
        one, two = (ipaddress.ip_address(names.place(dev, "peer.lab")) for dev in ("t1", "t2"))
        self.assertTrue(one.is_loopback and two.is_loopback and one != two)
        self.assertNotIn(ipaddress.ip_address("127.0.0.1"), (one, two))
        self.assertTrue(ipaddress.ip_address(names.place("t1", "peer.lab", 6)).is_link_local)

    def test_what_keeps_a_tunnel_from_running(self):
        self.table(peer="192.0.2.2")
        for failure, text in ((ValueError("Another peer has it"), "another peer has it"), (ValueError("SSTP needs more"), "SSTP needs more"),
                              (OSError("secret detail"), "its program does not start"), (ValueError(), "its program does not start")):
            with self.subTest(text=text):
                names.failed("ip t1", failure)
                self.assertEqual(names.why("peer.lab", 4, "ip t1"), text)
        self.assertIsNone(names.why("peer.lab", 4, "ip t2"))
        names.tell("ip t1")
        self.assertIsNone(names.why("peer.lab", 4, "ip t1"))

    def test_addresses_that_no_tunnel_can_use(self):
        found = {4: ["127.0.0.1", "0.0.0.0", "169.254.1.1", "224.0.0.1", "192.0.2.2"], 6: ["::1", "fe80::1", "2001:db8::2"]}
        with patch.dict(sys.modules, openros_firewall=SimpleNamespace(_lookup=lambda name, family: found[family])):
            self.assertEqual([names.look_up("peer.lab", family) for family in (4, 6, 0)],
                             [["192.0.2.2"], ["2001:db8::2"], ["192.0.2.2"]])
            found[4] = []
            self.assertEqual(names.look_up("peer.lab", 0), ["2001:db8::2"])


class Follower(Files):
    """The part of the scheduler that looks the names up."""
    GUARD, LINKS = names.GUARD, "openros_interfaces"

    def setUp(self):
        super().setUp()
        self.now, self.questions, self.steps, self.logged, self.fixed, self.broken = 100.0, [], [], [], {}, set()
        self.modules = {self.GUARD: [], self.LINKS: []}
        self.start()

    def start(self):
        self.names = names.Names(
            users=(("ipsec.json", self.GUARD), ("network.json", self.LINKS)), look_up=None, statics=lambda: self.fixed,
            load=self.module, clock=lambda: self.now, submit=self.submit, log=self.logged.append)

    def submit(self, look_up, name, family):
        self.questions.append(Question(name, family))
        return self.questions[-1]

    def module(self, name):
        def follow():
            if name in self.broken:
                raise OSError("no")
            self.steps.append((name, names.current("peer.lab"), names.former("peer.lab")))

        def called():
            if "called " + name in self.broken:
                raise ValueError("no")
            return self.modules[name]
        return SimpleNamespace(called=called, follow=follow)

    def use(self, module, *wanted):
        """Write the settings of a module anew."""
        self.modules[module] = [(name, 4) for name in wanted]
        names._save(self.root / {self.GUARD: "ipsec.json", self.LINKS: "network.json"}[module], wanted)

    def look(self, seconds=0):
        self.now += seconds
        self.names.look()

    def answer(self, *addresses, name="peer.lab"):
        question = next(q for q in self.questions if q.item[0] == name and not q.done())
        question.answer = list(addresses)
        self.look()

    def run_with(self, *modules):
        """A router whose tunnels are where the name points to."""
        for module in modules:
            self.use(module, "peer.lab")
        self.look()
        self.answer("192.0.2.2")
        self.look(names.SETTLE)
        del self.steps[:]

    def test_nothing_waits_for_a_slow_server(self):
        self.use(self.LINKS, "slow.lab", "peer.lab")
        self.look()
        self.answer("192.0.2.2")
        self.assertEqual((names.current("peer.lab"), names.current("slow.lab")), ("192.0.2.2", None))
        # One question at a time for each name.
        self.look(300)
        self.assertEqual([q.item[0] for q in self.questions].count("slow.lab"), 1)
        self.answer("192.0.2.9", name="slow.lab")
        self.assertEqual(names.current("slow.lab"), "192.0.2.9")

    def test_it_asks_until_there_is_an_answer(self):
        self.use(self.LINKS, "peer.lab")
        self.look()
        asked = []
        for number in range(7):
            self.questions[-1].answer = OSError("timed out") if number % 2 else []
            self.look()
            count, start = len(self.questions), self.now
            while len(self.questions) == count:
                self.look(1)
            asked.append(self.now - start)
        self.assertEqual(asked, [1, 2, 5, 10, 30, 30, 30])
        self.answer("192.0.2.2")
        self.assertEqual(names.current("peer.lab"), "192.0.2.2")
        self.assertEqual(self.steps[-1][:2], (self.LINKS, "192.0.2.2"))

    def test_a_missing_answer_changes_nothing(self):
        self.run_with(self.LINKS)
        for answer in ([], OSError("timed out"), ["192.0.2.7", "192.0.2.2"]):
            self.look(names.EVERY)
            self.questions[-1].answer = answer
            self.look()
            self.assertEqual((names.current("peer.lab"), self.steps), ("192.0.2.2", []))

    def test_the_new_address_is_protected_before_the_tunnel_goes_there(self):
        self.run_with(self.GUARD, self.LINKS)
        self.look(names.EVERY)
        self.answer("192.0.2.3")
        self.assertEqual(self.steps, [(self.GUARD, "192.0.2.2", "192.0.2.3"), (self.GUARD, "192.0.2.3", "192.0.2.2"),
                                      (self.LINKS, "192.0.2.3", "192.0.2.2")])
        self.look(names.SETTLE - 1)
        self.assertEqual(names.former("peer.lab"), "192.0.2.2")
        self.look(1)
        self.assertEqual(self.steps[3:], [(self.GUARD, "192.0.2.3", None)])

    def test_the_former_address_stays_protected_while_a_tunnel_is_still_there(self):
        self.run_with(self.GUARD, self.LINKS)
        self.look(names.EVERY)
        self.broken = {self.LINKS}
        self.answer("192.0.2.3")
        self.look(names.SETTLE)
        self.assertEqual(names.former("peer.lab"), "192.0.2.2")
        self.assertEqual(len(self.logged), 1)
        self.assertIn("did not follow the names (OSError)", self.logged[0])
        self.broken = set()
        self.look(30)
        self.assertEqual(self.steps[-1], (self.GUARD, "192.0.2.3", None))

    def test_a_change_of_the_routers_own_table_is_followed_at_once(self):
        self.run_with(self.LINKS)
        self.look(1)
        asked = len(self.questions)
        self.fixed = {"peer.lab": {"192.0.2.3"}}
        self.use(self.LINKS, "peer.lab")
        self.look(1)
        self.assertEqual(len(self.questions), asked + 1)
        self.answer("192.0.2.3")
        self.assertEqual(names.current("peer.lab"), "192.0.2.3")

    def test_an_address_is_kept_for_a_moment_without_a_tunnel(self):
        self.run_with(self.LINKS)
        self.use(self.LINKS)
        self.look()
        self.look(names.KEEP - 1)
        self.assertEqual(names.current("peer.lab"), "192.0.2.2")
        self.look(1)
        self.assertIsNone(names.current("peer.lab"))

    def test_settings_that_cannot_be_read_lose_no_name(self):
        self.run_with(self.GUARD, self.LINKS)
        self.broken = {"called " + self.LINKS}
        self.use(self.LINKS, "peer.lab")
        self.use(self.GUARD)
        self.look()
        self.look(names.KEEP * 2)
        self.assertEqual(names.current("peer.lab"), "192.0.2.2")
        self.assertIn("could not be read (ValueError)", self.logged[0])
        self.assertNotIn("no", self.logged[0].split())

    def test_a_restart_of_the_scheduler_in_the_middle_of_a_move(self):
        self.run_with(self.GUARD, self.LINKS)
        self.look(names.EVERY)
        self.answer("192.0.2.3")
        del self.steps[:]
        self.start()
        self.look()
        self.assertEqual({step[0] for step in self.steps}, {self.GUARD, self.LINKS})
        self.look(names.SETTLE)
        self.assertEqual((names.current("peer.lab"), names.former("peer.lab")), ("192.0.2.3", None))


class Links(Files):
    """The tunnels of the kernel."""

    def setUp(self):
        super().setUp()
        self.device = {"flags": [], "linkinfo": {"info_data": {}}}
        self.enterContext(patch.object(net, "command", side_effect=self.command))
        self.enterContext(patch.object(links, "_exists", lambda dev: True))
        self.said = []

    def command(self, *words):
        self.said.append(words)
        return json.dumps([self.device])

    def test_a_tunnel_waits_for_its_name_and_for_its_protection(self):
        link = {"kind": "tunnel", "proto": "gre", "remote": "peer.lab"}
        self.assertEqual(links.way("t1", {**link, "remote": "192.0.2.2"}), ("192.0.2.2", True))
        self.assertEqual(links.way("t1", link), (None, False))
        self.table(peer="192.0.2.2")
        self.assertEqual(links.way("t1", link), ("192.0.2.2", True))
        for covered in (True, False):
            with patch("openros_ipsec.covers", lambda kind, dev: covered):
                self.assertEqual(links.way("t1", {**link, "ipsec-secret": "only-a-test-value"}), ("192.0.2.2", covered))

    def test_what_has_to_change(self):
        link = {"kind": "tunnel", "proto": "gre", "remote": "peer.lab"}
        self.device["flags"] = ["UP"]
        self.assertEqual(links._ends("t1", link), (True, False, True))
        self.table(peer="192.0.2.2")
        self.device["linkinfo"]["info_data"] = {"remote": "192.0.2.9"}
        self.assertEqual(links._ends("t1", link), (True, True, True))
        self.device["linkinfo"]["info_data"] = {"remote": "192.0.2.2"}
        self.assertEqual(links._ends("t1", link), (True, True, False))

    def test_the_kernel_gets_a_place_and_the_device_stays_down(self):
        made = {"kind": "tunnel", "proto": "gre", "name": "t1", "remote": "peer.lab"}
        with patch.object(net, "own_link_local", lambda link: None), patch("openros_rename.free", lambda name: None), \
                patch("openros_keepalive.start", lambda: None):
            net.create_link(made)
            self.assertIn(("ip", "link", "add", "name", "t1", "type", "gre", "remote", names.nowhere("t1")), self.said)
            self.assertFalse([words for words in self.said if words[-1] == "up"])
            self.table(peer="192.0.2.2")
            net.create_link(made)
            self.assertEqual(self.said[-2:], [("ip", "link", "add", "name", "t1", "type", "gre", "remote", "192.0.2.2"),
                                              ("ip", "link", "set", "dev", "t1", "up")])

    def test_a_gre_tunnel_keeps_its_link_local_address(self):
        def secret(name, **more):
            folder = self.root / name
            folder.mkdir(exist_ok=True)
            with patch("openros_disk_types.machine", lambda: "this router"):
                net.own_link_local({"kind": "tunnel", "name": name, "remote": "peer.lab", **more}, self.root)
            found = folder / "stable_secret"
            return found.read_text() if found.exists() else None
        first = secret("g1")
        ipaddress.IPv6Address(first)
        self.assertEqual(secret("g1"), first)
        self.assertNotEqual(secret("g2"), first)
        # The kernel makes the address of these from the local one, or they have none.
        self.assertIsNone(secret("g3", local="192.0.2.1"))
        self.assertIsNone(secret("i1", proto="ipip"))

    def test_wireguard_gets_a_link_local_address_whenever_it_comes_up(self):
        folder = self.root / "wg1"
        folder.mkdir()
        write = Path.write_text

        def up(kind, unwanted):
            written = []
            with patch("openros_disk_types.machine", lambda: "this router"), \
                    patch("openros_ipv6_address.without_link_local", lambda dev: unwanted), \
                    patch.object(Path, "write_text", lambda path, text: written.append((path.name, text)) or write(path, text)):
                net.came_up({"kind": kind, "name": "wg1"}, self.root)
            return written
        self.assertEqual([up("wireguard", True), up("dummy", False)], [[], []])
        # The kernel takes the mode 2 with the secret, and adds the address only when the mode changes to it after that.
        (secret, text), *modes = up("wireguard", False)
        self.assertEqual((secret, modes), ("stable_secret", [("addr_gen_mode", "1"), ("addr_gen_mode", "2")]))
        ipaddress.IPv6Address(text)

    def test_a_tunnel_over_ipv6_starts_where_the_way_does(self):
        link = {"kind": "tunnel", "proto": "ip6gre", "remote": "2001:db8::2"}
        with patch.object(links.openros_keepalive, "source", lambda family, far: "2001:db8::1"):
            self.assertEqual(links.own_end(link), "2001:db8::1")
            self.assertIsNone(links.own_end({**link, "local": "2001:db8::7"}))
            self.assertIsNone(links.own_end({**link, "proto": "gre", "remote": "192.0.2.2"}))
            self.device.update(flags=["UP"], linkinfo={"info_data": {"remote": "2001:db8::2", "local": "2001:db8::9"}})
            self.assertEqual(links._ends("t1", link), (True, True, True))
        with patch.object(links.openros_keepalive, "source", side_effect=OSError):
            self.assertIsNone(links.own_end(link))


class Eoip(Files):
    """The worker of EoIP hears where the other ends are."""

    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(eoip, "ENDS", self.root / "ends.json"))
        self.covered = True
        self.enterContext(patch("openros_ipsec.covers", lambda kind, name: self.covered))

    def settle(self, *changes):
        rows = {}
        for number, change in enumerate(changes, 1):
            name = f"e{number}"
            rows[name] = {".id": f"*{number}", "name": name, "remote-address": "peer.lab", "tunnel-id": 1, "family": 4, "disabled": False,
                          **change}
        eoip._settle(rows)
        return eoip._ends(), [names.why(row["remote-address"], row["family"], "eoip " + name) for name, row in rows.items()]

    def test_a_tunnel_sends_only_where_its_name_points_to(self):
        waits = "the address of peer.lab is not known yet"
        self.assertEqual(self.settle({}), ({}, [waits]))
        self.table(peer="192.0.2.2")
        self.assertEqual(self.settle({}), ({"*1": "192.0.2.2"}, [None]))
        # The worker takes a plain address from the settings.
        self.assertEqual(self.settle({"remote-address": "192.0.2.9"}, {"disabled": True}), ({}, [None, None]))

    def test_an_address_that_a_tunnel_cannot_have(self):
        self.table(peer="192.0.2.2")
        ends, reasons = self.settle({"remote-address": "192.0.2.2"}, {}, {"tunnel-id": 2})
        self.assertEqual((ends, reasons[0], reasons[2]), ({"*3": "192.0.2.2"}, None, None))
        self.assertIn("another tunnel has the address 192.0.2.2", reasons[1])
        self.assertIn("is this end of the tunnel", self.settle({"local-address": "192.0.2.2"})[1][0])
        self.covered = False
        self.assertEqual(self.settle({"ipsec-secret": "only-a-test-value"}), ({}, ["IPsec cannot protect it at the address 192.0.2.2"]))


class Settings(Files):
    """What the settings of each kind of tunnel take for the other end."""
    KEY = "Only-A-Test-Value-" + "0123456789" * 3
    LOGIN = {"name": "t1", "user": "u", "password": "only-a-test-value"}
    KINDS = ((l2tp, l2tp.CLIENT, 4, {**LOGIN, "ipsec-secret": KEY}),
             (sessions, sessions.MENU, 4, {"name": "t1", "interface": "wan", "local-address": "192.0.2.1", "local-tunnel-id": 1,
                                           "remote-tunnel-id": 2, "local-session-id": 3, "remote-session-id": 4}),
             (pptp, pptp.CLIENT, 4, {**LOGIN, "legacy-mode": True}), (sstp, sstp.CLIENT, 0, {**LOGIN, "certificate": "x"}),
             (ovpn, ovpn.CLIENT, 0, {**LOGIN, "ca-certificate": "ca", "certificate": "c"}))

    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(provider, "ETC", self.root))
        self.enterContext(patch.object(sstp, "_leaf", lambda row, **more: None))

    def settings(self, module, menu, attrs):
        data = module.DB.empty()
        data["tables"][menu] = [{".id": "*1", **module.DB.defaults[menu], **attrs}]
        return data

    def test_a_name_and_nothing_that_looks_like_one(self):
        for module, menu, family, attrs in self.KINDS:
            for disabled in (False, True):
                data = self.settings(module, menu, {**attrs, "connect-to": "peer.example.com", "disabled": disabled})
                with self.subTest(menu=menu, disabled=disabled):
                    module.DB.validate_settings(data)
                    names._save(module.DB.path, data)
                    self.assertEqual(module.DB.load()[menu][0]["connect-to"], "peer.example.com")
                    self.assertEqual(module.called(), [] if disabled else [("peer.example.com", family)])
            for wrong in ("10.0.0.300", "a..b", "a b", "a.lab\nremote evil", "-x.lab"):
                with self.subTest(menu=menu, wrong=wrong), self.assertRaises(ValueError):
                    module.DB.validate_settings(self.settings(module, menu, {**attrs, "connect-to": wrong}))

    def test_eoip(self):
        for menu, family in ((eoip.V4, 4), (eoip.V6, 6)):
            row = {"name": "e1", "remote-address": "peer.lab", "tunnel-id": 1, "mac-address": "02:00:00:00:00:01"}
            data = self.settings(eoip, menu, row)
            with self.subTest(menu=menu):
                eoip.DB.validate_settings(data)
                names._save(eoip.DB.path, data)
                self.assertEqual(eoip.called(), [("peer.lab", family)])
                data["tables"][menu][0]["remote-address"] = "10.0.0.300"
                with self.assertRaisesRegex(ValueError, "neither an address nor a DNS name"):
                    eoip.DB.validate_settings(data)


if __name__ == "__main__":
    unittest.main()
