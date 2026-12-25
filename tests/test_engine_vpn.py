# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The console's PPP and IPsec menus, and what a PPP profile and secret do for a session. No system commands."""
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "rootfs/usr/local/bin"), str(ROOT / "tests")]
import engine_fixture
import openros_access as access
import openros_admin as admin
import openros_engine as engine
import openros_engine_vpn as menus
import openros_ike as ike
import openros_ipsec as ipsec
import openros_ipsec_dns as ipsec_dns
import openros_journal as journal
import openros_l2tp as l2tp
import openros_lines as lines
import openros_mpls_vpls as vpls
import openros_names as names
import openros_network as network
import openros_ovpn as ovpn
import openros_ppp_follow as follow
import openros_ppp_ipv6 as prefixes
import openros_pppoe as pppoe
import openros_provider as provider
import openros_routing_detect as detect
import openros_routing_l2tp as routing
import openros_sections as sections
from openros_engine import EngineError

SECRET = "only-a-test-value"
KEY = "Only-A-Test-Value-" + "0123456789" * 3


class Console(unittest.TestCase):
    """The menus on their own backends. The files are in a temporary folder and nothing reaches a daemon."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for target, attribute, value in (
                (access, "STATE", self.root / "access.json"), (access, "_locked", contextlib.nullcontext),
                (access, "_ppp_files", lambda *args: {}), (network, "STATE", self.root / "network.json"),
                (network, "command", lambda *args, **more: "[]"), (sections, "STORE", self.root / "sections.json"),
                (provider, "ETC", self.root), (provider, "RUN", self.root), (lines, "RUN", self.root / "lines"),
                (ovpn, "RUN", self.root / "ovpn"), (pppoe, "RUN", self.root / "pppoe"), (follow, "STATE", self.root / "sessions.json"),
                (ipsec, "RUN", self.root / "ipsec"), (ipsec, "STATE", self.root / "ipsec.json"), (ipsec, "_activate", lambda *args, **more: None),
                (ike, "running", lambda: False), (admin, "record", lambda *args, **more: None),
                (names, "FILE", self.root / "names.json"), (names, "TROUBLE", self.root / "trouble.json"),
                (menus.data, "devices", lambda: {})):
            self.enterContext(patch.object(target, attribute, value))
        engine_fixture.private(self, str(self.root))
        stores = {name: store for name, store in ((name, menus.stores()[name]) for name in menus.MENUS)
                  if name in ("ppp/profile", "ppp/secret", "interface/pppoe-client") or name.startswith("ip/ipsec/")}
        for store in stores.values():
            store.system = engine_fixture.Lab()
        self.router = engine.Engine(stores, path=self.root / "engine.json")

    def line(self, text):
        return self.router.command(shlex.split(text))

    def rows(self, menu):
        return self.router.rows(menu, {})

    def history(self):
        """Keep a history as a running router does."""
        for target, attribute, value in ((admin, "HISTORY", self.root / "history.json"), (journal, "ETC", self.root),
                                         (journal, "_safe", lambda *args: False), (engine, "live", lambda: self.router)):
            self.enterContext(patch.object(target, attribute, value))
        self.router.permit = lambda: None

    def row(self, menu, name):
        return next(row for row in self.router.command([*menu.split("/"), "print", "as-value", "detail"]) if row.get("name") == name)


class Items(Console):
    def test_an_item_that_lacks_a_value_waits_and_starts_when_it_has_it(self):
        self.line("ppp secret add name=anna")
        self.assertEqual(access._load()["tables"][access.SECRET], [])
        self.assertIn("password is not set", self.line("ppp secret print detail"))
        self.line(f"ppp secret set anna password={SECRET}")
        self.assertEqual([row["name"] for row in access._load()["tables"][access.SECRET]], ["anna"])
        listing = self.line("ppp secret print detail") + self.line("ppp secret export verbose")
        self.assertNotIn("not set", listing)
        self.assertNotIn(SECRET, listing)

    def test_an_incomplete_item_never_shows_its_secret(self):
        # A command names a peer that is there. Undo can bring back an item whose peer is gone.
        with journal.quietly():
            self.line(f"ip ipsec identity add peer=nobody secret={KEY}")
        for words in ("print detail", "print as-value", "print terse", "export verbose", "print value-list"):
            with self.subTest(words=words):
                self.assertNotIn(KEY, str(self.line(f"ip ipsec identity {words}")))

    def test_a_refusal_does_not_repeat_a_secret(self):
        with self.assertRaises(ValueError) as caught:
            self.line(f"interface pppoe-client add name=dsl interface=ether1 user=a password={SECRET} mrru=x{SECRET}")
        self.assertNotIn(SECRET, str(caught.exception))

    def test_a_copy_of_an_incomplete_policy_is_one_too(self):
        self.line("ip ipsec policy add src-address=10.4.0.0/24 dst-address=10.5.0.0/24 tunnel=yes")
        self.line("ip ipsec policy add copy-from=1")
        self.assertEqual(self.line("ip ipsec policy print count-only where !template"), 2)
        self.assertEqual(ipsec.read(ipsec.POLICY)[1:], [])


class Values(Console):
    def test_a_reset_puts_back_the_values_of_this_router(self):
        self.line("ip ipsec profile add name=branch dh-group=modp4096 enc-algorithm=aes-128")
        self.line("ip ipsec profile set branch !dh-group")
        self.assertEqual(self.row("ip/ipsec/profile", "branch")["dh-group"], ipsec.DEFAULTS[ipsec.PROFILE]["dh-group"].split(","))
        self.line("ip ipsec profile reset branch name=branch")
        self.assertEqual(self.row("ip/ipsec/profile", "branch")["enc-algorithm"], ipsec.DEFAULTS[ipsec.PROFILE]["encryption-algorithm"].split(","))

    def test_weak_algorithms_are_refused(self):
        for words in ("profile add name=x hash-algorithm=sha1", "profile add name=x enc-algorithm=3des",
                      "profile add name=x dh-group=modp1024", "proposal add name=x auth-algorithms=md5"):
            with self.subTest(words=words), self.assertRaisesRegex(ValueError, "not secure"):
                self.line("ip ipsec " + words)

    def test_a_peer_without_a_name_has_the_one_of_its_number(self):
        for last in (7, 8):
            self.line(f"ip ipsec peer add address=192.0.2.{last}/32")
        self.assertEqual([row["name"] for row in self.router.table("ip/ipsec/peer")],
                         [f"peer{int(row['.id'][1:], 16)}" for row in self.router.table("ip/ipsec/peer")])

    def test_a_peer_that_began_without_an_address_goes_on_waiting_for_the_other_end(self):
        self.line("ip ipsec peer add name=west")
        self.line("ip ipsec peer add name=east address=192.0.2.8/32")
        self.assertEqual([self.row("ip/ipsec/peer", name).get("passive") for name in ("west", "east")], [True, None])
        self.line("ip ipsec peer set west address=192.0.2.9/32")
        self.assertEqual((self.row("ip/ipsec/peer", "west")["passive"], self.row("ip/ipsec/peer", "west")["responder"]), (True, True))
        self.line("ip ipsec peer set west passive=no")
        self.assertNotIn("passive", self.row("ip/ipsec/peer", "west"))

    def test_what_the_router_does_anyway_may_be_set(self):
        store = menus.MENUS["interface/pppoe-server/server"]("interface/pppoe-server/server")
        self.assertNotIn("accept-empty-service", store.attributes({"max-sessions": "4"}, ["max-sessions", "accept-empty-service"]))
        with self.assertRaisesRegex(EngineError, "always yes"):
            store.prepare({}, None, {"accept-empty-service": "false"})

    def test_the_usual_port_of_a_peer(self):
        self.line("ip ipsec peer add name=west address=192.0.2.9/32 port=4500")
        self.line("ip ipsec peer set west port=0")
        self.assertNotIn("port", next(row for row in ipsec.read(ipsec.PEER) if row["name"] == "west"))

    def test_the_ends_of_a_policy_are_those_of_its_peer(self):
        self.line("ip ipsec peer add name=west address=192.0.2.9/32 local-address=192.0.2.1")
        policy = "ip ipsec policy add peer=west src-address=10.4.{0}.0/24 dst-address=10.5.{0}.0/24 tunnel=yes sa-dst-address={1}"
        self.line(policy.format(1, "192.0.2.9"))
        self.line(policy.format(2, "0.0.0.0"))
        with self.assertRaises(ValueError):
            self.line(policy.format(3, "192.0.2.77"))

    def test_the_entry_that_asks_for_any_address_cannot_be_used(self):
        self.assertEqual(self.row("ip/ipsec/mode-config", "request-only")["use-responder-dns"], "exclusively")
        for words in ("set request-only responder=yes", "remove request-only"):
            with self.subTest(words=words), self.assertRaisesRegex(EngineError, "request-only cannot be"):
                self.line("ip ipsec mode-config " + words)
        self.assertNotIn("request-only", self.line("ip ipsec mode-config export"))

    def test_a_profile_takes_what_it_can_do_and_refuses_the_rest(self):
        self.line("ppp profile add name=home rate-limit=1M/2M only-one=yes address-list=a,b use-ipv6=no wins-server=10.0.0.3,10.0.0.4")
        kept = next(row for row in access._load()["tables"][access.PROFILE] if row["name"] == "home")
        self.assertEqual((kept["rate-limit"], kept["only-one"], kept["address-list"], kept["use-ipv6"]), ("1M/2M", "yes", "a,b", "no"))
        self.assertEqual(kept["wins-server"], "10.0.0.3,10.0.0.4")
        self.assertIn("ms-wins 10.0.0.4", pppoe._options({"max-mtu": 1492, "max-mru": 1492, "keepalive-timeout": 10}, {**kept, "ipv6": True}))
        for words in ("bridge=br1", "use-ipv6=required", "use-compression=yes", "interface-list=nowhere", "queue-type=pcq", "rate-limit=x",
                      "wins-server=10.0.0.3,10.0.0.4,10.0.0.5"):
            with self.subTest(words=words), self.assertRaises(ValueError):
                self.line("ppp profile set home " + words)

    def test_a_profile_that_requires_encryption_opens_no_plain_link(self):
        for word in ("yes", "no", "default", "required"):
            self.line(f"ppp profile {'add' if word == 'yes' else 'set'} {'name=' if word == 'yes' else ''}closed use-encryption={word}")
            self.assertEqual(self.row("ppp/profile", "closed")["use-encryption"], word)
        self.assertEqual(self.row("ppp/profile", "default-encryption")["use-encryption"], "yes")
        self.line("ppp secret add name=anna password=a-long-password profile=closed remote-address=10.0.0.9")
        tables = access._load()["tables"]
        with patch("openros_ppp_tunnels.pppd_bindings", lambda config=None: {}):
            self.assertEqual([line.split()[1] for line in access._secret_lines(tables)], ['"openros-l2tp"'])
            self.line("ppp profile set closed use-encryption=yes")
            self.assertEqual(len(access._secret_lines(access._load()["tables"])), 3)

    def test_commands_name_what_is_missing(self):
        for line, words in (("interface pppoe-client scan", "interface"), ("ip ipsec key rsa generate-key", "name"),
                            ("ip ipsec key rsa export-pub-key", "key file-name")):
            with self.subTest(line=line), self.assertRaisesRegex(EngineError, rf"missing value\(s\) of argument\(s\) {words}$"):
                self.line(line)


class Running(Console):
    """Whether a link is up is a letter in a listing and a value everywhere else, as in the original."""

    def test_a_link_that_is_down_and_one_that_is_up(self):
        self.line(f"interface pppoe-client add name=dsl interface=ether1 user=anna password={SECRET} disabled=yes")
        menu = "interface pppoe-client print "
        self.assertRegex(self.line(menu), r"\AFlags: X - DISABLED\n0  X name=")
        with patch.object(lines, "status", lambda *args, **more: {"running": True}, create=True):
            for words in ("", "detail", "terse", "value-list", "brief"):
                self.assertNotIn("running", self.line(menu + words))
        self.assertIn("running=no", self.line(menu + "detail proplist=name,running"))
        self.assertIs(self.line(menu + "as-value")[0]["running"], False)
        self.assertEqual(self.line(menu + "count-only where running=no"), 1)
        self.assertEqual(self.rows("interface/pppoe-client")[0]["running"], "false")

    def test_every_kind_of_link(self):
        found = engine.menus()
        for kind in ("l2tp", "pptp", "sstp", "ovpn", "pppoe", "ppp"):
            for end in ("client", "server"):
                spec = found[f"interface/{kind}-{end}"]
                with self.subTest(menu=f"{kind}-{end}"):
                    self.assertIn("running", [mark for group in spec["flags"] for _, mark in group["f"]])
                    self.assertFalse({"running", "hw-crypto"} & set(spec["order"]))


class Pools(Console):
    """The addresses and DNS servers that a mode-config gives to the clients of a responder."""

    def setUp(self):
        super().setUp()
        self.pools({"vpn": "10.99.0.10,10.99.0.40"}, ["10.98.0.7", "192.0.2.53"])
        self.line("ip ipsec mode-config add name=road address-pool=vpn split-include=10.98.0.0/16")

    def pools(self, pools, servers=()):
        config = {**network.load(), "pools": pools}
        config["dns"] = {**config.get("dns", {}), "servers": list(servers)}
        network.STATE.write_text(json.dumps(config))

    def mode(self):
        data = json.loads(ipsec.STATE.read_text())
        return ipsec._index(data)[1], next(row for row in data["tables"][ipsec.MODE] if row["name"] == "road")

    def test_a_pool_by_name(self):
        index, mode = self.mode()
        self.assertEqual(mode["pool-range"], "10.99.0.10-10.99.0.40")
        self.assertEqual((str(ipsec._virtual(mode)), ipsec._mask(mode)), ("10.99.0.0/26", "255.255.255.0"))
        row = self.row("ip/ipsec/mode-config", "road")
        self.assertEqual((row["address-pool"], str(row["address-prefix-length"])), ("vpn", "24"))
        self.assertNotIn("pool-range", row)
        with self.assertRaisesRegex(ValueError, "Choose an address pool that exists"):
            self.line("ip ipsec mode-config set road address-pool=other")

    def test_it_follows_the_pool(self):
        before = network.load()["pools"]
        for pools, name, kept in (({"away": "10.99.0.20,10.99.0.60"}, "away", "10.99.0.20-10.99.0.60"),
                                  # Two ranges are more than one pool of the daemon has.
                                  ({"away": "10.99.0.20,10.99.0.30;10.99.0.40,10.99.0.50"}, "away", "10.99.0.20-10.99.0.60"),
                                  ({}, "away", "10.99.0.20-10.99.0.60")):
            with self.subTest(pools=pools):
                self.pools(pools)
                ipsec.renew(before, pools)
                before, mode = pools, self.mode()[1]
                self.assertEqual((mode["address-pool"], mode["pool-range"]), (name, kept))

    def test_only_dns_servers_that_the_tunnel_carries_are_offered(self):
        index, mode = self.mode()
        self.assertEqual(list(map(str, ipsec._offered(index, mode))), ["10.98.0.7"])
        self.pools({"vpn": "10.99.0.10,10.99.0.40"}, ["10.98.0.8"])
        ipsec.renew({}, {})
        self.assertEqual(list(map(str, ipsec._offered(*self.mode()))), ["10.98.0.8"])
        self.line("ip ipsec mode-config set road system-dns=no static-dns=10.98.0.9")
        self.assertEqual(list(map(str, ipsec._offered(*self.mode()))), ["10.98.0.9"])

    def test_domains(self):
        self.line("ip ipsec mode-config set road split-dns=lab.test,Corp.test")
        self.assertEqual(ipsec._domains(self.mode()[1]), ["lab.test", "corp.test"])
        with self.assertRaisesRegex(ValueError, "split-dns"):
            self.line("ip ipsec mode-config set road split-dns=lab.test,lab.test")


class OtherEnds(unittest.TestCase):
    """The property that names the other end of a tunnel, also of an item that lacks something else."""

    def test_a_name_an_address_and_neither(self):
        for menu in ("l2tp-client", "l2tp-ether", "ovpn-client", "pptp-client", "sstp-client"):
            store = menus.stores()["interface/" + menu]
            for value in ("Peer.example.com", "192.0.2.1", ""):
                with self.subTest(menu=menu, value=value):
                    self.assertEqual(store.prepare({"connect-to": value}, None, {"connect-to": value})["connect-to"], value)
            for value in ("peer.example.com:443", "192.0.2.1:443", "10.0.0.300", "a..b"):
                with self.subTest(menu=menu, value=value), self.assertRaisesRegex(EngineError, "neither an address nor a DNS name"):
                    store.prepare({"connect-to": value}, None, {"connect-to": value})


class Templates(Console):
    """The templates of the policy groups, which stand among the policies."""

    def setUp(self):
        super().setUp()
        self.line("ip ipsec peer add name=far address=192.0.2.2")

    def member(self, group="g"):
        """An identity whose policies must fit in a group."""
        self.line(f"ip ipsec identity add peer=far secret={KEY} policy-template-group={group}")

    def listed(self):
        return self.router.table("ip/ipsec/policy")

    def policy(self, src="10.1.0.0/24", dst="10.2.0.0/24", more=""):
        self.line(f"ip ipsec policy add peer=far tunnel=yes src-address={src} dst-address={dst} {more}")
        return self.listed()[-1]

    def test_a_group_has_any_number_of_them(self):
        self.line("ip ipsec policy add src-address=10.1.0.0/24 dst-address=10.2.0.0/24 template=yes group=default comment=one")
        self.line("ip ipsec policy add src-address=10.9.0.0/16 template=yes protocol=tcp disabled=yes")
        rows = self.listed()
        self.assertEqual([row.get("default") for row in rows], ["true", None, None])
        self.assertEqual([(row["src-address"], row["dst-address"], row["protocol"], row["disabled"]) for row in rows],
                         [("::/0", "::/0", "all", "false"), ("10.1.0.0/24", "10.2.0.0/24", "all", "false"),
                          ("10.9.0.0/16", "0.0.0.0/0", "tcp", "true")])
        self.assertEqual((rows[0][".id"], rows[1]["comment"]), ("*FFFFFF", "one"))
        export = self.line("ip ipsec policy export terse")
        self.assertIn("add comment=one dst-address=10.2.0.0/24 src-address=10.1.0.0/24 template=yes", export)
        self.assertNotIn("set ", export)
        self.line("ip ipsec policy remove 1")
        self.assertEqual([row["protocol"] for row in self.listed()], ["all", "tcp"])

    def test_the_one_of_every_router_can_change_and_stays(self):
        self.line("ip ipsec policy set 0 src-address=10.0.0.0/8 comment=mine")
        self.line("ip ipsec policy disable 0")
        row = self.listed()[0]
        self.assertEqual([row[key] for key in ("default", "src-address", "dst-address", "comment", "disabled")],
                         ["true", "10.0.0.0/8", "0.0.0.0/0", "mine", "true"])
        for words, message in (("remove 0", "cannot be removed"), ("set 0 template=no", "cannot convert"), ("set 0 level=unique", "no level"),
                               ("set 0 dst-address=2001:db8::/32", "same family"), ("set 0 group=nosuch", "group")):
            with self.subTest(words=words), self.assertRaisesRegex(ValueError, message):
                self.line("ip ipsec policy " + words)
        self.line("ip ipsec policy set 0 src-address=::/0 dst-address=::/0")
        self.assertEqual(self.listed()[0]["src-address"], "::/0")

    def test_a_policy_must_fit_in_one_that_is_enabled(self):
        self.line("ip ipsec policy group add name=g")
        self.line("ip ipsec proposal add name=strong pfs-group=ecp384")
        self.member()
        for words in ("src-address=10.1.0.0/16 dst-address=10.2.0.0/16", "src-address=10.7.0.0/16 dst-address=10.8.0.0/16 proposal=strong",
                      "src-address=10.3.0.0/16 protocol=udp"):
            self.line(f"ip ipsec policy add template=yes group=g {words}")
        for ends, more, fits in ((("10.1.5.0/24", "10.2.5.0/24"), "", True), (("10.1.6.0/24", "10.8.0.0/24"), "", False),
                                 (("10.7.0.0/24", "10.8.0.0/24"), "", False), (("10.7.0.0/24", "10.8.0.0/24"), "proposal=strong", True),
                                 (("10.3.0.0/24", "10.4.0.0/24"), "", False), (("10.3.0.0/24", "10.4.0.0/24"), "protocol=udp", True),
                                 (("2001:db8:1::/64", "2001:db8:2::/64"), "", False)):
            with self.subTest(ends=ends, more=more):
                row = self.policy(*ends, more)
                self.assertEqual(row.get("invalid"), "false" if fits else "true")
                self.assertEqual("no enabled template" in row.get(".about", ""), not fits)
                self.line("ip ipsec policy print")
                self.line("ip ipsec policy remove 4")
        self.policy()
        self.line("ip ipsec policy print")
        with self.assertRaisesRegex(ValueError, "No enabled template of the policy group g allows 10.1.0.0/24 to 10.2.0.0/24"):
            self.line("ip ipsec policy disable 1")
        with self.assertRaisesRegex(ValueError, "No enabled template"):
            self.line("ip ipsec policy remove 1")
        with self.assertRaisesRegex(ValueError, "No enabled template"):
            self.line("ip ipsec policy set 4 dst-address=10.5.0.0/24")
        with self.assertRaisesRegex(ValueError, "in use"):
            self.line("ip ipsec policy group remove g")
        self.line("ip ipsec policy group set g name=h")
        self.assertEqual({row["group"] for row in self.listed() if row.get("group")}, {"default", "h"})

    def test_a_policy_in_front_of_its_template_waits_for_it(self):
        self.line("ip ipsec policy group add name=g")
        self.member()
        self.assertEqual(self.policy()["invalid"], "true")
        self.assertEqual([row for row in ipsec.read(ipsec.POLICY) if not row["template"]], [])
        self.line("ip ipsec policy add template=yes group=g src-address=10.0.0.0/8")
        self.assertEqual([row["src-address"] for row in ipsec.read(ipsec.POLICY) if not row["template"]], ["10.1.0.0/24"])

    def test_each_policy_that_waited_is_made_once(self):
        # The policies of a peer that is off may have the same networks, so nothing else would stop a second one.
        self.line("ip ipsec policy group add name=g")
        self.member()
        self.line("ip ipsec peer disable far")
        for _ in range(2):
            self.policy()
        self.policy("10.3.0.0/24")
        self.assertEqual([row["invalid"] for row in self.listed()[1:]], ["true"] * 3)
        self.line("ip ipsec policy add template=yes group=g src-address=10.1.0.0/16")
        made = [row["src-address"] for row in ipsec.read(ipsec.POLICY) if not row["template"]]
        self.assertEqual(made, ["10.1.0.0/24"] * 2)
        self.assertEqual([row["src-address"] for row in self.listed() if row.get("invalid") == "true"], ["10.3.0.0/24"])

    def test_the_usual_one_allows_every_proposal_while_nobody_changed_it(self):
        self.line("ip ipsec proposal add name=strong pfs-group=ecp384")
        self.member("default")
        self.assertEqual(self.policy(more="proposal=strong")["invalid"], "false")
        with self.assertRaisesRegex(ValueError, "with the proposal strong"):
            self.line("ip ipsec policy set 0 protocol=tcp")

    def test_a_policy_becomes_a_template_where_it_stands(self):
        self.member("default")
        self.policy()
        self.line("ip ipsec policy add template=yes comment=last")
        before = self.listed()[1]
        self.line("ip ipsec policy set 1 template=yes comment=was")
        row = self.listed()[1]
        self.assertEqual([row[key] for key in (".id", "template", "group", "src-address", "comment")],
                         [before[".id"], "true", "default", "10.1.0.0/24", "was"])
        self.assertNotIn("peer", ipsec.read(ipsec.POLICY)[1])

    def test_the_order_is_kept(self):
        for name in ("a", "b", "c"):
            self.line(f"ip ipsec policy add template=yes comment={name}")
        ids = {row.get("comment"): row[".id"] for row in self.listed()}
        self.line("ip ipsec policy move 3 1")
        self.line("ip ipsec policy move 0")
        # The one of every router stays the first.
        self.assertEqual([row.get("comment") for row in self.listed()], [None, "c", "a", "b"])
        self.assertEqual({row.get("comment"): row[".id"] for row in self.listed()}, ids)
        self.line("ip ipsec policy print")
        self.line("ip ipsec policy set 0 protocol=tcp")
        self.assertEqual(self.line("ip ipsec policy export terse").splitlines()[2:], [
            "/ip ipsec policy " + words for words in ("set 0 protocol=tcp", "add comment=c template=yes", "add comment=a template=yes",
                                                      "add comment=b template=yes")])
        self.assertIn("comment=a disabled=no dst-address=::/0 group=default", self.line("ip ipsec policy export terse verbose"))
        self.line("ip ipsec policy add template=yes comment=d place-before=1")
        self.assertEqual([row.get("comment") for row in self.listed()], [None, "d", "c", "a", "b"])

    def test_undo_brings_them_back(self):
        self.history()
        self.line("ip ipsec policy add template=yes src-address=10.0.0.0/8 comment=x")
        self.line("ip ipsec policy set 1 dst-address=10.2.0.0/16")
        self.line("ip ipsec policy disable 0")
        self.line("ip ipsec policy remove 1")
        for left in ("10.2.0.0/16", "10.2.0.0/16", "0.0.0.0/0"):
            self.line("undo")
            self.assertEqual(self.listed()[1]["dst-address"], left)
        self.assertEqual(self.listed()[0]["disabled"], "false")
        self.line("undo")
        self.assertEqual(len(self.listed()), 1)
        self.line("redo")
        self.assertEqual(self.listed()[1]["comment"], "x")


class OldGroups(unittest.TestCase):
    """Settings from before, when a policy group had one set of limits and held it itself."""

    def settings(self, groups, policies=(), group=None):
        ends = {"tunnel": True, "peer": "far"}
        return {"schema": 1, "enabled": True, "tables": {
            ipsec.PROFILE: [], ipsec.PROPOSAL: [{".id": "*0000000B", "name": "q", "encr-algorithms": "aes-256-gcm", "pfs-group": "ecp256",
                                                 "lifetime": "1h"}],
            ipsec.PEER: [{".id": "*0000000C", "name": "far", "address": "192.0.2.2"}],
            ipsec.IDENTITY: [{".id": "*0000000D", "peer": "far", "secret": KEY, **({"policy-template-group": group} if group else {})}],
            ipsec.GROUP: [{".id": f"*0000010{n}", **row} for n, row in enumerate(groups)],
            ipsec.POLICY: [{".id": f"*0000020{n}", **ends, **row} for n, row in enumerate(policies)]}}

    def templates(self, data):
        table = ipsec._index(data)[0]["tables"]
        self.assertEqual({key for row in table[ipsec.GROUP] for key in row}, {".id", "name"})
        # A second start changes nothing.
        self.assertEqual(ipsec._index(ipsec._index(data)[0])[0]["tables"], table)
        return [tuple(row[key] for key in ("group", "src-address", "dst-address", "proposal", "disabled"))
                for row in table[ipsec.POLICY] if row.get("template")]

    USUAL = ("default", "::/0", "::/0", "default", False)

    def test_a_new_router(self):
        self.assertEqual(self.templates(self.settings([])), [self.USUAL])

    def test_the_narrowed_one_is_the_only_one_that_is_enabled(self):
        policy = {"src-address": "10.1.0.0/24", "dst-address": "10.2.0.0/24"}
        for limits, expected in (({"src-address": "10.1.0.0/16"}, ("10.1.0.0/16", "0.0.0.0/0", "default")),
                                 ({"dst-address": "10.2.0.0/16,10.3.0.0/16"}, ("0.0.0.0/0", "10.2.0.0/16,10.3.0.0/16", "default")),
                                 ({"proposal": "default"}, ("::/0", "::/0", "default"))):
            with self.subTest(limits=limits):
                data = self.settings([{"name": "default", **limits}], [policy], "default")
                self.assertEqual(self.templates(data), [(*self.USUAL[:4], True), ("default", *expected, False)])
                for wrong in ({"src-address": "10.8.0.0/24", "dst-address": "10.9.0.0/24"}, {**policy, "proposal": "q"}):
                    if wrong.get("proposal") and "proposal" not in limits:
                        continue
                    after = ipsec._index(data)[0]
                    after["tables"][ipsec.POLICY].append({".id": "*00000300", **ipsec.DEFAULTS[ipsec.POLICY], "tunnel": True, "peer": "far", **wrong})
                    after["tables"][ipsec.POLICY] = [row for row in after["tables"][ipsec.POLICY] if row[".id"] != "*00000200"]
                    if limits == {"proposal": "default"} and "proposal" not in wrong:
                        ipsec._index(after)  # Its networks were never limited.
                    else:
                        with self.assertRaisesRegex(ValueError, "No enabled template"):
                            ipsec._index(after)

    def test_a_group_without_a_proposal_keeps_those_in_use(self):
        policies = [{"src-address": "10.1.0.0/24", "dst-address": "10.2.0.0/24", "proposal": "q"}]
        data = self.settings([{"name": "g", "src-address": "10.1.0.0/16"}, {"name": "empty"}], policies, "g")
        self.assertEqual(self.templates(data), [
            self.USUAL, ("g", "10.1.0.0/16", "0.0.0.0/0", "default", False), ("g", "10.1.0.0/16", "0.0.0.0/0", "q", False),
            ("empty", "::/0", "::/0", "default", False)])

    def test_a_group_that_allowed_nothing_still_does(self):
        data = self.settings([{"name": "g", "src-address": "10.1.0.0/16", "dst-address": "2001:db8::/32"}])
        self.assertEqual(self.templates(data), [self.USUAL, ("g", "::/0", "::/0", "default", True)])

    def test_the_entries_keep_their_identifiers(self):
        rows = ipsec._index(self.settings([{"name": "default"}, {"name": "g"}]))[0]["tables"][ipsec.POLICY]
        self.assertEqual([row[".id"] for row in rows], [ipsec.BUILT_IN_TEMPLATE, ipsec._template_id({".id": "*00000101"})])


class Pseudowires(unittest.TestCase):
    """The wires of /interface/vpls and the services of /routing/bgp/vpls."""

    def setUp(self):
        self.lack = None
        self.enterContext(patch.object(menus, "labelled", lambda: self.lack))
        self.store = menus.stores()["interface/vpls"]

    def test_what_a_wire_always_does_stays_out_of_the_backend(self):
        given = {"name": "w", "peer": "192.0.2.9", "cisco-static-id": "5", "pw-type": "raw-ethernet", "disable-running-check": "no", "arp": "proxy-arp"}
        self.assertEqual(sorted(self.store.attributes(given, list(given)).keys() & {"pw-type", "disable-running-check", "pw-control-word"}), [])
        self.assertIn("arp", self.store.attributes(given, list(given)))
        for key, value in (("pw-type", "vpls"), ("pw-control-word", "enabled"), ("disable-running-check", "yes")):
            with self.subTest(key), self.assertRaisesRegex(EngineError, f"^{key}={value} is not supported by OpenROS: "):
                self.store.prepare({key: value}, None, {key: value})

    def test_the_size_that_the_other_end_hears_of(self):
        """The port has an MTU, and the LDP message has one of its own."""
        row = {".id": "*1", "disabled": True, "name": "w", "bridge": "b", "remote-peer": "192.0.2.9", "vpls-id": 5}
        for given, expected in (({}, (1500, 1500)), ({"mtu": 1400}, (1400, 1500)), ({"mtu": 1600}, (1600, 1600)),
                                ({"mtu": "", "pw-l2mtu": ""}, (1500, 1500)), ({"mtu": 1500, "pw-l2mtu": 1600}, (1500, 1600))):
            kept = vpls.canonical({**row, **given})
            self.assertEqual((kept["mtu"], vpls.announced(kept)), expected, given)
        with self.assertRaises(ValueError):
            vpls.canonical({**row, "pw-l2mtu": 1400})  # FRR begins at 1500
        sent = []
        with patch.object(menus.wires, "call", lambda menu, verb, attrs: sent.append(attrs) or {".id": "*1"}):
            old = {**row, "mtu": 1500, "pw-l2mtu": 1500}
            for attrs, before in (({"mtu": "1600"}, old), ({"mtu": "1600", "pw-l2mtu": "1700"}, old), ({"mtu": "1600"}, {**old, "mtu": 1600, "pw-l2mtu": 1600}),
                                  ({"pw-l2mtu": ""}, {**old, "mtu": 1600, "pw-l2mtu": 1700}), ({"comment": "x"}, {**old, "mtu": 1600}), ({"mtu": "1400"}, old)):
                menus.wires.wire("set", attrs, before)
        self.assertEqual([attrs.get("pw-l2mtu") for attrs in sent], ["1500", "1700", None, "1500", None, None])

    def test_a_wire_lists_what_was_given(self):
        row = {"name": "w", "disabled": "true", "mtu": "1500", "pw-l2mtu": "1500", "_explicit": ("mtu",)}
        self.store.derive(row)
        self.assertEqual((row.get("mtu"), row.get("pw-l2mtu")), ("1500", None))
        with self.assertRaisesRegex(EngineError, "^vpls-id=1:1 is not supported by OpenROS: "):
            self.store.prepare({"vpls-id": "1:1"}, None, {"vpls-id": "1:1"})

    def test_a_wire_tells_that_it_waits_for_ldp(self):
        row = {"name": "w", "disabled": "false", "pw-type": "raw-ethernet", "_explicit": ()}
        self.lack = "there is no IPv4 instance in /mpls/ldp that works"
        with patch.object(self.store, "lack", lambda: self.lack):
            self.store.derive(row)
        self.assertEqual(row[".about"], f"Not in use: {self.lack}.")
        self.assertNotIn("pw-type", row)

    def test_the_arp_settings_of_a_wire(self):
        row = {".id": "*1", "disabled": True, "name": "w", "bridge": "b", "remote-peer": "192.0.2.9", "vpls-id": 5}
        self.assertEqual(vpls.canonical({**row, "arp": "", "arp-timeout": ""}).keys() & {"arp", "arp-timeout"}, set())
        self.assertEqual(vpls.canonical({**row, "arp": "disabled", "arp-timeout": "2m"})["arp-timeout"], "2m")
        for key, value, words in (("arp", "reply-only", "only answers"), ("arp", "maybe", "Invalid arp"), ("arp-timeout", "2m;id", "Invalid arp-timeout")):
            with self.subTest(value), self.assertRaisesRegex(ValueError, words):
                vpls.canonical({**row, key: value})

    def test_a_service_that_bgp_signals(self):
        store = menus.stores()["routing/bgp/vpls"]
        self.assertEqual(store.names["rd"], "route-distinguisher")
        with patch.object(menus.data, "call", lambda *args, **more: [{"disabled": True}]):
            self.assertIn("has no peer", menus.partnered())
        with patch.object(menus.data, "call", lambda *args, **more: [{"disabled": False}]):
            self.assertIsNone(menus.partnered())
        with patch.object(menus.data, "call", lambda *args, **more: [{"platform-labels": 1048575}]):
            size = menus.wires.bgp.DEFAULTS[menus.wires.bgp.SERVICE]["block-size"]
            row = {"block-size": size, "label-base": 1048575 - size, "block-offset": 1, "forwarding": 0}
            self.assertEqual((menus.service(row)["label-base"], menus.service(row)["inactive"]), (None, True))
            self.assertNotIn("label-base", menus.service({**row, "label-base": 5000, "forwarding": 1}))


class Sessions(unittest.TestCase):
    """What a connected user gets."""

    @staticmethod
    def session(name="ppp0", user="anna", address="10.0.0.9", service="pppoe", counted=(0, 0), secret=(), **profile):
        return {"user": user, "service": service, "interface": name, "menu": f"interface/{service}-server", "id": "*" + name, "ipv6": True,
                "address": address, "bytes": list(counted), "profile": profile, "secret": dict(secret)}

    def test_nothing_is_asked_for(self):
        self.assertFalse(any(follow.wanted([self.session()]).values()))

    def test_rates_lists_and_routes(self):
        asks = follow.wanted([self.session(
            secret={"routes": "10.1.0.0/24,10.2.0.0/24 10.0.0.7 5", "ipv6-routes": "2001:db8:1::/48 fe80::5 7,2001:db8:2::/48"},
            **{"rate-limit": "1M/2M", "address-list": "a,b", "interface-list": "users"})])
        self.assertEqual([(row["name"], row["target"], row["max-limit"]) for row in asks["queues"]],
                         [("<pppoe-anna>", "ppp0", "1000000/2000000")])
        self.assertEqual((asks["lists"], asks["members"], asks["ends"]),
                         ([["a", "10.0.0.9"], ["b", "10.0.0.9"]], [["users", "ppp0"]], []))
        self.assertEqual(asks["routes"], [["2001:db8:1::/48", "fe80::5", 7, "ppp0"], ["2001:db8:2::/48", "", 1, "ppp0"],
                                  ["10.1.0.0/24", "10.0.0.9", 1, "ppp0"], ["10.2.0.0/24", "10.0.0.7", 5, ""]])

    def test_users_who_share_an_interface_are_told_apart_by_address(self):
        asks = follow.wanted([self.session("", service="ovpn", **{"rate-limit": "8k", "interface-list": "users", "incoming-filter": "up"})])
        self.assertEqual([row["target"] for row in asks["queues"]], ["10.0.0.9"])
        self.assertEqual(asks["filters"], [{"chain": "ppp", "src-address": "10.0.0.9", "action": "jump", "jump-target": "up"}])

    def test_filters_and_queue_settings_of_a_profile(self):
        asks = follow.wanted([self.session(**{"incoming-filter": "up", "outgoing-filter": "down", "rate-limit": "1M/2M", "queue-type": "slow",
                                              "parent-queue": "all", "insert-queue-before": "first"})])
        self.assertEqual(asks["filters"], [{"chain": "ppp", "in-interface": "ppp0", "action": "jump", "jump-target": "up"},
                                           {"chain": "ppp", "out-interface": "ppp0", "action": "jump", "jump-target": "down"}])
        self.assertEqual({key: asks["queues"][0][key] for key in ("queue", "parent", "before")},
                         {"queue": "slow", "parent": "all", "before": "first"})

    def test_ipv6_of_a_session(self):
        profile = {"remote-ipv6-prefix-pool": "six", "remote-ipv6-prefix-reuse": True, "dhcpv6-pd-pool": "parts", "dhcpv6-lease-time": "1h"}
        asks = follow.wanted([self.session(**profile)])
        link = {"interface": "ppp0", "user": "pppoe-anna"}
        self.assertEqual(asks["prefixes"], [{**link, "pool": "six", "reuse": True}])
        self.assertEqual(asks["servers"], [{**link, "pool": "parts", "lease-time": "1h"}])
        # The prefix of the user comes before the pool, and a link without IPv6 gets neither.
        fixed = {"remote-ipv6-prefix": "2001:db8:9::/64"}
        self.assertEqual(follow.wanted([self.session(secret=fixed, **profile)])["prefixes"], [{**link, "prefix": "2001:db8:9::/64"}])
        asks = follow.wanted([{**self.session(secret=fixed, **profile), "ipv6": False}])
        self.assertEqual((asks["prefixes"], asks["servers"]), ([], []))

    def test_a_limit_of_bytes_ends_the_session(self):
        for counted, over in (((99, 0), False), ((100, 0), True), ((0, 10 ** 9), False)):
            with self.subTest(counted=counted):
                ends = follow.wanted([self.session(counted=counted, secret={"limit-bytes-in": 100, "limit-bytes-out": 0})])["ends"]
                self.assertEqual(bool(ends), over)

    def test_with_one_session_for_a_user_the_first_stays(self):
        first, second, other = (self.session("ppp1", **{"only-one": "yes"}), self.session("ppp0", **{"only-one": "yes"}),
                                self.session("ppp2", "bob", "10.0.0.8", **{"only-one": "yes"}))
        ends = follow.wanted([second, first, other], [follow.key(first)])["ends"]
        self.assertEqual([row["interface"] for row in ends], ["ppp0"])

    def test_the_links_are_members_of_their_interface_list(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "ppp0").mkdir()
        (root / "state").write_text(json.dumps({"members": [["users", "ppp0"], ["users", "ppp9"]]}))
        with patch.object(follow, "SYS", root), patch.object(follow, "STATE", root / "state"), patch.object(provider, "ETC", root):
            found = detect.members({detect.MEMBER: [{".id": "*1", "list": "users", "interface": "ether2"}]})
        self.assertEqual([(row["list"], row["interface"], bool(row.get("dynamic"))) for row in found],
                         [("users", "ether2", False), ("users", "ppp0", True)])


class Prefixes(unittest.TestCase):
    """The IPv6 prefixes that the links of a profile take from a pool."""

    BLOCKS = {"six": (ipaddress.IPv6Network("2001:db8:100::/62"), 64)}

    def choose(self, wanted, before=None, taken=None):
        return prefixes._choose(wanted, before or {"links": [], "former": {}}, self.BLOCKS, taken or {})

    @staticmethod
    def link(name, user, **more):
        return {"interface": name, "user": user, "pool": "six", **more}

    def test_each_link_has_a_part_of_its_own(self):
        busy = {"six": [ipaddress.IPv6Network("2001:db8:100::/64")]}
        links = self.choose([self.link("ppp0", "anna"), self.link("ppp1", "bob"), {"interface": "ppp2", "user": "carl", "prefix": "2001:db8:9::/64"}],
                            taken=busy)[0]
        self.assertEqual([row["prefix"] for row in links], ["2001:db8:100:1::/64", "2001:db8:100:2::/64", "2001:db8:9::/64"])
        self.assertEqual([row["pool"] for row in links], ["six", "six", ""])

    def test_a_link_keeps_its_part_and_a_full_pool_has_none(self):
        before = {"links": [self.link("ppp1", "bob", prefix="2001:db8:100:3::/64")], "former": {}}
        links = self.choose([self.link("ppp1", "bob")] + [self.link(f"ppp{n}", f"u{n}") for n in range(2, 7)], before)[0]
        self.assertEqual(links[0]["prefix"], "2001:db8:100:3::/64")
        self.assertEqual(len({row["prefix"] for row in links}), 4)

    def test_reuse_gives_a_user_the_part_of_the_last_session(self):
        first, former = self.choose([self.link("ppp0", "anna", reuse=True), self.link("ppp1", "bob", reuse=True)])
        again = self.choose([self.link("ppp4", "bob", reuse=True)], {"links": [], "former": former})[0]
        self.assertEqual(again[0]["prefix"], first[1]["prefix"])
        # Another user has it by now.
        self.assertNotEqual(self.choose([self.link("ppp4", "bob", reuse=True)], {"links": [], "former": former},
                                        {"six": [ipaddress.IPv6Network(first[1]["prefix"])]})[0][0]["prefix"], first[1]["prefix"])


class AssignedServers(unittest.TestCase):
    """The DNS servers that the other end of a tunnel assigns."""

    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory())) / "dns"
        self.enterContext(patch.object(ipsec_dns, "FOLDER", self.folder))
        self.enterContext(patch.object(ike, "_owned", os.getpid))

    def event(self, verb, way="yes", number=1, **servers):
        ipsec_dns.event(way, "policy-0123ABCD", {"PLUTO_VERB": verb, "PLUTO_UNIQUEID": str(number), **servers})

    def test_they_count_while_the_tunnel_is_up(self):
        self.event("up-client", PLUTO_DNS4_1="192.0.2.1", PLUTO_DNS4_2="192.0.2.2")
        self.event("up-client", "exclusively", 2, PLUTO_DNS4_1="192.0.2.3")
        self.assertEqual(ipsec_dns.learned(), (["192.0.2.3"], ["192.0.2.1", "192.0.2.2"]))
        self.event("down-client", "exclusively", 2, PLUTO_DNS4_1="192.0.2.3")
        self.assertEqual(ipsec_dns.learned(), ([], ["192.0.2.1", "192.0.2.2"]))

    def test_those_of_a_daemon_that_is_gone_do_not_count(self):
        self.event("up-client", PLUTO_DNS4_1="192.0.2.1")
        with patch.object(ipsec_dns, "_process", return_value="1.1"):
            self.assertEqual(ipsec_dns.learned(), ([], []))

    def test_only_addresses_of_servers_are_taken(self):
        self.event("up-client", PLUTO_DNS4_1="127.0.0.1", PLUTO_DNS4_2="x; id", PLUTO_DNS4_3="224.0.0.1")
        self.assertEqual(ipsec_dns.learned(), ([], []))

    def test_the_line_for_the_shell_has_nothing_from_outside(self):
        self.assertTrue(ipsec_dns.command("yes", "policy-0123ABCD").endswith(" yes policy-0123ABCD"))
        for words in (("yes; id", "policy-0123ABCD"), ("yes", "policy-0123ABCD; id"), ("no", "policy-0123ABCD"), ("yes", "../x")):
            with self.subTest(words=words), self.assertRaises(ValueError):
                ipsec_dns.command(*words)


class Sealed(unittest.TestCase):
    """Tunnels with an ipsec-secret of their own."""

    def item(self, remote="192.0.2.2", secret=KEY, **more):
        return {"secret": secret, "remote": remote, "protocols": ["gre"], "port": "any", "local": "192.0.2.1", **more}

    def sealed(self, tunnels):
        return ipsec._sealed(ipsec._asked({"tunnels": tunnels})[0])

    def test_a_tunnel_brings_a_peer_an_identity_and_a_policy(self):
        rows = self.sealed({"ip": {"gre1": self.item()}})
        peer, identity, policy = (rows[path][0] for path in (ipsec.PEER, ipsec.IDENTITY, ipsec.POLICY))
        self.assertEqual((peer["name"], peer["address"], peer["local-address"], peer["passive"]), ("gre1", "192.0.2.2", "192.0.2.1", False))
        self.assertEqual((policy["src-address"], policy["dst-address"], policy["protocol"], policy["tunnel"]),
                         ("192.0.2.1/32", "192.0.2.2/32", "gre", False))
        self.assertEqual((identity["peer"], identity["secret"]), ("gre1", KEY))
        self.assertTrue(all(row["dynamic"] for table in rows.values() for row in table))

    def test_tunnels_between_the_same_ends_share_a_peer(self):
        both = {"ip": {"gre1": self.item()}, "eoip": {"eo1": self.item(protocols=["gre"])}}
        rows = self.sealed(both)
        self.assertEqual([len(rows[path]) for path in (ipsec.PEER, ipsec.IDENTITY, ipsec.POLICY)], [1, 1, 1])
        both["eoip"]["eo1"]["secret"] = KEY[::-1]
        with self.assertRaisesRegex(ValueError, "same ipsec-secret") as caught:
            self.sealed(both)
        self.assertNotIn(KEY[::-1], str(caught.exception))

    def test_a_server_for_any_client_waits_for_them(self):
        item = {"secret": KEY, "remote": "", "protocols": ["udp"], "port": "1701"}
        rows = self.sealed({"l2tp": {"l2tp-in-server": item}})
        peer, policy = rows[ipsec.PEER][0], rows[ipsec.POLICY][0]
        self.assertEqual((peer["address"], peer["passive"]), (ipsec.ANYONE, True))
        self.assertEqual((policy["dst-address"], policy["src-port"]), (ipsec.ANYONE, "1701"))
        self.assertEqual(policy.get("dst-port", "any"), "any")

    def test_a_server_can_take_clients_without_ipsec_too(self):
        server = {"secret": KEY, "remote": "", "protocols": ["udp"], "port": "1701"}
        client = {**server, "remote": "192.0.2.2", "local": "192.0.2.1"}
        for more, dropped in (({}, 2), ({"optional": True}, 1)):
            tunnels = {"l2tp": {"l2tp-in-server": {**server, **more}, "l21": client}}
            ipsec._check_tunnels(tunnels)
            rows = self.sealed(tunnels)
            index = {ipsec.PEER: {row["name"]: row for row in rows[ipsec.PEER]}, ipsec.IDENTITY: {row["peer"]: row for row in rows[ipsec.IDENTITY]},
                     ipsec.POLICY: {row[".id"]: row for row in rows[ipsec.POLICY]}}
            done = []
            with self.subTest(**more), tempfile.TemporaryDirectory() as folder, patch.object(ike, "RUN", Path(folder)), \
                    patch.object(ike.net, "command", side_effect=lambda *args, stdin="", **_: done.append(stdin) or '{"nftables": []}'):
                with patch.object(ipsec, "_translation", return_value=[]):
                    ike.protect(ipsec._guarded({"enabled": True, "tunnels": tunnels}, index))
                rules = [line for line in done[-1].splitlines() if line.startswith(f"add rule inet {ike.TABLE} input ")]
                self.assertEqual(len([line for line in rules if "dport 1701 counter drop" in line or "sport 1701 counter drop" in line]), dropped)
                # What came inside IPsec passes either way.
                self.assertEqual(len([line for line in rules if "1701 ipsec in reqid" in line]), 2)

    def test_what_a_tunnel_may_ask_for(self):
        ipsec._check_tunnels({"ip": {"gre1": self.item(), "gre1~": self.item()}})
        for name, change in (("gre 1", {}), ("gre1", {"secret": "short"}), ("gre1", {"secret": " " * 40}), ("gre1", {"protocols": ["tcp; x"]}),
                             ("gre1", {"port": "0x"}), ("gre1", {"more": 1}), ("gre1", {"optional": "no"})):
            with self.subTest(name=name, change=change), self.assertRaises(ValueError):
                ipsec._check_tunnels({"ip": {name: {**self.item(), **change}}})

    def test_a_tunnel_that_moves_is_protected_at_both_places(self):
        before, after = {"gre1": self.item()}, {"gre1": self.item("192.0.2.3")}
        self.assertEqual(set(ipsec.moving(before, after)), {"gre1", "gre1~"})
        self.assertEqual(set(ipsec.moving(before, before)), {"gre1"})


class WhoseKey(Console):
    """Which pre-shared key the daemon finds. It takes the one that fits the other end best, and then the one that fits this end."""

    R, L1, L2 = "192.0.2.9", "192.0.2.1", "192.0.2.2"

    def settings(self, *peers, server=None, tunnels=None):
        rows = {ipsec.PEER: [], ipsec.IDENTITY: [], ipsec.POLICY: []}
        for number, (name, peer, identity) in enumerate(peers, 1):
            rows[ipsec.PEER].append({".id": f"*0000001{number}", "name": name, "address": self.R, "exchange-mode": "ike2", **peer})
            rows[ipsec.IDENTITY].append({".id": f"*0000002{number}", "peer": name, "secret": f"{number}" * 40, **identity})
            rows[ipsec.POLICY].append({".id": f"*0000003{number}", "peer": name, "src-address": f"10.{number}.0.0/24", "dst-address": f"10.{number}.1.0/24",
                                       "tunnel": True})
        asked = {"ip": tunnels or {}}
        if server is not None:
            asked["l2tp"] = {"l2tp-in-server": {"secret": KEY, "remote": "", "protocols": ["udp"], "port": "1701", **server}}
        base = ipsec._upgrade({"schema": 1, "enabled": True, "tables": {}})
        return ipsec._index({**base, "tables": {**base["tables"], **{path: base["tables"][path] + rows[path] for path in rows}},
                             "tunnels": {kind: table for kind, table in asked.items() if table}})[0]

    def keys(self, data):
        """{name of the peer: owners of its key}, as the file for the daemon has them."""
        text = ipsec._render(data)
        names_of = {ipsec._name(row): name for name, row in ipsec.validate_settings(data)[ipsec.PEER].items()}
        return {names_of[match[1]]: re.findall(r"id-\d+ = (\S+)", match[2]) for match in re.finditer(r"ike-(openros-\w+) \{(.*?)\}", text, re.S)}

    def found(self, data, here, there):
        """What the daemon does with these owners. The numbers only have to be in this order."""
        def fits(owners, end):
            return max((2 if owner == end else 1 if owner == "%any" else 0 for owner in owners), default=1)
        scores = {name: (fits(owners, there), fits(owners, here)) for name, owners in self.keys(data).items()}
        best = max(scores.values())
        winners = [name for name, score in scores.items() if score == best]
        self.assertEqual(len(winners), 1, scores)
        return winners[0]

    def test_a_client_at_the_address_of_a_peer(self):
        data = self.settings(("site", {"local-address": self.L1}, {}), server={})
        # The peer has only one end of this router. For the others it is a client of the server like all the rest.
        self.assertEqual([self.found(data, *ends) for ends in ((self.L1, self.R), (self.L2, self.R), (self.L1, "203.0.113.5"), (self.L2, "203.0.113.5"))],
                         ["site", "l2tp-in-server", "l2tp-in-server", "l2tp-in-server"])

    def test_a_name_tells_a_peer_apart(self):
        data = self.settings(("site", {}, {"my-id": "fqdn:hq.example.org"}), server={})
        self.assertEqual([self.found(data, *ends) for ends in (("@hq.example.org", self.R), (self.L1, self.R))], ["site", "l2tp-in-server"])

    def test_a_peer_without_an_end_of_its_own_keeps_its_address(self):
        data = self.settings(("site", {}, {}), server={})
        self.assertEqual([self.found(data, *ends) for ends in ((self.L1, self.R), (self.L1, "203.0.113.5"))], ["site", "l2tp-in-server"])

    def test_a_server_with_an_address_of_its_own(self):
        data = self.settings(("site", {"local-address": self.L1}, {}), server={"local": self.L2})
        self.assertEqual([self.found(data, *ends) for ends in ((self.L1, self.R), (self.L2, self.R), (self.L2, "203.0.113.5"))],
                         ["site", "l2tp-in-server", "l2tp-in-server"])

    def test_ikev1_looks_for_addresses_only(self):
        # The names come after the key was needed, so a key for names alone would never be found.
        data = self.settings(("old", {"exchange-mode": "main", "local-address": self.L1}, {"my-id": "fqdn:hq.example.org", "remote-id": "fqdn:b.example.org"}),
                             server={})
        self.assertEqual([self.found(data, *ends) for ends in ((self.L1, self.R), (self.L2, self.R))], ["old", "l2tp-in-server"])

    def test_a_peer_that_is_off_has_no_part(self):
        data = self.settings(("site", {"local-address": self.L1, "disabled": True}, {}), server={})
        self.assertEqual(self.keys(data), {"l2tp-in-server": ["%any"]})

    def test_the_server_tells_whom_it_cannot_serve(self):
        def note(peer, identity, server={}):
            ipsec.STATE.write_text(json.dumps(self.settings(("site", peer, identity), server=server)))
            row = next(row for row in ipsec.read(ipsec.PEER) if row["name"] == "l2tp-in-server")
            return menus.notes(row)
        self.assertIn(f"Clients at {self.R} get the key of site. To tell them apart, set local-address", note({}, {}))
        self.assertIn(f"at {self.R} that call {self.L1} get the key of site. To tell them apart, set a name as my-id", note({"local-address": self.L1}, {}))
        self.assertIsNone(note({"local-address": self.L1}, {}, {"local": self.L2}))
        self.assertIsNone(note({}, {"my-id": "fqdn:hq.example.org"}))
        # An IKEv1 peer has the clients at its address on every router.
        self.assertIsNone(note({"exchange-mode": "main"}, {}))

    def test_two_keys_for_one_known_address(self):
        gre = {"secret": KEY, "remote": self.R, "protocols": ["gre"], "port": "any"}
        site = ("site", {"local-address": self.L1}, {})
        fine = self.settings(site, tunnels={"gre1": {**gre, "local": self.L2}})
        self.assertEqual(ipsec._alike(fine), set())
        self.assertEqual([self.found(fine, *ends) for ends in ((self.L1, self.R), (self.L2, self.R))], ["site", "gre1"])
        wrong = self.settings(site, tunnels={"gre1": gre})
        alone = self.settings(site)
        with self.assertRaisesRegex(ValueError, "site and gre1 have the address 192.0.2.9 and a key each") as caught:
            ipsec._commit(alone, wrong)
        self.assertNotIn(KEY, str(caught.exception))
        # What an older release accepted does not stop another change, and the settings still load.
        ipsec._commit(wrong, {**wrong, "cookie-threshold": 21})
        ipsec._commit(wrong, alone)


class Protected(Console):
    """L2TP with an ipsec-secret, on the settings of IPsec. No daemon runs."""

    def test_the_history_gets_the_secret_of_the_server_and_of_a_client(self):
        rows = {routing.SERVER: [{".id": "*1", "ipsec-secret": KEY}], routing.CLIENT: [{".id": "*1"}, {".id": "*2", "ipsec-secret": KEY[::-1]}]}
        with patch.object(routing.DB, "load", lambda: rows):
            # The settings of the server have no number.
            self.assertEqual(routing.secret_of(routing.SERVER, ""), KEY)
            self.assertEqual([routing.secret_of(routing.CLIENT, ident) for ident in ("*1", "*2", "*3")], [None, KEY[::-1], None])

    def job(self, path, **more):
        row = {".id": "*1", **routing.DEFAULTS[path], "use-ipsec": True, "ipsec-secret": KEY, **more}
        if path == routing.CLIENT:
            row = {"name": "lc", "user": "anna", "password": SECRET, **row}
        tables = {routing.SERVER: [{**routing.DEFAULTS[routing.SERVER], ".id": "*0"}], routing.CLIENT: [], routing.SECRET: []}
        tables[path] = [row]
        return tables, next(iter(routing._jobs(tables)), None)

    def test_a_server_needs_no_addresses_of_its_clients(self):
        tables, job = self.job(routing.SERVER, enabled=True, **{"local-address": "10.9.0.1"})
        self.assertEqual(job[2:], ("", "", None))
        routing._seal([job])
        self.assertEqual([row["name"] for row in ipsec.read(ipsec.PEER)], ["l2tp-in-server"])
        self.assertNotIn(KEY, json.dumps([ipsec.read(path) for path in (ipsec.PEER, ipsec.IDENTITY, ipsec.POLICY)]))
        routing._seal([])
        self.assertEqual(ipsec.read(ipsec.PEER), [])

    def test_a_server_and_several_clients_are_sealed_side_by_side(self):
        server = self.job(routing.SERVER, enabled=True)[1]
        clients = [self.job(routing.CLIENT, disabled=False, name=name, **{"connect-to": there, "src-address": "192.0.2.1"})[1]
                   for name, there in (("one", "192.0.2.2"), ("two", "192.0.2.3"))]
        plain = self.job(routing.CLIENT, disabled=False, name="plain", **{"connect-to": "192.0.2.4", "use-ipsec": False})[1]
        routing._seal([server, *clients, plain])
        self.assertEqual({row["name"] for row in ipsec.read(ipsec.PEER)}, {"l2tp-in-server", "one", "two"})
        routing._seal([clients[1]])
        self.assertEqual([row["name"] for row in ipsec.read(ipsec.PEER)], ["two"])

    def test_without_a_secret_the_addresses_are_needed(self):
        for path, more in ((routing.SERVER, {"enabled": True, "local-address": "10.9.0.1"}),
                           (routing.CLIENT, {"disabled": False, "name": "a", "connect-to": "192.0.2.2"})):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.job(path, **more, **{"ipsec-secret": ""})
            # Without IPsec it takes neither.
            self.assertEqual(self.job(path, **more, **{"ipsec-secret": "", "use-ipsec": False})[1][0], path)

    def test_nothing_starts_while_ipsec_does_not_run(self):
        job = self.job(routing.CLIENT, disabled=False, **{"connect-to": "192.0.2.2", "src-address": "192.0.2.1"})[1]
        routing._seal([job])
        with self.assertRaisesRegex(ValueError, "IPsec does not run"):
            routing._reqid(*job[:4])
        job[1]["use-ipsec"] = False
        self.assertIsNone(routing._reqid(*job[:4]))

    def test_who_calls_from_the_port_of_the_server(self):
        clients = [{".id": f"*{n}", "disabled": False, **more} for n, more in ((1, {"random-source-port": True}), (2, {}), (3, {}))]
        def fixed(*jobs):
            return [routing._fixed(job, jobs) for job in jobs]
        jobs = [(routing.CLIENT, row, "", "", None) for row in clients]
        self.assertEqual(fixed(*jobs), [False, True, False])
        self.assertEqual(fixed((routing.SERVER, {".id": "*0"}, "", "", None), *jobs), [True, False, False, False])

    def test_a_client_follows_the_way_to_its_server(self):
        done, ways = [], {}
        def source(dst):
            if "src" not in ways:
                raise routing.NoWay("no way")
            return ways["src"], 1500
        def start(job, jobs):
            job = routing._placed(job)
            done.append("start")
            ways["owner"] = {"src": job[2], "dst": job[3], "port": 1701}
        def stop(path, row, others=()):
            done.append("stop")
            ways["owner"] = None
        tables, job = self.job(routing.CLIENT, disabled=False, **{"connect-to": "192.0.2.2"})
        routing.DB.path.write_text("{}")
        folder = self.root / "l2tp/1"
        folder.mkdir(parents=True)
        for attribute, value in (("_way", source), ("_start", start), ("_stop", stop), ("_owned", lambda folder: ways.get("owner")),
                                 ("RUN", self.root / "l2tp"), ("_silent", lambda row, folder: ways.get("silent", False)),
                                 ("profile_lines", lambda *args, **more: ["idle 60"] if ways.get("profile") else [])):
            self.enterContext(patch.object(routing, attribute, value))
        self.enterContext(patch.object(routing.DB, "load", lambda: tables))
        (folder / routing.OPTIONS).write_text("")
        def look(**change):
            del done[:]
            ways.update(change)
            routing.follow()
            return done[:]
        self.assertEqual(look(), [])
        self.assertEqual(look(src="192.0.2.1"), ["start"])
        self.assertEqual(look(), [])
        self.assertEqual(look(src="192.0.2.77"), ["stop", "start"])
        # A changed profile counts from the next call on.
        self.assertEqual(look(profile=True), [])
        self.assertIn("idle 60", (folder / routing.OPTIONS).read_text())
        # A server that ends the calls and keeps the tunnel is called anew.
        self.assertEqual(look(silent=True), ["stop", "start"])
        ways["silent"] = False
        # The program itself calls again when the same way is back.
        del ways["src"]
        self.assertEqual(look(), [])

    def test_a_link_has_the_name_of_its_entry(self):
        row = {".id": "*A1", "name": "office"}
        self.assertEqual(routing._interface(row), "office")
        for name in ("ppp3", "a name with words", "more-than-15-letters", "lo"):
            self.assertEqual(routing._interface({**row, "name": name}), "orlta1", name)

    def test_what_fits_into_a_tunnel(self):
        tables, job = self.job(routing.CLIENT, disabled=False, **{"connect-to": "192.0.2.2", "max-mtu": 1500, "max-mru": 1300})
        for sealed, wanted in ((True, ("mtu 1360", "mru 1300")), (False, ("mtu 1460", "mru 1300"))):
            with self.subTest(sealed=sealed), patch.object(routing, "_way", lambda dst: ("192.0.2.1", 1500)), \
                    patch.object(routing, "profile_lines", lambda *args, **more: []):
                text = routing._options(routing.CLIENT, {**job[1], "use-ipsec": sealed}, "192.0.2.2").splitlines()
                self.assertTrue(set(wanted) <= set(text))
                self.assertIn("ifname lc", text)

    def test_plain_traffic_is_dropped(self):
        sent = []
        def command(*args, stdin=None, **more):
            sent.append(stdin)
            return '{"nftables": []}'
        with patch.object(network, "command", command):
            routing._guard(routing.TABLE, "", "", 77)
        text = sent[-1]
        self.assertIn("input meta nfproto ipv4 udp dport 1701 ipsec in reqid 77 return", text)
        self.assertIn("input meta nfproto ipv4 udp dport 1701 counter drop", text)
        # What this router only forwards is not its own L2TP.
        self.assertIn("postrouting meta nfproto ipv4 fib saddr type local udp sport 1701 counter drop", text)
        self.assertNotIn(routing.DUMMY, text)
        with patch.object(network, "command", command):
            routing._guard(routing.TABLE + "_1", "192.0.2.1", "192.0.2.2", 77, 50123)
        self.assertIn(f"add rule inet {routing.TABLE}_1 input ip daddr 192.0.2.1 udp dport 50123 counter drop", sent[-1])

    def started(self, **more):
        """What a server with these settings gives to nftables, to the routes and to its daemon."""
        done = {"commands": []}
        def command(*args, stdin=None, **options):
            done["commands"].append(args)
            done["rules"] = stdin or done.get("rules")
            return '{"nftables": []}'
        tables, job = self.job(routing.SERVER, enabled=True, **{"local-address": "10.9.0.1", **more})
        run = self.root / "l2tp"
        for attribute, value in (("RUN", run), ("_server_accounts", lambda row: None), ("_reqid", lambda path, row, *ends: 77 if row["use-ipsec"] else None),
                                 ("_seal", lambda *args: None), ("BIN", Path(sys.executable))):
            self.enterContext(patch.object(routing, attribute, value))
        # The daemon is not there, so the start ends after everything was prepared for it.
        with patch.object(network, "command", command), patch.object(routing.subprocess, "Popen", side_effect=lambda *args, **options: done.update(
                conf=(run / "server" / routing.CONF).read_text(), before=done["commands"][:], rules=done["rules"]) or self.fail_start()), \
                patch.object(Path, "is_file", lambda self: True), self.assertRaisesRegex(ValueError, "no daemon here"), \
                patch.object(Path, "lstat", lambda self: types.SimpleNamespace(st_mode=0o40700, st_uid=0)):
            routing._start(job, [job])
        return done

    def fail_start(self):
        raise ValueError("no daemon here")

    def test_a_server_answers_from_the_address_that_was_called(self):
        done = self.started()
        rules = done["rules"].splitlines()
        self.assertIn(f"listen-addr = {routing.DUMMY}", done["conf"])
        self.assertIn(("ip", "-4", "route", "replace", "local", routing.DUMMY + "/32", "dev", "lo", "table", "local"), done["before"])
        # Afterwards the address is gone again.
        self.assertIn(("ip", "-4", "route", "del", "local", routing.DUMMY + "/32", "dev", "lo", "table", "local"), done["commands"])
        found = {line.split()[4]: line for line in rules if line.startswith("add rule")}
        self.assertRegex(found["called"], r"udp dport 1701 fib daddr type local ipsec in reqid 77 dnat ip to 192\.0\.0\.8$")
        # What was not decrypted for this server is never brought to the daemon, and nothing leaves with its address.
        self.assertTrue(all("ipsec in reqid 77" in line for line in rules if "dnat ip to" in line or "zone set" in line and "daddr mod" in line))
        for chain in ("shown", "postrouting"):
            self.assertTrue(found[chain].endswith("counter drop") and routing.DUMMY in found[chain], chain)
        # The rules of the administrator are between these: 0 for filter, -150 for mangle, -300 for raw.
        at = {line.split()[4]: int(line.split("priority ")[1].split(";")[0]) for line in rules if line.startswith("add chain") and "priority" in line}
        self.assertTrue(at["apart"] < -310 and at["shown"] < -150 and at["taken"] > 100 and at["pause"] < -310 and -200 < at["answer"] < -150)

    def test_a_server_that_takes_plain_clients_too(self):
        for more in ({"require-ipsec": False}, {"use-ipsec": False}):
            with self.subTest(more=more):
                rules = self.started(**more)["rules"]
                self.assertIn(f"udp dport 1701 fib daddr type local dnat ip to {routing.DUMMY}", rules)
                self.assertNotIn("reqid", rules)

    def test_a_server_with_an_address_of_its_own_listens_there(self):
        done = self.started(**{"listen-address": "192.0.2.1"})
        self.assertIn("listen-addr = 192.0.2.1", done["conf"])
        self.assertNotIn(routing.DUMMY, done["rules"])
        self.assertNotIn("replace", [word for args in done["before"] for word in args])

    def test_the_list_of_connections_has_the_address_that_was_called(self):
        import openros_conntrack as conntrack
        self.assertEqual(conntrack.LISTENER, routing.DUMMY)
        row = conntrack.parse("ipv4 2 udp 17 179 src=192.0.2.9 dst=192.0.2.1 sport=1701 dport=1701 src=192.0.0.8 dst=192.0.2.9 "
                              "sport=1701 dport=1701 [ASSURED] mark=0 zone=54459 use=1 id=9")
        self.assertEqual((row["dst-address"], row["reply-src-address"], row["dstnat"]), ("192.0.2.1", "192.0.2.1", False))


class Ethernet(unittest.TestCase):
    """Cookies and the header of an L2TPv3 Ethernet session."""

    def row(self, **more):
        return {".id": "*1", **l2tp.DEFAULTS[l2tp.MENU], "name": "le1", "interface": "ether1", "local-address": "192.0.2.1",
                "connect-to": "192.0.2.2", "local-tunnel-id": 1, "remote-tunnel-id": 2, "local-session-id": 3, "remote-session-id": 4, **more}

    def args(self, **more):
        row = self.row(**more)
        l2tp._validate({l2tp.MENU: [row]})
        words = list(map(str, l2tp._session_args(row)))
        return dict(zip(words[::2], words[1::2]))

    def test_a_session_of_an_older_release_keeps_its_header(self):
        self.assertEqual(self.args()["l2spec_type"], "default")
        self.assertNotIn("cookie", self.args())
        self.assertEqual(self.args(**{"use-l2-specific-sublayer": False})["l2spec_type"], "none")

    def test_cookies(self):
        cookies = {"cookie-length": "4-bytes", "send-cookie": "0A0B0C0D", "peer-cookie": "01020304"}
        args = self.args(**cookies)
        self.assertEqual((args["cookie"], args["peer_cookie"]), ("0a0b0c0d", "01020304"))
        self.assertNotIn("cookie", self.args(**{**cookies, "cookie-length": "0"}))
        for change in ({"cookie-length": "8-bytes"}, {"cookie-length": "5"}, {"send-cookie": "0a0b"}, {"peer-cookie": ""}, {"send-cookie": "0a0b0c0x"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.args(**{**cookies, **change})

    def test_the_address_of_the_interface(self):
        self.args(**{"mac-address": "02:00:00:00:00:01"})
        for text in ("01:00:00:00:00:01", "00:00:00:00:00:00", "02:00:00:00:00", "02:00:00:00:00:01 up"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.args(**{"mac-address": text})


class History(Console):
    def kept(self, name):
        return next(row for row in access._load()["tables"][access.SECRET] if row["name"] == name)

    def test_undo_and_redo_of_a_caller_id(self):
        self.history()
        self.line(f"ppp secret add name=anna password={SECRET} service=pppoe caller-id=02:00:00:00:00:01")
        self.line("ppp secret set anna caller-id=02:00:00:00:00:02")
        journal.undo()
        self.assertEqual(self.kept("anna")["caller-id"], "02:00:00:00:00:01")
        journal.redo()
        self.assertEqual(self.kept("anna")["caller-id"], "02:00:00:00:00:02")

    def test_a_secret_comes_back_and_is_never_shown(self):
        self.history()
        self.line("ip ipsec peer add name=west address=192.0.2.9/32")
        self.line(f"ip ipsec identity add peer=west secret={KEY}")
        self.line("ip ipsec identity remove 0")
        journal.undo()
        self.assertEqual([row["secret"] for row in json.loads(ipsec.STATE.read_text())["tables"][ipsec.IDENTITY]], [KEY])
        self.assertNotIn(KEY, self.line("ip ipsec identity export") + self.line("ip ipsec identity print detail"))


class Refusals(Console):
    def test_a_refusal_says_why(self):
        for line, words in (("ppp profile add name=x bridge=br1", "pppd"), ("ip ipsec settings set interim-update=1m", "RADIUS"),
                            ("ip ipsec identity add username=u", "no plug-in for EAP")):
            with self.subTest(line=line), self.assertRaises(ValueError) as caught:
                self.line(line)
            self.assertNotIn("not supported by OpenROS yet", str(caught.exception))

    def test_every_reason_is_a_short_sentence_without_a_promise(self):
        for menu, reasons in menus.data.WHY.items():
            for key, text in reasons.items():
                with self.subTest(menu=menu, key=key):
                    self.assertTrue(text.strip())
                    self.assertNotIn(" yet", text)

    def test_the_threshold_for_cookies(self):
        self.history()
        self.line("ip ipsec settings set ddos-cookie-threshold=40")
        self.assertEqual(ipsec._cookies(json.loads(ipsec.STATE.read_text())), 40)
        self.assertIn("ddos-cookie-threshold=40", self.line("ip ipsec settings export"))
        journal.undo()
        self.assertEqual(ipsec._cookies(json.loads(ipsec.STATE.read_text())), 20)
        # The daemon takes 0 as never.
        with self.assertRaises(ValueError):
            self.line("ip ipsec settings set ddos-cookie-threshold=0")


class Accounts(unittest.TestCase):
    def test_the_caller_of_a_session_with_other_tunnels_around(self):
        # ip lists all tunnels, whichever one is asked for.
        tunnels = "".join(f"Tunnel {number}, encap UDP\n  From 192.0.2.1 to {there}\n  Peer tunnel 9\n" for number, there in
                          ((71, "198.51.100.7"), (7, "198.51.100.8"), (17, "198.51.100.9")))
        for line, wanted in (("pppd\0pppol2tp_tunnel_id\x007\0", "198.51.100.8"), ("pppd\0pppol2tp_tunnel_id\x0017\0", "198.51.100.9"),
                             ("pppd\0pppol2tp_tunnel_id\x005\0", ""), ("pppd\0remotenumber\x00198.51.100.8\0", "")):
            with self.subTest(line=line), patch.object(access.storage, "_read", return_value=line.encode()), \
                    patch.object(network, "command", return_value=tunnels):
                self.assertEqual(access.caller(("l2tp", 1)), wanted)
        with patch.object(access.storage, "_read", return_value=b"pppd\0remotenumber\x0002:00:00:0a:00:01\0"):
            self.assertEqual(access.caller(("pppoe", 1)), "02:00:00:0A:00:01")

    def test_a_call_from_elsewhere_is_ended(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "logger").write_text("#!/bin/sh\n")
        (root / "logger").chmod(0o755)
        script = ROOT / "rootfs/usr/local/bin/openros-ppp-caller"
        for number, over in (("02:00:00:0a:00:01", False), ("02:00:00:0a:00:02", True), ("", True)):
            with self.subTest(number=number):
                link = subprocess.Popen(["sleep", "20"])
                try:
                    subprocess.run(["sh", str(script)], check=True, timeout=10, env={
                        "PATH": f"{root}:/usr/bin:/bin", "PPPD_PID": str(link.pid), "REMOTENUMBER": number, "OPENROS_CALLER": "02:00:00:0A:00:01"})
                    if over:
                        self.assertEqual(link.wait(timeout=5), -15)
                    else:
                        self.assertIsNone(link.poll())
                finally:
                    link.kill()
                    link.wait()

    def test_the_caller_of_a_user(self):
        for service, caller, wanted in (("pppoe", "02:00:00:0a:00:01", "02:00:00:0A:00:01"), ("l2tp", "192.0.2.9", "192.0.2.9")):
            words = access._calls({"service": service, "caller-id": caller})
            self.assertEqual(words[:2], ["set", "OPENROS_CALLER=" + wanted])
        self.assertEqual(access._calls({"service": "any"}), [])
        # An account for any service is good for the one that tells such a caller, and for no other.
        for caller, service in (("02:00:00:00:00:01", "pppoe"), ("192.0.2.9", "l2tp"), ("", "any")):
            self.assertEqual(access.told({"service": "any", "caller-id": caller}), service)
        self.assertEqual(access._calls({"service": "any", "caller-id": "192.0.2.9"})[1], "OPENROS_CALLER=192.0.2.9")
        for service, caller in (("pptp", "192.0.2.9"), ("ovpn", "192.0.2.9"), ("pppoe", "192.0.2.9"),
                                ("l2tp", "02:00:00:00:00:01")):
            with self.subTest(service=service, caller=caller), self.assertRaises(ValueError):
                access._calls({"service": service, "caller-id": caller})

    def test_what_needs_a_restart(self):
        profile = {"name": "a", "local-address": "10.0.0.1", "remote-address": "10.0.0.2", "comment": "x", "wins-server": ""}
        self.assertEqual(access.settled(profile), {"name": "a", "local-address": "10.0.0.1", "remote-address": "10.0.0.2"})
        self.assertEqual(access.settled(profile, True), {"name": "a", "local-address": "10.0.0.1"})
        self.assertEqual(access.settled({**profile, "rate-limit": "1M", "interface-list": "users"}), access.settled(profile))

    def test_whether_a_link_carries_ipv6(self):
        with patch.object(Path, "exists", lambda path: True), patch.object(Path, "read_text", lambda path: "0\n"):
            for base, own, carried in ((None, None, True), ("no", None, False), ("no", "yes", True), ("yes", "no", False),
                                       ("default", "default", True)):
                rows = [{"name": "default", **({"use-ipv6": base} if base else {})}, {"name": "home", **({"use-ipv6": own} if own else {})}]
                with self.subTest(base=base, own=own):
                    self.assertEqual(access.ipv6(rows[1], rows), carried)

    def test_ipv6_networks_behind_a_user(self):
        self.assertEqual(access.ipv6_behind("2001:db8:1::/48, 2001:db8:2::/48 fe80::9 7,2001:db8:3::/48 9"),
                         [("2001:db8:1::/48", "", 1), ("2001:db8:2::/48", "fe80::9", 7), ("2001:db8:3::/48", "", 9)])
        for text in ("10.0.0.0/8", "2001:db8::1/48", "2001:db8:1::/48 2001:db8::9", "2001:db8:1::/48 0", "2001:db8:1::/48 1 2"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                access.ipv6_behind(text)

    def test_a_renamed_pool(self):
        for before, after, found in (({"a": 1, "b": 2}, {"c": 9, "b": 2}, {"a": "c"}), ({"a": 1}, {"a": 1, "b": 2}, {}),
                                     ({"a": 1, "b": 2}, {"b": 2}, {})):
            with self.subTest(after=after):
                self.assertEqual(network.renamed_pools(before, after), found)

    def test_ppp_users_of_an_openvpn_server(self):
        row = {"name": "s", "network": "10.77.0.0/24", "user-authentication-method": "mschap2", "require-client-certificate": False}
        tables = access._initial()["tables"]
        common = {"disabled": False, "service": "any", "profile": "default", "password": SECRET}
        tables[access.SECRET] = [
            {**common, ".id": f"*{n}", "name": name, "remote-address": address, **more} for n, (name, address, more) in enumerate((
                ("anna", "10.77.0.9", {}), ("bob", "10.78.0.9", {}), ("carl", "10.77.0.10", {"service": "pppoe"}),
                ("dora", "10.77.0.11", {"disabled": True}), ("emil", "10.77.0.1", {})), 1)]
        self.assertEqual([user["user"] for user in ovpn._accounts(row, [], tables, {})], ["anna"])
        live = {"anna": {"client-id": 4}, "fixed": {"client-id": 5}}
        for disabled, wanted in ((False, [("anna", 4)]), (True, [("anna", 4), ("fixed", 5)])):
            guests = ovpn._guests({ovpn.BIND: [{"server": "s", "user": "fixed", "disabled": disabled}]}, row, live)
            self.assertEqual([(user, session["client-id"]) for user, session in guests], wanted)
        self.assertEqual(ovpn._accounts({**row, "user-authentication-method": "certificate"}, [], tables, {}), [])

    def test_the_address_of_an_openvpn_client(self):
        for text, address in (("udp4:192.0.2.1:40000", "192.0.2.1"), ("udp6:[2001:db8::1]:4", "2001:db8::1"),
                              ("192.0.2.1:5", "192.0.2.1"), (None, "")):
            with self.subTest(text=text):
                self.assertEqual(menus.data._caller(text), address)


if __name__ == "__main__":
    unittest.main()
