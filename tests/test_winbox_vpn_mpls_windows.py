# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""MPLS, LDP, VPLS, traffic engineering and OpenFlow: what their windows added to the menus. No system commands."""
import contextlib
import ipaddress
import json
from pathlib import Path
import random
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_extras as extras  # noqa: E402
import openros_ldp as ldp  # noqa: E402
import openros_mpls as mpls  # noqa: E402
import openros_mpls_mangle as mangle  # noqa: E402
import openros_mpls_vpls as vpls  # noqa: E402
import openros_provider as provider  # noqa: E402
import openros_routing as routing  # noqa: E402
import openros_routing_live as live  # noqa: E402
import openros_routing_policy as policy  # noqa: E402
import openros_rsvp as rsvp  # noqa: E402
import openros_winbox_forms as forms  # noqa: E402
import openros_winbox_vpn_mpls as mpls_window  # noqa: E402
import openros_winbox_vpn_openflow as flow_window  # noqa: E402
import openros_winbox_vpn_te as te_window  # noqa: E402

LDP, LINK, PEER = "mpls/ldp", "mpls/ldp/interface", "mpls/ldp/neighbor"
ACCEPT, ADVERTISE = "mpls/ldp/accept-filter", "mpls/ldp/advertise-filter"


def saved(**menus):
    """Rows as they are in the file. Properties are written with an underscore."""
    paths = {"ldp": LDP, "link": LINK, "peer": PEER, "accept": ACCEPT, "advertise": ADVERTISE, "wire": policy.VPLS}
    data, number = {path: [] for path in policy.SPECS}, 0
    for menu, rows in menus.items():
        for row in rows:
            number += 1
            data[paths[menu]].append(policy.canonical(paths[menu], {".id": f"*{number:X}", "disabled": False,
                                                                    **{key.replace("_", "-"): value for key, value in row.items()}}))
    return data


def text(options=None, **menus):
    return [line.strip() for line in policy.render(policy.Plan(saved(**menus), **(options or {})).commands)]


class LabelDistribution(unittest.TestCase):
    ROUTER = {"lsr_id": "1.1.1.1", "transport_addresses": "1.1.1.2"}

    def test_an_older_configuration_gives_the_same_frr_text(self):
        # Up to 0.4 a list refused what none of its rules matched. The saved file of that time has to be known again.
        self.assertEqual(text(
            {"legacy_labels": True}, ldp=[self.ROUTER], link=[{"interface": "eth1"}, {"interface": "eth2", "disabled": True}],
            accept=[{"prefix": "10.0.0.0/8", "sequence": 20},
                    {"prefix": "0.0.0.0/0", "sequence": 10, "accept": False, "exact_match": True}],
            advertise=[{"prefix": "10.0.0.0/8", "sequence": 20, "advertise": "no"}, {"prefix": "0.0.0.0/0", "sequence": 30}]),
            ["access-list OR_LDP_RX4 seq 10 deny 0.0.0.0/0 exact-match", "access-list OR_LDP_RX4 seq 20 permit 10.0.0.0/8",
             "access-list OR_LDP_TX4 seq 20 deny 10.0.0.0/8", "access-list OR_LDP_TX4 seq 30 permit 0.0.0.0/0",
             "mpls ldp", "router-id 1.1.1.1", "address-family ipv4", "discovery transport-address 1.1.1.2",
             "label remote accept for OR_LDP_RX4", "label local advertise for OR_LDP_TX4", "interface eth1", "exit",
             "exit-address-family", "exit"])

    def test_new_properties_appear_only_when_they_are_set(self):
        lines = text(ldp=[{"lsr_id": "1.1.1.1", "transport_addresses": "2001:db8::1,1.1.1.1", "afi": "ipv6,ip",
                           "preferred_afi": "ip", "use_explicit_null": True}],
                     link=[{"interface": "eth1", "hello_interval": "4s", "hold_time": "12"}, {"interface": "eth2", "afi": "ip"}],
                     peer=[{"transport": "2.2.2.2", "send_targeted": True}, {"transport": "2001:db8::2", "send_targeted": True}])
        self.assertEqual(lines, [
            "mpls ldp", "router-id 1.1.1.1", "dual-stack transport-connection prefer ipv4",
            "address-family ipv4", "discovery transport-address 1.1.1.1", "label local advertise explicit-null",
            "neighbor 2.2.2.2 targeted", "interface eth1", "discovery hello interval 4", "discovery hello holdtime 12", "exit",
            "interface eth2", "exit", "exit-address-family",
            "address-family ipv6", "discovery transport-address 2001:db8::1", "label local advertise explicit-null",
            "neighbor 2001:db8::2 targeted", "interface eth1", "discovery hello interval 4", "discovery hello holdtime 12", "exit",
            "exit-address-family", "exit"])

    def filtered(self, *rules, afi="ip"):
        """What FRR gets for these accept rules: the entries of the lists, and the lines that use them."""
        hosts = {"ip": "1.1.1.1", "ipv6": "2001:db8::1", "ip,ipv6": "1.1.1.1,2001:db8::1"}[afi]
        lines = text(ldp=[{"lsr_id": "1.1.1.1", "transport_addresses": hosts, "afi": afi}],
                     accept=[{"sequence": place, **rule} for place, rule in enumerate(rules, 1)])
        return ([line.replace("access-list OR_LDP_RX", "") for line in lines if "access-list" in line],
                [line.replace("label remote accept", "").replace("OR_LDP_RX", "").strip() for line in lines if "remote accept" in line])

    REST = "seq 4294967295 permit any"
    NO, ALL = {"accept": False}, {"prefix": "0.0.0.0/0", "accept": False}
    ONE = {"neighbor": "3.3.3.3"}

    def test_what_no_rule_matches_passes(self):
        inside = {"prefix": "10.0.0.0/8"}
        self.assertEqual(self.filtered({**inside, **self.NO}), (["4 seq 1 deny 10.0.0.0/8", "4 " + self.REST], ["for 4"]))
        # Rules that refuse nothing need no list.
        self.assertEqual(self.filtered(inside), ([], []))
        # A last rule about everything refuses the rest, and nothing after it counts.
        self.assertEqual(self.filtered(inside, self.ALL, {"prefix": "11.0.0.0/8"}), (["4 seq 1 permit 10.0.0.0/8", "4 seq 2 deny 0.0.0.0/0"], ["for 4"]))
        # The default route alone is not everything.
        self.assertEqual(self.filtered({**self.ALL, "exact_match": True}), (["4 seq 1 deny 0.0.0.0/0 exact-match", "4 " + self.REST], ["for 4"]))

    def test_a_rule_without_a_prefix_is_about_both_families(self):
        self.assertEqual(self.filtered({"prefix": "2001:db8:1::/48", **self.NO}, afi="ip,ipv6"),
                         (["ipv6 6 seq 1 deny 2001:db8:1::/48", "ipv6 6 " + self.REST], ["for 6"]))
        self.assertEqual(self.filtered({**self.ONE, **self.NO}, afi="ip,ipv6"),
                         (["4-PEER seq 5 deny 3.3.3.3/32", "4-PEER seq 10 permit any", "6-PEER seq 5 deny 3.3.3.3/32", "6-PEER seq 10 permit any"],
                          ["from 4-PEER", "from 6-PEER"]))
        self.assertEqual(self.filtered(self.NO, afi="ipv6"), (["ipv6 6 seq 1 deny ::/0"], ["for 6"]))

    def test_a_rule_for_one_neighbor_leaves_the_others_alone(self):
        refused, others = ["4-PEER seq 5 deny 3.3.3.3/32", "4-PEER seq 10 permit any"], {"prefix": "10.0.0.0/8", **self.NO}
        self.assertEqual(self.filtered({**self.ONE, **self.NO}), (refused, ["from 4-PEER"]))
        self.assertEqual(self.filtered({**self.ONE, **self.NO}, others),
                         (["4 seq 2 deny 10.0.0.0/8", "4 " + self.REST, *refused], ["for 4 from 4-PEER"]))
        self.assertEqual(self.filtered(self.ONE), ([], []))
        # The others get nothing only when a rule says so.
        self.assertEqual(self.filtered(self.ONE, self.ALL), (["4-PEER seq 5 permit 3.3.3.3/32"], ["from 4-PEER"]))
        self.assertEqual(self.filtered({**self.ONE, "prefix": "10.0.0.0/8"}, self.ALL),
                         (["4 seq 1 permit 10.0.0.0/8", "4 seq 2 deny 0.0.0.0/0", "4-PEER seq 5 permit 3.3.3.3/32"], ["for 4 from 4-PEER"]))

    def test_a_prefix_cannot_be_refused_for_one_neighbor_only(self):
        for rules in (({**self.ONE, **self.NO, "prefix": "10.0.0.0/8"},), (self.ONE, {"prefix": "10.0.0.0/8", **self.NO})):
            with self.subTest(rules), self.assertRaisesRegex(ldp.Apart, "for some neighbors only"):
                self.filtered(*rules)

    def test_the_window_says_why_a_rule_has_no_effect(self):
        kept = [{".id": "*1", "prefix": "10.0.0.0/8", "waiting": ldp.APART}, {".id": "*2", "prefix": "11.0.0.0/8"}]
        for menu, word in ((ldp.ACCEPT, "Accept"), (ldp.ADVERTISE, "Advertise")):
            page = mpls_window.filters("Filter", menu, word)
            with patch.object(mpls_window, "call", lambda path: kept if path == menu else []):
                notes = [forms.fill(page, row, forms.M2(), forms.Names()).get(forms.NOTES) for row in page["_rows"]()]
            self.assertEqual(notes, [[ldp.APART], None])

    def test_frr_gets_what_the_first_matching_rule_says(self):
        """Compared with a plain look through the rules, for every network and neighbor of a small world."""
        whole = ipaddress.ip_network("0.0.0.0/0")
        world = [net for bits in range(5) for net in whole.subnets(new_prefix=bits)]
        named = ["0.0.0.0/0", "0.0.0.0/1", "0.0.0.0/2", "128.0.0.0/2", "0.0.0.0/3", "128.0.0.0/3"]
        peers, seen = ("1.1.1.1", "2.2.2.2", "9.9.9.9"), set()

        def first(rules, net, peer):
            for rule in rules:
                own = ipaddress.ip_network(rule.get("prefix", "0.0.0.0/0"))
                if rule.get("neighbor", peer) == peer and (own == net if rule["exact-match"] else net.subnet_of(own)):
                    return rule["accept"]
            return True

        def heard(lines, peer):
            return next((line.startswith("permit") for line in lines if line.split()[1] in (peer, "any")), not lines)
        for seed in range(600):
            dice = random.Random(seed)
            rules = [{"accept": dice.random() < .45, "exact-match": dice.random() < .2,
                      **({"prefix": dice.choice(named)} if dice.random() < .75 else {}),
                      **({"neighbor": dice.choice(peers[:2])} if dice.random() < .45 else {})} for _ in range(dice.randint(1, 5))]
            wanted = {peer: [first(rules, net, peer) for net in world] for peer in peers}
            with self.subTest(seed=seed):
                possible = len({tuple(says) for says in wanted.values() if any(says)}) < 2
                seen.add(possible)
                if not possible:
                    with self.assertRaises(ldp.Apart):
                        ldp._divide(rules, "accept", "0.0.0.0/0")
                    continue
                prefixes, lines = ldp._divide(rules, "accept", "0.0.0.0/0")
                plain = [{key: value for key, value in rule.items() if key != "neighbor"} for rule in prefixes]
                self.assertEqual({peer: [heard(lines, peer) and first(plain, net, peer) for net in world] for peer in peers}, wanted)
        self.assertEqual(seen, {True, False})


class LiveChanges(unittest.TestCase):
    """What a running FRR is told when LDP or a wire changes."""
    BASE = {"ldp": [{"lsr_id": "1.1.1.1", "transport_addresses": "1.1.1.1"}], "link": [{"interface": "eth1"}, {"interface": "eth2"}]}

    def steps(self, old, new):
        return [(cmd.context, cmd.text) for cmd in live.steps(policy.Plan(saved(**old)).commands, policy.Plan(saved(**new)).commands)]

    def test_ldp_stops_on_an_interface_that_left(self):
        less = {**self.BASE, "link": self.BASE["link"][:1]}
        self.assertEqual(self.steps(self.BASE, less), [(("mpls ldp", "address-family ipv4"), "no interface eth2")])

    def test_an_address_family_of_ldp_ends_as_a_whole(self):
        both = {"ldp": [{"lsr_id": "1.1.1.1", "transport_addresses": "1.1.1.1,2001:db8::1", "afi": "ip,ipv6"}],
                "link": [{"interface": "eth1"}]}
        one = {"ldp": [{"lsr_id": "1.1.1.1", "transport_addresses": "1.1.1.1", "afi": "ip"}], "link": [{"interface": "eth1"}]}
        self.assertIn((("mpls ldp",), "no address-family ipv6"), self.steps(both, one))

    def test_a_rule_of_ldp_is_changed_while_it_runs(self):
        def rules(*prefixes):
            return {**self.BASE, "accept": [{"prefix": prefix, "sequence": place, "accept": False} for place, prefix in enumerate(prefixes, 1)]}

        def after(old, new):
            commands = live.steps(policy.Plan(saved(**old)).commands, policy.Plan(saved(**new)).commands)
            self.assertFalse([cmd.text for cmd in commands if cmd.text in ("no mpls ldp", "no router-id 1.1.1.1")])
            return live.afterwards(commands)
        # The line that lets the rest pass stays where it is. Without it the labels would go for a moment.
        self.assertEqual(self.steps(rules("10.0.0.0/8"), rules("10.0.0.0/8", "11.0.0.0/8")), [((), "access-list OR_LDP_RX4 seq 2 deny 11.0.0.0/8")])
        self.assertEqual(after(rules("10.0.0.0/8"), rules("10.0.0.0/8", "11.0.0.0/8")), [])
        self.assertEqual([line for _, line in self.steps(rules("10.0.0.0/8"), rules())],
                         ["no label remote accept for OR_LDP_RX4", "no access-list OR_LDP_RX4 seq 4294967295 permit any",
                          "no access-list OR_LDP_RX4 seq 1 deny 10.0.0.0/8"])
        # ldpd does not look at the labels again by itself after a change of an IPv6 list.
        both = {"ldp": [{"lsr_id": "1.1.1.1", "transport_addresses": "1.1.1.1,2001:db8::1", "afi": "ip,ipv6"}], "link": self.BASE["link"]}
        old, new = ({**both, "advertise": [{"prefix": prefix, "sequence": 1, "advertise": False}]} for prefix in ("2001:db8:1::/48", "2001:db8:2::/48"))
        self.assertEqual(after(old, new), ["clear mpls ldp neighbor"])

    def test_the_first_of_two_rules_about_one_prefix_decides(self):
        lines = text(**self.BASE, accept=[{"prefix": "10.0.0.0/8", "sequence": 2}, {"prefix": "10.0.0.0/8", "sequence": 1, "accept": False},
                                          {"prefix": "10.0.0.0/8", "sequence": 3, "exact_match": True}])
        self.assertEqual([line for line in lines if line.startswith("access-list")],
                         ["access-list OR_LDP_RX4 seq 1 deny 10.0.0.0/8", "access-list OR_LDP_RX4 seq 3 permit 10.0.0.0/8 exact-match",
                          "access-list OR_LDP_RX4 seq 4294967295 permit any"])

    def test_blocks_of_other_protocols_stay(self):
        def command(*context, line):
            return policy.Command("bgpd", context, line)
        family = "router bgp 1", "address-family ipv4 unicast"
        old = [command("interface eth1", line="ip ospf cost 10"), command("router bgp 1", line="bgp router-id 1.1.1.1"),
               command(*family, line="network 10.0.0.0/8")]
        self.assertEqual([(cmd.context, cmd.text) for cmd in live.steps(old, old[1:2])],
                         [(family, "no network 10.0.0.0/8"), (("interface eth1",), "no ip ospf cost 10")])


class WireWhileRunning(unittest.TestCase):
    """A VPLS wire changes without a stop of FRR."""

    def setUp(self):
        self.file = Path(self.enterContext(tempfile.TemporaryDirectory())) / "frr.conf"
        data = saved(**LiveChanges.BASE, wire=[{"name": "w1", "remote_peer": "2.2.2.2", "vpls_id": 5, "bridge": "br1", "interface": "eth1"}])
        self.file.write_text(routing._render(data, policy.Plan(data)))
        self.fed, self.ident = [], data[policy.VPLS][0][".id"]

        def feed(lines, run, *, check=False):
            if not check:
                self.fed.append([line.strip() for line in lines])
            return True
        self.persist = self.enterContext(patch.object(routing, "_persist", side_effect=self.file.write_text))
        for target, name, value in ((routing, "CONFIG", self.file), (routing, "_running", lambda daemon: True),
                                    (routing, "_run", lambda *args, **options: "[]"), (live, "feed", feed),
                                    (routing.match, "settle", lambda data, run: None),
                                    (routing.vpls, "prepare_change", lambda before, after: None)):
            self.enterContext(patch.object(target, name, value))

    def test_an_edit_reaches_the_daemon_at_once(self):
        row, left = routing._managed_change(policy.VPLS, "set", {".id": self.ident, "vpls-id": "6"})
        self.assertEqual((row["vpls-id"], left), (6, None))
        self.assertEqual(len(self.fed), 1)
        self.assertTrue(any("pw-id 6" in line for line in self.fed[0]))
        self.assertFalse(any("mpls ldp" in line or "router-id" in line for line in self.fed[0]))
        self.assertIn('"vpls-id": 6', self.file.read_text().replace('":6', '": 6'))

    def test_ldp_that_someone_else_configured_is_left_alone(self):
        before = "mpls ldp\n router-id 9.9.9.9\nexit\n" + self.file.read_text()
        self.file.write_text(before)
        with self.assertRaisesRegex(ValueError, "external LDP"):
            routing._managed_change(policy.VPLS, "set", {".id": self.ident, "vpls-id": "6"})
        self.assertEqual((self.file.read_text(), self.fed), (before, []))


class LabelForms(unittest.TestCase):
    def test_what_frr_does_not_have_is_refused_with_the_reason(self):
        field = mpls_window.never("FRR does not have it")
        for nothing in ("", "0", "false"):
            field["write"](nothing, {})
        with self.assertRaisesRegex(ValueError, "^FRR does not have it$"):
            field["write"]("5", {})
        self.assertIsNone(field["read"]({"hop-limit": "5"}))


class WireForms(unittest.TestCase):
    def test_empty_fields_of_the_bridge_port(self):
        attrs = {"bridge-horizon": "none", "bridge-pvid": "", "bridge-cost": ""}
        mpls_window.bridging(attrs)
        self.assertEqual(attrs, {"bridge-horizon": "0", "bridge-pvid": "0", "bridge-cost": "0"})

    def test_a_service_takes_the_last_free_labels(self):
        menus = {mpls.SETTINGS: [{"platform-labels": 1000}], mpls_window.bgp.SERVICE: [{"label-base": 984, "block-size": 16}]}
        needed = {key: "x" for key in mpls_window.SERVICE_NEEDS}
        with patch.object(mpls_window, "call", menus.__getitem__):
            attrs = {**needed, "block-size": "16"}
            mpls_window.service("add", attrs, None)
            self.assertEqual(attrs["label-base"], "968")
            with self.assertRaisesRegex(ValueError, "no room"):
                mpls_window.service("add", {**needed, "block-size": "990"}, None)

    def test_a_wire_of_bgp_is_changed_in_its_service(self):
        with self.assertRaisesRegex(ValueError, "BGP made this wire"):
            mpls_window.wire("set", {"comment": "x"}, {".id": "*1", "dynamic": "true"})


class Interfaces(unittest.TestCase):
    """Which interfaces take packets with labels: the first entry that names one, or a list it is in, decides."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.lists, self.changed = {"static": {"eth1", "eth2", "br1"}, "dynamic": {"ppp0"}, "none": set(), "LAN": {"eth2", "gone0"}}, []
        for target, name, value in ((mpls, "SYS", self.root / "sys"), (mpls, "LINKS", self.root / "net"), (provider, "RUN", self.root),
                                    (provider, "ETC", self.root), (mpls, "_with_mangle", mpls._apply), (mpls, "known", lambda name: True)):
            self.enterContext(patch.object(target, name, value))
        self.enterContext(patch.object(mpls.socket, "if_nameindex", lambda: list(enumerate(sorted(path.name for path in mpls.LINKS.iterdir()), 1))))
        self.enterContext(patch("openros_firewall_rules.members", lambda names: {
            name: {path.name for path in mpls.LINKS.iterdir()} if name == "all" else set(self.lists.get(name, ())) for name in names}))
        self.enterContext(patch.object(mpls.net, "load", lambda: {"links": {}}))
        self.enterContext(patch("openros_rsvp.check_mpls", lambda tables: None))
        self.enterContext(patch("openros_mpls_mangle.refresh", self.changed.append))
        for module in (vpls, mpls.bgp):
            self.enterContext(patch.object(module, "check_static", lambda tables: None))
        mpls.SYS.mkdir()
        for file, value in (("platform_labels", 0), ("ip_ttl_propagate", 1), ("default_ttl", 255)):
            (mpls.SYS / file).write_text(f"{value}\n")
        for name in ("lo", "eth1", "eth2", "br1", "gre0", "pimreg"):  # the last two are no interfaces of the router
            self.link(name)

    def link(self, name, mtu=1500):
        for folder in (mpls.LINKS / name, mpls.SYS / "conf" / name):
            folder.mkdir(parents=True)
        (mpls.LINKS / name / "mtu").write_text(f"{65536 if name == 'lo' else mtu}\n")
        (mpls.SYS / "conf" / name / "input").write_text("0\n")

    def on(self):
        return sorted(path.parent.name for path in mpls.SYS.glob("conf/*/input") if path.read_text().strip() == "1")

    def add(self, **attrs):
        return mpls.change(mpls.INTERFACE, "add", {key.replace("_", "-"): value for key, value in attrs.items()})[".id"]

    def test_ldp_turns_its_interfaces_on(self):
        mpls.allot()
        mpls.carry({"eth1", "eth2"})
        self.assertEqual(self.on(), ["eth1", "eth2"])
        self.add(interface="eth2", input=False)  # an entry decides
        self.assertEqual(self.on(), ["eth1"])
        mpls.carry(set())
        self.assertEqual(self.on(), [])

    def test_the_first_entry_that_fits_counts(self):
        first = self.add(interface="eth1", input=False)
        every = self.add(interface="all")
        self.assertEqual(self.on(), ["br1", "eth2", "lo"])
        mpls.change(mpls.INTERFACE, "move", {".id": first, "destination": "end"})
        self.assertEqual(self.on(), ["br1", "eth1", "eth2", "lo"])
        mpls.change(mpls.INTERFACE, "move", {".id": first, "destination": every})
        self.assertEqual(self.on(), ["br1", "eth2", "lo"])
        mpls.change(mpls.INTERFACE, "disable", {".id": first})
        self.assertEqual(self.on(), ["br1", "eth1", "eth2", "lo"])
        mpls.change(mpls.INTERFACE, "remove", {".id": every})
        self.assertEqual(self.on(), [])
        with self.assertRaises(ValueError):
            mpls.change(mpls.INTERFACE, "move", {".id": first, "destination": "*77"})

    def test_an_interface_that_comes_and_a_list_that_changes_are_followed(self):
        self.add(interface="LAN")
        self.add(interface="dynamic")
        self.assertEqual(self.on(), ["eth2"])
        self.assertFalse(mpls.refresh())
        self.link("ppp0")
        self.lists["LAN"] = {"eth1"}
        self.assertTrue(mpls.refresh())
        self.assertEqual((self.on(), len(self.changed)), (["eth1", "ppp0"], 1))
        # The same interface made again starts without input.
        (mpls.SYS / "conf/ppp0/input").write_text("0\n")
        self.assertTrue(mpls.refresh())
        self.assertEqual(self.on(), ["eth1", "ppp0"])

    def test_an_entry_follows_the_name_of_its_list(self):
        ident = self.add(interface="LAN")
        self.lists["HOME"] = self.lists.pop("LAN")
        mpls.follow_list("LAN", "HOME")
        self.assertEqual((mpls.DB.load()[mpls.INTERFACE][0]["interface"], self.on()), ("HOME", ["eth2"]))
        del self.lists["HOME"]
        mpls.follow_list("HOME", "*2000010")
        self.assertEqual((mpls.DB.load()[mpls.INTERFACE][0]["interface"], self.on()), ("*2000010", []))
        mpls.change(mpls.INTERFACE, "set", {".id": ident, "comment": "left"})

    def test_what_someone_else_turned_on_stays(self):
        (mpls.SYS / "conf/br1/input").write_text("1\n")
        ident = self.add(interface="eth1")
        mpls.refresh()
        mpls.change(mpls.INTERFACE, "remove", {".id": ident})
        self.assertEqual(self.on(), ["br1"])

    def test_the_uplink_of_a_wire_is_not_in_a_list(self):
        wire = {"interface": "eth1", "name": "w1", "peer-mac": "02:00:00:00:00:01", ".id": "*9"}
        with patch.object(mpls.pw, "reserved", lambda tables: {wire["interface"]}):
            self.add(interface="all")
        self.assertEqual(self.on(), ["br1", "eth2", "lo"])

    def test_a_limit_above_the_mtu_is_kept_and_told(self):
        self.link("jumbo", 9000)
        self.add(interface="eth1", mpls_mtu=1508)
        self.add(interface="all", mpls_mtu=1500)
        self.add(interface="none", mpls_mtu=1500)
        rows = mpls._interfaces(mpls.DB.load())
        self.assertEqual([row["mpls-mtu"] for row in rows[:3]], [1508, 1500, 1500])
        self.assertIn("1500 here", rows[0]["limited"])
        self.assertIn("1500 to 9000 here", rows[1]["limited"])
        self.assertEqual((rows[2]["limited"], rows[2]["active"]), ("", False))
        (mpls.LINKS / "eth1/mtu").write_text("1508\n")
        self.assertEqual(mpls._interfaces(mpls.DB.load())[0]["limited"], "")
        with self.assertRaisesRegex(ValueError, "less than the MTU"):
            self.add(interface="eth2", mpls_mtu=1400)
        for size in (511, 65536):
            with self.subTest(size=size), self.assertRaises(ValueError):
                self.add(interface="all", mpls_mtu=size)

    def test_a_missing_interface_does_not_stop_the_start(self):
        self.add(interface="eth1")
        self.add(interface="eth2")
        for file in (mpls.SYS / "conf/eth1/input", mpls.SYS / "platform_labels", mpls.SYS / "conf/eth2/input"):
            file.write_text("0\n")
        (mpls.SYS / "conf/eth1/input").unlink()
        with patch.object(routing, "_running", lambda name: False), patch.object(mpls.bgp, "boot", lambda: None):
            mpls.boot()
        self.assertEqual((self.on(), (mpls.SYS / "platform_labels").read_text().strip()), (["eth2"], "1048575"))


class Labels(unittest.TestCase):
    def test_a_range_of_labels_has_a_start_and_a_size(self):
        self.assertEqual([mpls._span(value) for value in ("16-1040", "1000-3000", "16-1048575")], [(16, 1041), (1000, 3001), (16, 1048575)])
        for bad in ("16", "15-3000", "16-1039", "3000-1000", "16-1048576", "a-b", "1000-2000"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                mpls._span(bad)
        self.assertEqual([mpls._range(row) for row in ({}, {"platform-labels": 3001, "first-label": 1000}, {"platform-labels": mpls.LAST})],
                         [(16, mpls.LAST), (1000, 3000), (16, mpls.LAST)])

    def told(self, settings, reply="", running=("zebra", "ldpd")):
        """What runs when FRR gets its range."""
        found = []

        def run(args, **options):
            found.append(args[-1] if args[0].endswith("vtysh") else " ".join(args[1:]))
            return SimpleNamespace(returncode=0, stdout=reply)
        with patch.object(mpls.subprocess, "run", run), patch.object(routing, "_running", lambda name: name in running):
            mpls.tell(settings)
        return found

    def test_frr_gets_the_range_and_who_holds_other_labels_starts_again(self):
        held = "".join(f"% Found a dynamic label chunk [{chunk}] for {name} outside the new dynamic label block, consider restart the service\n"
                       for chunk, name in (("16-79", "ldp"), ("80-143", "ldp"), ("144-207", "bgp")))
        mine = {"platform-labels": 3001, "first-label": 1000}
        self.assertEqual(self.told(mine), ["mpls label dynamic-block 1000 3000"])
        self.assertEqual(self.told(mine, held), ["mpls label dynamic-block 1000 3000", "restart ldpd"])
        self.assertEqual(self.told({}), ["no mpls label dynamic-block"])
        self.assertEqual(self.told(mine, running=()), [])

    def test_a_label_for_a_destination_needs_no_next_hop(self):
        attrs = {"label": "100", "dst-address": "10.0.0.0/8"}
        mpls._complete(mpls.LOCAL, attrs, {})
        self.assertEqual((attrs["interface"], attrs["nexthop"], attrs["out-labels"]), ("lo", "", ""))
        attrs = {"label": "100", "dst-address": "10.0.0.0/8", "vrf": "red"}
        mpls._complete(mpls.LOCAL, attrs, {})
        self.assertEqual(attrs["interface"], "red")
        with self.assertRaisesRegex(ValueError, "not both"):
            mpls._complete(mpls.LOCAL, {"dst-address": "10.0.0.0/8", "interface": "eth1"}, {})

    def test_the_next_hop_names_the_interface(self):
        for answer, found in (([{"dev": "eth3"}], "eth3"), ([{"dev": "eth3", "gateway": "10.0.0.1"}], None), ([], None)):
            with self.subTest(answer=answer), patch.object(mpls.net, "command", lambda *args: json.dumps(answer)):
                attrs = {"dst-address": "10.0.0.0/8", "nexthop": "10.9.0.1"}
                if found:
                    mpls._complete(mpls.REMOTE, attrs, {})
                    self.assertEqual(attrs["interface"], found)
                else:
                    with self.assertRaisesRegex(ValueError, "connected"):
                        mpls._complete(mpls.REMOTE, attrs, {})

    def test_reserved_labels_have_names(self):
        for text, good in (("16", True), ("impl-null", False), ("15", False)):
            with self.subTest(text=text), contextlib.nullcontext() if good else self.assertRaisesRegex(ValueError, "from 16"):
                mpls_window.label_of({"label": text})

    def test_marking_rules_of_an_older_version(self):
        old = {".id": "*1", "interface": "eth1", "chain": "prerouting", "exp": 3, "set-mark": 7, "disabled": False}
        mangle.DB.validate_settings({"schema": 1, "tables": {mangle.MENU: [old]}})
        row = mangle.DB._text({mangle.MENU: [old]})[mangle.MENU][0]
        self.assertEqual((mangle._key(row), mangle._mark(row)), (("eth1", "ingress", mangle.BASE + 3), 7))

    def test_a_rule_for_one_interface_goes_first(self):
        every, one = ({".id": ident, "chain": "output", "exp": "1", "set-exp": "2", "disabled": False, **more}
                      for ident, more in (("*1", {}), ("*2", {"interface": "eth1"})))
        tables = {mangle.MENU: [one, every]}
        mangle._validate(tables)
        self.assertEqual({key[0]: row[".id"] for key, row in mangle._enabled(tables, ["eth1", "eth2"]).items()},
                         {"eth1": "*2", "eth2": "*1"})
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            mangle._validate({mangle.MENU: [every, {**every, ".id": "*3", "interface": "all"}]})
        with self.assertRaisesRegex(ValueError, "output chain"):
            mangle._validate({mangle.MENU: [{**every, "chain": "forward"}]})

    def test_wires_of_an_older_version_stay_as_they_are(self):
        old = {".id": "*1", "name": "w1", "bridge": "br1", "interface": "eth1", "remote-peer": "2.2.2.2", "vpls-id": 5,
               "mtu": 1500, "bridge-pvid": 0, "disabled": True}
        self.assertEqual(vpls.canonical(dict(old)), old)
        fresh = {key: value for key, value in old.items() if key != "interface"}
        self.assertEqual(vpls.canonical({**fresh, "interface": "", "bridge-cost": "0"}), fresh)


class TrafficEngineering(unittest.TestCase):
    def addresses(self, *found):
        return patch.object(rsvp.net, "command", lambda *args: json.dumps(
            [{"addr_info": [{"local": address, "prefixlen": length} for address, length in found]}]))

    def test_a_small_network_names_the_neighbor(self):
        for address, length, neighbor in (("10.0.0.1", 30, "10.0.0.2"), ("10.0.0.5", 31, "10.0.0.4")):
            with self.subTest(length=length), self.addresses((address, length), ("10.9.0.1", 24)):
                self.assertEqual(rsvp.link_ends("eth1"), (address, neighbor))
        for found in ((), (("10.0.0.1", 24),), (("10.0.0.1", 30), ("10.0.1.1", 30))):
            with self.subTest(found=found), self.addresses(*found), self.assertRaisesRegex(ValueError, "peer-address"):
                rsvp.link_ends("eth1")
        with self.addresses(("10.0.0.1", 24)):
            self.assertEqual(rsvp.link_ends("eth1", "10.0.0.9"), ("10.0.0.1", "10.0.0.9"))
            with self.assertRaisesRegex(ValueError, "not in a network"):
                rsvp.link_ends("eth1", "10.0.1.9")

    def test_a_tunnel_gets_its_source_and_the_first_free_number(self):
        attrs = {"to-address": "2.2.2.2"}
        with patch.object(rsvp.net, "command", lambda *args: '[{"prefsrc":"10.0.0.1"}]'):
            rsvp.complete(rsvp.TUNNEL, attrs, {rsvp.TUNNEL: [{"tunnel-id": 1}, {"tunnel-id": 3}]})
        self.assertEqual((attrs["from-address"], attrs["tunnel-id"], attrs["bandwidth"]), ("10.0.0.1", 2, "0"))
        with self.assertRaisesRegex(ValueError, "head end"):
            rsvp.complete(rsvp.TUNNEL, {"role": "transit"}, {rsvp.TUNNEL: []})

    def test_an_emptied_value_goes_back_to_its_default(self):
        row = {".id": "*1", "setup-priority": "", "comment": "", "name": "p"}
        rsvp.cleared({rsvp.PATH: [row]}, {}, row)
        self.assertEqual(row, {".id": "*1", "setup-priority": 7, "name": "p"})

    def test_a_limit_can_be_a_share_of_the_bandwidth(self):
        tunnel = {"role": "ingress", "dst-address": "10.0.0.0/8", "bandwidth": "20M"}
        self.assertEqual(rsvp.metering({**tunnel, "bandwidth-limit": "50%"}), (10_000_000, None))
        self.assertEqual(rsvp.metering({**tunnel, "bandwidth-limit": "10M"}), (10_000_000, None))
        with self.assertRaisesRegex(ValueError, "share of"):
            rsvp.metering({**tunnel, "bandwidth": "0", "bandwidth-limit": "50%"})

    def test_the_limit_in_the_window(self):
        for cap, shown in (("50%", "50"), ("10M", "50"), ("3M", "15"), ("1234567", None), ("disabled", "disabled"), ("", None)):
            with self.subTest(cap=cap):
                self.assertEqual(te_window.share({"bandwidth": "20M", "bandwidth-limit": cap}), shown)
        attrs = {}
        te_window.limit("50", attrs)
        te_window.spread("2000000,5000000", attrs)
        self.assertEqual(attrs, {"bandwidth-limit": "50%", "auto-bandwidth-range": "2000000-5000000"})

    def test_the_hops_of_a_path(self):
        attrs = {}
        te_window.stops("10.0.0.2/strict,10.0.1.2/strict", attrs)
        self.assertEqual(attrs, {"hops": "10.0.0.2,10.0.1.2", "egress-hop": "10.0.1.2"})
        self.assertEqual(te_window.stated(attrs), "10.0.0.2/strict,10.0.1.2/strict")
        te_window.stops("10.0.0.2/loose,10.0.1.2/strict", attrs)
        self.assertEqual(attrs, {"hops": "10.0.0.2/loose,10.0.1.2", "egress-hop": "10.0.1.2"})
        self.assertEqual(te_window.stated(attrs), "10.0.0.2/loose,10.0.1.2/strict")

    def test_ospf_leads_to_a_router_by_its_id(self):
        link = SimpleNamespace(local="10.0.0.1", peer="10.0.0.2", row={"resource-class": 0, "te-metric": 1},
                               ready=lambda: True, available=lambda priority, ident: 100)
        ted = SimpleNamespace(graph=lambda priority: [], edges={
            "10.0.0.1": {"remote-address": "10.0.0.2", "free": [100] * 8, "local-vertex": 0x01010101, "local-address": "10.0.0.1"},
            "10.0.0.2": {"remote-address": "10.0.0.1", "free": [100] * 8, "local-vertex": 0x02020202, "local-address": "10.0.0.2"}})

        def way(destination):
            return rsvp.compute("10.0.0.1", destination, 10, {"setup-priority": 7, "topology-source": "ospf"}, {"*1": link}, [], ted, "*9")
        self.assertEqual((way("10.0.0.2"), way("2.2.2.2")), (("10.0.0.2",), ("10.0.0.2",)))
        with self.assertRaisesRegex(ValueError, "No constrained path"):
            way("3.3.3.3")


class Switches(unittest.TestCase):
    """Saved OpenFlow settings and what the window makes of them."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("FLOW", "FLOW_CA", "FLOW_UNCHECKED", "OVS"):
            self.enterContext(patch.object(extras, name, self.root / name.lower()))
        self.enterContext(patch.object(extras, "_run", side_effect=AssertionError("a program was started")))

    def test_settings_of_an_older_version_give_the_same_result(self):
        old = {"schema": 1, "switches": {"of1": ["p1", "p2"], "of2": []},
               "controllers": {"of1": {"controllers": "tcp:127.0.0.1:6653", "version": "1.3", "datapath-id": "00000000000000aa"},
                               "of2": {"passive-port": 6640, "version": "1.4", "disabled": True}},
               "port-settings": {"p1": {"port-id": 7}, "p2": {"disabled": True}}}
        extras.FLOW.write_text(json.dumps(old))
        self.assertEqual(extras._config(), old)
        self.assertEqual(extras._controller_args("of1", old["controllers"]["of1"]), [
            "set", "Bridge", "of1", "protocols=OpenFlow13", "other_config:disable-in-band=true", "fail_mode=secure",
            'other_config:datapath-id="00000000000000aa"', "--", "set-controller", "of1", "tcp:127.0.0.1:6653"])
        self.assertEqual(extras._controller_args("of2", old["controllers"]["of2"]), [
            "set", "Bridge", "of2", "protocols=OpenFlow14", "other_config:disable-in-band=true", "fail_mode=secure",
            "--", "remove", "Bridge", "of2", "other_config", "datapath-id", "--", "set-controller", "of2", "ptcp:6640:127.0.0.1"])
        self.assertIsNone(extras._tls(old))

    def test_a_new_switch_has_no_controller_and_no_listener(self):
        self.assertEqual((extras._targets({}), extras._listener({})), ([], None))
        self.assertEqual(extras._targets({"passive-port": 6640}), ["ptcp:6640:127.0.0.1"])
        for address in ("0.0.0.0", "::", "224.0.0.1", "fe80::1", "router"):
            with self.subTest(address=address), self.assertRaisesRegex(ValueError, "passive-address"):
                extras._targets({"passive-port": 6640, "passive-address": address})

    def test_controllers(self):
        self.assertEqual(extras._controllers("tcp/192.0.2.1/6653,tls/2001:db8::1/6654"), ["tcp:192.0.2.1:6653", "ssl:[2001:db8::1]:6654"])
        for bad in ("192.0.2.1", "tcp/192.0.2.1/0", "tcp/192.0.2.1/70000", "tcp/0.0.0.0/1", "tcp/fe80::1/1", "tcp/host/1",
                    "ptcp:1:0.0.0.0", "tcp/192.0.2.1/1,tcp/192.0.2.1/1", "tcp/192.0.2.1/1 --"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                extras._controllers(bad)

    def test_tls_never_becomes_plain(self):
        secure = {"controllers": "tls/192.0.2.1/6654", "certificate": "router"}
        self.assertEqual(extras._targets(secure), ["ssl:192.0.2.1:6654"])
        with self.assertRaisesRegex(ValueError, "needs a certificate"):
            extras._targets({"controllers": "tls/192.0.2.1/6654"})
        self.assertEqual(extras._targets({**secure, "controllers": "none", "passive-port": 6640, "verify-peer": "required"}),
                         ["pssl:6640:127.0.0.1"])
        with self.assertRaisesRegex(ValueError, "verify-peer=required"):
            extras._targets({**secure, "passive-port": 6640, "verify-peer": "if-cert-present"})
        self.assertEqual(extras._tls({"controllers": {"a": secure}}), ("router", True))
        self.assertEqual(extras._tls({"controllers": {"a": {**secure, "verify-peer": "none"}}}), ("router", False))
        with self.assertRaisesRegex(ValueError, "share one certificate"):
            extras._tls({"controllers": {"a": secure, "b": {**secure, "certificate": "other"}}})

    def test_the_check_of_certificates_comes_back_with_a_new_process(self):
        calls, restarted = [], []
        for name in ("router.crt", "router.key"):
            (self.root / name).write_text("x")
        extras.OVS.mkdir()
        (extras.OVS / "ovs-vswitchd.pid").write_text("77")
        chosen = {"controllers": "tls/192.0.2.1/6654", "certificate": "router"}
        with contextlib.ExitStack() as stack:
            import openros_certificates as certificates
            for target, name, value in ((extras, "_ovs", lambda *args: calls.append(args)), (extras, "_restart_switching", restarted.append),
                                        (certificates, "_files", lambda name: (self.root / "router.crt", self.root / "router.key")),
                                        (certificates, "anchors", lambda use, crl: ["CA"]), (certificates.crl.DB, "load", dict),
                                        (extras.storage, "_write", lambda path, data: path.write_bytes(data))):
                stack.enter_context(patch.object(target, name, value))
            for verify in ("required", "none", "required"):
                extras._tls_apply({"controllers": {"a": {**chosen, "verify-peer": verify}}})
        self.assertEqual([args[-1] for args in calls], [str(extras.FLOW_CA), "none", str(extras.FLOW_CA)])
        self.assertEqual(restarted, ["77"])

    def test_the_identifier_of_a_switch(self):
        self.assertEqual(extras._dpid("5/02:00:00:00:00:0A"), "000502000000000a")
        self.assertEqual(extras._dpid_text("000502000000000a"), "5/02:00:00:00:00:0A")
        for bad in ("0/00:00:00:00:00:00", "70000/02:00:00:00:00:01", "5", ""):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                extras._dpid(bad)

    def test_an_owned_interface_is_not_taken(self):
        link = {"link_type": "ether", "linkinfo": {"info_kind": "veth"}}
        for found, ports, message in (({**link, "master": "br1"}, {}, "port of br1"), (link, {"eth1": "bond1"}, "port of bond1"),
                                      ({**link, "linkinfo": {"info_kind": "bridge"}}, {}, "cannot be a port"),
                                      ({"link_type": "none"}, {}, "cannot be a port"), ({**link, "master": "ovs-system"}, {}, "already a port")):
            with (self.subTest(message=message), patch.object(extras, "_run", lambda *args, found=found: json.dumps([found])),
                  patch.object(extras.network, "load", lambda ports=ports: {"ports": ports}), self.assertRaisesRegex(ValueError, message)):
                extras._attachable("eth1")

    def test_controllers_in_the_window(self):
        row = {"controllers": "tcp/192.0.2.1/6653,tls/2001:db8::1/6654"}
        shown, attrs = flow_window.reached(row), {}
        self.assertEqual(shown, "tcp,::ffff:192.0.2.1,6653;tls,2001:db8::1,6654")
        flow_window.reach(shown, attrs)
        self.assertEqual(attrs, row)
        flow_window.checked("if-cert.-present", attrs)
        self.assertEqual(attrs["verify-peer"], "if-cert-present")

    def test_an_interface_without_a_device_is_not_made_a_virtual_port(self):
        with patch.object(flow_window.socket, "if_nameindex", lambda: [(1, "lo")]), self.assertRaisesRegex(ValueError, "not connected"):
            flow_window.port("add", {"interface": "pptp-out1", "switch": "of1"}, None)

    def test_a_port_that_cannot_move_stays_where_it_was(self):
        calls = []

        def call(menu, verb, attrs):
            calls.append((verb, attrs))
            if attrs.get("switch") == "of2":
                raise ValueError("refused")
        with patch.object(flow_window, "call", call), self.assertRaisesRegex(ValueError, "refused"):
            flow_window.port("set", {"switch": "of2"}, {".id": "*1", "interface": "eth1", "switch": "of1", "disabled": False})
        self.assertEqual(calls[-1], ("add", {"interface": "eth1", "switch": "of1", "disabled": "false"}))


if __name__ == "__main__":
    unittest.main()
