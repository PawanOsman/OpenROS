# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Rows of the routing menus that wait, the language of the filters, what FRR gets for EVPN, OSPF and IS-IS, the multicast
proxy, and the lists and commands of the routing menus."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "rootfs/usr/local/bin"), str(ROOT / "tests")]
import sandbox  # noqa: E402,F401
import openros_engine as engine  # noqa: E402
import openros_engine_routing as stores  # noqa: E402
import openros_extras as extras  # noqa: E402
import openros_journal as journal  # noqa: E402
import openros_redundancy as redundancy  # noqa: E402
import openros_routing as routing  # noqa: E402
import openros_routing_commands as commands  # noqa: E402
import openros_routing_filters as filters  # noqa: E402
import openros_routing_isis as isis  # noqa: E402
import openros_routing_language as language  # noqa: E402
import openros_routing_match as match  # noqa: E402
import openros_routing_multicast as multicast  # noqa: E402
import openros_routing_policy as policy  # noqa: E402
import openros_routing_views as views  # noqa: E402
import openros_rsvp as rsvp  # noqa: E402
import openros_sections as sections  # noqa: E402
import openros_winbox_routing_data as windows  # noqa: E402

ACCEPT = "mpls/ldp/accept-filter"
BGP = {"name": "b1", "as": 65010, "router-id": "10.9.9.9"}
PEER = {"name": "c1", "instance": "b1", "remote-address": "10.0.0.2", "remote-as": 65020, "local-role": "ebgp"}


def tables(**rows):
    """The saved tables with these rows. The keys are the names of the tables in the policy module, rules is {chain: rules}."""
    found, count = {path: [] for path in policy.SPECS}, 0
    chains = rows.pop("rules", {})
    rows["FILTER"] = [{"chain": chain, "rule": rule} for chain, listed in chains.items() for rule in listed]
    for name, items in rows.items():
        path = {"INTERFACES": isis.TEMPLATE, "ISIS": isis.INSTANCE, "SELECT": filters.SELECT,
                "NUM": filters.NUM, "LDP_ACCEPT": ACCEPT}.get(name) or getattr(policy, name)
        for item in items:
            count += 1
            order = {"sequence": count} if path == policy.FILTER else {}
            found[path].append(policy.canonical(path, {".id": f"*{count:X}", "disabled": False, **order, **item}))
    return found


def frr(options=None, **rows):
    """The lines that FRR gets, without the ends of the blocks."""
    lines = policy.render(policy.Plan(tables(**rows), **(options or {})).commands)
    return [line.strip() for line in lines if line.strip() != "exit"]


class Waiting(unittest.TestCase):
    """What cannot run is kept with the reason, and starts by itself as soon as it can."""

    def setUp(self):
        self.data = tables(INSTANCE=[BGP])
        self.enterContext(patch.object(routing, "LOCK", Path(self.enterContext(tempfile.TemporaryDirectory())) / "lock"))
        self.enterContext(patch.object(routing, "_startup", lambda: ("", "", "", self.data)))
        self.enterContext(patch.object(routing, "_switch", self.switch))
        self.enterContext(patch.object(routing, "_run", lambda argv, **_: "[]"))
        self.enterContext(patch.object(routing.mpls.bgp, "check_frr", lambda rows: None))

    def switch(self, original, before, after, plan, data, restart=False):
        self.data = data

    def change(self, path, verb, **attrs):
        return routing._managed_change(path, verb, attrs)[0]

    def reason(self, path, name):
        return next(row for row in self.data[path] if row.get("name") == name).get("waiting")

    def test_without_patience_it_is_an_error_and_nothing_changes(self):
        before = json.dumps(self.data)
        with self.assertRaises(ValueError):
            self.change(policy.BGP, "add", **{**PEER, "instance": "nobody"})
        self.assertEqual(json.dumps(self.data), before)

    def test_a_menu_still_lists_an_item_that_lacks_its_instance(self):
        with routing.patience():
            self.change(multicast.BSR, "add", address="10.0.0.1")
        self.assertEqual([row.get("instance") for row in routing.read(multicast.BSR)], [None])

    def test_a_connection_waits_for_its_instance_and_comes_back(self):
        with routing.patience():
            self.change(policy.BGP, "add", **{**PEER, "instance": "later"})
            self.assertIn("later", self.reason(policy.BGP, "c1"))
            self.change(policy.INSTANCE, "set", **{".id": "*1", "name": "later"})
        self.assertIsNone(self.reason(policy.BGP, "c1"))

    def entries(self, chain="ORM_in"):
        """What the route map of a chain does, entry by entry. The user of the chain must run and have that map."""
        self.assertIsNone(self.reason(policy.BGP, "c1"))
        lines = [line.strip() for line in policy.render(policy.Plan(self.data).commands)]
        self.assertIn(f"neighbor 10.0.0.2 route-map {chain} in", lines)
        return [line.split()[2] for line in lines if line.startswith(f"route-map {chain} ")]

    def test_a_chain_without_rules_rejects_and_its_users_run(self):
        """The original does the same with a chain that is missing, empty or off."""
        with routing.patience():
            self.change(policy.BGP, "add", **PEER, **{"input-filter": "in"})
            self.assertEqual(self.entries(), ["deny"])
            rule = self.change(policy.FILTER, "add", chain="in", rule="set bgp-med 5; accept")
            self.assertEqual(self.entries(), ["permit"])
            self.change(policy.FILTER, "disable", **{".id": rule[".id"]})
            self.assertEqual(self.entries(), ["deny"])
            self.change(policy.FILTER, "remove", **{".id": rule[".id"]})
            self.assertEqual(self.entries(), ["deny"])

    def test_a_chain_of_every_protocol_can_be_missing(self):
        """Each daemon gets a map or a list that lets nothing pass."""
        shown = frr(ROUTER=[{"name": "o1", "version": 2, "router-id": "10.9.9.9", "redistribute": "static", "in-filter": "no", "out-filter": "no"}],
                    RIP_INSTANCE=[{"name": "r1", "afi": "ipv4", "input-filter": "no", "output-filter": "no"}])
        self.assertIn("ip prefix-list ORR4_no seq 1 deny any", shown)
        used = {line.split(" route-map ")[1] for line in shown if line.startswith(("redistribute", "ip protocol")) and " route-map " in line}
        self.assertEqual(len(used), 2)
        for name in used:
            self.assertEqual([line for line in shown if line.startswith("route-map " + name + " ")], [f"route-map {name} deny 1"])

    def test_elsewhere_a_missing_chain_is_an_error(self):
        with self.assertRaisesRegex(ValueError, "missing or empty: in"):
            self.change(policy.BGP, "add", **PEER, **{"input-filter": "in"})
        rule = self.change(policy.FILTER, "add", chain="in", rule="accept")
        self.change(policy.BGP, "add", **PEER, **{"input-filter": "in"})
        with self.assertRaisesRegex(ValueError, "missing or empty"):
            self.change(policy.FILTER, "remove", **{".id": rule[".id"]})

    def test_a_jump_to_a_chain_that_does_not_work_is_told(self):
        rules = [("a", "jump nowhere"), ("a", "accept"), ("b", "if (dst in 10.0.0.0/8) { jump a } else { accept }"), ("c", "jump off"),
                 ("d", "jump good"), ("good", "accept"), ("off", "accept"), ("good", "reject")]
        rows = [{".id": f"*{number}", "chain": chain, "rule": rule, "disabled": number in (7, 8)} for number, (chain, rule) in enumerate(rules, 1)]
        self.assertEqual(language.idle(rows), {"*1": "nowhere", "*3": "a", "*4": "off"})

    def test_a_rule_without_a_text_waits_and_does_nothing(self):
        rows = [{".id": "*1", "chain": "a", "disabled": False}, {".id": "*2", "chain": "b", "rule": "jump a", "disabled": False}]
        self.assertEqual((language.idle(rows), language.circle(rows, rows[0])), ({"*2": "a"}, None))
        with routing.patience():
            self.change(policy.FILTER, "add", chain="a")
        self.assertEqual([row["chain"] for row in routing.read(policy.FILTER)], ["a"])

    def test_nothing_loses_the_name_that_others_use(self):
        with routing.patience():
            row = self.change(policy.TEMPLATE, "add", name="t")
            for verb, attrs in (("add", {}), ("add", {"name": ""}), ("set", {".id": row[".id"], "name": ""}), ("set", {".id": "*1", "name": ""})):
                with self.subTest(verb=verb, attrs=attrs), self.assertRaisesRegex(ValueError, "name cannot be empty"):
                    self.change(policy.INSTANCE if attrs.get(".id") == "*1" else policy.TEMPLATE, verb, **attrs)
            self.change(policy.TEMPLATE, "set", **{".id": row[".id"], "as": 65001})
        self.assertEqual([row["name"] for row in routing.read(policy.TEMPLATE)], ["default", "t"])

    def test_a_circle_of_chains_is_refused(self):
        with routing.patience():
            with self.assertRaisesRegex(ValueError, "circle"):
                self.change(policy.FILTER, "add", chain="a", rule="jump a")
            self.change(policy.FILTER, "add", chain="a", rule="jump b")
            self.change(policy.FILTER, "add", chain="b", rule="if (dst in 10.0.0.0/8) { jump c }")
            before = json.dumps(self.data)
            with self.assertRaisesRegex(ValueError, "'a' closes a circle"):
                self.change(policy.FILTER, "add", chain="c", rule="jump a")
            self.assertEqual(json.dumps(self.data), before)
            off = self.change(policy.FILTER, "add", chain="c", rule="jump a", disabled=True)
            with self.assertRaisesRegex(ValueError, "circle"):
                self.change(policy.FILTER, "enable", **{".id": off[".id"]})

    def test_a_chain_with_a_rule_that_waits_lets_nothing_pass(self):
        """A route must not get through because the rule that would have stopped it cannot run."""
        broken = "if (bgp-communities any-list nowhere) { reject }"
        with routing.patience():
            self.change(policy.FILTER, "add", chain="in", rule=broken)
            self.change(policy.FILTER, "add", chain="in", rule="accept")
            self.change(policy.BGP, "add", **PEER, **{"input-filter": "in"})
        self.assertTrue(self.data[policy.FILTER][0].get("waiting"))
        self.assertEqual(self.entries(), ["deny"])

    def test_a_mistake_in_a_chain_that_is_used_ends_no_session(self):
        with routing.patience():
            self.change(policy.FILTER, "add", chain="in", rule="accept")
            self.change(policy.BGP, "add", **PEER, **{"input-filter": "in"})
            before = json.dumps(self.data)
            with self.assertRaises(ValueError):
                self.change(policy.FILTER, "add", chain="in", rule="if (bgp-communities any-list nowhere) { reject }")
        self.assertEqual(json.dumps(self.data), before)


class Service(unittest.TestCase):
    def test_a_start_of_frr_knows_the_change_it_belongs_to(self):
        """The first row of a protocol starts its daemon, and Safe Mode has let that row pass already."""
        seen = []

        def run(argv, **options):
            seen.append((argv[-1], options["env"].get(journal.ENV), options["env"]["PATH"]))
            return subprocess.CompletedProcess(argv, 0, "", "")
        with patch.object(routing.subprocess, "run", run):
            routing._frr("restart")
            with journal.quietly():
                routing._frr("enable")
            with journal.quietly(covers=False):
                routing._frr("restart")
                routing._run(["ip", "-j", "link"])
        path = "/usr/sbin:/usr/bin:/sbin:/bin"
        self.assertEqual(seen, [("restart", None, path), ("enable", "covers", path), ("restart", "quiet", path), ("link", None, path)])


class Joins(unittest.TestCase):
    def test_a_join_finds_its_vrf_by_the_interface(self):
        """Nobody can give one on the original, and the menu does not list it."""
        self.assertNotIn("vrf", stores.stores()["routing/gmp"].spec["props"])
        with tempfile.TemporaryDirectory() as folder, patch.object(multicast, "LINKS", Path(folder)):
            for name, text in (("red", "DEVTYPE=vrf\nINTERFACE=red\n"), ("br1", "DEVTYPE=bridge\n"), ("eth1", ""), ("eth2", ""), ("eth3", "")):
                (Path(folder) / name).mkdir()
                (Path(folder) / name / "uevent").write_text(text)
            for port, master in (("eth1", "red"), ("eth2", "br1")):
                (Path(folder) / port / "master").symlink_to(Path(folder) / master)
            self.assertEqual([multicast.home(names) for names in ("eth1", "eth1,eth3", "eth2", "eth3,eth1", "red", "LAN", "", "../x")],
                             ["red", "red", "", "", "red", "", "", ""])


class Reset(unittest.TestCase):
    """An item that is reset or loses a value gets what a new item has, and one that FRR needs may go away as well."""

    def test_a_cleared_value_is_the_one_of_a_new_item(self):
        store = stores.stores()["routing/ospf/interface-template"]
        with patch.object(store, "call") as call:
            store.set("*1", {"area": "a1"}, {"cost", "disabled", "interfaces", "priority"})
        attrs = call.call_args.args[1]
        self.assertEqual((attrs["cost"], attrs["priority"], attrs["disabled"], attrs["interfaces"]), ("1", "128", "no", ""))

    def test_a_reset_keeps_what_the_original_keeps(self):
        menus = engine.menus()
        self.assertEqual(menus["routing/bgp/connection"]["reset"]["keep"], ["comment", "disabled", "name", "instance", "local.role"])
        for menu, spec in menus.items():
            if menu.startswith(("routing/", "mpls/")) and "reset" in spec:
                with self.subTest(menu=menu):
                    self.assertLessEqual(set(spec["reset"]["keep"]) - {"comment", "disabled"}, set(spec["add"]))

    def test_a_value_that_frr_needs_can_go_away_only_where_rows_wait(self):
        page = sections.registry()[policy.INSTANCE]
        with self.assertRaises(ValueError):
            sections._validate(page, {"as": ""}, clears=True)
        self.assertEqual(sections._validate(page, {"as": ""}, clears=True, waits=True), {"as": ""})


class Language(unittest.TestCase):
    def rendered(self, *rules, **more):
        return frr(INSTANCE=[BGP], BGP=[{**PEER, "input-filter": "in"}], rules={"in": rules, **more})

    def test_both_ways_out_of_a_test_are_followed(self):
        lines = self.rendered("if (dst in 10.1.0.0/16 && bgp-path-len > 2) { set bgp-local-pref 300; accept } else { jump more }",
                              more=["if (not dst-len == 24) { reject }"])
        self.assertIn("set local-preference 300", lines)
        self.assertTrue(any(line.startswith("on-match goto") for line in lines))
        self.assertTrue(any(line.endswith("permit 10.1.0.0/16 le 32") for line in lines))
        self.assertIn("neighbor 10.0.0.2 route-map ORM_in in", lines)

    def test_what_no_rule_decides_is_rejected(self):
        maps = [line for line in self.rendered("set bgp-med 5; if (dst == 10.0.0.0/8) { accept }") if line.startswith("route-map ORM_in")]
        self.assertIn(" deny ", maps[-1])

    def test_a_rule_that_frr_cannot_run_is_refused(self):
        for rule in ("if (distance == 20) { accept }", "if (blackhole) { accept }", "set scope 20", "if (dst in 10.0.0.0/8 { accept }",
                     "accept accept", "if (rtab main) { accept }", "jump in"):
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                self.rendered(rule)

    def test_steps_of_a_metric_are_added_up(self):
        """ospfd adds nothing to a metric of its own map, so the sum is made here."""
        lines = frr(ROUTER=[{"name": "o1", "version": 2, "router-id": "10.9.9.9", "redistribute": "static", "out-filter": "out"}],
                    rules={"out": ["set ospf-ext-metric 5; set ospf-ext-metric +3; accept"]})
        self.assertIn("set metric 8", lines)
        self.assertFalse([line for line in lines if "+3" in line])

    def test_patterns_of_paths_and_communities(self):
        digits = lambda low, high: [str(number) for number in range(low, high + 1)]  # noqa: E731
        self.assertEqual(language.path_regex("^65020 .", {}.get, digits), "_^(65020_)([0-9]+_)")
        self.assertEqual(language.path_regex("[1-2]?", {}.get, digits), "_((1|2)_){0,1}")
        for pattern in ("[5-1]", "(", "a", ";"):
            with self.subTest(pattern=pattern), self.assertRaises(ValueError):
                language.path_regex(pattern, {}.get, digits)
        self.assertEqual(language.member_regex("^65000:.*$"), "_(65000:[0-9:]*)_")
        self.assertTrue(language.member_regex("^1:1$", whole=True).startswith("^("))
        with self.assertRaises(ValueError):
            language.member_regex("65000:1 permit")


class Rendering(unittest.TestCase):
    def test_external_ospf_routes_have_the_metric_of_the_original(self):
        router = {"name": "o1", "version": 2, "router-id": "10.9.9.9", "redistribute": "static"}
        self.assertIn("redistribute static metric 1 metric-type 1", frr(ROUTER=[router]))
        self.assertIn("redistribute static", frr({"legacy_external": True}, ROUTER=[router]))

    def test_the_file_of_an_older_release_is_still_ours(self):
        """After an update the saved block looks as the older release wrote it. One that somebody edited stays refused."""
        data = tables(INSTANCE=[BGP], BGP=[{**PEER, "input-filter": "in"}], rules={"in": ["if (dst in 10.0.0.0/8) { accept }"]},
                      ROUTER=[{"name": "o1", "version": 2, "router-id": "10.9.9.9", "redistribute": "static"}])
        config = self.enterContext(patch.object(routing, "CONFIG", Path(self.enterContext(tempfile.TemporaryDirectory())) / "frr.conf"))
        self.enterContext(patch.object(routing, "_read", lambda path: path.read_bytes()))
        seen = set()
        for options in ({}, {"legacy_external": True}, {"legacy_cache": True}, {"legacy_protocols": True}):
            with self.subTest(options=options):
                text = routing._render(data, policy.Plan(data, **options))
                seen.add(text)
                config.write_text("hostname x\n" + text)
                self.assertEqual(routing._startup()[3], data)
                config.write_text("hostname x\n" + text.replace("remote-as 65020", "remote-as 65021"))
                with self.assertRaisesRegex(ValueError, "edited externally"):
                    routing._startup()
        self.assertGreater(len(seen), 1)

    def test_filters_of_a_vpn_session(self):
        rows = {"INSTANCE": [BGP], "BGP": [{**PEER, "afi": "vpnv4", "input-filter": "in"}], "rules": {"in": ["accept"]}}
        filtered = [line for line in frr(**rows) if " in" in line and "neighbor 10.0.0.2" in line]
        self.assertEqual(len(filtered), 1)
        self.assertFalse([line for line in frr({"legacy_external": True}, **rows) if line.endswith(" in")])

    def test_isis_circuits(self):
        lines = frr(ISIS=[{"name": "i1", "afi": "ip,ipv6", "areas": "49.0001", "system-id": "0102.0304.0506"}],
                    INTERFACES=[{"instance": "i1", "interfaces": "ether2", "levels": "l1"}])
        for line in ("net 49.0001.0102.0304.0506.00", "ip router isis i1", "ipv6 router isis i1", "isis circuit-type level-1"):
            self.assertIn(line, lines)


class Chosen(unittest.TestCase):
    """Settings that OpenROS works out itself with what FRR has."""
    KEEP = {"rules": {"keep": ["if (dst in 198.18.0.0/16) { accept }"]}, "SELECT": [{"chain": "s1", "do-where": "keep"}]}
    ROUTER = {"name": "o1", "version": 2, "router-id": "10.9.9.9", "redistribute": "static"}

    def test_a_tag_of_ospf_is_sent_and_not_taken_back(self):
        lines = frr(ROUTER=[{**self.ROUTER, "domain-tag": 77}])
        at = lines.index("route-map ORT_1_static permit 30")
        self.assertEqual(lines[at + 1], "set tag 77")
        self.assertIn("redistribute static metric 1 metric-type 1 route-map ORT_1_static", lines)
        at = lines.index("route-map ORU_1 deny 10")
        self.assertEqual(lines[at + 1:at + 4], ["match tag 77", "route-map ORU_1 permit 20", "ip protocol ospf route-map ORU_1"])
        self.assertFalse([line for line in frr(ROUTER=[self.ROUTER]) if "ORT_" in line or "ORU_" in line])

    def test_a_selection_picks_what_a_protocol_sends(self):
        lines = frr(ROUTER=[{**self.ROUTER, "out-select": "s1"}], **self.KEEP)
        self.assertIn("redistribute static metric 1 metric-type 1 route-map ORV_keep", lines)
        self.assertIn("match ip address prefix-list OR_keep", lines)
        rip = {"RIP_INSTANCE": [{"name": "r1", "out-select": "s1"}], "RIP": [{"name": "t", "instance": "r1", "interfaces": "ether2"}]}
        self.assertIn("distribute-list prefix ORR4_keep out", frr(**rip, **self.KEEP))
        rip["RIP_INSTANCE"][0]["output-filter"] = "keep"
        with self.assertRaisesRegex(ValueError, "one filter"):
            frr(**rip, **self.KEEP)
        lines = frr(ISIS=[{"name": "i1", "afi": "ip", "areas": "49.0001", "system-id": "0102.0304.0506", "l2-out-select": "s1",
                           "l2-redistribute": "static"}], **self.KEEP)
        self.assertIn("redistribute ipv4 static level-2 route-map ORV_keep", lines)
        with self.assertRaises(ValueError):
            frr(ROUTER=[{**self.ROUTER, "out-select": "nobody"}])

    def test_ospf_tells_the_links_of_traffic_engineering_in_one_area(self):
        areas = [{"name": name, "instance": "o1", "area-id": number} for name, number in (("a0", "0.0.0.0"), ("a7", "0.0.0.7"))]
        data = tables(ROUTER=[{**self.ROUTER, "mpls-te": True, "mpls-te-address": "10.9.9.9", "mpls-te-area": "0.0.0.7"}], AREA=areas,
                      OSPF=[{"area": "a7", "interfaces": "ether2"}, {"area": "a0", "interfaces": "ether3"}])
        links = [{"interface": name, "bandwidth": "5M", "te-metric": 33, "resource-class": 0, "disabled": False} for name in ("ether2", "ether3")]
        with patch.object(rsvp.DB, "load", return_value={rsvp.PORT: links}):
            match.measure(data)
        self.assertEqual([row.get("measured") for row in data[policy.OSPF]], ['{"ether2": [5000000, 33, 0]}', None])
        lines = policy.render(policy.Plan(data).commands)
        self.assertEqual([line.strip() for line in lines if "metric 33" in line or line.strip() == "mpls-te on"], ["mpls-te on", "metric 33"])

    def test_a_list_of_prefixes_has_a_name_for_its_contents(self):
        """ospf6d looks at the list when it gets the command, so other contents need another command."""
        def lines(prefixes):
            return frr(ROUTER=[{"name": "o6", "version": 3, "router-id": "10.9.9.9"}], AREA=[{"name": "a", "instance": "o6", "area-id": "0.0.0.0"}],
                       OSPF=[{"area": "a", "interfaces": "ether2", "prefix-list": "l", "prefixes": prefixes}])
        one, other = lines("2001:db8:1::/48"), lines("2001:db8:2::/48")
        first, second = ([line for line in found if "advertise prefix-list" in line] for found in (one, other))
        self.assertEqual((len(first), len(second)), (1, 1))
        self.assertNotEqual(first, second)
        self.assertTrue([line for line in one if line.startswith("ipv6 prefix-list " + first[0].split()[-1]) and "2001:db8:1::/48" in line])

    def test_numbers_that_a_bgp_peer_may_use(self):
        def lines(numbers, **attrs):
            return frr(INSTANCE=[BGP], BGP=[{**PEER, **attrs}], NUM=[{"set": "n", "range": numbers}])
        self.assertIn("neighbor 10.0.0.2 shutdown", lines("1-5", **{"allowed-as": "n"}))
        self.assertNotIn("neighbor 10.0.0.2 shutdown", lines("65000-65100", **{"allowed-as": "n"}))
        self.assertIn("neighbor 10.0.0.2 path-attribute treat-as-withdraw 99 100 101", lines("99-101", **{"input-filter-unknown": "n"}))

    def test_announced_networks_end_here(self):
        attrs = {**PEER, "output-network": "l", "announced": "198.18.7.0/24"}
        self.assertNotIn("ip route 198.18.7.0/24 blackhole 254", frr(INSTANCE=[BGP], BGP=[attrs]))
        self.assertIn("ip route 198.18.7.0/24 blackhole 254", frr(INSTANCE=[BGP], BGP=[{**attrs, "output-blackhole": True}]))

    def test_bfd_picks_peers_by_an_address_list(self):
        def lines(nets):
            return frr(INSTANCE=[BGP], BGP=[{**PEER, "use-bfd": True}], BFD=[{"address-list": "l", "nets": nets, "min-tx": 500}])
        self.assertIn("neighbor 10.0.0.2 bfd profile ORB_3", lines("10.0.0.0/24"))
        self.assertIn("neighbor 10.0.0.2 bfd", lines("10.7.0.0/24"))

    def carried(self, **rows):
        """The tables after the routes of the kernel were looked up."""
        def run(argv):
            if "link" in argv:
                return json.dumps([{"ifname": "blue", "linkinfo": {"info_data": {"table": 100}}}])
            return json.dumps([] if "-6" in argv else [
                {"dst": "default", "protocol": "4"}, {"dst": "198.18.9.0/24", "protocol": "4"}, {"dst": "198.18.8.1", "protocol": "4"},
                {"dst": "198.18.7.0/24", "protocol": "16"}, {"dst": "198.18.6.0/24", "protocol": "186"},
                {"dst": "198.18.5.0/24", "protocol": "4", "table": "100"}])
        data = tables(**rows)
        match.carry(data, run)
        lines = policy.render(policy.Plan(data).commands)
        return data, [line.strip() for line in lines]

    def test_static_routes_reach_a_protocol(self):
        """FRR has them as routes of the kernel, together with those of a DHCP client and the default route."""
        data, lines = self.carried(ROUTER=[self.ROUTER, {"name": "o2", "version": 2, "router-id": "10.9.9.8", "vrf": "blue", "redistribute": "static"}])
        self.assertEqual([row["carried"] for row in data[policy.ROUTER]],
                         ['{"static": ["198.18.8.1/32", "198.18.9.0/24"]}', '{"static": ["198.18.5.0/24"]}'])
        maps = [line.rpartition(" ")[2] for line in lines if line.startswith("redistribute kernel metric 1 metric-type 1 route-map ")]
        self.assertEqual(len(set(maps)), 2)
        at = lines.index(f"route-map {maps[0]} permit 10")
        listed = lines[at + 1].removeprefix("match ip address prefix-list ")
        self.assertEqual([line.split(" permit ")[1] for line in lines if line.startswith(f"ip prefix-list {listed} ")], ["198.18.8.1/32", "198.18.9.0/24"])
        self.assertIn("redistribute static metric 1 metric-type 1", lines)
        self.assertEqual([policy.canonical(policy.ROUTER, row) for row in data[policy.ROUTER]], data[policy.ROUTER])
        for wrong in ('{"static": ["198.18.8.1/24"]}', '{"bgp": ["198.18.8.0/24"]}', '{}'):
            with self.assertRaises(ValueError):
                policy.canonical(policy.ROUTER, {**data[policy.ROUTER][0], "carried": wrong})

    def test_what_nobody_asked_for_stays_here(self):
        for source in ("connected", "vpn"):
            data, lines = self.carried(ROUTER=[{**self.ROUTER, "redistribute": source}])
            self.assertNotIn("carried", data[policy.ROUTER][0])
            self.assertFalse([line for line in lines if "kernel" in line])

    def test_each_source_goes_through_the_filter_as_what_it_is(self):
        rules = {"out": ["if (protocol dhcp) { reject } else { accept }"]}
        _, lines = self.carried(rules=rules, ROUTER=[{**self.ROUTER, "redistribute": "static,dhcp", "out-filter": "out"}])
        called = [line.removeprefix("call ") for line in lines if line.startswith("call ")]
        self.assertEqual(len(called), 2)
        ends = {name.split("_")[2]: next(line for line in lines if line.startswith(f"route-map {name} ")).split()[2] for name in called}
        self.assertEqual(ends, {"dhcp": "deny", "static": "permit"})

    def test_other_protocols_take_static_routes_too(self):
        rip = {"RIP_INSTANCE": [{"name": "r1", "redistribute": "static"}], "RIP": [{"name": "t", "instance": "r1", "interfaces": "ether2"}]}
        system = {"name": "i1", "afi": "ip,ipv6", "areas": "49.0001", "system-id": "0102.0304.0506", "l1-redistribute": "dhcp", "l2-redistribute": "static,dhcp"}
        vpn = {"instance": "b1", "vrf": "blue", "route-distinguisher": "65010:1", "redistribute": "static,rip"}
        self.assertTrue([line for line in self.carried(**rip)[1] if line.startswith("redistribute kernel route-map ")])
        lines = self.carried(ISIS=[system])[1]
        self.assertEqual(sorted(" ".join(line.split()[:4]) for line in lines if line.startswith("redistribute ") and " kernel " in line),
                         ["redistribute ipv4 kernel level-1", "redistribute ipv4 kernel level-2"])
        lines = self.carried(INSTANCE=[BGP], VPN=[vpn])[1]
        self.assertIn("redistribute rip", lines)
        self.assertTrue([line for line in lines if line.startswith("redistribute kernel route-map ")])

    def test_a_bgp_peer_gets_the_sources_of_its_own_connection(self):
        peers = [{**PEER, "redistribute": "static"}, {**PEER, "name": "c2", "remote-address": "10.0.0.3", "redistribute": "dhcp"}]
        data, lines = self.carried(INSTANCE=[BGP], BGP=peers)
        self.assertEqual(len([line for line in lines if line.startswith("redistribute kernel")]), 1)
        self.assertNotIn("redistribute dhcp", lines)
        for name, other in (("ORB_2", "198.18.7.0/24"), ("ORB_3", "198.18.8.1/32")):
            at = next(place for place, line in enumerate(lines) if line.startswith(f"route-map {name} deny 2") and len(line.split()[-1]) == 2)
            self.assertEqual(lines[at + 1], "match source-protocol kernel")
            listed = lines[at + 2].rpartition(" ")[2]
            self.assertIn(f"ip prefix-list {listed} seq 1 permit {other}", lines)
        rules = {"out": ["if (protocol static) { accept }"]}
        lines = self.carried(rules=rules, INSTANCE=[BGP], BGP=[{**PEER, "redistribute": "static", "output-filter": "out"}])[1]
        self.assertEqual(sum(line == "match source-protocol kernel" for line in lines), 1)
        self.assertEqual(sum(line == "match source-protocol static" for line in lines), 1)

    def test_a_computed_way_passes_the_hops(self):
        class Link:
            def __init__(self, local, peer, metric):
                self.local, self.peer, self.row = local, peer, {"te-metric": metric, "resource-class": 0}
                self.ready, self.available = (lambda: True), (lambda *_: 10**9)

        links = {1: Link("10.0.0.1", "10.0.0.2", 1), 2: Link("10.0.1.1", "10.0.1.2", 5)}
        topology = [{"from-address": a, "to-address": b, "te-metric": 1, "resource-class": 0, "bandwidth": "1G", "disabled": False}
                    for a, b in (("10.0.0.2", "10.0.2.2"), ("10.0.1.2", "10.0.2.2"), ("10.0.2.2", "10.0.9.9"), ("10.0.2.2", "10.0.3.3"), ("10.0.3.3", "10.0.9.9"))]
        ted = type("Ted", (), {"edges": {}})

        def way(hops):
            return " ".join(address[5:] for address in rsvp.compute(
                "10.0.0.1", "10.0.9.9", 1, {"setup-priority": 7, "hops": hops}, links, topology, ted, "*1"))
        for hops, expected in (("", "0.2 2.2 9.9"), ("10.0.1.2/loose", "1.2 2.2 9.9"), ("10.0.3.3/loose", "0.2 2.2 3.3 9.9"),
                               ("10.0.1.2,10.0.2.2,10.0.3.3", "1.2 2.2 3.3 9.9"), ("10.0.9.9/loose", "0.2 2.2 9.9")):
            self.assertEqual(way(hops), expected, hops)
        for hops in ("10.0.2.2", "10.0.2.2/loose,10.0.9.9,10.0.3.3", "10.0.7.7/loose"):
            with self.assertRaisesRegex(ValueError, "No constrained path"):
                way(hops)

    def test_openflow_numbers_a_switch(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for number, (name, mac) in enumerate((("lo", None), ("ether2", "02:00:00:00:00:0b"), ("ether1", "02:00:00:00:00:0a")), 1):
            (folder / name).mkdir()
            (folder / name / "ifindex").write_text(str({"ether1": 2, "ether2": 3}.get(name, 1)))
            if mac:
                (folder / name / "device").mkdir()
                (folder / name / "address").write_text(mac + "\n")
        with patch.object(extras, "Path", lambda *_: folder):
            self.assertEqual(extras._numbered({}, []), "1/02:00:00:00:00:0A")
            self.assertEqual(extras._numbered({"a": {"datapath-id": "1/02:00:00:00:00:0A"}}, [{"datapath-id": "2/02:00:00:00:00:0A"}]), "3/02:00:00:00:00:0A")
        with patch.object(extras, "Path", lambda *_: folder / "none"):
            self.assertEqual(extras._numbered({}, []), "auto")

    def test_ldp_interfaces_wait_for_an_instance(self):
        data = tables(LDP_INTERFACE=[{"interface": "ether2"}, {"interface": "ether3", "disabled": True}])
        self.assertTrue(routing._release(data, policy.LDP, {}))
        self.assertEqual([row.get("waiting") for row in data[policy.LDP_INTERFACE]], ["there is no LDP instance that works", None])
        self.assertFalse(routing._release(data, policy.LDP, {}))

    def test_a_refusal_has_a_reason(self):
        for menu, store in stores.stores().items():
            spec = engine.menus().get(menu, {})
            writable = {*spec.get("add", ()), *(() if isinstance(spec.get("set"), str) else spec.get("set") or ())}
            if not isinstance(store, stores.Protocol) or not writable:
                continue
            known = {*store.names, *store.fixed, *spec.get("stored", ()), *store.owned, *getattr(store, "refused", {})}
            with self.subTest(menu):
                self.assertEqual(sorted(writable - known - {"comment", "disabled"}), [])


class Loopback(unittest.TestCase):
    """FRR takes no OSPF network type for a loopback interface, and the interface of a VRF is one for it."""

    def lines(self, interfaces, version=2, matched=None, **more):
        kept = {"matched": matched} if matched is not None else {}
        data = tables(ROUTER=[{"name": "o1", "version": version, "router-id": "1.1.1.1", **more}],
                      AREA=[{"name": "a0", "instance": "o1", "area-id": "0.0.0.7"}],
                      OSPF=[{"area": "a0", "interfaces": interfaces, "network-type": "broadcast", "cost": 1, **kept}])
        found, place = {}, None
        for line in policy.render(policy.Plan(data).commands):
            if not line.startswith(" "):
                place = line.partition("interface ")[2]
            elif place:
                found.setdefault(place, []).append(line.strip())
        return found

    def test_no_network_type_on_a_loopback_interface(self):
        for given, more in (("lo", {}), ("ether2,lo", {}), ("CORE", {"matched": "ether2,lo"}), ("red,ether2", {"vrf": "red"})):
            with self.subTest(given, **more):
                for name, lines in self.lines(given, **more).items():
                    self.assertIn("ip ospf area 0.0.0.7", lines)
                    self.assertIn("ip ospf cost 1", lines)
                    self.assertEqual("ip ospf network broadcast" in lines, name == "ether2")

    def test_version_3_takes_it(self):
        self.assertIn("ipv6 ospf6 network broadcast", self.lines("lo", 3)["lo"])

    def test_a_list_brings_it_with_an_address_of_its_own(self):
        members = {"CORE": {"lo", "ether2"}, "all": {"lo", "ether1", "ether2"}}
        for address, lists in (("127.0.0.1", "ether2"), ("fe80::1", "ether2"), ("7.7.7.7", "ether2,lo"), ("fd00::7", "ether2,lo")):
            data = tables(ROUTER=[{"name": "o1", "router-id": "1.1.1.1"}], AREA=[{"name": "a0", "instance": "o1", "area-id": "0.0.0.0"}],
                          OSPF=[{"area": "a0", "interfaces": "CORE"}], RIP_INSTANCE=[{"name": "r1"}],
                          RIP=[{"instance": "r1", "interfaces": "CORE"}])
            links = {"lo": ("default", [match.ip.ip_address(address)]), "ether2": ("default", [])}
            match.fill(data, match.Matcher(set(members), members, links))
            with self.subTest(address):
                self.assertEqual(data[policy.OSPF][0]["matched"], lists)
                self.assertEqual(data[policy.RIP][0]["matched"], "ether2")

    def test_networks_find_it(self):
        matcher = match.Matcher({"all"}, {"all": {"lo", "ether1"}}, {
            "lo": ("default", [match.ip.ip_address("127.0.0.1"), match.ip.ip_address("7.7.7.7")]), "ether1": ("default", [])})
        self.assertEqual(matcher.find({"networks": "7.7.7.0/24"}, "default", set(), matcher.loop()), ["lo"])


class LabelInterfaces(unittest.TestCase):
    """An entry of LDP names an interface or a list. The first one that fits an interface decides about it."""
    ROUTER = {"lsr-id": "1.1.1.1", "transport-addresses": "1.1.1.1"}
    MEMBERS = {"CORE": {"ether2", "ether3"}, "all": {"lo", "ether1", "ether2", "ether3", "wire1", "red1"}, "dynamic": set(), "none": set()}

    def filled(self, *names, **more):
        data = tables(LDP=[self.ROUTER], LDP_INTERFACE=[name if isinstance(name, dict) else {"interface": name} for name in names], **more)
        links = {name: ("red" if name == "red1" else "default", []) for name in self.MEMBERS["all"]}
        match.fill(data, match.Matcher(set(self.MEMBERS), self.MEMBERS, links))
        return data

    def found(self, *names, **more):
        return [row.get("matched") for row in self.filled(*names, **more)[policy.LDP_INTERFACE]]

    def test_the_first_entry_that_fits_decides(self):
        self.assertEqual(self.found("ether2", "CORE", "all"), [None, "ether3", "ether1,wire1"])
        self.assertEqual(self.found("all", "ether2"), ["ether1,ether2,ether3,wire1", ""])
        self.assertEqual(self.found({"interface": "CORE", "disabled": True}, "ether2"), [None, None])
        self.assertEqual(self.found("dynamic", "none"), ["", ""])

    def test_the_port_of_a_wire_is_not_brought_by_a_list(self):
        self.assertEqual(self.found("all", VPLS=[{"name": "wire1", "remote-peer": "2.2.2.2", "vpls-id": 5}]), ["ether1,ether2,ether3"])

    def test_the_number_of_a_removed_list_stands_for_nothing(self):
        self.assertEqual(self.found("*2000011", "ether2"), ["", None])

    def test_frr_gets_every_interface_with_the_timers_of_its_entry(self):
        data = self.filled({"interface": "CORE", "hello-interval": "2s", "hold-time": "7s"}, "all")
        lines = [line.strip() for line in policy.render(policy.Plan(data).commands)]
        self.assertEqual([line for line in lines if line.startswith("interface ")], [f"interface ether{number}" for number in (2, 3, 1)] + ["interface wire1"])
        self.assertEqual(lines.count("discovery hello interval 2"), 2)
        self.assertFalse([line for line in lines if "CORE" in line or "all" in line])

    def test_one_name_and_nothing_else(self):
        for name in ("ether1,ether2", "!all", "", "a b", "*99x"):
            with self.subTest(name), self.assertRaisesRegex(ValueError, "one interface or one interface list"):
                tables(LDP_INTERFACE=[{"interface": name}])
        for kept in ("ether1,", "a b", "all", 5):
            with self.subTest(kept), self.assertRaisesRegex(ValueError, "Invalid interface match"):
                tables(LDP_INTERFACE=[{"interface": "CORE", "matched": kept}])

    def followed(self, old, new, *names, **more):
        file, given = Path(self.enterContext(tempfile.TemporaryDirectory())) / "frr.conf", []
        file.touch()
        data = tables(LDP=[self.ROUTER], LDP_INTERFACE=[{"interface": name} for name in names], **more)
        with patch.object(routing, "CONFIG", file), patch.object(routing, "LOCK", file.with_name("lock")), \
                patch.object(routing, "_startup", lambda: ("", "", "", data)), patch.object(routing.match, "settle") as settle, \
                patch.object(routing, "_awake"), patch.object(routing, "_run", lambda argv, **_: "[]"), \
                patch.object(routing, "_switch", lambda original, before, after, plan, now: given.append(now)):
            routing.follow_list(old, new)
        self.assertEqual(settle.called, bool(given))
        return given and given[0]

    def test_a_list_keeps_its_entries_under_another_name(self):
        now = self.followed("CORE", "EDGE", "CORE", "ether2", "CORE2", ROUTER=[{"name": "o1", "router-id": "1.1.1.1"}],
                            AREA=[{"name": "a0", "instance": "o1", "area-id": "0.0.0.0"}], OSPF=[{"area": "a0", "interfaces": "ether1,CORE"}])
        self.assertEqual([row["interface"] for row in now[policy.LDP_INTERFACE]], ["EDGE", "ether2", "CORE2"])
        self.assertEqual(now[policy.OSPF][0]["interfaces"], "ether1,EDGE")

    def test_a_list_that_goes_leaves_its_number(self):
        self.assertEqual([row["interface"] for row in self.followed("CORE", "*2000011", "CORE")[policy.LDP_INTERFACE]], ["*2000011"])
        self.assertEqual(self.followed("OTHER", "*2000011", "CORE"), [])

    def test_another_place_is_looked_at_again(self):
        data = tables(LDP=[self.ROUTER], LDP_INTERFACE=[{"interface": "ether2"}, {"interface": "CORE"}])
        last = data[policy.LDP_INTERFACE][1]
        with patch.object(routing, "_startup", lambda: ("", "", "", data)), patch.object(routing, "_switch", lambda *_: None), \
                patch.object(routing, "_run", lambda argv, **_: "[]"), patch.object(routing.match, "settle") as settle:
            routing._managed_change(policy.LDP_INTERFACE, "move", {".id": last[".id"], "destination": data[policy.LDP_INTERFACE][0][".id"]})
        self.assertEqual([row["interface"] for row in settle.call_args[0][0][policy.LDP_INTERFACE]], ["CORE", "ether2"])

    def test_the_console_says_which_entry_does_nothing(self):
        store = stores.LdpInterface.__new__(stores.LdpInterface)
        rows = [{".id": "*A", "interface": "all", "matched": "ether1"}, {".id": "*B", "interface": "ether1", "matched": ""},
                {".id": "*C", "interface": "none", "matched": ""}, {".id": "*D", "interface": "ether1", "matched": "", "disabled": True}]
        with patch.object(store, "raw", lambda: rows, create=True), patch.object(stores.socket, "if_nameindex", lambda: [(1, "lo"), (2, "ether1")]), \
                patch.object(stores.Ldp, "rows", lambda _: [{"_key": row[".id"]} for row in rows]):
            self.assertEqual([row.get(".about") for row in store.rows()], [None, "an earlier entry has this interface", None, None])
        with patch("openros_mpls.known", lambda name: name == "CORE"):
            store.check({}, None, {"interface": "CORE"})
            with self.assertRaisesRegex(ValueError, "input does not match any value of interface"):
                store.check({}, None, {"interface": "CORE2"})


class LabelFilters(unittest.TestCase):
    """Rules that FRR cannot tell apart wait, and the file of an older release is taken over."""
    ROUTER, ONE = LabelInterfaces.ROUTER, {"prefix": "10.0.0.0/8", "neighbor": "3.3.3.3", "accept": False}
    REST = {"prefix": "0.0.0.0/0", "accept": False}

    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.data = tables(LDP=[self.ROUTER])
        for name, value in (("_startup", lambda: ("", "", "", self.data)), ("_switch", self.switch), ("_run", lambda argv, **_: "[]")):
            self.enterContext(patch.object(routing, name, value))

    def switch(self, original, before, after, plan, data, held=False):
        policy.Plan(data)
        self.data = data

    def change(self, verb, **attrs):
        return routing._managed_change(ACCEPT, verb, attrs)[0]

    def waits(self):
        return ["waiting" in row for row in sorted(self.data[ACCEPT], key=lambda row: row["sequence"])]

    def test_a_rule_waits_until_the_others_make_it_possible(self):
        with routing.patience():
            self.assertIn("some neighbors only", self.change("add", **self.ONE)["waiting"])
            rest = self.change("add", **self.REST)[".id"]
            # Now nobody gets anything, which the lists of FRR can say.
            self.assertEqual(self.waits(), [False, False])
            self.change("disable", **{".id": rest})
            self.assertEqual(self.waits(), [True, False])
            self.change("enable", **{".id": rest})
            self.change("remove", **{".id": rest})
            self.assertEqual(self.waits(), [True])

    def test_the_later_rule_waits(self):
        with routing.patience():
            first = self.change("add", neighbor="3.3.3.3")[".id"]
            second = self.change("add", prefix="10.0.0.0/8", accept="no")[".id"]
            self.assertEqual(self.waits(), [False, True])
            # In the other order the prefix is refused for all, and the rule for the neighbor changes nothing.
            self.change("move", **{".id": second, "destination": first})
            self.assertEqual(self.waits(), [False, False])

    def test_without_patience_it_is_an_error_and_a_removal_works(self):
        with self.assertRaisesRegex(ValueError, "some neighbors only"):
            self.change("add", **self.ONE)
        self.assertEqual(self.data[ACCEPT], [])
        self.data = tables(LDP=[self.ROUTER], LDP_ACCEPT=[{**self.ONE, "sequence": 1}, {**self.REST, "sequence": 2}])
        self.change("remove", **{".id": self.data[ACCEPT][1][".id"]})
        self.assertEqual(self.waits(), [True])

    def test_a_filter_waits_for_an_instance(self):
        self.data = tables(LDP=[self.ROUTER], LDP_ACCEPT=[{**self.REST, "sequence": 1}])
        ident = self.data[policy.LDP][0][".id"]
        with routing.patience():
            routing._managed_change(policy.LDP, "disable", {".id": ident})
            self.assertIn("requires an LDP instance", self.data[ACCEPT][0]["waiting"])
            routing._managed_change(policy.LDP, "enable", {".id": ident})
        self.assertEqual(self.waits(), [False])

    def test_disabled_rows_do_not_hold_the_instance(self):
        off = {"disabled": True}
        self.data = tables(LDP=[self.ROUTER], LDP_ACCEPT=[{**self.REST, "sequence": 1, **off}], LDP_INTERFACE=[{"interface": "eth1", **off}],
                           LDP_NEIGHBOR=[{"transport": "3.3.3.3", "send-targeted": True, **off}])
        with routing.patience():
            routing._managed_change(policy.LDP, "remove", {".id": self.data[policy.LDP][0][".id"]})
            self.assertEqual(self.data[policy.LDP], [])
            self.assertEqual(self.waits(), [False])
            self.change("enable", **{".id": self.data[ACCEPT][0][".id"]})
        self.assertIn("requires an LDP instance", self.data[ACCEPT][0]["waiting"])


class OlderLabelFilters(unittest.TestCase):
    def test_the_file_of_an_older_release_gets_the_present_meaning(self):
        config = Path(self.enterContext(tempfile.TemporaryDirectory())) / "frr.conf"
        self.enterContext(patch.object(routing, "CONFIG", config))
        self.enterContext(patch.object(routing, "_read", lambda path: path.read_bytes()))
        rules = [{"prefix": "10.0.0.0/8", "sequence": 10}, {"prefix": "11.0.0.0/8", "sequence": 20, "accept": False}]
        # These two let one neighbor send a prefix and refused all others. Now FRR would have to refuse the rest for one neighbor only.
        single = [{"prefix": "10.0.0.0/8", "neighbor": "3.3.3.3", "sequence": 10}, {"neighbor": "3.3.3.3", "accept": False, "sequence": 20}]
        for listed, waits in ((rules, [False, False]), (single, [False, True])):
            data = tables(LDP=[LabelInterfaces.ROUTER], LDP_ACCEPT=listed)
            older = routing._render(data, policy.Plan(data, legacy_labels=True))
            self.assertNotIn("4294967295", older)
            with self.subTest(waits):
                config.write_text(older)
                found = routing._startup()[3]
                self.assertEqual(["waiting" in row for row in found[ACCEPT]], waits)
                self.assertNotEqual(routing._render(found, policy.Plan(found)), older)
                config.write_text(older.replace("permit 10.0.0.0/8", "permit 12.0.0.0/8"))
                with self.assertRaisesRegex(ValueError, "edited externally"):
                    routing._startup()


class Evpn(unittest.TestCase):
    def rendered(self, *entries, **peer):
        return frr(INSTANCE=[BGP], BGP=[{**PEER, "afi": "ip,evpn", **peer}], EVPN=[{"instance": "b1", "name": f"e{at}", **entry}
                                                                                    for at, entry in enumerate(entries)])

    def test_only_the_listed_networks_are_announced(self):
        lines = self.rendered({"vni": "700-701", "export-route-targets": "65010:7"}, {"vni": "900", "route-distinguisher": "65010:9"})
        for line in ("advertise-all-vni", "match evpn vni 700", "match evpn vni 701", "match evpn vni 900", "rd 65010:9",
                     "route-target export 65010:7", "neighbor 10.0.0.2 route-map OREVPN out", "match peer local"):
            self.assertIn(line, lines)
        # What this router made and nobody listed is held back. What comes from others goes on.
        self.assertLess(lines.index("route-map OREVPN deny 1000"), lines.index("route-map OREVPN permit 1001"))

    def test_nothing_is_announced_without_an_entry(self):
        self.assertNotIn("advertise-all-vni", self.rendered({"vni": "700", "disabled": True}))

    def test_what_would_be_wrong_is_refused(self):
        for entries in ([{"vni": "700"}, {"vni": "699-701"}], [{"vni": "700-701", "route-distinguisher": "65010:7"}],
                        [{"vni": "700", "vrf": "red"}], [{"vni": "0"}], [{"vni": "9-3"}], [{"vni": "16777216"}], [{"vni": "5,5"}]):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                self.rendered(*entries)

    def test_networks_are_put_in_order(self):
        self.assertEqual(policy._vnis("900, 700-701"), "700-701,900")


class Proxy(unittest.TestCase):
    UP = {".id": "*1", "interface": "ether1", "upstream": True, "disabled": False}
    DOWN = {".id": "*2", "interface": "ether2", "upstream": False, "disabled": False}

    def test_it_has_no_configuration_before_both_ends_are_there(self):
        row = {"threshold": 1, "alternative-subnets": ""}
        with patch.object(redundancy, "_interfaces", return_value=({"ether1": {}, "ether2": {}, "ether3": {}}, {})), \
                patch.object(redundancy, "_each", lambda rows, *_: rows), patch.object(redundancy, "_eligible", self.eligible):
            settings = {"quick-leave": True}
            self.assertIsNone(redundancy._igmp_config(settings, [{**self.UP, **row}]))
            self.assertIsNone(redundancy._igmp_config(settings, [{**self.UP, **row}, {**self.DOWN, **row, "interface": "down0"}]))
            text = redundancy._igmp_config(settings, [{**self.UP, **row}, {**self.DOWN, **row}]).decode()
        self.assertIn("phyint ether1 upstream", text)
        self.assertIn("phyint ether2 downstream", text)
        self.assertRegex(text, "phyint \"?ether3\"? disabled")

    @staticmethod
    def eligible(name, *_):
        if name == "down0":
            raise ValueError("it is down")

    def changed(self, rows, verb, attrs, row, fails=False):
        """The backend calls of one change, with the proxy off."""
        rows, calls = [dict(item) for item in rows], []

        def edited(path, what, values, target=None):
            calls.append((path.rpartition("/")[2], what))
            if values.get("enabled") == "yes" and fails:
                raise ValueError("PIM has the multicast routes")
            if what == "add":
                rows.append({".id": "*9", "disabled": False, **values, "upstream": values.get("upstream") == "yes"})
                return rows[-1]
        with patch.object(windows, "listed", lambda path: rows if path.endswith("/interface") else [{"enabled": False}]), \
                patch.object(windows, "edited", edited), patch.object(routing, "release_multicast", lambda: None):
            try:
                windows.proxy_change(verb, attrs, row)
            except ValueError as error:
                calls.append(str(error))
        return calls

    def test_the_second_end_switches_it_on(self):
        self.assertEqual(self.changed([], "add", {"interface": "ether1", "upstream": "yes"}, None), [("interface", "add")])
        self.assertEqual(self.changed([self.UP], "add", {"interface": "ether2"}, None), [("interface", "add"), ("igmp-proxy", "set")])

    def test_an_add_that_cannot_start_it_is_undone(self):
        self.assertEqual(self.changed([self.UP], "add", {"interface": "ether2"}, None, fails=True),
                         [("interface", "add"), ("igmp-proxy", "set"), ("interface", "remove"), "PIM has the multicast routes"])

    def test_interfaces_that_come_from_a_list_do_not_count(self):
        rows = [self.UP, {**self.DOWN, "dynamic": True}]
        self.assertEqual(self.changed(rows, "set", {"threshold": "2"}, self.UP), [("interface", "set")])


class Lists(unittest.TestCase):
    ROUTES = {"ip": [{"_key": "1", "static": "true", "dst-address": "10.2.0.0/24", "gateway": "10.0.0.1", "immediate-gw": "10.0.0.1%ether1",
                      "active": "true", "distance": "1", "routing-table": "main"},
                     {"_key": "2", "static": "true", "dst-address": "10.1.0.0/24", "gateway": "10.9.0.1", "distance": "1",
                      "routing-table": "main"},
                     {"_key": "3", "static": "true", "dst-address": "10.3.0.0/24", "gateway": "10.0.0.1", "disabled": "true"},
                     {"_key": "4", "vpn": "true", "dst-address": "10.4.0.0/24", "gateway": "ppp1", "active": "true", "distance": "1",
                      "immediate-gw": "ppp1", "routing-table": "main"}],
              "ipv6": [{"_key": "5", "connect": "true", "dst-address": "fe80::/64", "gateway": "ether1", "active": "true",
                        "immediate-gw": "ether1", "distance": "0", "routing-table": "main"}]}

    def setUp(self):
        self.changes = []
        for kind, family in ((stores.Routes, "ip"), (stores.SixRoutes, "ipv6")):
            self.enterContext(patch.object(kind, "rows", lambda _, family=family: [dict(row) for row in self.ROUTES[family]]))
            self.enterContext(patch.object(kind, "derive", lambda *_: None))
            self.enterContext(patch.object(kind, "set", lambda _, *change: self.changes.append(change)))
        self.enterContext(patch.object(stores, "up", return_value={"ether1", "pimreg"}))
        self.enterContext(patch.object(stores.socket, "if_nameindex", return_value=[(2, "ether1"), (3, "pimreg"), (4, "ether2")]))
        self.store = stores.RouteList(engine.menus()["routing/route"])

    def test_all_families_are_one_list(self):
        rows = self.store.rows()
        self.assertEqual([row["dst-address"] for row in rows],
                         ["10.3.0.0/24", "10.1.0.0/24", "10.2.0.0/24", "10.4.0.0/24", "fe80::%ether1/64", "ether1"])
        self.assertEqual([row["contribution"] for row in rows],
                         ["(unknown)", "unreachable", "active", "active", "active", "active"])
        self.assertEqual([row.get("belongs-to") for row in rows], [None, "static", "static", "vpn", "connected", "interface"])
        self.assertEqual(rows[1]["immediate-gw"], "")

    def test_only_routes_of_the_user_can_be_changed(self):
        self.store.set("ip 1", {"comment": "x"}, {"comment"})
        self.assertEqual(self.changes, [("1", {"comment": "x"}, {"comment"})])
        for key in ("ip 4", "ipv6 5", "link ether1", "ip 77"):
            with self.subTest(key=key), self.assertRaises(engine.EngineError):
                self.store.set(key, {"comment": "x"}, {"comment"})

    def test_sources_are_counted(self):
        found = {row["name"]: row for row in stores.origins()}
        self.assertEqual({name: row["total-route-count"] for name, row in found.items() if row["total-route-count"] != "0"},
                         {"static": "2", "vpn": "1", "connected": "1", "interface": "1"})
        self.assertEqual(found["connected"]["route-count"].split(",")[2], "1")

    def test_frr_knows_the_distance(self):
        answer = {"default": {"10.1.0.0/24": [{"installed": True, "distance": 110}, {"distance": 200}]},
                  "red": {"10.1.0.0/24": [{"installed": True, "distance": 20}]}}
        with patch.object(views, "_route_snapshot", return_value=answer):
            self.assertEqual(views.distances(views.offers(None, "ip")), {("main", "10.1.0.0/24"): "110", ("red", "10.1.0.0/24"): "20"})

    def test_a_menu_without_a_backend_says_so(self):
        for menu, (_, words) in stores.ELSEWHERE.items():
            store = stores.Elsewhere(engine.menus()[menu], list, words)
            with self.subTest(menu=menu), self.assertRaisesRegex(engine.EngineError, "^" + words[:20]):
                store.add({})


class Commands(unittest.TestCase):
    def written(self, **values):
        with patch.object(windows, "edited") as edited:
            commands.wizard({"chain": "wb", **{key.replace("_", "-"): value for key, value in values.items()}}, [])
        return edited.call_args.args[2]["rule"]

    def test_the_wizard_writes_rules_as_the_original(self):
        for values, rule in (
                ({"dst": "10.0.0.0/8", "dst_len": "24", "action": "accept"}, "if (dst == 10.0.0.0/8 && dst-len == 24) { accept; }"),
                ({"bgp_local_pref": "!100", "bgp_origin": "igp", "action": "reject"},
                 "if (bgp-origin igp && not bgp-local-pref in 100) { reject; }"),
                ({"dst_len": "8-24", "action": "accept"}, "if (dst-len in 8-24) { accept; }"),
                ({"bgp_as_path": "^65000", "set_bgp_med": "10"}, 'if (bgp-as-path "^65000") { set bgp-med 10; }'),
                ({"action": "jump", "jump_target_chain": "more"}, "jump more;"), ({"action": "accept"}, "accept;")):
            with self.subTest(rule=rule):
                self.assertEqual(self.written(**values), rule)

    def test_a_value_of_the_wizard_stays_a_value(self):
        for value in ("10.0.0.0/8) { accept; }", 'x"', "a\nb"):
            with self.subTest(value=value), self.assertRaises(engine.EngineError):
                self.written(dst=value, action="accept")
        with self.assertRaises(engine.EngineError):
            self.written(action="jump")

    def test_paths_are_compared_number_by_number(self):
        for pattern, fits in (("65001", True), ("^65001 .* 7$", True), ("^6500", False), ("^[65000-65010]", True), ("^[^65001]", False),
                              ("[[:mine:]]$", True), ("^65001 7$", False)):
            with self.subTest(pattern=pattern):
                self.assertEqual(bool(commands.path_matches(pattern, [65001, 65001, 9, 7], {"mine": [(5, 8)]})), fits)


if __name__ == "__main__":
    unittest.main()
