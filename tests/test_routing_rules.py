# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Named routing tables and policy rules: order, saved forms of earlier releases, replay and rollback."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_network as network
import openros_routing_rules as rules
import openros_runtime as runtime
import openros_sections as sections

SHOWN = {"from": "src", "to": "dst"}


class Kernel:
    """The part of ip rule the module uses."""

    def __init__(self):
        self.rules = {4: [], 6: []}
        self.fail = None

    def command(self, *args, stdin=None):
        family = 6 if "-6" in args else 4
        if "-batch" not in args:
            return json.dumps(self.rules[family])
        for line in stdin.splitlines():
            _, verb, *words = line.split()
            if self.fail and self.fail in line:
                self.fail = None
                raise ValueError("refused")
            rule = self.parse(words, family)
            if verb == "add":
                later = [n for n, other in enumerate(self.rules[family]) if other["priority"] > rule["priority"]]
                self.rules[family].insert(later[0] if later else len(self.rules[family]), rule)
            else:
                # Linux takes the first rule that has everything named.
                self.rules[family].remove(next(other for other in self.rules[family] if rule.items() <= other.items()))
        return ""

    @staticmethod
    def parse(words, family):
        rule, words = {"src": "all"}, list(words)
        while words:
            word = words.pop(0)
            if word in ("unreachable", "blackhole"):
                rule["action"] = word
                continue
            if word == "l3mdev":
                rule["l3mdev"] = None
                continue
            value = words.pop(0)
            if word == "realms":
                rule["flow_to"] = str(int(value) & 0xffff)
                if int(value) >> 16:
                    rule["flow_from"] = str(int(value) >> 16)
                continue
            if word in SHOWN:
                host, _, size = value.partition("/")
                rule[SHOWN[word]] = host
                if int(size) != (32 if family == 4 else 128):
                    rule[SHOWN[word] + "len"] = int(size)
            elif word == "fwmark":
                rule["fwmark"], rule["fwmask"] = value.split("/")
            else:
                key = {"pref": "priority", "lookup": "table", "suppress_prefixlength": "suppress_prefixlen"}.get(word, word)
                rule[key] = int(value) if key in ("priority", "suppress_prefixlen") else value
        return rule

    def own(self, family=4):
        """(priority, what the rule does) in the order the kernel tries them."""
        return [(r["priority"], r.get("action") or r["table"]) for r in self.rules[family] if r.get("protocol") == rules.OWNER]


class RoutingRules(unittest.TestCase):
    def setUp(self):
        # A start also sets the redirects and filters of the kernel, which here is the one of the test computer.
        self.enterContext(patch.object(runtime, "USUAL4", {}))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.kernel = Kernel()
        self.enterContext(patch.object(sections, "STORE", root / "sections.json"))
        self.enterContext(patch.object(sections, "_exclusive", lambda: self.enterContext(tempfile.TemporaryFile())))
        self.links = {}
        self.enterContext(patch.object(network, "load", lambda: {"links": self.links}))
        self.enterContext(patch.object(network, "command", side_effect=self.kernel.command))
        self.enterContext(patch("openros_firewall_rules.NUMBERS", root / "marks.json"))
        self.follow = self.enterContext(patch("openros_firewall.follow"))
        rules._undo.clear()

    def change(self, path, verb, **attrs):
        attrs = {(".id" if key == "id" else key.replace("_", "-")): value for key, value in attrs.items()}
        return sections._stored(path, sections.registry()[path], verb, attrs)

    def store(self):
        return json.loads(sections.STORE.read_text())["tables"]

    def test_order_marks_and_actions(self):
        lab = self.change(rules.TABLE, "add", name="lab")
        ident = rules.number(lab)
        self.assertGreater(ident, 255)
        first = self.change(rules.RULE, "add", src_address="192.0.2.0/24", table="lab", min_prefix="0")
        only = self.change(rules.RULE, "add", interface="eth1", routing_mark="lab", table="lab", action="lookup-only-in-table")
        self.change(rules.RULE, "add", dst_address="2001:db8::/32", action="drop")
        self.assertEqual(self.kernel.own(), [(10000, str(ident)), (10001, str(ident)), (10001, "unreachable")])
        self.assertEqual(self.kernel.own(6), [(10001, str(ident)), (10001, "unreachable"), (10002, "blackhole")])
        self.assertEqual(self.kernel.rules[4][0]["suppress_prefixlen"], 0)
        # The mark that a mangle rule gives, not the number of the table, which may need more bits than the mark has.
        self.assertEqual((self.kernel.rules[4][1]["fwmark"], self.kernel.rules[4][1]["fwmask"]), ("0x41000000", "0xff000000"))
        rules.move({".id": only[".id"], "destination": first[".id"]})
        self.assertEqual(self.kernel.own(), [(10000, str(ident)), (10000, "unreachable"), (10001, str(ident))])
        rules.move({".id": only[".id"], "destination": "end"})
        self.assertEqual([row[".id"] for row in self.store()[rules.RULE]][-1], only[".id"])
        with self.assertRaises(ValueError):
            rules.move({".id": only[".id"], "destination": "*1234"})

    def test_rules_follow_their_table(self):
        lab = self.change(rules.TABLE, "add", name="lab", table="100")
        rule = self.change(rules.RULE, "add", src_address="192.0.2.0/24", table="lab")
        self.change(rules.TABLE, "set", id=lab[".id"], name="office")
        self.assertEqual(self.store()[rules.RULE][0]["table"], "office")
        self.follow.assert_called_with(rules.TABLE, "lab", "office")
        self.change(rules.TABLE, "disable", id=lab[".id"])
        self.assertEqual(self.kernel.own(), [])
        self.assertTrue(rules.rule_rows(self.store())[0]["inactive"])
        self.change(rules.TABLE, "enable", id=lab[".id"])
        self.assertEqual(self.kernel.own(), [(10000, "100")])
        self.change(rules.TABLE, "remove", id=lab[".id"])
        self.assertEqual((self.kernel.own(), len(self.store()[rules.RULE])), ([], 1))
        # What is left waits for its table, with the reason, also when it is turned off and on again.
        for verb, reason in (("disable", ""), ("enable", "the table is not in use")):
            self.change(rules.RULE, verb, id=rule[".id"])
            row, = rules.rule_rows(self.store())
            self.assertEqual((row["inactive"], row["about"], self.kernel.own()), (True, reason, []))
        # A name that no table has is a mistake.
        for attrs in ({"table": "nowhere"}, {"table": "main", "routing_mark": "nowhere"}):
            with self.assertRaises(ValueError):
                self.change(rules.RULE, "add", **attrs)
        self.change(rules.TABLE, "add", name="office", table="101")
        self.assertEqual(self.kernel.own(), [(10000, "101")])

    def test_saved_by_an_earlier_release(self):
        saved = {"routing/table": [{".id": "*1", "name": "lab", "table": 120}],
                 "routing/rule": [{".id": "*2", "priority": 1500, "table": "lab", "src-address": "192.0.2.0/24", "disabled": False},
                                  {".id": "*3", "priority": 1200, "table": "main", "dst-address": "192.0.2.0/24", "action": "lookup"},
                                  {".id": "*4", "priority": 1300, "table": "lab", "src-address": "198.51.100.0/24", "disabled": True}]}
        sections.STORE.write_text(json.dumps({"schema": 1, "tables": saved}))
        with patch.object(runtime.detect, "boot"):
            runtime.boot(sections._load()["tables"])
        self.assertEqual(self.kernel.own(), [(1200, "254"), (1500, "120")])
        self.change(rules.RULE, "add", src_address="203.0.113.0/24", table="lab")
        self.assertEqual(self.kernel.own()[-1], (10000, "120"))
        # A chosen priority of a rule that is not ours stays theirs.
        self.kernel.rules[4].insert(0, {"priority": 1100, "src": "all", "table": "254"})
        with self.assertRaises(ValueError):
            self.change(rules.RULE, "add", src_address="192.0.2.0/24", table="lab", priority="1100")

    def test_replay_of_disabled_unnumbered_and_dangling_entries(self):
        saved = {"routing/table": [{".id": "*A1", "name": "one"}, {".id": "*A2", "name": "two", "disabled": True}],
                 "routing/rule": [{".id": "*1", "table": "two"}, {".id": "*2", "table": "gone"}, {".id": "*3", "table": "one"}]}
        sections.STORE.write_text(json.dumps({"schema": 1, "tables": saved}))
        with patch.object(runtime.detect, "boot"):
            runtime.boot(sections._load()["tables"])
        self.assertEqual(self.kernel.own(), [(10002, str(0x400000A1))])

    def test_failure_leaves_the_kernel_as_it_was(self):
        self.change(rules.RULE, "add", src_address="192.0.2.0/24", table="main")
        before = json.dumps(self.kernel.rules)
        self.kernel.fail = "198.51.100.0/24"
        with self.assertRaises(ValueError):
            self.change(rules.RULE, "add", src_address="198.51.100.0/24", table="main")
        self.assertEqual(json.dumps(self.kernel.rules), before)
        for verb, attrs in (("add", {"table": "main"}), ("remove", {"id": self.store()[rules.RULE][0][".id"]})):
            with patch.object(sections, "atomic", side_effect=OSError), self.assertRaises(OSError):
                self.change(rules.RULE, verb, **attrs)
            self.assertEqual(json.dumps(self.kernel.rules), before)

    def test_refused_values(self):
        self.links = {"red": {"kind": "vrf", "table": "300"}}
        for path, attrs in ((rules.TABLE, {"name": "main"}), (rules.TABLE, {"name": "x", "table": "254"}),
                            (rules.TABLE, {"name": "red"}), (rules.TABLE, {"name": "x", "table": "300"}),
                            (rules.RULE, {"table": "main", "src_address": "192.0.2.0/24", "dst_address": "2001:db8::/32"}),
                            (rules.RULE, {"table": "main", "action": "mangle"}), (rules.RULE, {"table": "main", "priority": "50"}),
                            (rules.RULE, {"table": "main", "interface": "a b"}), (rules.RULE, {"table": "main", "min_prefix": "200"})):
            with self.subTest(attrs), self.assertRaises(ValueError):
                self.change(path, "add", **attrs)
        self.assertEqual(self.kernel.rules, {4: [], 6: []})
        self.change(rules.RULE, "add", table="red")
        # What finds no way in the table of its VRF ends there.
        self.assertEqual(self.kernel.own(), [(2000, "unreachable"), (10000, "300")])

    def test_order_of_the_chains(self):
        self.kernel.rules[4] = [self.kernel.parse("pref 0 lookup 255 protocol 2".split(), 4)]
        usual = ["mangle", "vrf-lookup", "vrf-unreach", "local", "user", "main"]
        self.assertEqual(rules.arrangement({}), usual)
        rule = self.change(rules.RULE, "add", src_address="192.0.2.0/24", table="main", chain="early")
        self.assertEqual(self.kernel.own(), [])  # no order names its chain
        rules.arrange("mangle,early,vrf-lookup,vrf-unreach,local,user,main")
        # Linux looks up its own addresses first, unless a chain comes before them.
        self.assertEqual([(r["priority"], r["table"]) for r in self.kernel.rules[4]], [(700, "254"), (9000, "255")])
        rules.arrange("mangle,vrf-lookup,vrf-unreach,local,user,early,main")
        self.assertEqual([(r["priority"], r["table"]) for r in self.kernel.rules[4]], [(0, "255"), (31000, "254")])
        for wrong in ("main,local,mangle,vrf-lookup", "mangle,vrf-lookup,local", "mangle,vrf-lookup,local,main,nobody",
                      "mangle,mangle,vrf-lookup,local,main", "mangle,vrf-lookup,local,a b,main"):
            with self.subTest(wrong), self.assertRaises(ValueError):
                rules.arrange(wrong)
        self.assertEqual([(r["priority"], r["table"]) for r in self.kernel.rules[4]], [(0, "255"), (31000, "254")])
        sections.validate_settings(json.loads(sections.STORE.read_text()))
        with patch.object(runtime.detect, "boot"):
            runtime.boot(sections._load()["tables"])
        self.assertEqual(self.kernel.own(), [(31000, "254")])
        rules.arrange(",".join(usual))
        self.assertNotIn(rules.ORDER, self.store())
        self.change(rules.RULE, "remove", id=rule[".id"])
        self.assertEqual(self.kernel.own(), [])

    def test_realms_and_packets_of_a_vrf(self):
        self.links = {"red": {"kind": "vrf", "table": "300"}}
        self.change(rules.RULE, "add", src_address="192.0.2.0/24", table="main", realm="70000")
        realm = self.kernel.rules[4][-1]
        self.assertEqual((realm["flow_from"], realm["flow_to"]), ("1", "4464"))
        with self.assertRaises(ValueError):
            self.change(rules.RULE, "add", src_address="2001:db8::/32", table="main", realm="7")
        self.change(rules.RULE, "add", table="main", vrf="yes")
        self.assertEqual([(r.get("iif"), r.get("oif")) for r in self.kernel.rules[4][-2:]], [("red", None), (None, "red")])
        self.links = {}
        rules.refresh()
        self.assertEqual(self.kernel.own(), [(10000, "254")])  # without a VRF nothing is one of its packets


class Advertisements(unittest.TestCase):
    def test_a_router_forgets_what_it_learned_before_it_was_one(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name, accept, forwarding in (("all", 1, 1), ("lan", 1, 1), ("wan", 2, 1), ("host", 1, 0)):
            (folder / name).mkdir()
            (folder / name / "accept_ra").write_text(f"{accept}\n")
            (folder / name / "forwarding").write_text(f"{forwarding}\n")
        (folder / "gone").mkdir()
        live = json.dumps([{"ifname": "lan", "addr_info": [
            {"local": "2001:db8:5::1", "prefixlen": 64, "scope": "global"},
            {"local": "2001:db8:6::1", "prefixlen": 64, "scope": "global", "protocol": "kernel_ra"},
            {"local": "fe80::1", "prefixlen": 64, "scope": "link", "protocol": "kernel_ll"}]}])
        routes = json.dumps([{"dst": "2001:db8:5::/64", "protocol": "kernel", "expires": 500}, {"dst": "2001:db8:6::/64", "protocol": "kernel", "expires": 500},
                             {"dst": "2001:db8:7::/64", "protocol": "kernel"}])
        with (patch.object(runtime, "CONF6", folder),
              patch.object(network, "command", side_effect=lambda *words: routes if "route" in words else live) as command):
            runtime.unlearned()
        # The settings of wan say yes, and host is no router. An address of the configuration has no origin and stays.
        self.assertEqual([" ".join(call.args[1:]) for call in command.call_args_list],
                         ["-j -6 addr show dev lan", "-6 addr del 2001:db8:6::1/64 dev lan", "-j -6 route show dev lan proto kernel",
                          "-6 route del 2001:db8:6::/64 dev lan proto kernel", "-6 route flush dev lan proto ra"])


if __name__ == "__main__":
    unittest.main()
