# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The console's firewall, queue and IPv6 menus: what a change keeps, what a listing says, and that an export comes back."""
import contextlib
import ipaddress as ip
from pathlib import Path
import shlex
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "rootfs/usr/local/bin"), str(ROOT / "tests")]
import sandbox  # noqa: F401
import engine_fixture
import openros_admin as admin
import openros_config as config
import openros_conntrack as conntrack
import openros_dhcp6 as dhcp6
import openros_dhcp6_events as events
import openros_dhcp_edge as edge
import openros_engine as engine
import openros_engine_firewall as menus
import openros_firewall as firewall
import openros_firewall_rules as rules
import openros_interfaces as interfaces
import openros_ipv6 as ipv6
import openros_ipv6_address as address6
import openros_network as network
import openros_qos as qos
import openros_sections as sections
from openros_engine import EngineError, Incomplete
from openros_engine_sections import Section


class Console(unittest.TestCase):
    """The menus on their own backends. The files are in a temporary folder and nothing reaches a kernel."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        for module, names in ((firewall, ("STATE", "NAMES", "TIMED", "ROUTES", "GROUPS")), (rules, ("NUMBERS",)), (conntrack, ("STATE",)),
                              (ipv6, ("STATE", "RUN", "NAMES")), (qos, ("STATE", "LOCK", "RUN", "NETWORKS")), (sections, ("STORE",))):
            for name in names:
                self.mock(module, name, self.folder / f"{module.__name__}-{name.lower()}")
        (self.folder / "openros_qos-networks").mkdir()
        self.kernel = self.mock(firewall, "_apply")
        self.mock(firewall, "_listing", return_value=[])
        # There are no sets that could take an entry, so the tables are written with each change.
        self.mock(firewall, "_nft", side_effect=ValueError("No such file or directory"))
        self.mock(firewall, "_look_up_later")
        for module, names in ((ipv6, ("_apply_firewall", "_apply_ipv4", "_apply_ra", "_apply_proxy")), (qos, ("_apply",)),
                              (sections, ("remember_native",))):
            for name in names:
                self.mock(module, name)
        for name in ("_counters", "_dropped", "backlog"):
            self.mock(qos, name, return_value={})
        self.mock(network, "command", return_value="[]")
        self.mock(admin, "HISTORY", self.folder / "history.json")
        engine_fixture.private(self, folder.name)
        self.router = self.start()

    def mock(self, where, name, *arguments, **options):
        return self.enterContext(patch.object(where, name, *arguments, **options))

    def start(self):
        stores = {name: store for name, store in menus.stores().items() if name.startswith(("ip/firewall/", "ipv6/firewall/", "ipv6/nd/", "ipv6/pool", "queue/"))}
        for name in ("queue/type", "ipv6/pool/used"):
            stores[name] = Section(name, engine.menus()[name], sections.registry()[name])
        for store in stores.values():
            store.system = engine_fixture.Lab()
        return engine.Engine(stores, path=self.folder / "engine.json")

    def run_line(self, line):
        return self.router.command(shlex.split(line))

    def rows(self, menu):
        return self.router.rows(menu, {})

    def export(self, menu, *words):
        path = "/" + menu.replace("/", " ") + " "
        lines = self.router.command(["/" + menu, "export", "terse", *words]).split("\n")
        return [line.removeprefix(path) for line in lines if line.startswith(path)]


class Rules(Console):
    def test_rules_that_follow_each_other_reach_the_kernel_at_once(self):
        for menu, net, load in (("ip/firewall/filter", "192.0.2.", self.kernel), ("ip/firewall/mangle", "192.0.2.", ipv6._apply_ipv4),
                                ("ipv6/firewall/filter", "2001:db8::", ipv6._apply_firewall)):
            with self.subTest(menu=menu):
                load.reset_mock()
                lines = [["/" + menu, "add", "chain=forward", "action=accept", f"src-address={net}{n}"] for n in range(1, 9)]
                self.assertEqual((self.router.several(lines), load.call_count), (8, 1))
                numbers = [row[".id"] for row in self.rows(menu)]
                self.run_line(f"/{menu} remove " + ",".join(numbers[:3]))
                self.run_line(f"/{menu} disable " + ",".join(numbers[3:5]))
                self.assertEqual(load.call_count, 3)
                rows = self.rows(menu)
                self.assertEqual([(row["src-address"].partition("/")[0], row.get("disabled", "false")) for row in rows],
                                 [(f"{net}{n}", "true" if n < 6 else "false") for n in range(4, 9)])
                # The kernel takes all of them or none.
                load.side_effect = ValueError("no room")
                self.assertEqual(self.router.several(lines), 0)
                with self.assertRaisesRegex(ValueError, "no room"):
                    self.run_line(f"/{menu} remove " + ",".join(numbers[3:5]))
                self.assertEqual(self.rows(menu), rows)
                load.side_effect = None
                # A line with a mistake ends the group. What is before it counts.
                self.assertEqual(self.router.several([*lines[:2], [*lines[0], "colour=red"], lines[3]]), 2)
                self.assertEqual(len(self.rows(menu)), 7)

    def test_a_change_keeps_the_matchers_it_does_not_name(self):
        firewall.change("filter", "add", {"chain": "forward", "action": "accept", "protocol": "tcp", "dst-port": "22", "ttl": "less-than:5"})
        self.run_line("/ip/firewall/filter set 0 comment=changed")
        self.run_line("/ip/firewall/filter disable 0")
        row, = self.rows("ip/firewall/filter")
        self.assertEqual({key: row.get(key) for key in ("protocol", "dst-port", "ttl", "comment", "disabled")},
                         {"protocol": "tcp", "dst-port": "22", "ttl": "less-than:5", "comment": "changed", "disabled": "true"})
        self.run_line("/ip/firewall/filter set 0 !ttl dst-port=23")
        row, = self.rows("ip/firewall/filter")
        self.assertEqual((row.get("ttl"), row["dst-port"]), (None, "23"))

    def test_what_the_reference_takes_with_a_mark_in_front(self):
        """Values of the filter as the recorded router keeps them. See docs/REFERENCE-LAB.md."""
        self.mock(rules, "routing_tables", return_value={"main": (0, 254), "t1": (65, 1001)})
        self.router.stores["routing/table"] = engine.Memory()
        self.router.names = lambda menu, old=self.router.names: ["main", "t1"] if menu == "routing/table" else old(menu)
        for given, kept in (("src-mac-address=!02-11-11-11-11-11", "!02:11:11:11:11:11"), ("connection-state=!related,established", "!established,related"),
                            ("connection-type=!ftp", "!ftp"), ("dst-address-type=!broadcast,local", "!local,broadcast"), ("routing-mark=!t1", "!t1"),
                            ("routing-mark=main", "main"), ("limit=10000/1m,1500", "10k/1m,1500"), ("limit=1500000,5000:bit", "1500k,5k:bit"),
                            ("dst-limit=10k/1m,5,dst-address", "10000/1m,5,dst-address"), ("connection-rate=0-1500000", "0-1500k"),
                            ("connection-bytes=0-1M", "0-1000000"), ("fragment=yes", "true"), ("hotspot=!auth,from-client", "from-client,!auth"),
                            ("ingress-priority=!3", "!3"), ("time=!8h-17h,mon", "!8h-17h,mon")):
            with self.subTest(given=given):
                self.run_line("/ip/firewall/filter add chain=forward action=accept " + given)
                row = self.rows("ip/firewall/filter")[-1]
                self.assertEqual(row[given.partition("=")[0]], kept)
        for given, text in (("nth=2", "failure: nth_every and nth_packet must be > 0"), ("action=reject reject-with=tcp-reset", "failure: can do reject with tcp reset only"),
                            ("routing-mark=t2", "input does not match any value of mark"), ("dst-limit=!10,5,src-address", "dst-limit"),
                            ("time=!0s-1d", "never matches")):
            with self.subTest(given=given), self.assertRaisesRegex(EngineError, text):
                self.run_line("/ip/firewall/filter add chain=forward " + given)

    def test_an_entry_can_be_dynamic_without_an_end(self):
        for family, address in (("ip", "192.0.2.7"), ("ipv6", "2001:db8::7")):
            menu, seen = f"{family}/firewall/address-list", lambda: [
                (row["address"].split("/")[0], row.get("dynamic", "false"), row.get("timeout")) for row in self.rows(menu)]
            with self.subTest(family=family):
                self.run_line(f"/{menu} add list=lab address={address} comment=here dynamic=yes")
                self.assertEqual((seen(), self.export(menu)), ([(address, "true", None)], []))
                self.run_line(f"/{menu} set 0 comment=there")
                self.assertEqual((seen(), self.rows(menu)[0]["comment"]), ([(address, "true", None)], "there"))
                self.run_line(f"/{menu} set 0 dynamic=no")
                self.assertEqual((seen(), len(self.export(menu))), ([(address, "false", None)], 1))
                self.run_line(f"/{menu} set 0 dynamic=yes")
                self.assertEqual((seen(), self.export(menu)), ([(address, "true", None)], []))
                self.run_line(f"/{menu} set 0 timeout=1h")
                self.assertEqual([(entry, passing) for entry, passing, left in seen() if left], [(address, "true")])
                with self.assertRaises((engine.EngineError, ValueError)):
                    self.run_line(f"/{menu} add list=lab address=dynamic.lab dynamic=yes")
                self.run_line(f"/{menu} remove 0")
                self.assertEqual(seen(), [])
        self.assertEqual(firewall.elements([], [(firewall.ipaddress.ip_network("192.0.2.7/32"), firewall.ENDLESS),
                                                (firewall.ipaddress.ip_network("192.0.2.8/32"), 60)]),
                         ["192.0.2.7/32", "192.0.2.8/32 timeout 60s"])

    def test_values_of_another_action_wait_out_of_sight(self):
        for family in ("ip", "ipv6"):
            with self.subTest(family=family):
                menu = f"/{family}/firewall/filter"
                self.run_line(menu + " add chain=forward action=jump jump-target=guests")
                self.run_line(menu + " set 0 action=accept")
                self.assertNotIn("jump-target", self.rows(menu.strip("/"))[0])
                self.assertEqual(self.export(menu.strip("/")), ["add action=accept chain=forward"])
                self.run_line(menu + " set 0 action=jump")
                self.assertEqual(self.rows(menu.strip("/"))[0]["jump-target"], "guests")
                self.run_line(menu + " add chain=guests action=accept")
                self.run_line(menu + " print")
                for line in ("set 1 action=jump", "add chain=forward action=jump"):
                    with self.assertRaisesRegex(EngineError, "no target chain specified"):
                        self.run_line(f"{menu} {line}")

    def socksify(self, **items):
        """The items of Socksify in a folder of the test: {name: (port, server, on)}."""
        import openros_provider as provider
        import openros_socks as socks
        self.mock(provider, "ETC", self.folder)
        self.mock(provider, "RUN", self.folder)
        self.mock(socks, "boot")
        self.mock(socks, "_bind")
        made = {}
        for name, (port, server, on) in items.items():
            made[name] = socks.change(socks.CLIENT, "add", {"name": name, "port": port, "socks5-server": server, "disabled": not on})[".id"]
        return socks, made

    def compiled(self):
        saved = [row for row in firewall._load()["rules"] if not row.get("disabled")]
        return [line for row in saved for line in rules.compile_rule(row, "nat", rules.Plan())]

    def test_socksify_sends_tcp_to_the_port_of_its_item(self):
        self.socksify(out=(952, "192.0.2.9", True))
        rule = "/ip/firewall/nat add action=socksify socksify-service=out chain="
        for more in ("dstnat protocol=tcp dst-port=80", "output", "mine", "dstnat protocol=!udp"):
            self.run_line(rule + more)
        first, *others = self.compiled()
        own = "ip daddr . tcp dport != { 192.0.2.9 . 1080 }"
        self.assertIn(own, first)
        self.assertNotIn("meta l4proto tcp " + own, first)
        self.assertRegex(first, r"dport (\{ )?80( \})? .*redirect to :952")
        for line in others:
            self.assertIn("meta l4proto tcp " + own, line)
            self.assertTrue(line.endswith("redirect to :952"), line)
        for row in self.rows("ip/firewall/nat"):
            self.assertEqual((row["invalid"], row["socksify-service"], row.get(".about")), ("false", "out", None))
        for chain in ("srcnat", "input"):
            with self.assertRaisesRegex(ValueError, "must be in dstnat/output chains"):
                self.run_line(rule + chain)
        with self.assertRaises(ValueError):
            self.run_line("/ipv6/firewall/nat add action=socksify chain=dstnat")

    def test_socksify_says_why_a_rule_does_nothing(self):
        self.socksify(off=(953, "192.0.2.9", False), on=(954, "192.0.2.9", True))
        for name in ("nobody", "OFF"):
            with self.assertRaisesRegex(ValueError, "input does not match any value of socksify-service"):
                self.run_line(f"/ip/firewall/nat add action=socksify chain=dstnat socksify-service={name}")
        lines = {"": "until socksify-service is set", "socksify-service=off": "is turned off", "socksify-service=7": "was removed",
                 "socksify-service=on protocol=udp": "TCP only"}
        for more in lines:
            self.run_line("/ip/firewall/nat add action=socksify chain=dstnat " + more)
        self.assertEqual(self.compiled(), [])
        rows = self.rows("ip/firewall/nat")
        for row, text in zip(rows, lines.values(), strict=True):
            self.assertIn(text, row[".about"])
        self.assertEqual([row["invalid"] for row in rows], ["true", "true", "true", "false"])
        self.assertIn(";;; The rule does nothing", self.run_line("/ip/firewall/nat print"))
        self.run_line("/ip/firewall/nat disable 1")
        self.assertNotIn(".about", self.rows("ip/firewall/nat")[1])
        # The value stays with another action, where it means nothing.
        self.run_line("/ip/firewall/nat set 2 action=accept")
        row = self.rows("ip/firewall/nat")[2]
        self.assertEqual((row["socksify-service"], row["invalid"], row.get(".about")), ("7", "false", None))
        self.assertEqual(len(self.compiled()), 1)

    def test_an_item_for_the_routers_own_service_takes_no_rule(self):
        import openros_socks as socks
        self.socksify()
        self.mock(socks, "items", return_value={"own": (1090, "127.0.0.1 . 1080", "is for the SOCKS5 service of this router itself")})
        self.run_line("/ip/firewall/nat add action=socksify chain=output socksify-service=own")
        self.assertEqual(self.compiled(), [])
        self.assertIn("of this router itself", self.rows("ip/firewall/nat")[0][".about"])

    def test_a_rule_follows_its_socksify_item(self):
        socks, made = self.socksify(a=(952, "192.0.2.9", True), b=(953, "192.0.2.9", True))
        # The firewall is written when no lock of Socksify is held.
        held, locked = [], socks.provider.locked

        @contextlib.contextmanager
        def lock(name):
            with locked(name):
                held.append(name)
                yield
                held.remove(name)
        self.mock(socks.provider, "locked", lock)
        self.kernel.side_effect = lambda *given: self.assertEqual(held, [])
        log = self.mock(socks.syslog, "syslog")
        for name in "ab":
            self.run_line(f"/ip/firewall/nat add action=socksify chain=dstnat socksify-service={name}")
        seen = lambda: [(row["socksify-service"], row["invalid"]) for row in self.rows("ip/firewall/nat")]

        def change(verb, item, **attrs):
            self.kernel.reset_mock()
            menus.management().change(socks.CLIENT, verb, {".id": made[item], **{key.replace("_", "-"): value for key, value in attrs.items()}})
            self.assertTrue(self.kernel.called)
        change("set", "a", name="z")
        self.assertEqual(seen(), [("z", "false"), ("b", "false")])
        change("set", "a", port=960)
        self.assertTrue(self.compiled()[0].endswith("redirect to :960"))
        log.assert_not_called()
        change("disable", "a")
        self.assertEqual((seen(), len(self.compiled())), ([("z", "true"), ("b", "false")], 1))
        self.assertIn("do nothing now: 1.", log.call_args.args[1])
        change("enable", "a")
        self.assertEqual(len(self.compiled()), 2)
        change("remove", "a", left_as="*1E")
        self.assertEqual((seen(), len(self.compiled())), ([("30", "true"), ("b", "false")], 1))
        self.assertIn("was removed", self.rows("ip/firewall/nat")[0][".about"])
        # The rule can be changed in other ways, and be given another item.
        self.run_line("/ip/firewall/nat set 0 comment=x")
        self.run_line("/ip/firewall/nat set 0 socksify-service=b")
        self.assertEqual((seen(), len(self.compiled())), ([("b", "false")] * 2, 2))
        with self.assertRaises(ValueError):
            menus.management().change(socks.CLIENT, "remove", {".id": made["b"], "left-as": "x y"})
        change("remove", "b")
        self.assertEqual(self.compiled(), [])

    def test_socksify_comes_back_with_an_import_and_with_undo(self):
        import openros_journal as journal
        self.socksify(a=(952, "192.0.2.9", True), b=(953, "192.0.2.9", False))
        for line in ("add action=socksify chain=dstnat protocol=tcp socksify-service=a", "add action=socksify chain=output socksify-service=b",
                     "add action=socksify chain=dstnat socksify-service=30"):
            self.run_line("/ip/firewall/nat " + line)
        lines, before = self.export("ip/firewall/nat"), self.rows("ip/firewall/nat")
        self.assertEqual(lines, ["add action=socksify chain=dstnat protocol=tcp socksify-service=a",
                                 "add action=socksify chain=output socksify-service=b", "add action=socksify chain=dstnat socksify-service=30"])
        # What the history runs to take a change back.
        self.run_line("/ip/firewall/nat set 0 socksify-service=b")
        step, = journal.differences(self.router, "ip/firewall/nat", before, self.rows("ip/firewall/nat"))
        self.assertEqual((step[2][0]["words"], step[3][0]["words"]), (["socksify-service=a"], ["socksify-service=b"]))
        for number in ("2", "1", "0"):
            self.run_line("/ip/firewall/nat remove " + number)
        for line in lines:
            self.run_line("/ip/firewall/nat " + line)
        self.assertEqual(self.export("ip/firewall/nat"), lines)
        self.assertEqual([row.get("socksify-service") for row in self.rows("ip/firewall/nat")], ["a", "b", "30"])
        self.run_line("/ip/firewall/nat print")
        # A rule cannot lose the value again. The history makes such a rule again instead, at its place and with its number.
        for line, text in (("set 0 !socksify-service", "value-name"), ("unset 0 socksify-service", "value-name"),
                           ("set 0 socksify-service=\"\"", "ambiguous value of socksify-service")):
            with self.assertRaisesRegex(EngineError, text):
                self.run_line("/ip/firewall/nat " + line)
        self.assertEqual(self.export("ip/firewall/nat"), lines)
        import openros_admin
        self.mock(openros_admin, "HISTORY", self.folder / "history.json")
        self.mock(journal, "ETC", self.folder)
        self.mock(journal, "_safe", return_value=False)
        self.mock(engine, "live", return_value=self.router)
        # Only the engine of a running router keeps a history.
        self.router.permit = lambda: None
        self.run_line("/ip/firewall/nat add action=socksify chain=dstnat comment=new")
        self.run_line("/ip/firewall/nat print")
        self.run_line("/ip/firewall/nat move 3 1")
        before = self.rows("ip/firewall/nat")
        self.assertNotIn("socksify-service", before[1])
        self.run_line("/ip/firewall/nat print")
        self.run_line("/ip/firewall/nat set 1 socksify-service=a")
        journal.undo()
        after = self.rows("ip/firewall/nat")
        self.assertEqual([(row[".id"], row.get("comment"), row.get("socksify-service")) for row in after],
                         [(row[".id"], row.get("comment"), row.get("socksify-service")) for row in before])

    def test_passthrough_belongs_to_the_actions_that_take_it(self):
        for family in ("ip", "ipv6"):
            with self.subTest(family=family):
                menu = f"{family}/firewall/mangle"
                for given in ("passthrough=no", "passthrough=yes", ""):
                    self.run_line(f"/{menu} add chain=forward action=mark-packet new-packet-mark=m {given}")
                self.run_line(f"/{menu} add chain=forward action=accept")
                self.assertEqual([row.get("passthrough") for row in self.rows(menu)], ["false", "true", "true", None])
                mark = "add action=mark-packet chain=forward new-packet-mark=m"
                self.assertEqual(self.export(menu), [mark + " passthrough=no", mark, mark, "add action=accept chain=forward"])
                self.assertEqual(self.export(menu, "verbose")[1], mark + " passthrough=yes")

    def test_an_export_makes_the_same_rules(self):
        lines = {"ip/firewall/filter": ("chain=input action=drop protocol=tcp dst-port=22,80 src-address-list=!known comment=\"a \\\"b\\\"\"",
                                        "chain=forward action=accept connection-state=established,related limit=5,10:packet disabled=yes"),
                 "ip/firewall/raw": ("chain=prerouting action=notrack dst-address=198.51.100.7",),
                 "ipv6/firewall/nat": ("chain=srcnat action=masquerade src-address=2001:db8::/48",),
                 "ipv6/firewall/mangle": ("chain=forward action=change-mss new-mss=1300 protocol=tcp tcp-flags=syn passthrough=no",)}
        for menu, given in lines.items():
            with self.subTest(menu=menu):
                for line in given:
                    self.run_line(f"/{menu} add {line}")
                before = self.export(menu)
                for _ in given:
                    self.run_line(f"/{menu} remove 0")
                    self.run_line(f"/{menu} print")
                self.assertEqual(self.export(menu), [])
                for line in before:
                    self.run_line(f"/{menu} {line}")
                self.assertEqual(self.export(menu), before)

    def test_the_old_export_says_when_a_mark_ends_the_search(self):
        self.run_line("/ip/firewall/mangle add chain=forward action=mark-packet new-packet-mark=m passthrough=no log=no")
        row, = dict(config._firewall())["ip/firewall/mangle"]
        self.assertIs(row["passthrough"], False)
        self.assertNotIn("log", row)

    def test_a_refused_value_leaves_the_rule_alone(self):
        self.run_line("/ip/firewall/filter add chain=forward action=accept comment=kept")
        for wrong in ("action=tarpit", "tls-host=example.com", "layer7-protocol=none", "dst-port=80", "src-address=300.1.1.1"):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                self.run_line("/ip/firewall/filter set 0 " + wrong)
        self.assertEqual(self.export("ip/firewall/filter"), ["add action=accept chain=forward comment=kept"])

    def test_calea_has_no_rules(self):
        with self.assertRaisesRegex(EngineError, "missing value"):
            menus.uncounted({}, [])


class AddressLists(Console):
    def test_an_entry_without_an_address_is_for_every_one(self):
        self.run_line("/ip/firewall/address-list add list=all4")
        self.run_line("/ipv6/firewall/address-list add list=all6")
        self.assertEqual(self.rows("ip/firewall/address-list")[0]["address"], "0.0.0.0")
        self.assertEqual(self.rows("ipv6/firewall/address-list")[0]["address"], "::/0")

    def test_an_address_is_kept_as_the_reference_keeps_it(self):
        cases = {"ip": {"10.0.0.5/24": "10.0.0.0/24", "10.0.0.5/32": "10.0.0.5", "10.1.0.0-10.1.0.255": "10.1.0.0/24", "10.2.0.1-10.2.0.1": "10.2.0.1",
                        "10.0.0.9-10.0.0.1": "10.0.0.9-10.0.0.1", "10.3.0.5/255.255.255.0": "10.3.0.0/24", "EXAMPLE.com": "EXAMPLE.com"},
                 "ipv6": {"2001:DB8::1": "2001:db8::1/128", "2001:db8::1/32": "2001:db8::/32", "example.com": "example.com"}}
        for family, values in cases.items():
            for value, kept in values.items():
                with self.subTest(value=value):
                    number = self.run_line(f"/{family}/firewall/address-list add list=\"my list/{len(value)}\" address={value}")
                    row, = self.rows(f"{family}/firewall/address-list")
                    self.assertEqual((row["address"], row["list"]), (kept, f"my list/{len(value)}"))
                    self.run_line(f"/{family}/firewall/address-list remove {number}")
        for menu, value in (("ip", "10.0.0.5/33"), ("ip", "a..b"), ("ipv6", "fe80::1-fe80::5"), ("ipv6", "10.0.0.1")):
            with self.subTest(value=value), self.assertRaisesRegex(EngineError, "is not a valid dns name"):
                self.run_line(f"/{menu}/firewall/address-list add list=a address={value}")

    def test_a_name_in_an_ipv6_list_stands_for_what_was_found(self):
        self.run_line("/ipv6/firewall/address-list add list=web address=example.com")
        with patch.object(firewall, "_lookup", return_value=["2001:db8::80"]) as lookup:
            self.assertTrue(ipv6.refresh_names())
            self.assertFalse(ipv6.refresh_names())
            lookup.assert_called_with("example.com", 6)
        named, found = self.rows("ipv6/firewall/address-list")
        self.assertEqual((named["address"], found["address"], found["dynamic"], found["comment"]), ("example.com", "2001:db8::80/128", "true", "example.com"))
        self.assertEqual(len(self.export("ipv6/firewall/address-list")), 1)
        self.run_line("/ipv6/firewall/address-list disable 0")
        with patch.object(firewall, "_lookup") as lookup:
            self.assertTrue(ipv6.refresh_names())
            lookup.assert_not_called()
        self.assertEqual(len(self.rows("ipv6/firewall/address-list")), 1)

    def test_the_number_of_an_entry_stays(self):
        for menu, first, second in (("ip/firewall/address-list", "192.0.2.1", "192.0.2.2"), ("ipv6/firewall/address-list", "2001:db8::1", "2001:db8::2")):
            with self.subTest(menu=menu):
                number = self.run_line(f"/{menu} add list=a address={first}")
                self.run_line(f"/{menu} set {number} address={second} comment=moved")
                row, = self.rows(menu)
                self.assertEqual((row[".id"], row["address"].partition("/")[0], row["comment"]), (number, second, "moved"))


class Advertisements(Console):
    def test_a_prefix_waits_for_an_entry_of_its_interface(self):
        self.mock(ipv6, "_up", return_value=True)
        self.run_line("/ipv6/nd/prefix add interface=lan prefix=2001:db8:1::/64")
        row, = self.rows("ipv6/nd/prefix")
        self.assertEqual(row["invalid"], "false")  # the entry for all interfaces is there from the start
        every = ipv6.read(ipv6.ND)[0]
        ipv6.change(ipv6.ND, "remove", {".id": every[".id"]})
        row, = self.rows("ipv6/nd/prefix")
        self.assertEqual((row["prefix"], row["invalid"]), ("2001:db8:1::/64", "true"))
        self.assertEqual(ipv6._ra_config(ipv6.saved()), "")


class Leases(Console):
    """The networks of DHCPv6 leases in the address lists, for as long as the leases run."""
    LIST = "ipv6/firewall/address-list"

    def lend(self, mark, seconds, *entries):
        ipv6.lend(mark, lambda: {entry: firewall.boot_time() + seconds for entry in entries})

    def test_a_lease_is_in_the_list_until_it_ends(self):
        self.lend("DHCPv6 lease", 60, ("homes", "2001:db8:1::/56"))
        row, = self.rows(self.LIST)
        self.assertEqual((row["list"], row["address"], row["dynamic"]), ("homes", "2001:db8:1::/56", "true"))
        self.assertEqual(self.export(self.LIST), [])
        until = firewall._timed()[0]["until"]
        self.lend("DHCPv6 lease", 90, ("homes", "2001:db8:1::/56"))
        self.assertGreater(firewall._timed()[0]["until"], until + 20)
        self.assertEqual([again[".id"] for again in self.rows(self.LIST)], [row[".id"]])
        self.lend("DHCPv6 lease", 60)
        self.assertEqual(self.rows(self.LIST), [])

    def test_leases_leave_the_entries_of_others_alone(self):
        self.run_line("/ipv6/firewall/address-list add list=homes address=2001:db8:2::/56 timeout=1h comment=mine")
        self.lend("DHCPv6 prefix", 60, ("wan", "2001:db8:3::/56"))
        self.lend("DHCPv6 lease", 60, ("homes", "2001:db8:2::/56"), ("homes", "2001:db8:1::/56"))
        self.assertEqual([(row["address"], row["comment"]) for row in firewall._timed()], [
            ("2001:db8:2::/56", "mine"), ("2001:db8:3::/56", "DHCPv6 prefix"), ("2001:db8:1::/56", "DHCPv6 lease")])
        self.lend("DHCPv6 lease", 60)
        self.assertEqual([row["address"] for row in firewall._timed()], ["2001:db8:2::/56", "2001:db8:3::/56"])

    def test_the_server_and_the_binding_name_the_lists(self):
        first, second = "00:03:00:01:52:54:00:00:00:01", "00:03:00:01:52:54:00:00:00:02"
        server = {"name": "lan", "disabled": False, "address-lists": "homes"}
        bindings = [{"server": "all", "duid": first, "binding-type": "prefix", "disabled": False, "address-lists": "fixed,homes"}]
        leases = [({"server": "lan", "duid": duid, "binding-type": "prefix", "address": network}, 259200)
                  for duid, network in ((first, "2001:db8:1::/56"), (second, "2001:db8:2::/56"))]
        self.mock(dhcp6, "_load", return_value={"tables": {dhcp6.SERVER: [server], dhcp6.BINDING: bindings}})
        self.mock(dhcp6, "_held", return_value=leases)
        found = events._lists()
        self.assertAlmostEqual(found["fixed", "2001:db8:1::/56"], firewall.boot_time() + 259200, delta=5)
        self.assertEqual(sorted(found), [("fixed", "2001:db8:1::/56"), ("homes", "2001:db8:1::/56"), ("homes", "2001:db8:2::/56")])
        server["disabled"] = True
        self.assertEqual(events._lists(), {})


class Pools(Console):
    """Pools that take a part of another one."""

    def setUp(self):
        super().setUp()
        self.mock(dhcp6, "STATE", self.folder / "dhcp6.json")
        self.mock(dhcp6, "RUN", self.folder / "dhcp6")
        for name in ("STATE", "RUN", "WAITING"):
            self.mock(edge, name, self.folder / f"dhcp-edge-{name.lower()}")
        self.mock(address6, "refresh")
        self.held = self.mock(dhcp6, "_bindings", return_value=[])
        self.used = self.mock(address6, "used", return_value=[])
        self.got = self.mock(edge, "delegated", return_value={})

    def add(self, **attrs):
        return dhcp6.change(dhcp6.POOL, "add", {key.replace("_", "-"): value for key, value in attrs.items()})

    def pools(self):
        return {row["name"]: row["actual-prefix"] or row.get("note") for row in dhcp6.read(dhcp6.POOL)}

    def test_a_pool_takes_a_part_of_another(self):
        self.add(name="lan", from_pool="site", prefix_length="60")
        self.assertEqual(self.pools(), {"lan": None})
        site = self.add(name="site", prefix="2001:db8:4000::/48", prefix_length="56")
        self.add(name="third", from_pool="site", prefix="0:0:0:300::/56", prefix_length="64")
        self.add(name="small", from_pool="site", prefix="::/58", prefix_length="64")
        self.add(name="wide", from_pool="site", prefix="::/52", prefix_length="64")
        self.add(name="short", from_pool="site", prefix_length="52")
        self.add(name="deep", from_pool="third", prefix_length="72")
        expected = {"lan": "2001:db8:4000::/56", "site": "2001:db8:4000::/48", "third": "2001:db8:4000:300::/56",
                    "small": "preferred subnet ID already taken", "wide": "preferred prefix length doesn't match parent prefix",
                    "short": "prefix length cannot be smaller than parent prefix", "deep": "2001:db8:4000:300::/64"}
        self.assertEqual(self.pools(), expected)
        self.assertEqual([(row["pool"], row["prefix"], row["info"]) for row in dhcp6.read(dhcp6.USED)], [
            ("site", "2001:db8:4000::/56", "lan"), ("site", "2001:db8:4000:300::/56", "third"), ("third", "2001:db8:4000:300::/64", "deep")])
        dhcp6.change(dhcp6.POOL, "set", {".id": site[".id"], "prefix": "2001:db8:5000::/48"})
        self.assertEqual(self.pools(), {key: value.replace("4000", "5000", 1) for key, value in expected.items()})
        dhcp6.change(dhcp6.POOL, "remove", {".id": site[".id"]})
        self.assertEqual(set(self.pools().values()), {None})

    def test_a_part_stays_where_it_is(self):
        self.add(name="site", prefix="2001:db8:4000::/48", prefix_length="56")
        self.used.return_value = [{"pool": "site", "prefix": "2001:db8:4000:7::/64"}]
        self.add(name="lan", from_pool="site", prefix_length="64")
        self.used.return_value = []
        self.add(name="next", from_pool="site", prefix_length="64")
        self.assertEqual((self.pools()["lan"], self.pools()["next"]), ("2001:db8:4000:100::/56", "2001:db8:4000::/56"))

    def test_a_part_of_what_a_provider_delegates(self):
        self.add(name="lan", from_pool="wan", prefix="::/60", prefix_length="64")
        for prefix in ("2001:db8:1::/56", "2001:db8:2::/56"):
            self.got.return_value = {"wan": (ip.IPv6Network(prefix), 60)}
            self.assertEqual(self.pools()["lan"], prefix.replace("/56", "/60"))
        self.got.return_value = {}
        self.assertEqual(self.pools(), {"lan": None})

    def test_a_pool_needs_a_prefix_or_another_pool(self):
        for attrs in ({"name": "a", "prefix_length": "64"}, {"name": "a", "from_pool": "a", "prefix_length": "64"},
                      {"name": "a", "from_pool": "b", "prefix_length": "64", "actual": "2001:db8::/56"}):
            with self.assertRaises(ValueError):
                self.add(**attrs)
        self.add(name="a", from_pool="b", prefix_length="64")
        self.add(name="b", from_pool="a", prefix_length="64")
        self.assertEqual(self.pools(), {"a": None, "b": None})

    def test_a_listing_says_why_a_pool_has_no_part(self):
        for line in ("add name=site prefix=2001:db8:4000::/48 prefix-length=56", "add from-pool=site name=lan prefix-length=60",
                     "add from-pool=site name=small prefix=::/58 prefix-length=64"):
            self.run_line("/ipv6/pool " + line)
        self.assertEqual(self.run_line("/ipv6/pool print detail"), '''Flags: I - INACTIVE
0    name="site" prefix=2001:db8:4000::/48 prefix-length=56
     actual-prefix=2001:db8:4000::/48
 
1    name="lan" from-pool=site prefix-length=60
     actual-prefix=2001:db8:4000::/56
 
2  I ;;; preferred subnet ID already taken
     name="small" prefix=::/58 from-pool=site prefix-length=64''')
        self.assertEqual(self.export("ipv6/pool"), [
            "add name=site prefix=2001:db8:4000::/48 prefix-length=56", "add from-pool=site name=lan prefix-length=60",
            "add from-pool=site name=small prefix=::/58 prefix-length=64"])
        self.assertEqual(self.run_line("/ipv6/pool/used print detail"), ' pool=site prefix=2001:db8:4000::/56 owner="Subpool" info="lan"')

    def test_leases_that_stand_in_the_way_go(self):
        self.mock(dhcp6, "LEASES", self.folder / "leases6.csv")
        head = "address,duid,expire,subnet_id,lease_type,state\n"
        late = 2 ** 40
        rows = [f"2001:db8::1,01,{late},5,0,0\n", f"2001:db8::2,01,{late},6,0,0\n", f"2001:db8:1::,01,{late},6,2,0\n",
                "2001:db8:1::,01,7,6,2,2\n", f"2001:db8:2::,01,{late},6,2,0\n", "2001:db8:3::,01,7,6,2,2\n"]
        dhcp6.LEASES.write_text(head + "".join(rows))
        tables = {dhcp6.SERVER: [{".id": "*6"}], dhcp6.BINDING: [
            {"address": f"2001:db8:{number}::/56", "binding-type": "prefix"} for number in (1, 2)]}
        strays = dhcp6._strays(tables)
        self.assertEqual(strays, {("2001:db8::1", "0"), ("2001:db8:1::", "2")})
        dhcp6._forget(strays)
        self.assertEqual(dhcp6.LEASES.read_text(), head + rows[1] + rows[4] + rows[5])
        self.assertEqual(dhcp6._strays(tables), set())

    def test_the_server_leaves_out_what_the_router_uses(self):
        block = ip.IPv6Network("2001:db8:4000::/56")
        self.assertEqual([str(part) for part in dhcp6._parts(block, [ip.IPv6Network("2001:db8:4000::/64")], 60)], [
            "2001:db8:4000:10::/60", "2001:db8:4000:20::/59", "2001:db8:4000:40::/58", "2001:db8:4000:80::/57"])
        self.assertEqual(dhcp6._parts(block, [block], 60), [])


class Queues(Console):
    def test_a_queue_gets_a_name(self):
        for _ in range(2):
            self.run_line("/queue/simple add target=192.0.2.0/24 max-limit=5M/10M")
        self.assertEqual([row["name"] for row in self.rows("queue/simple")], ["queue1", "queue2"])
        self.run_line("/queue/simple remove queue1")
        self.run_line("/queue/simple add target=192.0.2.9 max-limit=1M/1M")
        self.assertEqual(len({row["name"] for row in self.rows("queue/simple")}), 2)

    def test_one_value_is_for_the_upload(self):
        self.run_line("/queue/simple add name=q target=192.0.2.9 max-limit=5M")
        self.assertEqual(self.rows("queue/simple")[0]["max-limit"], "5000000/0")
        self.assertEqual(self.export("queue/simple"), ["add max-limit=5M/0 name=q target=192.0.2.9/32"])

    def test_an_export_makes_the_same_queues(self):
        for line in ("type add name=fast kind=pcq pcq-rate=1M pcq-classifier=src-address", "simple add name=all target=192.0.2.0/24 max-limit=9M/9M",
                     "simple add name=one target=192.0.2.9 parent=all queue=fast/fast", "tree add name=t parent=global packet-mark=m queue=fast"):
            self.run_line("/queue/" + line)
        paths = ("queue/type", "queue/simple", "queue/tree")
        before = {path: self.export(path) for path in paths}
        self.assertEqual([len(before[path]) for path in paths], [1, 2, 1])
        for line in ("tree remove t", "simple remove one", "simple remove all", "type remove fast"):
            self.run_line("/queue/" + line)
        self.assertEqual([self.export(path) for path in paths], [[], [], []])
        for path in paths:
            for line in before[path]:
                self.run_line(f"/{path} {line}")
        self.assertEqual({path: self.export(path) for path in paths}, before)

    def test_an_interface_is_found_by_its_name(self):
        for dev, length in (("ether1", "1000"), ("lo", "1000")):
            link = self.folder / "openros_qos-networks" / dev
            link.mkdir()
            (link / "ifindex").write_text("2" if dev == "ether1" else "1")
            (link / "tx_queue_len").write_text(length)
        self.mock(qos, "_roots", return_value={})
        self.mock(interfaces, "view", return_value=([{"name": "ether1"}], {}))
        self.assertEqual(self.export("queue/interface"), [])
        self.run_line("/queue/interface set ether1 queue=default")
        self.assertEqual(self.export("queue/interface"), ["set ether1 queue=default"])
        self.run_line("/queue/interface set ether1 queue=only-hardware-queue")
        self.assertEqual(self.export("queue/interface"), [])


class Values(unittest.TestCase):
    """The words of the console for what a backend holds, and the other way round."""

    def test_options_of_dhcpv6(self):
        for value, wanted in (("0x0102", "0102"), ("'2001:db8::1'", "20010db8000000000000000000000001"), ("'7'", "07"), ("'300'", "012c"),
                              ("s'7'", "37"), ("'ab'0x00", "616200"), ("", "")):
            with self.subTest(value=value):
                self.assertEqual(dhcp6.octets(value).hex(), wanted)
        for wrong in ("0x1", "abc", "'open"):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                dhcp6.octets(wrong)

    def test_an_address_alone_stands_in_a_network_of_64_bits(self):
        def stored(address):
            return address6.clean("ipv6/address", {".id": "*1", "interface": "ether1", "address": address})["address"]
        self.assertEqual([stored(text) for text in ("2001:db8::9", "fe80::7", "2001:db8::9/48", "2001:db8::9/128")],
                         ["2001:db8::9/64", "fe80::7/64", "2001:db8::9/48", "2001:db8::9/128"])
        with self.assertRaises(ValueError):
            stored("2001:db8::")

    def test_an_export_leaves_out_the_mask_an_address_gets_by_itself(self):
        spec, router = engine.menus()["ipv6/address"], engine.Engine({})
        for address, short in (("2001:db8::9/64", "2001:db8::9"), ("2001:db8::9/48", "2001:db8::9/48")):
            row = {"address": address, "interface": "ether1"}
            words = [next(word for word in router.export_words(spec, row, verbose) if word.startswith("address="))
                     for verbose in (False, True)]
            self.assertEqual(words, ["address=" + short, "address=" + address])

    def test_a_binding_is_a_prefix_or_an_address(self):
        self.assertEqual(menus.binding6_write({"ia-type": "na", "address": "2001:db8::5/128", "binding-type": "na"}, "add")["address"], "2001:db8::5")
        row = menus.binding6({"binding-type": "address", "address": "2001:db8::5", "duid": "00:03:00:01"})
        self.assertEqual((row["address"], row["ia-type"], row["duid"], row["last-seen"]), ("2001:db8::5/128", "na", "0x00030001", "never"))

    def test_the_servers_of_a_relay_share_one_interface(self):
        self.assertEqual(menus.relay6_write({"dhcp-server": "fe80::1%ether1,fe80::2%ether1", "link-address": "::"}, "set"),
                         {"dhcp-server": "fe80::1,fe80::2", "upstream-interface": "ether1", "link-address": ""})
        with self.assertRaisesRegex(EngineError, "one interface"):
            menus.relay6_write({"dhcp-server": "fe80::1%ether1,fe80::2%ether2"}, "set")

    def test_times_of_neighbor_discovery(self):
        self.assertEqual(menus.nd_write({"ra-lifetime": "30m", "ra-delay": "3s", "mtu": "unspecified", "hop-limit": "64"}, "set"),
                         {"ra-lifetime": "1800", "ra-delay": "3", "mtu": "0", "hop-limit": "64"})
        with self.assertRaisesRegex(EngineError, "whole seconds"):
            menus.nd_write({"ra-delay": "1500ms"}, "set")
        with self.assertRaises(Incomplete):
            menus.nd_proxy_write({"address": "2001:db8::1"}, "add")

    def test_a_prefix_without_a_value_is_not_advertised(self):
        entry = {"interface": "ether1", "disabled": False}
        rows = [{**entry, "prefix": ipv6.BLANK}, {**entry, "prefix": ipv6.BLANK, "6to4-interface": "ether2"},
                {**entry, "prefix": "2001:db8::/64"}, {**entry, "prefix": "2001:db8:1::/64", "disabled": True}]
        with patch.object(ipv6, "_announced", return_value=[]):
            self.assertEqual(ipv6._prefixes({ipv6.PREFIX: rows}), rows[1:3])

    def test_helpers_the_kernel_has_no_choice_about(self):
        for name, off in (("sctp", False), ("pptp", True)):
            self.assertEqual(menus.change_helper("set", {".id": name, "disabled": "yes" if off else "no"}), {".id": name})
            for wrong in ({"disabled": "no" if off else "yes"}, {"ports": "99"}):
                with self.subTest(name=name, wrong=wrong), self.assertRaisesRegex(EngineError, name):
                    menus.change_helper("set", {".id": name, **wrong})

    def test_a_binding_is_not_asked_to_come_back(self):
        for rows in ([], [{"status": "waiting"}], [{"status": "bound"}]):
            with self.subTest(rows=rows), self.assertRaises(EngineError):
                menus.reconfigure({}, rows)


class Removal(unittest.TestCase):
    """What is saved can be removed after its interface is gone."""

    def failing(self, text):
        return self.enterContext(patch.object(network, "command", side_effect=ValueError(text)))

    def test_a_missing_interface_is_no_obstacle(self):
        run = self.failing('Cannot find device "gone"')
        self.assertEqual(network.address("gone", "2001:db8::1/64", True, True), ["gone", "2001:db8::1/64"])
        run.assert_called_once()
        with self.assertRaisesRegex(ValueError, "Cannot find device"):
            network.address("gone", "2001:db8::1/64", True)

    def test_another_failure_is_told(self):
        self.failing("RTNETLINK answers: Operation not permitted")
        with self.assertRaisesRegex(ValueError, "not permitted"):
            network.address("ether1", "2001:db8::1/64", True, True)


if __name__ == "__main__":
    unittest.main()
