# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The queues of DHCP leases, servers that answer unknown clients late or never, and the routes of the DHCP client."""
import contextlib
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import sandbox  # noqa: E402,F401
import openros_dhcp as dhcp
import openros_dhcp_client as client
import openros_dns_proxy as proxy
import openros_dns_static as records


class Options(unittest.TestCase):
    """The values as the server program takes them. It knows the contents of some options, and reads no hex digits for those."""

    def test_the_spelling_of_each_kind(self):
        for code, value, written in (
                (150, "0x0A2C0001", "10.44.0.1"), (150, "'10.44.0.1''10.44.0.2'", "10.44.0.1,10.44.0.2"), (3, "'192.0.2.1'", "192.0.2.1"),
                (66, "'tftp.example'", '"tftp.example"'), (66, "s'192.0.2.1'", '"192.0.2.1"'), (67, "'pxe/linux.0'0x00", '"pxe/linux.0"'),
                (114, "0x68692C22785C", r'"hi,\"x\\"'), (119, "0x036C6162036E657400" "05" "6F74686572C004", "lab.net,other.net"),
                (43, "0x0104C0000201", "01:04:c0:00:02:01"), (60, "0x07", "7b"), (26, "0x05DC", "05:dc"), (66, "", "")):
            with self.subTest(code=code, value=value):
                self.assertEqual(dhcp.encoded(dhcp.option_data(value), code), written)
                dhcp.normalize({"dhcp-options": {}}, "option", {"name": "o", "code": str(code), "value": value})
        for code, value, wrong in ((3, "0x0A2C00", "IPv4 addresses"), (67, "0x0102", "printable ASCII"), (119, "'lab.net'", "format of DNS"),
                                   (119, "0xC000", "format of DNS"), (119, "0x036C61", "format of DNS")):
            with self.subTest(code=code, value=value), self.assertRaisesRegex(ValueError, wrong):
                dhcp.normalize({"dhcp-options": {}}, "option", {"name": "o", "code": str(code), "value": value})

    def test_an_option_from_before_the_check_does_not_stop_the_server(self):
        settings = {"dhcp-options": {name: {"name": name, "code": code, "value": value} for name, code, value in
                                     (("a", 67, "0x0102"), ("b", 150, "'192.0.2.9'"))}}
        self.assertEqual(dhcp.bindings(settings, {"dhcp-option": "a,b"}), {150: ("192.0.2.9", False)})
        self.assertEqual(dhcp.bound(settings, {"dhcp-option": "a,b"}), {67: (b"\1\2", False), 150: (bytes([192, 0, 2, 9]), False)})

    def test_what_a_matcher_can_compare(self):
        rule = {"code": 60, "value": "'phone'", "matching-type": "exact"}
        self.assertEqual(dhcp.match_spec(rule, "m")[1], ["tag:m", "tag:!mmore"])
        self.assertEqual(dhcp.match_spec({**rule, "code": 12, "matching-type": "substring"}, "m")[0], ["dhcp-match=set:m,12,phone"])
        self.assertEqual(dhcp.match_spec({**rule, "code": 150, "value": ""}, "m")[0], ["dhcp-match=set:m,150"])
        for code, kind, wrong in ((12, "exact", "substring"), (150, "exact", "cannot compare"), (150, "substring", "cannot compare")):
            with self.subTest(code=code, kind=kind), self.assertRaisesRegex(dhcp.Unmatched, wrong):
                dhcp.match_spec({**rule, "code": code, "matching-type": kind}, "m")


class Queues(unittest.TestCase):
    def test_a_rate_limit_with_all_its_parts(self):
        self.assertEqual(dhcp.shape("2M/10M"), {"max-limit": "2000000/10000000"})
        self.assertEqual(dhcp.shape("8M"), {"max-limit": "8000000/8000000"})
        self.assertEqual(dhcp.shape("2M/10M 4M/20M 1M/5M 10 8 1M/1M"), {
            "max-limit": "2000000/10000000", "burst-limit": "4000000/20000000", "burst-threshold": "1000000/5000000",
            "burst-time": "10s/10s", "priority": "8/8", "limit-at": "1000000/1000000"})
        self.assertEqual(dhcp.shape("1M/1M 0/0 0/0 0 3"), {"max-limit": "1000000/1000000", "priority": "3/3"})
        for wrong in ("", "1M/x", "1; drop", "1M 2M 1M 10s 9", "1M 2M 1M 10s 8 2M", "1M 2M 1M 1s/1s/1s", "1 2 3 4 5 6 7"):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                dhcp.shape(wrong)

    def test_the_queue_of_a_lease(self):
        row = {"mac-address": "02:00:00:00:00:07", "active-address": "10.0.0.7", "rate-limit": "1M/2M"}
        self.assertEqual(dhcp.queue(row, {}), {"name": "dhcp-ds<02:00:00:00:00:07>", "target": "10.0.0.7", "max-limit": "1000000/2000000",
                                               "parent": "", "before": "", "shared": "ds 02:00:00:00:00:07"})
        server = {"insert-queue-before": "bottom", "parent-queue": "all", "allow-dual-stack-queue": False}
        found = dhcp.queue({**row, "queue-type": "sfq", "insert-queue-before": "first"}, server)
        self.assertEqual((found["name"], found["before"], found["parent"], found["queue"]), ("dhcp<02:00:00:00:00:07>", "first", "all", "sfq/sfq"))
        self.assertNotIn("shared", found)
        self.assertIn("shared", dhcp.queue({**row, "allow-dual-stack-queue": True}, server), "the lease has the last word")
        self.assertEqual(dhcp.queue({**row, "parent-queue": "none"}, server)["parent"], "")


class Quiet(unittest.TestCase):
    def config(self, **servers):
        return {"servers": {dev: {"interface": dev, "authoritative": word} for dev, word in servers.items()},
                "leases": {"*1": {"mac-address": "02:00:00:00:00:07"}, "*2": {"mac-address": "02:00:00:00:00:08", "disabled": True}}}

    def test_who_is_kept_waiting(self):
        self.assertEqual(dhcp.silences(self.config(a="yes", b="after-2sec-delay", c="after-10sec-delay", d="no")), {"b": 2, "c": 10, "d": None})
        self.assertEqual(dhcp.silences(self.config(a="no", b="no")), {}, "the server is silent by itself then")
        off = self.config(a="yes", b="no")
        off["servers"]["b"]["disabled"] = True
        self.assertEqual(dhcp.silences(off), {})

    def test_the_rules(self):
        sent = []
        with patch.object(dhcp, "lease_rows", lambda c: {"x": {"active-mac-address": "02:00:00:00:00:09"}, "y": {}}), \
                patch("openros_network.command", lambda *words, stdin: sent.append(stdin)):
            config = self.config(a="yes", b="after-2sec-delay", d="no")
            now = dhcp.answers(config, {})
            self.assertEqual(now, {"devices": {"b": 2, "d": None}, "known": ["02:00:00:00:00:07", "02:00:00:00:00:09"]})
            rules = [line for line in sent[0].splitlines() if line.endswith("drop")]
            self.assertEqual([("< 2 " in rule, 'iifname "b"' in rule) for rule in rules], [(True, True), (False, False)])
            self.assertEqual(dhcp.answers(config, now), now)
            self.assertEqual(len(sent), 1, "nothing changed")
            self.assertEqual(dhcp.answers(self.config(a="yes"), now), {"devices": {}, "known": []})
            self.assertEqual(sent[1].split("\n")[1:], ["delete table inet openros_dhcp_quiet", ""])


class Client(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.enterContext(patch.object(client, "RUN", Path(folder.name)))
        self.enterContext(patch.object(client, "_lease_lock", contextlib.nullcontext))
        self.enterContext(patch.object(client.net, "atomic", lambda path, text: Path(path).write_text(text)))
        self.enterContext(patch.object(client.net, "command", self.command))
        self.commands = []

    def command(self, *words, **more):
        self.commands.append(" ".join(words[1:]))
        table = words[words.index("table") + 1] if "table" in words else ""
        return json.dumps([{"gateway": "10.0.0.1", "metric": 7}] if "show" in words and table == "254" else [])

    def test_the_tables_of_the_default_route(self):
        config = {"links": {"v1": {"kind": "vrf", "table": "1001"}}}
        self.assertEqual(client._ways("default,isp:9"), [("default", None), ("isp", 9)])
        with patch.object(client.net, "routing_tables", lambda: {"isp": 1234}):
            self.assertEqual(client._numbers(config, "none0", "main,isp:9,v1:5,gone", 3), {254: 3, 1234: 9, 1001: 5})
            self.assertEqual(client._numbers(config, "none0", "default:2", 3), {254: 2})
        for wrong in ("main,main:2", "main:0", "main:256", "a b", ""):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                client._ways(wrong)

    def test_the_settings(self):
        config = {"links": {}}
        row = client._profile(config, "wan", {"vlan-priority": "5", "check-gateway": "arp"})
        self.assertEqual((row["vlan-priority"], row["check-gateway"], row["default-route-tables"]), (5, "arp", "default"))
        self.assertNotIn("vlan-priority", client._profile(config, "wan", {"vlan-priority": ""}))
        for wrong in ({"vlan-priority": "8"}, {"check-gateway": "bfd"}, {"default-route-tables": "a:b"}):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                client._profile(config, "wan", wrong)

    def test_routes_follow_the_answers_of_the_gateway(self):
        lease = {"check": "ping", "gateway": "10.0.0.1", "ways": [[254, "10.0.0.1", 7], [1234, "10.0.0.1", 9]],
                 "routes": [[254, "10.0.0.1", 7], [1234, "10.0.0.1", 9]], "status": "bound"}
        path = client._lease("wan")
        path.write_text(json.dumps(lease))
        asked, = client.watched()
        self.assertEqual(asked, ("ping", "10.0.0.1", "wan", "dhcp-client"))
        client.answered(asked, False)
        self.assertEqual(json.loads(path.read_text())["routes"], [])
        self.assertIn("-4 route del default via 10.0.0.1 dev wan proto 16 metric 7 table 254", self.commands)
        self.assertFalse(any("del" in line and "1234" in line for line in self.commands), "that one is not there any more")
        client.answered(asked, True)
        self.assertEqual(json.loads(path.read_text())["routes"], lease["ways"])
        client.answered(("ping", "10.0.0.2", "wan", "dhcp-client"), False)
        self.assertEqual(json.loads(path.read_text())["routes"], lease["ways"], "that was about an older lease")
        path.write_text(json.dumps({**lease, "check": "none"}))
        self.assertEqual(client.watched(), set())


class Forwarding(unittest.TestCase):
    def test_where_a_record_sends_its_questions(self):
        def plan(target):
            return records.plan([{"name": "www.example.org", "type": "FWD", "forward-to": target}], {"mine"})[0]
        self.assertEqual(plan("192.0.2.1,192.0.2.2")["servers"], ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(plan("mine")["forwarder"], "mine")
        self.assertEqual(plan("NS.example.org")["host"], "ns.example.org")
        self.assertFalse({"servers", "host", "forwarder"} & plan("localhost").keys(), "this router asks the usual servers")
        with self.assertRaises(ValueError):
            plan("no such/name")

    def test_the_address_of_a_named_server(self):
        resolver = proxy.Resolver.__new__(proxy.Resolver)
        resolver.lock, resolver.named = threading.RLock(), {}
        asked = []

        def look(name, *rest, **more):
            asked.append(name)
            if name == "loop.example.org":
                # This name is forwarded to itself, so the search asks the same question again.
                resolver._server(name)
            return [(0, 0, 0, "", (address, 53)) for address in ("192.0.2.1", "192.0.2.1", "192.0.2.2")]
        with patch.object(proxy.socket, "getaddrinfo", look), patch.object(proxy.time, "monotonic", lambda: clock[0]):
            clock = [100]
            self.assertEqual(resolver._server("ns.example.org"), ["192.0.2.1", "192.0.2.2"])
            resolver._server("ns.example.org")
            self.assertEqual(asked, ["ns.example.org"], "it is remembered for a minute")
            clock[0] += 61
            resolver._server("ns.example.org")
            self.assertEqual(len(asked), 2)
            with self.assertRaisesRegex(ValueError, "no address"):
                resolver._server("loop.example.org")
            self.assertEqual(len(asked), 3)
        with patch.object(proxy.socket, "getaddrinfo", side_effect=OSError), self.assertRaisesRegex(ValueError, "no address"):
            resolver._server("gone.example.org")


if __name__ == "__main__":
    unittest.main()
