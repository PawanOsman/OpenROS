# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The records of /ip dns static, their order, and the settings of /ip dns."""
import json
from importlib.util import find_spec
from pathlib import Path
import re
import shlex
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_config as config  # noqa: E402
import openros_dns_proxy as proxy  # noqa: E402
import openros_dns_static as static  # noqa: E402
import openros_firewall as firewall  # noqa: E402
import openros_ipv6 as ipv6  # noqa: E402
import openros_network as net  # noqa: E402
import openros_resolver as resolver  # noqa: E402


def table(*rows, forwarders=()):
    return static.Table(static.plan(rows, forwarders))


def found(records, name, kind="A"):
    rows = records.find(name, kind)
    return rows if rows is None else [row["data"] or row["type"] for row in rows]


class Records(unittest.TestCase):
    def test_each_type_keeps_its_own_data(self):
        for attrs, kind, data in (
                ({"address": "192.0.2.1"}, "A", "192.0.2.1"), ({"address": "2001:DB8::1"}, "AAAA", "2001:db8::1"),
                ({"cname": "Web.Example.Test."}, "CNAME", "web.example.test."), ({"mx-exchange": "m.test"}, "MX", "0 m.test."),
                ({"ns": "n.test"}, "NS", "n.test."), ({"text": "a \"b\""}, "TXT", 'a "b"'), ({"type": "TXT"}, "TXT", ""),
                ({"srv-target": "s.test", "srv-port": "5060"}, "SRV", "0 0 5060 s.test."), ({"type": "nxdomain"}, "NXDOMAIN", ""),
                ({"forward-to": "192.0.2.53, 192.0.2.54"}, "FWD", "192.0.2.53,192.0.2.54")):
            row = static.record({"name": "A.Example.Test.", **attrs})
            self.assertEqual((row["name"], row["type"], static.content(row)), ("a.example.test", kind, data))
            # What is kept can be read again, and an address is there for the callers that look for one.
            self.assertEqual(static.record(row), row)
            self.assertEqual(row["address"], data if kind in ("A", "AAAA") else "")

    def test_what_a_record_cannot_be(self):
        for attrs in ({"address": "192.0.2.1"}, {"name": "a", "regexp": "b", "address": "192.0.2.1"}, {"name": "a"},
                      {"name": "a", "type": "A", "address": "2001:db8::1"}, {"name": "a", "type": "AAAA", "address": "fe80::1%eth0"},
                      {"name": "a", "type": "CNAME"}, {"name": "a", "type": "A", "address": "192.0.2.1", "cname": "b"},
                      {"name": "a", "type": "PTR"}, {"name": "a b", "address": "192.0.2.1"}, {"name": "a", "address": "192.0.2.1", "ttl": "x"},
                      {"name": "a", "mx-exchange": "b", "mx-preference": "65536"}, {"name": "a", "text": "a\nb"},
                      {"name": "a", "cname": "b", "address-list": "l"}, {"name": "a", "address": "192.0.2.1", "address-list": "!a"},
                      {"name": "a", "forward-to": "127.0.0.1"}, {"regexp": "a", "address": "192.0.2.1", "match-subdomain": "yes"},
                      {"name": "a", "address": "192.0.2.1", "color": "red"}):
            with self.subTest(attrs), self.assertRaises(ValueError):
                static.record(attrs)

    def test_a_new_type_drops_the_data_of_the_old_one(self):
        row = static.record({"name": "a.test", "address": "192.0.2.1", "address-list": "l", "ttl": "5m"})
        row = static.edited(row, {"type": "CNAME", "cname": "b.test"})
        self.assertEqual(row, {"name": "a.test", "address": "", "type": "CNAME", "ttl": "5m", "cname": "b.test", "disabled": False,
                               "comment": ""})
        with self.assertRaises(ValueError):
            static.edited(row, {"type": "A"})
        with self.assertRaises(ValueError):
            static.edited(row, {"regexp": "x"})
        self.assertEqual(static.edited(row, {"name": "", "regexp": "x"})["regexp"], "x")

    def test_a_saved_record_of_an_earlier_version_stays_as_it_is(self):
        old = {"name": "a.test", "address": "192.0.2.1", "type": "A", "ttl": "1d", "disabled": False, "comment": ""}
        forward = {"name": "b.test", "address": "", "type": "FWD", "ttl": "1d", "forward-to": "office", "match-subdomain": True,
                   "disabled": True, "comment": "x"}
        self.assertEqual([static.record(old), static.record(forward)], [old, forward])


class Answers(unittest.TestCase):
    def test_a_name_with_a_record_is_answered_here_only(self):
        rows = table({"name": "a.test", "address": "192.0.2.1"}, {"name": "a.test", "address": "192.0.2.2"},
                     {"name": "off.test", "address": "192.0.2.3", "disabled": True}, {"name": "c.test", "cname": "a.test"})
        self.assertEqual(found(rows, "a.test"), ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(found(rows, "a.test", "AAAA"), [])
        self.assertEqual(found(rows, "c.test", "MX"), ["a.test."])
        for name in ("b.a.test", "off.test", "xa.test"):
            self.assertIsNone(rows.find(name, "A"), name)
        self.assertEqual(found(rows, "1.2.0.192.in-addr.arpa", "PTR"), ["a.test."])
        self.assertIsNone(rows.find("3.2.0.192.in-addr.arpa", "PTR"))

    def test_patterns_come_first_and_in_their_order(self):
        rows = [{"name": "a.test", "address": "192.0.2.1"}, {"name": "a.test", "address": "192.0.2.2", "match-subdomain": "yes"},
                {"name": "b.a.test", "address": "192.0.2.3", "match-subdomain": "yes"}, {"regexp": "^a", "text": "t"}]
        self.assertEqual(found(table(*rows), "a.test"), ["192.0.2.2"])
        self.assertEqual(found(table(*rows), "x.b.a.test"), ["192.0.2.2"])
        self.assertEqual(found(table(rows[2], rows[1]), "x.b.a.test"), ["192.0.2.3"])
        # A pattern that has no record of the type leaves the question to the next one.
        self.assertEqual(found(table(*rows), "a.test", "TXT"), ["t"])
        self.assertEqual(found(table(rows[3], rows[0]), "a.test"), ["192.0.2.1"])

    def test_a_name_that_does_not_exist(self):
        rows = table({"name": "gone.test", "type": "NXDOMAIN"}, {"name": "ok.gone.test", "address": "192.0.2.1"},
                     {"regexp": "^ads[0-9]", "type": "NXDOMAIN"})
        for name in ("gone.test", "a.b.gone.test", "ads1.test"):
            self.assertEqual(found(rows, name), ["NXDOMAIN"])
        self.assertEqual(found(rows, "ok.gone.test"), ["192.0.2.1"])
        self.assertEqual(found(rows, "ok.gone.test", "MX"), [])
        self.assertIsNone(rows.find("ads.test", "A"))

    def test_forwarding(self):
        plan = static.plan([{"name": "a.test", "forward-to": "192.0.2.53"}, {"name": "b.test", "forward-to": "office"},
                            {"name": "c.test", "type": "FWD"}], {"office"})
        self.assertEqual([row.get("servers") or row.get("forwarder") for row in plan], [["192.0.2.53"], "office", None])
        with self.assertRaises(ValueError):
            static.plan([{"name": "b.test", "forward-to": "office"}], set(), {"office"})
        static.plan([{"name": "b.test", "forward-to": "office", "disabled": True}], set(), {"office"})
        # No forwarder ever had this name, so it is the name of a server.
        self.assertEqual(static.plan([{"name": "b.test", "forward-to": "ns.test"}], {"office"})[0]["host"], "ns.test")

    def test_names_only_this_network_can_know(self):
        for name, kind in (("printer", "A"), ("printer", "AAAA"), ("1.1.168.192.in-addr.arpa", "PTR"), ("1.17.172.in-addr.arpa", "PTR"),
                           ("0.d.f.ip6.arpa", "PTR"), ("10.in-addr.arpa", "SOA")):
            self.assertTrue(static.private(name, kind), name)
        for name, kind in (("printer", "MX"), ("a.test", "A"), ("8.8.8.8.in-addr.arpa", "PTR"), ("1.32.172.in-addr.arpa", "PTR"),
                           (".", "NS")):
            self.assertFalse(static.private(name, kind), name)

    @unittest.skipUnless(find_spec("dns"), "needs dnspython")
    def test_a_server_of_the_network_is_asked_about_its_names(self):
        import dns.message
        import dns.rcode
        with patch.object(proxy.provider, "worker"):
            cache = proxy.Resolver({"rules": {}, "static": [], "settings": {}, "lists": {}, "dynamic": False, "explicit": True,
                                    "servers": ["10.9.0.2", "8.8.8.8"]})
        asked = []

        def answer(rule, question, limits):
            asked.append(rule)
            return dns.message.make_response(question)
        question = dns.message.make_query("2.0.9.10.in-addr.arpa", "PTR").to_wire()
        with patch.object(proxy, "_query", answer), patch.object(proxy, "_vpn_servers", return_value=()):
            for servers, wanted in ((("10.9.0.2", "8.8.8.8", "fd00::1"), [(["10.9.0.2", "fd00::1"], [])]), (("8.8.8.8",), [])):
                asked.clear()
                with self.subTest(servers=servers), patch.object(proxy, "_servers", return_value=servers), \
                        patch.object(cache.learned, "current", return_value=()):
                    reply = dns.message.from_wire(cache.resolve(question, False))
                    self.assertEqual((asked, reply.rcode() == dns.rcode.NXDOMAIN), (wanted, not wanted))

    def test_the_hosts_file(self):
        rows = static.Table(static.hosts("127.0.0.1 localhost openros # x\n::1 localhost\nbad line\n\n"))
        self.assertEqual((found(rows, "openros"), found(rows, "localhost", "AAAA")), (["127.0.0.1"], ["::1"]))


class Patterns(unittest.TestCase):
    def test_the_same_answers_as_the_library(self):
        names = ["ads1.test", "a.test", "aab.test", "x-1.test", "ads.example", "9.test", "test", "ab", "aaaa"]
        for text in (r"^ads[0-9]+\.", r"\.test$", "a{2,3}b?", "(ads|x-)[0-9]", "^[^a-z]", "t.*t$", "^(a|ab)(b|$)", "", "^$|9", "a+?b", r"\d", r"^\w{2}$"):
            if not text:
                continue
            pattern = static.Pattern(text)
            for name in names:
                self.assertEqual(pattern.search(name), bool(re.search(text, name)), (text, name))
        self.assertTrue(static.Pattern("^[[:alpha:]]+$").search("abc"))
        self.assertTrue(static.Pattern("^ADS").search("ads.test"))
        self.assertFalse(static.Pattern("^[[:digit:]]+$").search("12a"))

    def test_what_is_refused(self):
        for text in ("", "(a", r"(a)\1", "(?=a)b", "(?i)a", "a" * 256, "((a{900}){900})", "(((){2000}){2000}){2000}", "[[:nothing:]]", "a\nb", "é"):
            with self.subTest(text[:20]), self.assertRaises(ValueError):
                static.Pattern(text)

    def test_the_name_cannot_make_it_slow(self):
        # These take a matcher that tries one way after the other longer than anyone waits.
        for text in ("(a+)+$", "(a|a)*b", "(a*)*c", "a{0,40}a{40}"):
            pattern, start = static.Pattern(text), time.monotonic()
            for size in range(150, 250):
                pattern.search("a" * size + "!")
            self.assertLess(time.monotonic() - start, 2, text)


    def test_a_star_is_a_character(self):
        names = table({"name": "*.a.test", "address": "192.0.2.1"}, {"name": "*.b.test", "address": "192.0.2.2", "match-subdomain": "yes"})
        for name, want in (("*.a.test", ["192.0.2.1"]), ("x.a.test", None), ("a.test", None), ("x.*.b.test", ["192.0.2.2"]), ("x.b.test", None)):
            self.assertEqual(found(names, name), want)
        for attrs in ({"name": "a b", "address": "192.0.2.1"}, {"name": "a.test", "cname": "*.test"}):
            with self.assertRaises(ValueError):
                static.record(attrs)


class Settings(unittest.TestCase):
    def test_only_what_differs_is_kept(self):
        # The router asks IPv6 servers as well.
        kept = {"pools": {}, "dns": {}}
        with patch.object(net, "restart_dns"):
            net.edit(kept, ["ip", "dns", "set"], {"servers": "2001:db8::53,192.0.2.53"})
            self.assertEqual(kept["dns"]["servers"], ["2001:db8::53", "192.0.2.53"])
            for wrong in ("::1", "0.0.0.0", "dns.example", "224.0.0.1"):
                with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                    net.edit(kept, ["ip", "dns", "set"], {"servers": wrong})
        dns = {"servers": ["192.0.2.53"]}
        static.change(dns, {"cache-size": "4096KiB", "query-server-timeout": "500ms", "cache-max-ttl": "7d"})
        self.assertEqual(dns, {"servers": ["192.0.2.53"], "cache-size": "4096", "query-server-timeout": "500ms"})
        self.assertEqual(static.limits(dns)["size"], 4 << 20)
        static.change(dns, {"cache-size": "2048", "query-server-timeout": ""})
        self.assertEqual(dns, {"servers": ["192.0.2.53"]})

    def test_who_is_answered(self):
        config = {"dns": {"servers": []}, "pools": {}, "servers": {"lan": {}}, "ports": {"red1": "red", "lan2": "br1"},
                  "links": {"red": {"kind": "vrf"}, "br1": {"kind": "bridge"}}, "addresses": [["red1", "192.0.2.1/24"]]}

        def lines(place="dns"):
            return [line for line in net.dns_config(config)[place] if "interface=" in line]
        with patch.object(net, "restart_dns"), patch.object(net, "_labels", return_value=[]), \
                patch("openros_dhcp.configuration", return_value=["interface=lan"]):
            for asked, kept, said, wanted in (
                    ("yes", "all", "all", ["except-interface=red", "except-interface=red1"]),
                    ("dhcp-servers", True, "dhcp-servers", ["interface=lo", "interface=lan"]), ("no", False, "none", ["interface=lo"])):
                with self.subTest(asked=asked):
                    net.edit(config, ["ip", "dns", "set"], {"allow-remote-requests": asked})
                    self.assertIs(config["dns"]["allow-remote-requests"], kept) if kept != "all" else self.assertEqual(
                        config["dns"]["allow-remote-requests"], kept)
                    self.assertEqual(lines(), wanted)
                    with patch.object(proxy, "used", return_value=0), patch("openros_dhcp_client.dynamic_dns", return_value=[]):
                        row = net.dhcp(config, "dns", "print", [], {})
                    self.assertEqual((row["allow-remote-requests"], row["answers"]), (bool(kept), said))
                    self.assertEqual(static.warning(row) is None, said != "dhcp-servers")
            config["dns"].update({"vrf": "red", "allow-remote-requests": "all"})
            self.assertEqual((lines(), lines("dns-vrf")), (["interface=lo"], ["except-interface=lo", "interface=red", "interface=red1"]))
            with self.assertRaises(ValueError):
                net.edit(config, ["ip", "dns", "set"], {"allow-remote-requests": "some"})

    def test_the_names_of_the_hotspots(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(static, "GUESTS", folder / "names"))
        self.assertEqual(static.guests(), [])
        with patch.object(proxy.provider, "worker"):
            cache = proxy.Resolver({"rules": {}, "static": [{"type": "A", "ttl": 60, "data": "192.0.2.9", "name": "hot.test"}],
                                    "settings": {}, "lists": {}, "dynamic": False, "explicit": False, "servers": []})
        (folder / "names").write_text("192.0.2.1 hot.test\n")
        rows, end, *_ = cache._static("hot.test", "A")
        self.assertEqual((end, rows[0][1][0]["data"], rows[0][1][0]["ttl"]), ("done", "192.0.2.1", 300))
        self.assertEqual(cache._static("1.2.0.192.in-addr.arpa", "PTR")[0][0][1][0]["data"], "hot.test.")
        given = net.dns_static({"dns-static": {}}, ["print"], {})
        self.assertEqual([(row["name"], row["address"], row["dynamic"]) for row in given], [("hot.test", "192.0.2.1", True)])
        (folder / "names").unlink()
        self.assertEqual(cache._static("hot.test", "A")[0][0][1][0]["data"], "192.0.2.9")

    def test_limits(self):
        for name, value in (("cache-size", "63"), ("cache-size", "4194304"), ("max-udp-packet-size", "63"), ("query-total-timeout", "31s"),
                            ("max-concurrent-queries", "0"), ("query-server-timeout", "0s"), ("query-server-timeout", "soon"),
                            ("use-doh-server", "x")):
            with self.subTest(name), self.assertRaises(ValueError):
                static.change({}, {name: value})
        with self.assertRaises(ValueError):
            resolver.options({"dns": {"cache-size": "1"}})
        with self.assertRaises(ValueError):
            resolver.options({"dns": {"color": "red"}})
        with self.assertRaisesRegex(ValueError, "no VRF"):
            resolver.options({"dns": {"vrf": "blue"}, "links": {"blue": {"kind": "bridge"}}})
        resolver.options({"dns": {"vrf": "blue"}, "links": {"blue": {"kind": "vrf"}}})

    def test_a_cache_that_does_not_fit(self):
        with patch.object(static, "room", lambda: 100000):
            static.fits("100000")
            with self.assertRaisesRegex(ValueError, "100000 KiB"):
                static.fits("100001")
            # From a backup of a larger router: as much as this one has.
            self.assertEqual(static.limits({"cache-size": "4000000"})["size"], 100000 * 1024)
        self.assertGreaterEqual(static.room(), 65536)

    def test_small_packets(self):
        limits = static.limits({"max-udp-packet-size": "64"})
        self.assertEqual((limits["payload"], limits["cut"], static.limits({})["cut"]), (512, 64, None))
        self.assertIn("edns-packet-max=512", static.options({"max-udp-packet-size": "64"}))

    def test_the_cache_stays_within_its_size(self):
        cache = proxy.Cache(10 * (proxy.ENTRY + 100))
        for n in range(30):
            cache.put((f"n{n}", 1), 0, 60, b"x" * 100)
        self.assertEqual((len(cache.items), cache.used), (10, cache.size))
        self.assertIsNone(cache.get(("n0", 1), 1))
        self.assertEqual(cache.get(("n29", 1), 1)[2], b"x" * 100)
        self.assertIsNone(cache.get(("n29", 1), 60))
        cache.put(("n28", 1), 0, 60, b"y")
        self.assertEqual((len(cache.items), len(cache.names), cache.used), (9, 9, 9 * proxy.ENTRY + 801))


class Commands(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(net, "restart_dns", lambda config: resolver.plan(config)))
        self.config = {"dns-static": {}, "dns": {}}

    def run_(self, *args, **words):
        return net.dns_static(self.config, list(args), {key.replace("_", "-"): value for key, value in words.items()})

    def test_add_move_and_export(self):
        for n in "abc":
            self.run_("add", name=f"{n}.test", address="192.0.2.1")
        with self.assertRaises(ValueError):
            self.run_("add", name="A.test", address="192.0.2.1")
        self.run_("move", "*3", destination="*1")
        self.assertEqual(list(self.config["dns-static"]), ["*3", "*1", "*2"])
        self.run_("move", "*3")
        self.assertEqual(list(self.config["dns-static"]), ["*1", "*2", "*3"])

    def test_an_export_reads_back(self):
        for words in ({"name": "a.test", "address": "192.0.2.1"}, {"regexp": r"^x\.$", "type": "NXDOMAIN"},
                      {"name": "t.test", "text": 'a "b" \\'}, {"name": "f.test", "type": "FWD", "disabled": "yes", "comment": "c d"}):
            self.run_("add", **words)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "network.json").write_text(json.dumps(self.config))
        for module in (net, config):
            self.enterContext(patch.object(module, "STATE", root / "network.json"))
        lines = [line for line in config.export_lines() if line.startswith("/ip dns static")]
        before, self.config = self.config, {"dns-static": {}, "dns": {}}
        for line in lines:
            words = shlex.split(line)[4:]
            self.run_("add", **dict(word.split("=", 1) for word in words))
        self.assertEqual(self.config["dns-static"], before["dns-static"])

    def test_the_settings_of_an_export_read_back(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for module in (net, config):
            self.enterContext(patch.object(module, "STATE", root / "network.json"))
        for asked in ("yes", "no", "dhcp-servers"):
            with self.subTest(asked=asked):
                self.config = {"dns-static": {}, "dns": {}}
                net.dhcp(self.config, "dns", "set", [], {"servers": "192.0.2.1,2001:db8::1", "allow-remote-requests": asked, "cache-size": "4096"})
                (root / "network.json").write_text(json.dumps(self.config))
                line, = [line for line in config.export_lines() if line.startswith("/ip dns set")]
                before, self.config = self.config, {"dns-static": {}, "dns": {}}
                net.dhcp(self.config, "dns", "set", [], dict(word.split("=", 1) for word in shlex.split(line)[3:]))
                self.assertEqual(self.config["dns"], before["dns"])

    def test_a_failed_change_leaves_nothing(self):
        with self.assertRaises(ValueError):
            self.run_("add", name="a.test", forward_to="no body")
        with self.assertRaises(ValueError):
            net.dhcp(self.config, "dns", "set", [], {"use-doh-server": "http://a.test/"})
        self.assertEqual(self.config["dns"], {})


class Lists(unittest.TestCase):
    """Addresses of answers in the address lists of the firewall."""

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for module, name in ((firewall, "STATE"), (firewall, "TIMED"), (ipv6, "STATE")):
            self.enterContext(patch.object(module, name, root / f"{module.__name__}.{name}.json"))
        self.enterContext(patch.object(ipv6, "RUN", root / "run"))
        self.sent = []
        self.enterContext(patch.object(static, "_element", lambda firewall, row, known: self.sent.append((row["address"], known)) or True))

    def rows(self):
        return {row["address"]: row for row in json.loads(firewall.TIMED.read_text())}

    def test_an_answer_lasts_as_long_as_it_may_be_used(self):
        now = firewall.boot_time()
        static.remember([("l", "192.0.2.1", 60, "a.test"), ("l", "2001:db8::1", 10, "a.test")])
        self.assertAlmostEqual(self.rows()["192.0.2.1"]["until"], now + 60, delta=2)
        self.assertEqual(self.rows()["2001:db8::1"]["family"], 6)
        static.remember([("l", "192.0.2.1", 30, "a.test")])
        self.assertEqual(len(self.sent), 2)
        static.remember([("l", "192.0.2.1", 600, "b.test")])
        self.assertAlmostEqual(self.rows()["192.0.2.1"]["until"], now + 600, delta=2)
        self.assertEqual(self.sent[-1], ("192.0.2.1", True))

    def test_an_entry_of_the_user_keeps_its_end(self):
        firewall._write(firewall.TIMED, [firewall.lasts(4, "l", "192.0.2.1", "1m", "mine")])
        static.remember([("l", "192.0.2.1", 6000, "a.test")])
        self.assertEqual((self.rows()["192.0.2.1"]["comment"], self.sent), ("mine", []))

    def test_there_is_a_limit(self):
        with patch.object(static, "KEPT", 2), self.assertRaises(ValueError):
            static.remember([("l", f"192.0.2.{n}", 60, "a.test") for n in range(3)])
        self.assertFalse(firewall.TIMED.exists())


if __name__ == "__main__":
    unittest.main()
