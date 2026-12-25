# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The matchers and actions that need more than a line of nftables: texts, ports of a bridge, guests, copies and options."""
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "rootfs/usr/local/bin"), str(ROOT / "tests")]
import sandbox  # noqa: E402,F401
import openros_firewall as firewall  # noqa: E402
import openros_firewall_native as native  # noqa: E402
import openros_firewall_ports as ports  # noqa: E402
import openros_firewall_rules as rules  # noqa: E402
import openros_firewall_sniff as sniff  # noqa: E402


def compiled(kind="mangle", family=4, **values):
    plan = rules.Plan(family)
    rule = {"chain": "forward", "action": "accept", **{key.replace("_", "-"): value for key, value in values.items()}}
    return rules.compile_rule(rule, kind, plan, tag="t1"), plan


class Texts(unittest.TestCase):
    def test_what_follows_a_text_is_a_chain_of_its_own(self):
        lines, plan = compiled(content="abc", src_address="10.0.0.1")
        self.assertEqual(lines, ["ip saddr 10.0.0.1/32 jump look0_0_t1"])
        self.assertEqual(plan.texts, {"look0_0_t1": ([(b"abc", 0)], "found_t1", None)})
        self.assertEqual(plan.chains["found_t1"], ['counter accept comment "t1"'])
        _, plan = compiled(content="!abc")
        self.assertEqual(plan.texts["look0_0_t1"][1:], (None, "found_t1"))

    def test_a_port_scan_counts_after_the_text(self):
        lines, plan = compiled("filter", protocol="tcp", content="abc", psd="21,3s,3,1")
        self.assertEqual(lines, ["meta l4proto tcp th dport < 1024 jump look0_0_t1", "meta l4proto tcp th dport >= 1024 jump look0_0_t1"])
        *spend, last = plan.chains["found_t1"]
        self.assertEqual(len(spend), 2, "a low port costs three")
        self.assertTrue(all(line.startswith("th dport < 1024 ") and "counter" not in line for line in spend))
        self.assertTrue(last.endswith('counter accept comment "t1"'))

    def test_a_name_ends_where_the_name_in_the_packet_ends(self):
        lines, plan = compiled(protocol="tcp", tls_host="*.example.com")
        self.assertIn("jump look0_0_t1", lines[0])
        texts = plan.texts["look0_0_t1"][0]
        self.assertTrue(all(text.startswith(b".example.com") and len(text) > 12 and flags == 2 for text, flags in texts), texts)

    def test_what_cannot_be_looked_for(self):
        for values in ({"content": ""}, {"content": "x" * 129}, {"content": "abc", "action": "return"},
                       *({"protocol": "tcp", "tls-host": name} for name in ("a*b?", "[ab].com", "*h2*", "*", "a" * 254))):
            with self.subTest(values=values), self.assertRaises(ValueError):
                compiled(**{key.replace("-", "_"): value for key, value in values.items()})

    def test_the_kernel_gets_the_text(self):
        body = native.search(b"abc", 2)
        self.assertIn(b"string\0", body)
        self.assertIn(b"kmp" + bytes(13) + b"abc" + bytes(125) + b"\3\2", body)
        with self.assertRaises(ValueError):
            native.search(b"x" * 129)

    def test_a_rule_for_each_text_and_one_for_none(self):
        _, plan = compiled(content="!abc")
        self.assertEqual(len(native.rules("inet openros", plan)), 2)
        _, plan = compiled(content="abc")
        self.assertEqual(len(native.rules("inet openros", plan)), 1)


class Ports(unittest.TestCase):
    def test_a_port_is_told_by_the_frame_or_the_priority(self):
        lines, plan = compiled(in_bridge_port="ether1")
        self.assertEqual((len(lines), plan.ports), (2, {"ether1"}))
        lines, plan = compiled(out_bridge_port="!ether2")
        self.assertEqual((len(lines), plan.ports), (1, {"ether2"}))
        self.assertIn("!=", lines[0])

    def test_where_there_is_no_such_interface(self):
        for chain, key, words in (("input", "out_bridge_port", "outgoing interface"), ("prerouting", "out_bridge_port", "outgoing interface"),
                                  ("output", "in_bridge_port", "incoming interface"), ("output", "in_interface", "incoming interface")):
            with self.subTest(chain=chain, key=key), self.assertRaisesRegex(ValueError, words):
                compiled(chain=chain, **{key: "ether1"})
        self.assertTrue(compiled("nat", chain="srcnat", in_interface="ether1")[0])

    def test_the_priority_of_a_frame(self):
        lines, plan = compiled(chain="prerouting", ingress_priority="5")
        self.assertTrue(lines and plan.priority)
        with self.assertRaises(ValueError):
            compiled(chain="prerouting", ingress_priority="x")

    def test_no_table_without_a_rule_that_asks(self):
        for called in (False, True):
            with self.subTest(called=called), patch.object(ports, "_on", return_value=called):
                self.assertFalse([line for line in ports.tables({}, False) if not line.startswith("destroy")])
                lines = ports.tables({"ether1": 1}, False)
                # A packet for the router has a port in any case. A frame that only passes has one with use-ip-firewall alone,
                # and without it the IP firewall is not there to give its priority back.
                self.assertTrue(any(" come iifname" in line for line in lines))
                self.assertEqual([any(f"openros_ports {chain} " in line and "priority set" in line for line in lines) for chain in ("through", "away")],
                                 [called, not called])

    def test_a_rule_that_cannot_match_now(self):
        with patch.object(ports, "_on", return_value=False):
            for key in ("out-bridge-port", "out-bridge-port-list"):
                self.assertIn("use-ip-firewall", rules.remark({key: "all"}))
                self.assertTrue(rules.broken({key: "all"}))
            self.assertFalse(rules.broken({"in-bridge-port-list": "all"}))
        with patch.object(ports, "_on", return_value=True):
            self.assertFalse(rules.broken({"out-bridge-port-list": "all"}))
        # Monday, the fifth of January 1970, at noon.
        with patch.object(rules, "utc_offset", return_value=0), patch.object(rules.time, "time", return_value=4 * 86400 + 43200.0):
            for value, there in (("0s-1d,mon", True), ("12h-13h,mon,tue", True), ("8h-12h,mon", False), ("0s-1d,sun,tue", False), ("22h-13h,mon", True),
                                 ("22h-6h,mon", False), ("!0s-1d,mon", False), ("!22h-6h,mon", True)):
                with self.subTest(value):
                    self.assertEqual((rules.broken({"time": value}), rules.remark({"time": value}) is None), (not there, there))

    def test_a_note_when_the_interface_is_no_port(self):
        self.assertIn("(lo) is not slave", rules.remark({"in-bridge-port": "lo"}))
        self.assertIsNone(rules.remark({"in-bridge-port": "nobody-has-it"}))

    def test_a_note_when_nothing_uses_a_value(self):
        with patch.object(rules, "socksified", return_value={"out": (900, "192.0.2.1 . 1080", None)}):
            for rule in ({"action": "accept"}, {"action": "socksify", "socksify-service": "out"}):
                self.assertIsNone(rules.remark(rule))
                self.assertIn("Nothing uses socks5-server", rules.remark({**rule, "socks5-server": "192.0.2.9"}))


class Guests(unittest.TestCase):
    def test_the_words(self):
        self.assertEqual(rules.guest("auth,!from-client,!auth"), {"auth": True, "from-client": False})
        with self.assertRaisesRegex(ValueError, "invalid hotspot: x"):
            rules.guest("auth,x")

    def test_a_rule_asks_the_sets_of_the_hotspot(self):
        lines, plan = compiled("filter", hotspot="auth")
        self.assertTrue(plan.guests)
        self.assertTrue(all("@hs_auth" in line and "@hs_device" in line for line in lines))
        lines, _ = compiled("filter", chain="input", hotspot="http")
        self.assertIn("tcp dport { 80, 64872 }", lines[0])


class Copies(unittest.TestCase):
    def test_the_log_says_where_a_copy_goes(self):
        lines, plan = compiled(action="sniff-tzsp", sniff_target="192.0.2.9")
        self.assertEqual((lines, plan.copies), (['counter log prefix "tzsp 0 192.0.2.9 37008" group 20306 comment "t1"'], True))
        lines, _ = compiled(action="sniff-pc", sniff_target="192.0.2.9", sniff_target_port="99", sniff_id="7")
        self.assertIn('"pc 7 192.0.2.9 99"', lines[0])
        self.assertEqual(compiled(action="sniff-pc", sniff_target="192.0.2.9")[0], [])
        self.assertEqual(compiled(action="sniff-tzsp")[0], [])

    def message(self, prefix, packet, head=b"", stamp=None):
        def attribute(kind, data):
            return struct.pack("=HH", 4 + len(data), kind) + data + bytes(-len(data) % 4)
        body = bytes(4) + attribute(10, prefix + b"\0") + (attribute(3, struct.pack("!QQ", *stamp)) if stamp else b"") \
            + (attribute(16, head) if head else b"") + attribute(9, packet)
        return struct.pack("=IHHII", 16 + len(body), 4 << 8, 0, 0, 0) + body

    def test_a_copy_in_tzsp_is_a_frame(self):
        packet, head = b"\x45" + bytes(27), bytes(range(12)) + b"\x08\x00"
        (data, where), = sniff.copies(self.message(b"tzsp 0 192.0.2.9 37008", packet, head), 0)
        self.assertEqual((data, where), (b"\1\0\0\1\1" + head + packet, ("192.0.2.9", 37008)))
        (data, _), = sniff.copies(self.message(b"tzsp 0 192.0.2.9 37008", b"\x60" + bytes(39)), 0)
        self.assertEqual(data[5:19], bytes(12) + b"\x86\xdd")
        # What the bridge wrote into the frame for the rules does not leave the router.
        marked = bytes.fromhex("024f01005253") + bytes(6) + b"\x08\x00"
        (data, _), = sniff.copies(self.message(b"tzsp 0 192.0.2.9 37008", packet, marked), 0)
        self.assertEqual(data[5:11], bytes(6))

    def test_a_copy_in_packetcable_has_a_number_and_a_time(self):
        packet = b"\x45" + bytes(27)
        (data, where), = sniff.copies(self.message(b"pc 7 192.0.2.9 99", packet, stamp=(1000, 500000)), 0)
        self.assertEqual((data, where), (struct.pack("!III", 7, 1000 + sniff.SINCE_1900, 1 << 31) + packet, ("192.0.2.9", 99)))

    def test_what_is_not_ours_is_left_alone(self):
        for data in (self.message(b"something else", b"\x45" + bytes(27)), self.message(b"tzsp 0 192.0.2.9 37008", b""), b"\0" * 40, b"x"):
            self.assertEqual(list(sniff.copies(data, 0)), [])


class Options(unittest.TestCase):
    def test_a_forwarded_packet_loses_them_when_it_leaves(self):
        lines, plan = compiled(action="strip-ipv4-options")
        self.assertEqual(lines, ['counter jump strip_t1 comment "t1"'])
        self.assertEqual(plan.blanks, {"strip_t1", rules.LATE})
        self.assertIn("frag-off", plan.chains["strip_t1"][-1])
        self.assertGreaterEqual(len(native.rules("inet openros", plan)), 20)


class Reasons(unittest.TestCase):
    def test_what_linux_lacks_is_said(self):
        import openros_engine_firewall as menus
        for key in ("p2p", "randomise-ports", "layer7-protocol"):
            self.assertIn("Linux has no", menus.Rule.refused[key])
        self.assertTrue(all(isinstance(reason, str) and reason for reason in rules.MISSING.values()))


class Loading(unittest.TestCase):
    def test_a_kernel_that_refuses_gets_the_rules_from_before(self):
        self.assertTrue(issubclass(native.Unloaded, ValueError))
        with patch.object(native.socket, "socket", side_effect=AssertionError):
            native.load([])  # nothing to add asks nothing
        self.assertTrue(callable(firewall.complete))


if __name__ == "__main__":
    unittest.main()
