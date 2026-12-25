# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The Tools windows: what the commands report, and what their backends accept."""
import ipaddress
import sys
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_lab as lab  # noqa: E402
import openros_link_measure as measure  # noqa: E402
import openros_mail as mail  # noqa: E402
import openros_observer as observer  # noqa: E402
import openros_observer_netwatch as netwatch  # noqa: E402
import openros_tools_live as live  # noqa: E402
import openros_tools_speed as speed  # noqa: E402
import openros_winbox_forms as forms  # noqa: E402
import openros_winbox_tools_windows as tools  # noqa: E402
from openros_winbox_codec import M2, T_DWORD as U, T_STRING as S  # noqa: E402
from openros_winbox_forms import ARRAY, IP6  # noqa: E402


class Speed(unittest.TestCase):
    def test_client_arguments(self):
        address = ipaddress.ip_address("192.0.2.1")
        test = speed.Test(address, "ether1", udp=True, direction="receive", streams=4, rate=8_000_000, size=1500, random=False)
        self.assertEqual(test.words[test.words.index("-b") + 1], "2000000")
        self.assertEqual(test.words[test.words.index("-l") + 1], "1472")
        self.assertIn("-R", test.words)
        self.assertIn("--repeating-payload", test.words)
        self.assertNotIn("-b", speed.Test(address).words)
        for bad in ({"streams": 129}, {"direction": "sideways"}, {"udp": True, "size": 20}):
            with self.assertRaises(ValueError):
                speed.Test(address, **bad)

    def test_samples(self):
        both = {"sum": {"sender": True, "bits_per_second": 10.4}, "sum_bidir_reverse": {"sender": False, "bits_per_second": 5, "lost_packets": 2}}
        self.assertEqual(speed.reading("interval", both), {"tx": 10, "rx": 5, "lost": 2})
        self.assertEqual(speed.failure("the server is busy running a test. try again later"), "busy")
        self.assertEqual(speed.failure("unable to connect to server"), "unreachable")

    def test_server_needs_networks_and_filters_the_rest(self):
        row = {"enabled": True, "peer-id": "", "ipv4-allowed-networks": "", "ipv6-allowed-networks": "", "max-sessions": 2}
        tables = {measure.SERVER: [row]}
        with self.assertRaises(ValueError):
            measure._validate(tables)
        row["ipv4-allowed-networks"] = "192.0.2.0/24"
        measure._validate(tables)
        text = speed.rules(speed.networks(row), 2)
        self.assertIn("th dport 5201-5202 ip saddr { 192.0.2.0/24 } accept", text)
        self.assertLess(text.index("accept\n  meta"), text.index("dport 5201-5202 drop"))
        row["ipv4-allowed-networks"] = "2001:db8::/32"
        with self.assertRaises(ValueError):
            measure._validate(tables)
        for count, fits in ((1000, True), (0, False), (1001, False)):
            row.update({"ipv4-allowed-networks": "192.0.2.0/24", "max-sessions": count})
            with self.subTest(count), (nullcontext() if fits else self.assertRaisesRegex(ValueError, "1 to 1000")):
                measure._validate(tables)

    def test_servers_start_as_they_are_needed(self):
        class Listener:
            def __init__(self, port):
                self.port, self.session, self.closed = port, None, False

            def close(self):
                self.closed = True
        found = []
        memory = self.enterContext(patch.object(speed, "_available", return_value=speed.ROOM + 1))
        self.enterContext(patch.object(speed, "Listener", Listener))
        speed.follow(found, 5201, 2)
        self.assertEqual([item.port for item in found], [5201, 5202])
        speed.follow(found, 5201, 100)
        self.assertEqual([item.port for item in found], [5201, 5202, 5203, 5204])
        for _ in range(40):
            next(item for item in found if item.session is None).session = {"port": 1}
            speed.follow(found, 5201, 30)
            if all(item.session for item in found):
                break
        self.assertEqual((len(found), found[-1].port), (30, 5230))
        # Those above go again, but not one that has a client.
        for item in found[1:-1]:
            item.session = None
        speed.follow(found, 5201, 30)
        self.assertEqual(len(found), 30)
        last, found[-1].session = found[-1], None
        speed.follow(found, 5201, 30)
        self.assertEqual((len(found), last.closed), (9, True))
        memory.return_value = 0
        few = []
        speed.follow(few, 5201, 30)
        self.assertEqual(len(few), 1)

    def test_a_client_looks_for_a_free_port(self):
        def run(answers):
            test = speed.Test(ipaddress.ip_address("192.0.2.1"))
            with patch.object(test, "_run", side_effect=lambda port: iter(answers.get(port, [{"error": "unable to connect to server"}]))) as tried:
                return list(test.samples()), tried.call_count
        busy, good = [{"error": "the server is busy running a test. try again later"}], [{"state": "running"}]
        self.assertEqual(run({5201 + n: busy for n in range(12)} | {5213: good}), (good, 13))
        self.assertEqual(run({5201: busy, 5202: busy}), ([{"error": "busy"}], 3))
        self.assertEqual(run({}), ([{"error": "unable to connect to server"}], 1))


class Mail(unittest.TestCase):
    CONFIG = {**mail.DEFAULTS[mail.MAIL], "enabled": True, "server": "mail.example.org", "from": "router@example.org", "to": "",
              "user": "u", "password": "secret"}

    def test_a_different_server_needs_the_password_again(self):
        with self.assertRaises(ValueError):
            mail._request(self.CONFIG, {"to": "a@example.org", "body": "x", "server": "other.example.org"})
        event = mail._request(self.CONFIG, {"to": "a@example.org, b@example.org", "cc": "c@example.org", "body": "x",
                                            "server": "other.example.org", "password": "new"})
        self.assertEqual((event["to"], event["cc"]), (["a@example.org", "b@example.org"], ["c@example.org"]))
        with self.assertRaises(ValueError):
            mail._request(self.CONFIG, {"body": "x"})
        with self.assertRaises(ValueError):
            mail._request(self.CONFIG, {"to": "a@example.org\nBcc: x@example.org", "body": "x"})

    def test_plain_text_connections_stay_refused(self):
        with self.assertRaises(ValueError):
            mail._validate({mail.MAIL: [{**self.CONFIG, "tls": "no"}]})

    def test_every_recipient_gets_the_message(self):
        client = MagicMock()
        client.ehlo.return_value = (250, b"")
        client.send_message.return_value = {}
        with patch.object(mail, "_Submission", return_value=client):
            code = mail._deliver(dict(self.CONFIG), {"subject": "s", "body": "b\n", "to": ["a@example.org"], "cc": ["c@example.org"]}, "")
        self.assertEqual(code, 0)
        self.assertEqual(client.send_message.call_args.kwargs["to_addrs"], ["a@example.org", "c@example.org"])


class Netwatch(unittest.TestCase):
    def test_targets(self):
        self.assertEqual(str(netwatch.target("192.0.2.1")), "192.0.2.1")
        self.assertIsNone(netwatch.target("host.example.org"))
        with self.assertRaises(ValueError):
            netwatch.target("a b")

    def test_an_emptied_field_gets_its_default(self):
        with patch.object(tools, "multiline") as change:
            tools._watch("set", {"packet-count": "", "up-script": ":log info a", "comment": ""}, {".id": "*1"})
        sent = change.return_value.call_args.args[1]
        self.assertEqual(sent, {"packet-count": netwatch.DEFAULTS["packet-count"], "up-script": ":log info a", "comment": ""})


class Generator(unittest.TestCase):
    ROW = {"tx-packets": 2, "tx-bytes": 200, "tx-rate": 1600, "rx-packets": 1, "rx-bytes": 100, "rx-rate": 800, "rx-out-of-order-packets": 0,
           "lost-packets": 1, "lost-bytes": 100, "lost-rate": 800, "lat-min": 5, "lat-avg": 5, "lat-max": 5}

    def test_a_run_uses_the_chosen_streams(self):
        streams = [{"name": name, "disabled": True, "packet-count": 2000, "pps": 10, "packet-size": 100} for name in ("a", "b")]
        config = {lab.BASE: [{"test-id": 1}], lab.STREAM: streams}
        chosen = lab._chosen(config, {"stream": "b", "pps": "20", "test-id": "9"})
        self.assertEqual([(row["name"], row["disabled"], row["pps"], row["packet-count"]) for row in chosen[lab.STREAM]], [("b", False, 20, 600)])
        for bad in ({"stream": "c"}, {"stream": "a,a"}, {"stream": "a,b", "pps": "1,2,3"}, {"pps": "x"}):
            with self.assertRaises(ValueError):
                lab._chosen(config, bad)

    def test_totals(self):
        total = tools._merged([self.ROW, {**self.ROW, "rx-packets": 3, "lat-min": 1, "lat-avg": 9, "lat-max": 11}], seq="TOT")
        self.assertEqual((total["tx-packets"], total["lat-min"], total["lat-avg"], total["lat-max"], total["lost-ratio"], total["seq"]),
                         (4, 1, 8.0, 11, "50.0000%", "TOT"))


class Values(unittest.TestCase):
    """Settings that are empty or off are shown as such, and come back as no change."""

    def page(self, window, title):
        return next(page for item in tools.WINDOWS if item["name"] == window for page in item["c"] if page["title"] == title)

    def trip(self, page, row):
        return forms.fill(page, row, M2(), forms.Names()), lambda msg: forms.request_attrs(page, M2.parse(msg.serialize()), forms.Names())

    def test_mail_without_a_server(self):
        page = self.page("Email", "Email Settings")
        msg, back = self.trip(page, {"server": "", "from": "", "port": 465, "tls": "yes", "user": ""})
        self.assertEqual((forms.sent(msg, U, 1), forms.sent(msg, S, 3)), (0, "<>"))
        attrs = back(msg)
        self.assertEqual((attrs["server"], attrs["from"]), ("", ""))
        # A name wins over the address of no server that the client had before.
        self.assertEqual(back(M2().add(U, 1, 0).add(S, 0xE, "mail.example.org"))["server"], "mail.example.org")
        for server, wire in (("192.0.2.1", U | 1), ("2001:db8::1", IP6 | 0xC), ("mail.example.org", S | 0xE)):
            msg, back = self.trip(page, {"server": server, "from": "a@example.org"})
            self.assertTrue(forms.holds(msg, wire & 0xFF000000, wire & 0xFFFFFF), server)
            self.assertEqual(back(msg)["server"], server)

    def test_empty_lists_are_sent(self):
        msg, back = self.trip(self.page("BTest Server", "BTest Server Settings"), {"enabled": False, "ipv4-allowed-networks": ""})
        self.assertEqual(forms.sent(msg, ARRAY, 6), [])
        self.assertEqual(back(msg)["ipv4-allowed-networks"], "")

    def test_messages_need_an_interface(self):
        with patch.object(tools, "console", return_value=[{"interface": ""}]) as console:
            self.assertIsNone(tools._sms("set", {"interface": ""}, None))
            with self.assertRaises(ValueError):
                tools._sms("set", {"interface": "", "receive-enabled": "true"}, None)
            console.return_value = [{"interface": "lte1"}]
            tools._sms("set", {"interface": ""}, None)
        self.assertEqual(console.call_args.args, ("tool/sms/set", {"interface": "none"}))

    def test_resource_graphs_without_a_rule(self):
        with patch.object(tools, "_histories", return_value={}), patch("os.statvfs", return_value=MagicMock(f_blocks=8, f_frsize=1024)):
            rows = tools._resources()
        self.assertEqual([row["total"] for row in rows][::2], [0, 8])
        msg, _ = self.trip(self.page("Graphing", "Resource Graphs"), rows[0])
        self.assertFalse(forms.holds(msg, U, 0x65))

    def test_sampling_stays_fine_when_pages_refresh_slowly(self):
        self.assertEqual([observer._period({"page-refresh": value}) for value in ("10s", "1m", "5m")], [10, 60, 60])
        self.assertEqual(observer._period({"page-refresh": "5m", "sample-interval": "10m"}), 600)

    def test_generator_settings_of_earlier_versions_stay_valid(self):
        for values in ({"test-id": 1, "latency-distribution-max": 16, "stats-samples-to-keep": 30}, lab.DEFAULTS[lab.BASE]):
            lab._plans({lab.BASE: [dict(values)], lab.PORT: [], lab.TEMPLATE: [], lab.RAW: [], lab.STREAM: []})


class Commands(unittest.TestCase):
    def test_targets(self):
        self.assertEqual(live.target("192.0.2.1"), (ipaddress.ip_address("192.0.2.1"), ""))
        for bad in ("0.0.0.0", "::", "a b", "$(id)", "-c1", "host.example.org"):
            with self.assertRaises(ValueError):
                live.target(bad)

    def test_a_test_reports_rates_and_how_it_ended(self):
        task = MagicMock(attrs={"address": "192.0.2.1", "protocol": "tcp", "direction": "send"})
        samples = [{"state": "running"}, {"tx": 100, "rx": 0, "lost": 0}, {"tx": 300, "rx": 0, "lost": 1}, {"error": "server is busy"}]
        with patch.object(speed.Test, "samples", return_value=iter(samples)), patch.object(tools, "_busy", return_value=(1, 1)):
            tools._bandwidth(task)
        self.assertEqual({key: task.answer[key] for key in ("tx", "tx-total", "lost", "state")},
                         {"tx": [300], "tx-total": 200, "lost": 1, "state": 3})
        task.attrs = {"address": "192.0.2.1", "password": "x"}
        with self.assertRaises(ValueError):
            tools._bandwidth(task)

    def test_measuring_commands_need_no_write_policy(self):
        marked = {window["name"] for window in tools.WINDOWS for page in window["c"] if page.get("_needs")}
        self.assertLessEqual({"Ping", "Traceroute", "Torch", "Bandwidth Test", "IP Scan", "Flood Ping", "Speed Test", "Profile"}, marked)
        self.assertFalse(marked & {"WoL", "Email", "SMS", "Graphing", "Netwatch"})

    def test_units(self):
        self.assertEqual([tools.bits(value) for value in (999, 1500, 2_500_000, 10**9)], ["999bps", "1.50kbps", "2.50Mbps", "1.00Gbps"])


if __name__ == "__main__":
    unittest.main()
