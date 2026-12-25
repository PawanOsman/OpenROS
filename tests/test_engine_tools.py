# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The Tools menus of the command engine over their real backends, with the settings in a private folder."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import sandbox  # noqa: E402,F401
import openros_engine as engine
import openros_engine_extra as extra
import openros_engine_menus as menus
import openros_engine_sections as sections
import openros_engine_tools as tools
import openros_lab as lab
import openros_lab_frames as frames
import openros_mail as mail
import openros_management as management
import openros_observer as observer
import openros_provider as provider
import openros_tools_commands as commands
import openros_tools_live as live
import openros_tools_sniffer as sniffer
import openros_tools_speed as speed
import openros_traces as traces


def packet(**fields):
    return {"num": 1, "time": 0.25, "interface": 1, "direction": "rx", "size": 74, "cpu": 0, "raw": bytes(range(20)), "protocol": 0x800,
            "ip-protocol": 6, "src-address": "192.0.2.1", "src-port": 40000, "dst-address": "192.0.2.2", "dst-port": 80, **fields}


class Router(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        model = copy.deepcopy(engine.menus())
        for where, thing, value in ((provider, "ETC", self.folder), (provider, "RUN", self.folder), (observer, "GRAPHS", self.folder / "graphs"),
                                    (observer, "RESULTS", self.folder / "results"), (sniffer, "RUN", self.folder / "sniffer"),
                                    *((lab, name, self.folder / name) for name in ("RUN", "REPORT", "LOCK", "STOP")), (traces, "RUN", self.folder / "traces"),
                                    (mail, "STATE", self.folder / "mail-state.json")):
            self.enterContext(patch.object(where, thing, value))
        for where in (engine, extra, sections, tools):
            self.enterContext(patch.object(where, "menus", return_value=model))
        self.worker = self.enterContext(patch.object(provider, "worker"))
        # The folder of a measurement belongs to root on a router.
        self.enterContext(patch.object(lab, "_directory"))
        # Where packets leave is looked up in the routes of the router.
        self.enterContext(patch.object(live, "route", side_effect=ValueError))
        self.enterContext(patch.object(live, "addresses", return_value=[]))
        self.machine = engine.Engine(tools.stores(), path=self.folder / "engine.json", version="RouterOS 7.24.8")

    def line(self, text):
        """A line of the console: the menu, a space, and the command with its arguments."""
        menu, *words = text.split(" ")
        return self.machine.command([*menu.split("/"), *words])

    def text(self, line):
        return " ".join(str(self.line(line)).split())

    def exported(self, menu):
        return " ".join(str(self.line(menu + " export")).replace("\\\n    ", "").split()).partition("/" + menu.replace("/", " "))[2].strip()


class Netwatch(Router):
    def test_only_what_was_given_is_listed(self):
        self.line("tool/netwatch add host=192.0.2.1")
        self.line("tool/netwatch add host=192.0.2.2 type=icmp interval=20 packet-count=10 thr-tcp-conn-time=2s start-delay=0s")
        first, second = observer.DB.read(observer.WATCH)
        # The values behind it are those of the reference, not those of the section.
        self.assertEqual((first["interval"], first["timeout"], first["startup-delay"], first["disabled"]), ("10s", "3s", "5m", False))
        self.assertEqual((second["interval"], second["thr-tcp-connection-time"]), ("20s", "2s"))
        self.assertEqual(self.exported("tool/netwatch"), "add host=192.0.2.1 type=simple add host=192.0.2.2 interval=20s packet-count=10 "
                                                         "start-delay=0ms thr-tcp-conn-time=2s type=icmp")
        self.line("tool/netwatch unset 1 packet-count")
        self.assertNotIn("packet-count", self.exported("tool/netwatch"))

    def test_results(self):
        self.line("tool/netwatch add host=192.0.2.1 type=icmp startup-delay=0s")
        self.line("tool/netwatch add host=192.0.2.2 startup-delay=0s")
        for ident, row in enumerate(observer.DB.read(observer.WATCH), 1):
            key = observer.watch.signature(row)
            state = {"status": "up", "since": "2026-12-24T09:00:00+00:00", "at": observer.time.monotonic(), "sent-count": 10, "response-count": 9,
                     "loss-count": 1, "loss-percent": 10.0, "rtt-avg": "0.198ms", "rtt-max": "1.5ms"}
            observer._write(observer.RESULTS, {**observer._load(observer.RESULTS), key: state})
        self.assertIn("status=up", self.text("tool/netwatch print detail"))
        self.assertNotIn("rtt-avg", self.text("tool/netwatch print detail"))
        text = self.text("tool/netwatch print stats")
        self.assertIn("loss-count=1 loss-percent=10% rtt-max=1ms500us rtt-avg=198us", text)
        # A simple probe has no counters of packets.
        self.assertEqual(text.count("rtt-avg"), 1)

    def test_what_is_missing_is_named(self):
        with self.assertRaisesRegex(engine.EngineError, r"missing value\(s\) of argument\(s\) host"):
            self.line("tool/netwatch add type=icmp")

    def test_times(self):
        for value, want in (("0s", "0ms"), ("5m", "5m"), ("0.198ms", "198us"), ("", None), ("soon", None)):
            self.assertEqual(tools.lasting(value), want)


class Settings(Router):
    def test_graphing(self):
        self.assertIn("page-refresh: 300", self.text("tool/graphing print"))
        self.line("tool/graphing set store-every=hour page-refresh=never")
        self.assertEqual((self.exported("tool/graphing")), "set page-refresh=never store-every=hour")
        self.line("tool/graphing/resource add")
        self.assertEqual(self.exported("tool/graphing/resource"), "add")
        self.assertIn("0.0.0.0/0 yes", self.text("tool/graphing/resource print"))

    def test_a_new_router_exports_nothing_of_its_own_defaults(self):
        for menu in ("tool/bandwidth-server", "tool/e-mail", "tool/sms", "tool/sniffer", "tool/romon/port"):
            self.assertEqual(self.exported(menu), "", menu)

    def test_what_would_weaken_the_router_is_refused(self):
        for line in ("tool/bandwidth-server set authenticate=yes", "tool/e-mail set tls=no", "tool/e-mail set certificate-verification=no"):
            before = self.line(line.split(" ")[0] + " export verbose")
            with self.subTest(line=line), self.assertRaises(ValueError):
                self.line(line)
            self.assertEqual(str(before).split("\n")[1:], str(self.line(line.split(" ")[0] + " export verbose")).split("\n")[1:])

    def test_mail(self):
        self.line("tool/e-mail set server=192.0.2.25 from=router@example.org tls=starttls port=587")
        row = mail.DB.read(mail.MAIL)[0]
        self.assertEqual((row["server"], row["tls"], row["port"]), ("192.0.2.25", "start-tls", 587))
        self.assertEqual(self.exported("tool/e-mail"), "set from=router@example.org port=587 server=192.0.2.25 tls=starttls")
        self.line("tool/e-mail set server=0.0.0.0 from=<>")
        self.assertEqual([mail.DB.read(mail.MAIL)[0][key] for key in ("server", "from")], ["", ""])

    def test_a_message_with_a_file(self):
        self.line("tool/e-mail set server=192.0.2.25 from=router@example.org")
        with patch.object(mail.files, "load", return_value=b"abc"), patch.object(commands.time, "sleep", side_effect=InterruptedError), \
                self.assertRaises(InterruptedError):
            commands.send_mail({"to": "a@example.org", "subject": "s", "body": "b", "file": "x/report.txt"}, [])
        pending = mail._state()["pending"]["event"]
        self.assertEqual((pending["to"], pending["files"], pending["settings"]), (["a@example.org"], ["x/report.txt"], {"enabled": True}))
        event = {"to": ["a@example.org"], "subject": "s", "body": "b", "attached": [("report.txt", "YWJj")]}
        with patch.object(mail, "_Submission") as client:
            client.return_value.ehlo.return_value, client.return_value.send_message.return_value = (250, b""), {}
            self.assertEqual(mail._deliver({**mail.DB.load()[mail.MAIL][0], "enabled": True}, event, ""), 0)
        message, = client.return_value.send_message.call_args.args
        part, = message.iter_attachments()
        self.assertEqual((part.get_filename(), part.get_payload(decode=True)), ("report.txt", b"abc"))

    def test_who_may_use_the_mac_servers_is_kept(self):
        """A configuration of the reference names them. The WinBox windows show the same settings."""
        import openros_engine
        import openros_winbox_tools_windows as windows
        for menu, value, title in (("tool/mac-server", "none", "MAC Telnet Server"), ("tool/mac-server/mac-winbox", "none", "MAC WinBox Server")):
            with self.subTest(menu=menu):
                tab = next(tab for tab in windows.MAC_SERVER if tab["title"] == title)
                self.line(f"{menu} set allowed-interface-list={value}")
                self.assertIn(f"set allowed-interface-list={value}", self.exported(menu))
                with patch.object(openros_engine, "live", lambda: self.machine):
                    self.assertEqual(tab["_rows"]()[0]["allowed-interface-list"], value)
                    tab["_change"]("set", {"allowed-interface-list": "all"}, {})
                self.assertEqual(self.exported(menu), "")
        tab = next(tab for tab in windows.MAC_SERVER if tab["title"] == "MAC Ping Server")
        with patch.object(openros_engine, "live", lambda: self.machine):
            self.assertIs(tab["_rows"]()[0]["enabled"], True)
            tab["_change"]("set", {"enabled": False}, {})
            self.assertIs(tab["_rows"]()[0]["enabled"], False)

    def test_romon_has_its_rule_for_all_ports_and_takes_no_other(self):
        self.assertIn("* all no 100", self.text("tool/romon/port print"))
        for line in ("set 0 cost=5", "remove 0"):
            with self.assertRaises(ValueError):
                self.line("tool/romon/port " + line)


class Sniffer(Router):
    def test_filters_take_names_and_numbers(self):
        self.line("tool/sniffer set filter-ip-protocol=6,!udp filter-port=ssh,!8001 filter-mac-protocol=0x800,!arp filter-vlan=10 "
                  "filter-size=100-200,!300 filter-ip-address=10.0.0.0/8 filter-mac-address=02:11:22:aa:bb:cc streaming-server=192.0.2.9")
        row = traces.DB.read(traces.TOOL)[0]
        self.assertEqual({key: row[key] for key in ("ip-protocol", "port", "mac-protocol", "vlan", "size", "source", "streaming-port")},
                         {"ip-protocol": "6,!17", "port": "22,!8001", "mac-protocol": "2048,!2054", "vlan": "10", "size": "100-200,!300",
                          "source": "interface", "streaming-port": 37008})
        self.assertEqual(self.exported("tool/sniffer"), "set filter-ip-address=10.0.0.0/8 filter-ip-protocol=tcp,!udp "
                         "filter-mac-address=02:11:22:AA:BB:CC/FF:FF:FF:FF:FF:FF filter-mac-protocol=ip,!arp filter-port=ssh,!8001 "
                         "filter-size=100-200,!300 filter-vlan=10 streaming-server=192.0.2.9:37008")
        self.line("tool/sniffer set filter-port= filter-size= filter-vlan= filter-ip-protocol= filter-mac-protocol= filter-ip-address= "
                  "filter-mac-address= streaming-server=0.0.0.0")
        self.assertEqual(self.exported("tool/sniffer"), "")

    def test_a_filter_that_cannot_match_is_refused(self):
        for words in ("filter-port=nosuch", "filter-size=big", "filter-ip-protocol=300", "streaming-server=192.0.2.9:x"):
            with self.subTest(words=words), self.assertRaises(ValueError):
                self.line("tool/sniffer set " + words)

    def test_captured_packets(self):
        rows = [packet(), packet(num=2, **{"src-address": "192.0.2.2", "src-port": 80, "dst-address": "192.0.2.1", "dst-port": 40000})]
        with patch.object(sniffer, "packets", return_value=rows), patch.object(commands, "protocols", return_value={"tcp": 6}), \
                patch("socket.if_nameindex", return_value=[(1, "ether1")]):
            self.assertIn("0.25 ether1 192.0.2.1:40000 192.0.2.2:80 (http) tcp 74 0", self.text("tool/sniffer/packet print"))
            self.assertIn("A 192.0.2.1:40000 192.0.2.2:80 (http) 0/0 0/0 0/0", self.text("tool/sniffer/connection print"))
            self.assertRegex(self.text("tool/sniffer/host print"), r"192\.0\.2\.1 0bps/0bps 592bps/592bps 74/74")
            text = self.text("tool/sniffer/protocol print")
        self.assertIn("0 ip 2 148 100% 1 ip tcp 2 148 100%", text)
        self.assertIn("ip tcp 80 (http) 2 148 100%", text)

    def test_dump(self):
        self.assertEqual(tools.dump(bytes(range(60, 78))), "0000: 3c 3d 3e 3f 40 41 42 43  44 45 46 47 48 49 4a 4b  <=>?@ABC DEFGHIJK\n"
                                                           "0010: 4c 4d" + " " * 45 + "LM")

    def test_save_needs_a_name(self):
        with self.assertRaisesRegex(engine.EngineError, "file-name"):
            commands.keep_packets({}, [])


class Generator(Router):
    MENU = "tool/traffic-generator/"

    def test_a_template_lists_the_fields_of_its_headers(self):
        self.line(self.MENU + "packet-template add")
        self.line(self.MENU + "packet-template add name=tagged header-stack=mac,vlan,ip,tcp vlan-id=5 ip-dst=192.0.2.2 tcp-flags=ack,syn mac-protocol=0x7")
        text = self.text(self.MENU + "packet-template print")
        self.assertIn('0 name="pt0" header-stack=mac,ip,udp assumed-port=dynamic0 assumed-interface=lo assumed-mac-src=00:00:00:00:00:00', text)
        self.assertIn("mac-protocol=0x7 assumed-vlan-priority=0 vlan-id=5 assumed-vlan-protocol=ip", text)
        self.assertIn("tcp-flags=syn,ack", text)
        self.assertEqual(self.exported(self.MENU + "packet-template"), "add name=pt0 add header-stack=mac,vlan,ip,tcp ip-dst=192.0.2.2 "
                                                                       "mac-protocol=0x7 name=tagged tcp-flags=syn,ack vlan-id=5")
        text = self.text(self.MENU + "raw-packet-template print")
        self.assertIn('0 D name="pt0" port=dynamic0 header="ffffffffffff 000000000000 0800 450000000000000040110000', text)
        self.assertIn("header-length=42", text)

    def test_bad_headers(self):
        for words in ("header-stack=udp", "header-stack=mac,nosuch", "tcp-flags=none", "ip-src=2001:db8::1", "udp-dst-port=70000", "raw-header=xyz"):
            with self.subTest(words=words), self.assertRaises(ValueError):
                self.line(self.MENU + "packet-template add " + words)
        self.assertEqual(lab.DB.read(lab.TEMPLATE), [])

    def test_streams(self):
        self.line(self.MENU + "packet-template add name=a header-stack=ip,udp")
        self.line(self.MENU + "port add interface=nosuch0")
        self.line(self.MENU + "stream add tx-template=a packet-size=100-200 mbps=5")
        self.assertEqual(self.exported(self.MENU + "stream"), "add mbps=5 name=str0 packet-size=100-200 tx-template=a")
        self.assertIn("0 I port0 nosuch0", self.text(self.MENU + "port print").replace("port1", "port0"))
        with self.assertRaises(ValueError):
            self.line(self.MENU + "stream add tx-template=nosuch")
        # The settings are kept. The start tells what this router does not send.
        with self.assertRaisesRegex(ValueError, "Stream|stream|packets"):
            lab._plans(lab.DB.load())
        self.line(self.MENU + "stream set 0 packet-size=100 mbps=0 id=1 pps=10 packet-count=20")
        plan, = lab._plans(lab.DB.load())
        self.assertEqual((plan["packet-size"], plan["port"], plan["ipv6"], plan["padding"]), (100, lab.DYNAMIC, False, "zero"))

    def test_only_loopback_traffic_is_sent(self):
        row = {"header-stack": "mac,ip,udp", "data": "uninitialized"}
        self.assertTrue(frames.local(row))
        for change in ({"ip-dst": "192.0.2.1"}, {"interface": "ether1"}, {"header-stack": "mac,ip,tcp"}, {"header-stack": "raw"},
                       {"data": "random"}, {"data": "specific-byte", "data-byte": 7}, {"random-ranges": "0:8:1-2"}):
            with self.subTest(change=change):
                self.assertFalse(frames.local({**row, **change}))

    def test_a_header_in_bytes(self):
        row = {"header-stack": "ipv6,udp", "ipv6-src": "2001:db8::1", "udp-dst-port": "53", "ipv6-hop-limit": "9"}
        groups, offsets = frames.header(row)
        self.assertEqual(groups, ["6000000000001109", "20010db8000000000000000000000001", "0" * 32, "0064", "0035", "00000000"])
        self.assertEqual(offsets, {"ipv6": 0, "udp": 40})

    def test_latency_words(self):
        for value, want in ((0, "0"), (0.001, "1.00ns"), (0.064, "64.0ns"), (1.5625, "1.56us"), (100, "100us"), (2000, "2.00ms")):
            self.assertEqual(tools.latency(value), want)
        self.assertIn("latency-distribution-max: 100us", self.text("tool/traffic-generator print"))
        with self.assertRaises(ValueError):
            self.line("tool/traffic-generator set latency-distribution-max=10ns")


class Commands(unittest.TestCase):
    def test_every_command_of_the_menus_is_there(self):
        for menu, names in {"tool": {"torch", "traceroute", "fetch", "profile"}, "tool/sniffer": {"start", "stop", "save", "quick"},
                            "tool/e-mail": {"send"}, "tool/sms": {"send"}, "tool/romon": {"discover", "ping", "ssh"},
                            "tool/traffic-generator": {"start", "stop", "quick", "inject", "inject-pcap"}}.items():
            self.assertLessEqual(names, tools.COMMANDS[menu].keys(), menu)
        self.assertIn("ping", tools.COMMANDS[""])

    def test_what_is_missing_or_not_there_is_said(self):
        for menu, name, values, reason in (("tool/e-mail", "send", {}, "recipient address required"), ("tool/romon", "ping", {"id": "x"}, "RoMON not running"),
                                           ("tool/traffic-generator", "inject", {}, "loopback"), ("tool/traffic-generator", "start", {"port": "x"}, "port")):
            with self.subTest(menu=menu, name=name), self.assertRaisesRegex(engine.EngineError, "failure: .*" + reason):
                tools.COMMANDS[menu][name][0](values, [])
        with self.assertRaisesRegex(engine.EngineError, "phone-number"):
            commands.send_text({}, [])

    def test_a_scan_finds_the_router_itself(self):
        import ipaddress
        own, other = (ipaddress.IPv4Address(text) for text in ("10.0.0.1", "10.0.0.2"))
        scan = object.__new__(live.Scan)
        scan.asked, scan.found, scan.jobs, scan.own = {own: 0, other: 0}, {}, {}, {own}
        scan.request, scan.query, scan.pool = b"", Mock(), Mock()
        scan.arp, scan.echo = Mock(**{"receive.return_value": [(other, "02:00:00:00:00:02")]}), Mock(**{"receive.return_value": []})
        scan.query.recvfrom.side_effect = BlockingIOError
        scan.pool.submit.side_effect = lambda work, address: Mock(**{"result.return_value": "a.test" if address == own else ""})
        scan.heard(own, "")
        scan.collect()
        scan.collect()
        self.assertEqual(scan.found[own], {"address": "10.0.0.1", "time": 0, "dns": "a.test."})
        self.assertEqual((scan.found[other]["mac-address"], scan.found[other]["dns"]), ("02:00:00:00:00:02", ""))

    def test_what_a_script_gets(self):
        def value(kind, rows, **values):
            tool = object.__new__(kind)
            tool.values = {"as-value": "", **values}
            return tool.value(rows)
        hop = {"address": "10.0.0.1,10.0.0.2", "loss": "33", "sent": "3", "last": "1.5", "avg": "24.2", "best": "1", "worst": "50.1",
               "std-dev": "0", "status": ""}
        # One row is the answer itself. Shares and times are whole tenths.
        self.assertEqual(value(commands.Traceroute, [hop]), {
            ".id": "*1", "address": ["10.0.0.1", "10.0.0.2"], "avg": 242, "best": 10, "last": 15, "loss": 330, "sent": 3,
            "status": "", "std-dev": 0, "worst": 501})
        lost = {"address": "", "loss": "100", "sent": "1", "last": "timeout", "status": ""}
        self.assertEqual(value(commands.Traceroute, [hop, lost])[1], {
            ".id": "*2", "address": [], "last": 4294967295, "loss": 1000, "sent": 1, "status": ""})
        self.assertEqual(value(commands.AddressScan, [{"address": "10.0.0.1", "time": "3", "dns": "", "snmp": "", "netbios": ""}]), {
            ".id": "*1", "address": "10.0.0.1", "dhcp": False, "dns": "", "netbios": "", "snmp": "", "time": 3})
        self.assertEqual(value(commands.Profile, [{"name": "routing", "usage": "2.5"}, {"name": "total", "usage": "3"}]), [
            {".id": "*1", "name": "routing", "usage": 25}, {".id": "*FFFFFFFE", "name": "total", "usage": 30}])
        self.assertEqual(value(commands.BandwidthTest, [{"rx-size": "1500", "random-data": "false", "lost-packets": "0"}]), {
            "lost-packets": 0, "random-data": False, "rx-size": "1500"})
        found = value(commands.Traceroute, [hop])
        self.assertEqual([type(found[key]).__name__ for key in (".id", "status")], ["ItemId", "str"])

    def test_a_short_run_keeps_what_it_has(self):
        class Counting(commands.Turns):
            columns, closes = ("name",), True

            def start(self, values):
                return {}

            def work(self, task):
                task.stopped.wait()
                task.rows = {1: {"name": "late"}}

            def listed(self, rows):
                return list(rows.values())
        said = []
        tool = Counting({"duration": "50ms", "as-value": ""})
        self.assertEqual(tool.show(said.append, lambda: True), {".id": "*1", "name": "late"})
        self.assertEqual([row["name"] for row in Counting({"duration": "50ms"}).rows(lambda: True)], ["late"])
        # The names of the programs come once a second. A shorter run has the sum alone.
        tool = object.__new__(commands.Profile)
        tool.values, tool.section, tool.columns = {}, 0, ("name", "usage")
        with patch.object(commands.Turns, "found", lambda self, alive: iter(())):
            self.assertEqual(list(tool.rows(lambda: True)), [{"name": "total", "usage": "0", ".section": "0"}])

    def test_why_a_connection_failed(self):
        import openros_fetch as fetch
        failed = "* connect to 192.0.2.1 port 80 from 192.0.2.2 port 40000 failed: {}\n* closing connection #0"
        report = {"errormsg": "Failed to connect to 192.0.2.1 port 80 after 0 ms: Could not connect to server"}
        for told, text in ((failed.format("No route to host"), "Host is unreachable"), (failed.format("Connection refused"), "Connection refused"),
                           ("* Immediate connect fail for 192.0.2.1: Network is unreachable", "Network unreachable"), ("", "Connection refused"),
                           (failed.format("No route to host") + failed.format("Connection refused"), "Connection refused")):
            self.assertEqual(fetch.reason(7, "http", report, told), text)
        self.assertEqual(fetch.reason(28, "http", {"time_connect": 0, "time_namelookup": 0}), "resolving error")
        self.assertEqual(fetch.reason(28, "http", {"time_connect": 0, "time_namelookup": .01}), "timeout connecting")

    def test_a_filter_is_never_dropped(self):
        for key, value in (("port", "22"), ("src-port", "22"), ("ip-protocol", "tcp"), ("mac-protocol", "ip"), ("vlan-id", "5"), ("cpu", "1"),
                           ("size", "100"), ("mac-address", "02:00:00:00:00:01"), ("ip-address", "192.0.2.1"), ("dst-ipv6-address", "2001:db8::1")):
            with self.subTest(key=key):
                self.assertEqual(len(commands.filters({key: value})), 1)


class Bandwidth(unittest.TestCase):
    """The sessions of the bandwidth server, from what iperf3 says about them."""

    def listed(self, start, *intervals):
        server = object.__new__(speed.Listener)
        server.port, server.session, server.proc = 5201, None, Mock(pid=1)
        server.heard("start", start)
        for data in intervals:
            server.heard("interval", data)
        with patch.object(speed.storage, "_read", return_value=json.dumps({"at": time.time(), "sessions": [server.session]})):
            row = speed.sessions()[0]
            with patch.object(extra, "management", return_value=Mock(rows_for=lambda menu: speed.sessions(), sections=management.sections)):
                return row, tools.stores()["tool/bandwidth-server/session"].rows()[0]

    def test_a_sending_session(self):
        start = {"connected": [{"remote_host": "::ffff:10.0.0.2", "remote_port": 4000}] * 2, "test_start": {"protocol": "TCP", "reverse": 1}}
        rates = [{"sum": {"sender": True, "bytes": 125 * rate, "bits_per_second": rate * 1000.4}} for rate in range(1, 13)]
        row, item = self.listed(start, *rates)
        self.assertNotIn("rates", row)
        self.assertEqual({key: value for key, value in item.items() if key[0] != "_" and key != ".about"}, {
            "client": "::ffff:10.0.0.2", "protocol": "tcp", "direction": "send", "user": "", "tcp-connection-count": "2",
            "tx-current": "12004", "tx-10-second-average": "7502", "tx-total-average": "6500"})
        self.assertIn("processor", item[".about"])

    def test_a_receiving_session_over_udp(self):
        start = {"connected": [{"remote_host": "2001:db8::2"}], "test_start": {"protocol": "UDP", "blksize": 1400}}
        _, item = self.listed(start, {"sum": {"sender": False, "bytes": 1000, "bits_per_second": 8000, "lost_packets": 3}},
                              {"sum": {"sender": False, "bytes": 3000, "bits_per_second": 24000, "lost_packets": 1}})
        self.assertEqual({key: value for key, value in item.items() if key[0] != "_" and key != ".about"}, {
            "client": "2001:db8::2", "protocol": "udp", "direction": "receive", "user": "", "rx-size": "1448", "lost-packets": "4",
            "rx-current": "24000", "rx-10-second-average": "16000", "rx-total-average": "16000"})


if __name__ == "__main__":
    unittest.main()
