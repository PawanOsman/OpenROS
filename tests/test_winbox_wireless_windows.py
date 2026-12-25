# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What the Quick Set, WiFi, Wireless and CAPsMAN windows work out themselves."""
import ipaddress
import json
import sys
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_quick_ethernet as quick  # noqa: E402
import openros_quick_wireless as presets  # noqa: E402
import openros_wifi as wifi  # noqa: E402
import openros_wifi_access as access  # noqa: E402
import openros_wifi_monitor as monitor  # noqa: E402
import openros_wifi_reports as reports  # noqa: E402
import openros_winbox_wireless_capsman as capsman  # noqa: E402
import openros_winbox_wireless_legacy as legacy  # noqa: E402
import openros_winbox_wireless_wifi as window  # noqa: E402
import openros_wireless_status as status  # noqa: E402

BASIC = {"mode": "router", "acquisition": "automatic", "lan-address": "192.168.88.1", "lan-netmask": "24", "dhcp-server": True}
# Output of iw and frames from the air, recorded with an access point of OpenROS for three networks.
SAMPLES = json.loads((Path(__file__).parent / "wireless_samples.json").read_text())
FRAMES = [monitor.parse(bytes.fromhex(line), 100 + number, 2437) for number, line in enumerate(SAMPLES["frames"])]


@contextmanager
def recorded(interface, errors=False):
    left = [FRAMES]
    yield SimpleNamespace(frequency=2437, channels=[], frames=lambda seconds: iter(left.pop() if left else ()), move=lambda: False)


class QuickSet(unittest.TestCase):
    def test_dhcp_range(self):
        self.assertEqual(quick._range("", ipaddress.ip_interface("192.168.88.1/24")), "192.168.88.10-192.168.88.254")
        self.assertEqual(quick._range(None, ipaddress.ip_interface("10.0.0.254/24")), "10.0.0.10-10.0.0.253")
        for given in ("192.168.88.1-192.168.88.9", "192.168.89.5-192.168.89.9", "192.168.88.20-192.168.88.10", "words"):
            with self.assertRaises(ValueError):
                quick._range(given, ipaddress.ip_interface("192.168.88.1/24"))

    def test_range_follows_the_local_address(self):
        old = {**BASIC, "dhcp-range": "192.168.88.10-192.168.88.254"}
        self.assertEqual(quick.plan(old, {"lan-address": "10.1.1.1"})["range"], "10.1.1.10-10.1.1.254")
        self.assertEqual(quick.plan(old, {"identity": "lab"})["range"], old["dhcp-range"])

    def test_refuses_forms_that_cannot_work(self):
        static = {"acquisition": "static", "wan-address": "192.0.2.2", "wan-netmask": "24"}
        self.assertEqual(quick.plan(BASIC, {**static, "wan-gateway": "192.0.2.1"})["gateway"], "192.0.2.1")
        for attrs in ({**static, "wan-gateway": "198.51.100.1"}, {**static, "wan-address": "192.168.88.7"}, {"acquisition": "pppoe"},
                      {"identity": "a;b"}, {"wan-mac": "01:00:00:00:00:01"}, {"color": "red"}, {"lan-address": ""}):
            with self.subTest(attrs), self.assertRaises(ValueError):
                quick.plan(BASIC, attrs)

    def test_nat_uses_the_pppoe_link_before_it_is_up(self):
        link = {"name": "pppoe-out1", "interfaces": "eth1", "actual-interface": "", "disabled": False}
        self.assertEqual(quick._outside({"pppoe": [link]}, "eth1"), "pppoe-out1")
        self.assertEqual(quick._outside({"pppoe": [{**link, "disabled": True}]}, "eth1"), "eth1")

    def test_failure_starts_the_pppoe_link_again(self):
        with patch.object(quick, "_do") as done:
            with self.assertRaises(OSError), quick._hanging_up({".id": "*1"}):
                raise OSError
        self.assertEqual([call.args[0].rpartition("/")[2] for call in done.call_args_list], ["disable", "enable"])


class Words(unittest.TestCase):
    """The windows name some settings differently from the console."""

    def test_called_station_format(self):
        for shown, stored in (("II-II-II-II-II-II:S", {"called-format": "mac:ssid", "mac-format": "XX-XX-XX-XX-XX-XX"}),
                              ("ii:ii:ii:ii:ii:ii", {"called-format": "mac", "mac-format": "xx:xx:xx:xx:xx:xx"}),
                              ("S", {"called-format": "ssid", "mac-format": ""}), ("N", {"called-format": "interface", "mac-format": ""})):
            attrs = {}
            window.call(shown, attrs)
            self.assertEqual((attrs, window.called(stored)), (stored, shown))
        self.assertRaises(ValueError, window.call, "II;S", {})

    def test_address_ranges(self):
        attrs = {}
        window.networks_of("10.0.0.0-10.0.0.255,10.0.2.4", attrs)
        self.assertEqual(attrs["address-ranges"], "10.0.0.0/24,10.0.2.4/32")
        self.assertEqual(window.ranges(attrs), "10.0.0.0-10.0.0.255,10.0.2.4-10.0.2.4")

    def test_extension_channel(self):
        def widen(word, **row):
            attrs = {}
            legacy.widen(word, attrs, row)
            return attrs
        self.assertEqual(widen("ce", frequency=2412), {"channel-width": "40mhz", "secondary-frequency": "2432"})
        self.assertEqual(widen("ec", frequency=2437)["secondary-frequency"], "2417")
        self.assertEqual(widen("ecee", frequency=5200), {"channel-width": "80mhz", "secondary-frequency": ""})
        self.assertEqual(widen("disabled")["channel-width"], "20mhz")
        for word, row in (("ceee", {"frequency": 5200}), ("ce", {}), ("ceeeeeee", {"frequency": 5180})):
            with self.subTest(word), self.assertRaises(ValueError):
                widen(word, **row)
        for mhz, word in ((5180, "Ceee"), (5240, "eeeC"), (5745, "Ceee"), (5805, "eeeC")):
            self.assertEqual(legacy.extension({"frequency": mhz, "channel-width": "80mhz"}), word)
        self.assertEqual(legacy.extension({"frequency": 2437, "secondary-frequency": 2417, "channel-width": "40mhz"}), "eC")
        self.assertIsNone(capsman.placed({"frequency": 2437}))

    def test_signal_range(self):
        for unsigned, stored in (("4294967211-4294967266", "-85..-30"), (legacy.ANY_LEVEL, "")):
            attrs, signal = {}, legacy.level("signal-range")
            signal["write"](unsigned, attrs)
            self.assertEqual(attrs, {"signal-range": stored})
            self.assertEqual(signal["read"](attrs), unsigned)
        saved = []
        save = window.in_range("signal-range", lambda verb, attrs, row: saved.append(attrs))
        save("add", {"signal-range": "", "allow-signal-out-of-range": "10s", "mac-address": "x"}, None)
        save("set", {"signal-range": ""}, {"signal-range": "-85..0", "allow-signal-out-of-range": "10s"})
        save("set", {"allow-signal-out-of-range": "10s"}, {})
        save("set", {"allow-signal-out-of-range": "5s"}, {"signal-range": "-85..0"})
        self.assertEqual(saved, [{"mac-address": "x"}, {"signal-range": "", "allow-signal-out-of-range": ""},
                                 {"allow-signal-out-of-range": "5s"}])

    def test_whole_week_is_no_time(self):
        saved = []
        save = window.timed(lambda verb, attrs, row: saved.append(attrs))
        week = "sun,mon,tue,wed,thu,fri,sat"
        save("add", {"clock": "0s-1d", "weekdays": week}, None)
        save("add", {"clock": "8h-17h", "weekdays": week}, None)
        save("set", {"weekdays": "sat"}, {"time": "8h-17h"})
        save("set", {"clock": "0s-1d"}, {"time": "8h-17h,sat"})
        self.assertEqual(saved, [{}, {"time": "8h-17h"}, {"time": "8h-17h,sat"}, {"time": "0s-1d,sat"}])

    def test_older_window_keeps_wpa3(self):
        row = {"authentication-types": "wpa2-psk,wpa3-psk"}
        self.assertEqual(legacy.older_suites(row), "wpa2-psk")
        self.assertEqual(legacy.suites_for({"authentication-types": "wpa2-psk"}, row), row)
        self.assertEqual(legacy.suites_for({"authentication-types": "wpa-psk,wpa2-psk"}, None), {"authentication-types": "wpa2-psk"})
        self.assertRaises(ValueError, legacy.suites_for, {"authentication-types": "wpa-psk"}, row)

    def test_rule_for_one_station_has_no_forwarding(self):
        mac, saved = "02:11:22:33:44:55", []
        with patch.object(legacy, "ordered", lambda menu, **defaults: lambda verb, attrs, row: saved.append(attrs)):
            legacy.station_rule("add", {"mac-address": mac, "forwarding": "true"}, None)
            legacy.station_rule("set", {"mac-address": mac}, {"forwarding": True})
            legacy.station_rule("set", {"forwarding": "false"}, {"mac-address": mac})
            legacy.station_rule("add", {"forwarding": "true"}, None)
        self.assertEqual(saved, [{"mac-address": mac}, {"mac-address": mac, "forwarding": ""}, {"forwarding": "false"}, {"forwarding": "true"}])


class Radios(unittest.TestCase):
    def test_scan(self):
        found = {row["ssid"]: row for row in status.networks_heard(SAMPLES["scan"])}
        self.assertEqual({name: (row["address"], row["channel"], row["security"], row["signal"]) for name, row in found.items()}, {
            "Lab WPA2": ("02:00:00:00:00:00", "2437/n", "wpa2-psk", -30), "Lab WPA3": ("06:00:00:00:00:00", "2437/n", "wpa3-psk", -30),
            "Lab open": ("42:00:00:00:00:00", "2437/n", "", -30)})
        odd = SAMPLES["scan"].replace("SSID: Lab open", "SSID: Lab\x07 open").replace("BSS 06:00:00:00:00:00", "BSS not-an-address...")
        self.assertEqual([row["ssid"] for row in status.networks_heard(odd)], ["Lab WPA2", "Lab open"])

    def test_channel_use(self):
        radio = {"interface": "wlan0", "radio": "phy0", "frequency": "2437"}
        with patch.object(wifi, "_iw", return_value=SAMPLES["survey"]):
            self.assertEqual(reports._noise(radio, wifi._iw), -92)
            rows = list(reports.survey({"*1": radio}, False, wifi._iw, wifi._id))
        self.assertEqual([(row["frequency"], row["in-use"], row["nf"]) for row in rows], [(2437, True, -92), (2412, False, -92)])

    def test_frames(self):
        self.assertEqual([frame.kind for frame in FRAMES], [8, 8, 12, 5, 11, 11, 0, 1, 40, 32, 13, 13])
        beacon, data = FRAMES[1], FRAMES[8]
        self.assertEqual((beacon.by, beacon.network, beacon.signal, beacon.size), ("42:00:00:00:00:00", "42:00:00:00:00:00", None, 166))
        about = monitor.described(FRAMES[0])
        self.assertEqual((about["ssid"], about["interval"], about["methods"], about["basic-rates"]), ("Lab WPA2", 100, [0x000FAC02], [1, 2, 5.5, 11]))
        self.assertEqual((data.network, data.ends, data.signal, data.rate, data.frequency),
                         ("42:00:00:00:00:00", ("02:00:00:00:02:00", "33:33:00:00:00:16"), -30, 13, 2437))
        self.assertEqual(data.body[6:8], b"\x86\xdd")
        self.assertEqual(len(monitor.head(data)), data.start + 26)

    def test_broken_frames_do_no_harm(self):
        for frame in FRAMES:
            for size in range(len(frame.data)):
                part = monitor.parse(frame.data[:size], 0)
                if part:
                    monitor.Air().add(part)
                    monitor.aligned(part)
                    _ = part.ends

    def test_filter(self):
        for text, count in (("", 12), ("wlan.fc.type_subtype == 8", 2), ('wlan.ssid == "Lab open"', 3), ("wlan.fc.type == 2 && !(wlan.sa == 02:00:00:00:02:00)", 0),
                            ("wlan.addr == 02:00:00:00:00:00 or wlan_radio.signal_dbm >= -30", 5)):
            with self.subTest(text):
                self.assertEqual(sum(map(monitor.matcher(text), FRAMES)), count)
        for text in ("wlan.color == 1", "wlan.ssid ==", "(wlan.sa", "frame.len == big", "frame.len 5", "'"):
            with self.subTest(text), self.assertRaises(ValueError):
                monitor.matcher(text)

    def test_snooper_nests_stations_in_networks(self):
        rows = {}
        stopped = SimpleNamespace(is_set=lambda: bool(rows))
        task = SimpleNamespace(page={"_all": {}}, row=lambda values, key: rows.__setitem__(key, values), stopped=stopped)
        with patch.object(legacy, "selected", return_value="wlan0"), patch.object(monitor, "listen", recorded), \
                patch.object(legacy, "printed", return_value=[{"receive-errors": False, "multiple-channels": True, "channel-time": 200}]), \
                patch.object(legacy.time, "monotonic", side_effect=(number / 4 for number in range(99))):
            legacy.snoop(task)
        self.assertEqual([row["kind"] for row in rows.values()], [11, 12, 12, 13, 13, 13])
        network = next(key for key, row in rows.items() if row.get("ssid") == "Lab open")
        station = next(row for row in rows.values() if row.get("sta-address") == "02:00:00:00:02:00")
        self.assertEqual((station["sta-parent"], station["signal"], station["source"], station["number"]), (network, -30, 3, 1))
        self.assertEqual((rows[network]["beacon-rate"], rows[network]["net-stations"]), ("1Mbps", 2))

    def test_alignment_note(self):
        sent = monitor.aligner("02:00:00:00:00:01", "Lab", 7, 25, {"02:00:00:00:00:02": -44}, 300)
        note = monitor.aligned(monitor.parse(b"\0\0\x08\0\0\0\0\0" + sent, 0))
        self.assertEqual((len(sent), note), (300, {"n": 7, "rate": 25, "ssid": "Lab", "heard": {"02:00:00:00:00:02": -44}}))
        for spoilt in (sent.replace(b'"n":7', b'"n":x'), sent.replace(b"-44", b'"a"'), sent[:60]):
            self.assertIsNone(monitor.aligned(monitor.parse(b"\0\0\x08\0\0\0\0\0" + spoilt, 0)))

    def test_older_settings_file(self):
        old = {"schema": 1, "tables": {status.OPTIONS: [{".id": "*1", "multiple-channels": False, "channel-time": 100, "receive-errors": False}]}}
        status.DB.validate_settings(old)
        self.assertEqual((old["tables"][status.OPTIONS][0]["channel-time"], old["tables"][status.SNIFF][0]["memory-limit"]), (100, 10))

    def test_disconnect_checks_the_radio(self):
        radios = {"*0000000A": {"interface": "wlan0", "mode": "AP"}}
        with patch.object(wifi, "_radios", return_value=radios), patch.object(wifi, "_running", return_value=True), \
                patch.object(wifi.ports, "_control", return_value=["OK"]) as control:
            status.disconnect("wlan0", "02:11:22:33:44:55")
            self.assertEqual(control.call_args.args[1:], ("wlan0", "DEAUTHENTICATE 02:11:22:33:44:55"))
            for name, address in (("wlan1", "02:11:22:33:44:55"), ("wlan0", "02:11:22:33:44:55 x")):
                with self.assertRaises(ValueError):
                    status.disconnect(name, address)
            self.assertEqual(control.call_count, 1)

    def test_width_names_the_second_half(self):
        row = {"channel-width": "20/40mhz-ec", "frequency": 5200}
        wifi._width(row)
        self.assertEqual(row, {"channel-width": "40mhz", "frequency": 5200, "secondary-frequency": 5180})
        self.assertRaises(ValueError, wifi._width, {"channel-width": "20/40mhz-ce"})

    def test_rules_move(self):
        rows = [{".id": name} for name in "abc"]
        wifi._move(rows, rows[2], "a")
        wifi._move(rows, rows[1], "end")
        self.assertEqual([row[".id"] for row in rows], ["c", "b", "a"])
        self.assertRaises(ValueError, wifi._move, rows, rows[0], "z")

    def test_unfinished_configuration(self):
        full = {"name": "home", "ssid": "Home"}, {"frequency": 2412}, {"authentication-types": "wpa2-psk", "passphrase": "long enough"}
        wifi.ready({}, *full)
        for number, part in enumerate(full):
            parts = [dict(entry) for entry in full]
            parts[number].popitem()
            with self.subTest(part), self.assertRaises(ValueError):
                wifi.ready({}, *parts)
        # Without a type and a passphrase a network is open.
        wifi.ready({}, *full[:2], {})
        self.assertEqual((wifi._auth({}), wifi._auth({"passphrase": "long enough"})[0]), (("", "disabled"), "WPA-PSK"))


class Networks(unittest.TestCase):
    DATA = {"channel": [{"name": "c", "frequency": 5180, "channel-width": "40mhz", "secondary-frequency": 5200}, {"name": "d", "frequency": 2412}],
            "security": [{"name": "s", "authentication-types": "wpa3-psk", "passphrase": "profile"}],
            "configuration": [{"name": "g", "ssid": "Home", "channel": "c", "security": "s", "passphrase": "configuration"}],
            "interfaces": [{"name": "wifi1", "configuration": "g", "frequency": 5745}]}

    def effective(self, **row):
        return wifi._profiles(self.DATA, {"name": "x", "configuration": "g", **row})

    def test_own_settings_come_first(self):
        config, channel, security, _ = self.effective()
        self.assertEqual((config["ssid"], channel["secondary-frequency"], security["passphrase"]), ("Home", 5200, "configuration"))
        config, channel, security, _ = self.effective(ssid="Own", security="s", channel="d")
        self.assertEqual((config["ssid"], channel, security["passphrase"]), ("Own", self.DATA["channel"][1], "profile"))
        self.assertNotIn("secondary-frequency", self.effective(frequency=5220)[1])

    def test_networks_on_one_radio_share_the_channel(self):
        config, channel, _, _ = self.effective(master="wifi1", frequency=2412, **{"beacon-interval": 200})
        self.assertEqual((channel["frequency"], "beacon-interval" in config), (5745, False))

    def test_default_security_is_open(self):
        self.assertEqual(wifi._auth(self.effective(configuration="", security="default")[2]), ("", "disabled"))


class QuickModes(unittest.TestCase):
    def test_a_radio_for_each_band(self):
        both, low = {"bands": ["2ghz", "5ghz"]}, {"bands": ["2ghz"]}
        rows = [{"name": "wifi1"}, {"name": "wifi2"}]
        # The radio that can do both leaves 2.4 GHz to the other one.
        self.assertEqual(presets.pair(rows, {"wifi1": both, "wifi2": low}), ("wifi2", "wifi1"))
        self.assertIsNone(presets.pair(rows, {"wifi1": low, "wifi2": low}))

    def test_channels_with_a_restriction_are_left_out(self):
        self.assertEqual(presets._heard({"bands": "5ghz", "current-channels": "5180,5260/dfs,5955/no-ir"})["channels"], [5180])

    def test_the_guest_network_is_the_one_behind_a_rule(self):
        now = {"radios": [{"name": "wifi1"}, {"name": "more", "master-interface": "wifi1"}, {"name": "guest", "master-interface": "wifi1"}],
               "rules": [{"chain": "forward", "action": "drop", "in-interface": "guest", "disabled": False}]}
        self.assertEqual(presets._guest(now, now["radios"][0])["name"], "guest")
        now["rules"][0]["disabled"] = True
        self.assertIsNone(presets._guest(now, now["radios"][0]))


class AccessRules(unittest.TestCase):
    A, B = "02:00:00:00:00:0a", "02:00:00:00:00:0b"
    addresses = staticmethod(lambda rule: (rule["mac-address"],))

    def test_first_rule_decides(self):
        rules = [{"mac-address": self.A, "action": "reject"}, {"mac-address": self.A, "action": "accept"},
                 {"mac-address": self.B, "action": "accept"}, {"action": "query-radius"}]
        self.assertEqual(access.admission(rules, self.addresses), ("query-radius", [self.B], [self.A]))
        self.assertEqual(access.admission([], self.addresses), ("accept", [], []))

    def test_signal_is_checked_once_connected(self):
        rules = [{"action": "accept", "signal-range": "-70..120", "allow-signal-out-of-range": "3s"}, {"action": "reject"}]
        self.assertEqual(access.outcome(rules, self.A), "accept")
        watch = access.Watch()
        self.assertEqual(watch.look(rules, {self.A: -60, self.B: -80}, 0), ([], [self.B], []))
        self.assertEqual(watch.look(rules, {self.A: -75}, 5), ([], [], []))
        self.assertEqual(watch.look(rules, {self.A: -75}, 8), ([self.A], [], []))
        self.assertEqual(watch.look(rules, {}, 10), ([], [], [self.B]))

    def test_time_and_name(self):
        rule = {"interface": "all", "action": "accept", "time": "8h-17h,mon", "ssid-regexp": "^Ho"}
        access.validate(rule)
        monday = time.strptime("2026-12-21 09:00", "%Y-%m-%d %H:%M")
        self.assertEqual(access.applicable([rule], "wifi1", "Home", monday), [rule])
        self.assertEqual(access.applicable([rule], "wifi1", "Work", monday), [])
        self.assertEqual(access.applicable([rule], "wifi1", "Home", time.strptime("2026-12-22 09:00", "%Y-%m-%d %H:%M")), [])
        for wrong in ({"time": "17h-8h"}, {"signal-range": "-10"}, {"allow-signal-out-of-range": "5s"}, {"passphrase": "short"}, {"ap-tx-limit": 1}):
            with self.subTest(wrong), self.assertRaises(ValueError):
                access.validate({"action": "accept", **wrong})

    def test_keys_of_single_stations(self):
        rules = [{"mac-address": self.A, "action": "accept", "passphrase": "one"}, {"action": "accept", "passphrase": "all"}]
        self.assertEqual(access.keys(rules, self.addresses), ({self.A: "one"}, "all"))


if __name__ == "__main__":
    unittest.main()
