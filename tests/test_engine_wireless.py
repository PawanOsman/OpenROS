# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The console's wireless menus on their own backend, and the words their commands answer with. No radio and no daemon."""
import contextlib
from pathlib import Path
import shlex
import struct
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "rootfs/usr/local/bin"), str(ROOT / "tests")]
import engine_fixture
import openros_admin as admin
import openros_capsman as capsman
import openros_engine as engine
import openros_engine_wireless as menus
import openros_packages as packages
import openros_wifi as wifi
import openros_wireless_commands as commands
from openros_engine import EngineError

BASE, CAPS = menus.BASE, menus.CAPS
KEY = "only-a-test-value"


def profiles():
    return {name: store for name, store in menus.stores().items() if isinstance(store, menus.Profile)}


class Console(unittest.TestCase):
    """The profiles, with their file in a temporary folder."""
    MENUS = [*(f"{BASE}/{name}" for name in ("channel", "security", "datapath", "configuration", "access-list")),
             *(f"{CAPS}/{name}" for name in ("channel", "security", "rates", "manager/interface"))]

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for target, attribute, value in ((wifi, "STATE", root / "wifi.json"), (wifi, "RUN", root / "run"), (wifi, "_mutex", contextlib.nullcontext),
                                         (capsman.provider, "ETC", root), (capsman.provider, "RUN", root),
                                         (wifi, "_radios", dict), (admin, "record", lambda *args, **more: None), (packages, "require", lambda name: None)):
            self.enterContext(patch.object(target, attribute, value))
        engine_fixture.private(self, str(root))
        stores = {name: store for name, store in menus.stores().items() if name in self.MENUS}
        self.router = engine.Engine(stores, path=root / "engine.json")

    def line(self, text):
        return self.router.command(shlex.split(text))

    def row(self, menu, name):
        return next(row for row in self.line(f"{menu} print detail as-value") if row["name"] == name)


class Items(Console):
    def test_a_profile_comes_back_as_it_was_written(self):
        self.line(f"{BASE}/channel add name=five band=5ghz-ac width=20/40/80mhz frequency=5180")
        row = self.row(f"{BASE}/channel", "five")
        self.assertEqual((row["band"], row["width"], str(row["frequency"])), ("5ghz-ac", "20/40/80mhz", "5180"))
        self.assertIn("add band=5ghz-ac frequency=5180 name=five width=20/40/80mhz", str(self.line(f"{BASE}/channel export")).replace("\\\n    ", ""))
        self.assertEqual([entry["name"] for entry in wifi.kept(f"{BASE}/channel")], ["five"])

    def test_what_no_radio_can_do_waits_and_is_used_when_it_changes(self):
        self.line(f"{BASE}/channel add name=new band=5ghz-ax frequency=5180")
        self.assertIn("Not in use", self.row(f"{BASE}/channel", "new")["about"])
        self.assertEqual(wifi.kept(f"{BASE}/channel"), [])
        self.line(f"{BASE}/channel set new band=5ghz-ac")
        self.assertNotIn("about", self.row(f"{BASE}/channel", "new"))
        self.assertEqual([entry["name"] for entry in wifi.kept(f"{BASE}/channel")], ["new"])
        # And back again.
        self.line(f"{BASE}/channel set new band=5ghz-ax")
        self.assertEqual((wifi.kept(f"{BASE}/channel"), self.row(f"{BASE}/channel", "new")["band"]), ([], "5ghz-ax"))

    def test_values_that_ask_for_nothing_are_kept(self):
        self.line(f"{BASE}/security add name=s authentication-types=wpa2-psk passphrase={KEY} wps=disable")
        self.assertNotIn("about", self.row(f"{BASE}/security", "s"))
        self.assertEqual(self.row(f"{BASE}/security", "s")["wps"], "disable")

    def test_a_secret_is_never_shown_and_can_be_taken_away(self):
        self.line(f"{BASE}/security add name=s authentication-types=wpa2-psk passphrase={KEY}")
        shown = "".join(str(self.line(f"{BASE}/security {verb}")) for verb in ("print detail", "print detail as-value", "export verbose"))
        self.assertNotIn(KEY, shown)
        self.assertEqual(wifi.kept(f"{BASE}/security")[0]["secrets"], ["passphrase"])
        self.line(f'{BASE}/security set s authentication-types="" passphrase=""')
        self.assertEqual(wifi.kept(f"{BASE}/security")[0]["secrets"], [])

    def test_a_login_at_a_server_needs_no_profile_of_its_own(self):
        self.line(f"{BASE}/security add name=corp authentication-types=wpa2-eap,wpa3-eap eap-accounting=yes")
        self.assertNotIn("about", self.row(f"{BASE}/security", "corp"))
        self.assertIs(wifi.kept(f"{BASE}/security")[0]["eap-accounting"], True)
        self.line(f"{BASE}/security set corp eap-accounting=no")
        self.assertIs(wifi.kept(f"{BASE}/security")[0]["eap-accounting"], False)
        self.assertIn("eap-accounting=no", str(self.line(f"{BASE}/security print detail")))
        self.line(f"{CAPS}/security add name=old authentication-types=wpa2-eap eap-methods=passthrough eap-radius-accounting=yes")
        self.assertIn("eap-radius-accounting=yes", str(self.line(f"{CAPS}/security print detail")))
        kept = next(row for row in wifi.kept(f"{BASE}/security") if row["name"] == "old")
        self.assertIs(kept["eap-accounting"], True)

    def test_older_menus_keep_their_items_apart(self):
        self.line(f"{BASE}/channel add name=here frequency=2412")
        self.line(f"{CAPS}/channel add name=there frequency=2437")
        self.assertEqual([[row["name"] for row in self.line(f"{menu}/channel print as-value")] for menu in (BASE, CAPS)], [["here"], ["there"]])

    def test_a_profile_without_one_of_its_rate_lists(self):
        self.line(f"{CAPS}/rates add name=slow basic=6Mbps")
        self.assertNotIn("about", self.row(f"{CAPS}/rates", "slow"))


    def test_names_follow_a_renamed_profile(self):
        self.line(f"{BASE}/security add name=s authentication-types=wpa2-psk passphrase={KEY}")
        self.line(f"{BASE}/configuration add name=c ssid=Net security=s")
        capsman.DB.change(capsman.RULE, "add", {"master-configuration": "c", "action": "none"})
        self.line(f"{BASE}/security set s name=t")
        self.line(f"{BASE}/configuration set c name=d")
        self.assertEqual(self.row(f"{BASE}/configuration", "d")["security"], "t")
        self.assertEqual(capsman.DB.load()[capsman.RULE][0]["master-configuration"], "d")
        for menu, name in (("security", "t"), ("configuration", "d")):
            with self.assertRaisesRegex(ValueError, "in use"):
                self.line(f"{BASE}/{menu} remove {name}")

    def test_none_takes_a_value_away(self):
        self.line(f"{BASE}/datapath add name=d bridge=bridge1")
        self.line(f"{BASE}/datapath set d bridge=none")
        self.assertFalse(wifi.kept(f"{BASE}/datapath")[0].get("bridge"))
        store = menus.stores()[BASE]
        with patch.object(store, "saved", return_value=[{"name": "wifi1", "radio-mac": ""}]), patch.object(menus.Profile, "set") as passed:
            store.set("wifi1", {"name": "wifi1"}, set())
        passed.assert_called_once()

    def test_the_preset_for_all_interfaces_of_the_manager(self):
        menu = f"{CAPS}/manager/interface"

        def rows():
            return [(row["interface"], row["forbid"], row.get("comment")) for row in self.line(f"{menu} print detail as-value")]
        with patch.object(menus.manager, "listening", return_value=[]):
            self.assertEqual(rows(), [("all", False, None)])
            for line, answer in (("remove 0", "not allowed"), ("disable 0", "not allowed to change preset"), ("set 0 interface=ether1", "not allowed to change preset")):
                with self.assertRaisesRegex(ValueError, answer):
                    self.line(f"{menu} {line}")
            self.line(f"{menu} set 0 interface=all forbid=yes comment=mine")
            self.assertEqual(rows(), [("all", True, "mine")])
            self.assertIn("set [ find default=yes ] comment=mine forbid=yes", str(self.line(f"{menu} export")))
            self.line(f"{menu} set 0 forbid=no comment=")
            self.assertEqual(rows(), [("all", False, None)])

    def test_a_name_without_effect_does_not_stop_a_rule(self):
        cell = menus.PROVISIONING["name-format"]
        self.assertTrue("cap%I" in cell.idle and cell.hollow)


class Controller(unittest.TestCase):
    def test_a_router_can_be_its_own_cap_in_any_order(self):
        cap = {**capsman.DEFAULTS[capsman.CAP], "enabled": True, "capsman-addresses": "10.0.0.1", "radio-mac": "02:00:00:00:03:00", "peer-certificate": "old"}
        manager = {**capsman.DEFAULTS[capsman.MANAGER], "listen-address": "10.0.0.1"}
        before = {capsman.CAP: [dict(cap)], capsman.MANAGER: [manager], capsman.REMOTE: [], capsman.RULE: []}
        after = {**before, capsman.CAP: [cap], capsman.MANAGER: [{**manager, "enabled": True}], capsman.REMOTE: []}
        with patch.object(capsman, "_local", side_effect=lambda role, row: (f"of {role}",)), patch.object(capsman, "_generate", return_value="new"):
            capsman._pair(after, before, None)
        self.assertEqual(cap["peer-certificate"], f"of {capsman.MANAGER}")
        self.assertEqual([row["radio-mac"] for row in after[capsman.REMOTE]], ["02:00:00:00:03:00"])


class Bands(unittest.TestCase):
    def test_older_stations_can_be_kept_out(self):
        lines = {band: wifi._channel_settings({"band": band, "frequency": 2437 if band[0] == "2" else 5180})[2] for band in wifi.STRICT}
        self.assertEqual({band for band, found in lines.items() if "require_ht=1" in found}, {"2ghz-onlyn", "5ghz-onlyn", "5ghz-n/ac"})
        self.assertEqual({band for band, found in lines.items() if wifi.NO_CCK[0] in found}, {"2ghz-onlyg", "2ghz-g/n", "2ghz-onlyn"})
        self.assertIn("require_vht=1", lines["5ghz-onlyac"])
        self.assertEqual({word for word in menus.OLD_BANDS.values() if word in wifi.STRICT}, set(wifi.STRICT))
        # The newer menus have no word for them.
        self.assertEqual(menus.CHANNEL["band"].read({"band": "5ghz-n/ac"}), "5ghz-ac")


class Tables(unittest.TestCase):
    def test_the_engine_keeps_what_asks_for_nothing(self):
        # A value a store calls idle never reaches the backend, so the layout has to name its property.
        for name, store in profiles().items():
            stored = store.spec.get("stored", ())
            for key, cell in store.cells.items():
                with self.subTest(menu=name, key=key):
                    self.assertTrue(not cell.idle or key in stored)

    def test_every_command_has_a_function(self):
        spec = {**engine.above(), **engine.menus()}
        for menu, table in commands.COMMANDS.items():
            for verb, entry in table.items():
                with self.subTest(menu=menu, verb=verb):
                    self.assertIn(verb, spec[menu]["verbs"])
                    self.assertTrue(callable(entry[0]))
                    self.assertTrue(len(entry) > 2 or menu in engine.menus())


class Words(unittest.TestCase):
    def test_rates(self):
        self.assertEqual([menus.pace(text) for text in ("6.0 MBit/s", "52.0 MBit/s MCS 11", "866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2", None)],
                         ["6Mbps", "52Mbps-20MHz/2S", "866.7Mbps-80MHz/2S/SGI", None])

    def test_times(self):
        self.assertEqual([menus.lasting(text) for text in ("42 seconds", "10543 ms", "68s", "")], ["42s", "10s543ms", "1m8s", None])

    def test_spans(self):
        self.assertEqual(commands.spans([2412, 2417, 2422, 5180, 5200, 5260]), "2412-2422,5180-5200,5260")

    def test_frequencies(self):
        self.assertEqual(commands.ranged({"frequency": "2412-2437,5180"}, "frequency"), [(2412, 2437), (5180, 5180)])
        with self.assertRaises(EngineError):
            commands.ranged({"frequency": "low"}, "frequency")

    def test_rules_of_a_country(self):
        # One country with one rule, in the layout of the database of the kernel.
        rule = struct.pack(">BBHIII", 16, 4, 2300, 5250000, 5350000, 80000)
        head = struct.pack(">4sI", b"RGDB", 20) + struct.pack(">2sH", b"DE", 5) + b"\0" * 4
        table = struct.pack(">BBH", 2, 1, 6)
        table += b"\0" * (4 - len(table) % 4 if len(table) % 4 else 0)
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "db").write_bytes((head + b"\0" * (20 - len(head)) + table + rule).ljust(64, b"\0"))
            with patch.object(commands.window, "REGULATORY", Path(folder) / "db"):
                self.assertEqual(commands.rules("DE"), [(5250, 5350, 80, 23, ["dfs"])])
                self.assertEqual(commands.ranges("DE", False), ["5250-5350/80(23dBm)/dfs"])
                self.assertEqual(commands.rules("US"), [])


class Tools(unittest.TestCase):
    def test_a_radio_without_a_name_has_no_state(self):
        with patch.object(commands.window, "interface_rows", list):
            self.assertEqual(commands.old_state({}, [{".id": "*1"}]), [{".id": "*1", "status": "searching-for-network"}])

    def test_a_table_that_changes_in_place_is_shown_again(self):
        class Counting(commands.Radio):
            names, columns, pace = {"address": "address", "signal": "signal"}, ("address", "signal"), 0

            def work(self, task):
                for level in (-40, -50):
                    task.row({"address": "a", "signal": level}, 1)
                    task.wait(.2)
        ends = time.monotonic() + 10
        self.assertEqual([row["signal"] for row in Counting({}, "wifi1").rows(lambda: time.monotonic() < ends)], ["-40", "-50"])
        self.assertEqual(len(list(Counting({"once": "yes"}, "wifi1").rows(lambda: time.monotonic() < ends))), 1)


if __name__ == "__main__":
    unittest.main()
