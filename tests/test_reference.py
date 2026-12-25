#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Check the reference tools without a router: the API framing, the recorded data and the scoring."""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import reference_compare as compare
import reference_inventory as inventory
import reference_items as items
import reference_lab as lab
from reference_live import WORD
import reference_winbox as winbox

REFERENCE = ROOT / "docs/reference"


class Framing(unittest.TestCase):
    def test_lengths_round_trip(self):
        for size in (0, 1, 0x7F, 0x80, 0x3FFF, 0x4000, 0x1FFFFF, 0x200000, 0xFFFFFFF, 0x10000000):
            data = iter(lab.encode_length(size))
            self.assertEqual(lab.decode_length(lambda count: bytes(next(data) for _ in range(count))), size)

    def test_sentence_ends_with_an_empty_word(self):
        self.assertEqual(lab.encode_sentence(["/login", "=name=admin"]), b"\x06/login\x0b=name=admin\x00")


class Classification(unittest.TestCase):
    def test_explanations_are_never_kept(self):
        syntax = [{"symbol-type": "definition", "symbol": "CacheSize", "text": "Num[KiB]"},
                  {"symbol-type": "definition", "symbol": "Num", "text": "64..4294967295    (integer number)"},
                  {"symbol-type": "explanation", "symbol": "cache-size", "text": "A sentence that explains the setting"}]
        record = inventory.classify(syntax, [])
        self.assertEqual(record, {"k": "integer", "r": ["64..4294967295"], "g": ["Num[KiB]"], "s": ["CacheSize", "Num"]})

    def test_sentences_in_definitions_are_dropped(self):
        record = inventory.classify([{"symbol-type": "definition", "symbol": "Path",
                                      "text": "relative path to a console directory"}], [])
        self.assertEqual(record, {"k": "any", "s": ["Path"]})

    def test_words_come_from_completions(self):
        shown = [{"completion": "accept", "show": "true", "style": "none"},
                 {"completion": "[", "show": "false", "style": "syntax-meta"},
                 {"completion": "drop", "show": "true", "style": "none"}]
        self.assertEqual(inventory.classify([], shown), {"k": "words", "w": ["accept", "drop"]})
        yes_no = [{"completion": word, "show": "true", "style": "arg"} for word in ("no", "yes")]
        self.assertEqual(inventory.classify([], yes_no), {"k": "bool"})

    def test_state_skips_whole_menus_only(self):
        self.assertTrue(inventory.skipped("log"))
        self.assertTrue(inventory.skipped("file/rsync-daemon"))
        self.assertFalse(inventory.skipped("system/logging"))


class Items(unittest.TestCase):
    SHAPE = {"given": {"name": "lab1"}, "row": {"name": "lab1", "size": "5", "password": "x"}, "set": {"size": "7"},
             "full": {"size": "7", "comment": "lab"}, "export": {"name": "lab1"}, "comment": True, "columns": ["name", "size"]}
    ENTRY = {"row": {".id": "*1", "name": "lab1", "size": "5", "password": "y"}, "export": "/ip pool\nadd name=lab1\n",
             "print": "Columns: NAME, SIZE\n# NAME  SIZE\n0 lab1     5\n", "refused": {},
             "full": {".id": "*1", "name": "lab1", "size": "7", "password": "y", "comment": "lab"}}

    def failed(self, entry):
        return [check for check, passed in items.compare("ip/pool", self.SHAPE, entry) if not passed]

    def test_an_equal_item_passes_every_check(self):
        self.assertEqual(self.failed(self.ENTRY), [])

    def test_each_difference_is_named(self):
        self.assertEqual(self.failed({**self.ENTRY, "row": {"name": "lab1", "size": "5", "new": "1"}}), ["item: new=None, not 1"])
        self.assertEqual(self.failed({**self.ENTRY, "refused": {"size": "no"}}), ["item sets size: no"])
        self.assertEqual(self.failed({**self.ENTRY, "export": "/ip pool\nadd name=lab1 size=5\n"}),
                         ["item export: size=None, not 5"])
        self.assertEqual(len(self.failed({"add": "refused"})), 2)
        self.assertEqual(self.failed(None), ["item: no answer"])

    def test_what_an_item_refers_to_is_added_first(self):
        recorded = {"ip/dhcp-server": {"given": {"interface": "labveth"}, "row": {}}, "ip/pool": {"given": {"name": "lab1"}, "row": {}},
                    "ip/arp": {"refused": "no"}}
        job = items.job(recorded, "ip/dhcp-server")
        self.assertEqual(([name for name, _ in job["setup"]], list(job["menus"])), (["interface/veth"], ["ip/dhcp-server"]))
        self.assertEqual(sorted(items.job(recorded)["menus"]), ["ip/dhcp-server", "ip/pool"])


class Recorded(unittest.TestCase):
    """The files in docs/reference hold names and values, never the vendor's explanations."""

    @classmethod
    def setUpClass(cls):
        # docs/ is left out of the published repository, so the recording may be absent.
        if not (REFERENCE / "console-7.24.8.json").exists():
            raise unittest.SkipTest("the recorded reference is not in this checkout")
        cls.tree = json.loads((REFERENCE / "console-7.24.8.json").read_text())
        cls.state = json.loads((REFERENCE / "state-7.24.8.json").read_text())

    def test_no_prose_in_the_command_tree(self):
        for record in self.tree["types"]:
            self.assertLessEqual(set(record), {"k", "r", "g", "s", "w"})
            for entry in record.get("g", []):
                self.assertIsNone(inventory.PROSE.search(entry), entry)

    def test_every_argument_has_a_type(self):
        counts = {"c": 0, "arg": 0}

        def walk(node):
            for name, child in node.items():
                if name == "_":
                    counts["c"] += child == "c"
                elif isinstance(child, int):
                    self.assertLess(child, len(self.tree["types"]))
                    counts["arg"] += 1
                else:
                    walk(child)
        walk(self.tree["tree"])
        self.assertEqual(counts, {"c": self.tree["counts"]["cmd"], "arg": self.tree["counts"]["arg"]})

    def test_state_names_no_installation(self):
        text = json.dumps(self.state["menus"])
        self.assertNotIn("software id", text)
        for entry in self.state["menus"].values():
            for row in entry["rows"] or []:
                self.assertIn(row.get("software-id", "<varies>"), ("<varies>", ""))
        self.assertEqual(self.state["source"]["added-configuration"], ["/ip dhcp-client add interface=ether1"])

    def test_live_names_no_installation(self):
        live = json.loads((REFERENCE / "live-7.24.8.json").read_text(encoding="utf-8"))["menus"]
        text = json.dumps(live)
        self.assertNotIn("software id", text)
        self.assertNotIn("BEGIN ", text)
        for name, routers in live.items():
            for found in routers.values():
                for row in found["rows"]:
                    # A one-time password for SCEP is part of what that menu lists.
                    for key in ("software-id", "serial-number", "secret", *(() if name.endswith("/otp") else ("password",)), "ipsec-secret", "private-key", "pre-shared-key", "preshared-key"):
                        # The word that the recording tool itself gives to its tunnels is nobody's secret.
                        self.assertRegex(row.get(key, ""), rf"\A(?:|true|false|<varies~*>|{WORD})\Z", f"{name} {key}")


class Scoring(unittest.TestCase):
    def test_values_use_the_api_spelling(self):
        self.assertEqual([compare.plain(value) for value in (True, False, None, 5, ["a", "b"], "x")],
                         ["true", "false", "", "5", "a,b", "x"])

    def test_counters_and_machine_facts_are_not_compared(self):
        for name in (".id", "uptime", "rx-bytes", "tx-packet", "cache-used", "mac-address", "last-link-up-time"):
            self.assertFalse(compare.comparable(name), name)
        for name in ("lease-time", "cache-size", "disabled", "name", "max-udp-packet-size", "on-error"):
            self.assertTrue(compare.comparable(name), name)

    def test_settings_menu(self):
        reference = [{"servers": "", "cache-size": "2048", "cache-used": "44"}]
        checks = dict(compare.compare_rows("print", False, reference, [{"servers": [], "cache-size": 2048}]))
        self.assertEqual(checks, {"print has cache-size": True, "print has cache-used": False, "print has servers": True,
                                  "print servers=": True, "print cache-size=2048": True})

    def test_table_rows_match_by_name(self):
        reference = [{".id": "*1", "name": "ftp", "port": "21"}, {".id": "*2", "name": "ssh", "port": "22"}]
        ours = [{"name": "ssh", "port": 2222}, {"name": "ftp", "port": 21}]
        checks = dict(compare.compare_rows("print", True, reference, ours))
        self.assertTrue(checks["print row count"])
        self.assertTrue(checks["print ftp port=21"])
        self.assertFalse(checks["print ssh port=22"])
        self.assertFalse(dict(compare.compare_rows("print", True, reference, None))["print row count"])

    def test_case_outcome_and_output(self):
        case = {"console": [":put 1", "/bad"]}
        reference = [{"failed": False, "out": "1"}, {"failed": True, "out": ""}]
        ours = [{"rc": 0, "out": "1\n", "err": ""}, {"rc": 0, "out": "", "err": ""}]
        self.assertEqual(compare.compare_case(case, reference, ours),
                         [("outcome: :put 1", True), ("output: :put 1", True), ("outcome: /bad", False)])


class WinBoxScore(unittest.TestCase):
    def router(self, *windows, capabilities=()):
        return {"start": {"login": {"28:000028": {"88:00006d": list(capabilities)}}}, "windows": list(windows)}

    def test_tabs_match_by_caption_and_fields_by_identifier(self):
        reference = self.router({"name": "Addresses", "group": "IP", "c": [
            {"name": "Address", "title": "Addresses", "type": "map", "path": [20, 1], "c": [
                {"name": "Address", "type": "network", "id": "u1"}, {"name": "VRF", "type": "enm", "id": "u6"},
                {"type": "enable"}]},
            {"title": "Reset", "type": "doit", "path": [20], "cmd": 5}]})
        ours = self.router({"name": "Addresses", "group": "IP", "c": [
            {"name": "Addresses", "title": "Addresses", "type": "map", "path": [20, 1], "c": [
                {"name": "Address", "type": "network", "id": "u1"}, {"name": "Note", "type": "string", "id": "s9"}]}]})
        result = winbox.compare(reference, ours)
        row = result["windows"]["IP/Addresses"]
        self.assertEqual(row["tabs"], [2, 1, 0])
        self.assertEqual(row["fields"], [3, 1, 1])
        self.assertEqual(row["missing-tabs"], [["Reset", "doit"]])
        self.assertEqual(row["details"]["Addresses"]["missing"], [["u6", "VRF", "enm"], ["<enable>", "", "enable"]])
        self.assertEqual(row["details"]["Addresses"]["extra"], [["s9", "Note"]])
        self.assertEqual((result["totals"]["commands"], result["totals"].get("commands of the same kind", 0)), (1, 0))

    def test_entries_the_reference_leaves_out_of_the_menu(self):
        listed = [{"name": "LCD", "pred": {"type": "board", "value": "RB2011"}, "c": []},
                  {"name": "About", "nonpublic": 1, "c": []},
                  {"name": "App", "pred": {"type": "syscap", "value": 33}, "c": []},
                  {"name": "Quick Set", "pred": {"type": "quickset", "bit": 1}, "c": []}]
        ours = [{"name": entry["name"], "c": []} for entry in listed]
        result = winbox.compare(self.router(*listed, capabilities=[0, 2]), self.router(*ours))
        self.assertEqual(result["menu"]["hidden-on-reference"], [["LCD", "not on x86"], ["About", "not public"]])
        self.assertEqual(result["totals"]["menu entries the reference lists"], 2)

    def test_replies_compare_without_their_routing_fields(self):
        reference = {"start": {name: {"08:ff0006": 1, "20:000016": "7.24.8", "28:000028": {"00:00000c": True}}
                               for name, _, _ in winbox.START}}
        ours = {"start": {name: {"08:ff0006": 9, "20:000016": "7.24.8", "28:000028": {"08:00000c": 4096}}
                          for name, _, _ in winbox.START}}
        self.assertEqual(winbox.session_score(reference, ours)["login"], [1, 2])


if __name__ == "__main__":
    unittest.main()
