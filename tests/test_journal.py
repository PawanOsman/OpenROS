# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The history of changes: what takes a change back, undo and redo, and what Safe Mode takes from it."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rootfs/usr/local/bin"))
import sandbox  # noqa: E402,F401
import openros_admin as admin
import openros_engine as engine
import openros_engine_menus
import openros_journal as journal

STATIC, DNS, PEERS, VLAN, ADDRESS = "ip/dns/static", "ip/dns", "interface/wireguard/peers", "interface/vlan", "ip/address"
LABELS = "mpls/ldp/interface"


class Vlans(engine.Memory):
    """An interface that goes takes its addresses with it."""

    def remove(self, key):
        name = self.items[key]["name"]
        super().remove(key)
        addresses = self.engine.stores[ADDRESS]
        for number in [number for number, row in addresses.items.items() if row["interface"] == name]:
            addresses.remove(number)


class Secrets(engine.Memory):
    """A menu whose listing leaves a secret out. The backend's file has it."""
    hidden = frozenset({"preshared-key"})

    def __init__(self, file):
        super().__init__()
        self.file = file

    def rows(self):
        return [{key: value for key, value in row.items() if key not in self.hidden} for row in super().rows()]

    def write(self):
        self.file.write_text(json.dumps({"tables": {PEERS: [{**row, ".id": key} for key, row in self.items.items()]}}))

    def add(self, values):
        key = super().add(values)
        self.write()
        return key

    def set(self, key, values, changed):
        self.items[key] = {**self.items[key], **values}
        self.write()
        return key

    def remove(self, key):
        super().remove(key)
        self.write()


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.active = False
        self.patch(admin, "HISTORY", self.folder / "history.json")
        etc = self.folder / "etc"
        etc.mkdir()
        self.patch(journal, "ETC", etc)
        self.patch(journal, "_safe", lambda: self.active)
        self.stores = {STATIC: engine.Memory(), DNS: engine.Settings({"cache-size": "2048"}), PEERS: Secrets(etc / "wireguard.json"),
                       VLAN: Vlans(), ADDRESS: engine.Memory(), LABELS: engine.Memory(), "interface/list": engine.Memory()}
        self.router = engine.Engine(self.stores, path=self.folder / "engine.json", permit=lambda: self.active)
        self.patch(engine, "live", lambda: self.router)

    def patch(self, *args, **more):
        return self.enterContext(patch.object(*args, **more))

    def do(self, menu, *words):
        return self.router.command([*menu.split("/"), *words])

    def names(self, menu=STATIC):
        return [row["name"] for row in self.router.table(menu, True)]

    def texts(self, key):
        return [row[key] for row in reversed(journal.rows())]


class Entries(Base):
    def test_each_change_has_its_way_back_and_its_way_there(self):
        first = self.do(STATIC, "add", "name=a.lab", "address=192.0.2.1")
        self.do(STATIC, "set", first, "ttl=5m")
        self.do(STATIC, "remove", first)
        self.do(DNS, "set", "cache-size=4096")
        entries = journal.rows()
        self.assertEqual([row["action"] for row in reversed(entries)],
                         ["static dns entry added", "static dns entry changed", "static dns entry removed", "dns changed"])
        undo, redo = self.texts("undo"), self.texts("redo")
        self.assertEqual(undo[0], [f"/ip dns static remove {first}"])
        self.assertEqual(redo[1], [f"/ip dns static set {first} ttl=5m"])
        self.assertRegex(undo[2][0], r"^/ip dns static add address=192\.0\.2\.1 name=a\.lab ttl=5m")
        self.assertEqual((undo[3], redo[3]), (["/ip dns set cache-size=2048KiB"], ["/ip dns set cache-size=4096KiB"]))
        self.assertTrue(all(row["undoable"] and not row["redoable"] for row in entries))

    def test_a_command_that_changes_nothing_leaves_no_entry(self):
        self.do(DNS, "set", "cache-size=2048")
        with self.assertRaises(ValueError):
            self.do(STATIC, "remove", "*7F")
        self.assertEqual(journal.rows(), [])

    def test_a_backend_that_reports_a_change_that_made_no_difference(self):
        memory = self.stores[DNS]
        plain = memory.set
        with patch.object(memory, "set", side_effect=lambda *given: (admin.record(DNS, "set", "console"), plain(*given))[1]):
            self.do(DNS, "set", "cache-size=2048")
            self.assertEqual(journal.rows(), [])
            self.do(DNS, "set", "cache-size=4096")
        self.assertEqual([row["undoable"] for row in journal.rows()], [True])

    def test_one_entry_for_each_item_of_a_command(self):
        numbers = [self.do(STATIC, "add", f"name={name}.lab", "address=192.0.2.1") for name in "ab"]
        self.do(STATIC, "remove", ",".join(numbers))
        self.assertEqual(len(journal.rows()), 4)

    def test_a_list_sorted_by_a_value_has_no_moves(self):
        router = engine.Engine({"ip/service": engine.Memory()})
        ftp, ssh = ({"_key": name, ".id": number, "name": name, "port": port} for name, number, port in (("ftp", "*1", "21"), ("ssh", "*2", "22")))
        steps = journal.differences(router, "ip/service", [ftp, ssh], [ssh, {**ftp, "port": "2121"}])
        self.assertEqual([(kind, back[0]["words"]) for kind, _, back, _ in steps], [("set", ["port=21"])])

    def test_only_the_last_hundred_stay(self):
        with patch.object(journal, "KEEP", 3):
            for number in range(5):
                self.do(DNS, "set", f"cache-size={3000 + number}")
        self.assertEqual([row[".id"] for row in journal.rows()], ["*5", "*4", "*3"])

    def test_an_error_in_the_history_does_not_stop_a_change(self):
        with patch.object(journal, "_steps", side_effect=IndexError("a mistake")), patch("sys.stderr"):
            self.do(DNS, "set", "cache-size=4096")
        self.assertEqual(self.router.table(DNS, True)[0]["cache-size"], "4096")
        self.assertEqual([(row["menu"], row["undoable"]) for row in journal.rows()], [(DNS, False)])

    def test_what_a_backend_reports_alone_cannot_be_undone(self):
        admin.record("certificate", "sign", "console")
        entry = journal.rows()[0]
        self.assertEqual((entry["menu"], entry["undoable"], entry["undo"]), ("certificate", False, []))

    def test_the_file_is_for_root_only(self):
        self.do(DNS, "set", "cache-size=4096")
        self.assertEqual(admin.HISTORY.stat().st_mode & 0o077, 0)


class UndoRedo(Base):
    def test_back_to_the_start_and_there_again(self):
        first = self.do(STATIC, "add", "name=a.lab", "address=192.0.2.1")
        second = self.do(STATIC, "add", "name=b.lab", "address=192.0.2.2")
        self.do(STATIC, "move", second, first)
        self.do(STATIC, "set", first, "ttl=5m")
        self.do(STATIC, "remove", second)
        states = [(["a.lab"], None)]
        journal.undo()
        self.assertEqual(self.names(), ["b.lab", "a.lab"])
        # The item that came back has the number it had.
        self.assertEqual([row[".id"] for row in self.router.table(STATIC, True)], [second, first])
        journal.undo()
        self.assertNotEqual(self.router.table(STATIC, True)[1].get("ttl"), "5m")
        journal.undo()
        self.assertEqual(self.names(), ["a.lab", "b.lab"])
        journal.undo(), journal.undo()
        self.assertEqual(self.names(), [])
        with self.assertRaisesRegex(ValueError, "^failure: nothing to undo$"):
            journal.undo()
        for _ in range(5):
            journal.redo()
        self.assertEqual((self.names(), self.router.table(STATIC, True)[0]["ttl"]), (states[0][0], "5m"))
        with self.assertRaisesRegex(ValueError, "^failure: nothing to redo$"):
            journal.redo()

    def test_a_new_change_ends_what_can_be_made_again(self):
        self.do(DNS, "set", "cache-size=4096")
        journal.undo()
        self.assertTrue(journal.rows()[0]["redoable"])
        self.do(DNS, "set", "cache-size=3000")
        self.assertEqual(len(journal.rows()), 1)
        with self.assertRaisesRegex(ValueError, "nothing to redo"):
            journal.redo()

    def test_an_undo_that_fails_stays_for_the_next_attempt(self):
        self.do(DNS, "set", "cache-size=4096")
        with patch.object(self.stores[DNS], "set", side_effect=ValueError("busy")), self.assertRaisesRegex(ValueError, "busy"):
            journal.undo()
        journal.undo()
        self.assertEqual(self.router.table(DNS, True)[0]["cache-size"], "2048")

    def test_an_interface_comes_back_with_its_addresses(self):
        number = self.do(VLAN, "add", "name=guests", "interface=ether1", "vlan-id=20")
        self.do(ADDRESS, "add", "address=192.0.2.1/24", "interface=guests")
        self.do(VLAN, "remove", number)
        self.assertEqual(self.router.table(ADDRESS, True), [])
        journal.undo()
        self.assertEqual(self.names(VLAN), ["guests"])
        self.assertEqual([row["address"] for row in self.router.table(ADDRESS, True)], ["192.0.2.1/24"])


    def test_an_item_whose_place_counts_goes_back_there(self):
        # The menu has no command that moves an item.
        memory, told = self.stores[LABELS], []
        numbers = [self.do(LABELS, "add", "interface=" + name) for name in ("ether1", "ether2", "ether3")]
        for ranked, order in ((False, ["ether2", "ether3", "ether1"]), (True, ["ether1", "ether2", "ether3"])):
            memory.ranked, memory.returned = ranked, lambda key, number: told.append(number)
            self.do(LABELS, "remove", numbers[0])
            journal.undo()
            self.assertEqual([row["interface"] for row in memory.items.values()], order)
        self.assertEqual(told, [numbers[0]] * 2)

    def test_lists_that_include_a_removed_one_did_not_change(self):
        one, two = ({"_key": name, ".id": number, "name": name, "include": include, "exclude": ""} for name, number, include in
                    (("one", "*2000010", ""), ("two", "*2000011", "one")))
        now = {**two, "include": "*2000010"}

        def kinds(given, after):
            return [step[1] for step in journal._steps(self.router, {"interface/list": [one, two]}, {"interface/list": after}, given)]
        self.assertEqual(kinds((), [now]), ["remove"])
        self.assertEqual(kinds(("include=",), [one, {**two, "include": ""}]), ["set"])


class Hidden(Base):
    KEY = "cHJlc2hhcmVkLWtleS1mb3ItYS10ZXN0LW9mLXVuZG8="

    def peer(self):
        return self.do(PEERS, "add", "name=p1", "interface=wg1", "allowed-address=192.0.2.9/32", "public-key=" + self.KEY, "preshared-key=" + self.KEY)

    def test_a_secret_comes_back_and_is_never_shown(self):
        number = self.peer()
        self.do(PEERS, "remove", number)
        entry = journal.rows()[0]
        self.assertTrue(entry["undoable"])
        self.assertNotIn("preshared-key", " ".join(entry["undo"]))
        journal.undo()
        self.assertEqual([row["preshared-key"] for row in self.stores[PEERS].items.values()], [self.KEY])

    def test_no_menu_shows_a_secret_in_its_history(self):
        # The menus as a router has them, with an item that has every value.
        router, checked = engine.Engine(openros_engine_menus.stores()), 0
        for menu, spec in engine.menus().items():
            if spec["single"] or menu not in router.stores or not spec["add"]:
                continue
            secrets = {key for key in spec["add"] if key in getattr(router.stores[menu], "hidden", ())
                       or engine.PRIVATE.search(key) and key != "public-key"}
            row = {"_key": "1", ".id": "*1", **{key: "hush-hush" if key in secrets else "1" for key in spec["add"]}}
            empty = {"_key": "1", ".id": "*1"}
            with self.subTest(menu=menu):
                for _, _, back, again in (*journal.differences(router, menu, [row], []), *journal.differences(router, menu, [empty], [row])):
                    text = " ".join(journal.written(line) for line in (*(back or ()), *(again or ())))
                    self.assertNotIn("hush-hush", text)
                checked += bool(secrets)
        self.assertGreater(checked, 40)

    def test_a_secret_kept_as_a_digest_has_no_way_back(self):
        number = self.peer()
        self.stores[PEERS].items["1"]["preshared-key"] = "ab" * 32
        self.stores[PEERS].write()
        self.assertFalse(journal.able(self.router, PEERS, "remove", number))
        self.do(PEERS, "remove", number)
        self.assertFalse(journal.rows()[0]["undoable"])

    def test_safe_mode_knows_before_the_change(self):
        number = self.peer()
        self.assertTrue(journal.able(self.router, PEERS, "remove", number))
        self.stores[PEERS].file.unlink()
        self.assertTrue(journal.able(self.router, PEERS, "set", number, ["name=p2"]))
        for given in (["preshared-key=" + self.KEY], ["!preshared-key"], None):
            self.assertFalse(journal.able(self.router, PEERS, "set", number, given))
        self.assertFalse(journal.able(self.router, "file", "remove", "*1"))


class SafeModeChanges(Base):
    def test_a_rollback_takes_back_only_what_came_since(self):
        self.do(DNS, "set", "cache-size=3000")
        journal.begin()
        self.active = True
        self.do(DNS, "set", "cache-size=4096")
        number = self.do(STATIC, "add", "name=a.lab", "address=192.0.2.1")
        self.do(STATIC, "set", number, "comment=x")
        left, menus = journal.rollback()
        self.assertEqual((left, menus), ([], {DNS, STATIC}))
        self.assertEqual((self.router.table(DNS, True)[0]["cache-size"], self.names()), ("3000", []))
        journal.forget()
        # What Safe Mode took back can be done again.
        self.active = False
        self.assertEqual([(row["undoable"], row["redoable"]) for row in journal.rows()], [(False, True)] * 3 + [(True, False)])
        journal.redo()
        journal.redo()
        self.assertEqual((self.router.table(DNS, True)[0]["cache-size"], self.names()), ("4096", ["a.lab"]))

    def test_a_long_safe_mode_leaves_the_first_changes_to_redo(self):
        self.do(DNS, "set", "cache-size=3000")
        journal.begin()
        self.active = True
        with patch.object(journal, "KEEP", 3):
            for size in range(4001, 4006):
                self.do(DNS, "set", f"cache-size={size}")
            journal.rollback()
            journal.forget()
        self.assertEqual([texts[0][-11:] for texts in self.texts("redo")], [f"ize={size}KiB" for size in (4001, 4002, 4003)])

    def test_a_command_that_failed_leaves_nothing_to_take_back(self):
        """Another item's secret is known as a digest only. That says nothing about a command that did nothing."""
        self.do(PEERS, "add", "name=old", "interface=wg1", "allowed-address=192.0.2.9/32", "public-key=" + Hidden.KEY, "preshared-key=" + Hidden.KEY)
        self.stores[PEERS].items["1"]["preshared-key"] = "ab" * 32
        self.stores[PEERS].write()
        for active in (False, True):
            journal.begin()
            self.active = active
            count = len(journal.entries())
            for store, verb, words in ((PEERS, "add", ("name=new", "interface=wg1", "allowed-address=192.0.2.8/32", "public-key=" + Hidden.KEY)),
                                       (PEERS, "set", ("old",))):
                with self.subTest(active=active, verb=verb), patch.object(self.stores[store], verb, side_effect=ValueError("no")):
                    with self.assertRaises(ValueError):
                        self.do(store, verb, *words, "preshared-key=" + Hidden.KEY)
                    self.assertEqual(len(journal.entries()), count)
        self.assertEqual(journal.rollback(), ([], set()))
        # Outside Safe Mode one that worked is in the history, without a way back.
        self.active = False
        self.do(PEERS, "set", "old", "preshared-key=" + Hidden.KEY)
        self.assertEqual((len(journal.entries()), journal.entries()[-1]["undo"]), (count + 1, None))

    def test_what_is_signed_in_or_runs_does_not_stop_a_rollback(self):
        journal.begin()
        self.active = True
        for menu in sorted(journal.PRESENT):
            with journal.changing() as scope:
                scope.noted = menu, "remove", "console"
        self.do(DNS, "set", "cache-size=4096")
        self.assertEqual(journal.rollback(), ([], {DNS}))
        self.assertEqual({row["state"] for row in journal.entries()}, {"undone"})

    def test_entries_of_safe_mode_float(self):
        def seen():
            return [tuple(row[key] for key in ("undoable", "redoable", "floating-undo")) for row in journal.rows()]
        journal.begin()
        self.active = True
        self.do(DNS, "set", "cache-size=3000")
        self.do(DNS, "set", "cache-size=4096")
        self.assertEqual(seen(), [(False, False, True)] * 2)
        journal.undo()
        self.assertEqual(seen(), [(False, True, False), (False, False, True)])
        journal.redo()
        journal.commit()
        self.active = False
        self.assertEqual(seen(), [(True, False, False)] * 2)

    def test_undo_stops_where_safe_mode_began(self):
        self.do(DNS, "set", "cache-size=3000")
        journal.begin()
        self.active = True
        with self.assertRaisesRegex(ValueError, "cannot undo past start of safe mode"):
            journal.undo()
        self.do(DNS, "set", "cache-size=4096")
        journal.undo()
        self.assertEqual(self.router.table(DNS, True)[0]["cache-size"], "3000")

    def test_what_did_not_go_back_is_told_and_tried_again(self):
        journal.begin()
        self.active = True
        self.do(DNS, "set", "cache-size=4096")
        with patch.object(self.stores[DNS], "set", side_effect=ValueError("busy")):
            left, _ = journal.rollback()
        self.assertEqual(len(left), 1)
        self.assertEqual(journal.rollback(left)[0], [])
        self.assertEqual(self.router.table(DNS, True)[0]["cache-size"], "2048")

    def test_what_the_snapshot_brought_back_is_not_made_twice(self):
        number = self.do(VLAN, "add", "name=guests", "interface=ether1", "vlan-id=20")
        journal.begin()
        self.active = True
        second = self.do(VLAN, "add", "name=later", "interface=ether1", "vlan-id=21")
        self.do(VLAN, "remove", number)
        vlans = self.stores[VLAN]
        with patch.object(vlans, "add", side_effect=ValueError("no ether1")), patch.object(vlans, "remove", side_effect=ValueError("busy")):
            left, _ = journal.rollback()
        self.assertEqual(len(left), 2)
        # What the snapshot does.
        vlans.items = {"9": {"name": "guests", "interface": "ether1", "vlan-id": "20"}}
        self.assertEqual(journal.rollback(left)[0], [])
        self.assertEqual([(row["name"], row[".id"]) for row in self.router.table(VLAN, True)], [("guests", number)])
        self.assertNotEqual(number, second)

    def test_safe_mode_refuses_more_than_it_can_take_back(self):
        journal.begin()
        self.active = True
        with patch.object(journal, "MOST", 1):
            self.do(DNS, "set", "cache-size=4096")
            with self.assertRaisesRegex(ValueError, "as many changes as it can take back"):
                self.do(DNS, "set", "cache-size=4097")


if __name__ == "__main__":
    unittest.main()
