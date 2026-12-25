# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Interface lists that include and exclude other lists."""
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))

import engine_fixture as fixture  # noqa: E402
import openros_engine as engine  # noqa: E402
import openros_engine_menus as menus  # noqa: E402
import openros_firewall_rules as rules  # noqa: E402
import openros_runtime as runtime  # noqa: E402
import openros_sections as sections  # noqa: E402


def lists(**rows):
    return [{".id": "*" + name, "name": name, "include": include, "exclude": exclude} for name, (include, exclude) in rows.items()]


class Members(unittest.TestCase):
    def found(self, rows, own, *names):
        tables = {"interface/list": rows, "interface/list/member": [
            {".id": f"*{at}", "list": name, "interface": dev, "disabled": off} for at, (name, dev, off) in enumerate(own)]}
        with patch.object(sections, "_load", return_value={"tables": tables}), \
                patch("openros_routing_detect.members", side_effect=lambda t: t["interface/list/member"]):
            return rules.members(set(names))

    def test_a_list_has_the_interfaces_of_the_lists_it_includes(self):
        rows = lists(inside=("", ""), office=("inside", ""), all_of_it=("office", ""))
        found = self.found(rows, [("inside", "p1", False), ("office", "p2", False), ("inside", "p3", True)], "inside", "office", "all_of_it")
        self.assertEqual(found, {"inside": {"p1"}, "office": {"p1", "p2"}, "all_of_it": {"p1", "p2"}})

    def test_excluded_interfaces_go_unless_the_list_names_them_itself(self):
        rows = lists(a=("", ""), b=("", ""), c=("a", "b"))
        own = [("a", "p1", False), ("a", "p2", False), ("b", "p1", False), ("b", "p3", False), ("c", "p3", False)]
        self.assertEqual(self.found(rows, own, "c"), {"c": {"p2", "p3"}})

    def test_lists_that_are_always_there_can_be_included(self):
        rows = lists(guests=("", ""), others=("all", "guests"), empty=("none", ""))
        found = self.found(rows, [("guests", "lo", False)], "others", "empty", "all")
        self.assertEqual(found["others"], found["all"] - {"lo"})
        self.assertEqual(found["empty"], set())

    def test_a_list_that_is_gone_adds_nothing_and_a_loop_ends(self):
        rows = lists(a=("*2000010,b", ""), b=("a", ""))
        self.assertEqual(self.found(rows, [("a", "p1", False), ("b", "p2", False)], "a"), {"a": {"p1", "p2"}})

    def test_values_the_console_kept_before_are_read(self):
        rows = [{".id": "*A", "name": "a"}, {".id": "*B", "name": "b"}]
        with patch.object(Path, "read_text", return_value='{"interface/list": {"extra": {"*B": {"include": "a"}}}}'):
            self.assertEqual([row["include"] for row in rules.including(rows)], ["", "a"])


class Names(unittest.TestCase):
    def test_lists_follow_a_new_name_and_keep_the_number_of_a_removed_one(self):
        state = {"tables": {"interface/list": lists(a=("", ""), b=("a", "static,a")), "interface/list/member": []}}
        page = sections.registry()["interface/list"]
        with patch.object(sections, "_load", return_value=state), patch.object(sections, "_exclusive"), \
                patch.object(sections, "atomic"), patch.object(sections, "validate_settings"), \
                patch.object(runtime, "apply", return_value={}), patch.object(runtime, "follow"):
            sections._stored("interface/list", page, "set", {".id": "*a", "name": "c"})
            row = state["tables"]["interface/list"][1]
            self.assertEqual((row["include"], row["exclude"]), ("c", "static,c"))
            sections._stored("interface/list", page, "remove", {".id": "*a", "left-as": "*2000010"})
            row = state["tables"]["interface/list"][0]
            self.assertEqual((row["include"], row["exclude"]), ("*2000010", "static,*2000010"))


    def test_a_list_that_comes_back_is_named_again_where_its_number_was(self):
        state = {"tables": {"interface/list": lists(a=("", ""), b=("*2000010", "")), "interface/list/member": [
            {".id": "*7", "list": "*2000010", "interface": "ether1"}]}}
        page = sections.registry()["interface/list"]
        with patch.object(sections, "_load", return_value=state), patch.object(sections, "_exclusive"), \
                patch.object(sections, "atomic"), patch.object(sections, "validate_settings"), \
                patch.object(runtime, "apply", return_value={}), patch.object(runtime, "follow") as follow:
            sections._stored("interface/list", page, "set", {".id": "*a", "name": "a", "left-as": "*2000010"})
        self.assertEqual([row["include"] for row in state["tables"]["interface/list"]], ["", "a"])
        self.assertEqual(state["tables"]["interface/list/member"][0]["list"], "a")
        path, before, after, _ = follow.call_args[0]
        self.assertEqual((path, before["name"], after["name"]), ("interface/list", "*2000010", "a"))

    def test_the_other_parts_hear_of_the_new_name(self):
        row = {".id": "*a", "name": "a"}
        with patch.object(runtime.access, "follow_list"), patch.object(runtime.flow, "follow_list"), patch("openros_firewall.follow"), \
                patch("openros_mpls.follow_list"), patch.object(runtime.routing, "follow_list") as follow:
            runtime.follow("interface/list", row, {**row, "name": "b"}, "*a")
            runtime.follow("interface/list", row, None, "*2000010")
            runtime.follow("interface/list/member", {"list": "a"}, None, "*7")
            follow.side_effect = ValueError("busy")
            with patch("sys.stderr"):
                runtime.follow("interface/list", row, None, "*2000010")
        self.assertEqual([call[0] for call in follow.call_args_list][:3], [("a", "b"), ("a", "*2000010"), ("", "")])


class Table(unittest.TestCase):
    def test_a_list_is_kept_with_what_it_includes(self):
        changes = []
        manager = SimpleNamespace(change=lambda menu, verb, attrs: changes.append((verb, attrs)) or {".id": "*9"})
        with patch.object(menus, "management", lambda: manager):
            menus.Lists().add({"name": "one"})
            menus.Lists().add({"name": "two", "exclude": "one"})
            menus.Lists().set("*9", {"name": "two", "include": "one", "exclude": ""}, {"include"})
            manager.rows_for = lambda menu: [{".id": "*9", "name": "two"}]
            menus.Lists().returned("*9", "*2000010")
        # What is empty is written too, so that a list of an older version is not read again for it.
        self.assertEqual(changes, [("add", {"name": "one", "include": ""}), ("add", {"name": "two", "include": "", "exclude": "one"}),
                                   ("set", {".id": "*9", "include": "one", "exclude": ""}),
                                   ("set", {".id": "*9", "name": "two", "left-as": "*2000010"})])


class Console(unittest.TestCase):
    def setUp(self):
        lists = fixture.Lists()
        lists.system = SimpleNamespace(interfaces=lambda: {"ether1": {}})
        stores = {"interface/list": lists, "interface/bridge": engine.Memory()}
        self.router = engine.Engine(stores, Path(self.enterContext(tempfile.TemporaryDirectory())) / "engine.json")
        self.run_("interface", "list", "add", "name=inside")
        self.run_("interface", "list", "add", "name=office", "include=inside", "exclude=static")

    def run_(self, *words):
        return self.router.command(list(words))

    def refused(self, text, *words):
        with self.assertRaisesRegex(ValueError, text):
            self.run_(*words)

    def test_a_loop_of_lists_is_refused(self):
        self.refused("list dependency loop", "interface", "list", "set", "inside", "include=office")
        self.refused("list dependency loop", "interface", "list", "set", "inside", "exclude=all,office")
        self.refused("list dependency loop", "interface", "list", "set", "office", "include=office")
        self.run_("interface", "list", "set", "office", "include=all,inside")

    def test_an_unknown_list_is_refused(self):
        self.refused("value of include-list", "interface", "list", "add", "name=new", "include=new")
        self.refused("value of exclude-list", "interface", "list", "add", "name=new", "exclude=missing")

    def test_interfaces_and_lists_share_their_names(self):
        self.refused("already have interface list with name office", "interface", "bridge", "add", "name=office")
        self.refused("already have interface list with name all", "interface", "bridge", "add", "name=all")
        self.refused("already have interface with such name", "interface", "list", "add", "name=ether1")


if __name__ == "__main__":
    unittest.main()
