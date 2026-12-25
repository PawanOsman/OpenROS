# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What /console inspect tells about the menus, and about a line that somebody types."""
import json
from pathlib import Path
import random
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import sandbox  # noqa: E402,F401
import openros_engine as engine
import openros_engine_shell as shell
import openros_inspect as inspection
import openros_management as management
import openros_rights as rights

NAMES = {"ip/pool": [("a", "none", "the first"), ("b", "none", "")],
         "interface": [("ether1", "none", ""), ("my port", "obj-disabled", "")]}
LETTERS = {"none": ".", "dir": "d", "cmd": "c", "arg": "a", "syntax-meta": "m", "obj-inactive": "?", "error": "!", "comment": "#",
           "escaped": "e", "variable-local": "L", "variable-global": "G", "variable-auto": "A", "variable-parameter": "P",
           "variable-undefined": "U", "syntax-obsolete": "s", "ambiguous": "2"}


class Base(unittest.TestCase):
    def setUp(self):
        for name, value in (("items", lambda path: NAMES.get(path, [])), ("known", lambda: ["mine"])):
            self.enterContext(mock.patch.object(inspection, name, value))

    def refused(self, text, work, *args):
        with self.assertRaises(ValueError) as caught:
            work(*args)
        self.assertEqual(str(caught.exception), text)


class Requests(Base):
    def test_places(self):
        def names(path):
            return [(row["type"], row["name"], row["node-type"]) for row in inspection.answer("child", path)]
        self.assertEqual(names("")[0], ("self", "root", "path"))
        self.assertIn(("child", "ip", "dir"), names(""))
        self.assertIn(("child", "foreach", "cmd"), names(""))
        # A menu whose whole tree can be printed is a path.
        self.assertEqual([names(path)[0][2] for path in ("ip", "system", "routing", "ip,pool")], ["path", "path", "dir", "dir"])
        self.assertEqual(names("ip,pool")[1:3], [("child", "add", "cmd"), ("child", "comment", "cmd")])
        self.assertIn(("child", "used", "dir"), names("ip,pool"))
        self.assertEqual(names("ip,pool,add"), [("self", "add", "cmd"), *(
            ("child", name, "arg") for name in ("comment", "copy-from", "name", "next-pool", "ranges"))])
        self.assertEqual(names("ip,pool,add,ranges"), [("self", "ranges", "arg")])
        # Names cut short, and a comma that ends the path.
        self.assertEqual(names("ip,poo,ad,"), names("ip,pool,add"))
        self.assertEqual(names("interface,bridge")[0], ("self", "bridge", "dir"))
        for path in ("/ip/pool", "ip pool", "ip,p", "ip,pool,add,nope", "ip,pool,add,name,x", "nope", ","):
            self.assertEqual(names(path), [], path)

    def test_requests(self):
        one = inspection.answer("self", "ip,pool")
        self.assertEqual(one, inspection.answer("child", "ip,pool"))
        self.assertEqual(one, inspection.answer("child,self", "ip,pool"))
        both = inspection.answer("highlight,completion", "", "/ip po")
        self.assertEqual({row["type"] for row in both}, {"highlight", "completion"})
        self.assertEqual(inspection.answer("compl", "", "/ip po"), inspection.answer("completion", "", "/ip po"))
        for request in ("", "error"):
            self.assertEqual(inspection.answer(request, "", "/nope"), [])
        for request in ("nope", "self,nope", "s"):
            self.refused("invalid value for argument request", inspection.answer, request)

    def test_syntax(self):
        rows = inspection.answer("syntax", "ip,pool")
        self.assertEqual([(row["symbol"], row["symbol-type"], row["nested"], row["nonorm"]) for row in rows[:3]],
                         [("", "collection", 0, True), ("..", "explanation", 1, False), ("add", "explanation", 1, False)])
        self.assertEqual(rows[2]["text"], "make a new item")
        rows = inspection.answer("syntax", "ip,pool,remove")
        self.assertEqual([row["symbol"] for row in rows], ["", "<numbers>"])
        value = [("Ranges", "definition", 0)]
        for asked in (("ip,pool,add,ranges", ""), ("", "/ip pool add ranges="), ("ip,pool", "add ranges=192.0.2.1")):
            self.assertEqual([(row["symbol"], row["symbol-type"], row["nested"]) for row in inspection.answer("syntax", *asked)], value, asked)

    def test_the_whole_tree(self):
        """Every name of the tree tells what it takes, in words of OpenROS or none."""
        tree = inspection.tree()["menus"]
        self.assertGreater(len(tree), 500)
        for path, (menus, commands) in tree.items():
            place = path.replace("/", ",")
            self.assertTrue(menus or commands or path == "terminal", path)
            for name in menus:
                self.assertIn(f"{path}/{name}" if path else name, tree)
            self.assertFalse(set(menus) & set(commands), path)
            for name in commands:
                found = inspection.reach(f"{place},{name}" if place else name)
                self.assertEqual(found, ("command", path, name))
                inspection.syntax(found)
                known, first = inspection.arguments(path, name)
                self.assertLessEqual(set(first), set(known), (path, name))
        # Commands that the model names and nothing serves.
        self.assertNotIn("check-gateway", tree["routing/nexthop"][1])

    def test_what_another_process_was_given(self):
        full = {path: inspection.menu(path) for path in ("", "ip/pool", "interface/bridge", "system/script", "terminal", "lcd")}
        asked = [("", "foreach"), ("ip/pool", "add"), ("ip/pool", "print"), ("system/script", "run"), ("tool", "fetch"), ("console", "inspect")]
        takes = {place: inspection.arguments(*place) for place in asked}
        self.addCleanup(inspection.given, None)
        inspection.given(json.loads(inspection.told("null")))
        for path, names in full.items():
            self.assertEqual(inspection.menu(path), names, path)
        for place, known in takes.items():
            self.assertEqual(inspection.arguments(*place), known, place)
        rows, takes = json.loads(inspection.told(json.dumps("/ip pool add ranges=")))
        self.assertIn("addresses", takes)


class Highlight(Base):
    def styles(self, text, path=""):
        return "".join(LETTERS[style] for style in inspection.answer("highlight", path, text)[0]["highlight"])

    def test_styles(self):
        for text, styles in (
                ("/ip pool add name=x ranges=192.0.2.1", "ddd.dddd.ccc.aaaam..aaaaaam........."),
                ("/ip/pool/print", "dddddddddccccc"),
                # A cut-short name counts as the whole one, a wrong one ends what is known.
                ("/ip poo pr", "ddd.ddd.cc"), ("/ip poll print", "ddd.????......"), (":nope 1", "d????.."),
                ("/ip pool add nme=x", "ddd.dddd.ccc.???m."), ("/ip pool add name=x name=y", "ddd.dddd.ccc.aaaam..????m."),
                (":if ($mine) do={:put 1}", "dcc.mmGGGGm.aammdccc..m"),
                (":foreach i in=[/ip pool find] do={ :put $i }", "dccccccc.A.aammddd.dddd.ccccm.aamm.dccc.mA.m"),
                (':put "a\\n$new"', "dccc.m.eemPPPm"),
                (":local a 1; :put ($a + 2)", "dccccc.L..m.dccc.mmL.m..m"),
                ("/ip dns set allow-remote-requests=maybe", "ddd.ddd.ccc.aaaaaaaaaaaaaaaaaaaaam!....")):
            with self.subTest(text=text):
                self.assertEqual(self.styles(text), styles)
        self.assertEqual(self.styles("print", "ip,pool"), "ccccc")
        self.assertEqual(self.styles("name=x", "ip,pool,add"), "......")
        self.assertEqual(inspection.answer("highlight", "nope", "x"), [])

    def test_one_style_for_each_byte(self):
        self.assertEqual(self.styles("/ip pool add name=\u00e9 comment=\u20ac"), "ddd.dddd.ccc.aaaam!............."[:18] + "!" + "." * 13)
        rnd, parts = random.Random(7), ["/ip pool", " add ", "name=", "{", "}", "[", "]", "(", ")", '"', "$", "\\", ";", "\n", ":put ", "\u00e9", " ", "=", "do=", ":foreach i in=", "1", "#", "!"]
        for _ in range(600):
            text = "".join(rnd.choice(parts) for _ in range(rnd.randrange(14)))
            with self.subTest(text=text):
                self.assertEqual(len(self.styles(text)), len(text.encode()))
                for row in inspection.answer("completion", "", text):
                    self.assertLessEqual(row["offset"], len(text.encode()))
                inspection.answer("syntax", "", text)

    def test_deep_brackets(self):
        for text in ("[" * 9000, "{" * 9000, "(" * 9000, ':put "$[' * 2000, "(1+" * 4000):
            self.assertEqual(len(self.styles(text)), len(text))

    def test_every_style_has_a_colour(self):
        self.assertEqual(set(LETTERS) - set(inspection.COLOURS), {"none"})


class Completion(Base):
    def rows(self, text, path=""):
        return [(row["completion"], row["style"], row["offset"], row["preference"], row["show"])
                for row in inspection.answer("completion", path, text)]

    def shown(self, text, path=""):
        return [row[0] for row in self.rows(text, path) if row[4]]

    def test_rows(self):
        self.assertEqual(self.rows("/ip poo")[0], ("pool", "dir", 4, 96, True))
        self.assertEqual(self.rows("/ip pool add na")[:2], [("name", "arg", 13, 96, True), ("=", "syntax-meta", 15, 95, True)])
        self.assertIn(("ether1", "none", 26, 96, True), self.rows("/ip address add interface=e"))
        self.assertIn(("my port", "obj-disabled", 26, 96, True), self.rows("/ip address add interface=m"))
        self.assertIn(("mine", "variable-global", 6, 96, True), self.rows(":put $m"))
        self.assertIn(("yes", "arg", 34, 96, True), self.rows("/ip dns set allow-remote-requests=y"))
        # The offsets count bytes.
        self.assertIn(("b", "none", 33, 96, True), self.rows("/ip pool add name=\"\u00e9\" next-pool=b"))
        self.assertEqual(self.shown("/ip pool add next-pool="), ["a", "b"])
        self.assertIn("a", self.shown("remove ", "ip,pool"))
        self.assertEqual(self.shown("/nope x"), [])

    def test_texts(self):
        told = {row["completion"]: row["text"] for row in inspection.answer("completion", "", "/ip pool set ")}
        self.assertEqual((told["a"], told["b"]), ("the first", ""))
        self.assertEqual(told["numbers"], engine.WORD_HELP["numbers"])

    def test_console_words(self):
        self.assertEqual(self.shown("/console inspect request=h"), ["highlight", ","])
        self.assertIn("clear-history", self.shown("/console "))
        self.assertIn("foreach", self.shown(":for"))
        self.assertIn("do", self.shown(":if (true) "))


class Rights(unittest.TestCase):
    """Nothing here tells more than a listing of the same menu to the same caller."""

    def setUp(self):
        token = inspection.PLAIN.set(False)
        self.addCleanup(inspection.PLAIN.reset, token)

    def names(self, path):
        class Router:
            stores = {}

            def state(self):
                return mock.MagicMock()

            def rows(self, path, data):
                return [{"_key": "*1", engine.menus()[path]["name"]: "planted", "comment": "note"}]
        with mock.patch.object(engine, "live", Router):
            return [row[0] for row in inspection.items(path)]

    def test_items(self):
        self.assertEqual(self.names("ip/pool"), ["planted"])
        with mock.patch.object(rights, "check", side_effect=ValueError("not enough permissions (9)")):
            self.assertEqual(self.names("ip/pool"), [])
            self.assertEqual(inspection.known(), ())
        # The name of a community is what opens SNMP.
        self.assertTrue(engine.menus()["snmp/community"]["name"])
        self.assertEqual(self.names("snmp/community"), [])
        self.assertEqual(self.names("dude"), [])
        self.assertEqual(self.names("nope"), [])

    def test_a_connection_that_is_not_encrypted(self):
        inspection.PLAIN.set(True)
        with mock.patch.object(management, "execute", side_effect=management.ApiError("Use encrypted management", 403)) as asked:
            self.assertEqual(self.names("ip/pool"), [])
            self.assertEqual(asked.call_args.args[0], "ip/pool/print")
        with mock.patch.object(management, "execute", return_value=([], "1")):
            self.assertEqual(self.names("ip/pool"), ["planted"])

    def test_the_right_to_ask(self):
        self.assertEqual(rights.needs("console", "inspect"), frozenset({"read"}))

    def test_secrets_are_no_completion(self):
        """No value of a property is ever told, only the words that its kind has."""
        with mock.patch.object(inspection, "items", side_effect=lambda path: [("item of " + path, "none", "")]):
            for menu, key in (("ppp/secret", "password"), ("ip/hotspot/user", "password"), ("interface/wireguard", "private-key"), ("radius", "secret")):
                self.assertIn(key, engine.menus()[menu]["props"])
                rows = inspection.answer("completion", "", f"/{menu} set 0 {key}=")
                self.assertTrue(rows)
                self.assertEqual([row for row in rows if row["show"]], [])


class Command(Base):
    def test_over_the_interfaces(self):
        rows, value = management.execute("/console/inspect", {"request": "highlight", "input": "/ip\n:put 1"}, reference=True)
        self.assertEqual((rows, value), ([{"type": "highlight", "highlight": "dir,dir,dir,none,dir,cmd,cmd,cmd,none,none"}], None))
        rows, _ = management.execute("/console/inspect", {"request": "child", "path": "ip,pool,add,name", ".proplist": "name,node-type"}, reference=True)
        self.assertEqual(rows, [{"name": "name", "node-type": "arg"}])
        rows, _ = management.execute("/console/inspect", {"request": "syntax", "path": "ip,pool,add,name"}, reference=True)
        self.assertEqual((rows[0]["nested"], rows[0]["nonorm"]), ("0", "false"))
        for attrs in ({}, {"request": "error", "input": "/nope"}, {"request": "self", "path": "nope"}):
            self.assertEqual(management.execute("/console/inspect", attrs, reference=True), ([], None))
        for attrs, text in (({"request": "nope"}, "invalid value for argument request"), ({"nope": "1"}, "unknown parameter nope")):
            with self.assertRaises(management.ApiError) as caught:
                management.execute("/console/inspect", attrs, reference=True)
            self.assertEqual(str(caught.exception), text)

    def test_listing(self):
        run = engine.Engine({}, path=Path("/nonexistent/engine.json")).command
        text = str(run(["console", "inspect", "request=completion", "input=/ip pool add na"]))
        self.assertTrue(text.startswith("Columns: TYPE, COMPLETION, STYLE, OFFSET, PREFERENCE, SHOW"), text)
        self.assertEqual(text.split("\n")[2].split()[:6], ["completion", "name", "arg", "13", "96", "yes"])
        self.assertIsNone(run(["console", "inspect", "request=error"]))
        self.assertIsNone(run(["console", "inspect"]))
        rows = run(["console", "inspect", "request=self", "path=ip,pool,add,name", "as-value"])
        self.assertEqual(list(rows), [{"type": "self", "name": "name", "node-type": "arg"}])

    def test_clear_history(self):
        lines = ["/ip pool print", "/console clear-history"]
        token = shell.RECALLED.set(lines.clear)
        self.addCleanup(shell.RECALLED.reset, token)
        engine.Engine({}, path=Path("/nonexistent/engine.json")).command(["console", "clear-history"])
        self.assertEqual(lines, [])
        shell.RECALLED.set(None)
        # Without a console, as over the API, there is nothing to forget.
        self.assertIsNone(engine.Engine({}, path=Path("/nonexistent/engine.json")).command(["console", "clear-history"]))


if __name__ == "__main__":
    unittest.main()
