# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The root commands of the console, and the paths and words of a request, over the interfaces of the reference."""
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sandbox  # noqa: E402,F401
import engine_fixture
import openros_accounts as accounts
import openros_engine as engine
import openros_management as management
import openros_scripts as scripts
import openros_system_accounts as system_accounts


class Requests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.multiple(scripts, STORE=Path(tmp.name) / "store", RUNTIME=Path(tmp.name) / "run"))
        engine_fixture.private(self, tmp.name)

    def router(self):
        """The router of the engine tests has stores in memory where these requests look for items."""
        stores = {"ip/pool": engine_fixture.Pools(), "ip/firewall/filter": engine_fixture.Filter(), "ip/address": engine_fixture.Addresses(),
                  "ip/route": engine_fixture.Routes(), "system/scheduler": engine_fixture.Schedules()}
        made = engine.Engine(stores, engine.STORE)
        for store in stores.values():
            store.system = engine_fixture.Lab()
        self.enterContext(patch.object(engine, "_live", made))
        self.assertIs(engine.live(), made)

    def ask(self, path, *queries, encrypted=True, **attrs):
        """The rows of a request and its value."""
        attrs = {".id" if key == "_id" else key.replace("_", "-"): value for key, value in attrs.items()}
        rows, value = management.execute(path, attrs, queries, encrypted=encrypted, reference=True)
        if not management.root_command(path):
            return rows, value
        rows, end = management.collected(rows)
        return rows, value.get("ret") if value else end

    def refused(self, path, *queries, **attrs):
        with self.assertRaises(management.ApiError) as caught:
            self.ask(path, *queries, **attrs)
        return caught.exception.text if isinstance(caught.exception, management.NoSuch) else str(caught.exception)

    def test_values(self):
        for path, attrs, value in (
                ("/put", {"message": "x"}, "x"), ("/len", {"value": "abc"}, "3"), ("/len", {"value": "1,2,3"}, "3"),
                ("/typeof", {"value": "1"}, "num"), ("/typeof", {"value": "00:00:00:00:00:01"}, "str"),
                ("/typeof", {"value": "00:00:01"}, "time"), ("/toarray", {"value": "1,2"}, "1;2"),
                ("/tostr", {"value": "a"}, "a")):
            with self.subTest(path=path, attrs=attrs):
                self.assertEqual(self.ask(path, **attrs)[1], value)
        self.assertEqual(self.refused("/put"), "missing =message=")
        self.assertEqual(self.refused("/resolve"), "missing =domain-name=")
        self.assertEqual(self.refused("/put", message="x", colour="red"), "unknown parameter colour")
        # A command without a value answers nothing.
        self.assertIn(self.ask("/delay", delay_time="0")[1], (None, ""))

    def test_execute(self):
        for script, said in ((":put 1; :put 2", "1\r\n2"), (":put 1; :error oops", "1\r\noops (:error; line 1)"),
                             (":foo", "bad command name foo (line 1 column 2)"), (":put 1; /quit; :put 2", "1\r\ninterrupted"),
                             (":put 1; /exit; :put 2", "1"), ("/lock", ""), (":put [/terminal ask]", ""),
                             ("/terminal inkey timeout=1s", "interrupted"), ("/terminal style error; /terminal cuu; /terminal el", ""),
                             ("/terminal style foo", "syntax error (line 1 column 17)")):
            with self.subTest(script=script):
                self.assertEqual(self.ask("/execute", script=script, as_string="")[1], said)
        self.assertEqual(self.refused("/execute"), "missing =script=")
        started = []
        with patch.object(scripts.execution, "launch", lambda *args: started.append(args[2]) or "*2A"):
            self.assertEqual(self.ask("/execute", script=":put 1")[1], "*2A")
        self.assertEqual(started, [":put 1"])
        self.assertEqual(self.refused("/execute", script=":put 1", file="a/b"), "failure: invalid file name")

    def test_scripts_and_passwords_need_encryption(self):
        for path, attrs in (("/execute", {"script": ":put 1"}), ("/import", {"file-name": "x.rsc"}), ("/password", {"old-password": "x"}),
                            ("/export", {"show-sensitive": ""}), ("/ip/pool/export", {"show-sensitive": ""})):
            with self.subTest(path=path), self.assertRaises(management.ApiError) as caught:
                self.ask(path, encrypted=False, **attrs)
            self.assertEqual(caught.exception.status, 403)
            self.assertNotIn(attrs.get("old-password", "-"), str(caught.exception).split())
        self.assertEqual(self.ask("/put", encrypted=False, message="x")[1], "x")

    def test_undo_and_redo_are_those_of_the_engine(self):
        said = []

        def command(words):
            said.append([word.strip("/") for word in words])
            raise ValueError("failure: nothing to undo")

        with patch.object(engine.live(), "command", command):
            self.assertEqual(self.refused("/undo"), "failure: nothing to undo")
            self.assertEqual(self.ask("/execute", script="/undo", as_string="")[1], "failure: nothing to undo (:undo; line 1)")
        with patch.object(engine.live(), "command", lambda words: said.append([word.strip("/") for word in words])):
            self.assertIn(self.ask("/redo")[1], (None, ""))
        self.assertEqual(said, [["undo"], ["undo"], ["redo"]])

    def test_password(self):
        token = system_accounts.ACTING.set("someone")
        self.addCleanup(system_accounts.ACTING.reset, token)
        self.enterContext(patch.object(system_accounts, "held", lambda name, data=None: {"password"} if name == "someone" else set()))
        changed, given = [], {"old-password": "the old one here", "new-password": "a new one that is long"}
        with patch.object(accounts, "change", lambda *args: changed.append(args)), patch.object(scripts.time, "sleep"), \
                patch.object(system_accounts, "matches", lambda user, password: (user, password) == ("someone", "the old one here")):
            wrong = (({**given, "confirm-new-password": "another"}, "do not match"),
                     ({**given, "old-password": "guess", "confirm-new-password": given["new-password"]}, "old password is wrong"),
                     (given, "missing =confirm-new-password="))
            for attrs, why in wrong:
                with self.subTest(why=why):
                    said = self.refused("/password", **attrs)
                    self.assertIn(why, said)
                    self.assertFalse([value for value in attrs.values() if value in said])
            self.assertEqual(changed, [])
            self.assertIn(self.ask("/password", confirm_new_password=given["new-password"], **given)[1], (None, ""))
        self.assertEqual(changed, [("someone", given["new-password"])])

    def test_paths_that_are_no_command(self):
        for path, text, word in (("/foo", "no such command", "foo"), ("/foo/bar", "no such command prefix", "foo"), ("/ip", "no such command", None),
                                 ("/ip/pool", "no such command", None), ("/ip/pool/foo", "no such command", None)):
            with self.subTest(path=path), self.assertRaises(management.NoSuch) as caught:
                self.ask(path)
            self.assertEqual((caught.exception.text, caught.exception.word), (text, word))
        self.assertEqual(self.refused("/ip/pool/unset", _id="*1", value_name="comment"), "no such command")

    def test_from_chooses_the_rows_of_a_listing(self):
        self.router()
        ids = [self.ask("/ip/pool/add", name=name, ranges="192.0.2.1")[1][".id"] for name in ("a", "b", "c")]
        for chosen, names in (("b", "b"), ("c,a", "ac"), (f"c,{ids[1]}", "bc"), ("0", "a"), ("", "")):
            with self.subTest(chosen=chosen):
                rows, _ = self.ask("/ip/pool/print", **{"from": chosen, ".proplist": "name"})
                self.assertEqual("".join(row["name"] for row in rows), names)
        self.assertEqual(self.ask("/ip/pool/print", "?name=a", **{"from": "b"})[0], [])
        self.assertEqual(self.refused("/ip/pool/print", **{"from": "a,nosuch"}), "no such item")
        self.assertEqual(self.refused("/ip/pool/print", **{"from": "*99"}), "no such item (4)")
        self.assertEqual(self.refused("/system/identity/print", **{"from": "0"}), "unknown parameter from")

    def test_comment_and_unset(self):
        self.router()
        _, item = self.ask("/ip/pool/add", name="a", ranges="192.0.2.1")
        self.ask("/ip/pool/comment", numbers="a", comment="two words")
        self.assertEqual(self.ask("/ip/pool/print")[0][0]["comment"], "two words")
        for attrs, why in (({"comment": "x"}, "missing =.id="), ({".id": item[".id"]}, "missing =comment="),
                           ({".id": "*99", "comment": "x"}, "no such item (4)"), ({".id": "nosuch", "comment": "x"}, "no such item"),
                           ({".id": item[".id"], "comment": "x", "name": "b"}, "unknown parameter name")):
            with self.subTest(attrs=attrs):
                self.assertEqual(self.refused("/ip/pool/comment", **attrs), why)
        _, rule = self.ask("/ip/firewall/filter/add", chain="input", action="accept", protocol="tcp")
        self.ask("/ip/firewall/filter/unset", _id=rule[".id"], value_name="protocol")
        self.assertFalse(self.ask("/ip/firewall/filter/print", **{"from": rule[".id"]})[0][0].get("protocol"))
        self.assertEqual(self.refused("/ip/firewall/filter/unset", _id=rule[".id"], value_name="nosuch"),
                         "input does not match any value of value-name")

    def test_what_a_script_is_told_about_an_item(self):
        self.router()
        self.ask("/ip/pool/add", name="a", ranges="192.0.2.1")
        self.ask("/ip/pool/add", name="b", ranges="192.0.2.2")
        for line, said in (
                ("/ip pool remove nosuch", "no such item (/ip/pool/remove; line 1)"), ("/ip pool remove *99", "no such item (4) (/ip/pool/remove; line 1)"),
                ("/ip pool get 99 name", "no such item (/ip/pool/get; line 1)"), ("/ip pool get [find name=x] name", "no such item (/ip/pool/get; line 1)"),
                ("/ip pool get [find] name", "invalid internal item number (/ip/pool/get; line 1)"),
                ("/ip pool get a nosuch", "input does not match any value of value-name (/ip/pool/get (value-name); line 1)"),
                ("/ip pool get a name comment", "bad parameter comment (line 1 column 28)"),
                ("/ip pool get value-name=name", "Script Error: missing value(s) of argument(s) number (/ip/pool/get; line 1)"),
                (":put [/ip pool get number=b value-name=name]", "b"), ("/ip route remove nosuch", "syntax error (line 1 column 18)"),
                ("/ip route remove 7", "no such item (/ip/route/remove; line 1)"), (":onerror e in={/ip pool get x name} do={:put $e}",
                                                                                  "no such item (/ip/pool/get; line 1)"),
                ("/ip pool remove [find name=x]", ""), ("/system script run nosuch", "no such item (/system/script/run; line 1)"),
                ("/system scheduler add name=x interval=soon",
                 "invalid time value for argument interval (/system/scheduler/add (interval); line 1)"),
                ("/ip pool export foo", "bad parameter foo (line 1 column 20)")):
            with self.subTest(line=line):
                self.assertEqual(self.ask("/execute", script=line, as_string="")[1], said)

    def test_grep_keeps_the_error_of_its_script(self):
        for line, said in ((":put [:grep script={:put abc; :error xyz} pattern=z]", "xyz (:error; line 1)\r\n1"),
                           (":put [:grep script={:error xyz} pattern=q]", "0"),
                           (":put [:len [:grep script={:put ab; :put bc; :put cd} pattern=b as-array]]", "2")):
            with self.subTest(line=line):
                self.assertEqual(self.ask("/execute", script=line, as_string="")[1], said)

    def test_a_command_that_answers_once_gives_rows(self):
        asked = []

        def command(words):
            asked.append(words)
            return [{".id": "*1", "name": "ether1", "status": "link-ok", "rates": ["10M", "100M"], "up": True}]

        with patch.object(engine.live(), "command", command):
            for path in ("/interface/ethernet/monitor", "/interface/wireless/info/hw-info"):
                with self.subTest(path=path):
                    rows, value = self.ask(path, numbers="ether1")
                    self.assertEqual((rows, value), ([{"name": "ether1", "status": "link-ok", "rates": "10M,100M", "up": "true"}], None))
                    self.assertEqual(self.ask(path, numbers="ether1", **{".proplist": "name"})[0], [{"name": "ether1"}])

    def test_menus_with_private_rows(self):
        """Without encryption an empty list says so. One with something in it is refused, also when a filter would hide it."""
        with patch.object(engine.live(), "table", lambda *place: []):
            self.assertEqual(self.ask("/tool/sms/inbox/print", encrypted=False)[0], [])
        with patch.object(engine.live(), "table", lambda *place: [{".id": "*1", "message": "x"}]):
            for queries in ((), ("?message=y",)):
                with self.assertRaises(management.ApiError) as caught:
                    self.ask("/tool/sms/inbox/print", *queries, encrypted=False)
                self.assertEqual(caught.exception.status, 403)
            self.assertEqual(len(self.ask("/tool/sms/inbox/print")[0]), 1)

    def test_services_that_are_off(self):
        with patch.object(engine.live(), "table", lambda base, *more: [{"enabled": "false"}] if base == "dude" else [{".id": "*1"}]):
            self.assertEqual(self.refused("/dude/device/print"), "dude is disabled")
        with patch.object(management.os, "uname", lambda: types.SimpleNamespace(machine="x86_64")), \
                patch.object(engine.live(), "table", lambda *place: []):
            self.assertEqual(self.refused("/system/backup/cloud/print"), "Cloud services not supported on x86")


if __name__ == "__main__":
    unittest.main()
