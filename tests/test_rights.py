# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What each command takes from a group. A new menu or command that nobody classified fails here."""
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "rootfs/usr/local/bin"), str(ROOT / "tests")]
import sandbox  # noqa: E402,F401
import openros_accounts  # noqa: E402
import openros_engine as engine  # noqa: E402
import openros_rights as rights  # noqa: E402
import openros_script_parse as language  # noqa: E402
import openros_scripts as scripts  # noqa: E402
import openros_sections as sections  # noqa: E402
import openros_sign_in as sign_in  # noqa: E402
import openros_system_accounts as accounts  # noqa: E402
import openros_winbox_forms as forms  # noqa: E402
from test_ftp import winbox  # noqa: E402

SECRET = "a password for the tests"
# The commands of the console and of the first menus. Whoever adds one decides here what it takes.
MENUS = {
    "tool": "bandwidth-test:test dns-update:test fetch:test,write flood-ping:test ip-scan:test mac-scan:test mac-telnet:every "
            "ping:test ping-speed:test profile:read,test snmp-get:test snmp-walk:test speed-test:test torch:test traceroute:test wol:test",
    "system": "check-disk:reboot,write check-installation:read reboot:reboot reset-configuration:policy,reboot,write "
              "serial-terminal:every shell:every shutdown:reboot ssh:every ssh-exec:every sup-output:read,write telnet:every",
    "user": "print:read add:policy,write set:policy,write remove:policy,write enable:policy,write expire-password:policy,write",
    "user/group": "print:read add:policy,write set:policy,write", "user/active": "print:read remove:policy,write",
    "user/ssh-keys": "print:read import:policy,write remove:policy,write",
    "certificate": "print:read add:policy,write sign:policy,write import:policy,write",
    "system/script": "print:read add:policy,write set:policy,write run:read", "system/scheduler": "print:read add:policy,write",
    "system/script/environment": "remove:policy,write", "system/script/job": "print:read remove:policy,write",
    "system/backup": "save:policy,read,write load:policy,read,reboot,write",
    "tool/sniffer": "print:read,sniff start:sniff,test save:sniff,write", "tool/sniffer/packet": "print:read,sniff",
    "tool/e-mail": "send:test set:write", "ip/address": "print:read get:read find:read export:read add:write set:write remove:write",
    "interface": "monitor-traffic:read reset-counters:write", "interface/ethernet": "monitor:read blink:test cable-test:test",
    "file": "print:read add:write remove:write", "log": "print:read info:write", "ip/cloud": "set:policy,write force-update:policy,write",
    "partition": "print:read activate:policy,reboot,write", "safe-mode": "take:write",
    "": "put: global: execute: export:read import:read undo:write redo:write ping:test resolve:test beep:test password:password quit:",
}


def group(text):
    return rights.EVERY if text == "every" else frozenset(filter(None, text.split(",")))


class Account(unittest.TestCase):
    """Accounts of the built-in groups and of others, in a store of their own."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.users = Path(folder.name) / "users.json"
        self.users.write_text(json.dumps({
            "admin": {}, "anna": {}, "wally": {"group": "write"}, "rita": {"group": "read"}, "lost": {"group": "gone"},
            "tess": {"group": "testers"}, accounts.GROUPS: [{"id": 4, "name": "testers", "policy": ["test"]}]}))
        self.enterContext(patch.object(openros_accounts, "USERS", self.users))
        self.enterContext(patch.dict(os.environ))
        os.environ.pop(accounts.ACCOUNT_ENV, None)
        self.addCleanup(accounts.ACTING.set, None)

    def act(self, name):
        accounts.ACTING.set(name)

    def may(self, *command, name=None):
        if name:
            self.act(name)
        try:
            rights.check(*command)
        except ValueError as exc:
            self.assertEqual(str(exc), "not enough permissions (9)")
            return False
        return True


class Table(unittest.TestCase):
    def test_every_command_is_classified(self):
        places = {(menu, verb) for menus in (engine.menus(), engine.above()) for menu, spec in menus.items() for verb in spec["verbs"]}
        places |= {(menu, verb) for menu, page in sections.registry().items() for verb in {"print", "get", *page["actions"]}}
        places |= {("", name) for name in language.ROOT}
        self.assertGreater(len(places), 5000)
        self.assertEqual(sorted(place for place in places if rights.needs(*place) is None), [])

    def test_what_nobody_classified_takes_everything(self):
        self.assertIsNone(rights.needs("ip/address", "frobnicate"))
        self.assertIsNone(rights.needs("ip/frobnicate", "print"))
        self.assertIsNone(rights.needs("", "frobnicate"))

    def test_the_reviewed_commands(self):
        for menu, text in MENUS.items():
            for verb, wanted in (part.split(":") for part in text.split()):
                with self.subTest(menu=menu, verb=verb):
                    self.assertEqual(rights.needs(menu, verb), group(wanted))
        for menu in ("tool", "system"):
            # Every command of these menus has its line above.
            self.assertEqual(set(engine.above()[menu]["verbs"]) - {"export", "recursive-print"} - {part.split(":")[0] for part in MENUS[menu].split()}, set())

    def test_changes_take_the_same_as_in_winbox(self):
        class Message:
            has, one = (lambda *_: True), (lambda *_: None)
        for path, pages in forms.tables().items():
            for menu in {page["_menu"] for page in pages if page.get("_menu")}:
                wanted = accounts._needs(path, forms.SET, Message()) | ({"sniff"} if accounts._captures(path) else set())
                with self.subTest(menu=menu, path=path):
                    self.assertEqual(rights.needs(menu, "set"), wanted)

    def test_a_file_that_a_command_writes(self):
        for command, wanted in (
                (("ip/address", "print", ["file=x"]), "read,write"), (("ip/address", "print", {"file": "x"}), "read,write"),
                (("", "export", {"file": "x"}), "read,write"), (("interface", "monitor-traffic", ["ether1", "fil=x"]), "read,write"),
                (("ip/address", "print", ["where", "comment=x"]), "read"), (("tool/e-mail", "send", ["to=a@b.c", "file=x"]), "read,test"),
                (("tool/fetch", "tool", []), None), (("tool", "fetch", {"url": "http://x/"}), "test,write"),
                (("tool", "fetch", {"url": "http://x/", "output": "user"}), "test"), (("tool", "fetch", {"output": "file"}), "test,write"),
                (("tool", "fetch", {"keep-result": "no"}), "test"), (("tool", "fetch", {"upload": "yes", "src-path": "x"}), "read,test")):
            with self.subTest(command=command):
                self.assertEqual(rights.needs(*command), None if wanted is None else group(wanted))

    def test_the_words_of_a_command(self):
        for line, wanted in (
                ("/ip address print", ("ip/address", "print")), ("/ip/address/add address=192.0.2.1/24", ("ip/address", "add")),
                ("/ip addr pr", ("ip/address", "print")), (":log info x", ("log", "info")), (":put 1", ("", "put")),
                ("/system reboot", ("system", "reboot")), ("/tool ping 192.0.2.1", ("tool", "ping"))):
            with self.subTest(line=line):
                self.assertEqual(rights.of(line.split())[:2], wanted)


class Accounts(Account):
    def test_what_the_groups_may_do(self):
        commands = {"read": ("ip/address", "print"), "write": ("ip/address", "add"), "policy": ("user", "add"), "test": ("tool", "ping"),
                    "sniff": ("tool/sniffer", "print"), "reboot": ("system", "reboot"), "password": ("", "password")}
        reading = {"read", "test", "sniff", "reboot", "password"}
        for name, held in (("admin", set(commands)), ("anna", set(commands)), ("wally", reading | {"write"}), ("rita", reading),
                           ("tess", {"test"}), ("lost", set()), ("nobody-knows", set()), (accounts.GROUPS, set())):
            with self.subTest(name=name):
                self.assertEqual({right for right, command in commands.items() if self.may(*command, name=name)}, held)

    def test_unknown_commands_need_every_policy(self):
        self.assertTrue(self.may("ip/address", "frobnicate", name="anna"))
        self.assertFalse(self.may("ip/address", "frobnicate", name="wally"))

    def test_a_process_has_the_account_it_was_started_for(self):
        os.environ[accounts.ACCOUNT_ENV] = "rita"
        with accounts.router_work():
            self.assertEqual((accounts.acting(), accounts.account()), (accounts.ADMIN, {accounts.ACCOUNT_ENV: accounts.ADMIN}))
        self.assertFalse(self.may("ip/address", "add"))

    def test_a_server_has_no_rights_of_its_own(self):
        os.environ[accounts.ACCOUNT_ENV] = "anna"
        with patch.object(accounts, "SERVER_PID", [0]):
            accounts.serving()
            self.assertNotIn(accounts.ACCOUNT_ENV, os.environ)
            self.act("wally")
            self.assertEqual((accounts.acting(), self.may("ip/address", "add")), ("wally", True))
            found = []
            for account in ("wally", None):
                self.act(account)
                # A thread that nobody gave the account of its request.
                thread = threading.Thread(target=lambda: found.append((
                    accounts.ACTING.set(None), accounts.acting(), self.may("ip/address", "print"), accounts.trusted(), accounts.account())[1:]))
                thread.start()
                thread.join()
            self.assertEqual(found, [(accounts.NOBODY, False, False, {accounts.ACCOUNT_ENV: accounts.NOBODY})] * 2)
            # The helper that starts commands is a copy of the server.
            accounts.SERVER_PID[0] += 1
            self.assertEqual(accounts.acting(), "admin")

    def test_no_account_can_be_called_like_one_of_the_router(self):
        for name in (accounts.NOBODY, accounts.MONITOR, accounts.GROUPS):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "Use a name"):
                accounts.change_user("add", {"name": name}, None)
        self.act(accounts.MONITOR)
        self.assertEqual((self.may("system/identity", "print"), self.may("system/identity", "set"), self.may("tool", "ping")), (True, False, False))


class Seats(Account):
    def setUp(self):
        super().setUp()
        winbox()
        data = json.loads(self.users.read_text())
        data["far"], data["off"] = {"address": "192.0.2.0/24"}, {"disabled": True}
        for name, record in data.items():
            if name != accounts.GROUPS:
                record.update(openros_accounts.verifier(name, SECRET, "11" * 16))
        data[accounts.GROUPS][0]["policy"].append("api")
        self.data = data
        self.save()
        import openros_management as management
        self.enterContext(patch.object(management, "account_revision", lambda: self.revision))
        self.enterContext(patch.object(management, "verify_password", lambda name, word: (name, word) == ("root", "mock")))
        self.revision = b"one"

    def save(self):
        self.users.write_text(json.dumps(self.data))

    def sit(self, name, password=SECRET, policy="api", address="127.0.0.1"):
        return sign_in.seat(name, password, address, policy)

    def test_who_gets_one(self):
        self.assertEqual([self.sit(name, "mock").name for name in ("admin", "root")], ["admin", "admin"])
        for name in ("anna", "wally", "rita", "tess"):
            self.assertEqual(self.sit(name).name, name)
        self.assertEqual(self.sit("far", address="192.0.2.7").name, "far")
        for name, password, policy in (
                ("admin", SECRET, "api"), ("admin", "", "api"), ("admin", None, "api"), ("anna", "mock", "api"), ("anna", "", "api"),
                ("anna", None, "api"), ("tess", SECRET, "rest-api"), ("tess", SECRET, "web"), ("far", SECRET, "api"), ("off", SECRET, "api"),
                ("lost", SECRET, "api"), ("nobody", SECRET, "api"), (accounts.GROUPS, SECRET, "api"), ("", SECRET, "api"), (None, None, "api"),
                (accounts.NOBODY, SECRET, "api"), (accounts.MONITOR, SECRET, "api")):
            with self.subTest(name=name, password=password, policy=policy):
                self.assertIsNone(self.sit(name, password, policy))
        self.revision = None
        self.assertIsNone(self.sit("admin", "mock"))

    def test_an_unknown_name_takes_the_same_work(self):
        real, asked = openros_accounts.verifier, []
        with patch.object(openros_accounts, "verifier", lambda *args: (asked.append(args[0]), real(*args))[1]):
            for name in ("nobody", "anna", "off", "far"):
                self.sit(name, "wrong")
        self.assertEqual(asked, ["nobody", "anna", "off", "far"])

    def test_how_long_it_lasts(self):
        seats = {name: self.sit(name, "mock" if name == "admin" else SECRET) for name in ("admin", "anna", "wally", "rita", "tess")}
        self.assertTrue(all(seat.lasts() for seat in seats.values()))
        self.data["anna"].update(openros_accounts.verifier("anna", "another password", "22" * 16))
        self.data["wally"]["disabled"] = True
        self.data["rita"]["address"] = "192.0.2.0/24"
        self.data[accounts.GROUPS][0]["policy"].remove("api")
        self.save()
        self.assertEqual({name for name, seat in seats.items() if seat.lasts()}, {"admin"})
        self.assertTrue(seats["rita"].lasts("192.0.2.7"))
        self.revision = b"two"
        self.assertFalse(seats["admin"].lasts())


class Scripts(Account):
    def setUp(self):
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for name in ("STORE", "RUNTIME"):
            if hasattr(scripts, name):
                self.enterContext(patch.object(scripts, name, Path(folder.name) / getattr(scripts, name).name))

    def test_what_is_typed_has_the_rights_of_the_group(self):
        said = []
        self.act("rita")
        scripts.evaluate(":put 1", output=said.append)
        self.assertEqual(said, ["1"])
        for line in ("/ip address add address=192.0.2.1/24 interface=lo", "/user add name=x group=full password=" + "x" * 16,
                     ":do { /system identity set name=x } on-error={ :error \"it was: not enough permissions\" }",
                     ":local f [:parse \"/system identity set name=x\"]; $f", "/system script add name=x source=\"\"",
                     "/certificate add name=x", "/undo"):
            with self.subTest(line=line), self.assertRaisesRegex(ValueError, "not enough permissions"):
                scripts.evaluate(line, output=said.append)
        scripts.evaluate(":put [:execute {/system identity set name=x} as-string]", output=said.append)
        self.assertRegex(said[-1], "not enough permissions")
        self.act("tess")
        for line in ("/ip address print", ":put [/system identity get name]", "/export", ":put [/ip address find]", "/log print"):
            with self.subTest(line=line), self.assertRaisesRegex(ValueError, "not enough permissions"):
                scripts.evaluate(line, output=said.append)


if __name__ == "__main__":
    unittest.main()
