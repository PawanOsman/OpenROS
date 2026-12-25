# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What each group of WinBox users may do, in every window there is."""
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

BIN = Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"
sys.path.insert(0, str(BIN))
import openros_accounts  # noqa: E402
import openros_sections as sections  # noqa: E402
import openros_site  # noqa: E402
import openros_system_accounts as accounts  # noqa: E402
import openros_winbox_forms as forms  # noqa: E402
from openros_winbox_codec import M2, T_DWORD as U, T_STRING as S  # noqa: E402
from openros_winbox_objects import SUBSCRIBE, TABLES  # noqa: E402

CHANGES = (forms.ADD, forms.SET, forms.REMOVE, forms.MOVE, forms.ITEM_SET)
READS = (forms.GET, forms.LIST, forms.ITEM_GET, SUBSCRIBE)


def server():
    loader = importlib.machinery.SourceFileLoader("openros_winbox_under_test", str(BIN / "openros-winbox"))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def walk(node):
    for child in forms.children(node):
        yield child
        yield from walk(child)


class Accounts(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.file = Path(folder.name) / "users.json"
        self.save({"admin": {}, "reader": {"group": "read"}, "writer": {"group": "write"}, "chief": {"group": "full"},
                   "old": {"salt": "00", "xg": "00"}, "lost": {"group": "gone"}, "own": {"group": "helpdesk"},
                   accounts.GROUPS: [{"id": 4, "name": "helpdesk", "policy": ["read", "winbox"]}]})
        for target, value in ((openros_accounts, self.file), (accounts, self.file)):
            self.enterContext(patch.object(target, "USERS", value))
        self.enterContext(patch.object(accounts, "LOGINS", Path(folder.name) / "logins.json"))
        self.enterContext(patch.object(accounts, "SESSIONS", {}))
        self.enterContext(patch.object(accounts, "PRESENT", Path(folder.name) / "sessions"))
        accounts.ACTING.set(None)
        self.addCleanup(accounts.ACTING.set, None)

    def save(self, data):
        self.file.write_text(json.dumps(data))

    def refused(self, name, path, cmd, msg=None):
        return accounts.refusal(name, "192.0.2.1", list(path), cmd, msg or M2())

    def paths(self):
        return sorted(set(TABLES) | set(forms.tables()))

    def test_a_reader_starts_no_command_that_is_not_marked(self):
        seen = 0
        for path, pages in forms.tables().items():
            for page in pages:
                for cmd, what in page.get("_live", {}).items():
                    if what != "start" and page["startcmd"] != forms.NONE:
                        continue
                    seen += 1
                    msg = M2()
                    if spot := next(iter(forms.identifiers(page["request"])), None):
                        # What tells a command from a button of a settings tab with the same number.
                        msg.add(*spot, "" if spot[0] == S else [] if spot[0] & 0x80000000 else 0)
                    refusal = self.refused("reader", path, cmd, msg)
                    with self.subTest(path=path, title=page.get("title")):
                        if set(page.get("_needs", ("write",))) <= accounts.BUILT_IN["read"][1]:
                            self.assertIsNone(refusal)
                        else:
                            self.assertIn("write", refusal or "")
        self.assertGreater(seen, 10)

    def test_a_reader_changes_nothing(self):
        for path in self.paths():
            for cmd in CHANGES:
                if path != (120,) and path != (76,):
                    self.assertIn("write", self.refused("reader", path, cmd) or "", (path, hex(cmd)))
            for cmd, button in {cmd: button for page in forms.tables().get(path, ()) for cmd, button in page["_run"].items()}.items():
                if (path, cmd) not in (((13, 1), 3), ((24,), 5), ((24,), 6)):
                    self.assertTrue(self.refused("reader", path, cmd), (path, hex(cmd)))

    def test_a_writer_cannot_reach_users_keys_scripts_certificates_and_backups(self):
        for path in self.paths():
            private = path[0] in (8, 13, 19, 48, 67, 123)
            for cmd in CHANGES if path != (48, 5) else ():
                refusal = self.refused("writer", path, cmd)
                if private:
                    self.assertIn("policy", refusal or "", (path, hex(cmd)))
        self.assertIsNone(self.refused("writer", (20, 1), forms.ADD))
        self.assertIn("policy", self.refused("writer", (27, 53), 0x1A5))

    def test_the_server_asks_before_it_answers(self):
        """The hook in openros-winbox: at the login, before every request, and while windows are open."""
        winbox = server()
        session = object.__new__(winbox.WinBoxSession)
        session.addr, session.users_path, session.username = ("192.0.2.1", 1), self.file, "reader"
        session.users, session.rights = json.loads(self.file.read_text()), accounts.granted("reader")
        request = M2().add(winbox.T_DWORD_ARRAY, winbox.SYS_TO, [24]).add(U, winbox.SYS_CMD, 7).add(U, winbox.SYS_REQID, 3)
        reply = session.dispatch(request)
        self.assertEqual((reply.get(winbox.SYS_ERRNO), reply.get(winbox.SYS_REQID)), (0xFE0009, 3))
        self.assertIn("policy", reply.get(winbox.SYS_ERRSTR))
        self.assertTrue(session.unchanged())
        self.save({**session.users, "reader": {"group": "own"}})
        self.assertFalse(session.unchanged())
        session.username, session.rights = "own", accounts.granted("own")
        self.assertTrue(session.unchanged())
        self.save({**session.users, accounts.GROUPS: [{"id": 4, "name": "helpdesk", "policy": ["winbox"]}]})
        self.assertFalse(session.unchanged())

    def test_signing_in_opens_no_other_command(self):
        self.save({"none": {"group": "helpdesk"}, accounts.GROUPS: [{"id": 4, "name": "helpdesk", "policy": ["winbox"]}]})
        for path, asked in (((120,), 5), ((48, 5), forms.ITEM_GET), ((13, 4), 7)):
            self.assertIsNone(self.refused("none", path, asked))
            for cmd in (forms.SET, forms.ITEM_SET, forms.ADD, 1, 3, 99):
                self.assertIsNotNone(self.refused("none", path, cmd), (path, cmd))

    def test_only_full_access_gets_a_program_for_another_router(self):
        # In a terminal of this router each command asks for its own rights.
        for name in ("reader", "writer", "own", "lost", "admin", "chief", "old"):
            for cmd in (0xA0065, 0xA0066):
                self.assertIsNone(self.refused(name, (76,), cmd), (name, hex(cmd)))
                self.assertEqual(accounts.acting(), name)
        for kind in (1, 2, 3, 99):
            for name in ("reader", "writer", "own", "lost", "nobody"):
                self.assertIn("policy", self.refused(name, (76,), 0xA0065, M2().add(U, 8, kind)))
            for name in ("admin", "chief", "old"):
                self.assertIsNone(self.refused(name, (76,), 0xA0065, M2().add(U, 8, kind)))

    def test_restarting_takes_its_own_policy(self):
        self.save({"operator": {"group": "ops"}, "reader": {"group": "read"},
                   accounts.GROUPS: [{"id": 4, "name": "ops", "policy": ["read", "write", "test", "winbox"]}]})
        for path, cmd in (((24,), 5), ((24,), 6), ((24, 24), 5)):
            self.assertIn("reboot", self.refused("operator", path, cmd))
        self.assertIsNone(self.refused("reader", (24,), 5))
        self.assertIn("write", self.refused("reader", (24, 24), 5))

    def test_a_changed_group_counts_from_the_next_request(self):
        self.assertIn("write", self.refused("own", (20, 1), forms.ADD))
        data = json.loads(self.file.read_text())
        data[accounts.GROUPS][0]["policy"].append("write")
        self.save(data)
        self.assertIsNone(self.refused("own", (20, 1), forms.ADD))
        data["own"]["group"] = "read"
        self.save(data)
        self.assertIn("write", self.refused("own", (20, 1), forms.ADD))
        data.pop("own")
        self.save(data)
        self.assertIn("read", self.refused("own", (20, 1), forms.LIST))

    def test_an_account_from_before_groups_keeps_full_access(self):
        self.assertEqual(accounts.granted("old"), accounts.ALL)
        self.assertTrue(accounts.admitted("old", {"salt": "00", "xg": "00"}, "192.0.2.1"))
        self.assertEqual(accounts.granted("lost"), frozenset())
        self.assertFalse(accounts.admitted("lost", {"group": "gone"}, "192.0.2.1"))
        self.save({"old": {"group": ""}, "odd": "text"})
        self.assertEqual(accounts.granted("old") | accounts.granted("odd") | accounts.granted("nobody"), frozenset())
        self.file.write_text("damaged")
        self.assertEqual(accounts.granted("old"), frozenset())

    def test_a_new_password_does_not_raise_the_rights_of_a_user(self):
        users = json.loads(self.file.read_text())
        users["reader"].update(address="192.0.2.0/24", comment="desk", expired=True)
        # The rules for passwords come from the settings of the router, not of this machine.
        with patch.object(openros_site.DB, "load", lambda: openros_site.DB.empty()["tables"]):
            server().set_user_password(users, "reader", "a-long-new-password-1")
        self.assertEqual({key: users["reader"].get(key) for key in ("group", "address", "comment", "expired")},
                         {"group": "read", "address": "192.0.2.0/24", "comment": "desk", "expired": None})
        self.assertTrue(users["reader"]["salt"] and users["reader"]["xg"])
        self.save(users)
        self.assertIn("write", self.refused("reader", (20, 1), forms.ADD))

    def test_no_window_shows_a_secret(self):
        # The original shows the names of SNMP communities. The test below checks who sees them here.
        registry, shown = sections.registry(), {((34, 1), "Name"), ((34,), "Trap Community")}
        for path, pages in forms.tables().items():
            for page in pages:
                hidden = {f["key"] for f in registry.get(page["_menu"] or "", {}).get("fields", ()) if f.get("secret")}
                for node in walk(page):
                    if node["type"] in ("secret", "password"):
                        self.assertNotIn("_read", node, (path, node.get("name")))
                        continue
                    if (path, node.get("name")) in shown:
                        self.assertIn("_read", node)
                        shown.remove((path, node["name"]))
                        continue
                    self.assertFalse("_read" in node and node.get("_key") in hidden, (path, node.get("name")))
        self.assertFalse(shown)

    def test_a_community_is_shown_to_those_who_may_see_private_keys(self):
        import openros_scripts
        import openros_snmp
        users = json.loads(self.file.read_text())
        users[accounts.GROUPS] = [*users.get(accounts.GROUPS, []),
                                  {"id": 32, "name": "blind", "policy": sorted(accounts.EVERY - {"policy"})}]
        users.update({"seeing": {"group": "full"}, "blind": {"group": "blind"}, "changing": {"group": "write"}})
        self.save(users)
        self.enterContext(patch.object(openros_snmp, "names", lambda: {"*1": "a-long-community-name", "trap-community": "public"}))
        readers = {(path, node["name"]): node["_read"] for path in ((34,), (34, 1)) for page in forms.tables()[path]
                   for node in walk(page) if node.get("name") in ("Name", "Trap Community") and "_read" in node}
        self.assertEqual(readers.keys(), {((34, 1), "Name"), ((34,), "Trap Community")})

        def seen(name, stack=()):
            user, job = accounts.ACTING.set(name), openros_scripts.CURRENT.set(stack)
            try:
                return readers[(34, 1), "Name"]({".id": "*1"}), readers[(34,), "Trap Community"]({".id": "*1"})
            finally:
                openros_scripts.CURRENT.reset(job)
                accounts.ACTING.reset(user)

        self.assertEqual(seen("seeing"), ("a-long-community-name", "public"))
        for name in ("blind", "reader", "changing", "unknown"):
            self.assertEqual(seen(name), ("", ""), name)
        # A script does not see more than its own rights allow.
        self.assertEqual(seen("seeing", ({"policy": "read,write"},)), ("", ""))
        self.assertEqual(seen("seeing", ({"policy": openros_scripts.DEFAULT_POLICY},))[0], "a-long-community-name")

    def test_sessions_without_a_connection(self):
        accounts.PRESENT.mkdir()
        self.enterContext(patch.dict(accounts.VISITS, clear=True))
        self.enterContext(patch.object(accounts, "_shells", lambda: []))
        file = accounts.visit("one", "rest-api", "admin", "192.0.2.7", 600)
        self.assertEqual(accounts.visit("one", "rest-api", "admin", "192.0.2.7", 600), file)
        accounts.visit("two", "web", "admin", "192.0.2.8", 600)
        rows = accounts.active()
        self.assertEqual([(row["via"], row["address"]) for row in rows], [("rest-api", "192.0.2.7"), ("web", "192.0.2.8")])
        # One that was ended on the list is refused once, and what comes after that is a new one.
        accounts.end_session("remove", {}, rows[0])
        self.assertIs(accounts.visit("one", "rest-api", "admin", "192.0.2.7", 600), False)
        self.assertNotEqual(accounts.visit("one", "rest-api", "admin", "192.0.2.7", 600), file)
        accounts.leave("one")
        self.assertEqual([row["via"] for row in accounts.active()], ["web"])
        with patch.object(accounts.time, "clock_gettime", return_value=accounts.time.clock_gettime(accounts.time.CLOCK_BOOTTIME) + 601):
            self.assertEqual(accounts.active(), [])

    def test_the_way_a_command_came_in(self):
        accounts.PRESENT.mkdir()
        self.enterContext(patch.dict(accounts.VISITS, clear=True))
        self.enterContext(patch.dict(accounts.os.environ))
        for name in ("SSH_CONNECTION", accounts.SESSION_ENV):
            accounts.os.environ.pop(name, None)
        self.assertEqual(accounts.origin(), {"owner": "admin", "trace": "console:admin", "session": None})
        token = accounts.SESSION.set(accounts.visit("one", "rest-api", "admin", "192.0.2.7", 600))
        found, given = accounts.origin(), accounts.environment()
        accounts.SESSION.reset(token)
        self.assertEqual((found["owner"], found["trace"]), ("admin", "api:admin@192.0.2.7"))
        # A command that runs in a process of its own is told, and nothing else names a session.
        accounts.os.environ.update(given)
        self.assertEqual(accounts.origin(), found)
        accounts.os.environ[accounts.SESSION_ENV] = "../users.json"
        self.assertIsNone(accounts.current())
        accounts.os.environ["SSH_CONNECTION"] = "192.0.2.9 4000 192.0.2.1 22"
        self.assertEqual(accounts.origin()["trace"], "ssh:admin@192.0.2.9")

    def test_when_an_unused_terminal_ends(self):
        self.save({"admin": {}, "one": {"inactivity-policy": "logout", "inactivity-timeout": "1h30m"},
                   "two": {"inactivity-policy": "lockscreen"}, "three": {"inactivity-policy": "lockscreen", "salt": "00"}})
        self.assertEqual([accounts.idle(name) for name in ("admin", "one", "two", "three", "nobody")],
                         [None, ("logout", 5400), None, ("lockscreen", 600), None])


if __name__ == "__main__":
    unittest.main()
