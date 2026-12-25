# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The WinBox menu, file names, file transfers and terminals to other routers. No system commands."""
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_files as store
import openros_storage as storage
import openros_system_accounts as accounts
import openros_winbox_forms as forms
import openros_winbox_shell_files as files
import openros_winbox_shell_menu as menu
import openros_winbox_shell_session as session
from openros_winbox_codec import M2, STD_ID, SYS_CMD, SYS_ERRSTR, T_BOOL as B, T_DWORD as U, T_MESSAGE as MSG, \
    T_MESSAGE_ARRAY as ARRAY, T_RAW as RAW, T_STRING as S
from openros_winbox_objects import number


class Menu(unittest.TestCase):
    def arrange(self, *windows):
        return menu.arrange([{"name": name, "title": name, "group": group, "c": [], **more} if group else
                             {"name": name, "title": name, "c": [], **more} for group, name, more in windows])

    def test_entries_come_in_the_order_of_the_menu(self):
        shown = self.arrange(("", "Log", {}), ("System", "Clock", {}), ("", "Interfaces", {}), ("", "Quick Set", {}),
                             ("", "Make Supout.rif", {}), ("IP", "Addresses", {"icon": 99}))
        self.assertEqual([window["name"] for window in shown],
                         ["Quick Set", "Interfaces", "Addresses", "Clock", "Log", "Make Supout.rif"])
        self.assertEqual((shown[2]["groupIcon"], shown[2].get("icon")), (6, None))

    def test_conditions_and_hidden_entries(self):
        shown = {window["name"]: window for window in self.arrange(
            ("", "About", {}), ("IP", "Cloud", {}), ("Switch", "Ports", {}), ("Switch", "Rule", {"pred": "own"}))}
        self.assertEqual(shown["About"]["nonpublic"], 1)
        self.assertEqual([shown[name].get("pred") for name in ("About", "Cloud", "Ports", "Rule")],
                         [None, menu.NOT_PC, menu.feature(34, 42), "own"])

    def test_a_window_without_a_name_keeps_its_caption(self):
        window, = self.arrange(("", "6to4", {"_unnamed": 1}))
        self.assertEqual((window["title"], "name" in window), ("6to4", False))


class Names(unittest.TestCase):
    def test_a_file_is_found_by_its_name_and_the_answer_has_no_number(self):
        names, ident = session.FileNames(), number(store._id("file", "a.txt"))
        request = names.incoming(M2().add(MSG, session.FILE_ID, M2().add(S, session.FILE_NAME, b"a.txt")))
        self.assertEqual((request.get(STD_ID), request.has(session.FILE_ID)), (ident, False))
        reply = names.outgoing(M2().add(ARRAY, session.OBJECTS, [M2().add(U, STD_ID, ident).add(S, 1, "a.txt")]), session.FILES)
        row, = reply.get(session.OBJECTS)
        self.assertEqual((row.has(STD_ID), row.get(session.FILE_ID).get(session.FILE_NAME)), (False, "a.txt"))
        gone = names.outgoing(M2().add(ARRAY, session.OBJECTS, [M2().add(U, STD_ID, ident).add(U, 0xFE0013, 1)]), session.FILES)
        row, = gone.get(session.OBJECTS)
        self.assertEqual((row.has(STD_ID), row.get(0xFE0013), row.get(session.FILE_ID).get(session.FILE_NAME)), (False, 1, "a.txt"))

    def test_the_older_table_keeps_numbers(self):
        reply = session.FileNames().outgoing(M2().add(ARRAY, session.OBJECTS, [M2().add(U, STD_ID, 5).add(S, 1, "a")]),
                                             session.OLD_FILES)
        row, = reply.get(session.OBJECTS)
        self.assertEqual((row.get(STD_ID), row.get(session.FILE_NAME), row.has(session.FILE_ID)), (5, "a", False))


class Transfer(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.saved = {}
        for target, name, value in ((storage, "RW", root), (store, "save", self.saved.__setitem__)):
            replaced = patch.object(target, name, value)
            replaced.start()
            self.addCleanup(replaced.stop)
        self.root, self.transfers = root, session.Transfers()

    def ask(self, cmd, message):
        reply = M2()
        self.assertTrue(self.transfers.handle(cmd, message, reply))
        return reply

    def test_an_upload_arrives_whole_and_closes_with_its_last_block(self):
        handle = self.ask(session.OPEN_WRITE, M2().add(S, 1, b"a.bin")).get(STD_ID)
        self.ask(session.WRITE, M2().add(U, STD_ID, handle).add(RAW, 3, b"\0one"))
        self.assertEqual(self.saved, {})
        self.ask(session.WRITE, M2().add(U, STD_ID, handle).add(RAW, 3, b"two").add(B, 4, True))
        self.assertEqual(self.saved, {"a.bin": b"\0onetwo"})
        self.assertEqual(self.ask(session.WRITE, M2().add(U, STD_ID, handle)).get(SYS_ERRSTR), "unknown session id")

    def test_names_that_leave_the_directory_are_refused(self):
        for name in (b"../a", b"a/../b", b"/../etc/passwd", b"a/b.backup", b".backup", b"a b.backup", b"x.rif"):
            with self.subTest(name=name):
                reply = self.ask(session.OPEN_WRITE, M2().add(S, 1, name))
                self.assertTrue(reply.has(SYS_ERRSTR))
        self.assertTrue(self.ask(session.OPEN_READ, M2().add(S, 1, b"../x.backup")).has(SYS_ERRSTR))
        self.assertFalse(self.transfers.open)

    def test_only_a_backup_is_kept_as_one(self):
        with self.assertRaisesRegex(ValueError, "not an OpenROS backup"):
            files.save("a.backup", b"text")
        files.save("a.backup", storage.MAGIC + b"data")
        self.assertEqual(files.load("a.backup"), storage.MAGIC + b"data")

    def test_the_files_of_the_client_stay_open_to_everyone(self):
        needs = session.transfer_needs
        self.assertEqual(needs(7, M2().add(S, 1, b"list")), set())
        self.assertEqual(needs(session.READ, M2().add(U, STD_ID, 3)), set())
        self.assertEqual(needs(session.READ, M2().add(U, STD_ID, session.FIRST_HANDLE)), {"read"})
        self.assertEqual(needs(session.OPEN_READ, M2().add(S, 1, b"a.txt")), {"read"})
        self.assertEqual(needs(session.OPEN_READ, M2().add(S, 1, b"home.OVPN")), {"read", "policy"})
        self.assertEqual(needs(session.OPEN_WRITE, M2().add(S, 1, b"a.backup")), {"write", "policy"})

    def test_a_private_file_keeps_its_suffix_without_the_policy(self):
        with patch.object(accounts, "granted", lambda name: {"read", "write"}), patch.object(store, "change") as change:
            with self.assertRaisesRegex(ValueError, "policy"):
                files.change("set", {"name": "a.txt"}, {"name": "home.ovpn"})
            files.change("set", {"name": "b.txt"}, {"name": "a.txt"})
        change.assert_called_once_with("file", "set", {"name": "a.txt", "new-name": "b.txt"})


class History(unittest.TestCase):
    def test_a_change_is_named_after_its_menu_or_its_window(self):
        self.assertEqual(session.place((13, 1)), "user")
        self.assertEqual(session.place((72, 4)), "System/Packages/Mirror")
        self.assertIsNone(session.place((250, 250)))

    def test_rows_say_which_rights_a_change_takes_and_how_it_is_undone(self):
        undo, redo = ["/ip address remove *1"], ["/ip address add address=192.0.2.1/24 comment=\"a, b\"", "/ip address enable *1"]
        row = {".id": "*1", "time": "2026-12-24 10:00:00", "action": "set", "via": "winbox", "trace": "", "undoable": True, "redoable": False,
               "floating-undo": False, "undo": undo, "redo": redo}
        with patch("openros_admin.read", return_value=[{**row, "menu": "user"}, {**row, ".id": "*2", "menu": "ip/address", "floating-undo": True}]):
            shown = [record.fields for record in forms.records((17,))]
        self.assertEqual([fields.get(5) for fields in shown], [0x180, 0x80])
        self.assertEqual([(fields.get(4), fields.get(9), fields.get(10)) for fields in shown], [(1, redo, undo), (5, redo, undo)])


class NoUpdateServer(unittest.TestCase):
    def test_a_choice_about_the_missing_server_is_refused(self):
        for path, number, value in (((24, 24), 13, 0), ((24, 24), 10, 2), ((72, 4), 0xCB, 600)):
            with self.assertRaisesRegex(ValueError, "OpenROS"):
                forms.handle(path, forms.ITEM_SET, M2().add(U, number, value), M2())


class Away(unittest.TestCase):
    """Backups on a paired router, with the menu behind them replaced."""

    def setUp(self):
        self.links = [{"name": "home", "connect-to": "10.0.0.2", "disabled": "false"}]
        self.slots, self.calls = [{".id": "*1", "name": "old", "download-name": "old-2.backup"}], []
        self.refused = False

        def execute(path, attrs):
            menu, _, verb = path.rpartition("/")
            if verb == "print":
                return (self.links if menu == files.LINKS else self.slots), None
            self.calls.append((verb, attrs))
            if verb == "upload" and self.refused:
                raise ValueError("Peer declined this operation")
            if verb == "add":
                self.slots.append({".id": "*2", **attrs})
                return [], self.slots[-1]
            return [], None
        for target, name, value in ((files, "_execute", execute), (storage, "backup", lambda *given: self.calls.append(given)),
                                    (storage, "status", lambda: {"persistent": True})):
            replaced = patch.object(target, name, value)
            replaced.start()
            self.addCleanup(replaced.stop)

    @staticmethod
    def task(**attrs):
        return SimpleNamespace(attrs=attrs, answer={})

    def test_a_new_backup_is_made_sent_and_takes_the_place_of_another(self):
        task = self.task(action="create-and-upload", name="new", password="a password", replace="old")
        files.send_away(task)
        self.assertEqual(self.calls, [("save", "new", "a password"), ("add", {"name": "new", "connection": "home"}),
                                      ("upload", {".id": "*2", "secret-download-key": "a password"}), ("remove", {".id": "*1"})])
        self.assertIn("uploaded", task.answer["status"])

    def test_an_upload_needs_a_link_and_a_password(self):
        with self.assertRaisesRegex(ValueError, "password"):
            files.send_away(self.task(action="create-and-upload"))
        self.links[0]["disabled"] = "true"
        with self.assertRaisesRegex(ValueError, "connection"):
            files.send_away(self.task(action="upload", file="old.backup"))
        self.assertEqual(self.calls, [])

    def test_a_refused_upload_leaves_no_entry_and_keeps_the_replaced_one(self):
        self.refused = True
        with self.assertRaisesRegex(ValueError, "declined"):
            files.send_away(self.task(action="upload", file="new.backup", replace="old"))
        self.assertEqual(self.calls[-1], ("remove", {".id": "*2"}))

    def test_a_download_can_be_loaded_at_once(self):
        ident = str(number("*1"))
        self.assertFalse(files.fetch_back(self.task(id=ident, action="download")))
        self.assertTrue(files.fetch_back(self.task(id=ident, action="download-and-apply", password="a password")))
        self.assertEqual(self.calls[-1], ("load", "old-2.backup", "a password"))


class Terminals(unittest.TestCase):
    def test_command_lines(self):
        self.assertEqual(session.client_command(session.TELNET, "192.0.2.1"), ["busybox", "telnet", "192.0.2.1", "23"])
        self.assertEqual(session.client_command(session.TELNET, "fe80::1%ether1 2323")[2:], ["fe80::1%ether1", "2323"])
        command = session.client_command(session.SSH, "192.0.2.1 -p 2200", "me")
        self.assertEqual(command[-6:], ["-l", "me", "-p", "2200", "--", "192.0.2.1"])

    def test_nothing_but_an_address_reaches_the_client(self):
        for kind, host, user in ((session.SSH, "-oProxyCommand=id", ""), (session.SSH, "192.0.2.1;id", ""), (session.SSH, "", ""),
                                 (session.SSH, "192.0.2.1", "-x"), (session.TELNET, "192.0.2.1 99999", ""),
                                 (session.TELNET, "192.0.2.1%eth0", ""), (session.TELNET, "224.0.0.1", ""),
                                 (session.MAC_TELNET, "00:00:5e:00:53:01", ""), (9, "192.0.2.1", "")):
            with self.subTest(kind=kind, host=host, user=user), self.assertRaises(ValueError):
                session.client_command(kind, host, user)

    def test_a_local_terminal_is_left_to_the_console(self):
        self.assertFalse(session.connect(None, M2().add(U, SYS_CMD, session.MEPTY_LOGIN).add(U, 8, 0), M2()))
        self.assertFalse(session.connect(None, M2().add(U, SYS_CMD, 0x0A0067).add(U, 8, 1), M2()))


class FileNames(unittest.TestCase):
    def test_underscores_when_they_are_asked_for(self):
        import openros_files as files
        import openros_presentation as presentation
        for wanted, given, name in ((False, "my file (1).txt", "my file (1).txt"), (True, "my file (1).txt", "my_file__1_.txt"),
                                    (True, "disk/a b/.hidden", "disk/a_b/_hidden"), (True, "plain-name_1.txt", "plain-name_1.txt")):
            with patch.object(presentation, "setting", return_value=wanted):
                self.assertEqual(files.sanitized(given), name)
        self.assertIsNone(files.sanitized(None))


if __name__ == "__main__":
    unittest.main()
