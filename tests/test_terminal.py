# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox line editing and per-connection session state without network access."""
import contextlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_terminal as term


class SafeMode:
    """What the router remembers about who has Safe Mode, without its snapshot."""

    def __init__(self, test):
        self.held, self.did = None, []
        for name in ("status", "holder", "begin", "commit", "rollback"):
            test.enterContext(patch.object(term.safe, name, getattr(self, name)))

    def status(self, token=None):
        return {"active": bool(self.held), "owned": bool(self.held) and self.held["token"] == token, "reboot_required": False}

    def holder(self):
        return self.held and {key: self.held[key] for key in ("id", "user", "owner")}

    def begin(self, token, by=None, otherwise="abort"):
        if self.held and otherwise == "abort":
            raise ValueError("Safe Mode already active")
        via, user = by or ("console", "admin")
        self.held = {"token": token, "id": len(self.did) + 70000, "user": user, "owner": via}
        self.did.append("take" if otherwise == "abort" else otherwise)

    def end(self, verb, token, lease):
        if not self.held or token != self.held["token"] and lease != self.held["id"]:
            raise ValueError("Safe Mode is not owned by this session")
        self.held = None
        self.did.append(verb)

    def commit(self, token, lease=None):
        self.end("commit", token, lease)

    def rollback(self, token, lease=None):
        self.end("rollback", token, lease)


class TerminalTest(unittest.TestCase):
    def setUp(self):
        self.conn = term.Channels()
        self.window = term.Terminal(self.conn, 11, [0, 20])
        self.conn.windows[11] = self.window

    def idle(self, policy):
        self.enterContext(patch.object(term.accounts, "idle", return_value=(policy, 60)))
        self.window.touched -= 61

    def test_an_unused_terminal_is_locked(self):
        w = self.window
        w.feed(b":put half")
        self.idle("lockscreen")
        with patch.object(term.accounts, "matches", lambda name, password: password == "a test word"):
            w.pulse()
            w.out.clear()
            w.feed(b"/system reboot\r")
            w.feed(b"a test word\r")
            self.assertEqual((w.locked, w.line), ("", ":put half"))
            self.assertNotIn(b"test word", w.out)
            w.wait = 0
            w.feed(b"a test word\r")
        self.assertIsNone(w.locked)
        self.assertIn(b":put half", w.out)

    def asks(self):
        """The router, with the commands that stop it or replace its settings. Nothing here does."""
        import openros_scripts as scripts
        from openros_system_commands import Sure
        did, folder = [], self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.multiple(scripts, STORE=Path(folder) / "scripts.json", RUNTIME=Path(folder) / "run"))
        real = scripts.command

        def command(words):
            path = "/".join(words[:-1] if "=" not in words[-1] else words[:-2]).strip("/")
            if words[0].strip("/").split("/")[0] not in ("system", "ip"):
                return real(words)
            if path == "ip/pool":
                did.append("pool")
                return None
            term.rights.check_words(words)
            verb = next(word for word in ("reboot", "shutdown", "load", "reset-configuration") if word in words)
            return Sure(lambda: did.append((verb, *[word for word in words if "=" in word])) or "It stops", f"Go on with {verb}?")
        command.look, command.properties = real.look, real.properties
        self.enterContext(patch.object(scripts, "command", command))
        self.enterContext(patch.object(term.scripts, "held", lambda _: contextlib.nullcontext()))
        return did

    def typed(self, text):
        self.window.out.clear()
        self.window.feed(text.encode())
        return self.window.out.decode()

    def test_a_command_that_stops_the_router_asks_first(self):
        did, w = self.asks(), self.window
        for line, verb in (("/system reboot", "reboot"), ("/system/shutdown", "shutdown"), ("/sys reb", "reboot"),
                           ("/system reset-configuration", "reset-configuration"),
                           ("/system reset-configuration no-defaults=yes", "reset-configuration"), ("/system backup load name=x", "load"),
                           ("/system backup load name=\"a[b;{c\"", "load")):
            for answer in ("n", "", "yess", "no", "Yes please", "\x03"):
                with self.subTest(line=line, answer=answer):
                    self.assertTrue(self.typed(line + "\r").endswith(f"Go on with {verb}? [y/N]: "), w.out)
                    self.assertTrue(self.typed(answer + "\r").endswith("] > "), w.out)
                    self.assertEqual((did, w.question, w.dialogue), ([], None, None))
            for answer in ("y", "YES"):
                with self.subTest(line=line, answer=answer):
                    self.typed(line + "\r")
                    said = self.typed(answer + "\r")
                    self.assertIn("It stops", said)
                    self.assertTrue(said.endswith("] > "))
                    self.assertEqual([done[0] for done in did], [verb])
                    did.clear()

    def test_the_question_in_a_menu_and_with_a_variable(self):
        did = self.asks()
        self.typed("/system\r")
        self.assertIn("[y/N]: ", self.typed("reboot\r"))
        self.typed("y\r")
        self.typed("/\r")
        self.typed(":global wbname kept\r")
        self.assertIn("[y/N]: ", self.typed("/system backup load name=$wbname\r"))
        self.typed("y\r")
        self.assertEqual(did, [("reboot",), ("load", "name=kept")])

    def test_no_answer_is_no(self):
        did = self.asks()
        self.typed("/system reboot\r")
        self.window.close()
        self.window.feed(b"y\r")
        self.conn.disconnect()
        self.assertEqual(did, [])

    def test_what_cannot_ask_does_not_run(self):
        did = self.asks()
        for line in (":do {/system reboot}", "/system; reboot", "/system reboot; :put 1", "/ip pool print; /system reboot", ":put [/system reboot]",
                     "{/system reboot}", ":if (true) do={/system reboot}", ":local f do={/system reboot}; $f", "/system backup load name=[/system reboot]",
                     ":foreach i in=1,2 do={/system shutdown}", "/system identity set name=[/system reboot]", "[/system reboot]",
                     ":do {/system reboot} on-error={:put caught}"):
            with self.subTest(line=line):
                said = self.typed(line + "\r")
                self.assertIn("caught" if "on-error" in line else "needs a line of its own", said)
                self.assertNotIn("y/N", said)
                self.assertTrue(said.endswith("] > "))
                self.typed("y\r")
                self.assertEqual([entry for entry in did if entry != "pool"], [])

    def test_the_rights_come_before_the_question_and_before_the_work(self):
        did = self.asks()
        self.enterContext(patch.object(term.accounts, "held", lambda name, data=None: held))
        term.accounts.ACTING.set("rita")
        self.addCleanup(term.accounts.ACTING.set, None)
        held = frozenset({"read", "write", "test"})
        said = self.typed("/system reboot\r")
        self.assertIn("not enough permissions", said)
        self.assertNotIn("y/N", said)
        held = frozenset({"read", "reboot"})
        for line in ("/system reboot", "/sys reb"):
            self.assertIn("[y/N]: ", self.typed(line + "\r"))
            self.assertIn("It stops", self.typed("y\r"))
        self.assertEqual(did, [("reboot",)] * 2)
        self.typed("/system reboot\r")
        held = frozenset({"read"})
        self.assertIn("not enough permissions", self.typed("y\r"))
        self.assertEqual(len(did), 2)

    def test_what_nobody_typed_is_not_asked(self):
        import openros_scripts as scripts
        did = self.asks()
        scripts.evaluate(scripts.Source({"name": "s", "source": "/system reboot", "policy": scripts.DEFAULT_POLICY, ".id": "*1"}), output=lambda _: None)
        self.assertEqual(did, [("reboot",)])

    def test_lock(self):
        w = self.window
        with patch.object(term.accounts, "matches", lambda name, password: password == "a test word"), \
                patch.object(term.accounts, "records", lambda: {w.user: {"salt": "00"}}):
            for typed in (b"/lock\r", b":lock\r", b"lock\r"):
                w.feed(typed + b":put seen\r")
                self.assertEqual(w.locked, "")
                self.assertNotIn(b"\r\nseen", w.out)
                w.wait = 0
                w.feed(b"a test word\r")
                self.assertIsNone(w.locked)
                self.assertEqual(w.line, "")
        # Nobody could open a terminal whose account has no password.
        w.out.clear()
        with patch.object(term.accounts, "records", lambda: {}):
            w.feed(b"/lock\r")
        self.assertIsNone(w.locked)
        self.assertIn(b"failure: this account has no password", w.out)

    def test_an_unused_terminal_is_closed(self):
        self.window.pulse()
        self.assertFalse(self.window.closed)
        self.window.looked = 0
        self.idle("logout")
        SafeMode(self)
        self.conn.transition(self.window.handle, "take")
        with patch.object(self.conn, "transition") as change:
            self.window.pulse()
        # As with a lost terminal, Safe Mode takes its changes back.
        change.assert_called_once_with(self.window.handle, "rollback")
        self.assertTrue(self.window.closed)

    def test_the_screen_of_a_task(self):
        w = self.window

        class Screen:
            closed = []

            def draw(self):
                return "output"

            def key(self, key):
                return {"b": "back", "q": "quit"}.get(key)

            def close(self, end):
                self.closed.append(end)
                return "Removed the task x" if end == "quit" else ""

        def evaluate(source, **_):
            w.place.wanted = 3
        with (patch.object(term.tasks, "View", lambda *_: Screen()), patch.object(term.scripts, "evaluate", evaluate),
              patch.object(term.safe, "consistent"), patch.object(term.safe, "status", return_value={"active": False})):
            for key in (b"b", b"q"):
                w.out.clear()
                w.feed(b":put 1\r")
                self.assertTrue(w.out.endswith(b"output"), w.out)
                w.feed(b"z" + key)
                self.assertIsNone(w.view)
        self.assertEqual(Screen.closed, ["back", "quit"])
        self.assertIn(b"Removed the task x", w.out)

    def test_input_across_packets_and_history(self):
        w = self.window
        w.feed(b"/ip addr\t\r")
        w.feed(b"\n")
        self.assertEqual(w.menu, "ip address")
        self.assertEqual(w.out.count(b"/ip/address> "), 1)
        w.feed(b"draf\xc3")
        w.feed(b"\xa9\x1b[")
        w.feed(b"A")
        self.assertEqual(w.line, "/ip address/")
        w.feed(b"\x1b[B")
        self.assertEqual(w.line, "drafé")
        w.feed(b"\x1b[D\x7f")
        self.assertEqual((w.line, w.cursor), ("draé", 3))

    def test_multiline_cancel_and_sensitive_history(self):
        w = self.window
        with patch.object(w, "execute") as run:
            w.feed(b":if (true) do={\r\n:put 12\x03")
            run.assert_not_called()
            self.assertEqual((w.partial, w.line), ("", ""))
            w.feed(b"/system script add name=t source={:put 1}\r")
            w.feed(b"/interface wireguard set 0 private-key=abc\r")
            w.feed(b':put "abc"\r\n')
            self.assertEqual(run.call_count, 3)
            self.assertEqual(w.history, [])

    def test_button_repaints_without_losing_edit(self):
        w = self.window
        w.feed(b"abcd\x1b[D")
        SafeMode(self)
        self.conn.transition("button", "take")
        self.assertTrue(w.out.endswith(b"] > abcd\x1b[1D"))
        self.conn.transition("button", "commit")
        w.feed(b"\x03/safe-mode take\r")
        w.feed(b"abcd\x1b[D")
        w.out.clear()
        w.repaint()
        self.assertTrue(w.out.endswith(b" <SAFE> abcd\x1b[1D"))
        w.out.clear()
        # The button ends what a terminal of the same connection took.
        self.conn.transition("button", "commit")
        self.assertTrue(w.out.endswith(b"] > abcd\x1b[1D"))
        self.assertNotIn(b"<SAFE>", w.out)

    def test_taking_the_safe_mode_of_another_session(self):
        safe, w, theirs = SafeMode(self), self.window, term.Channels(("api", "anna"))
        for answer, did, mine in ((b"d", [], False), (b"", [], False), (b"r", ["release"], True), (b"u", ["unroll"], True)):
            with self.subTest(answer=answer):
                safe.held = None
                theirs.transition("button", "take")
                safe.did.clear()
                w.out.clear()
                w.feed(b"\x18" + answer)
                self.assertIn(b"anna has it over api", w.out)
                self.assertEqual(safe.did, [])
                w.feed(b"\r")
                self.assertEqual((safe.did, self.conn.mode == w.handle, b"<SAFE>" in w.out), (did, mine, mine))
                self.assertEqual(theirs.mode is None, mine)
        # A command ends the Safe Mode of anybody.
        theirs.transition("button", "take", "release")
        w.feed(b"/safe-mode release\r")
        self.assertEqual((safe.did[-1], safe.held), ("commit", None))

    def ask(self, cmd, *fields, conn=None):
        msg = term.M2()
        for field in fields:
            msg.add(*field)
        return (conn or self.conn).handle([17], cmd, msg, term.M2())

    def test_the_buttons_of_winbox(self):
        safe, theirs = SafeMode(self), term.Channels(("winbox", "anna"))
        self.assertEqual(self.ask(term.HOLDER).items, [])
        lease = self.ask(term.TAKE).get(term.STD_ID)
        self.assertEqual(self.conn.mode, "button")
        told = self.ask(term.HOLDER, conn=theirs)
        self.assertEqual((told.get(term.STD_ID), told.get(0xFE0010)), (lease, "admin"))
        self.assertIn("another session", self.ask(term.TAKE, conn=theirs).get(term.SYS_ERRSTR))
        self.assertIn("has ended", self.ask(term.RELEASE, (term.U, term.STD_ID, lease + 1)).get(term.SYS_ERRSTR))
        # Whoever knows the lease may end it.
        self.assertIsNone(self.ask(term.UNROLL, (term.U, term.STD_ID, lease), conn=theirs).get(term.SYS_ERRSTR))
        self.assertEqual((safe.did, self.conn.mode), (["take", "rollback"], None))

    def test_the_buttons_for_undo_and_redo(self):
        import openros_journal as journal
        with patch.object(journal, "undo") as undo, patch.object(journal, "redo", side_effect=ValueError("nothing to redo")):
            self.assertIsNone(self.ask(term.UNDO).get(term.SYS_ERRSTR))
            self.assertEqual(self.ask(term.REDO).get(term.SYS_ERRSTR), "nothing to redo")
        undo.assert_called_once_with()
        entry = {"id": 0x21, "time": 1700000000, "menu": "ip/dns", "action": "DNS changed", "via": "api", "by": "admin", "safe": False,
                 "state": "done", "undo": [{"menu": "ip/dns", "verb": "set", "id": None, "words": ["cache-size=2048KiB"]}], "redo": [{"menu": "ip/dns", "verb": "set", "id": None, "words": ["cache-size=3000KiB"]}]}
        with patch.object(journal, "entries", return_value=[entry]):
            row = self.ask(term.NEXT_UNDO)
            self.assertEqual(self.ask(term.NEXT_REDO).get(term.SYS_ERRSTR), "nothing to redo")
        self.assertEqual((row.get(term.STD_ID), row.get(0xA)), (0x21, ["/ip dns set cache-size=2048KiB"]))

    def test_exit_commits_but_lost_window_rolls_back(self):
        safe = SafeMode(self)
        for command, outcome in ((b"/quit\r", "commit"), (b"\x04", "rollback")):
            with self.subTest(command=command):
                w = term.Terminal(self.conn, 11, [0, 20])
                w.feed(b"\x1b[14~" + command)
                self.assertTrue(w.closed)
                self.assertEqual((safe.did[-1], self.conn.mode), (outcome, None))

    def test_offsets_and_output_filtering(self):
        w = self.window
        w.say(term.display([{"private-key": "hidden", "name": "safe\x1b[2J", ".id": "*1"}]))
        self.assertNotIn(b"hidden", w.out)
        self.assertNotIn(b"\x1b", w.out)
        self.assertNotIn(b".id", w.out)
        w.emit("x" * 9000)
        original = bytes(w.out)
        events = list(self.conn.events())
        self.assertEqual([e.one(term.U, 3) for e in events], [0, 8192])
        self.assertEqual(b"".join(e.one(term.RAW, 2) for e in events), original)
        self.assertFalse(w.out)
        self.assertFalse(list(self.conn.events()))


if __name__ == "__main__":
    unittest.main()
