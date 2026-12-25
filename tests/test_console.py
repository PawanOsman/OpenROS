# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The commands of openros-console: its terminal, paging and Ctrl-C, with the helper and without it."""
import fcntl
from importlib.machinery import SourceFileLoader
import importlib.util
import json
import os
from pathlib import Path
import pty
import re
import select
import signal
import struct
import sys
import tempfile
import termios
import time
import unittest
from unittest.mock import patch

BIN = str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin")
sys.path.insert(0, BIN)

# The command that the console runs.
PROGRAM = """
import os, sys, time
do, rest = sys.argv[1], sys.argv[2:]
try:
    if do == "show":
        print([os.isatty(fd) for fd in range(3)], sys.stdout.line_buffering, os.environ.get("OPENROS_COLUMNS"),
              os.getpid() == os.getpgrp(), rest)
    elif do == "read":
        print(repr(sys.stdin.read()), rest)
    elif do == "ask":
        print("answer", input("? "))
    elif do == "rows":
        for number in range(int(rest[0])):
            print("row", number)
    elif do == "exit":
        sys.exit(int(rest[0]))
    elif do == "wait":
        print("waiting", flush=True)
        # Python acts on a Ctrl-C from just before a sleep only after it, so no sleep is long.
        for _ in range(600):
            time.sleep(0.1)
except KeyboardInterrupt:
    time.sleep(0.3)
    print("sum")
"""

# A console that runs the lines it is given and tells their status.
CONSOLE = """
import json, sys
from importlib.machinery import SourceFileLoader
import importlib.util
folder, program, helper, *lines = sys.argv[1:]
sys.path.insert(0, folder)
import openros_presentation, openros_spawn
loader = SourceFileLoader("console", folder + "/openros-console")
console = importlib.util.module_from_spec(importlib.util.spec_from_loader("console", loader))
loader.exec_module(console)
openros_spawn.PROGRAM = program
openros_spawn._preload = lambda: None
openros_spawn._signature = lambda: 1
openros_presentation.page_size = lambda: 4
if helper == "yes":
    openros_spawn.start()
for line in lines:
    print("status", console.run_cli(*json.loads(line)), flush=True)
"""


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.program, self.console = folder / "program", folder / "console"
        self.program.write_text("#!" + sys.executable + PROGRAM)
        self.program.chmod(0o755)
        self.console.write_text(CONSOLE)

    def begin(self, helper, *lines):
        pid, self.terminal = pty.fork()
        if not pid:
            try:
                # Tests that run in the background may ignore Ctrl-C, and a program inherits that.
                signal.signal(signal.SIGINT, signal.SIG_DFL)
                os.execv(sys.executable, [sys.executable, "-B", str(self.console), BIN, str(self.program), helper,
                                          *(json.dumps(line) for line in lines)])
            finally:
                os._exit(1)
        self.addCleanup(self.end, pid, self.terminal)
        fcntl.ioctl(self.terminal, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 70, 0, 0))

    @staticmethod
    def end(pid, terminal):
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        os.close(terminal)

    def until(self, wanted, times=1):
        text, end = "", time.monotonic() + 20
        while text.count(wanted) < times and time.monotonic() < end:
            if select.select([self.terminal], [], [], 0.1)[0]:
                try:
                    text += os.read(self.terminal, 4096).decode().replace("\r\n", "\n")
                except OSError:
                    break
        self.assertGreaterEqual(text.count(wanted), times, text)
        return text

    def test_a_command_has_the_terminal(self):
        for helper in ("yes", "no"):
            with self.subTest(helper=helper):
                self.begin(helper, [["show", "a b"]], [["read", "x"], "caf\u00e9\r\n:put 1", []], [["exit", "3"]],
                           [["ask"]])
                text = self.until("? ")
                self.assertIn("[True, True, True] True 70 False ['a b']\nstatus 0\n", text)
                self.assertIn("'caf\u00e9\\r\\n:put 1' ['x']\nstatus 0\nstatus 3\n", text)
                os.write(self.terminal, b"yes\r")
                self.assertIn("answer yes\nstatus 0\n", self.until("status"))

    def test_ctrl_c_ends_the_command_only(self):
        for helper in ("yes", "no"):
            with self.subTest(helper=helper):
                self.begin(helper, [["wait"]], [["exit", "4"]])
                self.until("waiting\n")
                os.write(self.terminal, b"\x03")
                text = self.until("status", 2)
                self.assertTrue(text.endswith("sum\nstatus 0\nstatus 4\n"), text)
                self.assertNotIn("Traceback", text)

    def test_a_long_listing_is_paged(self):
        rows = [["rows", "9"], None, ["print"]]
        for helper in ("yes", "no"):
            with self.subTest(helper=helper):
                self.begin(helper, rows, rows, rows, [["rows", "9", "print", "without-paging"]])
                self.assertIn("row 0\nrow 1\nrow 2\nrow 3\n-- more --", self.until("stop] "))
                os.write(self.terminal, b"\r")
                self.assertIn("row 7\n-- more --", self.until("stop] "))
                os.write(self.terminal, b"q\r")
                text = self.until("stop] ")
                self.assertIn("status 0\nrow 0\n", text)
                self.assertNotIn("row 8", text)
                os.write(self.terminal, b"a\r")
                self.assertIn("row 8\nstatus 0\nrow 0\n", self.until("stop] "))
                os.write(self.terminal, b"\x03")
                text = self.until("status", 2)
                self.assertTrue(re.search(r"interrupted\nstatus 0\nrow 0\n(row \d\n)*row 8\nstatus 0\n$", text), text)


class LineTests(unittest.TestCase):
    def setUp(self):
        loader = SourceFileLoader("openros_console", BIN + "/openros-console")
        self.console = importlib.util.module_from_spec(importlib.util.spec_from_loader("openros_console", loader))
        loader.exec_module(self.console)
        self.enterContext(patch("builtins.print"))
        self.enterContext(patch.object(self.console.safe, "status", return_value={"owned": True, "active": True}))

    def interactive(self, *lines, configured=(True,)):
        answers = iter(configured)
        with patch("openros_lineedit.read", side_effect=lines), \
                patch.object(self.console, "configured", side_effect=lambda: next(answers, True)):
            return self.console.interactive("token")

    def test_ctrl_c_between_commands_drops_the_line(self):
        with patch.object(self.console, "edit_line", side_effect=[KeyboardInterrupt, False]), \
                patch.object(self.console, "engine_line", return_value=False), \
                patch.object(self.console, "run_cli", return_value=0) as run:
            self.assertEqual(self.interactive("first", "second", EOFError), 0)
        run.assert_called_once_with(["second"])

    def test_ctrl_c_does_not_skip_the_login(self):
        # The other console has set a password since this one started without any.
        with patch.object(self.console, "authenticate", side_effect=[KeyboardInterrupt, None]) as login, \
                patch.object(self.console, "run_cli", return_value=0) as run:
            self.interactive("version", "version", EOFError, configured=(False,))
        self.assertEqual(login.call_count, 2)
        run.assert_not_called()

    def test_taking_the_safe_mode_of_another_session(self):
        self.console.safe.status.return_value = {"owned": False, "active": True}
        with patch.object(self.console.safe, "holder", return_value={"id": 5, "user": "anna", "owner": "api"}), \
                patch.object(self.console.safe, "begin") as begin, patch("builtins.input", side_effect=["d", "r", "u"]) as asked:
            self.assertEqual(self.interactive("safe-mode take", "safe-mode take", "safe-mode toggle", EOFError), 0)
        self.assertEqual([call.args for call in begin.call_args_list], [("token", None, "release"), ("token", None, "unroll")])
        self.assertIn("anna has it over api", asked.call_args_list[0].args[0])

    def test_a_limited_account_has_the_commands_of_the_router_only(self):
        """A console that Telnet started for it. Whatever is typed goes to the interpreter, which knows the rights."""
        import openros_system_accounts as accounts
        self.console.safe.status.return_value = {"owned": False, "active": False}
        lines = ("!id", "sh id", "shell", "/bash", "sh", "bash -c id", "version", "openros user add x", "user add name=x", "import x", "export")
        with patch.dict(os.environ, {accounts.ACCOUNT_ENV: "rita"}), patch.object(accounts, "held", return_value={"read", "telnet"}), \
                patch.object(self.console.os, "system") as shell, patch.object(self.console.subprocess, "run") as started, \
                patch.object(self.console, "authenticate") as asked, patch.object(self.console, "print", create=True) as said, \
                patch.object(self.console, "run_cli", return_value=0) as run:
            self.assertEqual(self.interactive(*lines, "safe-mode take", "password", EOFError, configured=(False,)), 0)
        self.assertEqual([call.args[0] for call in run.call_args_list], [["script-eval", "--stdin"]] * 5 + [["password"]])
        self.assertEqual([call.args[1] for call in run.call_args_list[:5]], list(lines[6:]))
        self.assertEqual([len(call.args) for call in run.call_args_list[5:]], [1])
        shell.assert_not_called()
        started.assert_not_called()
        asked.assert_not_called()
        self.assertEqual([call.args[-1:] for call in said.call_args_list].count((self.console.rights.REFUSED,)), 6)
        self.assertIn(self.console.rights.REFUSED, str(said.call_args_list[6]))

    def test_safe_mode_is_not_interrupted(self):
        def action(token):
            os.kill(os.getpid(), signal.SIGINT)
        def action_of(token, lease=None):
            action(token)
        with patch.object(self.console.safe, "rollback", side_effect=action_of) as rollback, \
                patch.object(self.console.safe, "holder", return_value={"id": 5, "user": "admin", "owner": "console"}), \
                patch.object(self.console.safe, "commit", side_effect=action) as commit:
            before = signal.getsignal(signal.SIGINT)
            self.assertEqual(self.interactive("safe-mode unroll", "quit"), 0)
        self.assertEqual((rollback.call_count, commit.call_count), (1, 1))
        self.assertIs(signal.getsignal(signal.SIGINT), before)


if __name__ == "__main__":
    unittest.main()
