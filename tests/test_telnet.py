# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The Telnet service: what it understands of the protocol, who gets a shell, and when the session ends."""
import contextlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_ftp import SECRET, winbox  # noqa: E402
import openros_accounts  # noqa: E402
import openros_listeners as listeners  # noqa: E402
import openros_sign_in as sign_in  # noqa: E402
import openros_system_accounts as accounts  # noqa: E402
import openros_telnet as telnet  # noqa: E402


class Protocol(unittest.TestCase):
    def setUp(self):
        self.sent = bytearray()
        self.wire = telnet.Wire(self.sent.extend)

    def test_keys_come_out_and_commands_do_not(self):
        text = b"ab\xff\xfd\x01c\r\0d\r\ne\xff\xffg\xff\xf4\xff\xfa\x1f\0\x64\0\x1e\xff\xf0h\xff\xfa\x18\0XTERM-256color\xff\xf0i"
        whole = self.wire.feed(text)
        self.assertEqual(whole, b"abc\rd\re\xffg\x03hi")
        self.assertEqual((self.wire.size, self.wire.term), ((30, 100), "xterm-256color"))
        self.assertEqual(self.sent, b"")
        # The same in pieces of one byte.
        other = telnet.Wire(self.sent.extend)
        self.assertEqual(b"".join(other.feed(bytes([byte])) for byte in text), whole)
        self.assertEqual((other.size, other.term), ((30, 100), "xterm-256color"))

    def test_other_options_are_refused_once(self):
        self.wire.feed(b"\xff\xfb\x18\xff\xfd\x05\xff\xfb\x22\xff\xfd\x05\xff\xfb\x22\xff\xfe\x05\xff\xfc\x18")
        self.assertEqual(bytes(self.sent), b"\xff\xfa\x18\x01\xff\xf0\xff\xfc\x05\xff\xfe\x22")

    def test_wrong_and_endless_commands_do_no_harm(self):
        self.wire.feed(b"\xff\xfa\x18\0$(reboot)\xff\xf0\xff\xfa\x18\0\xff\xf0\xff\xfa\x1f\xff\xf0\xff\xfa\xff\xf0\xff\xfa\x1f\0\0\0\0\xff\xf0")
        self.assertEqual((self.wire.term, self.wire.size), ("vt100", (5, 20)))
        with self.assertRaises(telnet.Ended):
            self.wire.feed(b"\xff\xfa" + b"x" * 300)

    def test_an_option_never_leaves_a_part_of_itself_among_the_keys(self):
        # An escaped sign and an SE of the text are not the end of the option.
        for option in (b"\x1f\xff\xff\xf0\0\x18", b"\x18\0a\xff\xff\xf0b\r\nc", b"\x05\xff\xff\xff\xff", b"\x05\r\n\n\xf0\xfa"):
            for text in (b"ad\xff\xfa" + option + b"\xff\xf0min\r", b"a\xff\xfa" + option + b"\xff\xf0\xff\xf1dm\xff\xfd\ri\xff\xfb\nn\r"):
                self.assertEqual(telnet.Wire(self.sent.extend).feed(text), b"admin\r")
                other = telnet.Wire(self.sent.extend)
                self.assertEqual(b"".join(other.feed(bytes([byte])) for byte in text), b"admin\r")
        for text in (b"\xff\xfa\x05\xff\xfb\x01", b"\xff\xfa\x05" + b"\xff\xff" * 130 + b"\xff\xf0"):
            with self.assertRaises(telnet.Ended):
                telnet.Wire(self.sent.extend).feed(text)


class Sessions(unittest.TestCase):
    def setUp(self):
        winbox()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.said, self.ended = Path(folder.name), [], []
        self.users = self.folder / "users.json"
        data = {"admin": {}, "anna": {}, "helper": {"group": "helpers"}, "quiet": {"group": "nearly"}, "off": {"disabled": True},
                accounts.GROUPS: [{"id": 4, "name": "helpers", "policy": ["telnet", "read"]},
                                  {"id": 5, "name": "nearly", "policy": sorted(accounts.EVERY - {"telnet"})}]}
        for name, record in data.items():
            if name != accounts.GROUPS:
                record.update(openros_accounts.verifier(name, SECRET, "11" * 16))
        self.users.write_text(json.dumps(data))
        for owner, name, value in (
                (openros_accounts, "USERS", self.users), (accounts, "LOGINS", self.folder / "logins.json"),
                (accounts, "PRESENT", self.folder / "sessions"), (sign_in, "COUNTS", self.folder / "counts.json"),
                (sign_in, "say", lambda level, text: self.said.append(text)),
                (telnet.pwd, "getpwuid", lambda number: type("Root", (), {"pw_dir": folder.name, "pw_shell": "/bin/sh", "pw_name": "root"})),
                (telnet.time, "sleep", lambda seconds: None)):
            self.enterContext(patch.object(owner, name, value))
        # A test that a shell started in the background ignores this, and its children do.
        self.addCleanup(signal.signal, signal.SIGINT, signal.signal(signal.SIGINT, signal.SIG_DFL))
        self.door = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(self.door.close)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        with contextlib.suppress(OSError):
            while True:
                connection, address = self.door.accept()
                listeners.telnet_session(connection, address, None, lambda: self.ended.append(1))

    def client(self, source="127.0.0.1"):
        line = socket.create_connection(self.door.getsockname(), 10, (source, 0))
        self.addCleanup(line.close)
        self.seen = bytearray()
        return line

    def until(self, line, pattern):
        """What the client gets until a pattern shows, without the commands of the protocol."""
        while not (found := re.search(pattern.encode(), bytes(self.seen))):
            try:
                data = line.recv(4096)
            except TimeoutError:
                data = b""
            if not data:
                raise EOFError(bytes(self.seen))
            self.seen += re.sub(rb"\xff\xfa.*?\xff\xf0|\xff[\xfb-\xfe].", b"", data)
        text = bytes(self.seen[:found.end()])
        del self.seen[:found.end()]
        return text.decode()

    def enter(self, line, name, password=SECRET):
        self.until(line, "Login: ")
        line.sendall(name.encode() + b"\r\n")
        self.until(line, "Password: ")
        line.sendall(password.encode() + b"\r\0")

    def signed_in(self, name="admin", **more):
        line = self.client(**more)
        self.enter(line, name)
        line.sendall(b"PS1=; stty -echo; echo ready$((1+1))\r\n")
        self.until(line, "ready2\r\n")
        return line

    def gone(self, line):
        with contextlib.suppress(OSError):
            while data := line.recv(4096):
                self.seen += data
        return bytes(self.seen).decode("utf-8", "replace")

    def change(self, name, **more):
        data = json.loads(self.users.read_text())
        data[name].update(more)
        self.users.write_text(json.dumps(data))

    def wait(self, ready):
        until = time.monotonic() + 8
        while not ready():
            self.assertLess(time.monotonic(), until)
            threading.Event().wait(.02)

    def test_the_administrator_gets_a_shell_in_a_terminal(self):
        for name in ("admin", "root"):
            line = self.client()
            line.sendall(b"\xff\xfb\x1f\xff\xfa\x1f\0\x5a\0\x28\xff\xf0\xff\xfa\x18\0linux\xff\xf0")
            self.enter(line, name)
            line.sendall(b"PS1=; stty -echo; echo go; stty size; echo $TERM $USER; echo $(tty); echo $OPENROS_SESSION\r\n")
            told = self.until(line, r"go\r\n40 90\r\nlinux root\r\n/dev/pts/\d+\r\n\d+-\d+\r\n")
            self.assertNotIn(SECRET, told)
            session = told.split()[-1]
            [row] = accounts._present()
            self.assertEqual((row["name"], row["via"], row["address"], row["_session"]), ("admin", "telnet", "127.0.0.1", session))
            line.sendall(b"\xff\xfa\x1f\0\x50\0\x18\xff\xf0stty size; sleep 60\r\n")
            self.until(line, "24 80\r\n")
            threading.Event().wait(.3)
            line.sendall(b"\xff\xf4")
            threading.Event().wait(.3)
            line.sendall(b"exit\r\n")
            self.gone(line)
            self.assertEqual(accounts._present(), [])
        self.assertEqual(self.said, ["user admin logged in from 127.0.0.1 via telnet", "user admin logged out from 127.0.0.1 via telnet"] * 2)

    def test_only_an_account_with_the_policy_gets_in(self):
        for name in ("quiet", "off", "nobody", accounts.GROUPS, "admin; id"):
            with self.subTest(name=name):
                sign_in.cleared("127.0.0.1")
                line = self.client()
                self.enter(line, name)
                self.until(line, "Login failed, wrong name or password")
                self.assertEqual(self.said[-1], f"login failure for user {name} from 127.0.0.1 via telnet")
                line.close()

    def test_a_limited_account_gets_the_console_with_its_name(self):
        console = self.folder / "console"
        console.write_text("import os\nprint('here', *(os.environ.get(name) for name in ('OPENROS_ACCOUNT', 'SSH_CONNECTION')), os.isatty(0))\ninput()\n")
        with patch.object(telnet, "CONSOLE", str(console)):
            line = self.client()
            self.enter(line, "helper")
            self.until(line, "here helper None True")
            [row] = accounts._present()
            self.assertEqual((row["name"], row["via"]), ("helper", "telnet"))
            # With every right it would have the shell, so the session does not go on.
            data = json.loads(self.users.read_text())
            data["helper"]["group"] = "full"
            self.users.write_text(json.dumps(data))
            self.until(line, "This session was ended")
        line = self.client()
        self.enter(line, "anna")
        line.sendall(b"PS1=; stty -echo; echo go; echo $OPENROS_ACCOUNT\r\n")
        self.until(line, r"go\r\nanna\r\n")

    def test_wrong_passwords_count_together_with_ftp(self):
        line = self.client()
        for _ in range(3):
            self.enter(line, "admin", "guess")
        self.assertIn("Too many wrong sign-ins", self.gone(line))
        self.assertNotIn("guess", " ".join(self.said))
        for _ in range(2):
            sign_in.failed("admin", "127.0.0.1", "ftp")
        self.assertFalse(sign_in.barred("127.0.0.1"))
        line = self.client()
        self.enter(line, "admin", "guess")
        self.gone(line)
        self.assertTrue(sign_in.barred("127.0.0.1"))
        self.assertIn("take no sign-in from 127.0.0.1", self.said[-1])
        self.assertIn("Try again later", self.gone(self.client()))
        self.signed_in(source="127.0.0.2")

    def test_the_session_ends_with_the_account_its_policy_or_its_row(self):
        def end():
            accounts.end_session("remove", {}, next(row for row in accounts._present()))
        for change in (lambda: self.change("anna", disabled=True), lambda: self.change("anna", group="nearly"),
                       lambda: self.change("anna", xg="00" * 33), end):
            data = self.users.read_text()
            line = self.signed_in("anna")
            line.sendall(b"trap '' HUP TERM; echo pid $$ on; while :; do sleep 1; done\r\n")
            pid = int(self.until(line, r"pid \d+ on\r\n").split()[1])
            change()
            self.assertIn("This session was ended", self.gone(line))
            self.wait(lambda: not os.path.exists(f"/proc/{pid}"))
            self.assertEqual(accounts._present(), [])
            self.users.write_text(data)
        self.wait(lambda: len(self.ended) == 4)

    def test_who_only_waits_or_leaves_is_sent_away(self):
        with patch.object(telnet, "SIGN_IN", .3):
            self.assertIn("The sign-in took too long", self.gone(self.client()))
        self.client().close()
        with patch.object(accounts, "idle", return_value=("logout", 1)):
            self.assertIn("Nobody typed for too long", self.gone(self.signed_in()))
        line = self.signed_in()
        line.sendall(b"echo $$ is it\r\n")
        pid = int(self.until(line, r"\d+ is it\r\n").split()[0])
        line.close()
        self.wait(lambda: not os.path.exists(f"/proc/{pid}"))
        self.wait(lambda: len(self.ended) == 4)

    def test_what_comes_before_the_sign_in_is_limited(self):
        for text in (b"x" * 100000, b"\xff\xf1" * 5000, b"\xff\xfb\x18" * 5000, b"\0" * 5000):
            line = self.client()
            with contextlib.suppress(OSError):
                line.sendall(text)
            self.assertNotIn("Password", self.gone(line))
        # A client that keeps typing gets no more time than one that waits.
        with patch.object(telnet, "SIGN_IN", 1):
            line, start = self.client(), time.monotonic()
            with contextlib.suppress(OSError):
                while time.monotonic() - start < 5:
                    line.sendall(b"x")
                    threading.Event().wait(.05)
            self.assertLess(time.monotonic() - start, 3)
        # One that reads nothing holds up neither the answer nor the end.
        ours, theirs = socket.socketpair()
        self.addCleanup(theirs.close)
        ours.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1)
        session, start = telnet.Session(ours, "127.0.0.1"), time.monotonic()
        with self.assertRaises((TimeoutError, telnet.Ended)):
            session.hurry(start + .5)
            session.show("x" * 1000000)
        self.assertLess(time.monotonic() - start, 3)
        ours.close()
        self.assertEqual(sign_in.PLACES, {})

    def test_few_connections_wait_for_a_sign_in(self):
        waiting = [self.client() for _ in range(sign_in.EACH)]
        for line in waiting:
            self.seen = bytearray()
            self.until(line, "Login: ")
        self.assertIn("Too many connections wait", self.gone(self.client()))
        self.assertEqual(self.said, ["too many connections wait for a sign-in, one from 127.0.0.1 was closed"])
        for last in range(2, 5):
            for _ in range(sign_in.EACH):
                waiting.append(self.client(f"127.0.0.{last}"))
        self.wait(lambda: sum(sign_in.PLACES.values()) == sign_in.ALL)
        self.assertIn("Too many connections wait", self.gone(self.client("127.0.0.9")))
        self.assertEqual(len(self.said), 1)
        for line in waiting:
            line.close()
        self.wait(lambda: not sign_in.PLACES)
        # Who has signed in needs none of these places.
        lines = [self.signed_in() for _ in range(sign_in.EACH + 1)]
        self.assertEqual((sign_in.PLACES, len(accounts._present())), ({}, sign_in.EACH + 1))
        for line in lines:
            line.close()
        self.wait(lambda: not accounts._present())

    def test_an_unknown_name_gets_the_same_answer_after_the_same_work(self):
        real, asked, told = openros_accounts.verifier, [], []
        with patch.object(openros_accounts, "verifier", lambda *args: (asked.append(args[0]), real(*args))[1]):
            for name in ("nobody", "admin", "quiet", "off"):
                sign_in.cleared("127.0.0.1")
                line = self.client()
                self.enter(line, name, SECRET if name in ("quiet", "off") else "wrong")
                told.append(self.until(line, "Login: "))
                line.close()
        self.assertEqual(asked, ["nobody", "admin", "quiet", "off"])
        self.assertEqual(set(told), {"\r\nLogin failed, wrong name or password\r\n\r\nLogin: "})

    def test_options_within_a_name_and_a_password_stay_out_of_both(self):
        self.until(line := self.client(), "Login: ")
        line.sendall(b"ad\xff\xfb\x18m\xff\xfa\x18\0evil\r\n\xff\xffx\xff\xf0in\r\n")
        self.until(line, "Password: ")
        half = len(SECRET) // 2
        for part in (SECRET[:half].encode() + b"\xff", b"\xfd", b"\x03" + SECRET[half:].encode()[:1] + b"\xff\xfa\x1f\0",
                     b"\x50\0\x18\xff", b"\xf0" + SECRET[half:].encode()[1:] + b"\r", b"\0echo in$((1+1))\r"):
            line.sendall(part)
            threading.Event().wait(.05)
        self.until(line, "in2")
        self.assertEqual(self.said, ["user admin logged in from 127.0.0.1 via telnet"])

    def test_nothing_from_the_client_is_in_a_command(self):
        real, made = telnet.subprocess.Popen, []

        def popen(args, **more):
            made.append((args, more["env"]))
            return real(args, **more)
        with patch.object(telnet.subprocess, "Popen", popen):
            for name in ("$(id)", "`id`", "admin;id", "-f root", "../../etc", "--", "a" * 200):
                sign_in.cleared("127.0.0.1")
                line = self.client()
                line.sendall(b"\xff\xfa\x18\0$(id)\xff\xf0")
                self.enter(line, name)
                self.until(line, "Login failed")
                line.close()
            self.assertEqual(made, [])
            sign_in.cleared("127.0.0.1")
            for term in (b"$(id)", b"a/../b", b"x\nLD_PRELOAD=y", b"-x", b"v" * 60):
                line = self.client()
                line.sendall(b"\xff\xfa\x18\0" + term + b"\xff\xf0")
                self.enter(line, "root")
                self.until(line, "[#$] ")
                line.close()
        for args, env in made:
            self.assertEqual(args, ["setsid", "--ctty", "/bin/sh", "-l"])
            self.assertRegex(env.pop(accounts.SESSION_ENV), r"\A\d+-\d+\Z")
            self.assertEqual((env.keys(), env["TERM"], env["USER"]),
                             ({"PATH", "TERM", "HOME", "SHELL", "USER", "LOGNAME"}, "vt100", "root"))
        self.assertEqual(len(made), 5)

    def test_backspace_takes_a_whole_letter(self):
        self.until(line := self.client(), "Login: ")
        line.sendall("admi\u00e9\b\u20ac\x7f\b\b\b\b\b\badmin\r".encode())
        self.until(line, "Password: ")
        line.sendall(SECRET.encode() + b"\rx")
        self.wait(lambda: self.said)
        self.assertIn("logged in", self.said[0])

    def test_much_output_and_much_input_arrive(self):
        line = self.signed_in()
        line.sendall(b"head -c 3000000 /dev/zero | tr '\\0' x; echo; echo done$((2+3))\r\n")
        self.assertEqual(self.until(line, "done5\r\n").count("x"), 3000000)
        line.sendall(b"stty raw; head -c 200000 | wc -c; stty cooked; echo end$((3+4))\r\n")
        threading.Event().wait(.5)
        line.sendall(b"y" * 200000)
        self.assertIn("200000", self.until(line, "end7"))


if __name__ == "__main__":
    unittest.main()
