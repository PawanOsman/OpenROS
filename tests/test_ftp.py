# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The FTP server: who gets in, that no name leads out of the file area, and that it attacks nobody for a client."""
import contextlib
import ftplib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

BIN = Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"
sys.path.insert(0, str(BIN))
import openros_accounts  # noqa: E402
import openros_files as files  # noqa: E402
import openros_ftp as ftp  # noqa: E402
import openros_presentation  # noqa: E402
import openros_safemode as safe  # noqa: E402
import openros_sign_in as sign_in  # noqa: E402
import openros_storage as storage  # noqa: E402
import openros_system_accounts as accounts  # noqa: E402

SECRET = "correct horse battery"


def winbox():
    if "openros_winbox_server" not in sys.modules:
        loader = importlib.machinery.SourceFileLoader("openros_winbox_server", str(BIN / "openros-winbox"))
        module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(module)
        sys.modules["openros_winbox_server"] = module
    return sys.modules["openros_winbox_server"]


class Case(unittest.TestCase):
    def setUp(self):
        winbox()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.area, self.users = self.folder / "files", self.folder / "users.json"
        self.area.mkdir(mode=0o700)
        self.said = []
        everything = sorted(accounts.EVERY)
        self.save({"admin": {}, "reader": {"group": "readers"}, "writer": {"group": "writers"}, "plain": {"group": "write"},
                   "far": {"address": "192.0.2.0/24"}, "off": {"disabled": True}, "old": {"expired": True}, "lost": {"group": "gone"},
                   accounts.GROUPS: [{"id": 4, "name": "readers", "policy": ["ftp", "read"]},
                                     {"id": 5, "name": "writers", "policy": ["ftp", "read", "write"]},
                                     {"id": 6, "name": "all", "policy": everything}]})
        for owner, name, value in (
                (openros_accounts, "USERS", self.users), (files, "DIRECTORY", self.area), (storage, "RW", self.folder / "rw"),
                (storage, "backup", lambda verb: [{"name": path.name, "size": path.stat().st_size, "modified": path.stat().st_mtime}
                                                  for path in (self.folder / "rw").glob("*.backup")]),
                (safe, "guard", lambda words: contextlib.nullcontext()), (accounts, "LOGINS", self.folder / "logins.json"),
                (accounts, "PRESENT", self.folder / "sessions"), (openros_presentation, "setting", lambda name: False),
                (sign_in, "COUNTS", self.folder / "counts.json"), (sign_in, "say", lambda level, text: self.said.append(text)),
                (ftp.time, "sleep", lambda seconds: None)):
            self.enterContext(patch.object(owner, name, value))
        (self.folder / "rw").mkdir(mode=0o700)
        self.write("hello.txt", b"hello\n")
        self.write("logs/today.txt", b"one\ntwo\n")
        self.write("logs/router.key", b"private")
        self.door = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(self.door.close)
        self.port, self.ended = self.door.getsockname()[1], []
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                connection, address = self.door.accept()
            except OSError:
                return
            ftp.begin(connection, address, None, lambda: self.ended.append(1))

    def save(self, data):
        for name, record in data.items():
            if name != accounts.GROUPS:
                record.update(openros_accounts.verifier(name, SECRET, "11" * 16))
        self.users.write_text(json.dumps(data))

    def write(self, name, data):
        path = self.area / name
        path.parent.mkdir(mode=0o700, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o600)
        return path

    def client(self, name=None, password=SECRET, source="127.0.0.1"):
        client = ftplib.FTP()
        self.addCleanup(client.close)
        client.connect("127.0.0.1", self.port, 10, (source, 0))
        if name:
            try:
                client.login(name, password)
            except ftplib.Error:
                client.close()
                self.wait(lambda: not sign_in.PLACES)
                raise
        return client

    def refused(self, client, line, code="550"):
        with self.assertRaises(ftplib.Error) as caught:
            client.voidcmd(line)
        self.assertTrue(str(caught.exception).startswith(code), str(caught.exception))
        return str(caught.exception)

    def get(self, client, name, **more):
        found = io.BytesIO()
        client.retrbinary("RETR " + name, found.write, **more)
        return found.getvalue()

    def wait(self, ready):
        until = time.monotonic() + 5
        while not ready():
            self.assertLess(time.monotonic(), until)
            threading.Event().wait(.02)


class Work(Case):
    def test_a_client_lists_reads_and_changes_files(self):
        client = self.client("admin")
        self.assertEqual(client.pwd(), "/")
        self.assertEqual(client.nlst(), ["hello.txt", "logs"])
        lines = []
        client.retrlines("LIST -la", lines.append)
        self.assertRegex(lines[1], r"^drwxrwx---   1 root     root +0 [A-Z][a-z]{2} [ \d]\d \d\d:\d\d logs$")
        self.assertRegex(lines[0], r"^-rw-rw----   1 root     root +6 .* hello\.txt$")
        client.cwd("logs")
        self.assertEqual(client.pwd(), "/logs")
        self.assertEqual({name: row["type"] for name, row in client.mlsd()}, {"today.txt": "file", "router.key": "file"})
        self.assertEqual(client.nlst("*.txt"), ["today.txt"])
        self.assertEqual(client.nlst("/logs/t*"), ["/logs/today.txt"])
        self.assertEqual(self.get(client, "today.txt"), b"one\ntwo\n")
        self.assertEqual(self.get(client, "today.txt", rest=4), b"two\n")
        self.assertEqual(client.size("today.txt"), 8)
        self.assertRegex(client.sendcmd("MDTM today.txt"), r"^213 20\d{12}$")
        client.storbinary("STOR new.bin", io.BytesIO(bytes(range(256)) * 500))
        self.assertEqual((self.area / "logs/new.bin").read_bytes(), bytes(range(256)) * 500)
        self.assertEqual((self.area / "logs/new.bin").stat().st_mode & 0o777, 0o600)
        client.storbinary("APPE today.txt", io.BytesIO(b"three\n"))
        client.storbinary("STOR today.txt", io.BytesIO(b"3\n"), rest=8)
        self.assertEqual((self.area / "logs/today.txt").read_bytes(), b"one\ntwo\n3\n")
        client.cwd("..")
        client.mkd("deep")
        client.rename("logs/new.bin", "deep/new.bin")
        self.refused(client, "RMD deep")
        client.delete("deep/new.bin")
        client.rmd("deep")
        self.assertEqual(sorted(client.nlst()), ["hello.txt", "logs"])
        self.assertEqual([row["via"] for row in accounts._present()], ["ftp"])
        client.quit()
        self.wait(lambda: self.ended)
        self.assertEqual(self.said, ["user admin logged in from 127.0.0.1 via ftp", "user admin logged out from 127.0.0.1 via ftp"])
        self.assertEqual(accounts._present(), [])

    def test_passive_and_active_connections_in_both_forms(self):
        client = self.client("admin")
        client.set_pasv(False)
        self.assertEqual(self.get(client, "hello.txt"), b"hello\n")
        for command in ("PASV", "EPSV"):
            answer = client.sendcmd(command)
            place = ftplib.parse227(answer) if command == "PASV" else ftplib.parse229(answer, ("127.0.0.1", 0))
            with socket.create_connection(place, 5) as line:
                self.assertTrue(client.sendcmd("RETR hello.txt").startswith("150"))
                self.assertEqual(line.recv(100), b"hello\n")
            client.voidresp()
        with socket.create_server(("127.0.0.1", 0)) as door:
            client.sendcmd(f"EPRT |1|127.0.0.1|{door.getsockname()[1]}|")
            self.assertTrue(client.sendcmd("RETR hello.txt").startswith("150"))
            with door.accept()[0] as line:
                self.assertEqual(line.recv(100), b"hello\n")
            client.voidresp()
        self.refused(client, "RETR hello.txt", "425")

    def test_a_backup_is_a_file_too(self):
        path = self.folder / "rw/night.backup"
        path.write_bytes(storage.MAGIC + b"sealed")
        path.chmod(0o600)
        client = self.client("admin")
        self.assertIn("night.backup", client.nlst())
        self.assertEqual(self.get(client, "night.backup"), storage.MAGIC + b"sealed")
        client.storbinary("STOR copy.backup", io.BytesIO(storage.MAGIC + b"other"))
        self.assertEqual((self.folder / "rw/copy.backup").read_bytes(), storage.MAGIC + b"other")
        with self.assertRaisesRegex(ftplib.error_perm, "not an OpenROS backup"):
            client.storbinary("STOR false.backup", io.BytesIO(b"text"))
        with self.assertRaisesRegex(ftplib.error_perm, "one directory"):
            client.storbinary("STOR logs/x.backup", io.BytesIO(storage.MAGIC))
        self.assertFalse((self.folder / "rw/false.backup").exists())
        client.delete("copy.backup")
        self.assertEqual([path.name for path in (self.folder / "rw").iterdir()], ["night.backup"])


class Entry(Case):
    def test_only_accounts_with_the_policy_ftp_get_in(self):
        for name in ("plain", "far", "off", "old", "lost", "nobody", "root", accounts.GROUPS):
            with self.subTest(name=name):
                sign_in.cleared("127.0.0.1")
                with self.assertRaisesRegex(ftplib.error_perm, "^530 This name and password do not work"):
                    self.client(name)
        with self.assertRaisesRegex(ftplib.error_perm, "^530"):
            self.client("admin", "wrong " + SECRET)
        self.assertNotIn("wrong", " ".join(self.said))
        self.assertEqual(self.said[0], "login failure for user plain from 127.0.0.1 via ftp")

    def test_an_unknown_name_takes_as_long_as_a_known_one(self):
        real, asked = openros_accounts.verifier, []
        with patch.object(openros_accounts, "verifier", lambda *args: (asked.append(args), real(*args))[1]):
            for name in ("nobody", "plain", "admin"):
                with self.assertRaises(ftplib.error_perm):
                    self.client(name, "wrong")
        self.assertEqual([args[0] for args in asked], ["nobody", "plain", "admin"])
        self.assertEqual(asked[0][2], "00" * 16)

    def test_a_router_without_a_password_lets_nobody_in(self):
        self.users.unlink()
        for password in ("", SECRET):
            with self.assertRaises(ftplib.error_perm):
                self.client("admin", password)

    def test_wrong_passwords_end_the_connection_and_then_the_address_waits(self):
        client = self.client()
        for code in ("530", "530", "421"):
            self.assertTrue(client.sendcmd("USER admin").startswith("331"))
            self.refused(client, "PASS nonsense", code)
        with self.assertRaises((EOFError, OSError)):
            client.sendcmd("NOOP")
        client = self.client()
        for code in ("530", "530", "421"):
            client.sendcmd("USER admin")
            self.refused(client, "PASS nonsense", code)
        # Now even the right password does not help, from this address only.
        with self.assertRaisesRegex(ftplib.error_temp, "^421 Too many wrong"):
            self.client("admin")
        self.assertIn("6 failures", self.said[-1])
        self.client("admin", source="127.0.0.2")
        self.assertTrue(sign_in.barred("127.0.0.1"))
        with patch.object(sign_in.time, "clock_gettime", lambda clock, now=time.clock_gettime(time.CLOCK_BOOTTIME): now + sign_in.PAUSE + 1):
            self.assertFalse(sign_in.barred("127.0.0.1"))

    def test_nothing_works_before_the_password(self):
        client = self.client()
        for line in ("LIST", "RETR hello.txt", "STOR x", "PASV", "PORT 127,0,0,1,200,1", "CWD logs", "SIZE hello.txt", "STAT", "DELE hello.txt"):
            self.refused(client, line, "530")
        self.refused(client, "PASS " + SECRET, "503")
        self.assertIn("SFTP", self.refused(client, "AUTH TLS", "502"))
        self.assertIn(" UTF8", client.sendcmd("FEAT").splitlines())

    def test_a_password_may_end_with_a_space(self):
        data = json.loads(self.users.read_text())
        data["admin"].update(openros_accounts.verifier("admin", " spaces at both ends ", "22" * 16))
        self.users.write_text(json.dumps(data))
        self.client("admin", " spaces at both ends ")

    def test_who_only_waits_is_sent_away(self):
        with patch.object(ftp, "SIGN_IN", .3):
            client = self.client()
            self.assertTrue(client.getline().startswith("421"))
        with patch.object(ftp, "IDLE", .3):
            client = self.client("admin")
            self.assertTrue(client.getline().startswith("421"))

    def test_what_comes_before_the_sign_in_is_limited(self):
        client = self.client()
        with contextlib.suppress(OSError):
            client.sock.sendall(b"NOOP\r\n" * 2000)
        with self.assertRaises((EOFError, OSError)):
            while True:
                self.assertIn(client.getline()[:3], ("200", "421"))
        with patch.object(ftp, "SIGN_IN", 1):
            client, start = self.client(), time.monotonic()
            with contextlib.suppress(OSError):
                while time.monotonic() - start < 5:
                    client.sock.sendall(b"NOOP\r\n")
                    threading.Event().wait(.05)
            self.assertLess(time.monotonic() - start, 3)
        self.wait(lambda: not sign_in.PLACES)
        waiting = [self.client() for _ in range(sign_in.EACH)]
        with self.assertRaisesRegex(ftplib.error_temp, "^421 Too many connections"):
            self.client()
        self.client("admin", source="127.0.0.2")
        waiting[0].login("admin", SECRET)
        self.client()

    def test_telnet_signs_stay_out_of_names_and_passwords(self):
        client = self.client()
        signs = b"\xff\xfb\x18", b"\xff\xfa\x18\0evil\xff\xff\xf0x\xff\xf0", b"\xff\xf1"
        for line, code in ((b"USER ad" + signs[1] + b"min", "331"), (b"PASS " + signs[0] + SECRET[:3].encode() + signs[1] + signs[2]
                                                                     + SECRET[3:].encode(), "230")):
            client.sock.sendall(line + b"\r\n")
            self.assertTrue(client.getline().startswith(code))
        self.assertEqual(self.said, ["user admin logged in from 127.0.0.1 via ftp"])
        # What is cut by the end of a line, or stands alone, is no option. The rest of it never is a name.
        for text in (b"USER ad\xff\xfa\x18\r\nUSER admin\xff\xf0\r\n", b"USER admin\xff\r\n", b"USER \xff\xffadmin\r\n"):
            client = self.client()
            client.sock.sendall(text)
            self.assertTrue(client.getline().startswith("500"))

    def test_long_lines_and_other_protocols_end_the_session(self):
        client = self.client()
        client.sock.sendall(b"x" * 5000)
        self.assertTrue(client.getline().startswith("500"))
        client = self.client()
        client.sock.sendall(b"POST / HTTP/1.1\r\nHost: router\r\n" + b"X-Line: 1\r\n" * 30)
        answers = [client.getline() for _ in range(ftp.NONSENSE + 1)]
        self.assertEqual({line[:3] for line in answers}, {"502", "421"})
        client = self.client("admin")
        for signs in (b"\xff\xf4\xff\xf2", b"\xff\xf4\xf2"):
            client.sock.sendall(signs + b"ABOR\r\n")
            self.assertTrue(client.getline().startswith("226"))
        client.sock.sendall(b"do_QUIT\r\n__CLASS__\r\nRETR a\0b\r\n\xc3\x28\r\n")
        self.assertEqual([client.getline()[:3] for _ in range(4)], ["502", "502", "501", "502"])


class Rights(Case):
    def test_reading_and_writing_are_two_policies(self):
        client = self.client("reader")
        self.assertEqual(self.get(client, "hello.txt"), b"hello\n")
        for line in ("STOR x", "APPE hello.txt", "DELE hello.txt", "MKD x", "XMKD x", "RMD logs", "RNFR hello.txt", "RNTO x"):
            self.assertIn('policy "write"', self.refused(client, line))
        self.assertTrue((self.area / "hello.txt").exists())

    def test_keys_and_backups_need_policy_as_in_winbox(self):
        (self.folder / "rw/night.backup").write_bytes(storage.MAGIC)
        client = self.client("writer")
        for line in ("RETR logs/router.key", "RETR night.backup", "STOR new.key", "STOR new.backup"):
            self.assertIn('policy "policy"', self.refused(client, line))
        # Another name does not open it either.
        client.sendcmd("RNFR logs/router.key")
        self.assertIn('policy "policy"', self.refused(client, "RNTO logs/router.txt"))
        client.sendcmd("RNFR hello.txt")
        client.voidcmd("RNTO other.txt")

    def test_a_change_of_the_account_ends_the_session(self):
        for change in ({"group": "write"}, {"disabled": True}, {"address": "192.0.2.0/24"}, {"xg": "00" * 33}, None):
            with self.subTest(change=change):
                self.save({"anna": {}})
                client = self.client("anna")
                client.voidcmd("NOOP")
                data = json.loads(self.users.read_text())
                if change is None:
                    del data["anna"]
                else:
                    data["anna"].update(change)
                self.users.write_text(json.dumps(data))
                self.refused(client, "LIST", "421")
                with self.assertRaises((EOFError, OSError)):
                    client.sendcmd("NOOP")

    def test_a_waiting_client_and_a_transfer_end_with_the_account(self):
        self.save({"anna": {}, "bert": {}})
        waiting, busy = self.client("anna"), self.client("bert")
        place = ftplib.parse227(busy.sendcmd("PASV"))
        with socket.create_connection(place, 5) as line:
            busy.sendcmd("STOR half.txt")
            line.sendall(b"half")
            data = json.loads(self.users.read_text())
            data["anna"]["disabled"], data["bert"]["group"] = True, "write"
            self.users.write_text(json.dumps(data))
            threading.Event().wait(1.1)
            line.sendall(b"more")
            self.assertTrue(busy.getline().startswith("421"))
        self.assertTrue(waiting.getline().startswith("421"))
        self.assertFalse((self.area / "half.txt").exists())
        self.wait(lambda: len(self.ended) == 2)
        self.assertEqual(accounts._present(), [])

    def test_a_session_ended_in_the_list_does_nothing_more(self):
        client = self.client("admin")
        client.voidcmd("NOOP")
        accounts.end_session("remove", {}, accounts._present()[0])
        self.refused(client, "DELE hello.txt", "421")
        self.assertTrue((self.area / "hello.txt").exists())


class Escapes(Case):
    OUT = ("../secret", "../../etc/passwd", "/../secret", "/etc/passwd", "logs/../../secret", "..//..//secret", "./.././secret", "~/x",
           "~root", "..\\secret", "%2e%2e/secret", "logs/%2e%2e%2fsecret", ".hidden", "x/-rf", "a|id", "$(id)", "`id`", "x;id", "\u2025/secret",
           "\uff0e\uff0e/secret", "a" * 300, "/".join("abcdefghij"), "logs/" + "../" * 200 + "secret", "nul\x01", "x\ty")

    def test_no_name_leads_out_of_the_file_area(self):
        (self.folder / "secret").write_text("outside")
        os.symlink(self.folder / "secret", self.area / "link.txt")
        os.symlink(self.folder, self.area / "way")
        os.link(self.folder / "secret", self.area / "hard.txt")
        os.mkfifo(self.area / "pipe.txt", 0o600)
        before = sorted(str(path) for path in self.folder.rglob("*"))
        client = self.client("admin")
        self.assertEqual(sorted(client.nlst()), ["hello.txt", "logs"])
        for name in (*self.OUT, "link.txt", "way/secret", "hard.txt", "pipe.txt"):
            for word in ("RETR", "SIZE", "MDTM", "MLST", "DELE", "RNFR", "CWD", "RMD", "LIST", "NLST", "MLSD"):
                with self.subTest(word=word, name=name):
                    self.refused(client, f"{word} {name}", "5")
        self.assertEqual(client.pwd(), "/")
        self.assertRaises(ftplib.error_perm, client.storbinary, "STOR way", io.BytesIO(b"in"))
        for name in ("way/new.txt", "../new.txt/x", "~/new", "..\\new", ".new", "-new", "a/b/c/d/e/f/g/h/i.txt"):
            with self.subTest(name=name):
                self.refused(client, "STOR " + name, "5")
                self.refused(client, "MKD " + name, "5")
                client.sendcmd("RNFR hello.txt")
                self.refused(client, "RNTO " + name, "5")
        client.cwd("logs")
        for _ in range(3):
            client.cwd("..")
        self.assertEqual(client.pwd(), "/")
        # An upload with a way out in its name stays in the area.
        client.storbinary("STOR ../../new.txt", io.BytesIO(b"in"))
        self.assertEqual((self.area / "new.txt").read_bytes(), b"in")
        self.assertEqual((self.folder / "secret").read_text(), "outside")
        client.delete("new.txt")
        self.assertEqual(sorted(str(path) for path in self.folder.rglob("*") if path.parent != self.folder / "sessions"
                                and path.name not in ("sessions", "logins.json", "counts.json")), before)

    def test_an_upload_over_a_link_replaces_nothing_outside(self):
        (self.folder / "secret").write_text("outside")
        os.symlink(self.folder / "secret", self.area / "link.txt")
        client = self.client("admin")
        with self.assertRaises(ftplib.Error):
            client.storbinary("STOR link.txt", io.BytesIO(b"in"))
        self.assertEqual((self.folder / "secret").read_text(), "outside")

    def test_the_top_directory_stays(self):
        client = self.client("admin")
        for line in ("RMD /", "RMD .", "DELE /", "RNFR /", "RNFR ..", "STOR /", "MKD /"):
            self.refused(client, line, "55")
        self.assertTrue(self.area.is_dir())


class Transfers(Case):
    def test_the_router_connects_to_nobody_else(self):
        client = self.client("admin")
        for line in ("PORT 192,0,2,7,200,1", "PORT 127,0,0,2,200,1", "PORT 127,0,0,1,0,22", "PORT 127,0,0,1,999,1", "PORT 127,0,0,1",
                     "PORT 0,0,0,0,200,1", "EPRT |1|192.0.2.7|40000|", "EPRT |1|127.0.0.1|80|", "EPRT |1|127.0.0.1|99999|"):
            self.assertIn("501", self.refused(client, line, "501"))
        self.refused(client, "EPRT |2|::1|40000|", "522")
        self.refused(client, "EPSV 2", "522")
        self.refused(client, "LIST", "425")

    def test_another_address_cannot_take_the_data_connection(self):
        client = self.client("admin")
        place = ftplib.parse227(client.sendcmd("PASV"))
        # The kernel does not even answer it.
        with self.assertRaises(TimeoutError):
            socket.create_connection(place, .5, ("127.0.0.2", 0))
        with socket.create_connection(place, 5) as line:
            self.assertTrue(client.sendcmd("RETR hello.txt").startswith("150"))
            self.assertEqual(line.recv(10), b"hello\n")
        client.voidresp()

    def test_without_the_filter_the_server_still_sends_it_away(self):
        client = self.client("admin")
        with patch.object(ftp, "only", lambda address, real=ftp.only: real("0.0.0.0")), patch.object(ftp, "SO_ATTACH_FILTER", socket.SO_PRIORITY):
            place = ftplib.parse227(client.sendcmd("PASV"))
        with socket.create_connection(place, 5, ("127.0.0.2", 0)) as thief:
            self.assertTrue(client.sendcmd("RETR hello.txt").startswith("150"))
            self.assertEqual(thief.recv(10), b"")
        with socket.create_connection(place, 5) as line:
            self.assertEqual(line.recv(10), b"hello\n")
        client.voidresp()

    def test_a_port_is_open_for_one_transfer_only(self):
        client = self.client("admin")
        first, second = (ftplib.parse227(client.sendcmd("PASV")) for _ in range(2))
        with self.assertRaises(OSError):
            socket.create_connection(first, 2)
        with socket.create_connection(second, 5) as line:
            client.sendcmd("RETR hello.txt")
            line.recv(10)
        client.voidresp()
        with self.assertRaises(OSError):
            socket.create_connection(second, 2)
        third = ftplib.parse227(client.sendcmd("PASV"))
        client.quit()
        self.wait(lambda: self.ended)
        with self.assertRaises(OSError):
            socket.create_connection(third, 2)

    def test_too_much_and_half_an_upload_leave_the_old_file(self):
        client = self.client("admin")
        with self.assertRaisesRegex(ftplib.error_perm, "^552|^550"):
            try:
                client.storbinary("STOR hello.txt", io.BytesIO(bytes(files.MAX_UPLOAD + 1)))
            except OSError:
                client.voidresp()
        place = ftplib.parse227(client.sendcmd("PASV"))
        line = socket.create_connection(place, 5)
        client.sendcmd("STOR hello.txt")
        line.sendall(b"half")
        line.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        line.close()
        with self.assertRaisesRegex(ftplib.error_temp, "^426"):
            client.voidresp()
        self.assertEqual((self.area / "hello.txt").read_bytes(), b"hello\n")
        self.assertEqual([path.name for path in self.area.iterdir() if path.name.startswith(".")], [])
        self.assertEqual(ftp.UPLOADS._value, 4)

    def test_nobody_comes_or_moves(self):
        client = self.client("admin")
        with patch.object(ftp, "DATA", .3):
            client.sendcmd("PASV")
            self.assertTrue(client.sendcmd("RETR hello.txt").startswith("150"))
            with self.assertRaisesRegex(ftplib.error_temp, "^425"):
                client.voidresp()
            place = ftplib.parse227(client.sendcmd("PASV"))
            with socket.create_connection(place, 5):
                client.sendcmd("STOR slow.txt")
                with self.assertRaisesRegex(ftplib.error_temp, "^426"):
                    client.voidresp()
        self.assertFalse((self.area / "slow.txt").exists())
        self.refused(client, "REST x", "501")
        client.sendcmd("REST 100")
        self.refused(client, "RETR hello.txt", "554")


if __name__ == "__main__":
    unittest.main()
