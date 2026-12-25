# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Several commands at once on one connection of the sentence API."""
import importlib.machinery
import importlib.util
import io
from pathlib import Path
import socket
import sys
import threading
import time
import types
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "rootfs/usr/local/bin"
sys.path.insert(0, str(BIN))
loader = importlib.machinery.SourceFileLoader("openros_rosapi_jobs", str(BIN / "openros-rosapi"))
spec = importlib.util.spec_from_loader(loader.name, loader)
wire = importlib.util.module_from_spec(spec)
loader.exec_module(wire)


class Peer:
    """A socket pair has no address."""

    def __init__(self, sock):
        self.sock = sock

    def __getattr__(self, name):
        return getattr(self.sock, name)

    def getpeername(self):
        return "192.0.2.9", 40000


class Jobs(unittest.TestCase):
    def setUp(self):
        self.ended = []
        server, self.client = socket.socketpair()
        self.client.settimeout(5)
        for mock in (patch.object(wire.sign_in, "seat", return_value=self.seat("admin")),
                     patch.object(wire.accounts, "enter", return_value=None), patch.object(wire, "execute", self.execute)):
            mock.start()
            self.addCleanup(mock.stop)
        self.thread = threading.Thread(target=self.serve, args=(server,), daemon=True)
        self.thread.start()
        self.addCleanup(self.client.close)
        self.send("/login", "=name=root", "=password=mock")
        self.assertEqual(self.read(), ["!done"])

    @staticmethod
    def seat(name):
        return SimpleNamespace(name=name, lasts=lambda address=None: True)

    @staticmethod
    def serve(server):
        with server:
            wire.session(Peer(server))

    def execute(self, path, attrs, queries, *, encrypted, reference, stopped):
        if path != "/watch":
            return [{"path": path}], None
        self.assertFalse(encrypted)

        def rows():
            number = 0
            while not stopped() and number < int(attrs.get("count", 1000)):
                yield {"seq": number}
                number += 1
                time.sleep(.01)
            self.ended.append(attrs["name"])

        return rows(), None

    def send(self, *words):
        self.client.sendall(wire.enc_sentence(list(words)))

    def read(self):
        return wire.read_sentence(self.client)

    def until(self, last):
        found = []
        while not found or found[-1] != last:
            found.append(self.read())
        return found

    def test_others_are_served_meanwhile(self):
        self.send("/watch", "=name=a", "=count=20", ".tag=a")
        self.send("/first", ".tag=b")
        self.send("/second", ".tag=b")
        found = self.until(["!done", ".tag=a"])
        self.assertEqual([words for words in found if words[1] == ".tag=b"],
                         [["!re", ".tag=b", "=path=/first"], ["!done", ".tag=b"], ["!re", ".tag=b", "=path=/second"], ["!done", ".tag=b"]])
        self.assertEqual([words[2] for words in found if words[:2] == ["!re", ".tag=a"]],
                         [f"=seq={number}" for number in range(20)])

    def test_the_order_of_the_values(self):
        """The ID, what a listing shows in its order, values it does not know, and the marks at the end."""
        row = {"comment": "", "disabled": "false", "name": "lan", "other": "1", ".id": "*1", "ranges": "10.0.0.1"}
        self.assertEqual([*next(wire.arranged("/ip/pool/print", [row]))], [".id", "name", "ranges", "other", "disabled", "comment"])
        self.assertEqual([*next(wire.arranged("/no/such/print", [{"b": 1, "a": 2, ".id": "*1"}]))], [".id", "b", "a"])

    def test_cancel_ends_one(self):
        for name in "ab":
            self.send("/watch", "=name=" + name, ".tag=" + name)
        self.read()
        self.send("/cancel", "=tag=a", ".tag=c")
        found = [words for words in self.until(["!done", ".tag=a"]) if words[0] != "!re"]
        self.assertEqual(found, [["!trap", ".tag=a", "=category=2", "=message=interrupted"], ["!done", ".tag=c"], ["!done", ".tag=a"]])
        self.assertEqual(self.ended, ["a"])
        self.assertEqual(self.read()[1], ".tag=b")

    def test_cancel_ends_all(self):
        for name in "ab":
            self.send("/watch", "=name=" + name, ".tag=" + name)
        self.read()
        self.send("/cancel")
        found = [words for words in self.until(["!done", ".tag=b"]) if words[0] != "!re"]
        self.assertEqual([(words + [""])[1] for words in found], [".tag=a", ".tag=b", "", ".tag=a", ".tag=b"])
        # Nothing is left to end, and that is no error.
        self.send("/cancel", "=tag=a", ".tag=c")
        self.assertEqual(self.read(), ["!done", ".tag=c"])

    def test_the_end_of_a_session_ends_its_commands(self):
        self.send("/watch", "=name=a")
        self.read()
        self.send("/quit")
        self.assertIn(["!fatal", "session terminated on request"], self.until(["!fatal", "session terminated on request"]))
        self.thread.join(5)
        for _ in range(100):
            if self.ended:
                break
            time.sleep(.01)
        self.assertEqual(self.ended, ["a"])

    def test_no_more_than_a_client_may_have(self):
        with patch.object(wire, "MAX_JOBS", 1):
            self.send("/watch", "=name=a", ".tag=a")
            self.send("/watch", "=name=b", ".tag=b")
            found = [words for words in self.until(["!done", ".tag=b"]) if words[1] == ".tag=b"]
        self.assertEqual(found, [["!trap", ".tag=b", "=message=Too many commands are running"], ["!done", ".tag=b"]])


class Sentences(unittest.TestCase):
    def test_how_long_a_word_may_be(self):
        """A script of 60 KiB fits into a word. Whoever has not signed in sends nothing that long."""
        for size, before, after in ((8000, True, True), (60000, False, True), (65535, False, True), (65536, False, False)):
            data = io.BytesIO(wire.enc_sentence(["/system/script/add", "=source=" + "x" * (size - 8)]))
            for signed_in, taken in ((False, before), (True, after)):
                with self.subTest(size=size, signed_in=signed_in):
                    data.seek(0)
                    line = types.SimpleNamespace(recv=data.read)
                    if taken:
                        self.assertEqual(len(wire.read_sentence(line, signed_in)[1]), size)
                    else:
                        self.assertRaises(wire.ApiError, wire.read_sentence, line, signed_in)
        many = types.SimpleNamespace(recv=io.BytesIO(wire.enc_sentence(["/x", *("=a=" + "x" * 60000 for _ in range(18))])).read)
        self.assertRaises(wire.ApiError, wire.read_sentence, many, True)


if __name__ == "__main__":
    unittest.main()
