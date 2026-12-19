# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox line editing and per-connection session state without network access."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_terminal as term


class TerminalTest(unittest.TestCase):
    def setUp(self):
        self.conn = term.Channels()
        self.window = term.Terminal(self.conn, 11, [0, 20])
        self.conn.windows[11] = self.window

    def test_input_across_packets_and_history(self):
        w = self.window
        w.feed(b"/ip addr\t\r")
        w.feed(b"\n")
        self.assertEqual(w.menu, "ip address")
        self.assertEqual(w.out.count(b"/ip address> "), 1)
        w.feed(b"draf\xc3")
        w.feed(b"\xa9\x1b[")
        w.feed(b"A")
        self.assertEqual(w.line, "/ip address")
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
        with patch.object(term.safe, "begin"), patch.object(term.safe, "commit"):
            self.conn.transition("button", "take")
            self.assertIn(b" <SAFE> abcd\x1b[1D", w.out)
            w.out.clear()
            w.feed(b"\x18")
            self.assertIn(b"Release Safe Mode using the button", w.out)
            self.assertEqual(self.conn.mode, "button")
            w.out.clear()
            self.conn.transition("button", "commit")
            self.assertIn(b"/> ", w.out)
            self.assertNotIn(b"<SAFE>", w.out)

    def test_exit_commits_but_lost_window_rolls_back(self):
        for command, outcome in ((b"/quit\r", "commit"), (b"\x04", "rollback")):
            with self.subTest(command=command), patch.object(term.safe, "begin"), \
                    patch.object(term.safe, outcome) as fn:
                w = term.Terminal(self.conn, 11, [0, 20])
                w.feed(b"\x1b[14~" + command)
                self.assertTrue(w.closed)
                fn.assert_called_once_with(self.conn.token)
                self.assertIsNone(self.conn.mode)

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
