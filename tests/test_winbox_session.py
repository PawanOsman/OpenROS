# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The session loop of the WinBox server."""
import contextlib
import importlib.machinery
import importlib.util
import io
import sys
import unittest
from pathlib import Path

BIN = Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"
sys.path.insert(0, str(BIN))
from openros_winbox_codec import M2, STD_ID, T_DWORD as U, T_MESSAGE_ARRAY as ARRAY, T_STRING as S  # noqa: E402

loader = importlib.machinery.SourceFileLoader("openros_winbox_session", str(BIN / "openros-winbox"))
winbox = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(winbox)


class Answers(unittest.TestCase):
    def test_a_value_that_cannot_be_sent_is_an_error_and_not_the_end(self):
        session = object.__new__(winbox.WinBoxSession)
        request = M2().add(winbox.T_DWORD_ARRAY, winbox.SYS_TO, [20, 1]).add(U, winbox.SYS_CMD, 0xFE0004).add(U, winbox.SYS_REQID, 9)
        for value in ("name", -1, 1 << 32, None):
            with self.subTest(value=value), contextlib.redirect_stderr(io.StringIO()) as log:
                reply = M2().add(ARRAY, 0xFE0002, [M2().add(U, STD_ID, value)])
                answer = M2.parse(session.answer(request, reply))
                self.assertEqual((answer.get(winbox.SYS_REQID), answer.get(winbox.SYS_ERRNO)), (9, 0xFE0006))
                self.assertIn("[20, 1]", log.getvalue())
        good = M2().add(S, 1, "x")
        self.assertEqual(session.answer(request, good), good.serialize())


if __name__ == "__main__":
    unittest.main()
