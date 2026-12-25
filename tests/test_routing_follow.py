# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""When the routing templates are looked at again."""
import errno
import socket
import struct
import sys
import tempfile
import unittest
from concurrent.futures import Future
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_routing_follow as follow  # noqa: E402


class Pool:
    def __init__(self):
        self.tasks = []

    def submit(self, work):
        self.tasks.append(Future())
        return self.tasks[-1]


class Sieve(unittest.TestCase):
    def passes(self, message):
        """What the kernel does with a message. The filter has loads, tests for equality and answers only."""
        code, count = follow._sieve()
        self.assertEqual(len(code), 8 * count)
        steps, at, held = list(struct.iter_unpack("=HBBI", code)), 0, 0
        while True:
            kind, yes, no, value = steps[at]
            at += 1
            if kind == 0x30:
                held = message[value]
            elif kind == 0x15:
                at += yes if held == value else no
            else:
                return value > 0

    def test_only_routes_that_a_protocol_can_take_over_are_heard(self):
        def message(kind, origin):
            return struct.pack("=IHHII", 28, kind, 0, 0, 0) + bytes([2, 24, 0, 0, 254, origin, 0, 1, 0, 0, 0, 0])
        for kind in (24, 25):
            self.assertEqual([origin for origin in range(256) if self.passes(message(kind, origin))], [4, 16, 248])
        for kind in (16, 17, 20, 21):
            self.assertTrue(self.passes(message(kind, 186)))


class Following(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.lists, self.now, self.pool = folder / "sections.json", 100.0, Pool()
        for module, name in ((follow.openros_sections, "STORE"), (follow.openros_firewall, "STATE")):
            self.enterContext(patch.object(module, name, folder / (module.__name__ + ".json")))
        self.enterContext(patch.object(follow.openros_routing_detect, "CACHE", folder / "samples.json"))
        self.lists = follow.openros_sections.STORE
        self.kernel, end = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(self.kernel.close)
        self.addCleanup(end.close)
        end.setblocking(False)
        self.follower = follow.Follower(listen=lambda: end, clock=lambda: self.now)

    def poll(self, seconds=0.0):
        self.now += seconds
        self.follower.poll(self.pool)
        return len(self.pool.tasks)

    def settle(self):
        self.poll()
        self.poll(1)
        self.pool.tasks[-1].set_result(None)
        return len(self.pool.tasks)

    def test_it_looks_once_at_the_start_and_then_only_after_an_event(self):
        self.assertEqual(self.poll(), 0)
        self.assertEqual(self.settle(), 1)
        self.assertEqual([self.poll(5) for _ in range(3)], [1, 1, 1])
        self.kernel.send(b"an address")
        self.assertEqual((self.poll(), self.poll(0.25), self.poll(0.25)), (1, 1, 2))

    def test_a_list_is_followed_through_its_file(self):
        self.settle()
        self.lists.write_text("{}")
        self.assertEqual((self.poll(), self.poll(1)), (1, 2))
        self.pool.tasks[-1].set_result(None)
        follow.openros_routing_detect.CACHE.write_text("{}")
        self.assertEqual((self.poll(), self.poll(1)), (2, 3))

    def test_many_events_are_one_look_that_is_not_put_off_for_ever(self):
        self.settle()
        found = []
        for _ in range(20):
            self.kernel.send(b"x")
            found.append(self.poll(0.25))
        # A look that is still running is not started a second time.
        self.assertEqual((found[11], found[13], found[-1]), (1, 2, 2))

    def test_an_event_during_a_look_brings_another_one(self):
        self.settle()
        self.kernel.send(b"x")
        self.poll()
        self.assertEqual(self.poll(1), 2)
        self.kernel.send(b"x")
        self.assertEqual((self.poll(1), self.poll(5)), (2, 2))
        self.pool.tasks[-1].set_exception(ValueError("private"))
        with patch.object(follow.syslog, "syslog") as log:
            self.assertEqual(self.poll(1), 3)
        self.assertNotIn("private", str(log.call_args))

    def test_lost_messages_count_and_a_broken_socket_is_opened_again(self):
        self.settle()

        class Broken:
            def __init__(self, *codes):
                self.codes = [*codes]

            def recv(self, _):
                raise OSError(self.codes.pop(0), "") if self.codes else BlockingIOError()

            def close(self):
                self.codes = None
        self.follower.sock = Broken(errno.ENOBUFS)
        self.assertEqual((self.poll(), self.poll(1)), (1, 2))
        self.pool.tasks[-1].set_result(None)
        broken = self.follower.sock = Broken(errno.EBADF)
        self.poll()
        self.assertIsNone(broken.codes)
        self.poll()
        self.assertIsNotNone(self.follower.sock)


if __name__ == "__main__":
    unittest.main()
