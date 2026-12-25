# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""An interface that comes up gets its queues and its place in the rules at once, and a burst of them is one look."""
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "rootfs/usr/local/bin"), str(ROOT / "tests")]
import sandbox  # noqa: E402,F401
import openros_firewall as firewall  # noqa: E402
import openros_firewall_rules as rules  # noqa: E402
import openros_link_follow as links  # noqa: E402
import openros_qos as qos  # noqa: E402


class Looks(unittest.TestCase):
    def setUp(self):
        self.now, self.done, self.failed = {"lo"}, [], []
        self.follower = links.Follower(work=self.work, seen=lambda: set(self.now))

    def work(self):
        self.done.append(set(self.now))
        return self.failed

    def test_only_what_matters_is_work(self):
        self.assertTrue(self.follower.look())
        self.assertFalse(self.follower.look())
        self.now.add("ppp0")
        self.assertTrue(self.follower.look())
        self.assertEqual(self.done, [{"lo"}, {"lo", "ppp0"}])

    def test_a_failure_is_told_once_and_does_not_end_it(self):
        self.failed = ["openros_qos: ValueError"]
        with patch.object(links.syslog, "syslog") as told:
            self.follower.look()
            self.now.add("ppp0")
            self.follower.look()
        self.assertEqual((len(self.done), told.call_count), (2, 1))

    def start(self):
        ours, kernel = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(kernel.close)

        def follow():
            with ours:
                try:
                    self.follower.follow(ours)
                except OSError:
                    pass  # the test is over
        thread = threading.Thread(target=follow, daemon=True)
        thread.start()
        while not self.done:
            time.sleep(0.01)
        return kernel

    def test_a_burst_is_one_look(self):
        kernel = self.start()
        for number in range(40):
            self.now = {"lo", *(f"ppp{n}" for n in range(number + 1))}
            kernel.send(b"link")
        since = time.monotonic()
        while len(self.done) < 2 and time.monotonic() - since < 5:
            time.sleep(0.01)
        self.assertLess(time.monotonic() - since, 1)
        time.sleep(links.QUIET * 2)
        self.assertEqual((len(self.done), len(self.done[1])), (2, 41))

    def test_messages_without_an_end_are_looked_at_in_between(self):
        kernel, since = self.start(), time.monotonic()
        while time.monotonic() - since < links.LATEST * 1.6:
            self.now = {"lo", f"ppp{time.monotonic()}"}
            kernel.send(b"link")
            time.sleep(links.QUIET / 4)
        self.assertGreaterEqual(len(self.done), 2)
        self.assertLessEqual(len(self.done), 4)

    def test_lost_messages_are_messages(self):
        class Full:
            def settimeout(self, wait):
                pass

            def recv(self, size):
                raise OSError(links.errno.ENOBUFS, "full")
        self.assertTrue(links.heard(Full(), 1))

    def test_an_interface_is_its_name_its_number_and_its_state(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(links, "LINKS", Path(folder)):
            for name, index, flags in (("ether1", "2", "0x1003"), ("lan", "3", "0x1002")):
                (Path(folder) / name).mkdir()
                (Path(folder) / name / "ifindex").write_text(index)
                (Path(folder) / name / "flags").write_text(flags)
            (Path(folder) / "gone").mkdir()
            self.assertEqual(links.seen(), {("ether1", "2", 1, ""), ("lan", "3", 0, "")})

    def test_one_that_fails_does_not_stop_the_other(self):
        with patch.object(firewall, "refresh_interfaces", side_effect=ValueError), patch.object(qos, "refresh") as queues:
            queues.__module__ = "openros_qos"
            self.assertEqual(len(links.work()), 1)
            queues.assert_called_once()


class Groups(unittest.TestCase):
    """The sets of the interface lists follow without a new table."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.enterContext(patch.object(firewall, "GROUPS", Path(folder.name) / "groups.json"))
        self.now = {"static": {"ether1"}, "wan": set()}
        self.enterContext(patch.object(rules, "members", lambda names: {name: self.now[name] for name in names}))
        self.nft = self.enterContext(patch.object(firewall, "_nft"))
        self.reload = self.enterContext(patch.object(firewall, "reload"))
        self.enterContext(patch.object(firewall.ports, "refresh"))
        self.enterContext(patch("openros_ipv6.refresh_bridges"))
        firewall._note("4", {"groups": {"static": ["ether1"], "wan": []}, "offset": None, "gateways": [],
                             "tables": {"inet openros": ["static", "wan"], "ip openros_nat": ["static"]}})

    def test_nothing_moved(self):
        self.assertFalse(firewall.refresh_interfaces())
        self.nft.assert_not_called()

    def test_only_the_sets_that_changed(self):
        self.now["static"] = {"ether1", "lb"}
        self.assertTrue(firewall.refresh_interfaces())
        self.reload.assert_not_called()
        (call,), name = self.nft.call_args_list, rules.group_name("static")
        self.assertEqual(sorted(call.kwargs["data"].splitlines()), sorted(
            line for table in ("inet openros", "ip openros_nat")
            for line in (f"flush set {table} {name}", f'add element {table} {name} {{ "ether1", "lb" }}')))
        self.assertEqual(json.loads(firewall.GROUPS.read_text())["4"]["groups"]["static"], ["ether1", "lb"])
        self.assertFalse(firewall.refresh_interfaces())
        self.now["static"] = set()
        self.assertTrue(firewall.refresh_interfaces())
        self.assertNotIn("add element", self.nft.call_args.kwargs["data"])

    def test_the_rules_are_written_again_when_the_kernel_does_not_know_the_sets(self):
        self.now["static"] = {"lb"}
        self.nft.side_effect = ValueError
        self.assertTrue(firewall.refresh_interfaces())
        self.reload.assert_called_once()

    def test_what_an_older_version_remembered_has_no_tables(self):
        firewall._note("4", {"groups": {"static": ["ether1"]}, "offset": None, "gateways": []})
        self.now["static"] = {"lb"}
        firewall.refresh_interfaces()
        self.reload.assert_called_once()


class Queues(unittest.TestCase):
    def test_one_question_for_the_queues_of_all_interfaces(self):
        rows = [{"kind": "htb", "handle": "7100:", "root": True, "dev": "ether1"}, {"kind": "fq_codel", "parent": "7100:1", "dev": "ether1"},
                {"kind": "noqueue", "handle": "0:", "root": True, "dev": "lb"}]
        with patch.object(qos, "_tc", return_value=rows) as asked:
            self.assertEqual({dev: row["kind"] for dev, row in qos._roots().items()}, {"ether1": "htb", "lb": "noqueue"})
        asked.assert_called_once()

    def test_no_work_without_queues(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(qos, "STATE", Path(folder) / "qos.json"), \
                patch.object(qos, "MADE", Path(folder) / "made"), patch.object(qos, "_locked") as lock:
            qos.refresh()
            lock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
