# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What a queue shows of the traffic that went through it."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_qos as qos  # noqa: E402


class Changes(unittest.TestCase):
    """A queue of a client is one on every interface. The queues that stay keep the packets that wait in them."""

    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for dev in ("ether1", "ether2", "ether3"):
            (folder / "net" / dev).mkdir(parents=True)
        self.runs, self.refuse = [], lambda text: False
        for name, value in {"RUN": folder / "run", "STATE": folder / "queues.json", "MADE": folder / "made.json", "NETWORKS": folder / "net",
                            "_links": lambda: dict.fromkeys(("ether1", "ether2", "ether3"), False), "_up": lambda dev: 1, "_tc": self.tc,
                            "_roots": lambda: {dev: {"handle": f"{qos.MAJOR:x}:"} for dev in ("ether1", "ether2", "ether3")},
                            "_sort": lambda *_: None, "backlog": dict, "_together": lambda data: data}.items():
            self.enterContext(patch.object(qos, name, value))
        self.data = {**qos._load(), "simple": [self.queue(1)]}
        qos._apply(self.data)
        self.runs.clear()

    @staticmethod
    def queue(number):
        return {**dict.fromkeys(("max-limit", "limit-at"), "1000000/1000000"), ".id": f"*{number}", "name": f"q{number}",
                "target": f"192.0.2.{number}/32", "dst": "", "parent": "none", "queue": "default-small/default-small",
                "priority": "8/8", "disabled": False}

    def tc(self, *words, data="", **_):
        if words[0] == "-batch" and self.refuse(data):
            raise ValueError("The kernel rejected the queues")
        self.runs.append((*words, data))

    def test_one_run_for_all_interfaces(self):
        qos._apply({**self.data, "simple": [self.queue(1), self.queue(2)]})
        self.assertEqual([run[:2] for run in self.runs], [("-batch", "-")])
        lines = self.runs[0][2].splitlines()
        self.assertFalse([line for line in lines if " del " in line or "\0" in line])
        self.assertEqual({line.split()[line.split().index("dev") + 1] for line in lines}, {"ether1", "ether2", "ether3"})
        self.runs.clear()
        qos._apply({**self.data, "simple": [self.queue(1), self.queue(2)]})
        self.assertEqual(self.runs, [])

    def test_a_refusal_costs_one_interface_its_queues(self):
        self.refuse = lambda text: "ether2" in text and "root" not in text
        qos._apply({**self.data, "simple": [self.queue(1), self.queue(2)]})
        self.assertEqual([run[:5] for run in self.runs if run[0] == "qdisc"], [("qdisc", "del", "dev", "ether2", "root")])
        self.assertEqual(sum(run[0] == "-batch" for run in self.runs), 3)


class CounterTests(unittest.TestCase):
    """The counters stand in front of the queues. What a queue drops after that did not get through."""

    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(qos, "RUN", Path(folder)))
        self.enterContext(patch.object(qos, "_last", [0.0, {}, {}, {}]))
        self.enterContext(patch.object(qos, "_together", lambda data: data))
        self.enterContext(patch.object(qos, "_nft", lambda *words: self.counters.__setitem__(words[-1], (0, 0))))
        self.now = 1000.0
        self.enterContext(patch.object(qos.time, "monotonic", lambda: self.now))
        self.enterContext(patch.object(qos.time, "sleep", self.sleep))
        self.data = {"simple": [{".id": "*1", "name": "up", "parent": "none"}, {".id": "*2", "name": "child", "parent": "up"}], "tree": []}
        self.enterContext(patch.object(qos, "_load", lambda: self.data))
        self.counters, self.drops, self.later = {}, {}, lambda: None
        self.enterContext(patch.object(qos, "_counters", lambda: dict(self.counters)))
        self.enterContext(patch.object(qos, "backlog", lambda: {number: [drops, 0, 0, 0] for number, drops in self.drops.items()}))

    def sleep(self, seconds):
        self.now += seconds
        self.later()

    def test_what_is_dropped_did_not_get_through(self):
        # 1,000 packets of 1,200 bytes came to the child and 750 of them had no room.
        self.counters = {"q1_0": (1000, 1200000), "q2_0": (1000, 1200000), "q2_0_lost": (5, 6000)}
        self.drops = {4: 750}
        sizes, _ = qos._speeds(self.data)
        self.assertEqual(sizes["q2_0"], (250, 300000))
        self.assertEqual(sizes["q1_0"], (250, 300000))  # The queue above counted them too.
        self.assertEqual(sizes["q2_0_lost"], (5, 6000))

    def test_the_rate_is_that_of_what_got_through(self):
        self.counters, self.drops = {"q1_0": (0, 0), "q2_0": (0, 0)}, {4: 0}

        def later():
            self.counters, self.drops = {"q1_0": (1000, 1200000), "q2_0": (1000, 1200000)}, {4: 750}
        self.later = later
        _, rates = qos._speeds(self.data)
        self.assertEqual(rates["q2_0"], (1000, 9600000))
        self.assertEqual(rates["q1_0"], (1000, 9600000))
        # Someone else who asks at the same moment gets the same answer.
        self.assertEqual(qos._speeds(self.data)[1], rates)

    def test_more_drops_than_packets(self):
        """The two are not read at the same moment."""
        self.counters, self.drops = {"q2_0": (10, 1000)}, {4: 12}
        self.assertEqual(qos._speeds(self.data)[0]["q2_0"], (0, 0))

    def test_a_reset_leaves_the_queue_above_as_it_was(self):
        self.counters = {"q1_0": (1000, 1200000), "q2_0": (1000, 1200000)}
        self.drops = {4: 750}
        qos._reset([self.data["simple"][1]], qos.SIMPLE)
        sizes, _ = qos._speeds(self.data)
        self.assertEqual(sizes["q2_0"], (0, 0))
        self.assertEqual(sizes["q1_0"], (250, 300000))
        self.counters, self.drops = {"q1_0": (1100, 1320000), "q2_0": (100, 120000)}, {4: 790}
        sizes, _ = qos._speeds(self.data)
        self.assertEqual(sizes["q2_0"], (60, 72000))
        self.assertEqual(sizes["q1_0"], (310, 372000))

    def test_a_reset_of_the_queue_above(self):
        self.counters = {"q1_0": (1000, 1200000), "q2_0": (1000, 1200000)}
        self.drops = {4: 750}
        qos._reset([self.data["simple"][0]], qos.SIMPLE)
        self.counters = {**self.counters, "q1_0": (100, 120000), "q2_0": (1100, 1320000)}
        self.drops = {4: 790}
        sizes, _ = qos._speeds(self.data)
        self.assertEqual(sizes["q1_0"], (60, 72000))
        self.assertEqual(sizes["q2_0"], (310, 372000))


if __name__ == "__main__":
    unittest.main()
