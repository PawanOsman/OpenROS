# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The block lists of /ip dns adlist: their names are outside the configuration, and a worker reads them."""
import fcntl
import json
import os
from pathlib import Path
import random
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_dns_lists as lists  # noqa: E402
import openros_dns_proxy as proxy  # noqa: E402
import openros_files as files  # noqa: E402
import openros_https as https  # noqa: E402
import openros_network as net  # noqa: E402
import openros_provider as provider  # noqa: E402
import openros_resolver as resolver  # noqa: E402
import openros_storage as storage  # noqa: E402

AD = resolver.AD
URL = "https://lists.example.test/names.txt"
LIST = b"# note\n0.0.0.0 ads.example.test tracker.example.test\n127.0.0.1 localhost\nplain.example.test\n0.0.0.0 0.0.0.0\n"


class Place(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(lists, "DIRECTORY", self.root / "lists"))


class Names(Place):
    def test_which_lines_have_a_name(self):
        for line, names, skipped in (
                (b"\xef\xbb\xbf0.0.0.0 A.Example.Test. # note\r\n", ["a.example.test"], 0), (b":: a_b.example.test b.test", ["a_b.example.test", "b.test"], 0),
                (b"one.test", ["one.test"], 0), (b"# only a note", [], 0), (b"", [], 0), (b"0.0.0.0 localhost", [], 0), (b"0.0.0.0", [], 1),
                (b"0.0.0.0 0.0.0.0", [], 1), (b"192.0.2.1 other.test", [], 1), (b"some words about example.test", [], 1), (b"||ads.test^", [], 1),
                (b"0.0.0.0 broadcasthost", [], 1), (b"*.wild.test", [], 1), ("0.0.0.0 b\u00fccher.test".encode(), [], 1), (b"a" * 64 + b".test", [], 1)):
            with self.subTest(line):
                found, passed = lists.parse([b"zz.test", line])
                self.assertEqual((sorted(found), passed), (sorted(map(lists.hashed, ["zz.test", *names])), skipped))
        with self.assertRaisesRegex(ValueError, "no names"):
            lists.parse([b"# nothing", b"!!"])
        with patch.object(lists, "MOST", 1), self.assertRaisesRegex(ValueError, "2 names, more than 1"):
            lists.parse([b"a.test", b"b.test"])

    def test_a_file_belongs_to_one_source(self):
        row, other = {".id": "*1", "url": URL}, {".id": "*1", "url": URL + "2"}
        self.assertIsNone(lists.head(row))
        lists.publish(lists.prepare(row, *lists.parse([b"b.test", b"a.test", b"b.test", b"??"]), 1000), row)
        found = lists.head(row)
        self.assertEqual((found["names"], found["skipped"], found["updated"], lists.head(other)), (2, 1, 1000, None))
        self.assertEqual(lists.path(row).stat().st_size, lists.HEAD.size + 16)
        names = lists.Names("*1", lists.source(row).hex())
        self.assertEqual([lists.hashed(name) in names for name in ("a.test", "b.test", "c.test", "test")], [True, True, False, False])
        with self.assertRaises(ValueError):
            lists.Names("*1", lists.source(other).hex())
        # A new file is seen, and what was mapped before stays readable until it is dropped.
        lists.publish(lists.prepare(row, *lists.parse([b"c.test"])), row)
        self.assertFalse(names.current("*1", names.origin))
        self.assertIn(lists.hashed("a.test"), names)
        lists.path(row).write_bytes(lists.path(row).read_bytes()[:-1])
        self.assertIsNone(lists.head(row))

    def test_all_lists_together_have_a_limit_and_leftovers_go(self):
        one, two = {".id": "*1", "url": URL}, {".id": "*2", "url": URL}
        lists.publish(lists.prepare(one, *lists.parse([b"a.test", b"b.test"])), one)
        with patch.object(lists, "TOTAL", 3):
            with self.assertRaisesRegex(ValueError, "together"):
                lists.prepare(two, *lists.parse([b"c.test", b"d.test"]))
            # A new version of a list takes the place of the old one.
            lists.publish(lists.prepare(one, *lists.parse([b"a.test", b"b.test", b"c.test"])), one)
        lists.prepare(two, *lists.parse([b"c.test"]))
        self.assertEqual(len(list(lists.DIRECTORY.iterdir())), 2)
        lists.tidy([one])
        self.assertEqual([item.name for item in lists.DIRECTORY.iterdir()], ["1"])
        lists.tidy([])
        self.assertEqual(list(lists.DIRECTORY.iterdir()), [])

    def test_many_names_stay_small_and_quick(self):
        chance = random.Random(1)
        body = [b"0.0.0.0 h%06x.zone%d.test\n" % (number, chance.randrange(999)) for number in range(100000)]
        row = {".id": "*1", "url": URL}
        lists.publish(lists.prepare(row, *lists.parse(body)), row)
        self.assertLess(lists.path(row).stat().st_size, 9 * len(body))
        names = lists.Names("*1", lists.source(row).hex())
        self.assertTrue(all(lists.hashed(line.split()[1].decode()) in names for line in body[::97]))
        self.assertFalse(any(lists.hashed(f"www.host{number}.example") in names for number in range(5000)))


class Menu(Place):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(net, "STATE", self.root / "network.json"))
        self.enterContext(patch.object(provider, "RUN", self.root))
        self.enterContext(patch.object(files, "DIRECTORY", self.root / "files"))
        self.enterContext(patch.object(resolver, "_marker", lambda row: self.root / f"marker{row['.id'][1:]}.json"))
        self.plans, self.workers, self.told = [], [], []
        self.enterContext(patch.object(provider, "worker", lambda *a: self.workers.append(a[1])))
        self.enterContext(patch.object(proxy, "control", self.control))

        def restart(cfg):
            resolver.schedule(cfg)
            self.plans.append(resolver.plan(cfg))
        self.enterContext(patch.object(net, "restart_dns", restart))
        (self.root / "files").mkdir(mode=0o700)

    def control(self, action, **_):
        self.told.append(action)
        return {}

    def change(self, verb, **attrs):
        return resolver.change(AD, verb, {".id" if key == "id" else key.replace("_", "-"): value for key, value in attrs.items()})

    def row(self):
        row, = resolver.read(AD)
        return row

    def saved(self):
        return json.loads(net.STATE.read_text())[resolver.KEY][AD]

    def refresh(self, answer):
        """One turn of the worker, in this process."""
        def fetch(*_, **__):
            # Whoever wants to change the configuration meanwhile can.
            with provider.locked("network", wait=False):
                pass
            if isinstance(answer, Exception):
                raise answer
            return answer
        row, = self.saved()
        with patch.object(https, "fetch", fetch), patch("openros_crl.context", lambda service: service):
            resolver._refresh(row, resolver._state(row).get("tries", 0) + 1)

    def test_a_list_is_added_before_it_is_downloaded(self):
        with patch.object(https, "fetch", side_effect=AssertionError):
            added = self.change("add", url=URL)
        self.assertEqual((added["name-count"], added["refresh-status"], added["problem"]), (0, "waiting", ""))
        self.assertEqual(self.workers, ["adlist-refresh"])
        self.assertEqual(self.plans[-1]["lists"], {added[".id"]: lists.source({"url": URL}).hex()})
        self.refresh(ValueError("The address of lists.example.test cannot be found now"))
        row = self.row()
        self.assertEqual((row["name-count"], row["refresh-status"], row["problem"]),
                         (0, "failed", "The address of lists.example.test cannot be found now"))
        self.refresh(LIST)
        row = self.row()
        self.assertEqual((row["name-count"], row["skipped-lines"], row["refresh-status"], row["problem"]), (3, 1, "ok", ""))
        self.assertEqual(self.told[-2:], ["lists", "hits"])
        # The configuration has the source and nothing that was downloaded.
        self.assertEqual(self.saved(), [{".id": added[".id"], "disabled": False, "url": URL}])
        self.assertIsNone(resolver._due(self.saved()[0]))

    def test_a_source_that_can_never_work_is_refused_at_once(self):
        for url in ("https://192.168.1.5/a", "https://127.0.0.1/a", "https://999.1.1.1/a", "http://lists.example.test/a",
                    "https://lists.example.test:8443/a", "https://lists.example.test/a?b=1"):
            with self.subTest(url), self.assertRaises(ValueError):
                self.change("add", url=url)
        self.assertEqual(self.workers, [])

    def test_the_pauses_between_tries_grow_and_old_names_stay(self):
        self.change("add", url=URL)
        self.refresh(LIST)
        row, = self.saved()
        waits = []
        for _ in range(10):
            self.refresh(OSError(113, "No route to host"))
            waits.append(round(resolver._due(row) - time.monotonic()))
        self.assertEqual(waits, [10, 20, 40, 80, 160, 320, 640, 900, 900, 900])
        shown = self.row()
        self.assertEqual((shown["name-count"], shown["problem"], shown["refresh-status"]), (3, "no route to host", "failed"))
        self.refresh(b"fresh.example.test\n")
        self.assertEqual((self.row()["name-count"], resolver._due(row)), (1, None))

    def test_a_list_is_read_again_after_its_interval(self):
        self.change("add", url=URL, refresh_interval=300)
        self.refresh(LIST)
        row, = self.saved()
        self.assertAlmostEqual(resolver._due(row) - time.monotonic(), 300, delta=3)
        # A clock that was set back does not put it off for longer than that.
        with patch.object(resolver.time, "time", lambda: 1000.0):
            self.assertAlmostEqual(resolver._due(row) - time.monotonic(), 300, delta=3)

    def test_reload_and_pause(self):
        key = self.change("add", url=URL)[".id"]
        self.refresh(LIST)
        before = net.STATE.read_bytes()
        self.workers.clear()
        self.assertEqual(self.change("reload", id=key)["refresh-status"], "waiting")
        self.assertEqual((net.STATE.read_bytes(), self.workers, resolver._due(self.saved()[0])), (before, ["adlist-refresh"], 0))
        self.refresh(b"other.example.test\n")
        self.assertEqual(self.row()["name-count"], 1)
        self.change("pause", id=key, pause_duration=60)
        self.assertEqual((self.plans[-1]["lists"], self.row()["refresh-status"], self.row()["name-count"]), ({}, "paused", 1))
        self.assertTrue(resolver._waits(net.load()))
        with patch.object(resolver.time, "time", lambda now=time.time(): now + 61):
            resolver._resume()
        self.assertEqual((list(self.plans[-1]["lists"]), self.saved()), ([key], [{".id": key, "disabled": False, "url": URL}]))
        self.assertFalse(resolver._waits(net.load()))

    def test_another_source_starts_without_names(self):
        key = self.change("add", url=URL)[".id"]
        self.refresh(LIST)
        self.change("set", id=key, url=URL + "2")
        self.assertEqual((self.row()["name-count"], resolver._due(self.saved()[0])), (0, 0))
        # A download that was for the old source comes too late.
        old = {".id": key, "disabled": False, "url": URL}
        with patch.object(https, "fetch", lambda *a, **k: b"late.example.test\n"), patch("openros_crl.context"):
            resolver._refresh(old, 1)
        self.assertEqual((self.row()["name-count"], len(list(lists.DIRECTORY.iterdir()))), (0, 1))
        self.change("remove", id=key)
        self.assertEqual((resolver.read(AD), list(lists.DIRECTORY.iterdir())), ([], []))

    def test_a_file_of_the_router_is_read_at_once(self):
        with self.assertRaises(OSError):
            self.change("add", file="block.txt")
        self.assertFalse(net.STATE.exists())
        block = self.root / "files/block.txt"
        # More than the console can write into one file, as an upload can be.
        block.write_bytes(b"".join(b"0.0.0.0 n%d.example.test\n" % number for number in range(5000)))
        block.chmod(0o600)
        row = self.change("add", file="block.txt")
        self.assertEqual((row["name-count"], row["refresh-status"], self.workers), (5000, "manual", []))
        block.write_text("one.example.test\n")
        self.assertEqual(self.change("reload", id=row[".id"])["name-count"], 1)
        self.assertEqual(self.told[-1], "lists")
        block.unlink()
        with self.assertRaises(OSError):
            self.change("reload", id=row[".id"])
        self.assertEqual(self.row()["name-count"], 1)
        # A restored configuration on a router without the file says what is missing.
        lists.forget(row)
        self.assertTrue(resolver._waits(net.load()))
        resolver._refresh(self.saved()[0], 1)
        self.assertEqual((self.row()["name-count"], self.row()["problem"]), (0, "there is no file block.txt"))

    def test_an_older_configuration_gives_its_names_away(self):
        old = {".id": "*0000000A", "disabled": False, "url": URL, "_names": ["a.example.test", "b.example.test"], "_updated": 1700000000}
        cfg = {resolver.KEY: {AD: [old], resolver.FWD: []}}
        net.STATE.write_text(json.dumps(cfg))
        resolver.validate(net.load())
        with patch.object(resolver.os, "_exit", side_effect=SystemExit), self.assertRaises(SystemExit):
            # Nothing else waits, so the worker ends after it.
            resolver._settle()
        self.assertEqual(self.saved(), [{".id": "*0000000A", "disabled": False, "url": URL}])
        self.assertEqual((self.row()["name-count"], self.row()["last-update"]), (2, 1700000000))
        # The start of the DNS service has them in time too.
        lists.forget(old)
        resolver.schedule(json.loads(json.dumps(cfg)))
        self.assertEqual((lists.head(old)["names"], self.workers), (2, ["adlist-refresh"]))

    def test_a_backup_has_no_names(self):
        self.change("add", url=URL)
        self.refresh(LIST)
        self.assertFalse(any(storage._managed(f"{parent}{lists.DIRECTORY.name}/1") for parent in ("", "openros/")))
        self.assertNotIn("example.test\"", net.STATE.read_text().replace(URL, ""))

    def test_the_last_worker_gives_its_mark_back_before_it_ends(self):
        mark = os.open(self.root / "openros-adlist-refresh-worker.lock", os.O_CREAT | os.O_WRONLY)
        fcntl.flock(mark, fcntl.LOCK_EX)
        net.STATE.write_text("{}")

        def ends(_):
            with open(self.root / "openros-adlist-refresh-worker.lock") as other:
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError), provider.locked("network", wait=False):
                pass
            raise SystemExit
        with patch.object(resolver.os, "_exit", ends), self.assertRaises(SystemExit):
            resolver._settle()


class Cache(Place):
    def test_the_cache_blocks_names_and_what_is_below_them(self):
        try:
            import dns.message
            import dns.rcode
        except ImportError:
            self.skipTest("dnspython is needed")
        row, other = {".id": "*1", "url": URL}, {".id": "*2", "url": URL + "2"}
        lists.publish(lists.prepare(row, *lists.parse([b"ads.example.test"])), row)
        plan = {"rules": {}, "static": [], "settings": {}, "lists": {item[".id"]: lists.source(item).hex() for item in (row, other)},
                "dynamic": False, "explicit": True, "servers": [], "gate": None}
        engine = proxy.Resolver(plan)

        def ask(name):
            return dns.rcode.to_text(dns.message.from_wire(engine.resolve(dns.message.make_query(name, "A").to_wire(), False)).rcode())
        self.assertEqual([ask(name) for name in ("ads.example.test", "x.ads.example.test")], ["NXDOMAIN"] * 2)
        self.assertNotEqual(ask("example.test"), "NXDOMAIN")
        self.assertEqual(engine.inspect({"action": "hits"}), {"*1": 2, "*2": 0})
        # The second list arrives later, without another plan.
        lists.publish(lists.prepare(other, *lists.parse([b"late.example.test"])), other)
        self.assertNotEqual(ask("late.example.test"), "NXDOMAIN")
        first = engine.blocks["*1"]
        engine.inspect({"action": "lists"})
        self.assertEqual((ask("late.example.test"), engine.blocks["*1"] is first), ("NXDOMAIN", True))
        engine.configure({**plan, "lists": {}})
        self.assertNotEqual(ask("ads.example.test"), "NXDOMAIN")


if __name__ == "__main__":
    unittest.main()
