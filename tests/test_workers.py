# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Background workers that died are started again, and those that were stopped are not."""
import ast
import fcntl
import importlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "rootfs/usr/local/bin"
sys.path[:0] = [str(BIN), str(ROOT / "tests")]
import engine_fixture  # noqa: E402
import openros_dns_proxy as proxy  # noqa: E402
import openros_packages as packages  # noqa: E402
import openros_provider as provider  # noqa: E402
import openros_storage as storage  # noqa: E402
import openros_workers as workers  # noqa: E402

PROGRAM = f"""import sys
sys.path.insert(0, {str(BIN)!r})
import openros_provider
import os, time
print("up", os.environ.get("OPENROS_WORKER"), file=open("up", "w"))
"""


def until(check, seconds=10):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.02)
    return False


class Folder(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for target, attribute in ((provider, "RUN"), (workers, "RUN"), (provider, "ETC")):
            self.enterContext(patch.object(target, attribute, self.root))

    def note(self, service="eoip"):
        return self.root / f"openros-{service}-worker.lock"


class Life(Folder):
    """Real processes, with the lock and the file of a service that nobody else has."""

    def begin(self, rest):
        script = self.root / "program.py"
        script.write_text(PROGRAM + rest)
        started, real = [], subprocess.Popen
        def popen(*args, **more):
            started.append(real(*args, cwd=self.root, **more))
            self.addCleanup(started[-1].wait)
            self.addCleanup(started[-1].kill)
            return started[-1]
        with patch.object(provider.subprocess, "Popen", popen):
            provider.worker(script, "eoip")
            provider.worker(script, "eoip")
        self.assertEqual(len(started), 1)
        return started[0]

    def up(self):
        self.assertTrue(until(lambda: (self.root / "up").exists() and (self.root / "up").read_text()))
        # What the worker starts itself is no worker.
        self.assertEqual((self.root / "up").read_text(), "up None\n")

    def test_one_that_is_killed_is_missed(self):
        child = self.begin("time.sleep(60)")
        self.up()
        self.assertEqual((self.note().read_text(), workers.lost()), ("eoip\n", []))
        child.kill()
        child.wait()
        self.assertEqual(workers.lost(), ["eoip"])

    def test_one_that_was_asked_to_end_is_not(self):
        child = self.begin("time.sleep(60)")
        self.up()
        child.terminate()
        self.assertEqual(child.wait(), -signal.SIGTERM)
        self.assertEqual((self.note().read_text(), workers.lost()), ("", []))

    def test_a_program_with_a_handler_of_its_own_keeps_it(self):
        child = self.begin("import signal\nsignal.signal(signal.SIGTERM, lambda *_: sys.exit(3))\nopen('up2', 'w').close()\ntime.sleep(60)")
        self.assertTrue(until((self.root / "up2").exists))
        child.terminate()
        self.assertEqual((child.wait(), workers.lost()), (3, []))

    def test_the_ways_to_end(self):
        for rest, missed in (("", []), ("raise SystemExit(0)", []), ("raise ValueError", ["eoip"]),
                             ("openros_provider.workers.leave()", []), ("os._exit(1)", ["eoip"]),
                             # A helper that ends says nothing about the worker, which then dies.
                             ("if not os.fork():\n    sys.exit()\nos.wait()\nos.kill(os.getpid(), 9)", ["eoip"])):
            with self.subTest(rest=rest):
                self.begin(rest).wait()
                self.assertEqual(workers.lost(), missed)

    def test_a_worker_that_cannot_start_leaves_nothing_behind(self):
        with patch.object(provider.subprocess, "Popen", side_effect=OSError), self.assertRaises(OSError):
            provider.worker("nothing.py", "eoip")
        self.assertEqual(workers.lost(), [])

    def test_another_file_with_the_number_of_the_lock_is_not_emptied(self):
        self.begin("number = openros_provider.workers._mine[0]\nos.close(number)\n"
                   "os.dup2(os.open('kept', os.O_CREAT | os.O_RDWR), number)\nos.write(number, b'data')").wait()
        self.assertEqual((self.root / "kept").read_bytes(), b"data")


class Watched(Folder):
    """What the scheduler does. The clock and the process that brings workers back are stand-ins."""

    def setUp(self):
        super().setUp()
        self.now, self.begun, self.running = 1000.0, [], False
        self.enterContext(patch.object(workers, "time", SimpleNamespace(monotonic=lambda: self.now)))
        def popen(words, **more):
            self.assertEqual(words[:3], [sys.executable, "-B", str(BIN / "openros_workers.py")])
            self.begun.append(words[3:])
            return SimpleNamespace(poll=lambda: None if self.running else 0)
        self.enterContext(patch.object(workers, "subprocess", SimpleNamespace(Popen=popen, DEVNULL=None)))
        self.keeper = workers.Keeper()

    def times(self, seconds):
        """The seconds at which something was started."""
        found, start = [], self.now
        while self.now < start + seconds:
            before = len(self.begun)
            self.keeper.poll()
            if len(self.begun) > before:
                found.append(int(self.now - start))
            self.now += 0.25
        return found

    def test_nothing_starts_while_all_is_well(self):
        self.note("dude").write_text("")
        with self.note().open("w") as lock:
            lock.write("eoip\n")
            lock.flush()
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertEqual(self.times(60), [])
        self.assertEqual(self.times(4), [0])

    def test_one_that_dies_again_and_again_gets_longer_pauses(self):
        self.note().write_text("eoip\n")
        found = self.times(1600)
        self.assertEqual(found[:6], [0, 5, 15, 35, 75, 155])
        self.assertEqual({b - a for a, b in zip(found[7:], found[8:])}, {300})
        # After it lived for a while the next death is a new one.
        self.note().write_text("")
        self.times(400)
        self.note().write_text("eoip\n")
        self.assertEqual(self.times(12), [0, 5])

    def test_one_process_brings_back_all_of_them(self):
        for name in ("eoip", "dude"):
            self.note(name).write_text(name + "\n")
        self.running = True
        self.assertEqual(self.times(100), [0])
        self.assertEqual(self.begun, [["dude", "eoip"]])

    def test_without_memory_nothing_starts(self):
        self.note().write_text("eoip\n")
        self.keeper.poll(False)
        self.now += 6
        self.assertEqual(self.begun, [])
        self.keeper.poll(True)
        self.assertEqual(self.begun, [["eoip"]])

    def test_a_cache_keeps_its_process_in_a_file_of_its_own(self):
        owner = self.root / "openros-webcache/owner"
        owner.parent.mkdir()
        birth = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[19]
        for saved, gone in (({"pid": os.getpid(), "birth": birth}, []), ({"pid": os.getpid(), "birth": "1"}, ["web-cache"]),
                            ({"pid": 2 ** 30, "birth": birth}, ["web-cache"])):
            with self.subTest(saved=saved):
                owner.write_text(json.dumps(saved))
                self.assertEqual(workers.lost(), gone)
        owner.unlink()
        self.assertEqual(workers.lost(), [])


class Back(Folder):
    """The process that brings a worker back."""

    def setUp(self):
        super().setUp()
        self.started, self.module = [], SimpleNamespace(__file__="/x/openros_eoip.py")
        self.enterContext(patch.object(importlib, "import_module", lambda name: self.module))
        self.enterContext(patch.object(packages, "enabled", lambda name: name != "dude"))
        self.enterContext(patch.object(provider, "worker", self.start))
        self.locks = []
        self.addCleanup(lambda: [lock.close() for lock in self.locks])

    def start(self, script, service):
        self.started.append((script, service))
        lock = self.note(service).open("w")
        lock.write(service + "\n")
        lock.flush()
        fcntl.flock(lock, fcntl.LOCK_EX)
        self.locks.append(lock)

    def test_the_settings_decide(self):
        for wanted in (False, True):
            with self.subTest(wanted=wanted), patch.dict(workers.WORKERS, {"eoip": ("openros_eoip", None, lambda module: wanted)}):
                self.note().write_text("eoip\n")
                self.started.clear()
                self.assertIs(workers.revive("eoip"), wanted)
                self.assertEqual(self.started, [("/x/openros_eoip.py", "eoip")] if wanted else [])
                # With nothing to do nobody asks again.
                self.assertEqual(self.note().read_text(), "eoip\n" if wanted else "")
                self.assertEqual(workers.lost(), [])

    def test_a_module_that_starts_the_worker_by_itself(self):
        self.module.boot = lambda: self.start("/x/openros_eoip.py", "eoip")
        self.note().write_text("eoip\n")
        self.assertIs(workers.revive("eoip"), True)
        self.assertEqual(len(self.started), 1)

    def test_a_package_that_is_off(self):
        self.note("dude").write_text("dude\n")
        self.assertIs(workers.revive("dude"), False)
        self.assertEqual((self.started, workers.lost()), ([], []))

    def test_an_error_is_told_without_its_text_and_tried_again(self):
        import syslog
        said = []
        def broken():
            raise ValueError("a password")
        self.module.boot = broken
        for name in ("eoip", "iot"):
            self.note(name).write_text(name + "\n")
        with patch.object(syslog, "syslog", lambda level, text: said.append(text)), patch.object(syslog, "openlog"), \
                patch.object(signal, "alarm"):
            workers.main(["eoip", "iot"])
        self.assertEqual(said, [f"The background worker {name} died and could not be started: ValueError" for name in ("eoip", "iot")])
        self.assertEqual(workers.lost(), ["eoip", "iot"])

    def test_a_cache_that_does_not_come_up_is_tried_again(self):
        owner = self.root / "openros-webcache/owner"
        owner.parent.mkdir()
        owner.write_text(json.dumps({"pid": 2 ** 30, "birth": "1"}))
        def broken():
            owner.unlink()
            raise ValueError
        self.module.boot = broken
        with self.assertRaises(ValueError):
            workers.revive("web-cache")
        self.assertEqual(workers.lost(), ["web-cache"])
        # Now it is switched off.
        self.module.boot = lambda: None
        self.assertIs(workers.revive("web-cache"), False)
        self.assertEqual(workers.lost(), [])


class Table(unittest.TestCase):
    def services(self):
        """Every service of a worker that the code starts, with the file that starts it."""
        for path in BIN.glob("openros_*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            names = {node.targets[0].id: node.value.args[0].value for node in tree.body
                     if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and node.value.args
                     and isinstance(node.value.args[0], ast.Constant) and isinstance(node.targets[0], ast.Name)
                     and ast.unparse(node.value.func).endswith("Database")}
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and ast.unparse(node.func) in ("worker", "provider.worker") and len(node.args) == 2:
                    service = node.args[1]
                    if isinstance(service, ast.Constant):
                        yield path.stem, service.value
                    elif path.stem != "openros_workers":
                        self.assertEqual(ast.unparse(service), "DB.name", path.name)
                        yield path.stem, names["DB"]

    def test_every_worker_can_come_back(self):
        found = dict(reversed(pair) for pair in self.services())
        self.assertGreater(len(found), 40)
        self.assertEqual(sorted(found.keys() | workers.OWNED.keys()), sorted(workers.WORKERS))

    def test_a_worker_knows_its_file(self):
        """The programs that do not use openros_provider say themselves that they begin."""
        for path in BIN.glob("openros_*.py"):
            text = path.read_text(encoding="utf-8")
            if '["--worker"]' in text and path.stem not in ("openros_webcache", "openros_webproxy", "openros_workers"):
                with self.subTest(path=path.name):
                    self.assertTrue(re.search(r"(?m)^import openros_provider|^    import openros_peripherals|workers\.begin\(\)", text))

    def test_a_new_router_wants_none_of_them(self):
        started = []
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        engine_fixture.private(self, str(root))
        self.enterContext(patch.object(provider, "worker", lambda script, service: started.append(service)))
        for name, (module, _, wanted) in workers.WORKERS.items():
            if wanted in (workers._boot, workers._start) or name in ("dhcp-lists", "wifi-policy", "watchdog", "discovery"):
                continue
            with self.subTest(service=name):
                self.assertFalse(wanted(importlib.import_module(module)))
        self.assertEqual(started, [])


class Forsaken(unittest.TestCase):
    """What a killed bandwidth server leaves behind would keep its ports."""

    def test_only_servers_without_a_worker(self):
        import openros_tools_speed as speed
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        ours = b"iperf3\0-s\0-p\x005201\0-i\x001\0--json-stream\0--forceflush\0"
        for pid, words, parent in ((10, ours, 1), (11, ours, 9), (12, b"iperf3\0-s\0", 1), (13, b"iperf3\0-c\x00192.0.2.1\0", 1), (14, b"", 1)):
            (root / str(pid)).mkdir()
            (root / str(pid) / "cmdline").write_bytes(words)
            (root / str(pid) / "stat").write_text(f"{pid} (iperf3) S {parent} 1")
        self.assertEqual(list(speed._forsaken(root)), [10])


class Halves(unittest.TestCase):
    """The DNS cache has two processes."""

    def test_the_one_without_rights_ends_with_the_other(self):
        ours, theirs = proxy.socket.socketpair(proxy.socket.AF_UNIX, proxy.socket.SOCK_SEQPACKET)
        with ours, theirs, patch.object(proxy.os, "_exit") as ended:
            thread = proxy.threading.Thread(target=proxy._together, args=(theirs,), daemon=True)
            thread.start()
            ours.send(b"a list")
            thread.join(0.2)
            self.assertTrue(thread.is_alive())
            ours.close()
            thread.join(5)
            ended.assert_called_once_with(1)


if __name__ == "__main__":
    unittest.main()
