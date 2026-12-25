# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The helper that runs console commands for the services. A small program stands in for the console."""
import gc
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

BIN = str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin")
sys.path.insert(0, BIN)
import openros_listeners
import openros_management as management
import openros_spawn as spawn
from openros_admin import ACTOR

PROGRAM = '''
import atexit, json, os, sys, threading, time
from pathlib import Path
import openros_admin
do, rest = sys.argv[1], sys.argv[2:]
if do == "show":
    seen = getattr(openros_admin, "test_mark", 0)
    openros_admin.test_mark = seen + 1
    print(json.dumps({"words": rest, "env": dict(os.environ), "stdin": sys.stdin.read(), "seen": seen,
                      "fds": sorted(int(fd) for fd in os.listdir("/proc/self/fd")
                                    if os.path.exists("/proc/self/fd/" + fd)),
                      "parent": os.getppid(), "line": Path("/proc/self/cmdline").read_text().rstrip("\\0"),
                      "actor": openros_admin.ACTOR.get(), "hour": time.localtime(0).tm_hour, "name": __name__}))
elif do == "programs":
    os.execvp("ls", ["ls", "/proc/self/fd"])
elif do == "nest":
    import openros_spawn
    openros_admin.test_mark = 7
    os.environ["OUTER"] = "1"
    openros_admin.ACTOR.set(("outer", "x"))
    inner = openros_spawn.run(["show", "inner"], {"INNER": "1"}, 20, ("winbox", "anna"))
    print(json.dumps([json.loads(inner.stdout), os.getpid()]))
elif do == "text":
    sys.stdout.write("one\\r\\ntwo\\u00e9"); sys.stderr.write("note\\n")
elif do == "much":
    print("x" * 3000000)
elif do == "exit":
    sys.exit(int(rest[0]))
elif do == "refuse":
    sys.exit("not allowed")
elif do == "crash":
    print("before", flush=True)
    raise RuntimeError("broken")
elif do == "signal":
    os.kill(os.getpid(), int(rest[0]))
elif do == "late":
    atexit.register(print, "exit")
    threading.Thread(target=lambda: (time.sleep(0.1), print("thread"))).start()
elif do == "hang":
    with open(rest[0], "a") as file:
        file.write(str(os.getpid()) + "\\n")
    time.sleep(60)
elif do == "slow":
    time.sleep(0.5)
    print(rest[0])
'''


def alive(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0] != "Z"
    except OSError:
        return False


def until(check, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.02)
    return False


class SpawnTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spawn._preload()  # Otherwise every helper of these tests does it again.

    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        program = self.folder / "program"
        program.write_text("#!" + sys.executable + PROGRAM)
        program.chmod(0o755)
        self.enterContext(patch.object(spawn, "PROGRAM", str(program)))
        # The real files may change while the tests run.
        self.code = self.folder / "code"
        self.code.write_text("1")
        self.enterContext(patch.object(spawn, "_signature", self.code.read_text))
        self.enterContext(patch.multiple(spawn, _helper=None, _wanted=False, _rest=0.0))
        # Whoever runs the tests may have set a user. No command may see it.
        self.addCleanup(ACTOR.reset, ACTOR.set(("test", "somebody")))
        self.addCleanup(self.stop)
        # Tests of other modules in this process leave threads that wait for a client. Copies do not need them.
        self.others = set(threading.enumerate())
        with patch.object(spawn.threading, "active_count", return_value=1):
            spawn.start()
        self.assertIsNotNone(spawn._helper)
        self.pid = self.number()

    def stop(self):
        threads = [t for t in threading.enumerate() if t not in self.others and t.daemon]
        if spawn._helper:
            spawn._helper.close()
        for thread in threads:
            thread.join(20)
            self.assertFalse(thread.is_alive(), "The helper did not end")

    def number(self):
        if not spawn._helper:
            return None
        text = Path(f"/proc/self/fdinfo/{spawn._helper.process}").read_text()
        return int(re.search(r"^Pid:\s*(\d+)", text, re.M)[1])

    def run_(self, *words, env=None, timeout=20, actor=None):
        return spawn.run(list(words), {"PATH": os.environ["PATH"], **(env or {})}, timeout, actor)

    def show(self, *words, **options):
        done = self.run_("show", *words, **options)
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        return json.loads(done.stdout)

    def children(self):
        return Path(f"/proc/{self.pid}/task/{self.pid}/children").read_text().split()

    def test_a_command_gets_its_words_and_nothing_else(self):
        with open(self.folder / "code") as opened:
            os.set_inheritable(opened.fileno(), True)
            seen = self.show("a b", "", "c=\u00e9\n", env={"ONLY": "this=one", "TZ": "UTC-5"})
        self.assertEqual(seen["words"], ["a b", "", "c=\u00e9\n"])
        self.assertEqual(seen["env"], {"PATH": os.environ["PATH"], "ONLY": "this=one", "TZ": "UTC-5"})
        self.assertEqual((seen["stdin"], seen["actor"], seen["name"]), ("", None, "__main__"))
        self.assertEqual(seen["fds"], [0, 1, 2, 3, 4])  # Its own helper has the last two.
        self.assertEqual(self.run_("programs").stdout.split(), ["0", "1", "2", "3"])  # The last one is of ls.
        self.assertEqual(seen["hour"], 5)
        self.assertEqual(self.number(), self.pid)

    def test_the_result_is_that_of_a_program(self):
        env = {"PATH": os.environ["PATH"], "PYTHONPATH": BIN, "PYTHONDONTWRITEBYTECODE": "1"}
        for words in (["text"], ["much"], ["exit", "0"], ["exit", "3"], ["exit", "300"], ["refuse"], ["late"],
                      ["signal", "11"], ["signal", "15"]):
            with self.subTest(words=words):
                here = spawn.run(words, env, 20)
                there = subprocess.run([sys.executable, spawn.PROGRAM, *words], capture_output=True, text=True, env=env)
                self.assertEqual((here.returncode, here.stdout, here.stderr),
                                 (there.returncode, there.stdout, there.stderr))

    def test_a_crash_ends_the_command_only(self):
        done = self.run_("crash")
        self.assertEqual((done.returncode, done.stdout), (1, "before\n"))
        self.assertTrue(done.stderr.startswith("Traceback"))
        self.assertTrue(done.stderr.endswith("RuntimeError: broken\n"))
        self.assertNotIn("openros_spawn", done.stderr)
        self.show()
        self.assertEqual(self.number(), self.pid)

    def test_every_command_starts_from_the_same_state(self):
        self.assertEqual([self.show()["seen"] for _ in range(3)], [0, 0, 0])

    def test_a_command_runs_others_from_the_same_state(self):
        inner, outer = json.loads(self.run_("nest", actor=("api", "bert")).stdout)
        self.assertEqual((inner["words"], inner["seen"], inner["env"]), (["inner"], 0, {"INNER": "1"}))
        self.assertEqual(inner["actor"], ["winbox", "anna"])
        self.assertEqual(inner["line"], "openros commands")  # Not a program of its own.
        self.assertNotIn(inner["parent"], (outer, self.pid))
        self.assertTrue(until(lambda: not alive(inner["parent"])))

    def test_twenty_at_once(self):
        begun = time.monotonic()
        with ThreadPoolExecutor(20) as pool:
            done = list(pool.map(lambda n: self.run_("slow", str(n)), range(20)))
        self.assertEqual([d.stdout for d in done], [f"{n}\n" for n in range(20)])
        self.assertLess(time.monotonic() - begun, 6)  # One after the other takes ten.
        self.assertEqual(self.number(), self.pid)
        self.assertTrue(until(lambda: not self.children()), "Ended commands were not collected")

    def test_a_command_that_hangs_is_killed(self):
        begun = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            self.run_("hang", str(self.folder / "pids"), timeout=1)
        self.assertLess(time.monotonic() - begun, 4)
        self.assertFalse(alive(int((self.folder / "pids").read_text())))
        self.show()
        self.assertEqual(self.number(), self.pid)

    def test_a_command_is_not_repeated_when_the_helper_is_killed(self):
        pids = self.folder / "pids"
        with ThreadPoolExecutor(1) as pool:
            running = pool.submit(self.run_, "hang", str(pids))
            self.assertTrue(until(lambda: pids.exists() and pids.read_text().endswith("\n")))
            os.kill(self.pid, signal.SIGKILL)
            time.sleep(0.3)
            os.kill(int(pids.read_text()), signal.SIGKILL)
            with self.assertRaises(OSError):
                running.result(20)
        self.assertEqual(len(pids.read_text().split()), 1)
        self.assertEqual(self.show("again", env={"PYTHONPATH": BIN})["words"], ["again"])

    def test_a_killed_helper_is_replaced(self):
        os.kill(self.pid, signal.SIGKILL)
        self.assertTrue(until(lambda: not alive(self.pid)))
        env = {"PYTHONPATH": BIN}
        self.assertEqual(self.show("a", env=env)["words"], ["a"])
        self.assertNotEqual(self.number(), self.pid)
        # The new one starts as a program and takes the next command. While somebody edits the code, a later one does.
        self.assertTrue(until(lambda: self.show("b", env=env)["parent"] == self.number(), 60))

    def test_a_helper_that_hangs_costs_one_command(self):
        os.kill(self.pid, signal.SIGSTOP)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.run_("hang", str(self.folder / "pids"), timeout=1)
        self.assertTrue(until(lambda: not alive(self.pid)))
        self.assertFalse((self.folder / "pids").exists())
        self.assertEqual(self.show("a", env={"PYTHONPATH": BIN})["words"], ["a"])

    def test_new_code_needs_a_new_helper(self):
        self.show()
        self.code.write_text("2")
        with patch.object(spawn, "_launch", side_effect=OSError) as launch:
            self.assertEqual(self.show("a", env={"PYTHONPATH": BIN})["words"], ["a"])
            self.show("b", env={"PYTHONPATH": BIN})
        launch.assert_called_once_with()  # And not at every command when it does not start.
        self.assertTrue(until(lambda: not alive(self.pid)))

    def test_commands_that_nobody_waits_for(self):
        """The first one starts its helper, the next ones come from it, and it ends without them."""
        self.enterContext(patch.multiple(spawn, _aside=None, _aside_rest=0.0))
        self.addCleanup(spawn.rest)
        out, null = self.folder / "out", os.open("/dev/null", os.O_RDWR)
        self.addCleanup(os.close, null)

        def parents():
            return [json.loads(line)["parent"] for line in out.read_text().splitlines()]
        with patch.object(spawn, "_signature", lambda: (spawn._aside and None)), open(out, "a") as file:
            for count in (1, 2):
                spawn.leave(["show", str(count)], {"PATH": os.environ["PATH"], "PYTHONPATH": BIN}, (null, file.fileno(), null))
                self.assertTrue(until(lambda: out.read_text().count("\n") == count))
        helper = parents()[1]
        self.assertEqual((parents()[0], helper != os.getpid()), (os.getpid(), True))
        with open(self.folder / "pids", "a") as pids:
            spawn.leave(["hang", pids.name], {"PATH": os.environ["PATH"], "PYTHONPATH": BIN}, (null, null, null))
        self.assertTrue(until(lambda: (self.folder / "pids").read_text().endswith("\n")))
        spawn.rest()
        command = int((self.folder / "pids").read_text())
        self.assertTrue(alive(command))
        os.kill(command, signal.SIGKILL)
        self.assertTrue(until(lambda: not alive(helper)))

    def again(self, **changed):
        """A service that starts with these values."""
        spawn._helper.close()
        spawn._helper = None  # A copy of this process would keep its socket.
        gc.collect()
        with patch.multiple(spawn, **changed), patch.object(spawn.threading, "active_count", return_value=1):
            spawn.start()

    def test_a_helper_loads_when_somebody_comes(self):
        preload = self.folder / "loaded"
        self.again(_preload=lambda: preload.write_text("yes"))
        time.sleep(0.3)
        self.assertFalse(preload.exists())
        spawn.warm()
        self.assertTrue(until(preload.exists))
        spawn.warm()  # It has nothing to do then.
        self.assertEqual(self.show("a")["words"], ["a"])

    def test_a_script_gets_a_helper_after_a_few_commands(self):
        with patch.multiple(spawn, _wanted=False, _helper=None, _ran=0, MANY=2), patch.object(spawn, "_renew") as renew:
            asked = [(self.show("a", env={"PYTHONPATH": BIN})["words"], renew.call_count)[1] for _ in range(4)]
        self.assertEqual(asked, [0, 0, 1, 2])

    def test_a_first_command_needs_no_warning(self):
        self.assertEqual(self.show("a")["words"], ["a"])

    def test_a_helper_that_nobody_uses_ends_and_another_comes(self):
        self.again(IDLE=0.3)
        first = self.number()
        self.assertEqual(self.show("a")["words"], ["a"])
        self.assertTrue(until(lambda: not alive(first)))
        # The command itself still runs, and warm() or the next one has a new helper.
        self.assertEqual(self.show("b", env={"PYTHONPATH": BIN})["words"], ["b"])
        self.assertNotEqual(self.number(), first)
        spawn.warm()
        self.assertEqual(self.show("c", env={"PYTHONPATH": BIN})["words"], ["c"])

    def test_a_running_command_keeps_its_helper(self):
        self.again(IDLE=0.1)
        self.assertEqual(self.run_("slow", "done").stdout, "done\n")

    def test_the_helper_ends_with_its_service(self):
        spawn._helper.control.close()
        self.assertTrue(until(lambda: not alive(self.pid)))

    def test_a_running_command_outlives_the_service(self):
        pids = self.folder / "pids"
        with ThreadPoolExecutor(1) as pool:
            running = pool.submit(self.run_, "hang", str(pids), timeout=3)
            self.assertTrue(until(lambda: pids.exists() and pids.read_text().endswith("\n")))
            spawn._helper.close()
            self.assertTrue(alive(int(pids.read_text())))
            self.assertTrue(alive(self.pid))
            with self.assertRaises(subprocess.TimeoutExpired):
                running.result(20)
        self.assertTrue(until(lambda: not alive(self.pid)))
        spawn._helper = None

    def test_the_helper_has_no_name_of_a_service(self):
        self.show()  # It has its name by now.
        line = Path(f"/proc/{self.pid}/cmdline").read_bytes()
        self.assertEqual(line.rstrip(b"\0"), b"openros commands")
        self.assertEqual(Path(f"/proc/{self.pid}/comm").read_text(), "openros\n")
        for program in ("openros-winbox", "openros-api", "openros-rosapi", "telnetd", "openros-ftp"):
            self.assertIsNone(re.search(openros_listeners._pattern(program)[1], line.decode()))

    def test_the_user_is_for_the_history_only(self):
        self.assertEqual(self.show(actor=("winbox", "anna"))["actor"], ["winbox", "anna"])
        self.assertEqual(self.show(actor=("web", "x" * 65))["actor"], ["web", ""])
        self.assertEqual(self.show(actor=("web", "a\nb"))["actor"], ["web", ""])
        self.assertEqual(self.show(actor=("web", "a\0b"))["actor"], ["web", "ab"])
        self.assertIsNone(self.show(actor=("Web 1", "a"))["actor"])
        self.assertNotIn("anna", json.dumps(self.show(actor=("winbox", "anna"))["env"]))
        spawn._wanted = False
        seen = self.show("a", actor=("winbox", "anna"), env={"PYTHONPATH": BIN})
        self.assertEqual((seen["words"], seen["actor"]), (["a"], ["winbox", "anna"]))
        self.assertNotIn("anna", json.dumps(seen["env"]))
        spawn._wanted = True

    def test_refused_words(self):
        with self.assertRaises(ValueError):
            self.run_("show", "a\0b")

    def test_a_service_with_threads_still_runs_commands(self):
        old, spawn._helper = spawn._helper, None
        old.close()
        stop = threading.Event()
        thread = threading.Thread(target=stop.wait)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(stop.set)
        with patch("sys.stderr"):
            spawn.start()
        self.assertIsNone(spawn._helper)
        self.assertEqual(self.show("a", env={"PYTHONPATH": BIN})["words"], ["a"])

    def test_management_reads_the_answer(self):
        with patch.object(management.openros_spawn, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, '{"a": 1}', "")
            self.assertEqual(management.cli("ip", "pool", "print"), {"a": 1})
            self.assertEqual(run.call_args.args[0], ["ip", "pool", "print", "--json"])
            for wrong in (OSError(), subprocess.TimeoutExpired("a", 20)):
                run.side_effect = wrong
                with self.assertRaises(management.ApiError) as caught:
                    management.cli("ip", "pool", "print")
                self.assertEqual(caught.exception.status, 503)


if __name__ == "__main__":
    unittest.main()
