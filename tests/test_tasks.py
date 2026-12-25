# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The tasks of a terminal: their process, their output and file, the screen, and a script that lasts."""
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

BIN = Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"
sys.path.insert(0, str(BIN))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import openros_engine as engine
import openros_engine_shell as shell
import openros_files as files
import openros_script as language
import openros_script_jobs as execution
import openros_scripts as scripts
import openros_tasks as tasks

# The process of a task, on the folder of the test.
WORKER = """
import sys
sys.path.insert(0, {bin!r})
from contextlib import nullcontext
from pathlib import Path
import openros_files, openros_safemode, openros_scripts, openros_tasks
openros_tasks.ROOT, openros_scripts.RUNTIME = Path({folder!r}) / "tasks", Path({folder!r}) / "scripts"
openros_files.DIRECTORY = Path({folder!r}) / "files"
openros_files.RESERVE = 0
openros_safemode.guard = lambda words: nullcontext()
openros_tasks.INTERVALS = 0, 3600
openros_tasks.GRACE = 1
openros_tasks._work(int(sys.argv[2]), int(sys.argv[3]))
"""


class Base(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.folder / "files").mkdir(0o700)
        worker = self.folder / "worker.py"
        worker.write_text(WORKER.format(bin=str(BIN), folder=str(self.folder)))
        self.patch(tasks, ROOT=self.folder / "tasks", __file__=str(worker), FREE=0, INTERVALS=(0, 3600), GRACE=1)
        self.patch(scripts, RUNTIME=self.folder / "scripts")
        self.said = []
        self.place = tasks.Place(os.getpid(), "1", self.said.append)
        self.addCleanup(tasks.TERMINAL.reset, tasks.TERMINAL.set(self.place))
        self.addCleanup(self.end)

    def patch(self, module, **values):
        self.enterContext(patch.multiple(module, **values))

    def end(self):
        for row in tasks.rows() if tasks.ROOT.is_dir() else ():
            tasks.remove(row)

    def add(self, source, stack=None, **options):
        record = {"policy": scripts.DEFAULT_POLICY, "allow_edits": True, "owner": "desk", "trace": "winbox:desk@192.0.2.7", "session": "1-1",
                  "script": "", **(stack or {})}
        slot = execution.CURRENT.set(None)
        token = scripts.CURRENT.set((record,))
        try:
            return tasks.add(source, **options)
        finally:
            scripts.CURRENT.reset(token)
            execution.CURRENT.reset(slot)

    def until(self, wanted):
        end = time.monotonic() + 30
        while not (found := wanted()):
            self.assertLess(time.monotonic(), end, [path.name for path in tasks.ROOT.iterdir()])
            time.sleep(.05)
        return found

    def output(self, row):
        path = tasks.ROOT / f"{row['number']}.out"
        return path.read_text() if path.exists() else ""

    def ended(self, row):
        return next(found["terminated"] for found in tasks.rows() if found["number"] == row["number"])


class Processes(Base):
    def test_from_the_start_to_the_end(self):
        row = self.add(":put one; :delay 500ms; :put two; :foo")
        self.assertEqual(self.said, ["Running in the background: :put one; :delay 500ms; :put two; :foo"])
        self.assertEqual(tasks.mark(self.place), "[1]")
        found = tasks.rows()[0]
        self.assertEqual((found[".id"], found["task"], found["user"], found["current"], found["terminated"]), ("*0", 1, "desk", True, False))
        job = scripts.jobs(["print"])[0]
        self.assertEqual((job["owner"], job["trace"], job["session"], job["background"]), ("desk", "winbox:desk@192.0.2.7", "1-1", True))
        self.until(lambda: self.ended(row))
        lines = self.output(row).split("\n")
        self.assertEqual(lines[:2], ["one", "two"])
        self.assertIn("foo", lines[2])
        self.assertEqual(self.add(":put x")["task"], 2)
        tasks.remove(row)
        self.assertEqual([row["number"] for row in tasks.rows()], [1])

    def test_a_task_is_stopped(self):
        row = self.add(":put on; :while (true) do={:delay 100ms}")
        self.until(lambda: self.output(row) == "on")
        tasks.terminate(row)
        self.until(lambda: self.ended(row))
        self.assertEqual(self.output(row), "on")
        with self.assertRaisesRegex(ValueError, "ended already"):
            tasks.terminate(row)

    def test_a_task_ends_with_its_terminal(self):
        row = self.add(":put on; :while (true) do={:delay 100ms}")
        done = self.add(":put done")
        self.until(lambda: self.output(row) and self.ended(done))
        tasks.hang_up(self.place)
        self.until(lambda: [found["number"] for found in tasks.rows()] == [done["number"]])
        self.assertEqual(scripts.jobs(["print"]), [])

    def test_the_file(self):
        self.patch(files, DIRECTORY=self.folder / "files")
        row = self.add(':for i from=1 to=200 do={:put "line $i"}', name="log", interval=1, lines=64, stamp=True)
        self.until(lambda: self.ended(row))
        self.assertEqual(self.output(row).split("\n"), [f"line {number}" for number in range(137, 201)])
        saved = (self.folder / "files/log.txt").read_text().splitlines()
        self.assertEqual([line for line in saved if line[0] != "#"], [f"line {number}" for number in range(1, 201)])
        self.assertRegex(saved[0], r"^# \d{4}-\d\d-\d\d \d\d:\d\d:\d\d$")
        with self.assertRaisesRegex(ValueError, "another task has the file log.txt"):
            self.add(":put a", name="log.txt")
        tasks.remove(row)
        row = self.add(":put more", name="log.txt", interval=1, append=True)
        self.until(lambda: self.ended(row))
        self.assertEqual((self.folder / "files/log.txt").read_text().splitlines(), [*saved, "more"])

    def test_a_file_has_an_end(self):
        row = self.add(':for i from=1 to=3000 do={:put "line $i"}', name="log", interval=1, size=16384)
        self.until(lambda: self.ended(row))
        size = (self.folder / "files/log.txt").stat().st_size
        self.assertTrue(16300 < size <= 16384, size)
        self.assertEqual(tasks.notes(self.place), ["No more is saved to log.txt: it has its full size"])
        self.assertEqual(tasks.notes(self.place), [])


    def test_a_terminal_of_the_web_interface(self):
        """The thread of the request that opened it ends, and its tasks go on."""
        import threading
        import openros_terminal as terminal
        opened = []
        thread = threading.Thread(target=lambda: opened.append(terminal.Terminal(terminal.Channels(), 5, 5)))
        thread.start()
        thread.join()
        place = opened[0].place
        tasks.ROOT.mkdir()
        place.open()
        self.assertTrue(tasks._alive(place.key))
        self.assertNotEqual(place.key, terminal.Terminal(terminal.Channels(), 5, 5).place.key)
        opened[0].close()
        self.assertFalse(tasks._alive(place.key))


class Limits(Base):
    def test_what_is_refused(self):
        for source, options in ((" ", {}), ("x" * 65537, {}), (":put 1", {"interval": 5000, "name": "a"}), (":put 1", {"interval": 1}),
                                (":put 1", {"size": 100}), (":put 1", {"size": 3 << 20}), (":put 1", {"name": "../a"}),
                                (":put 1", {"stack": {"policy": "read"}}), (":put 1", {"stack": {"allow_edits": False}})):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.add(source, **options)
        tasks.TERMINAL.set(None)
        with patch.object(tasks, "here", return_value=None), self.assertRaisesRegex(ValueError, "belongs to a terminal"):
            self.add(":put 1")
        self.assertEqual(scripts.jobs(["print"]), [])

    def test_not_without_memory(self):
        self.patch(tasks, FREE=1 << 60)
        with self.assertRaisesRegex(ValueError, "memory"):
            self.add(":put 1")

    def test_a_number_of_them(self):
        with patch.object(execution, "detach", side_effect=lambda *_: "*0000000" + str(len(tasks._records()) % 10)):
            for _ in range(tasks.KEPT):
                self.add(":put 1")
            with self.assertRaisesRegex(ValueError, "too many"):
                self.add(":put 1")
            # Those of a terminal that is gone make room, one for each new task.
            tasks.hang_up(self.place)
            tasks.TERMINAL.set(tasks.Place(os.getpid(), "2", self.said.append))
            self.add(":put 1")
            self.assertEqual([row["task"] for row in tasks.rows()][:3], [33, 2, 3])
        with patch.object(execution, "TASKS", ()), self.assertRaisesRegex(ValueError, "slots"):
            execution.detach(scripts.RUNTIME, execution.TASKS, "", {}, {"policy": "", "script": ""})

    def test_a_script_that_lasts(self):
        """Its budgets come back, where those of another script are for all of it."""
        source = ":for i from=1 to=30 do={/system identity get name}"
        calls = []
        self.patch(language.Lasting, BUDGETS={**language.Lasting.BUDGETS, "commands_left": (10, 200)})
        language.run(source, lambda words: calls.append(words), {}, lasting=True)
        self.assertEqual(len(calls), 30)
        with self.assertRaises(language.LimitError):
            language.run(":delay 90s", None, {})
        # Whoever waits for it is told once that it goes on.
        told = []
        self.patch(language.Lasting, HOLD=0)
        language.run(":delay 200ms", None, {}, lasting=True, release=lambda: told.append(1))
        self.assertEqual(told, [1])
        stop = iter([False] * 5 + [True] * 1000)
        with self.assertRaisesRegex(language.LimitError, "cancelled"):
            language.run(":delay 40s", None, {}, lasting=True, cancel=lambda: next(stop))


class Screens(Base):
    def setUp(self):
        super().setUp()
        self.patch(tasks, _running=lambda: {"*2"})
        tasks.ROOT.mkdir()
        self.place.open()
        for number, ident in ((0, "*1"), (1, "*2")):
            tasks._write(tasks.ROOT / f"{number}.json", {
                "number": number, "ident": ident, "terminal": self.place.key, "pid": 7, "user": "desk",
                "file-name": "", "save-interval": 0, "source": f":put {number}", "file": "", "task": number})
            tasks._write(tasks.ROOT / f"{number}.out", "\n".join(f"{number}.{line}" for line in range(20)))
        self.view = tasks.View(self.place, 1, 60, 6)

    def shown(self):
        text = self.view.draw().split("\x1b[J")[-1]
        return text.split("\r\n")[:-1]

    def end(self):
        pass

    def test_it_follows_and_scrolls(self):
        self.assertEqual(self.shown(), [f"1.{line}" for line in range(15, 20)])
        self.assertEqual(self.view.draw(), "")
        self.view.key("\x1b[5~")
        self.assertEqual(self.shown()[0], "1.11")
        time.sleep(.01)
        tasks._write(tasks.ROOT / "1.out", (tasks.ROOT / "1.out").read_text() + "\nnew " + "x" * 70)
        self.assertEqual(self.view.draw(), "")
        self.view.key("\x1b[6~")
        self.view.key("\x1b[6~")
        self.assertEqual(self.shown()[-2:], ["new " + "x" * 56, "x" * 14])

    def test_the_keys(self):
        self.assertIn("Ctrl-C stop", self.view.draw())
        self.assertEqual([self.view.key(key) for key in ("b", "Q", "\x03", "z")], ["back", "quit", "stop", None])
        self.view.key("t")
        self.assertEqual(self.view.number, 0)
        text = self.view.draw()
        self.assertIn("Ended", text)
        self.assertNotIn("Ctrl-C", text)
        self.assertEqual(self.view.key("\x03"), "back")

    def test_the_output_goes_to_a_file(self):
        saved = {}
        self.patch(files, save=lambda name, data: saved.update({name: data}))
        for key in ("d", "\x15", *"mine", "\r"):
            self.assertIsNone(self.view.key(key))
        self.assertEqual(saved["mine.txt"].splitlines()[-1], b"1.19")
        self.assertIn("Saved to mine.txt", self.view.draw())
        self.view.key("d")
        self.assertIn("File name: background.txt", self.view.draw())
        self.view.key("\x03")
        self.assertNotIn("File name", self.view.draw())

    def test_which_one_comes_next(self):
        for wanted in (0, 1, 0):
            tasks.want()
            self.assertEqual(self.place.wanted, wanted)
            tasks.View(self.place, wanted)

    def test_the_menu(self):
        machine = engine.Engine(shell.stores(), path=self.folder / "engine.json", version="RouterOS 7.24.8")
        self.patch(engine, _live=machine)
        run = lambda line: machine.command(line.split())
        with patch.object(shell.accounts(), "users", return_value=[]):
            text = str(run("task print")).split("\n")
        self.assertEqual(text[0].split(), ["Flags:", "T", "-", "TERMINATED;", "C", "-", "CURRENT"])
        self.assertEqual(text[1], "Columns: TERM-PID, USER, NAME")
        self.assertEqual(text[3].split()[:2], ["0", "TC"])


if __name__ == "__main__":
    unittest.main()
