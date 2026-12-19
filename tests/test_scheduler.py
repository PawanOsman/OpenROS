# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Exercise scheduler timing and persistence with an isolated clock and no live jobs."""
from datetime import datetime
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_scheduler as scheduler


class SchedulerTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for var in ("STATE", "RUN", "LOCK"):
            self.mock(scheduler, var, Path(folder.name) / var)
        self.now = int(datetime(2026, 12, 18, 14, 15, 0).timestamp())  # Friday
        self.mock(scheduler.time, "time", lambda: self.now)
        self.spawn = self.mock(scheduler.subprocess, "Popen")
        self.child = self.spawn.return_value.__enter__.return_value
        self.child.returncode = 0

    def mock(self, owner, name, *args):
        p = patch.object(owner, name, *args)
        self.addCleanup(p.stop)
        return p.start()

    def test_interval_past_start_keeps_alignment_after_delay(self):
        c = scheduler.command
        result = c(["add", "name=hourly", "start-time=00:00:00", "interval=1h"])
        self.assertEqual(result["next-run"], "2026-12-18 15:00:00")
        self.assertIsNone(scheduler.run("hourly", automatic=True))
        self.now += 3 * 3600
        result = scheduler.run("hourly", automatic=True)
        self.assertEqual(result["next-run"], "2026-12-18 18:00:00")
        self.assertEqual(result["run-count"], 1)
        self.assertEqual(self.spawn.call_args.args[0], [scheduler.CLI, "system", "script", "run", "hourly"])
        self.assertNotIn("shell", self.spawn.call_args.kwargs)
        self.assertNotIn("run-count", scheduler.STATE.read_text())

    def test_startup_only_on_next_boot(self):
        c = scheduler.command
        c(["add", "name=boot", "start-time=startup", "on-event=start"])
        c(["add", "name=every", "start-time=startup", "interval=10s"])
        self.assertEqual(c(["print"])[0]["next-run"], "")
        scheduler.RUN.unlink()
        self.now += 20
        rows = c(["print"])
        self.assertEqual(rows[0]["next-run"], "2026-12-18 14:15:23")
        self.assertEqual(rows[1]["next-run"], "2026-12-18 14:15:30")
        self.now += 3
        self.assertEqual(scheduler.run("boot", True)["last-status"], "ok")
        self.assertIsNone(scheduler.run("boot", True))
        self.assertIsNone(scheduler.run("every", True))
        self.now += 7
        self.assertEqual(scheduler.run("every", True)["run-count"], 1)
        scheduler.RUN.unlink()
        self.assertEqual(c(["print"])[1]["run-count"], 0)

    def test_calendar_once_and_selected_weekdays(self):
        c = scheduler.command
        once = c(["add", "name=once", "start-date=dec/19/2026", "start-time=01:00:00"])
        self.assertEqual(once["next-run"], "2026-12-19 01:00:00")
        row = c(["add", "name=weekdays", "start-time=10:00:00", "days=mon,wed,fri"])
        self.assertEqual(row["next-run"], "2026-12-21 10:00:00")
        self.now += 86400
        self.assertEqual(scheduler.run("once", True)["next-run"], "")
        self.assertIsNone(scheduler.run("once", True))
        self.assertEqual(c(["set", "weekdays", "days=never"])["next-run"], "")

    def test_job_lifecycle_and_inline_stdin(self):
        c = scheduler.command
        row = c(["add", "name=task", "on-event={:put \"test\"}", "disabled=yes"])
        with self.assertRaises(ValueError):
            c(["run", "task"])
        c(["enable", "numbers=0"])
        c(["set", row[".id"], "name=changed", "comment=New comment"])
        self.assertEqual(c(["run", "changed"])["last-status"], "ok")
        self.assertEqual(self.spawn.call_args.args[0], [scheduler.CLI, "script-eval", "--stdin"])
        self.assertEqual(self.child.communicate.call_args.args, (b':put "test"',))
        self.assertTrue(c(["disable", "name=changed"])["disabled"])
        c(["remove", "changed"])
        self.assertEqual(c(["print"]), [])

    def test_invalid_inputs_never_change_configuration(self):
        c = scheduler.command
        c(["add", "name=safe", "interval=1w2d3h4m5s"])
        for arg in ("on-event=!sh", "interval=-1s", "days=mon", "bad=yes",
                    "start-time=25:01:00", "disabled=okay", "start-date=2026-02-30"):
            with self.assertRaises(ValueError, msg=arg):
                c(["set", "safe", arg])
        with self.assertRaises(ValueError):
            c(["add", "name=safe"])
        self.assertEqual(c(["print"])[0]["interval"], "1w2d3h4m5s")
        self.spawn.assert_not_called()

    def test_failed_job_and_timeout_are_reported(self):
        c = scheduler.command
        c(["add", "name=broken"])
        self.child.returncode = 1
        with self.assertRaisesRegex(ValueError, "failed"):
            c(["run", "broken"])
        self.child.communicate.side_effect = subprocess.TimeoutExpired("openros", 60)
        kill = self.mock(scheduler.os, "killpg")
        with self.assertRaisesRegex(ValueError, "timeout"):
            c(["run", "broken"])
        kill.assert_called_once()
        row = c(["print", "broken"])[0]
        self.assertEqual((row["run-count"], row["last-status"]), (2, "timeout"))

    def test_filtered_queries_and_policy_in_child(self):
        c = scheduler.command
        row = c(["add", "name=morning", "policy=read", "on-event=:put [:jobname]"])
        c(["add", "name=night", "disabled=yes"])
        self.assertEqual(c(["find", "where", "disabled=no"]), [row[".id"]])
        self.assertEqual(c(["get", row[".id"], "name"]), "morning")
        self.assertEqual(c(["print", "count-only", "where", "name~^(morning|night)$"]), 2)
        c(["run", "morning"])
        env = self.spawn.call_args.kwargs["env"]
        self.assertEqual(env["OPENROS_SCHEDULER_POLICY"], "read")
        self.assertEqual(env["OPENROS_SCHEDULER_NAME"], "morning")
        for opt in ("policy=read,password", "on-event=:put (5+)"):
            with self.assertRaises(ValueError):
                c(["set", "morning", opt])
        self.assertEqual(c(["get", "morning", "policy"]), "read")


if __name__ == "__main__":
    unittest.main()
