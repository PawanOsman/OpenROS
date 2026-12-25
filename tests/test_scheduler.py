# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Exercise scheduler timing and persistence with an isolated clock and no live jobs."""
from datetime import datetime
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_scheduler as scheduler
import openros_scripts as scripts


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
        # A bare script name runs with that script's own declared policy, which
        # the repository checks against the scheduler entry's ceiling.
        self.assertEqual(self.spawn.call_args.args[0], [scheduler.CLI, "system", "script", "run",
                                                         "numbers=hourly", "use-script-permissions=yes"])
        self.assertEqual(self.spawn.call_args.kwargs["env"]["OPENROS_SCHEDULER_NAME"], "hourly")
        self.assertNotIn("shell", self.spawn.call_args.kwargs)
        self.assertNotIn("run-count", scheduler.STATE.read_text())

    def test_no_start_and_nothing_to_run(self):
        c = scheduler.command
        # A schedule that is given no start begins now, and that moment is behind it.
        row = c(["add", "name=idle", "on-event="])
        self.assertEqual((row["on-event"], row["start-time"], row["next-run"]), ("", "14:15:00", ""))
        self.assertEqual(c(["add", "name=hourly", "interval=1h", "on-event="])["next-run"], "2026-12-18 15:15:00")
        # A start that is named still counts, also the very moment it is made.
        self.assertEqual(c(["add", "name=named", "start-time=14:15:00", "on-event="])["next-run"],
                         "2026-12-18 14:15:00")
        # Nothing to run is done at once and counted, and nothing is started for it.
        self.assertEqual(scheduler.run("named", automatic=True)["run-count"], 1)
        self.spawn.assert_not_called()
        self.assertEqual(c(["set", "hourly", "interval=0s"])["next-run"], "2026-12-18 14:15:00")
        self.now += 5
        self.assertEqual(c(["set", "hourly", "interval=0s"])["next-run"], "")

    def test_menu_of_the_command_engine(self):
        import openros_engine as engine
        import openros_engine_menus as menus

        class Layer:
            @staticmethod
            def job_change(base, verb, attrs):
                attrs = dict(attrs)
                ref = [attrs.pop(".id")] if ".id" in attrs else []
                return scheduler.command([verb] + ref + [f"{key}={value}" for key, value in attrs.items()])

        self.mock(menus, "management", lambda: Layer)
        machine = engine.Engine({"system/scheduler": menus.Schedules()}, path=scheduler.STATE.with_name("engine.json"))

        def run(line):
            return machine.command(line.split())

        # A schedule with nothing to run lists an empty on-event, and one made with no start never runs.
        run("/system scheduler add name=idle")
        self.assertEqual(str(run("/system scheduler print detail")),
                         '0  name="idle" start-date=2026-12-18 start-time=14:15:00 interval=0s\n'
                         '   on-event="" owner="admin"\n'
                         '   policy=ftp,reboot,read,write,policy,test,password,sniff,sensitive,romon\n'
                         '   run-count=0')
        run("/system scheduler remove idle")
        run("/system scheduler add name=t1 interval=1h on-event=nightly start-date=2027-01-01 start-time=10:00:00 "
            "policy=read comment=c disabled=yes")
        # A reset keeps the name, the start, the policy and the comment, and takes the rest away.
        run("/system scheduler reset t1")
        self.assertEqual(str(run("/system scheduler print detail")),
                         '0  ;;; c\n   name="t1" start-date=2027-01-01 start-time=10:00:00 interval=0s on-event=""\n'
                         '   owner="admin" policy=read run-count=0 next-run=2027-01-01 10:00:00')
        self.assertEqual(scheduler.command(["print"])[0]["on-event"], "")

    def test_a_schedule_of_an_older_version_keeps_its_four_policies(self):
        old = {".id": "*1", "name": "old", "on-event": "nightly", "start-date": "2026-12-01", "start-time": "00:00:00", "interval": "1d",
               "days": "", "comment": "", "disabled": False}
        scheduler.STATE.write_text(json.dumps({"next_id": 3, "jobs": [old, {**old, ".id": "*2", "name": "named", "policy": "read,write,policy,test"}]}))
        four = "read,write,policy,test"
        self.assertEqual([row["policy"] for row in scheduler.command(["print"])], [four, four])
        scheduler.command(["set", "old", "comment=kept"])
        self.assertEqual([row["policy"] for row in scheduler.command(["print"])], [four, four])
        # The six that came with the reference's default allow nothing: no script gets more than the four.
        self.assertEqual(scripts.rights(scripts.POLICY), four)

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

    def test_a_run_that_fails_or_is_stopped(self):
        c = scheduler.command
        c(["add", "name=broken"])
        self.child.returncode = 1
        with self.assertRaisesRegex(ValueError, "failed"):
            c(["run", "broken"])
        self.child.communicate.side_effect = KeyboardInterrupt
        kill = self.mock(scheduler.os, "killpg")
        with self.assertRaises(KeyboardInterrupt):
            c(["run", "broken"])
        kill.assert_called_once()
        row = c(["print", "broken"])[0]
        self.assertEqual((row["run-count"], row["last-status"]), (2, "failed"))

    def test_an_entry_runs_once_at_a_time(self):
        """A script can go on for days. One whose scheduler is gone does not block its entry."""
        c = scheduler.command
        c(["add", "name=long"])

        def during(source):
            self.assertTrue(c(["print", "long"])[0]["running"])
            self.assertNotIn("runner", c(["print", "long"])[0])
            with self.assertRaisesRegex(ValueError, "already running"):
                c(["run", "long"])
            data = json.loads(scheduler.RUN.read_text())
            data["jobs"]["*0"]["runner"] = 1 << 30
            scheduler.RUN.write_text(json.dumps(data))
            self.assertFalse(c(["print", "long"])[0]["running"])

        self.child.communicate.side_effect = during
        c(["run", "long"])
        self.assertEqual(c(["print", "long"])[0]["last-status"], "ok")

    def test_only_one_scheduler_runs(self):
        lock = scheduler.alone(0)
        self.assertTrue(lock)
        self.assertIsNone(scheduler.alone(0))
        lock.close()
        again = scheduler.alone(0)
        self.assertTrue(again)
        again.close()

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
        for opt in ("policy=read,winbox", "on-event=:put (5+)"):
            with self.assertRaises(ValueError):
                c(["set", "morning", opt])
        self.assertEqual(c(["get", "morning", "policy"]), "read")


if __name__ == "__main__":
    unittest.main()
