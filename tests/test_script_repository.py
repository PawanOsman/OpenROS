# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Stored script invocation and resource accounting on a private repository."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_scripts as scripts
import openros_script as language
import openros_script_commands as device


class ScriptCalls(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        paths = patch.multiple(scripts, STORE=Path(tmp.name)/"store", RUNTIME=Path(tmp.name)/"run")
        paths.start()
        self.addCleanup(paths.stop)

    def test_nested_global_and_return(self):
        scripts.evaluate('/system script add name=child source={:global total; :local i 10; '
                         ':set total ($total + $i); :return $total}')
        output = []
        scripts.evaluate(':global total 1; :local i 7; :put [/system script run child]; :put $i',
                         output=output.append)
        self.assertEqual(output, ["11", "7"])
        self.assertEqual(scripts.repository(["get", "child", "run-count"]), 1)
        self.assertEqual(scripts.environment(["get", "total", "value"]), 11)

    def test_nested_call_cannot_see_callers_locals(self):
        scripts.repository(["add", "name=child", "source=:put $caller"])
        with self.assertRaisesRegex(language.ScriptError, "unknown variable"):
            scripts.evaluate(':local caller 10; /system script run child')

    def test_recursive_calls_cannot_reset_budget_or_lock_again(self):
        scripts.repository(["add", "name=loop", "source=/system script run loop"])
        with self.assertRaisesRegex(language.LimitError, "nested script"):
            scripts.evaluate('/system script run loop')
        with self.assertRaisesRegex(language.ScriptError, "nested scheduler"):
            scripts.evaluate('/system scheduler run demo')

    def test_child_shares_parent_limits(self):
        scripts.repository(["add", "name=child", "source=:for i from=1 to=100 do={:local j 0}"])
        with self.assertRaises(language.LimitError):
            language.run('/system script run child', scripts.command, max_steps=40)
        with self.assertRaises(language.ScriptError):
            scripts.evaluate('/system script run missing')

    def test_job_and_active_environment_queries(self):
        scripts.repository(["add", "name=probe",
                            'source=:global warm 7; :put [:jobname]; '
                            ':put [/system script job print count-only as-value where script=[:jobname]]; '
                            ':put [/system script job get [find where script=probe] owner]; '
                            ':put [:environment get warm value]; '
                            ':put [/system script environment print count-only where name=warm]'])
        output = []
        def emit(line):
            output.append(line)
            # A second CLI process sees active jobs without waiting on execution.
            from contextvars import Context
            self.assertEqual(Context().run(scripts.jobs, ["print", "count-only"]), 1)
        scripts.evaluate(scripts.repository(["run", "probe"]), output=emit)
        self.assertEqual(output, ["probe", "1", "admin", "7", "1"])
        self.assertEqual(scripts.jobs(["print"]), [])
        with self.assertRaisesRegex(language.ScriptError, "expected environment"):
            scripts.evaluate("/system script environment remove warm")
        self.assertEqual(scripts.environment(["get", "warm", "value"]), 7)
        with self.assertRaisesRegex(language.ScriptError, "read-only"):
            scripts.evaluate("/system script job remove 0")
        self.assertEqual(scripts.repository(["job", "print"]), [])

    def test_policy_is_inherited_even_for_nested_and_parsed_calls(self):
        scripts.repository(["add", "name=writer", "source=/system identity set name=bad"])
        scripts.repository(["add", "name=reader", "policy=read",
                            'source=/system script run writer use-script-permissions'])
        scripts.repository(["add", "name=parser", "policy=read",
                            'source=:local f [:parse [/system script get writer source]]; $f'])
        scripts.repository(["add", "name=editor", "policy=read,write",
                            'source=/system script set reader policy=read,write'])
        self.assertEqual(scripts.repository(["get", "reader", "policy"]), "read")
        with patch.object(device.management, "change", side_effect=AssertionError("unauthorized write")):
            for name in ("reader", "editor", "parser"):
                with self.subTest(name=name), self.assertRaisesRegex(language.ScriptError, "policy denies"):
                    scripts.evaluate(scripts.repository(["run", name]))
            with patch.dict(scripts.os.environ, OPENROS_SCHEDULER_POLICY="read"):
                with self.assertRaisesRegex(language.ScriptError, "policy denies"):
                    scripts.evaluate(scripts.repository(["run", "writer"]))
        for unsupported in ("password,read", "write", "read,read", "read,sensitive"):
            with self.assertRaisesRegex(ValueError, "policy"):
                scripts.repository(["set", "writer", "policy=" + unsupported])

    def test_read_only_globals_and_edit_guard(self):
        scripts.evaluate(":global total 10")
        scripts.repository(["add", "name=limited", "policy=read",
                            "source=:global total; :set total 99; :return $total"])
        out = []
        scripts.evaluate(":global total; :put [/system script run limited]; :put $total", out.append)
        self.assertEqual(out, ["99", "10"])
        scripts.evaluate(scripts.repository(["run", "limited"]))
        self.assertEqual(scripts.environment(["get", "total", "value"]), 10)
        scripts.evaluate('/system script add name=deep source={/system script remove limited}; '
                         '/system script add name=wrapper source={/system script run deep}')
        for source in ("/system script run wrapper", "/system scheduler add name=evil on-event=deep"):
            with self.assertRaisesRegex(language.ScriptError, "policy denies"):
                scripts.evaluate(source, allow_job_edits=False)
        self.assertEqual(scripts.repository(["get", "limited", "policy"]), "read")
        self.assertEqual(scripts.repository(["get", "wrapper", "run-count"]), 0)

    def test_typed_globals_survive_cli_boundaries(self):
        scripts.evaluate(':global addr 192.0.2.7; :global data {t=2s;ids={*A;*B};strings={"time";"2s"}}')
        self.assertEqual(scripts.environment(["get", "addr", "type"]), "ip")
        scripts.environment(["remove", "addr"])
        out = []
        scripts.evaluate(':global data; :put (($data->"t") + 500ms); :put [:typeof ($data->"ids"->1)]; '
                         ':put [:typeof ($data->"strings"->1)]', out.append)
        self.assertEqual(out, ["00:00:02.5", "id", "str"])


if __name__ == "__main__":
    unittest.main()
