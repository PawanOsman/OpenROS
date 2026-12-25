# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Stored script invocation and resource accounting on a private repository."""
from pathlib import Path
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sandbox  # noqa: E402,F401
import engine_fixture
import openros_scripts as scripts
import openros_script as language
import openros_script_commands as device
import openros_tasks as tasks


class ScriptCalls(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        paths = patch.multiple(scripts, STORE=Path(tmp.name)/"store", RUNTIME=Path(tmp.name)/"run")
        paths.start()
        self.addCleanup(paths.stop)
        engine_fixture.private(self, tmp.name)

    def test_nested_global_and_return(self):
        scripts.evaluate('/system script add name=child source={:global total; :local i 10; '
                         ':set total ($total + $i); :return $total}')
        output = []
        scripts.evaluate(':global total 1; :local i 7; :put [/system script run child]; :put $i',
                         output=output.append)
        self.assertEqual(output, ["11", "7"])
        self.assertEqual(scripts.repository(["get", "child", "run-count"]), 1)
        self.assertEqual(scripts.environment(["get", "total", "value"]), 11)

    def test_the_name_of_a_script_in_the_background(self):
        """It gets the rights that /system script run gives it. A caller with fewer than all starts nothing."""
        scripts.repository(["add", "name=one more", "policy=read,write,ftp", "source=:put 1"])
        started = []
        self.enterContext(patch.object(scripts.execution, "launch", lambda *args: started.append(args[2:]) or "*1"))
        scripts.evaluate(':execute "one more"')
        scripts.repository(["add", "name=caller", "policy=read", "source=:execute script=\"one more\""])
        with self.assertRaisesRegex(language.ScriptError, "policy denies"):
            scripts.evaluate(scripts.repository(["run", "caller"]))
        scripts.evaluate(":execute {:put 2}")
        found = [(source, more["script"], more.get("named", False), more["owner"], more["policy"]) for source, _, more in started]
        self.assertEqual(found[0], (":put 1", "one more", True, "", "read,write"))
        self.assertEqual((found[1][0].strip(), *found[1][2:4], len(found)), (":put 2", False, "admin", 2))
        self.assertEqual(scripts.repository(["get", "one more", "run-count"]), 1)

    def test_a_console_knows_the_variables_of_its_lines(self):
        """Each line is a process of its own. What one console declares is unknown on another one, and in scripts."""
        output, place = [], types.SimpleNamespace(key="7-7", open=lambda: None)
        with patch.object(tasks, "here", lambda: place):
            for line in (":global abc 5", ":set abc 7", ":put $abc", ":local one 1", "global other 2", ":put ($abc + $other)"):
                scripts.evaluate(line, output.append, console=True)
            self.assertEqual(output, ["7", "9"])
            with self.assertRaisesRegex(language.ScriptError, r"^syntax error \(line 1 column 6\)$"):
                scripts.evaluate(":set one 3", output.append, console=True)
            tasks.left()
            for who, options in (("the next one here", {"console": True}), ("a program", {})):
                with self.subTest(who=who), self.assertRaisesRegex(language.ScriptError, "syntax error"):
                    scripts.evaluate(":set abc 3", output.append, **options)
            scripts.evaluate(":global abc; :put $abc", output.append, console=True)
        self.assertEqual(output[2:], ["7"])

    def test_a_line_in_a_menu(self):
        """An error counts the columns of what was typed, not of the menu the console is in."""
        for menu, line, said in (("ip address", "foo", "bad command name foo (line 1 column 1)"),
                                 ("ip", "address/foo", "bad command name foo (line 1 column 9)"),
                                 ("ip address", "/ip/foo", "bad command name foo (line 1 column 5)")):
            with self.subTest(menu=menu, line=line), self.assertRaises(language.ScriptError) as caught:
                scripts.evaluate(line, print, console=True, declared=set(), menu=menu.split())
            self.assertEqual(str(caught.exception), said)

    def test_commands_of_a_menu_without_rows(self):
        """/tool torch is a command, also with nothing after it. /tool wol print reads a menu only OpenROS has."""
        for path, word, after, is_command in (("/tool", "torch", [], True), ("/tool", "torch", ["interface=lo"], True),
                                              ("/tool", "wol", ["interface=lo"], True), ("/tool", "wol", ["print"], False),
                                              ("/tool", "netwatch", [], False), ("/tool", "dns-update", [], True),
                                              ("/ip", "address", [], False)):
            with self.subTest(path=path, word=word, after=after):
                found = scripts.command.look([path.strip("/")], word, *(after or [""]), ())
                self.assertEqual(found, ("command" if is_command else "menu", word))

    def test_check_knows_the_commands_of_each_menu(self):
        """[find] behind a command that only some menus have is read in that menu. Nothing runs."""
        with patch("openros_scripts._engine", side_effect=AssertionError("ran")):
            for source in ("/ip hotspot user reset-counters [find name=x]", "/ip firewall filter reset-counters [find]",
                           "/certificate issued-revoke [find common-name=x]", "/routing/bgp/session refresh [find] afi=ip",
                           "/interface wireless registration-table reset-counters [find]"):
                with self.subTest(source=source):
                    scripts.check_source(source)

    def test_listing_kept_in_a_file(self):
        held = {}

        def save(name, data):
            held[name] = data.decode()

        scripts.repository(["add", "name=first", "source=:put 1"])
        with patch("openros_files.save", save), patch("openros_files.load", lambda name: held[name].encode()), \
                patch("openros_files.read", lambda base: [{"name": name} for name in held]):
            output = []
            scripts.evaluate("/system script print file=kept where name=first", output=output.append)
            self.assertEqual(output, [])
            first = held["kept.txt"]
            # Under the heading an export has, with a line end after every line.
            self.assertRegex(first, r"\A# \d{4}-\d\d-\d\d \d\d:\d\d:\d\d by OpenROS[^\n]*\n#\n[^\n]*first")
            self.assertTrue(first.endswith("\n") and "\r" not in first)
            # A listing that is appended follows what the file holds. A plain one replaces it.
            scripts.evaluate("/system script print append file=kept where name=first")
            self.assertEqual(held["kept.txt"].count("# 2"), 2)
            self.assertTrue(held["kept.txt"].startswith(first))
            scripts.evaluate("/system script print file=kept where name=first")
            self.assertEqual((held["kept.txt"].count("# 2"), len(held)), (1, 1))
            # A count is printed and no file is made for it. An empty listing is the heading alone.
            scripts.evaluate("/system script print count-only file=counted", output=output.append, console=True)
            self.assertEqual(([str(line) for line in output], "counted.txt" in held), (["1"], False))
            scripts.evaluate("/system script print append file=none where name=missing")
            self.assertRegex(held["none.txt"], r"\A# [^\n]*\n#\n\Z")

    def test_nested_call_cannot_see_callers_locals(self):
        scripts.repository(["add", "name=child", "source=:put $caller"])
        output = []
        scripts.evaluate(':local caller 10; /system script run child', output=output.append)
        self.assertEqual(output, [""])

    def test_recursive_calls_cannot_reset_budget_or_lock_again(self):
        scripts.repository(["add", "name=loop", "source=/system script run loop"])
        with self.assertRaisesRegex(language.LimitError, "nested script"):
            scripts.evaluate('/system script run loop')
        with self.assertRaisesRegex(language.ScriptError, "bad command name run"):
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
        # Saved globals and running jobs belong to the administrator. A script
        # with a narrower policy can neither discard a global nor cancel a job.
        for name, source in (("sweeper", "/system script environment remove warm"),
                             ("stopper", "/system script job remove 0")):
            scripts.repository(["add", "name=" + name, "policy=read,write", "source=" + source])
            with self.subTest(name=name), self.assertRaisesRegex(language.ScriptError, "policy denies"):
                scripts.evaluate(scripts.repository(["run", name]))
        self.assertEqual(scripts.environment(["get", "warm", "value"]), 7)
        scripts.evaluate("/system script environment remove warm")
        with self.assertRaisesRegex(ValueError, "script not found"):
            scripts.environment(["get", "warm", "value"])
        # Removing a job requests cooperative cancellation, here of itself.
        # The request is polled, so it ends the job without undoing anything.
        with self.assertRaisesRegex(language.LimitError, "job cancelled"):
            scripts.evaluate("/system script job remove 0")
        self.assertEqual(scripts.repository(["job", "print"]), [])

    def test_policy_is_inherited_even_for_nested_and_parsed_calls(self):
        scripts.repository(["add", "name=writer", "source=/system identity set name=bad"])
        scripts.repository(["add", "name=reader", "policy=read",
                            'source=/system script run writer use-script-permissions'])
        scripts.repository(["add", "name=nested", "policy=read", "source=/system script run writer"])
        scripts.repository(["add", "name=parser", "policy=read",
                            'source=:local f [:parse "/system identity set name=bad"]; $f'])
        scripts.repository(["add", "name=thief", "policy=read",
                            'source=:local f [:parse [/system script get writer source]]; $f'])
        scripts.repository(["add", "name=editor", "policy=read,write",
                            'source=/system script set reader policy=read,write'])
        self.assertEqual(scripts.repository(["get", "reader", "policy"]), "read")
        with patch.object(device.management, "change", side_effect=AssertionError("unauthorized write")):
            # An explicit request for the callee's own policy fails outright.
            # Otherwise the callee runs with the intersection of both grants.
            # A narrower policy also cannot read stored source to re-parse it.
            for name, reason in (("reader", "caller lacks permissions"), ("nested", "policy denies"),
                                 ("parser", "policy denies"), ("thief", "unknown script property"),
                                 ("editor", "policy denies")):
                with self.subTest(name=name), self.assertRaisesRegex(language.ScriptError, reason):
                    scripts.evaluate(scripts.repository(["run", name]))
            self.assertEqual(scripts.repository(["get", "reader", "policy"]), "read")
            with patch.dict(scripts.os.environ, OPENROS_SCHEDULER_POLICY="read"):
                with self.assertRaisesRegex(language.ScriptError, "policy denies"):
                    scripts.evaluate(scripts.repository(["run", "writer"]))
        for unsupported in ("winbox,read", "all", "read,read", "read,"):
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
        self.assertEqual(out, ["00:00:02.500", "id", "str"])

    def test_scripts_that_run_at_the_same_time_share_their_globals(self):
        out = []
        waits = threading.Thread(target=lambda: scripts.evaluate(
            ":global flag 1; :global mine; :while ($flag != 2) do={:delay 10ms}; :set mine ($mine + 1); :put $flag", out.append))
        waits.start()
        try:
            for _ in range(100):
                if "flag" in scripts.load_globals(scripts.variables_file()):
                    break
                time.sleep(.05)
            # What this one sets is no reason for an error of the other, and the last value stays.
            scripts.evaluate(":global flag; :global mine 5; :set flag 2")
        finally:
            waits.join(20)
        self.assertEqual(out, ["2"])
        self.assertEqual(scripts.load_globals(scripts.variables_file()), {"flag": 2, "mine": 6})
        # An error takes nothing back.
        with self.assertRaises(ValueError):
            scripts.evaluate(":global flag 3; :global mine; :set mine; :error no")
        self.assertEqual(scripts.load_globals(scripts.variables_file()), {"flag": 3})


if __name__ == "__main__":
    unittest.main()
