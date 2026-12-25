# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Interpreter regression tests. No external programs or device access."""
import json
import sys
import time
from pathlib import Path
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_script as script


class ScriptTests(unittest.TestCase):
    def setUp(self):
        self.output = []
        self.commands = []
        self.shared = {}

    def command(self, words):
        self.commands.append(words)
        if "find" in words:
            return ["*A", "*B"]
        if "get" in words:
            return "test box"
        if "remove" in words:
            raise ValueError("missing row")

    def execute(self, source, **limits):
        script.validate(source)
        return script.run(source, self.command, self.shared, output=self.output.append, **limits)

    def test_scope_and_globals(self):
        self.execute(':global x 5; {:local x 8; :put $x}; :set x ($x+1); :put $x')
        self.assertEqual(self.output, ["8", "6"])
        self.assertEqual(self.shared, {"x": 6})
        self.execute(":global x; :set x;")
        self.assertEqual(self.shared, {})
        # A name that is not known here holds nothing.
        self.output.clear()
        self.execute("{:local z 3}\n:put $z")
        self.assertEqual(self.output, [""])
        with self.assertRaisesRegex(script.ScriptError, r"^syntax error \(line 2 column 6\)$"):
            self.execute("{:local z 3}\n:set z 4")

    def test_words_are_taken_as_written(self):
        """Recorded on the reference: outside brackets an operator is part of the word it is in."""
        for source, shown in (("lab-output", "lab-output"), ("a-b-c", "a-b-c"), ("5-3", "5-3"), ("(5-3)", "2"),
                              ("1+1", "1+1"), ("(1+1)", "2"), ("a+b", "a+b"), ("a.b", "a.b"), ("x-1", "x-1"),
                              ("1-x", "1-x"), ("10.0.0.1-10.0.0.9", "10.0.0.1-10.0.0.9"), ("-5", "-5"),
                              ("(-5)", "-5"), ("lab_output", "lab_output"), ("a-b,c-d", "a-b;c-d"),
                              ("[:typeof lab-output]", "str"), ("[:typeof 5-3]", "str"), ("[:typeof (5-3)]", "num"),
                              ("[:len lab-output]", "10")):
            with self.subTest(source=source):
                self.output.clear()
                self.execute(":put " + source)
                self.assertEqual(self.output, [shown])
        self.output.clear()
        self.execute(":local v lab-output; :put $v; :local n 5; :put ($n-3)")
        self.assertEqual(self.output, ["lab-output", "2"])
        # A word that is an argument of a command reaches the command whole.
        self.execute("/ip pool add name=lab-pool ranges=10.0.0.1-10.0.0.9 comment=first-pool")
        self.assertEqual(self.commands[-1][-3:], ["name=lab-pool", "ranges=10.0.0.1-10.0.0.9", "comment=first-pool"])

    def test_escape_interpolation_and_comments(self):
        self.execute(r'''
            # full line
            :local "two-words" "a # note"; # trailing
            :put "value=$"two-words"\nhex=\41 \$ \22 $((3+2)*2)"
            :put "count=$[:len [/interface find]]"
        ''')
        self.assertEqual(self.output, ['value=a # note\nhex=A $ " 10', "count=2"])

    def test_mixed_arrays_and_update(self):
        self.execute('''
            :local a {3;"k2"=9;7;"k1"=1}
            :set ($a->"k2") 42
            :foreach k,v in=$a do={:put "$k=$v"}
            :put ($a->"k2")
            :local nums ({1;2},3); :set ($nums->1) 6; :put $nums
        ''')
        self.assertEqual(self.output, ["0=3", "1=7", "k1=1", "k2=42", "42", "1;6;3"])

    def test_control_flow(self):
        result = self.execute('''
            :local n 0
            :for i from=5 to=1 do={
                :if ($i = 4) do={:continue}
                :set n ($n + $i)
                :if ($i = 2) do={:break}
            }
            :while ($n>7) do={:set n ($n-1)}
            :do {:set n ($n+1)} while=($n<10)
            :if ($n=10 && true) do={:return $n} else={:error "wrong value"}
        ''')
        self.assertEqual(result, 10)

    def test_functions(self):
        self.execute('''
            :global sum do={:return ($a+$1)}
            :local fn do={ :global sum; :return ([$sum a=3 $1] * 2) }
            :put [$fn 4]
            :local f [:parse ":return (\\$1 + 4)"]; :put [$f 3]
        ''')
        self.assertEqual(self.shared, {})
        self.assertEqual(self.output, ["14", "7"])
        # A function imports each global it uses. Without the declaration the
        # name is empty inside the call, even though the caller defined it.
        self.output.clear()
        self.execute(':local sum do={:return ($a+$1)}\n:local fn do={ :return [$sum a=3 $1] }; :put [$fn 4]')
        self.assertEqual(self.output, [""])

    def test_operators(self):
        self.execute('''
            :put ((1+2*3) << 1)
            :put (13%3)
            :put (192.0.2.1 in 192.0.2.0/24)
            :put ("lanA" ~ "^lan[A-Z]")
            :put (true || [/interface remove 5])
            :put (false && (1/0))
        ''')
        self.assertEqual(self.commands, [])
        self.assertEqual(self.output, ["14", "1", "true", "true", "true", "false"])

    def test_builtins(self):
        self.execute('''
            :local x "192.0.2.1/24"
            :put [:pick $x 0 [:find $x "/"]]
            :put [:len [:toarray "a,b,c"]]
            :put [:typeof [:tonum "bad"]]
            :local unassigned; :put [:typeof $unassigned]
            :put [:typeof [:toip6 "2001:db8::1"]]
            :put [:tonum "0x2a"]
            :put [:typeof [:totime "5ms"]]
            :put ([:deserialize from=json [:serialize to=json {a=5}]]->"a")
        ''')
        self.assertEqual(self.output, ["192.0.2.1", "3", "nil", "nothing", "ip6", "42", "time", "5"])

    def test_line_ends_between_brackets(self):
        """The reference takes them between the values of an array only. Earlier releases also did in an expression."""
        self.execute(":put (1 +\n 2)\n:local a {1;\n2\n;3}; :put $a\n:put (\n(3)\n* 2)")
        self.assertEqual(self.output, ["3", "1;2;3", "6"])

    def test_bounded_regex(self):
        self.execute(r'''
            :put ("ether121-uplink" ~ "^ether[0-9]+-.*link\$")
            :put ("branch" ~ "^lan|^br")
            :put ("aab" ~ "^a?ab\$")
            :put ("lan5a" ~ "^lan[^a-z]+\$")
        ''')
        self.assertEqual(self.output, ["true", "true", "true", "false"])
        self.assertFalse(script.safe_match("a" * 2048, "a*" * 50 + "b"))
        self.assertTrue(script.safe_match("ether33", "^(ether|sfp)[0-9]{1,2}$"))
        self.assertTrue(script.safe_match("abab", "^(ab|cd)+$"))
        self.assertTrue(script.safe_match("aaa", "^a{3}$"))
        self.assertFalse(script.safe_match("aa", "^a{3,}$"))
        self.assertFalse(script.safe_match("a" * 2048, "^(a|aa)+b$"))
        for pattern in ("[bad", "a{256}", "a{4,3}", "(ab", r"(a)\1", "x" * 5000):
            with self.subTest(pattern=pattern), self.assertRaises(script.ScriptError):
                script.safe_match("aaaa", pattern)
        # Repetitions in one another cost no more than their length.
        for pattern in ("(a+)+b", "(a*)*b", "(a|a?)+b"):
            with self.subTest(pattern=pattern):
                self.assertFalse(script.safe_match("a" * 5000, pattern))

    def test_ip_math(self):
        self.execute('''
            :local host 192.168.88.77
            :local mask 255.255.255.0
            :put ($host & $mask)
            :put ($host | (~$mask))
            :put ($host + 1)
            :put ($host - 192.168.88.1)
            :put (192.168.88.0/24 in 192.168.0.0/16)
            :put (2001:db8::1 ^ ::1)
            :put (::1 << 8)
            :put (192.168.88.77 >> 24)
        ''')
        self.assertEqual(self.output, ["192.168.88.0", "192.168.88.255", "192.168.88.78", "76", "true",
                                       "2001:db8::", "::100", "0.0.0.192"])
        for source in (":put (~1)", ":put (10.0.0.1 & ::1)", ":put (1 << 65)"):
            with self.assertRaises(script.ScriptError):
                self.execute(source)

    def test_conversions(self):
        self.execute('''
            :put [:convert from=hex to=raw transform=lc "414243"]
            :put [:convert [:convert "open ros" to=base64] from=base64]
            :put [:convert "OK" to=byte-array]
            :put [:convert "a b" to=url]
            :put [:serialize value=[:range 2 4] to=json]
            :put [:tonsec value=10:00]
            :put [:tonsec [:totime "1s123ms5ns"]]
            :put [:tonum [:toid "*FF"]]
            :put [:rndstr from="x" length=3]
        ''')
        self.assertEqual(self.output, ["abc", "open ros", "79;75", "a%20b", "[2,3,4]", "36000000000000",
                                       "1123000005", "", "xxx"])
        with patch.object(script.time, "time_ns", return_value=1797586321997220048):
            self.assertEqual(self.execute(":return [:tonsec [:timestamp]]"), 1797586321997220048)
        with self.assertRaises(script.LimitError):
            self.execute(":put [:range 1 9999999]")

    def test_command_tokens_and_selectors(self):
        self.execute(r'''
            /ip address
            add address=192.0.2.1/24 \
                interface=lanA comment="one # ; two"
            set [find where interface="lanA"] disabled=no
            :put [/system/identity/get name]
            :log info "updated addresses"
        ''')
        self.assertEqual(self.commands, [
            ["/ip", "address", "add", "address=192.0.2.1/24", "interface=lanA", "comment=one # ; two"],
            ["/ip", "address", "find", "where", "interface=lanA"],
            ["/ip", "address", "set", "*A,*B", "disabled=no"],
            ["/system", "identity", "get", "name"],
            [":log", "info", "updated addresses"],
        ])
        self.assertEqual(self.output, ["test box"])

    def test_literal_script_blocks(self):
        self.execute('/system script add name=hello source={:put "Hi $who"}\n'
                     '/system scheduler add name=timer on-event={:put "tick"}')
        self.assertEqual(self.commands[0][-1], 'source=:put "Hi $who"')
        self.assertEqual(self.commands[1][-1], 'on-event=:put "tick"')
        self.assertEqual(self.output, [])

    def test_catch_runtime_errors(self):
        self.execute('''
            :onerror err in={ /interface remove 5 } do={:put $err}
            :do { :error "oops" } on-error={ :put "caught" }
            :if ([:onerror e in={:put (1/0)} do={:put $e}]) do={:put "done"}
        ''')
        self.assertEqual(self.output, ["missing row (/interface/remove; line 2)", "caught", "division by zero (:put; line 4)", "done"])

    def test_retry_uses_existing_budgets_and_preserves_return(self):
        with patch.object(script.time, "sleep") as sleep:
            self.execute('''
                :local n 0
                :onerror e {:retry command={
                    :set n ($n + 1)
                    :if ($n < 3) do={:error "pending"}
                } delay=5ms max=3} do={:error $e}
                :put $n
                :onerror e in={:retry command={:error "final"} max=2} do={:put $e}
                :local fn do={:onerror e {:error "error"} do={:return "caught $e"}}
                :put [$fn]
            ''')
            self.assertEqual(self.output, ["3", "final (:error; line 8)", "caught error (:error; line 9)"])
            self.assertEqual(sleep.call_count, 2)
            with self.assertRaises(script.LimitError):
                self.execute(':onerror e {:retry command={:error "oops"} max=99 delay=2} do={:put "bad"}',
                             max_delay=1)
        # A function can end the loop that calls it.
        self.output.clear()
        self.execute(':local f do={:put $1; :break}; :for i from=1 to=2 do={$f $i}')
        self.assertEqual(self.output, ["1"])
        with self.assertRaisesRegex(script.ScriptError, r"^Script Error: :break is not in a loop \(:break; line 1\)$"):
            self.execute(":break")

    def test_array_paths_and_string_search(self):
        self.execute('''
            :local a {values={10;20};label="old"}
            :local b $a
            :set ($a->"values"->1) 21
            :set ($a->"values"->2) 30
            :set ($a->"values"->0)
            :set ($a->"label")
            :put ($a->"values")
            :put [:typeof ($a->"label")]
            :put ($b->"values")
            :put ({a=1},{b=2})
            :put [:find "abcabc" "a" -1]
            :put [:find "abcabc" "a" 0]
            :put [:find {a=1;b=2} 2]
        ''')
        # Without a value a key goes, and a place in the order stays and holds nothing.
        self.assertEqual(self.output, [";21;30", "nothing", "10;20", "a=1;b=2", "0", "3", ""])

    def test_dsv_columns_rows_and_quoting(self):
        self.execute(r'''
            :local table {a=(1,2);b=("one two","next");c=(3,4)}
            :local data [:serialize to=dsv value=$table order=("c","a","b") delimiter=";"]
            :put $data
            :put ([:deserialize from=dsv value=$data options=dsv.array]->0->"b")
            :put ([:deserialize from=dsv value=$data options=dsv.plain]->0->1)
            :put ([:deserialize from=dsv value=$data]->"c"->1)
            :put [:serialize to=dsv options=dsv.remap value={{name="a"};{name="b";n=1}}]
            :put [:serialize to=dsv options=dsv.ignore-size value={a=(1,2);b=(3,4,5)}]
        ''')
        self.assertEqual(self.output, ['c;a;b\r\n3;1;one two\r\n4;2;next', 'one two', 'a', '4',
                                       'n;name\r\n;a\r\n1;b', 'a;b\r\n1;3\r\n2;4\r\n;5'])
        self.output.clear()
        # Only what is asked for is put in quotes, and a delimiter can be longer than one character.
        self.execute(r'''
            :put [:serialize to=dsv options=dsv.wrap-strings value={a=(1,2);b=("x;y",3)}]
            :put [:serialize to=dsv delimiter="::" value={a=1;b=2}]
            :put ([:deserialize from=dsv delimiter=";" "a;b\n\"x;y\";2"]->"a"->0)
        ''')
        self.assertEqual(self.output, ['"a";"b"\r\n1;"x;y"\r\n2;3', "a::b\r\n1::2", "x;y"])
        for source in (r':put [:deserialize from=dsv "a;b\nx"]', ":put [:serialize to=dsv value=5]",
                       ":put [:serialize to=dsv value={a=1} order=5]"):
            with self.assertRaises(script.ScriptError, msg=source):
                self.execute(source)

    def test_json_coercion_options_and_size(self):
        self.execute(r'''
            :local v [:deserialize from=json "[\"123\",\"192.0.2.5\",\"5s\"]"]
            :foreach x in=$v do={:put [:typeof $x]}
            :put [:typeof ([:deserialize from=json options=json.no-string-conversion "[\"123\"]"]->0)]
            :put [:serialize to=json value={x="123"}]
            :put [:serialize to=json options=json.no-string-conversion value={x="123"}]
            :put [:serialize to=json {a=1ms;b=59s999ms;c=1d2h3m4s;d=(1s-2s)}]
            :put [:convert from=bit-array-lsb to=hex [:convert from=hex to=bit-array-lsb "85"]]
        ''')
        self.assertEqual(self.output, ["num", "ip", "time", "str", '{"x":123.000000}', '{"x":"123"}',
                                       '{"a":"00:00:00","b":"00:00:59","c":"1970-01-02 02:03:04","d":"23:59:59"}', "85"])
        with self.assertRaises(script.LimitError):
            script.serialize("a" * 1000 + "\n" + "1\n" * 20000, True, {"from": "dsv", "options": "dsv.array", "delimiter": ";"})
        for invalid in ('NaN', '1e999', '"\\ud800"'):
            with self.assertRaises(script.ScriptError):
                script.serialize(invalid, True, {"from": "json"})

    def test_time_and_nil_comparisons(self):
        self.execute('''
            :put (1m = 60s)
            :put (1s - 2500ms)
            :put (2 * 1s)
            :put (1s / 2)
            :put (1m / 2s)
            :put ([:nothing] < 0)
            :put ([:nothing] = 0)
            :put (192.0.2.10 > 192.0.2.9)
        ''')
        self.assertEqual(self.output, ["true", "-00:00:01.500", "00:00:02", "00:00:00.500", "30",
                                       "true", "false", "true"])
        self.execute(":delay -1s")

    def test_no_reinterpretation(self):
        self.shared["value"] = '"; /system reboot; :put "'
        self.execute(':global value; /system identity set name=$value')
        self.assertEqual(self.commands, [["/system", "identity", "set", "name=" + self.shared["value"]]])
        # A saved global that the script never declared is not read at all.
        self.commands.clear()
        self.execute('/system identity set name=$value')
        self.assertEqual(self.commands, [["/system", "identity", "set", "name="]])

    def test_monitor_callback_gets_values(self):
        """The block of a monitor runs once for each interface, with the values of the reading as variables."""
        asked = []

        def command(words):
            asked.append(words)
            listing = script.Rendered("  name: ether1")
            listing.rows = [{"name": "ether1", "rx-bits-per-second": 8}, {"name": "lo", "rx-bits-per-second": 0}]
            return listing

        head, block = "/interface monitor-traffic ether1,lo ", " do={:put ($name . $\"rx-bits-per-second\")}"
        for words in ("once", "duration=100ms interval=100ms"):
            with self.subTest(words=words):
                self.output.clear()
                script.run(head + words + block, command, {}, output=self.output.append, console=True)
                # The listing follows, as without a block.
                self.assertEqual(self.output, ["ether18", "lo0", "  name: ether1"])
                self.assertEqual(sorted(asked[-1]), ["/interface", "ether1,lo", "monitor-traffic", "once"])

    def test_validation_never_runs_callbacks(self):
        with patch.object(script.time, "sleep") as sleep:
            script.validate(':delay 500s; /system reboot; :put $missing')
            sleep.assert_not_called()
        for source in (':put "unterminated', ":if (true) do={", ":set y 1", ":if (0) do={ :put (5+) }",
                       ":execute { :put (5+) }", ":local x [ /ip address print; :put (5+) ]"):
            with self.subTest(source=source), self.assertRaises(script.ScriptError):
                script.validate(source)
        # Captured blocks and multi-statement substitutions are checked like
        # any other body. Validation has no device adapter or output to call.
        for source in (":execute { /system reboot }", ":local x [ /ip address print; :error bad ]"):
            with self.subTest(source=source):
                script.validate(source)
        self.assertEqual((self.commands, self.output), ([], []))

    def test_unrecoverable_limits(self):
        for source in (":while (true) do={}", ":for i from=1 to=1000000 do={}",
                       ":global f do={$f}; $f", ":onerror e in={:while (1) do={}} do={:put 1}"):
            with self.subTest(source=source), self.assertRaises(script.LimitError):
                self.execute(source, max_steps=100)
        with self.assertRaises(script.LimitError):
            self.execute(':local x "x"; :while (true) do={:set x ($x.$x)}')
        with patch.object(script.time, "sleep") as sleep:
            with self.assertRaises(script.LimitError):
                self.execute(":delay 20ms; :delay 2s", max_delay=1)
            sleep.assert_called_once_with(0.02)

    def test_what_all_variables_hold(self):
        """A script may make as much data as it likes, and keep a part of it, whatever scope and array that is in."""
        text = ':local none; :global known; :local s "0123456789abcdef"; :for i from=1 to=8 do={:set s ($s . $s)}; '
        with patch.multiple(script, MAX_HELD=1 << 17, LOOK=1 << 14):
            self.execute(text + ':for i from=1 to=2000 do={:local t ($s . $i)}; :put [:len $s]')
            self.assertEqual(self.output, ["4096"])
            for source in (':local a ({}); :for i from=1 to=2000 do={:set ($a->$i) ($s . $i)}',
                           ':global f do={:local t ($s . $n); :global f; :if ($n < 300) do={$f s=$s n=($n + 1)}}; $f s=$s n=1'):
                with self.subTest(source=source), self.assertRaisesRegex(script.LimitError, "data limit"):
                    self.execute(text + source, max_steps=10**6)

    def test_an_array_is_not_measured_again_for_each_place(self):
        measured = []

        def bounded(value, *more):
            measured.append(len(value) if isinstance(value, (list, dict)) else 0)
            return real(value, *more)

        real = script.bounded
        with patch.object(script, "bounded", bounded):
            self.execute(':local a ({}); :for i from=1 to=1500 do={:set ($a->$i) $i}; :put [:len $a]')
        self.assertEqual(self.output, ["1501"])
        self.assertLess(sum(measured), 30000)

    def test_the_answers_of_the_reference(self):
        """script_reference.json holds lines of the language and what the reference printed for each."""
        lines = json.loads((Path(__file__).parent / "script_reference.json").read_text(encoding="utf-8"))["lines"]
        self.assertGreater(len(lines), 1000)
        wrong = []
        for line, answer in lines:
            output = []
            try:
                script.run(line, self.command, {}, output=output.append, console=True)
            except script.ScriptError as exc:
                output.append(exc)
            said = "\n".join(map(str, output)).replace("\r", "").rstrip("\n")
            if said != answer:
                wrong.append((line, answer, said))
        self.assertEqual((wrong[:10], self.commands), ([], []))

    def test_no_source_keeps_the_parser_busy(self):
        """The longest text a script may have, nested or repeated as deep as it goes, is read or refused at once."""
        size = 60000
        for name, source in {
                "parens": ":put " + "(" * size, "brackets": ":put " + "[:put " * 8000, "braces": "{" * size, "blocks": ":if (true) do={" * 4000,
                "array": ":put {" + ";".join("1" * 25000) + "}", "minus": ":put (" + "-" * size + "1)", "not": ":put (" + "!" * size + "true)",
                "sum": ":put (1" + "+1" * 25000 + ")", "places": ":put ($a" + "->1" * 20000 + ")", "open text": ':put "' + "$a" * 30000,
                "in a text": ':put "' + "$[:put \"" * 6000, "marks": ':put "' + "\\q" * 30000 + '"', "lines": "\n" * 65000,
                "continued": ":put \\\n" + "\\\n  " * 12000 + "1", "names": "\n".join(f":local a{i} 1" for i in range(4000)),
                "steps": "/" + "../" * 20000, "blanks": ":put (1" + " " * size + "=1)", "digits": ":put " + "9" * 65000,
                "condition": "/ip address print where " + "(" * 30000, "finds": "/ip address set " + "[find " * 8000,
                "else": ":if (true) do={} " + "else={} " * 5000, "wrong lines": "foo bar\n" * 8000}.items():
            with self.subTest(name=name):
                began = time.process_time()
                try:
                    script.validate(source)
                except script.ScriptError:
                    pass
                # A tenth of this is usual.
                self.assertLess(time.process_time() - began, 5)


if __name__ == "__main__":
    unittest.main()
