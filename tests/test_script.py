# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Interpreter regression tests. No external programs or device access."""
import sys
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
        with self.assertRaisesRegex(script.ScriptError, "line 2: unknown variable"):
            self.execute("{:local z 3}\n:put $z")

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
            :local fn do={ :return ([$sum a=3 $1] * 2) }
            :put [$fn 4]
            :local f [:parse ":return (\\$1 + 4)"]; :put [$f 3]
        ''')
        self.assertEqual(self.shared, {})
        self.assertEqual(self.output, ["14", "7"])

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
        for pattern in ("(a+)+", "a**", "[bad", "a{65}", "a{4,3}", "(ab", r"(a)\1", "x" * 129):
            with self.subTest(pattern=pattern), self.assertRaises(script.ScriptError):
                script.safe_match("aaaa", pattern)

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
        for source in (":put (~1)", ":put (10.0.0.1 & ::1)", ":put (10.0.0.1 << 65)"):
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
                                       "1123000005", "255", "xxx"])
        with patch.object(script.time, "time_ns", return_value=1797586321997220048):
            self.assertEqual(self.execute(":return [:tonsec [:timestamp]]"), 1797586321997220048)
        with self.assertRaises(script.LimitError):
            self.execute(":put [:range 1 999999]")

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
        self.assertEqual(self.output, ["missing row", "caught", "division by zero", "done"])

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
            self.assertEqual(self.output, ["3", "final", "caught error"])
            self.assertEqual(sleep.call_count, 2)
            with self.assertRaises(script.LimitError):
                self.execute(':onerror e {:retry command={:error "oops"} max=99 delay=2} do={:put "bad"}',
                             max_delay=1)
        with self.assertRaisesRegex(script.ScriptError, "outside"):
            self.execute(':local f do={:break}; :for i from=1 to=2 do={$f}')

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
        self.assertEqual(self.output, ["21;30", "nil", "10;20", "a=1;b=2", "0", "3", "b"])

    def test_dsv_columns_rows_and_quoting(self):
        self.execute(r'''
            :local table {a=(1,2);b=("one;two","next");c=(3,4)}
            :local data [:serialize to=dsv value=$table order=("c","a","b") delimiter=";"]
            :put $data
            :put ([:deserialize from=dsv value=$data options=dsv.array]->0->"b")
            :put ([:deserialize from=dsv value=$data options=dsv.plain]->0->1)
            :put ([:deserialize from=dsv value=$data]->"c"->1)
            :put [:serialize to=dsv options=dsv.remap value={{name="a"};{name="b";n=1}}]
            :put [:serialize to=dsv options=dsv.ignore-size value={a=(1,2);b=(3,4,5)}]
        ''')
        self.assertEqual(self.output, ['c;a;b\r\n3;1;"one;two"\r\n4;2;next', 'one;two', 'a', '4',
                                       'n;name\r\n;a\r\n1;b', 'a;b\r\n1;3\r\n2;4\r\n;5'])
        for source in (':put [:serialize to=dsv value={a=(1,2);b=3}]',
                       r':put [:deserialize from=dsv "a;a\nx;y"]',
                       r':put [:deserialize from=dsv "a;b\nx"]',
                       ':put [:serialize to=dsv delimiter="::" value={a=1}]'):
            with self.assertRaises(script.ScriptError, msg=source):
                self.execute(source)

    def test_json_coercion_options_and_size(self):
        self.execute(r'''
            :local v [:deserialize from=json "[\"123\",\"192.0.2.5\",\"5s\"]"]
            :foreach x in=$v do={:put [:typeof $x]}
            :put [:typeof ([:deserialize from=json options=json.no-string-conversion "[\"123\"]"]->0)]
            :put [:serialize to=json value={x="123"}]
            :put [:serialize to=json options=json.no-string-conversion value={x="123"}]
            :put [:convert from=bit-array-lsb to=hex [:convert from=hex to=bit-array-lsb "85"]]
        ''')
        self.assertEqual(self.output, ["num", "ip", "time", "str", '{"x":123.0}', '{"x":"123"}', "85"])
        with self.assertRaises(script.LimitError):
            script.dsv("a" * 1000 + "\n" + "1\n" * 100, True, ";", {"dsv.array"}, [])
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
        self.assertEqual(self.output, ["true", "-00:00:01.5", "00:00:02", "00:00:00.5", "30",
                                       "true", "false", "true"])
        with self.assertRaisesRegex(script.ScriptError, "negative delay"):
            self.execute(":delay -1s")

    def test_no_reinterpretation(self):
        self.shared["value"] = '"; /system reboot; :put "'
        self.execute('/system identity set name=$value')
        self.assertEqual(self.commands, [["/system", "identity", "set", "name=" + self.shared["value"]]])

    def test_validation_never_runs_callbacks(self):
        with patch.object(script.time, "sleep") as sleep:
            script.validate(':delay 500s; /system reboot; :put $missing')
            sleep.assert_not_called()
        for source in (':put "unterminated', ":if (true) do={", ":set", ":if (0) do={ :put (5+) }",
                       ":execute { /system reboot }", ":local x [ /ip address print; :error bad ]"):
            with self.subTest(source=source), self.assertRaises(script.ScriptError):
                script.validate(source)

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


if __name__ == "__main__":
    unittest.main()
