# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
"""Completion, help, names cut short, the editor and the console's line reader."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "rootfs/usr/local/bin"))
sys.path.insert(0, str(HERE))

import openros_editor as editing
import openros_engine as engine
import openros_inspect as inspection
import openros_lineedit as lineedit

NAMES = {"ip/pool": ["a", "b"], "interface": ["ether1", "lo", "my port"]}


def names(menu):
    return [(name, "none", "") for name in NAMES.get(menu, [])]


class Known:
    """What a console knows, without another process."""

    def __init__(self, colours=False):
        self.colours = colours

    def words(self, text):
        return inspection.ask(text)

    def styles(self, line):
        return inspection.Reader(line).styles


class Named(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.object(inspection, "items", names)
        patch.start()
        self.addCleanup(patch.stop)


class Completion(Named):
    def offered(self, text):
        return [row["completion"] for row in inspection.ask(text)[0] if row["show"] and row["preference"] >= 95]

    def test_names_a_word_may_become(self):
        self.assertEqual(self.offered("/ip pool pr"), ["print"])
        self.assertEqual(self.offered("/ip pool add na"), ["name", "="])
        self.assertEqual(self.offered("/ip firewall filter add action=ac"), ["accept"])
        self.assertEqual(self.offered("/ip pool add next-pool="), ["a", "b"])
        self.assertEqual(self.offered("/ip address add interface=l"), ["lo"])
        self.assertEqual(self.offered("/ip dns set allow-remote-requests="), ["no", "yes"])
        self.assertEqual(self.offered("/ip/dns/st"), ["static", "/"])
        self.assertIn("ranges", self.offered("/ip pool set "))
        self.assertIn("a", self.offered("/ip pool set "))
        self.assertIn("group-by", self.offered("/ip pool print "))
        # A word the engine takes on no menu is not offered.
        self.assertNotIn("timestamp", self.offered("/ip pool print "))
        self.assertEqual(self.offered("/ip pool get a ra"), ["ranges"])

    def test_menus_of_openros_and_words_of_the_language(self):
        self.assertIn("proxy-https", self.offered("/ip p"))
        self.assertIn("port", self.offered("/interface bridge "))
        self.assertIn("foreach", self.offered(":"))
        self.assertEqual(self.offered("/ip pool set [find na"), ["name"])
        self.assertEqual(self.offered('/ip pool add comment="x '), [])

    def test_help(self):
        told = {row["completion"]: row["text"] for row in inspection.ask("/ip pool ")[0]}
        self.assertEqual((told[".."], told["add"]), ("go up", "make a new item"))
        self.assertIn("addresses", inspection.ask("/ip pool add ranges=")[1])

    def test_names_written_out(self):
        for line, whole in (("/sys ident pr", "/system identity print"), ("/ip po", "/ip pool"),
                            ("/ip/po/pr", "/ip/pool/print"), ("/int li mem pr", "/interface list member print"),
                            ("/ip pool pr det", "/ip pool print det"), ("/ip arp print", "/ip arp print"),
                            ("/ip p pr", "/ip p pr"), ("/ip pool add na=x", "/ip pool add na=x")):
            self.assertEqual(" ".join(engine.written(line.split())), whole)

    def test_edit_words(self):
        self.assertEqual(engine.editing("/ip pool edit a comm".split()), ("ip/pool", "a", "comment"))
        self.assertEqual(engine.editing("/ip po ed number=a value-name=ranges".split()), ("ip/pool", "a", "ranges"))
        self.assertEqual(engine.editing("/system identity edit name".split()), ("system/identity", "", "name"))
        self.assertIsNone(engine.editing("/ip pool print".split()))
        for line in ("/ip pool edit", "/ip pool edit a", "/ip pool edit a comment more", "/system identity edit"):
            with self.assertRaises(engine.EngineError, msg=line):
                engine.editing(line.split())


class Editor(unittest.TestCase):
    def typed(self, text, typing):
        editor = editing.Editor(text)
        found, rest = editing.keys(typing)
        self.assertEqual(rest, "")
        return editor, [editor.key(key) for key in found]

    def test_keys(self):
        editor, ends = self.typed("first", "one\rtwo")
        self.assertEqual(editor.text(), "one\ntwofirst")
        self.assertEqual(set(ends), {None})
        # Arrows, Home and End move. Backspace and Delete join lines at their ends.
        editor, _ = self.typed("ab\ncd", "\x1b[B\x1b[F!\x1b[H\x7f")
        self.assertEqual(editor.text(), "abcd!")
        editor, _ = self.typed("ab\ncd", "\x1b[F\x1b[3~")
        self.assertEqual(editor.text(), "abcd")
        # Ctrl-K takes a line, Ctrl-Y puts it back above the cursor, Ctrl-U undoes one change.
        editor, _ = self.typed("a\nb\nc", "\x1b[B\x0b\x19\x19")
        self.assertEqual(editor.text(), "a\nb\nb\nc")
        editor.key("\x15")
        self.assertEqual(editor.text(), "a\nb\nc")
        self.assertEqual(self.typed("x", "\x0f")[1], ["keep"])
        self.assertEqual(self.typed("x", "y\x03")[1], [None, "leave"])

    def test_screen(self):
        editor = editing.Editor("one\ntwo", 40, 6)
        drawn = editor.draw()
        self.assertIn("one\r\ntwo\r\n", drawn)
        self.assertIn("\x1b[6;1H" + editing.LEGEND[:39], drawn)
        self.assertTrue(drawn.endswith("\x1b[1;1H\x1b[?25h"))
        # More lines than the screen: the part around the cursor is drawn.
        editor = editing.Editor("\n".join(str(n) for n in range(30)), 40, 6)
        for _ in range(12):
            editor.key("\x1b[B")
        self.assertIn("12\r\n", editor.draw())
        self.assertNotIn("\r\n3\r\n", editor.draw())

    def test_unfinished_key(self):
        self.assertEqual(editing.keys("ab\x1b[1"), (["a", "b"], "\x1b[1"))
        self.assertEqual(editing.keys("5~", "\x1b[1"), (["\x1b[15~"], ""))
        self.assertEqual(editing.keys("\x1b[[A\x1bOP"), (["\x1b[[A", "\x1bOP"], ""))

    def test_text_as_a_word(self):
        self.assertEqual(editing.quoted('a "b" $c\nd\\'), '"a \\"b\\" \\$c\\nd\\\\"')


class Reader(Named):
    def line(self, typing, history=(), known=None):
        line = lineedit.Line("openros> ", list(history), known)
        done = None
        for key in editing.keys(typing)[0]:
            done = line.key(key)
        return line, done

    def test_typing(self):
        line, done = self.line("/ip pool print\r")
        self.assertEqual(done, "/ip pool print")
        # What is typed at the end of the line is echoed as it is: the prompt is not drawn again.
        self.assertEqual("".join(line.out), "/ip pool print\r\n")
        line, done = self.line("abc\x1b[D\x1b[DX\x7f\x01>\x05<\r")
        self.assertEqual(done, ">abc<")
        self.assertEqual(self.line("one two three\x17\x17\r")[1], "one ")
        self.assertEqual(self.line("\x1b[A\r", ["/ip pool print"])[1], "/ip pool print")
        self.assertEqual(self.line("draft\x1b[A\x1b[B\r", ["old"])[1], "draft")
        with self.assertRaises(KeyboardInterrupt):
            self.line("abc\x03")
        with self.assertRaises(EOFError):
            self.line("\x04")
        # F4 and Ctrl-X are the Safe Mode key, and drop the line.
        self.assertEqual(self.line("\x1bOS")[1], "\x18")
        self.assertEqual(self.line("abc\x18")[1], "\x18")

    def test_completion_and_help(self):
        for typed, line in (("/ip pool pr\tdet\t", "/ip pool print detail "), ("/ip pool add na\tx", "/ip pool add name=x"), ("/ip poo\tadd", "/ip pool/add"),
                            ("/ip/pool/a\t", "/ip/pool/add "), ("/ip address add interface=e\t", "/ip address add interface=ether1 "),
                            # A name with a blank gets quotes, and names that begin alike are completed as far as they agree.
                            ("/ip address add interface=m\t", '/ip address add interface="my port" '), ("/ip dhc\t", "/ip dhcp-"),
                            (":fore\t", ":foreach "), (":put [/ip pool fi\t", ":put [/ip pool find "), ("/nope\t", "/nope "), ("/ip pool add name=x\t", "/ip pool add name=x ")):
            with self.subTest(typed=typed):
                self.assertEqual(self.line(typed + "\r", known=Known())[1], line)
        line, _ = self.line("/ip pool re\t", known=Known())
        self.assertIn("remove     reset", "".join(line.out))
        line, _ = self.line("/ip pool \x1bOP", known=Known())
        self.assertIn("add -- make a new item", "".join(line.out))
        self.assertEqual(line.line, "/ip pool ")
        # The next Tab lists the names that are less usual, and the one after it the first ones again.
        lists = ["".join(self.line("/ip pool print " + "\t" * count, known=Known())[0].out).rsplit("\r\n", 2)[-2] for count in (1, 2, 3)]
        self.assertIn("detail", lists[0])
        self.assertNotIn("as-value", lists[0])
        self.assertIn("as-value", lists[1])
        self.assertEqual(lists[2], lists[0])

    def test_names_that_complete_themselves(self):
        line, done = self.line("\x1b[18~/ip poo\x1b[18~\r", known=Known())
        self.assertEqual(done, "/ip pool/")
        self.assertIn("openros>> ", "".join(line.out))

    def test_words(self):
        for keys, line in (("\x17", "/ip pool add name="), ("\x17\x17", "/ip pool add "), ("\x1bbZ", "/ip pool add name=Zx1"),
                           ("\x01\x1bfZ", "/ipZ pool add name=x1"), ("\x01\x1b[1;5C\x1b[1;5CZ", "/ip poolZ add name=x1"), ("\x1bb\x0b", "/ip pool add name="),
                           ("\x1bb\x15", "x1")):
            with self.subTest(keys=keys):
                self.assertEqual(self.line("/ip pool add name=x1" + keys + "\r")[1], line)

    def test_history(self):
        old = ["/ip pool print", "/ip address print", ":put 1"]
        for keys, line in (("\x12pool", old[0]), ("\x12print", old[1]), ("\x12print\x12", old[0]), ("\x1bORprint\x1bOR\x1bOR", old[0]), ("\x12pool\x7f\x7f\x7f\x7fput", old[2]),
                           ("\x12print\x01#", "#" + old[1]), ("\x12print\x1b[A", old[0]), ("\x12~", "")):
            with self.subTest(keys=keys):
                self.assertEqual(self.line(keys + "\r", old)[1], line)
        self.assertIn("openros[add]> ", "".join(self.line("\x12add", old)[0].out))
        with self.assertRaises(KeyboardInterrupt):
            self.line("\x12print\x03", old)
        line = lineedit.Typed()
        for text in ("a", "a", "b", "a"):
            line.remember(text, 3)
        self.assertEqual(line.history, ["a", "b", "a"])

    def test_colours(self):
        line, _ = self.line("/ip pool\x1b[F", known=Known(True))
        drawn = "".join(line.out).rsplit("\r\x1b[K", 1)[1]
        self.assertEqual(drawn, "openros> \x1b[36m/ip\x1b[m \x1b[36mpool\x1b[m")
        # A character that changes no colour in front of it is only added.
        line.out.clear()
        line.key(" ")
        self.assertEqual(line.out, [" "])
        # Of a line that comes at once only the end is drawn, before it is run as well.
        line = lineedit.Line("> ", [], Known(True))
        line.waits = True
        for key in "/ip pool print":
            line.key(key)
        self.assertEqual(line.out, [])
        self.assertEqual(line.key("\r"), "/ip pool print")
        self.assertEqual("".join(line.out), "\r\x1b[K> \x1b[36m/ip\x1b[m \x1b[36mpool\x1b[m \x1b[35mprint\x1b[m\r\n")
        # A long line shows the part around the cursor and never more than the terminal is wide.
        line = lineedit.Line("> ", [], Known(True), 40)
        for key in ":put " + "x" * 60:
            line.key(key)
        self.assertEqual("".join(line.out).rsplit("\r\x1b[K", 1)[1], "> " + "x" * 36)
        for name, place, shows in (("xterm-256color", "/dev/pts/0", True), ("linux", "/dev/tty1", True), ("vt102", "/dev/pts/0", False), ("vt100", "/dev/tty1", False),
                                   ("xterm-mono", "/dev/pts/0", False), ("linux", "/dev/console", False), ("linux", "/dev/ttyS0", False), ("linux", "/dev/hvc0", False)):
            with (mock.patch.dict(lineedit.os.environ, {"TERM": name}), mock.patch.object(lineedit, "plain", lambda: False),
                  mock.patch.object(lineedit.os, "ttyname", lambda _: place)):
                self.assertEqual(lineedit.coloured(), shows, (name, place))
        # What reads a serial console sees its prompt once, however long the line is.
        for waits in (False, True):
            line = lineedit.Line("> ", [], Known(), 40)
            line.waits = waits
            for key in ":put " + "x" * 60 + "\r":
                line.key(key)
            self.assertEqual("".join(line.out), ":put " + "x" * 60 + "\r\n")

    def test_what_a_line_waits_for(self):
        for text, sign in ((":put 1", ""), (":if (true) do={", "{"), (':put "a', '"'), (":put (1 +", "("), (":put [", "["), ("/ip pool \\", "\\"), (':put "}"', ""),
                           (':put "$[/ip pool', "["), ("# don\"t {", ""), (":put a; # {", ""), ("{ # {\n", "{"), ("}", ""), (':put "\\""', "")):
            with self.subTest(text=text):
                self.assertEqual(lineedit.unfinished(text), sign)

    def test_the_answers_of_another_process(self):
        asked = []

        def ask(question):
            asked.append(question)
            return "{" if fails else inspection.told(question)
        self.addCleanup(inspection.given, None)
        with mock.patch.object(inspection, "known", lambda: ["mine"]):
            fails, known = False, lineedit.Known(ask)
            self.assertEqual(known.styles("/ip"), ["none"] * 3)
            known.prepare()
            self.assertEqual(known.styles("/ip"), ["dir"] * 3)
            self.assertEqual(set(known.styles("$mine $new")), {"syntax-meta", "variable-global", "none", "variable-parameter"})
            known.ran(":global new 1")
            self.assertNotIn("variable-parameter", known.styles("$mine $new"))
            self.assertEqual(known.words("/ip pool pr")[0][0]["completion"], "print")
            fails, known = True, lineedit.Known(ask)
            known.prepare()
            self.assertFalse(known.colours)
            self.assertEqual(known.words("/ip"), ([], ""))
        self.assertEqual(asked[0], "null")


try:
    import fcntl  # noqa: F401
    import openros_terminal as terminal
except ImportError:
    terminal = None


@unittest.skipIf(terminal is None, "the management terminal needs a Linux system")
class Unused(unittest.TestCase):
    """A console nobody types at. It runs in a process with a terminal of its own."""

    def run_line(self, policy, *typing, ask="lineedit.read('> ', [])", after=1):
        import os
        import pty
        import select
        import signal
        import time
        pid, terminal = pty.fork()
        if not pid:
            os.execvp(sys.executable, [sys.executable, "-B", "-c", f"""
import sys
sys.path.insert(0, {str(Path(lineedit.__file__).parent)!r})
import openros_lineedit as lineedit, openros_management as management
lineedit._limit = lambda: {(policy, after) if policy else None!r}
lineedit.time.sleep, sleep = (lambda _: None), lineedit.time.sleep
management.verify_password = lambda user, word: word == "right"
print("ready")
try:
    print("got", {ask})
except lineedit.Idle:
    print("over")
except EOFError:
    print("end")
"""])
        self.addCleanup(os.waitpid, pid, 0)
        self.addCleanup(os.close, terminal)
        self.addCleanup(os.kill, pid, signal.SIGKILL)
        text, waiting, end = "", list(typing), time.monotonic() + 20
        while time.monotonic() < end:
            if select.select([terminal], [], [], .1)[0]:
                try:
                    text += os.read(terminal, 4096).decode()
                except OSError:
                    break
            if waiting and waiting[0][0] in text:
                os.write(terminal, waiting.pop(0)[1].encode())
        self.assertEqual(waiting, [], text)
        return text

    def test_a_prompt_and_a_question(self):
        for ask in ("lineedit.read('> ', [])", "lineedit.answer('? ')"):
            with self.subTest(ask=ask):
                mark = "> " if "read" in ask else "? "
                self.assertIn("over", self.run_line("logout", ask=ask))
                text = self.run_line("lockscreen", ("Password:", "wrong\r"), ("Login failed.", "right\r"), ("\x1b[?1049l" if
                                     "read" in ask else "Login failed.", "text\r"), ask=ask)
                self.assertNotIn("wrong", text)
                self.assertNotIn("right", text)
                self.assertIn("got", text)
                self.assertIn("got text", self.run_line(None, (mark, "text\r"), ask=ask))


    def test_lock(self):
        said = "Locked now."
        text = self.run_line(None, (said, "wrong\r"), ("Login failed.", "\x03\x1aright\r"), ask=f"lineedit.cover({said!r}) or 'back'")
        self.assertIn("got back", text)
        self.assertNotIn("right", text)

    def test_the_keys_of_a_script(self):
        """What /terminal inkey gives for a key, and the line /terminal ask reads."""
        keys = (("a", 97), ("\r", 13), ("\t", 9), (" ", 32), ("\x7f", 8), ("\x1b[A", 60931), ("\x10", 60931), ("\x1b[5~", 60933), ("\x1bOP", 60939),
                ("\x1b[24~", 61164), ("\x18", 60943), ("\x0b", 11), ("\xe9", -61))
        ask = f"[__import__('openros_script_terminal').key(lambda: print('key', n, flush=True) or 9) for n in range({len(keys)})]"
        text = self.run_line(None, *((f"key {n}\r", typed) for n, (typed, _) in enumerate(keys)), ask=ask)
        self.assertIn(f"got {[number for _, number in keys]}", text)
        self.assertIn("got 65535", self.run_line(None, ask="__import__('openros_script_terminal').key(iter([.01, None]).__next__)"))
        ask = "__import__('openros_script_terminal').line(lambda: .1, {!r}, 'name: ', 'joe', {!r})"
        self.assertIn("Who?\r\nname: joe\b \bx\r\ngot jox", self.run_line(None, ("name: joe", "\x7fx\r"), ask=ask.format("Who?", False)))
        text = self.run_line(None, ("name: ", "\x15s\xe9cret\r"), ask=ask.format("", True) + " == 's\xe9cret'")
        self.assertIn("got True", text)
        self.assertNotIn("cret", text.partition("got")[0])


class Terminal(Named):
    class Owner:
        mode = token = None

    def setUp(self):
        super().setUp()
        self.window = terminal.Terminal(self.Owner(), 1, 1)
        place = tempfile.TemporaryDirectory()
        self.addCleanup(place.cleanup)
        patch = mock.patch.object(terminal.scripts, "RUNTIME", Path(place.name) / "run")
        patch.start()
        self.addCleanup(patch.stop)

    def typed(self, text):
        self.window.out.clear()
        self.window.feed(text.encode())
        return self.window.out.decode()

    def test_tab_and_help(self):
        self.typed("/ip pool pr\t")
        self.assertEqual(self.window.line, "/ip pool print ")
        self.typed("\x03/ip pool add na\t")
        self.assertEqual(self.window.line, "/ip pool add name=")
        self.assertIn("remove     reset", self.typed("\x03/ip pool re\t"))
        self.assertIn("add -- make a new item", self.typed("\x03/ip pool \x1bOP"))
        self.assertEqual(self.window.line, "/ip pool ")
        # In a menu, and with the variables that this terminal declared.
        self.typed("\x03/ip pool\r")
        self.typed("se\t")
        self.assertEqual(self.window.line, "set ")
        self.typed("\x03add next-pool=\t")
        self.assertIn("a     b", self.typed("\t"))
        self.window.declared.add("counted")
        self.typed("\x03:put $cou\t")
        self.assertEqual(self.window.line, ":put $counted ")
        self.typed("\x03/system identity set\r\x03{\r:fore\t")
        self.assertEqual(self.window.line, ":foreach ")

    def test_the_prompt_and_the_colours(self):
        self.window.user = "anna"
        with mock.patch.object(terminal.socket, "gethostname", lambda: "wan"):
            self.assertTrue(self.typed("/ip pool\r").endswith("[anna@wan] /ip/pool> "))
            self.assertTrue(self.typed("{\r").endswith("{... "))
            self.assertTrue(self.typed(':put "a\r').endswith('"... '))
            self.assertTrue(self.typed("\x03").endswith("\r\n\r\x1b[K[anna@wan] /ip/pool> "))
            self.window.colours = True
            self.assertTrue(self.typed("print").endswith("[\x1b[36manna\x1b[m@\x1b[32mwan\x1b[m] /\x1b[36mip\x1b[m/\x1b[36mpool\x1b[m> \x1b[35mprint\x1b[m"))
            self.assertIn("\x1b[33;1m[pri]\x1b[m> ", self.typed("\x03\x12pri"))
            # A fault of the colours costs the colours only.
            with mock.patch.object(inspection, "Reader", side_effect=KeyError("x")), mock.patch.object(self.window, "execute") as execute:
                self.assertIn("/ip pool print\r\n", self.typed("\x03/ip pool print\r"))
                execute.assert_called_once_with("/ip pool print")

    def test_clear_history(self):
        for line in ("/console clear-history", "/console/clear-h", ":do {/console clear-history}"):
            with self.subTest(line=line):
                self.typed(":put 1\r/ip pool\r/\r")
                self.typed("/ip pool\r/\r")
                self.assertGreater(len(self.window.history), 1)
                self.typed(line + "\r")
                self.assertEqual(self.window.history, [] if line[0] == ":" else [line])
                self.assertEqual(self.window.index, len(self.window.history))

    def test_lines_that_come_at_once(self):
        did = []
        with mock.patch.object(self.window, "execute", side_effect=lambda line: did.append(line) if line != "bad" else self.fails()):
            self.typed("one\rbad\r" + "two\r" * 40 + "three")
            self.assertEqual(did, ["one", *["two"] * 40])
            self.assertEqual(self.window.line, "three")
            # What is left of a line that is too long is no line.
            did.clear()
            self.typed("\x03" + "x" * 5000 + " /system reboot\rfour\r")
            self.assertEqual(did, ["four"])

    def fails(self):
        raise ValueError("no")

    def test_names_cut_short_move_through_menus(self):
        self.typed("/ip po\r")
        self.assertEqual(self.window.menu, "ip pool")
        self.typed("..\r/sys ident\r")
        self.assertEqual(self.window.menu, "system identity")


if __name__ == "__main__":
    unittest.main()
