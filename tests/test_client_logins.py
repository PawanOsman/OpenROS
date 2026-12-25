# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The user name and the password of an outgoing client. A provider chose them, so they can be any text."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "rootfs/usr/local/bin"), str(ROOT / "tests")]
import openros_access as access  # noqa: E402
import openros_lines as lines  # noqa: E402
import openros_network as net  # noqa: E402
import openros_ovpn as ovpn  # noqa: E402
import openros_ppp_options as options  # noqa: E402
import openros_ppp_tunnels as pptp  # noqa: E402
import openros_routing_l2tp as l2tp  # noqa: E402
import openros_routing_sstp as sstp  # noqa: E402
import openros_storage as storage  # noqa: E402
from test_engine_vpn import Console  # noqa: E402

USER = "@anna#1 \"b\\c' $(id)`x`*%s"
PASSWORD = "a#b \"c\\d' $e*;&|<>{}[]~\\101\\x41\\n"
TEXTS = (PASSWORD, USER, "x", " ", "\\", '"', "'", "#", "@/etc/shadow", " two  ends ", "\\\\\"", "\\\n"[:1] + "7", "12345678", "p\u00e4\u20ac", "!" * 128)
BAD = ("a\nb", "a\rb", "a\0b", "a\tb", "a\x7fb", "\n", "", "x" * 129, "\u20ac" * 100, "\udc80", None, 7, b"x")


def pppd(text):
    """The options of a file as pppd reads them: words between spaces, quotes of both kinds, a backslash with a letter
    or up to three octal digits, and # for a comment."""
    result, at, data = [], 0, text.encode() if isinstance(text, str) else text
    names = {b"a": 7, b"b": 8, b"e": 27, b"f": 12, b"n": 10, b"r": 13, b"s": 32, b"t": 9, b"v": 11}
    while at < len(data):
        if data[at:at + 1].isspace():
            at += 1
            continue
        if data[at:at + 1] == b"#":
            at = (data.find(b"\n", at) + 1) or len(data)
            continue
        word, quote = bytearray(), b""
        while at < len(data):
            char = data[at:at + 1]
            at += 1
            if char == b"\\":
                digits = 0
                while digits < 3 and data[at + digits:at + digits + 1] in tuple(b"%d" % n for n in range(8)):
                    digits += 1
                if digits:
                    word.append(int(data[at:at + digits], 8) & 255)
                    at += digits
                elif data[at:at + 1] == b"x":
                    raise AssertionError("no such escape is written")
                else:
                    word.append(names.get(data[at:at + 1], data[at]))
                    at += 1
            elif quote:
                quote, word = (b"", word) if char == quote else (quote, word + char)
            elif char in (b'"', b"'"):
                quote = char
            elif char.isspace() or char == b"#":
                at -= 1
                break
            else:
                word += char
        result.append(bytes(word).decode())
    return result


class Words(unittest.TestCase):
    def test_every_text_comes_back_as_it_was(self):
        for text in TEXTS:
            with self.subTest(text=text):
                self.assertEqual(options.credential(text, "password"), text)
                line = options.quoted(text)
                self.assertRegex(line, r'\A"(?:[a-zA-Z0-9_.@-]|\\[0-7]{3})*"\Z')
                self.assertEqual(pppd(f"password {line} hide-password # end\nnoauth\n"), ["password", text, "hide-password", "noauth"])

    def test_what_no_field_can_hold_is_refused_without_repeating_it(self):
        for text in BAD:
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "^Use 1 to 128 printable characters for the password$"):
                options.credential(text, "password")

    def test_what_this_router_asks_for_as_a_server_is_as_strict_as_before(self):
        for text in (PASSWORD, "short1", "@" + "a" * 20, "a b" * 6):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    access._normalize(access.SECRET, {"name": "anna", "password": text})
                with self.assertRaises(ValueError):
                    access._normalize(access.USER, {"name": "anna", "password": text})
                if len(text) < 12 or " " in text:
                    with self.assertRaises(ValueError):
                        ovpn._prepare(ovpn.BIND, {"password": text})


class Files(Console):
    """What each program gets to read."""

    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(options, "profile_lines", lambda *args, **more: []))
        for module in (lines, l2tp):
            self.enterContext(patch.object(module, "profile_lines", lambda *args, **more: []))
        self.written = {}
        self.enterContext(patch.object(net, "atomic", lambda path, text: self.written.update({Path(path).name: text})))
        self.enterContext(patch.object(storage, "_write", lambda path, data, *mode: self.written.update({Path(path).name: data})))
        self.enterContext(patch.object(pptp, "_profile", lambda *args: {}))

    def carries(self, text):
        """The file has the login once and nothing of it anywhere else."""
        words = pppd(text)
        for option, value in (("user", USER), ("password", PASSWORD)):
            self.assertEqual([words[at + 1] for at, word in enumerate(words) if word == option], [value])
        plain = [word for word in words if word not in (USER, PASSWORD)]
        self.assertFalse([word for word in plain if any(part in word for part in ("anna", "$(id)", "a#b"))])
        self.assertIn("hide-password", plain)
        return plain

    def row(self, defaults, **more):
        return {".id": "*1", **defaults, "disabled": False, "user": USER, "password": PASSWORD, **more}

    def test_pppoe(self):
        with patch.object(Path, "glob", lambda *args: [Path("pppoe.so")]):
            words = self.carries(lines._ppp(lines.ETHER, self.row(lines.DEFAULTS[lines.ETHER], interfaces="ether9")))
        self.assertEqual(words.count("noauth"), 1)

    def test_serial(self):
        with patch.object(lines, "_serial", lambda dev: "/dev/" + dev), patch.object(lines, "_channel", lambda row, key: row["port"]):
            self.carries(lines._ppp(lines.PPP, self.row(lines.DEFAULTS[lines.PPP], port="ttyUSB0")))

    def test_the_peer_that_is_started_by_hand(self):
        text = access._outbound_options("ether9", {"user": USER, "password": PASSWORD})
        self.carries(text)

    def test_l2tp(self):
        row = self.row(l2tp.DEFAULTS[l2tp.CLIENT], name="lc", **{"connect-to": "192.0.2.2", "ipsec-secret": "k" * 40})
        with patch.object(l2tp, "_way", lambda dst: ("192.0.2.1", 1500)):
            l2tp._write((l2tp.CLIENT, row, "192.0.2.1", "192.0.2.2", None), 1701)
        self.carries(self.written["ppp.options"])
        for name in ("xl2tpd.conf", "secrets"):
            self.assertNotIn("anna", self.written[name])
            self.assertNotIn("a#b", self.written[name])

    def test_pptp(self):
        row = self.row(pptp.DEFAULTS[pptp.CLIENT], name="pc", **{"connect-to": "10.0.0.2"})
        with patch.object(net, "load", lambda: {"links": {}}), patch.object(Path, "is_file", lambda path: True):
            pptp._client_config(row, {access.PROFILE: []}, self.root)
        words = self.carries(self.written["config"])
        self.assertIn(f"exec /usr/local/bin/openros-ppp-dial {self.root}/called /usr/sbin/pptp 10.0.0.2 --nolaunchpppd", words)
        self.assertEqual(words[words.index("disconnect") + 1], "exec /usr/bin/pkill -TERM -P $PPID -x pptp")

    def test_sstp(self):
        row = self.row({**sstp.DEFAULTS[sstp.CLIENT], **sstp.EXTRA}, name="sc", **{"connect-to": "sstp.example.com", "certificate": ""})
        with patch.object(sstp.names, "current", lambda *args: "192.0.2.2"):
            words = self.carries(sstp._options(row))
        # The shell that pppd starts for sstpc hears nothing of the login.
        command = words[words.index("pty") + 1]
        self.assertRegex(command, r"^exec /usr/local/bin/openros-ppp-dial \S+\.called /usr/bin/env ")
        # It goes on waiting for a silent server after pppd has given up, unless it is told.
        self.assertEqual(words[words.index("disconnect") + 1], "exec /usr/bin/pkill -TERM -P $PPID -x sstpc")

    def test_openvpn(self):
        text = ovpn._login({"user": USER, "password": PASSWORD}).decode()
        self.assertEqual(text.split("\n"), [USER, PASSWORD, ""])


class Settings(Console):
    def add(self, **more):
        values = {"name": "dsl", "interface": "ether1", "user": USER, "password": PASSWORD, "disabled": "yes", **more}
        return self.router.command(["interface", "pppoe-client", "add", *(f"{key}={value}" for key, value in values.items())])

    def saved(self):
        return lines.DB.load()[lines.ETHER]

    def test_the_menu_takes_any_text_and_never_shows_the_password(self):
        self.add()
        self.assertEqual([(row["user"], row["password"]) for row in self.saved()], [(USER, PASSWORD)])
        shown = "".join(str(self.router.command(["interface", "pppoe-client", *words.split()]))
                        for words in ("print detail", "print as-value", "print terse", "export", "export verbose"))
        self.assertNotIn("a#b", shown)
        self.assertIn("anna", shown)

    def test_a_script_and_an_export_carry_the_text(self):
        import openros_engine as engine
        import openros_scripts as scripts
        self.enterContext(patch.object(engine, "live", lambda: self.router))
        self.enterContext(patch.object(scripts, "stored_source", lambda source: None))
        self.enterContext(patch.object(scripts, "RUNTIME", self.root / "scripts"))
        def word(text):
            return '"' + "".join("\\" + char if char in '"\\$' else char for char in text) + '"'
        scripts.evaluate(f"/interface pppoe-client add name=dsl interface=ether1 user={word(USER)} password={word(PASSWORD)}", output=lambda text: None)
        self.assertEqual([(row["user"], row["password"]) for row in self.saved()], [(USER, PASSWORD)])
        script = self.router.command(["interface", "pppoe-client", "export"])
        self.router.command(["interface", "pppoe-client", "remove", "dsl"])
        self.assertEqual(self.saved(), [])
        scripts.evaluate(script.replace("add ", f"add password={word(PASSWORD)} ", 1), output=lambda text: None)
        self.assertEqual([(row["user"], row["password"]) for row in self.saved()], [(USER, PASSWORD)])

    def test_a_short_password_is_taken_and_a_line_break_is_not(self):
        self.add(password="short1")
        self.assertEqual(self.saved()[0]["password"], "short1")
        for bad in ("a\nb", "a\rb", "a\0b", "x" * 129):
            with self.subTest(bad=bad), self.assertRaises(ValueError) as caught:
                self.router.command(["interface", "pppoe-client", "set", "dsl", "password=" + bad])
            self.assertNotIn(bad, str(caught.exception))
        self.assertEqual(self.saved()[0]["password"], "short1")

    def test_a_client_without_a_password_waits(self):
        self.add(password="", disabled="no")
        self.assertEqual(self.saved(), [])
        self.assertIn("password is not set", self.router.command(["interface", "pppoe-client", "print", "detail"]))


if __name__ == "__main__":
    unittest.main()
