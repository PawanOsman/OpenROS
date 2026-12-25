# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The web client's side of the WinBox windows: sessions, message encoding, and what needs an encrypted connection."""
import base64
import gzip
import importlib.machinery
import importlib.util
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
BIN, WWW = ROOT / "rootfs/usr/local/bin", ROOT / "rootfs/www"
sys.path[:0] = [str(BIN), str(ROOT / "tests")]
import sandbox  # noqa: E402,F401
import engine_fixture  # noqa: E402
import openros_management as management  # noqa: E402
import openros_provider as provider  # noqa: E402
import openros_sign_in as sign_in  # noqa: E402
import openros_system_accounts as accounts  # noqa: E402
import openros_webfig as webfig  # noqa: E402
import openros_winbox_forms as forms  # noqa: E402
import openros_winbox_objects as objects  # noqa: E402
import openros_winbox_sections as generic  # noqa: E402
from openros_winbox_codec import M2, T_DWORD as U, T_STRING as S  # noqa: E402
from openros_winbox_forms import (  # noqa: E402
    ABOUT, ENABLE, F, REMARK, T, W, default, dynamic, negated, optional, static,
)

LOADER = importlib.machinery.SourceFileLoader("openros_api_webfig", str(BIN / "openros-api"))
web = importlib.util.module_from_spec(importlib.util.spec_from_loader(LOADER.name, LOADER))
LOADER.exec_module(web)

GET, SET, LIST, ADD, REMOVE = forms.GET, forms.SET, forms.LIST, forms.ADD, forms.REMOVE
ROWS = [{".id": "*1", "name": "one", "disabled": "false", "secret": "hidden"},
        {".id": "*2", "name": "two", "disabled": "true", "secret": "hidden"}]


class MemorySocket:
    def __init__(self, data):
        self.incoming, self.outgoing = io.BytesIO(data), bytearray()

    def sendall(self, data):
        self.outgoing.extend(data)

    def makefile(self, *args):
        return self.incoming

    def settimeout(self, seconds):
        pass


class TlsSocket(MemorySocket):
    """Stands for ssl.SSLSocket, whose class is how the server tells an encrypted connection."""


def counting(task):
    for number in range(3):
        task.row({"name": f"row{number}"})
    task.wait(30)


def window(menu="tool/sample", **attrs):
    return W("Sample", [T("Sample", "map", (900, 1), menu, [
        F("Name", "string", "s1", "name"), F("Password", "secret", "s2", "secret"),
        F("Kind", "enm", "u3", "kind", values=static("a", "b")), ENABLE, REMARK, ABOUT], **attrs)])


class WebTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for name in ("ETC", "RUN"):
            self.swap(provider, name, Path(folder.name))
        engine_fixture.private(self, folder.name)
        self.swap(webfig, "WWW", WWW)
        # A request keeps the account it runs for. Here all requests come from one thread.
        self.addCleanup(accounts.ACTING.set, None)
        self.swap(accounts, "PRESENT", Path(folder.name) / "sessions")
        self.swap(accounts, "LOGINS", Path(folder.name) / "logins.json")
        self.swap(accounts, "VISITS", {})
        self.swap(accounts, "_shells", list)
        self.swap(management, "account_revision", lambda: b"one")
        self.sessions = self.swap(webfig, "SESSIONS", webfig.Sessions())
        self.swap(webfig.Sessions, "_watch", lambda _: None)
        self.swap(sign_in, "say", lambda *_: None)
        self.addCleanup(lambda: [self.sessions.end(key) for key in list(self.sessions.items)])

    def swap(self, owner, name, value):
        mock = patch.object(owner, name, value)
        mock.start()
        self.addCleanup(mock.stop)
        return value

    def install(self, *windows):
        """Serve these typed windows in place of the installed ones."""
        forms.tables.cache_clear()
        self.addCleanup(forms.tables.cache_clear)
        self.swap(forms, "windows", lambda: list(windows))
        self.swap(objects, "TABLES", {**objects.TABLES, **{path: forms.base(path) for path in forms.tables()}})

    def http(self, method, path, payload=None, *, tls=False, basic=None, cookie=None, headers=()):
        body = json.dumps(payload).encode() if payload is not None else b""
        lines = [f"{method} {path} HTTP/1.0", "Host: router:8443", f"Content-Length: {len(body)}",
                 "Content-Type: application/json", *headers]
        if method != "GET":
            lines.append("X-OpenROS-Request: 1")
        if basic:
            lines.append("Authorization: Basic " + base64.b64encode(basic.encode()).decode())
        if cookie:
            lines.append("Cookie: " + cookie)
        sock = (TlsSocket if tls else MemorySocket)(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
        with patch.object(management, "verify_password", side_effect=lambda user, word: (user, word) == ("root", "mock")), \
                patch.object(web.time, "sleep"), patch.object(web, "ssl", SimpleNamespace(SSLSocket=TlsSocket)):
            web.Handler(sock, ("127.0.0.1", 1234), None)
        head, data = bytes(sock.outgoing).split(b"\r\n\r\n", 1)
        self.head = head.decode()
        self.assertNotIn("Access-Control-Allow-Origin", self.head)
        return int(head.split()[1]), data

    def sign_in(self, tls=False):
        code, _ = self.http("POST", "/webfig/session", {}, basic="root:mock", tls=tls)
        self.assertEqual(code, 200)
        return re.search(r"Set-Cookie: ([^;]+)", self.head)[1]

    def objects(self, cookie, *calls, tls=True):
        code, data = self.http("POST", "/webfig/objects", {"calls": list(calls)}, cookie=cookie, tls=tls)
        self.assertEqual(code, 200, data)
        return json.loads(data)["replies"]


class ActiveUsers(WebTests):
    def test_sessions_are_listed_and_can_be_ended(self):
        cookie = self.sign_in()
        # Signing in with a password is no session of its own.
        self.assertEqual(accounts.active(), [])
        for _ in range(2):
            self.assertEqual(self.http("POST", "/webfig/session", {}, cookie=cookie)[0], 200)
            self.http("GET", "/rest/system/identity", basic="root:mock")
        rows = accounts.active()
        self.assertEqual([(row["via"], row["name"], row["address"]) for row in rows],
                         [("web", "admin", "127.0.0.1"), ("rest-api", "admin", "127.0.0.1")])
        for row in rows:
            accounts.end_session("remove", {}, row)
        self.assertEqual(self.http("POST", "/webfig/session", {}, cookie=cookie)[0], 401)
        self.assertEqual(self.sessions.items, {})
        self.http("GET", "/rest/system/identity", basic="root:mock")
        self.assertEqual([row["via"] for row in accounts.active()], ["rest-api"])
        self.http("DELETE", "/webfig/session", cookie=(cookie := self.sign_in()))
        self.assertEqual([row["via"] for row in accounts.active()], ["rest-api"])

    def test_the_command_of_a_request_knows_its_session(self):
        seen = []
        self.swap(web, "rest", lambda *_, **more: seen.append(accounts.origin()) or [])
        self.http("GET", "/rest/system/identity", basic="root:mock")
        self.assertEqual((seen[0]["owner"], seen[0]["trace"]), ("admin", "api:admin@127.0.0.1"))
        self.assertIsNone(accounts.SESSION.get())


class SignIn(WebTests):
    def test_a_browser_gets_a_form_and_programs_keep_the_challenge(self):
        code, page = self.http("GET", "/webfig/", headers=["Accept: text/html"])
        self.assertEqual(code, 200)
        self.assertNotIn("WWW-Authenticate", self.head)
        self.assertIn(b'type="password"', page)
        nonce = re.search(r"script-src 'nonce-(\w+)'", self.head)[1]
        self.assertEqual(set(re.findall(rb'nonce="(\w+)"', page)), {nonce.encode()})
        for path in ("/", "/webfig/", "/rest/interface", "/api/monitor"):
            self.assertEqual(self.http("GET", path)[0], 401)
            self.assertIn("WWW-Authenticate: Basic", self.head)

    def test_only_the_right_password_opens_a_session(self):
        self.assertEqual(self.http("POST", "/webfig/session", {}, basic="root:wrong")[0], 401)
        self.assertNotIn("WWW-Authenticate", self.head)
        self.assertNotIn("Set-Cookie", self.head)
        self.assertEqual(self.http("GET", "/webfig/state")[0], 401)
        self.assertEqual(self.http("GET", "/webfig/state", basic="root:mock")[0], 401)
        cookie = self.sign_in(tls=True)
        for flag in ("HttpOnly", "SameSite=Strict", "Secure", "Path=/"):
            self.assertIn(flag, self.head)
        self.assertEqual(self.http("GET", "/webfig/state", cookie=cookie)[0], 200)
        self.assertEqual(self.http("GET", "/webfig/state", cookie=cookie[:-2] + "xx")[0], 401)
        self.sign_in()
        self.assertNotIn("Secure", self.head)

    def test_the_server_keeps_no_usable_token(self):
        token = self.sign_in().partition("=")[2]
        self.assertNotIn(token, repr(vars(self.sessions)))

    def test_a_cookie_is_no_way_around_the_origin_checks(self):
        cookie = self.sign_in()
        for headers in (["Origin: https://elsewhere.invalid"], ["Sec-Fetch-Site: cross-site"]):
            for path in ("/webfig/objects", "/webfig/terminal", "/webfig/safe-mode", "/webfig/history", "/webfig/session",
                         "/rest/ip/address/add"):
                self.assertEqual(self.http("POST", path, {}, cookie=cookie, headers=headers)[0], 403, path)

    def test_sessions_end(self):
        cookie = self.sign_in()
        self.assertEqual(self.http("DELETE", "/webfig/session", {}, cookie=cookie)[0], 200)
        self.assertIn("Max-Age=0", self.head)
        self.assertEqual(self.http("GET", "/webfig/state", cookie=cookie)[0], 401)
        cookie = self.sign_in()
        self.swap(management, "account_revision", lambda: b"two")
        self.assertEqual(self.http("GET", "/webfig/state", cookie=cookie)[0], 401)

    def test_undo_and_redo(self):
        import openros_journal as journal
        cookie, steps = self.sign_in(), {"undo": {"action": "pool lan added"}}
        self.swap(webfig, "following", steps.get)
        state = json.loads(self.http("GET", "/webfig/state", cookie=cookie)[1])
        self.assertEqual((state["undo"], state["redo"]), ("pool lan added", ""))
        with patch.object(journal, "undo") as undo, patch.object(journal, "redo", side_effect=ValueError("nothing to redo")):
            self.assertEqual(self.http("POST", "/webfig/history", {"do": "undo"}, cookie=cookie)[0], 200)
            undo.assert_called_once_with()
            status, answer = self.http("POST", "/webfig/history", {"do": "redo"}, cookie=cookie)[:2]
        self.assertEqual((status, "nothing to redo" in str(answer)), (400, True))
        self.assertEqual(self.http("POST", "/webfig/history", {"do": "all"}, cookie=cookie)[0], 400)

    def test_idle_sessions_expire_and_give_back_safe_mode(self):
        self.sign_in()
        session, = self.sessions.items.values()
        self.swap(type(session.channels), "mode", "button")
        with patch.object(webfig.safe, "disconnect") as ended:
            session.seen = time.monotonic() - self.sessions.IDLE_SAFE + 5
            self.sessions.expire()
            ended.assert_not_called()
            session.seen -= 10
            self.sessions.expire()
            ended.assert_called_once_with(session.channels.token)
        self.assertFalse(self.sessions.items)

    def test_the_number_of_sessions_is_limited(self):
        first = self.sign_in()
        for _ in range(self.sessions.LIMIT):
            self.sign_in()
        self.assertEqual(len(self.sessions.items), self.sessions.LIMIT)
        self.assertEqual(self.http("GET", "/webfig/state", cookie=first)[0], 401)


class Encryption(WebTests):
    """WinBox frames are encrypted, so the object service does not ask. The web server also answers plain HTTP."""

    def refused(self, *call, **options):
        cookie = self.sign_in()
        path, cmd, data = call
        with patch.object(objects.ObjectService, "handle", side_effect=AssertionError("reached the router")):
            reply, = self.objects(cookie, {"path": list(path), "cmd": cmd, "data": data, **options}, tls=False)
        self.assertEqual(reply["status"], 403, reply)

    def test_menus_that_need_encryption_are_refused_without_it(self):
        for menu in ("tool/sniffer", "ip/socks/access", "tool/sms", "ip/cloud", "file/cloud-backup"):
            self.install(window(menu))
            for cmd in (LIST, GET, SET, ADD, REMOVE):
                self.refused((900, 1), cmd, {})
            self.refused((900, 1), LIST, {}, names=True)
        for menu in ("ip/ipsec/peer", "certificate/authority", "tool/netwatch", "ip/dns/static", "disk/raid"):
            self.install(window(menu))
            for cmd in (SET, ADD, REMOVE, forms.MOVE, 1):
                self.refused((900, 1), cmd, {})

    def test_a_table_without_a_console_menu_is_refused(self):
        self.install(window(None, rows=lambda: ROWS))
        self.refused((900, 1), LIST, {})
        self.refused((901, 7), LIST, {})

    def test_every_generic_window_follows_the_management_rules(self):
        """The same answer as execute() gives, for a read and a change of every generic menu."""
        checked = 0
        for path, base in objects.TABLES.items():
            if not base.startswith(generic.PREFIX):
                continue
            menu = base.removeprefix(generic.PREFIX)
            for cmd, verb in ((LIST, "print"), (SET, "set")):
                with self.subTest(menu=menu, verb=verb):
                    try:
                        management.execute(f"{menu}/{verb}", {"": ""}, encrypted=False)
                    except management.ApiError as exc:
                        wanted = exc.status
                    try:
                        webfig.require_encryption(path, cmd, M2())
                        self.assertEqual(wanted, 400)
                    except management.ApiError as exc:
                        self.assertEqual((exc.status, wanted), (403, 403))
                    checked += 1
        self.assertGreater(checked, 200)

    def test_credentials_are_refused_in_the_clear(self):
        menu, key = next((path, field["key"]) for path, page in generic.sections.registry().items()
                         for field in page.get("fields", []) if field.get("secret")
                         and self.open_to_changes(path))
        self.install(W("Sample", [T("Sample", "map", (900, 1), menu, [
            F("Name", "string", "s1", "name"), F("Secret", "opt", "b9", key, [F("", "secret", "s2")])])]))
        self.refused((900, 1), SET, {"s2": "x"})
        webfig.require_encryption((900, 1), SET, M2().add(S, 1, "x"))

    @staticmethod
    def open_to_changes(menu):
        try:
            management.execute(menu + "/set", {"": ""}, encrypted=False)
        except management.ApiError as exc:
            return exc.status == 400

    def test_the_probe_changes_nothing(self):
        self.install(window("ip/address"))
        with patch.object(management, "_engine", side_effect=AssertionError), \
                patch.object(management, "change", side_effect=AssertionError):
            for cmd in (LIST, SET, ADD, REMOVE, 1):
                webfig.require_encryption((900, 1), cmd, M2().add(S, 1, "x"))

    def test_the_terminal_needs_encryption(self):
        cookie = self.sign_in()
        self.assertEqual(self.http("POST", "/webfig/terminal", {"do": "open"}, cookie=cookie)[0], 403)
        code, data = self.http("POST", "/webfig/terminal", {"do": "open"}, cookie=cookie, tls=True)
        self.assertEqual(code, 200)
        self.assertTrue(base64.b64decode(json.loads(data)["data"]))

    def test_files_need_encryption(self):
        import openros_winbox_shell_files as files
        cookie, block, stored = self.sign_in(), "68656c6c6f", {}
        self.swap(files, "save", stored.__setitem__)
        self.swap(files, "load", stored.__getitem__)
        self.assertEqual(self.http("POST", "/webfig/files", {"cmd": 1, "data": {"s1": "a.txt"}}, cookie=cookie)[0], 403)
        self.assertFalse(self.sessions.find(cookie.partition("=")[2], "127.0.0.1").transfers)

        def call(cmd, **data):
            code, reply = self.http("POST", "/webfig/files", {"cmd": cmd, "data": data}, cookie=cookie, tls=True)
            self.assertEqual(code, 200, reply)
            return json.loads(reply)
        handle = call(1, s1="a.txt")["ufe0001"]
        call(2, ufe0001=handle, r3=block, b4=True)
        self.assertEqual(stored, {"a.txt": b"hello"})
        opened = call(3, s1="a.txt")
        self.assertEqual(call(4, ufe0001=opened["ufe0001"], u2=100)["r3"], block)
        for cmd, data in ((1, {"s1": "../a.txt"}), (3, {"s1": "missing"}), (4, {"ufe0001": 12345, "u2": 10}), ("x", {})):
            code, _ = self.http("POST", "/webfig/files", {"cmd": cmd, "data": data}, cookie=cookie, tls=True)
            self.assertEqual(code, 400, (cmd, data))

    def test_a_terminal_to_another_router_takes_an_address_only(self):
        cookie = self.sign_in()
        for fields in ({"kind": 2, "host": "-oProxyCommand=x"}, {"kind": 2, "host": "192.0.2.1", "user": "-x"},
                       {"kind": 9, "host": "192.0.2.1"}, {"kind": "2"}, {"kind": -1}, {"kind": 1, "host": ["192.0.2.1"]}):
            code, _ = self.http("POST", "/webfig/terminal", {"do": "open", **fields}, cookie=cookie, tls=True)
            self.assertEqual(code, 400, fields)
        self.assertFalse(self.sessions.find(cookie.partition("=")[2], "127.0.0.1").channels.windows)

    def test_tls_reaches_the_object_service(self):
        self.install(window("ip/socks/access", rows=lambda: ROWS))
        reply, = self.objects(self.sign_in(), {"path": [900, 1]})
        self.assertEqual([row["s1"] for row in reply["rows"]], ["one", "two"])


class Messages(unittest.TestCase):
    def test_messages_survive_the_way_there_and_back(self):
        fields = {"b1": True, "u2": 0xFFFFFFFF, "q3": 5, "s4": "Größe", "r5": "0a0b", "a6": "20010db8" + "0" * 24,
                  "m7": {"ufeff20": 1, "sfeff26": "host"}, "B8": [True, False], "U9": [1, 2], "Qa": [3],
                  "Sb": ["x", "y"], "Mc": [{"u1": 1}, {"u1": 2}]}
        self.assertEqual(webfig.plain(webfig.received(fields)), fields)

    def test_large_integers_stay_exact(self):
        self.assertEqual(webfig.plain(webfig.received({"q1": "18446744073709551615"})), {"q1": "18446744073709551615"})

    def test_a_wrong_type_is_an_error(self):
        for fields in ({"b1": 1}, {"u1": "1"}, {"u1": True}, {"u1": -1}, {"u1": 1 << 32}, {"u1": 1.5}, {"s1": 5},
                       {"r1": "xy"}, {"a1": "00"}, {"m1": []}, {"U1": 3}, {"z1": 1}, {"u": 1}, {"U1": [True]}, []):
            with self.assertRaises(ValueError, msg=str(fields)):
                webfig.received(fields)

    def test_a_page_cannot_write_the_fields_of_the_transport(self):
        for fields in ({"Uff0001": [1]}, {"uff0007": 1}, {"m1": {"uff0007": 1}}, {"m1": {"Uff0014": [1]}}):
            with self.assertRaises(ValueError):
                webfig.received(fields)
        self.assertEqual(webfig.received({"Uff0014": [5]}).get(forms.CLEARED), [5])


class Objects(WebTests):
    def setUp(self):
        super().setUp()
        self.changes = []
        self.install(
            W("Sample", [T("Sample", "map", (900, 1), "ip/address", [
                F("Name", "string", "s1", "name"), F("Password", "secret", "s2", "secret"), ENABLE, REMARK],
                rows=lambda: ROWS, change=lambda *change: self.changes.append(change))]),
            W("Counter", [forms.command("Counter", "query", (900, 2), counting, c=[F("Name", "string", "s1", "name")])]))
        self.cookie = self.sign_in()

    def test_rows_and_names(self):
        table, names = self.objects(self.cookie, {"path": [900, 1]}, {"path": [900, 1], "names": True})
        self.assertEqual([(row["s1"], row["bfe000a"]) for row in table["rows"]], [("one", False), ("two", True)])
        self.assertEqual([name for _, name, _ in names["names"]], ["one", "two"])
        self.assertNotIn("hidden", json.dumps([table, names]))

    def test_what_the_router_says_about_a_row_comes_with_it(self):
        rows = [{**ROWS[0], ".about": "The first line\nand a second"}, ROWS[1]]
        self.install(window(rows=lambda: rows))
        table, = self.objects(self.cookie, {"path": [900, 1]})
        self.assertEqual([row.get("Sfe001c") for row in table["rows"]], [["The first line", "and a second"], None])
        # The page draws it above the row, under the same number.
        self.assertIn("'Sfe001c'", (WWW / "webfig-values.js").read_text(encoding="utf-8"))

    def test_an_empty_form_is_told_what_a_new_item_starts_with(self):
        self.swap(objects, "_starts", lambda: {"900,1": {
            "s1": "new", "u3": {"in": [900, 1], "name": "two"}, "u5": {"in": [900, 1], "name": "gone"},
            "U4": {"in": [900, 1], "names": ["two", "one"]}, "U6": {"in": [900, 1], "names": ["one", "gone"]}}})
        table, plain = self.objects(self.cookie, {"path": [900, 1], "data": {"ufe000c": 0x20000000}}, {"path": [900, 1]})
        one, two = (row["ufe0001"] for row in table["rows"])
        # What this router does not have is left out.
        self.assertEqual(table["fresh"], {"s1": "new", "u3": two, "U4": [two, one]})
        self.assertNotIn("fresh", plain)

    def test_the_recorded_start_values_fit_the_windows(self):
        for path, values in objects._starts().items():
            with self.subTest(path=path):
                plain = {code: value for code, value in values.items() if not isinstance(value, dict) or "in" not in value}
                self.assertEqual(webfig.plain(webfig.message(plain)), plain)

    def test_choices_come_with_the_fields_their_conditions_ask_for(self):
        answer, = self.objects(self.cookie, {"path": [900, 1], "names": True})
        self.assertEqual([(name, fields["s1"]) for _, name, fields in answer["names"]], [("one", "one"), ("two", "two")])
        self.assertNotIn("hidden", json.dumps(answer))

    def test_one_failing_call_leaves_the_others_alone(self):
        for error, told in ((objects.ObjectError("Not now", 0xFE0006), "Not now"),
                            (RuntimeError("a private detail"), "Management operation failed")):
            def broken():
                raise error
            self.install(W("Sample", [T("Sample", "map", (900, 1), "ip/address", [F("Name", "string", "s1", "name")], rows=broken),
                                      T("Other", "map", (900, 3), "ip/address", [F("Name", "string", "s1", "name")], rows=lambda: ROWS)]))
            names, rows = self.objects(self.cookie, {"path": [900, 1], "names": True}, {"path": [900, 3]})
            self.assertEqual((names["error"], len(rows["rows"])), (told, 2))

    def test_changes_go_through_the_tab(self):
        first = self.objects(self.cookie, {"path": [900, 1]})[0]["rows"][0]["ufe0001"]
        replies = self.objects(
            self.cookie, {"path": [900, 1], "cmd": SET, "data": {"ufe0001": first, "s1": "other"}},
            {"path": [900, 1], "cmd": SET, "data": {"ufe0001": first, "bfe000a": True}},
            {"path": [900, 1], "cmd": SET, "data": {"ufe0001": first, "Uff0014": [S | 1]}},
            {"path": [900, 1], "cmd": REMOVE, "data": {"ufe0001": first}},
            {"path": [900, 1], "cmd": SET, "data": {"ufe0001": 77}})
        self.assertEqual([verb for verb, _, _ in self.changes], ["set", "disable", "set", "remove"])
        self.assertEqual([self.changes[n][1] for n in (0, 2)], [{"name": "other"}, {"name": ""}])
        self.assertIn("error", replies[-1])

    def test_a_password_arrives_as_it_was_typed(self):
        first, text = self.objects(self.cookie, {"path": [900, 1]})[0]["rows"][0]["ufe0001"], "@a#b \"c\\d' $e* "
        self.objects(self.cookie, {"path": [900, 1], "cmd": SET, "data": {"ufe0001": first, "s2": text}})
        self.assertEqual([change for _, change, _ in self.changes], [{"secret": text}])

    def test_changes_are_remembered_as_the_web_clients(self):
        import openros_admin as admin
        self.swap(admin, "HISTORY", Path(self.enterContext(tempfile.TemporaryDirectory())) / "history.json")
        first = self.objects(self.cookie, {"path": [900, 1]})[0]["rows"][0]["ufe0001"]
        self.objects(self.cookie, {"path": [900, 1], "cmd": SET, "data": {"ufe0001": first, "s1": "other"}},
                     {"path": [900, 1], "cmd": SET, "data": {"ufe0001": 77}}, {"path": [900, 1]})
        self.assertEqual([(row["menu"], row["action"], row["via"], row["by"]) for row in admin.read("system/history")],
                         [("ip/address", "address changed", "web", "admin")])

    def test_resources_come_with_their_values(self):
        self.swap(objects, "resource_data", lambda reply: reply.add(U, 1, 1234))
        reply, = self.objects(self.cookie, {"path": [24, 2], "cmd": forms.ITEM_GET})
        self.assertEqual(reply, {"data": {"u1": 1234}})

    def test_a_long_table_arrives_whole(self):
        many = [{".id": f"*{n:X}", "name": f"row{n}"} for n in range(1, 1500)]
        self.swap(forms, "printed", lambda page: many)
        table, = self.objects(self.cookie, {"path": [900, 1]})
        self.assertEqual(len(table["rows"]), len(many))

    def test_a_command_starts_answers_and_stops(self):
        started, = self.objects(self.cookie, {"path": [900, 2], "cmd": forms.START})
        ident = started["data"]["ufe0001"]
        session, = self.sessions.items.values()
        task = session.tasks.active[ident]
        for _ in range(50):
            answer, = self.objects(self.cookie, {"path": [900, 2], "cmd": LIST, "data": {"ufe0001": ident}})
            if len(answer["data"]["Mfe0002"]) == 3:
                break
            time.sleep(.02)
        self.assertEqual([row["s1"] for row in answer["data"]["Mfe0002"]], ["row0", "row1", "row2"])
        self.objects(self.cookie, {"path": [900, 2], "cmd": forms.CANCEL, "data": {"ufe0001": ident}})
        self.assertTrue(task.stopped.is_set())
        self.assertFalse(session.tasks.active)

    def test_commands_have_the_limits_of_a_winbox_client_and_belong_to_one_page(self):
        start = {"path": [900, 2], "cmd": forms.START}
        replies = self.objects(self.cookie, *[start] * 17)
        self.assertIn("error", replies[-1])
        ident = replies[0]["data"]["ufe0001"]
        other, = self.objects(self.sign_in(), {"path": [900, 2], "cmd": LIST, "data": {"ufe0001": ident}})
        self.assertIn("error", other)
        session = self.sessions.find(self.cookie.partition("=")[2], "127.0.0.1")
        tasks = list(session.tasks.active.values())
        tasks[0].seen -= 61
        session.sweep()
        self.assertTrue(tasks[0].stopped.is_set())
        self.http("DELETE", "/webfig/session", {}, cookie=self.cookie)
        self.assertTrue(all(task.stopped.is_set() for task in tasks))

    def test_bad_calls_get_an_answer_each(self):
        replies = self.objects(self.cookie, 5, {}, {"path": []}, {"path": ["x"]}, {"path": [900, 1], "cmd": "x"},
                               {"path": [900, 1], "data": {"u1": "x"}}, {"path": [999, 1]}, {"path": [900, 1]})
        self.assertTrue(all("error" in reply for reply in replies[:-1]))
        self.assertIn("rows", replies[-1])
        for payload in ({}, {"calls": []}, {"calls": [{}] * 25}):
            self.assertEqual(self.http("POST", "/webfig/objects", payload, cookie=self.cookie, tls=True)[0], 400)

    def test_the_description_has_no_private_part_and_travels_compressed(self):
        self.install(W("Sample", [T("Sample", "map", (900, 1), "ip/address", [
            F("Name", "string", "s1", "name"), F("Kind", "enm", "u3", "kind", values=dynamic(900, 1))])]))
        with patch.object(webfig, "system", return_value={}):
            code, data = self.http("GET", "/webfig/menu", cookie=self.cookie, headers=["Accept-Encoding: gzip, br"])
        self.assertEqual(code, 200)
        self.assertIn("Content-Encoding: gzip", self.head)
        windows = json.loads(gzip.decompress(data))["windows"]
        sample = next(entry for entry in windows if entry.get("name") == "Sample")
        self.assertEqual(sample["c"][0]["path"], [900, 1])
        self.assertNotIn('"_', json.dumps(windows))


NODE = shutil.which("node") or shutil.which("node.exe")
SAMPLES = [
    (F("a", "number", "u1"), "42", {"u1": 42}),
    (F("a", "number", "u1", radix=16), "0x1f", {"u1": 31}),
    (F("a", "bool", "b1"), "yes", {"b1": True}),
    (F("a", "string", "s1"), "hello  x", {"s1": "hello  x"}),
    (F("a", "enm", "u1", values=static("aa", "bb", "cc")), "cc", {"u1": 2}),
    (F("a", "enm", "u1", values=default(0xFFFFFFFF, "all", static("x", "y"))), "all", {"u1": 0xFFFFFFFF}),
    (F("a", "set", "u1", values=static("x", "y", "z")), "x, z", {"u1": 5}),
    (F("a", "interval", "u1"), "00:10:05", {"u1": 605}),
    (F("a", "interval", "u1", scale=100), "1d 00:00:01.500", {"u1": 8640150}),
    (F("a", "ipaddr", "u1"), "192.0.2.7", None),
    (F("a", "ip6addr", "a1"), "2001:db8::1", {"a1": "20010db8000000000000000000000001"}),
    (F("a", "macaddr", "r1"), "02:00:00:00:00:0A", {"r1": "02000000000a"}),
    (F("a", "network", "u1", maskid="u2"), "192.0.2.0/24", None),
    (F("a", "network", "u1", maskid="u2", range=1), "192.0.2.10-192.0.2.20", None),
    (F("a", "network6", "a1", maskid="u2"), "2001:db8::/32", {"a1": "20010db8" + "0" * 24, "u2": 32}),
    (F("a", "numberrange", "u1", highid="u2"), "10-20", {"u1": 10, "u2": 20}),
    (optional("a", "b1", F("", "number", "u2")), "7", {"b1": True, "u2": 7}),
    (negated("b1", F("", "ipaddr", "u2")), "!192.0.2.1", None),
    (F("a", "multinumber", "U1"), "1, 5, 9", {"U1": [1, 5, 9]}),
    (F("a", "multistring", "S1"), "one, two", {"S1": ["one", "two"]}),
    (F("a", "tuple", None, None, [F("", "number", "u1"), F("", "number", "u2")], sep="/"), "3/4", {"u1": 3, "u2": 4}),
    (F("a", "clocktime", "u1"), "13:05:00", {"u1": 47100}),
    (F("a", "addr", "m1"), "192.0.2.9", None),
    (F("a", "multi", "M1", None, [F("", "addr")]), "192.0.2.9, 2001:db8::9", None),
    (F("a", "fixedpoint", "u1", scale=100), "1.25", {"u1": 125}),
    (F("a", "numberrangelist", "U1"), "1-5,9", None),
]
# What a field asks its page for. Nothing here has a table behind it.
CONTEXT = """
const c = { names:() => new Map(), clock:{ uptime:1000, time:2000, offset:0 }, holds:() => true, fits:() => true, lookup() {}, kind() {} }
const out = ROWS.map(([n, text, m]) => { const got = m || {}; if (!m) Values.put(n, Values.parse(n, text, c, got), got, c); return [got, Values.text(n, got, c)] })
console.log(JSON.stringify(out))
"""


@unittest.skipUnless(NODE, "needs Node.js")
class Client(unittest.TestCase):
    """The page writes and reads field values as the router does."""

    def run_client(self, rows):
        # The program goes in through the standard input: a command line is too short for it.
        program = f"const ROWS={json.dumps(rows)}\n{(WWW / 'webfig-values.js').read_text()}{CONTEXT}"
        result = subprocess.run([NODE, "-"], input=program, capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr[-800:])
        return json.loads(result.stdout)

    def test_values_mean_the_same_on_both_sides(self):
        written = self.run_client([[forms.public(node), text, None] for node, text, _ in SAMPLES])
        answers = []
        for (node, text, expected), (fields, shown) in zip(SAMPLES, written):
            with self.subTest(node["type"], text=text):
                self.assertEqual(shown, text)
                if expected is not None:
                    self.assertEqual(fields, expected)
                value, reply = forms.decode(node, webfig.received(fields), forms.Names()), M2()
                forms.encode(node, value, reply, forms.Names())
                answers.append([forms.public(node), "", webfig.plain(M2.parse(reply.serialize()))])
        for (_, text, _), (_, shown) in zip(SAMPLES, self.run_client(answers)):
            self.assertEqual(shown, text)


if __name__ == "__main__":
    unittest.main()
