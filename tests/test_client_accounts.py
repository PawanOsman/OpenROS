# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The accounts of /user in the API, REST and the web interface: who gets in, and what each may do there."""
import base64
import json
import re
import socket
import ssl
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "rootfs/usr/local/bin"), str(ROOT / "tests")]
import engine_fixture  # noqa: E402
import test_rosapi  # noqa: E402
import test_webfig  # noqa: E402
import openros_accounts  # noqa: E402
import openros_engine as engine  # noqa: E402
import openros_management as management  # noqa: E402
import openros_scripts as scripts  # noqa: E402
import openros_sign_in as sign_in  # noqa: E402
import openros_system_accounts as accounts  # noqa: E402
from openros_terminal import UNDO  # noqa: E402
from test_ftp import winbox  # noqa: E402

web, wire = test_webfig.web, test_rosapi.wire
SECRET, REFUSED = "a password for the tests", "not enough permissions (9)"


class Clients(test_webfig.WebTests):
    """An administrator, an account for reading, one that also writes, and some that do not get in."""

    def setUp(self):
        super().setUp()
        winbox()
        folder, self.said = Path(self.enterContext(test_webfig.tempfile.TemporaryDirectory())), []
        self.users = folder / "users.json"
        self.enterContext(patch.multiple(scripts, STORE=folder / "scripts.json", RUNTIME=folder / "run"))
        stores = {"ip/pool": engine_fixture.Pools(), "system/identity": engine.Settings({"name": "lab"}), "system/script": engine_fixture.Scripts()}
        for store in stores.values():
            store.system = engine_fixture.Lab()
        self.swap(engine, "_live", engine.Engine(stores, folder / "engine.json"))
        self.data = {"admin": {}, "anna": {}, "rita": {"group": "read"}, "wally": {"group": "write"}, "off": {"disabled": True},
                     "far": {"address": "192.0.2.0/24"}, "narrow": {"group": "none"},
                     accounts.GROUPS: [{"id": 4, "name": "none", "policy": ["read", "write", "telnet"]}]}
        for name, record in self.data.items():
            if name != accounts.GROUPS:
                record.update(openros_accounts.verifier(name, SECRET, "11" * 16))
        self.save()
        self.swap(openros_accounts, "USERS", self.users)
        self.swap(management, "cli", self.nothing)
        self.swap(accounts, "SERVER_PID", [test_webfig.webfig.os.getpid()])
        self.swap(sign_in, "say", lambda level, text: self.said.append(text))
        self.addCleanup(accounts.ACTING.set, None)

    @staticmethod
    def nothing(*words, **_):
        """In place of the command of the router."""
        raise ValueError("no backend")

    def save(self):
        self.users.write_text(json.dumps(self.data))


class Api(Clients):
    def connect(self):
        server, client = socket.socketpair()
        client.settimeout(5)
        self.addCleanup(client.close)
        threading.Thread(target=self.serve, args=(server,), daemon=True).start()
        self.client = test_rosapi.Peer(client)
        return client

    @staticmethod
    def serve(server):
        with server:
            wire.session(test_rosapi.Peer(server))

    def ask(self, *words):
        """The sentences of an answer up to its end."""
        self.client.sendall(wire.enc_sentence(list(words)))
        found = []
        while not found or found[-1][0] not in ("!done", "!fatal"):
            sentence = wire.read_sentence(self.client)
            if sentence is None:
                break
            found.append(sentence)
        return found

    def enter(self, name, password=SECRET):
        self.connect()
        with patch.object(management, "verify_password", lambda user, word: (user, word) == ("root", "mock")), patch.object(wire.time, "sleep"):
            return self.ask("/login", f"=name={name}", f"=password={password}")

    def test_who_gets_in(self):
        wrong = [["!trap", "=message=invalid user name or password"], ["!done"]]
        for name, password in (("admin", "mock"), ("root", "mock"), ("anna", SECRET), ("rita", SECRET), ("wally", SECRET)):
            with self.subTest(name=name):
                self.assertEqual(self.enter(name, password), [["!done"]])
                self.assertEqual([(row["name"], row["via"], row["address"]) for row in accounts.active()][-1:],
                                 [("admin" if name == "root" else name, "api", "192.0.2.9")])
                self.client.close()
        self.assertEqual(self.said, [])
        self.assertEqual(self.enter("far"), [["!done"]])
        self.data["far"]["address"] = "198.51.100.0/24"
        self.save()
        # The router looks once a second by itself, and before each command.
        try:
            self.assertIn(self.ask("/ip/pool/print"), ([], [["!fatal", "=message=not logged in"]]))
        except BrokenPipeError:
            pass
        for name, password in (("far", SECRET), ("off", SECRET), ("narrow", SECRET), ("nobody", SECRET), ("anna", "mock"), ("rita", ""),
                               ("admin", SECRET), (accounts.GROUPS, SECRET)):
            with self.subTest(name=name):
                self.assertEqual(self.enter(name, password), wrong)
                self.assertEqual(self.said[-1], f"login failure for user {name} from 192.0.2.9 via api")

    def test_what_each_may_do(self):
        refused = [["!trap", "=message=" + REFUSED], ["!done"]]
        for name, reads, writes, everything in (("anna", 1, 1, 1), ("wally", 1, 1, 0), ("rita", 1, 0, 0)):
            with self.subTest(name=name):
                self.enter(name)
                self.assertEqual(self.ask("/ip/pool/print")[-1], ["!done"])
                added = self.ask("/ip/pool/add", f"=name={name}", "=ranges=192.0.2.1-192.0.2.9")
                self.assertEqual((added != refused, len(added)), (bool(writes), 1 if writes else 2))
                self.assertEqual(self.ask("/ip/pool/set", "=.id=0", "=comment=x") == refused, not writes)
                self.assertEqual(self.ask("/system/script/add", "=name=" + name, "=source=:put 1") == refused, not everything)
                if not everything:
                    for words in (("/certificate/add", "=name=" + name), ("/user/add", "=name=new", "=group=full"), ("/system/backup/save", "=name=x"),
                                  ("/user/set", "=.id=" + name, "=group=full"), ("/system/reset-configuration",)):
                        self.assertEqual(self.ask(*words), refused, words)
                self.assertEqual(self.ask("/ip/pool/frob")[0][0], "!trap")

    def test_a_script_gets_no_more(self):
        def run(source):
            # On an encrypted connection.
            token = accounts.ACTING.set("rita")
            try:
                rows, value = management.execute("/execute", {"script": source, "as-string": ""}, encrypted=True, reference=True)
                return value["ret"] if value else management.collected(rows)[1]
            finally:
                accounts.ACTING.reset(token)
        self.assertEqual(run(":put 7"), "7")
        self.assertRegex(run("/ip pool add name=x ranges=192.0.2.1"), "not enough permissions")

    def test_the_history_and_safe_mode_name_the_account(self):
        seen = []
        self.swap(wire, "execute", lambda *_, **more: seen.append((wire.ACTOR.get(), accounts.acting(), web.safe._by())) or ([], None))
        for name in ("rita", "root"):
            self.enter(name, "mock" if name == "root" else SECRET)
            self.ask("/ip/pool/print")
        self.assertEqual(seen, [(("api", "rita"), "rita", ("api", "rita")), (("api", "admin"), "admin", ("api", "admin"))])

    def test_a_change_of_the_account_ends_the_session_and_what_runs(self):
        stopped = threading.Event()

        def endless(path, attrs, queries, *, stopped=stopped, **_):
            def rows():
                try:
                    while not stopped():
                        yield {"a": "b"}
                        time.sleep(.05)
                finally:
                    ended.set()
            return rows(), None
        self.swap(wire, "execute", endless)

        def password():
            self.data["wally"].update(openros_accounts.verifier("wally", "another password", "22" * 16))

        def policy():
            self.data["wally"]["group"] = "none"

        def row():
            [found] = accounts.active()
            accounts.end_session("remove", {}, found)
        for change in (password, policy, row):
            with self.subTest(change=change.__name__):
                ended, before = threading.Event(), json.dumps(self.data)
                self.enter("wally")
                self.client.sendall(wire.enc_sentence(["/ping", ".tag=1"]))
                self.assertEqual(wire.read_sentence(self.client), ["!re", ".tag=1", "=a=b"])
                change()
                self.save()
                self.assertTrue(ended.wait(5))
                self.data = json.loads(before)
                self.save()

    def test_a_second_login_takes_the_rights_of_the_new_account(self):
        self.enter("anna")
        self.assertEqual(self.ask("/login", "=name=rita", "=password=" + SECRET), [["!done"]])
        self.assertEqual(self.ask("/ip/pool/add", "=name=x", "=ranges=192.0.2.1")[0], ["!trap", "=message=" + REFUSED])
        self.assertEqual([row["name"] for row in accounts.active()], ["rita"])


class Rest(Clients):
    def ask(self, method, path, body=None, name="anna", password=SECRET, **more):
        code, data = self.http(method, path, body, basic=f"{name}:{password}", **more)
        return code, json.loads(data) if data else None

    def test_who_gets_in(self):
        for name, password in (("admin", "mock"), ("root", "mock"), ("anna", SECRET), ("rita", SECRET), ("wally", SECRET)):
            with self.subTest(name=name):
                self.assertEqual(self.ask("GET", "/rest/ip/pool", name=name, password=password)[0], 200)
        self.assertEqual({(row["name"], row["via"]) for row in accounts.active()}, {(name, "rest-api") for name in ("admin", "anna", "rita", "wally")})
        self.assertEqual(self.said, [])
        for name, password in (("far", SECRET), ("off", SECRET), ("narrow", SECRET), ("nobody", SECRET), ("anna", "mock"), ("admin", SECRET)):
            with self.subTest(name=name):
                self.assertEqual(self.ask("GET", "/rest/ip/pool", name=name, password=password), (401, {"error": 401, "message": "Unauthorized"}))
                self.assertEqual(self.said[-1], f"login failure for user {name} from 127.0.0.1 via rest-api")

    def test_what_each_may_do(self):
        refused = (403, {"error": 403, "message": "Forbidden", "detail": REFUSED})
        for name, writes, everything in (("anna", 1, 1), ("wally", 1, 0), ("rita", 0, 0)):
            with self.subTest(name=name):
                self.assertEqual(self.ask("PUT", "/rest/ip/pool", {"name": name, "ranges": "192.0.2.1"}, name)[0], 201 if writes else 403)
                self.assertEqual(self.ask("GET", "/rest/ip/pool", name=name)[0], 200)
                self.assertEqual(self.ask("POST", "/rest/ip/pool/print", {}, name)[0], 200)
                self.assertEqual(self.ask("PUT", "/rest/system/script", {"name": name, "source": ":put 1"}, name) == refused, not everything)
                # What answers with everything that a menu keeps is for those who may do everything.
                with patch.object(web, "read_menu", return_value=[]), patch.object(web, "web_command", return_value=[]):
                    self.assertEqual(self.ask("GET", "/api/ip/pool", name=name)[0], 200 if everything else 403)
                    self.assertEqual(self.ask("POST", "/api/exec", {"cmd": "openros ip pool print"}, name)[0], 200 if everything else 403)
        self.data[accounts.GROUPS][0]["policy"] = ["rest-api", "web", "test"]
        self.save()
        for path in ("/rest/ip/pool", "/api/monitor", "/api/dashboard", "/api/graphs", "/rest/log"):
            with self.subTest(path=path):
                self.assertEqual(self.ask("GET", path, name="narrow")[0], 403)

    def test_each_account_has_a_safe_mode_of_its_own(self):
        found = []
        for name in ("anna", "rita", "anna"):
            token = accounts.ACTING.set(name)
            found.append(web.rest_session())
            accounts.ACTING.reset(token)
        self.assertIs(found[0], found[2])
        self.assertNotEqual(found[0].token, found[1].token)

    def test_a_radius_user_reads_and_does_no_more(self):
        import openros_aaa as aaa
        seen = []

        def monitor(user, password, client, path, render):
            if (user, password) != ("mona", "from the server"):
                return None
            for change in ("PUT", "POST"):
                with self.assertRaises(management.ApiError):
                    web.rest(change, "/rest/ip/pool/add" if change == "POST" else "/rest/ip/pool", [], {"name": "x", "ranges": "192.0.2.1"}, encrypted=True)
            seen.append(accounts.acting())
            return render(path)
        self.swap(aaa, "monitor", monitor)
        self.assertEqual(self.ask("GET", "/rest/system/identity", name="mona", password="from the server", tls=True)[0], 200)
        self.assertEqual((seen, self.said, accounts.ACTING.get()), ([accounts.MONITOR], [], None))
        self.assertEqual(self.ask("GET", "/rest/system/identity", name="mona", password="wrong", tls=True)[0], 401)
        self.assertEqual(self.ask("GET", "/rest/system/identity", name="mona", password="from the server")[0], 401)


class Web(Clients):
    def enter(self, name, password=SECRET):
        code, _ = self.http("POST", "/webfig/session", {}, basic=f"{name}:{password}", tls=True)
        return test_webfig.re.search(r"Set-Cookie: ([^;]+)", self.head)[1] if code == 200 else code

    def test_who_gets_in(self):
        for name, password in (("admin", "mock"), ("root", "mock"), ("anna", SECRET), ("rita", SECRET), ("wally", SECRET)):
            with self.subTest(name=name):
                cookie = self.enter(name, password)
                code, data = self.http("GET", "/webfig/menu", cookie=cookie, tls=True)
                self.assertEqual((code, json.loads(data)["system"]["user"]), (200, "admin" if name == "root" else name))
        for name, password in (("far", SECRET), ("off", SECRET), ("narrow", SECRET), ("nobody", SECRET), ("anna", "mock"), ("admin", SECRET)):
            with self.subTest(name=name):
                self.assertEqual(self.enter(name, password), 401)
                self.assertEqual(self.said[-1], f"login failure for user {name} from 127.0.0.1 via web")
        self.assertEqual({(row["name"], row["via"]) for row in accounts.active()}, {(name, "web") for name in ("admin", "anna", "rita", "wally")})

    def test_a_window_asks_what_winbox_asks(self):
        name = test_webfig.F("Name", "string", "s1", "name")
        self.install(test_webfig.W("Pools", [test_webfig.T("Pools", "map", (900, 1), "ip/pool", [name], rows=lambda: test_webfig.ROWS)]))
        refused = "Your group lacks the policy "
        with patch.object(management, "change", return_value={}):
            for user, writes in (("anna", True), ("wally", True), ("rita", False)):
                cookie = self.enter(user)
                with self.subTest(user=user):
                    found = self.objects(cookie, {"path": [900, 1]}, {"path": [900, 1], "names": True},
                                         {"path": [900, 1], "cmd": test_webfig.SET, "data": {"ufe0001": 1, "s1": "x"}})
                    self.assertEqual((len(found[0]["rows"]), len(found[1]["names"])), (2, 2))
                    self.assertEqual(found[2].get("error") == refused + "write", not writes, found[2])
                    if user != "anna":
                        users, scripts = ({"path": path, "cmd": test_webfig.ADD, "data": {}} for path in ([13, 1], [48, 1]))
                        self.assertTrue(all("policy" in found["error"] for found in self.objects(cookie, users, scripts)))

    def terminal(self, cookie, text=None, **more):
        body = {"do": "open", **more} if text is None else {"do": "write", "id": self.window, "data": text}
        code, data = self.http("POST", "/webfig/terminal", body, cookie=cookie, tls=True)
        reply = json.loads(data)
        if code != 200:
            return code, reply["error"]
        self.window = reply["id"]
        return code, re.sub(r"\x1b\[[0-9;]*m", "", base64.b64decode(reply["data"]).decode())

    def test_the_terminal_has_the_rights_of_its_user(self):
        cookie = self.enter("rita")
        code, text = self.terminal(cookie)
        self.assertEqual((code, "[rita@" in text), (200, True))
        for line, wanted in ((":put (3 + 4)", "7"), ("/ip pool add name=x ranges=192.0.2.1", REFUSED), ("/system script add name=x source=\"\"", REFUSED),
                             ("safe-mode take", REFUSED), ("/ip pool set 0 comment=x", REFUSED), ("/ip dhcp-server setup", REFUSED),
                             ("/user add name=x group=full", REFUSED), ("/import x", "file does not exist"), ("/undo", REFUSED)):
            with self.subTest(line=line):
                self.assertIn(wanted, self.terminal(cookie, line + "\r")[1])
        # The programs for other routers run with the rights of the system.
        self.assertEqual(self.terminal(cookie, kind=2, host="192.0.2.1", user="x")[0], 403)
        for path, body in (("/webfig/safe-mode", {"do": "take"}), ("/webfig/history", {"do": "undo"}),
                           ("/webfig/files", {"cmd": 1, "data": {"s1": "a.txt"}})):
            with self.subTest(path=path):
                self.assertEqual(self.http("POST", path, body, cookie=cookie, tls=True)[0], 403)
        self.assertEqual(self.http("GET", "/webfig/state", cookie=cookie, tls=True)[0], 200)

    def test_the_terminal_asks_before_a_restart(self):
        import openros_system_commands as system
        with patch.object(system, "switch", return_value="It stops") as switch:
            cookie = self.enter("wally")
            self.terminal(cookie)
            for line, answer, runs in (("/system reboot", "n", 0), ("/system reboot", "", 0), (":do {/system reboot}", "y", 0), ("/sys reb", "y", 1)):
                with self.subTest(line=line, answer=answer):
                    asked = self.terminal(cookie, line + "\r")[1]
                    self.assertIn("needs a line of its own" if "do" in line.split()[0] else "[y/N]: ", asked)
                    self.terminal(cookie, answer + "\r")
                    self.assertEqual(switch.call_count, runs)

    def test_a_change_of_the_account_ends_the_session(self):
        for change in ({"disabled": True}, {"group": "none"}, {"address": "192.0.2.0/24"}, openros_accounts.verifier("wally", "another password", "22" * 16)):
            with self.subTest(change=set(change)):
                before, cookie = json.dumps(self.data), self.enter("wally")
                self.assertEqual(self.http("GET", "/webfig/state", cookie=cookie)[0], 200)
                self.data["wally"].update(change)
                self.save()
                self.assertEqual(self.http("GET", "/webfig/state", cookie=cookie)[0], 401)
                self.data = json.loads(before)
                self.save()
                self.assertEqual(self.http("GET", "/webfig/state", cookie=cookie)[0], 401)

    def test_the_rights_follow_the_group(self):
        cookie = self.enter("wally")
        self.assertEqual(self.http("POST", "/webfig/history", {"do": "undo"}, cookie=cookie, tls=True)[0], 400)
        self.data["wally"]["group"] = "read"
        self.save()
        self.assertEqual(self.http("POST", "/webfig/history", {"do": "undo"}, cookie=cookie, tls=True)[0], 403)


if __name__ == "__main__":
    unittest.main()
