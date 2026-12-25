# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Users, the log, scripts and the console session in the command engine."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rootfs/usr/local/bin"))
import sandbox  # noqa: E402,F401
import openros_accounts
import openros_admin
import openros_engine as engine
import openros_engine_shell as shell
import openros_logging as logs
import openros_management as management
import openros_script as language
import openros_scripts as scripts
import openros_system_accounts as accounts


class Unlocked:
    """The account file without the lock in /run, which a test user cannot make."""

    def __enter__(self):
        return openros_accounts.records(strict=True)

    def __exit__(self, *_):
        pass


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.history = []
        self.addCleanup(accounts.ACTING.set, None)
        self.patch(openros_admin, "record", lambda *entry: self.history.append(entry))

    def patch(self, *args, **more):
        return self.enterContext(patch.object(*args, **more))

    def engine(self, stores):
        machine = engine.Engine(stores, path=self.folder / "engine.json", version="RouterOS 7.24.8")
        return lambda line: machine.command(line if isinstance(line, list) else line.lstrip("/").split())


class Lines(engine.Memory):
    """The log with two entries, one of which has more to say."""

    def __init__(self):
        super().__init__([{"time": "2026-12-24 07:00:01", "topics": "system,info", "message": "one two"},
                          {"time": "2026-12-24 07:00:02", "topics": "script,error", "message": "three", "extra-info": "line 4"}])
        self.said = []
        self.commands = {"info": (lambda values, rows: self.said.append((values, rows)), ("message",))}


class LayoutWords(Base):
    def setUp(self):
        super().setUp()
        self.log = Lines()
        self.run_line = self.engine({"log": self.log})

    def test_a_line_for_each_item(self):
        plain = " 2026-12-24 07:00:01 system,info one two\n 2026-12-24 07:00:02 script,error three"
        for words in ("print", "print brief", "print terse"):
            self.assertEqual(str(self.run_line("log " + words)), plain, words)
        self.assertEqual(str(self.run_line("log print with-extra-info")), plain + " line 4")
        self.assertEqual(str(self.run_line("log print where topics~error")), plain.split("\n")[1])

    def test_no_numbers_and_breaks_in_front_of_a_property(self):
        self.assertEqual(str(self.run_line("log print detail")).split("\n"),
                         [" time=2026-12-24 07:00:01 topics=system,info", ' message="one two"', " ",
                          " time=2026-12-24 07:00:02 topics=script,error", ' message="three"', ' extra-info="line 4"'])

    def test_a_table_without_numbers(self):
        class Entries(engine.Memory):
            def rows(self):
                return [{"_key": "*1", "action": "user add", "by": "admin", "policy": "write", "time": "2026-12-24 07:00:01"}]
        text = str(self.engine({"system/history": Entries()})("system history print"))
        self.assertEqual(text.split("\n")[1].split(), ["ACTION", "BY", "POLICY", "TIME"])
        self.assertTrue(text.split("\n")[2].startswith("user add"), text)


class Commands(Base):
    def setUp(self):
        super().setUp()
        self.log = Lines()
        self.users = engine.Memory([{"name": "admin", "group": "full"}, {"name": "desk", "group": "read"}])
        self.chosen = []
        self.users.commands = {"expire-password": (lambda values, rows: self.chosen.append((values, [row["name"] for row in rows or ()])),
                                                   ("numbers",))}
        self.run_line = self.engine({"log": self.log, "user": self.users})

    def test_values_by_name_and_without_one(self):
        for word in ("message=hello there", "mess=hello there", "hello there"):
            self.run_line(["log", "info", word])
            self.assertEqual(self.log.said.pop(), ({"message": "hello there"}, None))

    def test_what_a_command_does_not_take(self):
        for words in (["info", "a", "b"], ["info", "message=a", "message=b"], ["info", "message=a", "topic=b"]):
            with self.subTest(words=words), self.assertRaisesRegex(engine.EngineError, "bad parameter"):
                self.run_line(["log", *words])
        with self.assertRaisesRegex(engine.EngineError, "no such command"):
            self.run_line("log warning x")
        self.assertEqual(self.log.said, [])
        with self.assertRaisesRegex(engine.EngineError, "bad parameter now"):
            self.run_line("user expire-password 0 now=yes")
        self.assertEqual(self.chosen, [])

    def test_items(self):
        for word, names in (("0", ["admin"]), ("numbers=desk", ["desk"]), ("0,1", ["admin", "desk"]), (".id=*2", ["desk"])):
            self.run_line(["user", "expire-password", word])
            self.assertEqual(self.chosen.pop(), ({}, names))
        # A find without a result leaves nothing to do.
        self.run_line(["user", "expire-password", "numbers="])
        self.assertEqual(self.chosen, [])
        with self.assertRaisesRegex(engine.EngineError, "no such item"):
            self.run_line("user expire-password nobody")


class Users(Base):
    def setUp(self):
        super().setUp()
        self.file = self.folder / "users.json"
        self.file.write_text("{}")
        for module in (openros_accounts, accounts):
            self.patch(module, "USERS", self.file)
        for name in ("LOGINS", "PRESENT", "KEYS"):
            self.patch(accounts, name, self.folder / name.lower())
        self.patch(accounts, "_Locked", Unlocked)
        self.patch(accounts, "enforced", lambda: True)
        self.patch(accounts, "_shells", lambda: [])
        self.patch(accounts, "verifier", self.verifier)
        self.changed = []
        self.patch(accounts, "change_password", lambda name, password: self.changed.append(name))
        self.run_line = self.engine(shell.stores())

    @staticmethod
    def verifier(name, password):
        # The real one is part of the WinBox server and also wants at least 12 characters.
        if len(password) < 12:
            raise ValueError("Use at least 12 characters")
        return {"salt": "5a", "xg": name}

    def test_the_console_and_the_window_have_the_same_users(self):
        self.assertEqual([row["name"] for row in accounts.users()], ["admin"])
        self.run_line(["user", "add", "name=desk", "group=read", "comment=front office", "address=192.0.2.7/24"])
        listed = str(self.run_line("user print detail"))
        self.assertIn('name="desk" group=read inactivity-timeout=10m inactivity-policy=none', listed)
        self.assertIn("address=192.0.2.0/24", listed)
        self.assertEqual([(row["name"], row["expired"]) for row in accounts.users()], [("admin", False), ("desk", True)])
        self.assertEqual([line for line in self.run_line("user export").split("\n") if line.startswith("add ")],
                         ['add comment="system default user" group=full name=admin',
                          'add address=192.0.2.0/24 comment="front office" group=read name=desk'])
        self.assertEqual(self.history, [("user", "add", "console")])

    def test_an_account_without_a_password_lets_nobody_in(self):
        self.run_line("user add name=desk group=full")
        record = json.loads(self.file.read_text())["desk"]
        self.assertNotIn("salt", record)
        self.assertFalse(accounts.admitted("desk", record, "192.0.2.1"))
        self.run_line("user set desk password=a-long-new-password-1")
        self.assertEqual(self.changed, ["desk"])
        for line in ("user set desk password=", "user add name=other group=read password=short"):
            with self.assertRaises(ValueError):
                self.run_line(line)
        self.assertEqual(self.run_line("user print count-only"), 2)
        self.assertNotIn("password=", str(self.run_line("user print detail")) + self.run_line("user export verbose"))

    def test_admin_cannot_be_locked_out(self):
        self.file.write_text(json.dumps({"admin": {"salt": "00", "xg": "00"}}))
        for line in ("user disable admin", "user set admin disabled=yes", "user remove admin", "user set admin group=read",
                     "user set admin name=boss", "user set admin address=192.0.2.0/24"):
            with self.subTest(line=line), self.assertRaisesRegex(ValueError, "admin is also"):
                self.run_line(line)
        self.run_line("user set admin comment=boss")
        self.assertEqual(json.loads(self.file.read_text())["admin"]["comment"], "boss")

    def test_a_new_name_needs_the_password_again(self):
        self.file.write_text(json.dumps({"desk": {"salt": "00", "xg": "00", "id": 5, "group": "read"}}))
        with self.assertRaisesRegex(ValueError, "new password"):
            self.run_line("user set desk name=front")
        self.run_line("user set desk name=front password=a-long-new-password-1")
        records = json.loads(self.file.read_text())
        self.assertEqual(records.keys(), {"front"})
        self.assertEqual((records["front"]["xg"], records["front"]["id"]), ("front", 5))

    def test_groups(self):
        for name, missing in (("read", "!ftp,!write,!policy"), ("write", "!ftp,!policy"), ("full", "")):
            policy = self.run_line(f"user group get {name} policy")
            policy = policy if isinstance(policy, str) else ",".join(policy)
            self.assertEqual(",".join(word for word in policy.split(",") if word[0] == "!"), missing)
            self.assertEqual(len(policy.split(",")), 17)
        self.run_line("user group add name=desk policy=read,winbox,sensitive")
        self.assertEqual(next(row for row in accounts.groups() if row["name"] == "desk")["policy"], {"read", "winbox", "sensitive"})
        # A policy for something no such account has here is kept and allows nothing.
        self.file.write_text(json.dumps({**json.loads(self.file.read_text()), "ann": {"group": "desk"}}))
        self.assertEqual(accounts.granted("ann"), {"read", "winbox"})
        for line in ("user group set read policy=read", "user group remove full", "user group remove desk",
                     "user group add name=x policy=read,fly", "user group add name=y skin=dark"):
            with self.subTest(line=line), self.assertRaises(ValueError):
                self.run_line(line)

    def test_active_users_are_the_sessions_that_run(self):
        file = accounts.enter("console", "admin", "")
        self.assertEqual([(row["name"], row["via"], row["group"]) for row in accounts.active()], [("admin", "console", "full")])
        self.assertIn("console", str(self.run_line("user active print")))
        entry = json.loads(file.read_text())
        file.write_text(json.dumps({**entry, "started": entry["started"] + 1}))
        self.assertEqual(accounts.active(), [])
        self.assertFalse(file.exists())

    def test_a_session_that_was_ended_gets_no_answer(self):
        self.patch(accounts, "SESSIONS", {})
        self.file.write_text(json.dumps({"admin": {"salt": "00", "xg": "00"}}))
        self.assertIsNone(accounts.refusal("admin", "192.0.2.1", [24], 7, None))
        next((self.folder / "present").iterdir()).unlink()
        self.assertIn("ended", accounts.refusal("admin", "192.0.2.1", [24], 7, None))


class Log(Base):
    def test_entries_have_numbers_of_their_own(self):
        same = {"time": "2026-12-24T07:00:01", "topics": "system,info", "message": "twice"}
        self.patch(management, "rows_for", lambda base: [same, same])
        rows = shell.log_rows()
        self.assertEqual(len({row[".id"] for row in rows}), 2)
        run = self.engine(shell.stores())
        self.assertEqual(run("log print count-only"), 2)
        # Nothing of the log is kept with the settings of the engine.
        self.assertEqual(json.loads((self.folder / "engine.json").read_text())["log"]["ids"], {})

    def test_a_message_gets_its_level_and_its_own_topic(self):
        sent = []
        self.patch(logs, "note", lambda *entry: sent.append(entry))
        self.patch(shell.Path, "exists", lambda path: True)
        run = self.engine(shell.stores())
        run(["log", "warning", "message=dhcp: not\na lease"])
        self.assertEqual(sent, [("script", "warning", "script: dhcp: not a lease")])
        with self.assertRaisesRegex(engine.EngineError, r"missing value\(s\) of argument\(s\) message"):
            run("log error")

    def test_scripts_with_limits_can_write_to_it(self):
        self.enterContext(patch.object(scripts.syslog, "syslog"))
        for words in (["/log", "info", "message=hello"], ["log", "info", "hello"], [":log", "info", "hello"]):
            scripts.command(words)
            self.assertEqual(scripts.syslog.syslog.call_args.args, (scripts.syslog.LOG_INFO, "script: hello"))
        with self.assertRaises(ValueError):
            scripts.command(["/log", "info"])


class Logging(Base):
    def setUp(self):
        super().setUp()
        self.patch(logs.provider, "ETC", self.folder)
        self.patch(logs.provider, "RUN", self.folder)
        self.patch(logs, "_start", lambda *_: None)
        self.enterContext(patch.object(logs, "STATUS", self.folder / "status.json"))
        self.patch(management, "rows_for", logs.read)
        self.patch(management, "change", self.change)
        self.run_line = self.engine(shell.stores())

    def change(self, base, verb, attrs):
        page = {"fields": management.sections.fields(logs.SCHEMAS[base][1])}
        values = management.sections._validate(page, {key: value for key, value in attrs.items() if key != ".id"})
        return logs.change(base, verb, {**({".id": attrs[".id"]} if ".id" in attrs else {}), **values})

    def test_a_new_router(self):
        self.assertEqual(str(self.run_line("system logging action print detail")).split("\n")[:2],
                         ["Flags: * - DEFAULT", '0  * name="memory" target=memory memory-lines=1000 memory-stop-on-full=no'])
        self.assertEqual(self.run_line("system logging action export verbose").split("\n")[-2:],
                         ["set 3 name=remote remote=0.0.0.0 remote-log-format=default remote-port=514 \\",
                          "    remote-protocol=udp src-address=0.0.0.0 target=remote vrf=main"])
        self.assertIn("set 3 action=echo disabled=no", self.run_line("system logging export verbose"))

    def test_an_action_lists_what_its_target_has(self):
        self.run_line("system logging action add name=lab target=remote remote=192.0.2.9")
        self.run_line("system logging action set lab memory-lines=7 syslog-facility=local3")
        self.assertEqual(self.run_line("system logging action export").split("\n")[-1], "add name=lab remote=192.0.2.9 target=remote")
        self.run_line("system logging action set lab remote-log-format=syslog syslog-severity=alert add-topics-string=yes")
        listed = " ".join(str(self.run_line("system logging action print detail where name=lab")).split())
        self.assertIn("remote-log-format=syslog remote-protocol=udp syslog-time-format=bsd-syslog syslog-facility=local3 "
                      "syslog-severity=alert add-topics-string=yes vrf=main", listed)
        row = next(row for row in logs.read(logs.ACTIONS) if row["name"] == "lab")
        self.assertEqual((row["syslog-facility"], row["syslog-severity"], row["remote-log-format"]), (19, 1, "bsd-syslog"))
        # What it was given for another target counts once it gets that target.
        self.run_line("system logging action set lab target=memory")
        listed = " ".join(str(self.run_line("system logging action print detail where name=lab")).split())
        self.assertIn("target=memory memory-lines=7 memory-stop-on-full=no", listed)
        self.assertNotIn("syslog", listed)
        # A target it did not have before starts with the usual values, as on a new action.
        self.run_line("system logging action add name=other target=echo")
        self.run_line("system logging action set other target=remote remote=192.0.2.9")
        self.assertEqual(self.run_line("system logging action export").split("\n")[-1], "add name=other remote=192.0.2.9 target=remote")

    def test_what_an_action_does_not_do(self):
        self.run_line("system logging action add name=lab target=remote remote=192.0.2.9 remote-protocol=tls")
        self.assertIn("check-certificate=yes", str(self.run_line("system logging action print detail")))
        for line in ("set lab check-certificate=maybe", "set lab email-cc=nobody", "set lab email-to=a@example.com,b",
                     "set lab email-to=\"a@example.com\\r\\nBcc: b@example.com\"", "set memory target=disk", "remove echo",
                     "add name=second", "add name=second target=disk", "clear action=lab", "clear action=nobody", "clear"):
            with self.subTest(line=line), self.assertRaises(ValueError):
                self.run_line("system logging action " + line)

    def test_a_server_is_unchecked_only_when_that_is_asked_for(self):
        self.run_line("system logging action add name=lab target=remote remote=192.0.2.9 remote-protocol=tls")
        self.run_line("system logging action set lab check-certificate=no")
        listed = str(self.run_line("system logging action print detail where name=lab"))
        self.assertIn("check-certificate=no", listed)
        self.assertIn("the server is not checked", listed)
        self.assertIn("check-certificate=no", self.run_line("system logging action export"))
        # Without encryption there is no certificate, and the choice stays for when there is one again.
        self.run_line("system logging action set lab remote-protocol=udp")
        self.assertNotIn("certificate", str(self.run_line("system logging action print detail where name=lab")))
        self.run_line("system logging action set lab remote-protocol=tls")
        self.assertIn("check-certificate=no", str(self.run_line("system logging action print detail where name=lab")))
        from types import SimpleNamespace
        from unittest.mock import MagicMock
        import openros_crl
        action = next(row for row in logs.read(logs.ACTIONS) if row["name"] == "lab")
        for unchecked, wanted in ((True, logs.ssl.CERT_NONE), (False, logs.ssl.CERT_REQUIRED)):
            seen = []
            wrap = lambda context, *_, **more: seen.append((context.verify_mode, context.check_hostname)) or MagicMock()
            with (patch.object(logs.socket, "socket", MagicMock()), patch.object(logs.ssl.SSLContext, "wrap_socket", wrap),
                  patch.object(openros_crl, "context", lambda _: logs.ssl.SSLContext(logs.ssl.PROTOCOL_TLS_CLIENT))):
                logs._send({**action, "check-certificate": not unchecked}, [b"x"])
                logs._send({key: value for key, value in action.items() if key != "check-certificate"}, [b"x"])
            self.assertEqual(seen, [(wanted, not unchecked), (logs.ssl.CERT_REQUIRED, True)])

    def test_mail_goes_to_the_addresses_of_the_action(self):
        import openros_mail
        sent = []
        self.patch(openros_mail, "change", lambda path, verb, attrs: sent.append((verb, attrs)))
        self.run_line("system logging action add name=mail target=email email-to=a@example.com,b@example.net")
        self.run_line("system logging action set mail email-cc=c@example.org email-start-tls=yes")
        listed = " ".join(str(self.run_line("system logging action print detail where name=mail")).split())
        self.assertIn('email-to=a@example.com,b@example.net email-cc=c@example.org email-start-tls=yes', listed.replace('"', ""))
        action = next(row for row in logs.read(logs.ACTIONS) if row["name"] == "mail")
        logs._deliver(action, [("error", ("script", "error"), 0, "it failed")])
        logs._deliver({"name": "plain", "type": "email"}, [("error", ("script", "error"), 0, "it failed")])
        self.assertEqual([(verb, {key: value for key, value in attrs.items() if key not in ("subject", "body")}) for verb, attrs in sent],
                         [("send-email", {"to": "a@example.com,b@example.net", "cc": "c@example.org", "tls": "start-tls"}), ("send-email", {})])

    def test_a_rule_without_topics_takes_every_message(self):
        self.run_line("system logging add prefix=all disabled=yes")
        self.assertEqual(self.run_line("system logging export").split("\n")[-1], "add disabled=yes prefix=all")
        self.assertTrue(logs._fits(logs._selector(""), {"system", "debug"}))
        self.assertFalse(logs._fits(logs._selector("dhcp"), {"system", "debug"}))


class Jobs(Base):
    def test_who_started_a_job_and_how(self):
        rows = [{"number": 5, "parent": None, "type": "login", "script": "", "owner": "admin", "policy": "read", "started": 0,
                 "trace": "ssh:admin@192.0.2.7", "session": {"_session": 5}},
                {"number": 6, "parent": 5, "type": "command", "script": "work", "owner": "", "policy": "read", "started": 60,
                 "trace": "ssh:admin@192.0.2.7/script:work", "job": "*1"}]
        stopped = []
        self.patch(scripts, "running", lambda: rows)
        self.patch(scripts, "stop", stopped.append)
        run = self.engine(shell.stores())
        text = " ".join(str(run("system script job print detail")).split())
        self.assertIn("type=login", text)
        self.assertIn("trace=ssh:admin@192.0.2.7/script:work", text.replace('"', ""))
        self.assertIn("parent=*5", text)
        # The command that asks belongs to its session. A script that runs there stands for it.
        self.patch(accounts, "origin", lambda: {"session": 5})
        self.assertEqual(len(shell.job_rows()), 2)
        command = rows.pop()
        asks = shell.job_rows()[-1]
        self.assertEqual((asks["parent"], asks["type"], asks["_id"], asks["trace"]), ("*5", "command", "*6", rows[0]["trace"]))
        with self.assertRaisesRegex(engine.EngineError, "no such item"):
            shell.stop_job("remove", {}, asks)
        self.patch(accounts, "origin", lambda: {"session": None})
        self.assertEqual(len(shell.job_rows()), 1)
        rows.append(command)
        for line in ("set 0 comment=x", "set 0 type=command", "set 0 started=now", "add script=x"):
            with self.subTest(line=line), self.assertRaises(engine.EngineError):
                run("system script job " + line)
        run("system script job remove 1")
        self.assertEqual([row["number"] for row in stopped], [6])


class Scripts(Base):
    def setUp(self):
        super().setUp()
        self.patch(scripts, "STORE", self.folder / "scripts.json")
        self.patch(scripts, "RUNTIME", self.folder / "runtime")
        self.enterContext(patch.object(accounts, "users", return_value=[{"name": "admin"}]))

    def test_a_script_is_kept_as_it_was_written(self):
        scripts.repository(["add", "source="])
        scripts.repository(["add", "name=broken one", "source=:if (", "policy=write"])
        rows = scripts.repository(["print"])
        self.assertEqual([(row["name"], row["policy"], row["invalid"]) for row in rows],
                         [("script1", scripts.POLICY, True), ("broken one", "write", False)])
        for words in (["add", "name=script1"], ["add", "name=12"], ["add", "name=*4"], ["add", "name=a,b"], ["set", "script1", "owner=nobody"],
                      ["set", "script1", "dont-require-permissions=maybe"]):
            with self.subTest(words=words), self.assertRaises(ValueError):
                scripts.repository(words)

    def test_the_history_has_its_changes(self):
        self.enterContext(patch("openros_safemode.guard"))
        ident = management.job_change("system/script", "add", {"name": "a", "source": ":put 1"})[".id"]
        management.job_change("system/script", "set", {".id": ident, "source": ":put 2"})
        self.assertEqual(management.job_change("system/script", "run", {".id": ident}), {"output": "2"})
        management.job_change("system/script", "remove", {".id": ident})
        self.assertEqual([entry[:2] for entry in self.history],
                         [("system/script", verb) for verb in ("add", "set", "remove")])

    def test_policies(self):
        self.assertEqual(scripts.rights(scripts.POLICY), scripts.DEFAULT_POLICY)
        self.assertEqual(scripts.rights("write,sensitive"), "write")
        source = scripts.Source({"name": "a", "source": ":put 1", "policy": "read,write"})
        free = scripts.Source({"name": "a", "source": ":put 1", "policy": "read,write", "dont-require-permissions": True})
        with patch.dict(scripts.os.environ, OPENROS_SCHEDULER_POLICY="read"):
            self.assertEqual((scripts.effective(source), scripts.effective(free)), ("read", "read,write"))

    def test_a_script_that_may_not_read(self):
        scripts.repository(["add", "name=blind", "policy=write", "source=:put 1"])
        scripts.repository(["add", "name=nosy", "policy=write", "source=:put [/system identity get name]"])
        out = []
        scripts.evaluate(scripts.repository(["run", "blind"]), out.append)
        self.assertEqual(out, ["1"])
        with self.assertRaisesRegex(language.ScriptError, "policy denies reading"):
            scripts.evaluate(scripts.repository(["run", "nosy"]))

    def test_variables_as_a_script_would_write_them(self):
        values = {"b": 5, "a": 'x "y"', "c": [1, 2], "d": {"k": "v"}, "gone": language.NOTHING}
        self.assertEqual(shell.variables(["/environment", "print"], values), 'a="x \\"y\\""\nb=5\nc={1; 2}\nd={k="v"}')

    def test_a_script_changes_the_variables_it_works_with(self):
        machine = engine.Engine(shell.stores(), path=self.folder / "engine.json", version="RouterOS 7.24.8")
        self.patch(engine, "live", lambda: machine)
        values = {"total": 5, "other": "x"}
        shell.variables(["/system", "script", "environment", "set", "total", "value=9"], values)
        shell.variables(["/system", "script", "environment", "remove", "other"], values)
        self.assertEqual(values, {"total": 9})
        self.assertIsNone(shell.VARIABLES.get())


class Session(Base):
    def test_safe_mode_commands(self):
        import openros_safemode as safe
        self.enterContext(patch.object(safe, "status", return_value={"active": True, "owned": False}))
        self.enterContext(patch.object(safe, "holder", return_value={"id": 5, "user": "anna", "owner": "api"}))
        run = self.engine(shell.stores())
        self.assertEqual(str(run("safe-mode print")), "  enabled: yes\n     user: anna\n  current: no\n    owner: api")
        with patch.object(safe, "own", return_value="token"), patch.object(safe, "command", side_effect=[None, True, False]) as did:
            self.assertEqual([run("safe-mode take"), run("safe-mode take on-error=unroll"), run("safe-mode toggle")], [None, "true", "false"])
        self.assertEqual([(call.args, call.kwargs["otherwise"]) for call in did.call_args_list],
                         [(("take", "token"), "abort"), (("take", "token"), "unroll"), (("toggle", "token"), "abort")])

    def test_console_settings(self):
        import openros_presentation as presentation
        self.patch(presentation.provider, "ETC", self.folder)
        self.patch(presentation.provider, "RUN", self.folder)
        run = self.engine(shell.stores())
        self.assertEqual(str(run("console settings print")), "    sanitize-names: no\n  log-script-errors: yes\n          tab-width: 4".replace("    s", "     s", 1))
        run("console settings set sanitize-names=yes tab-width=8")
        self.assertEqual((presentation.tidy("a b/c.txt"), presentation.setting("tab-width")), ("a_b_c.txt", 8))
        run("console settings reset")
        self.assertEqual((presentation.tidy("a b"), presentation.setting("tab-width")), ("a b", 4))
        with self.assertRaises(ValueError):
            run("console settings set tab-width=9")

    def test_history_names_who_did_it(self):
        row = {".id": "*1", "time": "2026-12-24 07:00:01", "menu": "user", "action": "user added", "via": "winbox", "by": "chief",
               "undoable": False, "undo": [], "redo": []}
        self.patch(openros_admin, "read", lambda path: [row])
        entry = shell.history()[0]
        self.assertEqual((entry["action"], entry["by"], entry["trace"], entry["undoable"]), ("user added", "chief", "winbox:chief", False))


if __name__ == "__main__":
    unittest.main()
