# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Safe Mode tests on an isolated fake data volume. No host network changes."""
import json
import os
import runpy
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sandbox  # noqa: E402,F401
import test_storage
import openros_network as network
import openros_safemode as safe
import openros_storage as storage


class SafeMode(unittest.TestCase):
    def setUp(self):
        self.fs = test_storage.StorageTests()
        self.fs.setUp()
        self.addCleanup(self.fs.doCleanups)
        self.etc = self.fs.etc
        self.rw = self.fs.rw
        self.fs.config()
        self.file = self.etc / "openros/config.json"
        self.token = safe.new_owner()
        self.other = safe.new_owner()
        self.owner = self.rw.parent / "owner"
        for attr, value in (("OWNER", self.owner), ("_runtime", lambda: {"hostname": "router"}),
                            ("_restore_runtime", lambda *args: None)):
            mock = patch.object(safe, attr, value)
            mock.start()
            self.addCleanup(mock.stop)

    def test_ownership_disconnect_and_commit(self):
        self.assertTrue(safe.begin(self.token)["owned"])
        self.assertFalse(safe.status(self.other)["owned"])
        self.assertNotIn(self.token, self.owner.read_text())
        self.assertNotIn(b"router", safe._snapshot().read_bytes())
        self.assertEqual(safe._snapshot().stat().st_mode & 0o777, 0o600)
        self.file.write_text('{"identity":"temporary"}')
        for fn in (safe.begin, safe.commit, safe.rollback):
            with self.assertRaises(ValueError):
                fn(self.other)
        safe.disconnect(self.other)
        self.assertTrue(safe.status()["active"])
        self.assertEqual(json.loads(self.file.read_text())["identity"], "temporary")
        safe.disconnect(self.token)
        self.assertEqual(json.loads(self.file.read_text())["identity"], "router")
        self.assertFalse(safe.status()["active"])
        safe.begin(self.token)
        self.file.write_text('{"identity":"kept"}')
        safe.commit(self.token)
        safe.disconnect(self.token)
        self.assertEqual(json.loads(self.file.read_text())["identity"], "kept")

    def test_an_account_does_not_lose_what_cannot_come_back(self):
        """A password and a key are gone with their change, from any client. The rest the history takes back."""
        import openros_system_accounts as accounts
        user, key, password = (self.enterContext(patch.object(accounts, name)) for name in ("_change_user", "_change_ssh_key", "change_password"))
        new = "another long password"
        gone = ((accounts.change_user, "remove", {}, {}), (accounts.change_user, "set", {"password": new}, {}),
                (accounts.change_ssh_key, "remove", {}, {}), (accounts.set_password, "wally", new, new))
        safe.begin(self.token)
        for work, *arguments in (*gone, (accounts.expire, "wally")):
            with self.subTest(work=work.__name__, first=arguments[0]), self.assertRaisesRegex(ValueError, "cannot take this change back"):
                work(*arguments)
        for mock in (user, key, password):
            mock.assert_not_called()
        for work, *arguments in ((accounts.change_user, "add", {}, None), (accounts.change_user, "set", {"comment": "x"}, {}),
                                 (accounts.change_ssh_key, "add", {}, None)):
            work(*arguments)
        safe.commit(self.token)
        for work, *arguments in gone:
            work(*arguments)
        self.assertEqual((user.call_count, key.call_count, password.call_count), (4, 2, 1))

    def test_guard_rejects_writes_except_supported_owner_commands(self):
        safe.begin(self.token)
        # Safe Mode covers what the other sessions change too, so the same goes for all of them.
        with safe.session(self.other):
            with safe.guard(["reboot"]), safe.guard("system identity set theirs".split()):
                pass
            for read in ("system identity", "ip dhcp-server lease print", "system script print",
                         "interface print", "ip firewall filter print --json"):
                with safe.guard(read.split()):
                    pass
            for write in ("system script add name=lab", "system backup load backup", "user add"):
                with self.assertRaises(ValueError), safe.guard(write.split()):
                    self.fail("write allowed")
            with safe.session(self.token), patch.object(network, "command", return_value="[]"):
                self.assertEqual(safe.environment()[safe.ENV], self.token)
                for write in ("system identity set lab", "ip firewall filter add chain=input action=drop",
                              "ip address add lan 10.0.0.1/24", "interface add wireguard name=wg"):
                    with safe.guard(write.split()):
                        pass
                for write in ("ip proxy set enabled=yes", "ip proxy access add action=deny", "ip proxy cache move *1 *2",
                              "ip proxy direct reset-counters-all", "ip proxy clear-cache", "ip proxy connections remove *1"):
                    with safe.guard(write.split()):
                        pass
                for write in ("ip proxy reset-html", "ip proxy connections add", "ip proxy-https set enabled=yes"):
                    with self.assertRaises(ValueError), safe.guard(write.split()):
                        self.fail("unsupported write allowed")
                for script in ("system script run foo", "script-eval --stdin", "import file-name=test.rsc"):
                    # Each command in it asks for itself.
                    with safe.guard(script.split()):
                        self.assertRaises(ValueError, safe.guard(["user", "add"]).__enter__)
                for write in ("system backup load backup", "system scheduler add", "user add", "password --stdin"):
                    with self.assertRaises(ValueError), safe.guard(write.split()):
                        self.fail("unsupported write allowed")
            self.assertEqual(safe.environment()[safe.ENV], self.other)
        with patch.dict(os.environ, {safe.ENV: self.token}), safe.guard(["system", "note", "clear"]):
            pass

    def test_busy_transition_and_unmanaged_address_guard(self):
        with safe.consistent():
            with self.assertRaisesRegex(ValueError, "Another command"), safe._lock(True, timeout=0):
                self.fail("ownership changed during an operation")
        safe.begin(self.token)
        active = json.dumps([{"addr_info": [{"local": "10.0.2.15", "prefixlen": 24}]}])
        with safe.session(self.token), patch.object(network, "command", return_value=active):
            for edit in ("ip address add wan 10.0.2.15/24", "ip address remove wan 10.0.2.15/24",
                         "interface set wan address=10.0.2.15/24", "interface remove wan"):
                with self.assertRaises(ValueError), safe.guard(edit.split()):
                    self.fail("unmanaged object write allowed")

    def test_command_engine_follows_safe_mode(self):
        """A comment reaches no backend. The engine asks Safe Mode itself and a rollback puts its file back."""
        import openros_engine as engine
        path = self.etc / "openros/engine.json"

        def router():
            return engine.Engine({"ip/pool": pools}, path=path, permit=engine.owner_only)

        class Pools(engine.Memory):
            # As on a router: the backend has the name and the range, the engine keeps the comment.
            owned = frozenset({"name", "ranges"})

        pools = Pools([{"name": "lan", "ranges": "10.0.0.1-10.0.0.9"}])
        router().command(["/ip", "pool", "set", "lan", "comment=before"])
        # The rollback takes the change back through the engine of the router.
        self.enterContext(patch.object(engine, "live", router))
        safe.begin(self.token)
        with patch.dict(os.environ, {safe.ENV: self.token}):
            router().command(["/ip", "pool", "set", "lan", "comment=mine"])
        # Another session changes the router too, and what it does goes back with the rest.
        with patch.dict(os.environ, {safe.ENV: self.other}):
            router().command(["/ip", "pool", "set", "lan", "comment=during"])
        self.assertEqual(router().table("ip/pool")[0]["comment"], "during")
        safe.rollback(self.token)
        self.assertEqual(router().table("ip/pool")[0]["comment"], "before")
        # Without Safe Mode anyone with access changes it again.
        router().command(["/ip", "pool", "set", "lan", "comment=after"])
        self.assertEqual(router().table("ip/pool")[0]["comment"], "after")

    def test_sessions_hand_it_over(self):
        self.file.write_text('{"is": "before"}')
        safe.begin(self.token, ("winbox", "admin"))
        held = safe.holder()
        self.assertEqual((held["user"], held["owner"]), ("admin", "winbox"))
        with self.assertRaisesRegex(ValueError, "already active"):
            safe.begin(self.other, ("api", "anna"))
        self.file.write_text('{"is": "during"}')
        # Its changes stay, and a new Safe Mode begins with them.
        safe.begin(self.other, ("api", "anna"), "release")
        self.assertEqual((safe.holder()["user"], safe.holder()["owner"]), ("anna", "api"))
        self.assertNotEqual(safe.holder()["id"], held["id"])
        self.assertFalse(safe.status(self.token)["owned"])
        self.file.write_text('{"is": "later"}')
        with self.assertRaisesRegex(ValueError, "not owned"):
            safe.commit(self.token, held["id"])
        safe.begin(self.token, ("winbox", "admin"), "unroll")
        self.assertIn("during", self.file.read_text())
        # Whoever knows the lease may end it.
        self.file.write_text('{"is": "last"}')
        safe.rollback(self.other, safe.holder()["id"])
        self.assertIn("during", self.file.read_text())
        self.assertIsNone(safe.holder())

    def test_everything_goes_back_whoever_ends_it(self):
        import openros_journal as journal
        import openros_system_accounts as accounts
        seen = []
        safe.begin(self.token)
        token = accounts.ACTING.set("rita")
        self.addCleanup(accounts.ACTING.set, None)
        with patch.object(journal, "rollback", side_effect=lambda *_: seen.append(accounts.acting()) or ([], set())), \
                patch.object(journal, "forget", side_effect=lambda: seen.append(accounts.acting())):
            safe.disconnect(self.token)
        self.assertEqual((seen, accounts.acting(), safe.status()["active"]), (["admin", "admin"], "rita", False))
        accounts.ACTING.reset(token)

    def test_commands_of_a_session(self):
        mine, theirs = self.token, self.other

        def run(verb, token=mine, otherwise="abort"):
            return safe.command(verb, token, ("api", "admin"), otherwise), (safe.holder() or {}) and safe.status(mine)["owned"]
        for steps in ((("release", None, {}), ("unroll", None, {}), ("take", True, True), ("take", None, True), ("release", True, {})),
                      (("toggle", True, True), ("toggle", True, {}), ("toggle", True, True), ("unroll", True, {}))):
            for verb, done, owned in steps:
                with self.subTest(verb=verb):
                    self.assertEqual(run(verb), (done, owned))
        self.assertEqual(run("take", theirs), (True, False))
        self.assertEqual([run("take", otherwise=word) for word in ("abort", "ask")], [(None, False), (False, False)])
        self.assertEqual(run("toggle"), (False, False))
        self.assertEqual(run("take", otherwise="release"), (True, True))
        self.assertEqual(run("take", theirs, "unroll"), (True, False))
        self.assertEqual(run("release"), (True, {}))

    def test_a_command_of_a_console_does_not_end_its_safe_mode(self):
        with patch.dict(os.environ, {safe.ENV: self.token, safe.KEEPER: "1"}):
            safe.begin(self.token)
        self.assertEqual(safe._owner()["pid"], 1)
        safe.rollback(self.token)
        safe.begin(self.token)
        self.assertEqual(safe._owner()["pid"], os.getpid())

    def test_recovery_preserves_unrelated_state(self):
        safe.begin(self.token)
        self.file.unlink()
        (self.etc / "wireguard/wg0.key").unlink()
        (self.etc / "openros/note.txt").write_text("test")
        (self.etc / "openros/scripts.json").write_text('{"unrelated":true}')
        (self.etc / "openros/authorized_keys").write_text("rotated")
        with patch.object(safe, "_process", return_value=None):
            safe._check()
        self.assertTrue((self.etc / "wireguard/wg0.key").exists())
        self.assertFalse((self.etc / "openros/note.txt").exists())
        self.assertIn("router", self.file.read_text())
        self.assertIn("unrelated", (self.etc / "openros/scripts.json").read_text())
        self.assertEqual((self.etc / "openros/authorized_keys").read_text(), "rotated")

    def test_boot_fallback_after_live_error(self):
        self.fs.persistent = True
        storage.boot()
        safe.begin(self.token)
        state = self.rw / ".state/openros"
        (state / "config.json").write_text('{"identity":"bad"}')
        (state / "scripts.json").write_text('{"other":1}')
        with patch.object(safe, "_restore_runtime", side_effect=ValueError("failed")):
            with self.assertRaisesRegex(ValueError, "reboot required"):
                safe.rollback(self.token)
        self.assertTrue(safe.status()["reboot_required"])
        with self.assertRaises(ValueError):
            safe.commit(self.token)
        self.fs.factory_image("2")
        storage.boot()
        # The restart brings back every file, also those a rollback changes with commands. It has no accounts to take back.
        self.assertIn("router", (state / "config.json").read_text())
        self.assertFalse((state / "scripts.json").exists())
        self.assertTrue((state.parent / "auth.json").exists())
        self.assertFalse(safe._snapshot().exists())

    def test_tamper_or_pending_restore_cannot_discard_snapshot(self):
        (self.rw / ".restore").touch()
        with self.assertRaises(ValueError):
            safe.begin(self.token)
        (self.rw / ".restore").unlink()
        safe.begin(self.token)
        with self.assertRaisesRegex(ValueError, "Safe Mode"):
            storage.backup("load", "old")
        snapshot = safe._snapshot()
        data = bytearray(snapshot.read_bytes())
        data[-1] ^= 1
        snapshot.write_bytes(data)
        with self.assertRaises(ValueError):
            safe.rollback(self.token)
        self.assertTrue(snapshot.exists())
        self.assertIn("router", self.file.read_text())

    def test_bridge_policy_is_restored_and_other_tables_are_not(self):
        import openros_sections as sections
        import openros_switching as switching
        store = self.etc / "openros/sections.json"
        policy, vlan = safe.TABLES
        kept = {".id": "*1", "bridge": "br1", "stp": True}
        store.write_text(json.dumps({"schema": 1, "tables": {policy: [kept], "ip/smb": [{".id": "*5"}]}}))
        safe.begin(self.token)
        for words in (["interface", "bridge", "settings", "add", "bridge=br2"], ["interface", "bridge", "vlan", "remove", "*1"]):
            with safe.session(self.token), safe.guard(words):
                pass
        member = {".id": "*9", "bridge": "br1", "vlan-ids": "5", "tagged": "br1"}
        changed = {".id": "*1", "bridge": "br1", "stp": False}
        new = {".id": "*2", "bridge": "br2", "stp": False}
        store.write_text(json.dumps({"schema": 1, "tables": {policy: [changed, new], vlan: [member], "ip/smb": [{".id": "*6"}]}}))
        # What a reboot in the middle finds.
        files = safe.boot_files({safe.SECTIONS: store.read_bytes(), "auth.json": b"x"})
        self.assertEqual(json.loads(files[safe.SECTIONS])["tables"], {policy: [kept], "ip/smb": [{".id": "*5"}]})
        self.assertEqual(files["auth.json"], b"x")
        # A snapshot of version 0.4 had only the tables. The router may have been updated meanwhile.
        saved, runtime = safe._open()
        with patch.object(safe, "_open", return_value=(saved, {**runtime, "others": None})):
            files = safe.boot_files({safe.SECTIONS: store.read_bytes(), "auth.json": b"x"})
        expected = {policy: [kept], "ip/smb": [{".id": "*6"}]}
        self.assertEqual(json.loads(files[safe.SECTIONS])["tables"], expected)
        # What a rollback does, with the same bridge and with one that was made again.
        saved, runtime = safe._open()
        self.assertEqual(runtime["tables"], {policy: [kept], vlan: []})
        links = self.etc / "links"
        (links / "br1").mkdir(parents=True)
        (links / "br1/ifindex").write_text("7\n")
        now = store.read_text()
        for index, steps in ((7, [(vlan, member, None), (policy, new, None), (policy, changed, kept)]),
                             (4, [(policy, new, None), (policy, None, kept)])):
            store.write_text(now)
            calls = []
            with patch.object(sections, "STORE", store), patch.object(sections, "_exclusive", __import__("contextlib").nullcontext), \
                    patch.object(switching, "SYS", links):
                safe._restore_tables({**runtime, "links": {"br1": {"index": index}}}, lambda fn, *args: calls.append(args))
            self.assertEqual(calls, steps)
            self.assertEqual(json.loads(store.read_text())["tables"], expected)

    def test_a_vrf_that_was_changed_comes_back_with_its_interface(self):
        def state(table):
            return {**network.load(), "links": {"red": {"kind": "vrf", "name": "red", "table": table, "disabled": False}}, "ports": {"lan": "red"}}
        # The device of a VRF starts with an MTU that no command takes.
        links = {name: {"mtu": mtu, "mac": "02:00:00:00:00:01", "index": 5, "up": True, "master": master}
                 for name, mtu, master in (("red", 65575, None), ("lan", 1500, "red"))}
        runtime, calls = {"hostname": "router", "links": links, "clients": []}, []
        with patch.object(safe, "_runtime", lambda: runtime):
            safe._restore_network(state("2002"), state("1001"), runtime, lambda fn, *args: calls.append((fn.__name__, *args)))
        self.assertEqual(calls[:4], [("command", "ip", "link", "del", "dev", "red"), ("create_link", state("1001")["links"]["red"]),
                                     ("set_link", "red", {"disabled": "no"}, state("1001")), ("command", "ip", "link", "set", "dev", "lan", "master", "red")])

    def test_the_watcher_runs_the_module_its_commands_import(self):
        # With a copy of its own, the commands of its rollback would wait for the lock that it holds.
        with patch.object(safe, "watch") as watch, patch.object(sys, "argv", ["openros_safemode.py", "watch"]):
            runpy.run_path(safe.__file__, run_name="__main__")
        watch.assert_called_once_with()

    def test_managed_network_delta_leaves_unrelated_client_and_links_alone(self):
        def link(index):
            return {"index": index, "up": True, "master": None, "mtu": 1500, "mac": None}

        runtime = {"clients": ["wan"], "links": {"wan": link(1), "lab": link(2)}}
        live = {**runtime, "links": {**runtime["links"], "temp": link(3)}}
        goal = {"links": {"lab": {"name": "lab", "kind": "dummy"}},
                "settings": {}, "addresses": [["lab", "192.0.2.1/24"]],
                "dhcp": {}, "ports": {}, "peers": {}, "queues": {}, "routes": []}
        now = {**goal, "links": {**goal["links"], "temp": {"name": "temp", "kind": "dummy"}},
               "settings": {"lab": {"mtu": "1300"}}, "addresses": [["lab", "198.51.100.1/24"]]}
        calls = []
        with patch.object(safe, "_runtime", return_value=live):
            safe._restore_network(now, goal, runtime, lambda *args: calls.append(args))
        self.assertIn((network.command, "ip", "link", "del", "dev", "temp"), calls)
        self.assertIn((network.address, "lab", "198.51.100.1/24", True, False, None), calls)
        self.assertIn((network.address, "lab", "192.0.2.1/24", False, False, None), calls)
        self.assertIn((network.set_link, "lab", {"mtu": 1500, "disabled": "no"}, goal), calls)
        self.assertFalse(any("wan" in call or call[0] == network.dhcp_client for call in calls))


if __name__ == "__main__":
    unittest.main()
