# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Safe Mode tests on an isolated fake data volume. No host network changes."""
import json
import os
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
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

    def test_guard_rejects_writes_except_supported_owner_commands(self):
        safe.begin(self.token)
        with safe.session(self.other):
            for read in ("system identity", "ip dhcp-server lease print", "system script print",
                         "interface print", "ip firewall filter print --json"):
                with safe.guard(read.split()):
                    pass
            for write in ("system identity set print", "ip address add lan 10.0.0.1/24",
                          "interface bridge port", "system script add name=lab"):
                with self.assertRaises(ValueError), safe.guard(write.split()):
                    self.fail("write allowed")
            with safe.session(self.token), patch.object(network, "command", return_value="[]"):
                self.assertEqual(safe.environment()[safe.ENV], self.token)
                for write in ("system identity set lab", "ip firewall filter add chain=input action=drop",
                              "ip address add lan 10.0.0.1/24", "interface add wireguard name=wg"):
                    with safe.guard(write.split()):
                        pass
                for write in ("system backup load backup", "system scheduler add", "system script run foo",
                              "script-eval --stdin", "import file-name=test.rsc", "user add", "password --stdin"):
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
        self.assertIn("router", (state / "config.json").read_text())
        self.assertIn("other", (state / "scripts.json").read_text())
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
        self.assertIn((network.address, "lab", "198.51.100.1/24", True), calls)
        self.assertIn((network.address, "lab", "192.0.2.1/24"), calls)
        self.assertIn((network.set_link, "lab", {"mtu": 1500, "disabled": "no"}), calls)
        self.assertFalse(any("wan" in call or call[0] == network.dhcp_client for call in calls))


if __name__ == "__main__":
    unittest.main()
