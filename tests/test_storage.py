# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Isolated Linux tests, with mounts simulated and no live device access."""
import base64
import io
import ipaddress
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_storage as storage


class StorageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.etc, self.rw, self.image = root / "etc", root / "rw", root / "run"
        self.rw.mkdir(mode=0o700)
        self.factory_image()
        self.persistent = False
        for key, value in (("ETC", self.etc), ("RW", self.rw), ("IMAGE", self.image),
                           ("DEFAULTS", root / "image-defaults"),
                           ("status", lambda: {"persistent": self.persistent})):
            mock = patch.object(storage, key, value)
            mock.start()
            self.addCleanup(mock.stop)
        mount = patch.object(storage.subprocess, "run")
        self.mount = mount.start()
        self.addCleanup(mount.stop)
        sync = patch.object(storage.os, "sync")
        sync.start()
        self.addCleanup(sync.stop)

    def factory_image(self, version="1"):
        for folder in (self.image, self.etc):
            if folder.exists():
                shutil.rmtree(folder)
        for folder in storage.MANAGED:
            (self.etc / folder).mkdir(parents=True, exist_ok=True)
        (self.etc / "openros/version").write_text(version)
        (self.etc / "openros/rc.boot").write_text("from ISO")
        (self.etc / "passwd").write_text("root:x:0:0::/root:/bin/sh\nsys:x:20:20::/:/bin/false\n")
        (self.etc / "shadow").write_text("root:!:8:0:99999:7:::\nsys:!:8:0:99999:7:::\n")
        (self.etc / "group").write_text("root:x:0:\nsys:x:20:\n")
        (self.etc / "gshadow").write_text("root:!::\nsys:!::\n")

    def config(self):
        files = {
            "openros/network.json": json.dumps({"links": {"wg0": {"kind": "wireguard"}}}),
            "openros/config.json": '{"identity":"router"}',
            "openros/ports.json": '{"ports": {}, "radios": "wifi", "style": "ether"}\n',
            "openros/firewall.json": '{"rules":[],"next_id":1}',
            "openros/certs/web.key": "private TLS data",
            "openros/authorized_keys": "ssh-ed25519 public-data",
            "ssh/ssh_host_ed25519_key": "private SSH key",
            "dnsmasq.d/dhcp-eth1.conf": "dhcp-range=192.0.2.10,192.0.2.20,1h\n",
            "wireguard/wg0.key": base64.b64encode(b"k" * 32).decode() + "\n",
            "openros/winbox-users.json": '{"admin":{}}',
        }
        for name, data in files.items():
            (self.etc / name).write_text(data)
        return files

    def test_encrypted_roundtrip(self):
        expected = self.config()
        info = storage.backup("save", "router", "long export password")
        backup = self.rw / "router.backup"
        self.assertEqual(info["protection"], "password")
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(b"private TLS data", backup.read_bytes())
        self.assertFalse((self.rw / ".backup-key").exists())
        self.assertTrue(storage.backup("verify", "/rw/router.backup", "long export password")["verified"])
        self.factory_image("2")
        (self.etc / "wireguard/unused.key").write_text("obsolete")
        storage.backup("load", "router.backup", "long export password")
        self.assertEqual((self.etc / "openros/version").read_text(), "2")
        self.assertFalse((self.etc / "wireguard/unused.key").exists())
        for name, data in expected.items():
            self.assertEqual((self.etc / name).read_text(), data)
        self.assertEqual((self.etc / "wireguard/wg0.key").stat().st_mode & 0o777, 0o600)

    def test_a_backup_from_before_ether1_follows_the_new_names(self):
        self.config()
        (self.etc / "openros/ports.json").unlink()
        (self.etc / "openros/network.json").write_text(json.dumps({
            "dhcp": {"eth0": True}, "links": {"wg0": {"kind": "wireguard"}}}))
        storage.backup("save", "old", "long export password")
        storage.backup("load", "old", "long export password")
        self.assertEqual(json.loads((self.etc / "openros/network.json").read_text())["dhcp"], {"ether1": True})
        self.assertEqual([p.name for p in (self.etc / "dnsmasq.d").iterdir()], ["dhcp-ether2.conf"])
        self.assertTrue((self.etc / "openros/ports.json").exists())

    def test_wrong_password_or_tamper_leaves_configuration_intact(self):
        self.config()
        storage.backup("save", "router", "original")
        for password in ("wrong", None):
            with self.assertRaises(ValueError):
                storage.backup("load", "router", password)
        path = self.rw / "router.backup"
        payload = bytearray(path.read_bytes())
        payload[-1] ^= 1
        path.write_bytes(payload)
        current = self.etc / "openros/config.json"
        current.write_text("{}")
        with self.assertRaises(ValueError):
            storage.backup("load", "router", "original")
        self.assertEqual(current.read_text(), "{}")

    def test_device_backup_requires_device_key(self):
        storage.backup("save")
        self.assertEqual(storage.backup("print")[0]["name"], "backup.backup")
        self.assertEqual(storage.backup("verify", "backup")["protection"], "device")
        (self.rw / ".backup-key").unlink()
        with self.assertRaises(ValueError):
            storage.backup("load", "backup")

    def test_refuse_paths_symlinks_and_missing_wireguard_keys(self):
        for name in ("../escape", "folder/name", "/tmp/router", "/rw/../escape"):
            with self.assertRaises(ValueError):
                storage.backup("save", name)
        self.config()
        key = self.etc / "wireguard/wg0.key"
        key.unlink()
        with self.assertRaisesRegex(ValueError, "missing WireGuard key"):
            storage.backup("save")
        key.symlink_to(self.etc / "shadow")
        with self.assertRaises(OSError):
            storage.backup("save")

    def test_reject_bad_archive_after_authentication(self):
        for name in ("../shadow", "/etc/group", "openros/rc.boot", "openros/setup.d/firstboot"):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as archive:
                archive.writestr(name, b"unwanted")
            nonce = b"n" * 12
            header = storage.MAGIC + b"D" + b"s" * 16 + nonce
            cipher = storage.AESGCM(storage._device_key(True))
            data = header + cipher.encrypt(nonce, buf.getvalue(), header)
            with self.assertRaisesRegex(ValueError, "unexpected archive entry"):
                storage._open(data, None)

    def test_reboot_preserves_state_and_updates_immutable_scripts(self):
        self.persistent = True
        storage.boot()
        self.assertTrue(self.mount.called)
        # Simulate writes through the bind mounts.
        state = self.rw / ".state"
        (state / "openros/config.json").write_text('{"identity":"lab"}')
        (state / "openros/rc.boot").unlink()
        (state / "openros/rc.boot").write_text("must not run")
        (self.etc / "shadow").write_text("root:$hash:9:0:99999:7:::\nsys:!:8:0:99999:7:::\n")
        storage.sync_auth()
        self.factory_image("2")
        storage.boot()
        self.assertIn("root:$hash:", (self.etc / "shadow").read_text())
        self.assertEqual((state / "openros/config.json").read_text(), '{"identity":"lab"}')
        self.assertEqual((state / "openros/version").read_text(), "2")
        self.assertEqual((state / "openros/rc.boot").read_text(), "from ISO")

    def test_restore_waits_for_reboot(self):
        self.persistent = True
        storage._check_volume()
        self.config()
        storage.backup("save", "router")
        (self.etc / "openros/config.json").write_text("{}")
        result = storage.backup("load", "router")
        self.assertTrue(result["reboot_required"])
        self.assertEqual((self.etc / "openros/config.json").read_text(), "{}")
        self.factory_image()
        storage.boot()
        self.assertFalse((self.rw / ".restore").exists())
        self.assertIn("router", (self.rw / ".state/openros/config.json").read_text())

    def test_a_backup_opens_no_service_that_sends_passwords_in_clear_text(self):
        import openros_listeners as listeners
        path = self.etc / "openros/listeners.json"
        text = json.dumps({"schema": 1, "ssh": {}, "services": {
            "ftp": {"disabled": "false", "clear-text": "accepted"}, "telnet": {"disabled": "false", "clear-text": "accepted"},
            "winbox": {"max-sessions": "5"}}}).encode()
        storage._write(path, text)
        storage._check_volume()
        for persistent in (False, True):
            self.persistent = persistent
            storage.backup("save", "open", "long export password")
            with patch.object(listeners.syslog, "syslog") as said:
                storage.backup("load", "open", "long export password")
            self.assertIn("ftp and telnet", said.call_args[0][1])
            if persistent:
                with patch.object(storage.subprocess, "run"):
                    storage.boot()
                path = self.rw / ".state/openros/listeners.json"
            data = json.loads(path.read_bytes())
            self.assertEqual(data["services"], {"ftp": {"disabled": "false"}, "telnet": {"disabled": "false"}, "winbox": {"max-sessions": "5"}})
            with patch.object(listeners, "management", return_value=(ipaddress.ip_address("192.0.2.1"), False)):
                rows = listeners.merged(data)
                self.assertEqual((listeners.plan("openros-ftp", rows), listeners.plan("telnetd", rows)), ({}, {}))
                self.assertIn("winbox", listeners.plan("openros-winbox", rows))
            storage._write(self.etc / "openros/listeners.json", text)

    def test_a_restore_that_cannot_be_opened_leaves_the_router_as_it_was(self):
        self.persistent = True
        self.config()
        storage.boot()
        kept = (self.rw / ".state/openros/config.json").read_text()
        with patch.dict(storage.MANAGED, {"openros": storage.MANAGED["openros"] + r"|later\.json"}):
            (self.etc / "openros/later.json").write_text("{}")
            storage.backup("save", "newer")
            storage.backup("load", "newer")
        with self.assertRaisesRegex(ValueError, "newer OpenROS, openros/later.json"):
            storage.backup("verify", "newer")
        self.factory_image("2")
        with patch.object(sys, "stderr") as told:
            storage.boot()
        self.assertIn("not restored", str(told.write.call_args_list))
        self.assertFalse((self.rw / ".restore").exists())
        self.assertEqual((self.rw / ".state/openros/config.json").read_text(), kept)

    def test_existing_unmarked_data_volume_is_not_repurposed(self):
        self.persistent = True
        (self.rw / ".staging").mkdir()
        unrelated = self.rw / ".staging/notes.txt"
        unrelated.write_text("unrelated")
        with self.assertRaisesRegex(ValueError, "nonempty"):
            storage.boot()
        self.assertEqual(unrelated.read_text(), "unrelated")
        self.assertFalse((self.rw / ".openros-volume").exists())
        self.mount.assert_not_called()

    def test_portable_backup_can_be_present_on_a_new_disk(self):
        self.persistent = True
        (self.rw / "lost+found").mkdir()
        (self.rw / "router.backup").write_bytes(b"not automatically restored")
        storage.boot()
        self.assertEqual((self.rw / ".openros-volume").read_bytes(), storage.VOLUME)
        self.assertEqual((self.rw / "router.backup").read_bytes(), b"not automatically restored")


if __name__ == "__main__":
    unittest.main()
