# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The logic behind the windows of the System menu."""
from datetime import datetime
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from zoneinfo import ZoneInfo

BIN = Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"
sys.path.insert(0, str(BIN))
import sandbox  # noqa: E402,F401
import openros_hardware as hardware  # noqa: E402
import openros_peripherals as peripherals  # noqa: E402
import openros_presentation as presentation  # noqa: E402
import openros_scheduler as scheduler  # noqa: E402
import openros_scripts as scripts  # noqa: E402
import openros_system_consoles as consoles  # noqa: E402
import openros_system_disks as disks  # noqa: E402
import openros_system_watchdog as watchdog  # noqa: E402
import openros_time as clock  # noqa: E402
import openros_winbox_system_windows as windows  # noqa: E402


class Windows(unittest.TestCase):
    def folder(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        return Path(folder.name)

    def test_script_policies(self):
        full = {"policy": windows.scripts.POLICY}
        self.assertEqual(windows._script_bits(full), 0x16BF0)
        self.assertEqual(windows._script_bits({"policy": "read,write"}), 0xC0)
        for sent, held in ((0x16BF0, full["policy"]), (0x16BF0 & ~0x80, full["policy"].replace("write,", "")), (0xC0, "read,write")):
            attrs = {}
            windows._policy(str(sent), attrs)
            self.assertEqual(attrs["policy"], held)
        for sent in (0x40 | 1 << 10, 0x40 | 1 << 17):
            with self.assertRaises(ValueError):
                windows._policy(str(sent), {})

    def test_a_script_never_holds_more_than_the_group_of_its_author(self):
        folder, accounts = self.folder(), windows.accounts
        for module, name in ((scripts, "STORE"), (scripts, "RUNTIME"), (scheduler, "STATE"), (scheduler, "RUN"), (scheduler, "LOCK")):
            self.enterContext(patch.object(module, name, folder / f"{module.__name__}-{name.lower()}"))
        (folder / "openros_scripts-runtime").mkdir()
        people = {"@groups": [{"id": 5, "name": "helpers", "policy": ["read", "write", "policy", "winbox", "ftp"]}], "eve": {"group": "helpers"}}
        self.enterContext(patch.object(accounts, "records", lambda strict=False: people))
        token = accounts.ACTING.set("eve")
        self.addCleanup(accounts.ACTING.reset, token)
        mine = "ftp,read,write,policy"
        # Nothing named: what the group has. Something named: all of it, or an error.
        for change, menu, text in ((windows._script, scripts.repository, "source"), (windows._schedule, scheduler.command, "on-event")):
            with self.subTest(menu=text):
                ident = change("add", {"name": "one", text: ":put 1"}, None)[".id"]
                self.assertEqual(menu(["get", ident, "policy"]), mine)
                with self.assertRaisesRegex(ValueError, "lacks the policy test"):
                    change("add", {"name": "two", text: ":put 1", "policy": "read,test"}, None)
                row = {"_size": 1, **menu(["print"])[0]}
                with self.assertRaisesRegex(ValueError, "lacks the policy reboot, test"):
                    change("set", {"policy": "read,reboot,test"}, row)
                change("set", {text: ":put 2", "policy": "read"}, row)
                self.assertEqual(menu(["get", ident, "policy"]), "read")
                # What the administrator wrote with more rights is not hers to rewrite, but the administrator's to keep.
                with self.assertRaisesRegex(ValueError, "not enough permissions"):
                    menu(["set", ident, "policy=read,test"])
                accounts.ACTING.set(accounts.ADMIN)
                menu(["set", ident, "policy=read,test"])
                accounts.ACTING.set("eve")
                row = {"_size": 1, **menu(["print"])[0]}
                with self.assertRaisesRegex(ValueError, "lacks the policy test"):
                    change("set", {text: ":put 3"}, row)
                self.assertEqual(menu(["get", ident, text]), ":put 2")
                self.assertEqual(len(menu(["print"])), 1)
        with self.assertRaisesRegex(ValueError, "lacks the policy test"):
            windows._run_script(None, None, {"_size": 1, **scripts.repository(["print"])[0]})
        with self.assertRaisesRegex(ValueError, "lacks"):
            windows._script("add", {"name": "three", "source": ":put 1", "policy": "read", "dont-require-permissions": "true"}, None)
        accounts.ACTING.set(accounts.ADMIN)
        self.assertEqual(windows.grantable(), accounts.SCRIPTS)

    def test_script_change_time(self):
        folder = self.folder()
        for name in ("STORE", "RUNTIME"):
            self.enterContext(patch.object(scripts, name, folder / name.lower()))
        (folder / "runtime").mkdir()
        with patch.object(scripts.time, "time", return_value=1000):
            ident = scripts.repository(["add", "name=one", "source=:put 1"])[".id"]
        with patch.object(scripts.time, "time", return_value=2000):
            scripts.repository(["set", ident, "comment=text"])
            self.assertEqual(scripts.modified(), {ident: 1000})
            scripts.repository(["set", ident, "source=:put 2"])
        self.assertEqual(scripts.modified(), {ident: 2000})
        self.assertNotIn("modified", scripts.repository(["print"])[0])

    def test_manual_time_zone(self):
        file = self.folder() / "zone"
        file.write_bytes(clock._manual_zone({"time-zone": "-03:30", "dst-delta": "+01:00", "dst-start": "2026-03-08 02:00:00",
                                             "dst-end": "2026-11-01 02:00:00"}))
        with file.open("rb") as handle:
            zone = ZoneInfo.from_file(handle)
        for month, hours in ((1, -3.5), (7, -2.5), (12, -3.5)):
            self.assertEqual(datetime(2026, month, 1, tzinfo=zone).utcoffset().total_seconds(), hours * 3600)
        for value in ("+15:00", "3", "+02:60", ""):
            with self.assertRaises(ValueError):
                clock._shift(value)

    def test_time_zone_that_nobody_chose(self):
        state = self.folder() / "time.json"
        self.enterContext(patch.object(clock, "STATE", state))
        self.assertEqual([clock._label(name) for name in ("Etc/UTC", "Asia/Baghdad")], ["manual", "Asia/Baghdad"])
        state.write_text('{"zone": ""}')
        self.assertEqual(clock._label("Etc/UTC"), "Etc/UTC")

    def test_schedule_of_whole_days(self):
        row = {"disabled": False, "start-date": "2026-12-21", "start-time": "08:00:00", "interval": "1d", "days": "wed"}
        monday = int(datetime(2026, 12, 21, 9).timestamp())
        self.assertEqual(datetime.fromtimestamp(scheduler.occurrence(row, monday, 0)), datetime(2026, 12, 23, 8))
        self.assertIsNone(scheduler.occurrence({**row, "interval": "7d", "days": "tue"}, monday, 0))

    def test_disk_values(self):
        self.assertEqual([disks.size(value) for value in ("512", "16M", "2GiB")], [512, 16 << 20, 2 << 30])
        self.assertEqual(disks._parts("/images/one.img"), ["images", "one.img"])
        self.assertEqual(disks._place("[slot]-[fs-label]", {"slot": "usb1", "fs-label": "data"}), "usb1-data")
        for call, value in ((disks.size, "1.5M"), (disks.size, "-1"), (disks._parts, "../etc/passwd"), (disks._parts, "a//b")):
            with self.assertRaises(ValueError, msg=value):
                call(value)
        for name in ("a/b", "..", "[serial]"):
            with self.assertRaises(ValueError, msg=name):
                disks._place(name, {"slot": "usb1"})

    def test_watchdog_settings(self):
        watchdog.check({**watchdog.DEFAULTS, "watch-address": "192.0.2.1", "ping-start-after-boot": "0s"})
        for wrong in ({"watch-address": "127.0.0.1"}, {"watch-address": "router"}, {"ping-timeout": 5}, {"ping-start-after-boot": "2d"},
                      {"auto-send-supout": True}, {"send-email-to": "a@b, c@d"}, {"send-smtp-server": "-h"}):
            with self.assertRaises(ValueError, msg=wrong):
                watchdog.check({**watchdog.DEFAULTS, **wrong})

    def test_older_settings_get_the_new_tables(self):
        for database, new in ((peripherals.DB, watchdog.WATCHDOG), (presentation.DB, consoles.CONSOLE)):
            data = database.empty()
            del data["tables"][new]
            database.validate_settings(data)
            self.assertIn(new, data["tables"])

    def test_consoles(self):
        consoles.check([{"port": "ttyS0", "term": "vt102"}, {"port": "tty1"}])
        for wrong in ({"port": "../tty1"}, {"port": "sda"}, {"port": "tty1", "term": "x y"}):
            with self.assertRaises(ValueError, msg=wrong):
                consoles.check([wrong])
        active = self.folder() / "active"
        active.write_text("tty0 ttyS0\n")
        with patch.object(consoles, "ACTIVE", active):
            self.assertEqual([consoles.device(name) for name in ("/dev/tty1", "/dev/console")], ["tty1", "ttyS0"])

    def test_led_types(self):
        led = self.folder()
        for name, value in (("trigger", "none [netdev] disk-activity"), ("device_name", "ether1"), ("rx", "1"), ("tx", "1"), ("link", "0")):
            (led / name).write_text(value)
        self.assertEqual(hardware._light(led), ("interface-activity", "ether1"))
        (led / "trigger").write_text("[none] netdev")
        (led / "brightness").write_text("1")
        self.assertEqual(hardware._light(led), ("on", ""))

    def test_raw_text(self):
        field, attrs = windows.packed("Identity", "r1", "identity"), {}
        self.assertEqual(field["_read"]({"identity": "ab"}), "6162")
        field["_write"]("6162", attrs)
        self.assertEqual(attrs, {"identity": "ab"})
        with self.assertRaises(ValueError):
            field["_write"]("ff", attrs)


if __name__ == "__main__":
    unittest.main()
