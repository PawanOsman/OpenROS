# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The commands of the System menu, the watchdog, the key managers, the consoles and the hardware listing."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import sandbox  # noqa: E402,F401
import openros_engine as engine  # noqa: E402
import openros_engine_system as system  # noqa: E402
import openros_facts as facts  # noqa: E402
import openros_hardware as hardware  # noqa: E402
import openros_keymat as keymat  # noqa: E402
import openros_peripherals as peripherals  # noqa: E402
import openros_script as language  # noqa: E402
import openros_scripts as scripts  # noqa: E402
import openros_system_commands as commands  # noqa: E402
import openros_system_consoles as consoles  # noqa: E402
import openros_system_resources as resources  # noqa: E402
import openros_system_watchdog as watchdog  # noqa: E402


class Folder(unittest.TestCase):
    def folder(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        return Path(folder.name)

    def put(self, path, text=""):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


class Commands(Folder):
    def job(self, **entry):
        token = scripts.CURRENT.set(({"stored": True, "reboot": False, **entry},))
        self.addCleanup(scripts.CURRENT.reset, token)

    def test_every_command_of_the_menus_exists_there(self):
        menus = engine.menus()
        # The folder "system" itself is no menu with items.
        for menu in commands.COMMANDS.keys() & menus.keys():
            for word in commands.COMMANDS[menu]:
                self.assertIn(word, menus[menu]["verbs"], menu)

    def test_only_a_script_with_the_policy_restarts_the_router(self):
        commands.powerful()
        self.job()
        for work in (commands.power("reboot"), commands.reset):
            with self.assertRaisesRegex(engine.EngineError, "not enough permissions"):
                work({}, [])
        self.job(reboot=True)
        self.assertIsInstance(commands.power("reboot")({}, []), language.Running)

    def test_a_schedule_without_the_policy_does_not_either(self):
        with patch.dict(os.environ, {"OPENROS_SCHEDULER_POLICY": "read,write,policy,test"}):
            with self.assertRaises(engine.EngineError):
                commands.powerful()

    def test_a_reset_refuses_what_it_does_not_do(self):
        for values in ({"keep-users": "no"}, {"skip-backup": "yes"}, {"run-after-reset": "x.rsc"}):
            with self.subTest(values=values), self.assertRaises(engine.EngineError):
                commands.reset(values, [])
        self.assertIsInstance(commands.reset({"keep-users": "yes", "skip-backup": "no", "no-defaults": "yes"}, []), commands.Sure)

    def test_a_backup_without_encryption_is_refused(self):
        with self.assertRaises(engine.EngineError):
            commands.save({"dont-encrypt": "yes"}, [])

    def test_a_command_of_one_line_runs_once(self):
        ran, said = [], []
        work = commands.Sure(lambda: ran.append(1) or "done")
        self.assertEqual(list(work.rows(lambda: None)), [])
        work.show(said.append, lambda: None)
        self.assertEqual((ran, said), ([1, 1], ["done"]))

    def test_who_is_asked(self):
        ran, put = [], []
        work = commands.Sure(lambda: ran.append(1), "Sure?")
        # An interface, a script that nobody typed, one that is stored, and a schedule.
        list(work.rows(lambda: None))
        work.show(put.append, lambda: None)
        with patch.dict(os.environ, {commands.TYPED: "1"}):
            for stack in (({"stored": True},), ({"stored": False}, {"stored": False})):
                with self.subTest(stack=stack):
                    token = scripts.CURRENT.set(stack)
                    work.show(put.append, lambda: None)
                    scripts.CURRENT.reset(token)
            with patch.dict(os.environ, {"OPENROS_SCHEDULER_JOB": "1"}):
                work.show(put.append, lambda: None)
            self.assertEqual(ran, [1] * 5)
            # Somebody typed the line, and its output goes to a pager.
            with self.assertRaisesRegex(engine.EngineError, "a line of its own"):
                work.show(put.append, lambda: None)
        self.assertEqual((ran, put), ([1] * 5, []))

    def test_the_question_on_a_terminal(self):
        ran, inner, outer = [], *reversed(os.openpty())
        self.addCleanup(os.close, inner)
        self.addCleanup(os.close, outer)
        work = commands.Sure(lambda: ran.append(1), "Sure?")
        with patch.object(commands.sys.stdout, "isatty", lambda: True, create=True), patch.object(commands.os, "ttyname", lambda _: os.ptsname(outer) if
                hasattr(os, "ptsname") else os.readlink(f"/proc/self/fd/{inner}")), patch("builtins.print") as said:
            for text, times in ((b"n\n", 0), (b"\n", 0), (b"y\n", 1), (b"Yes\n", 2)):
                # Also where the line takes the value of the command, and its output with it.
                os.write(outer, text)
                work.show(lambda _: None, lambda: None)
                self.assertEqual(len(ran), times)
        self.assertEqual([call.args for call in said.call_args_list], [("Sure? [y/N]: ",)] * 4)

    def test_progress(self):
        def work():
            yield {"status": "one"}
            yield {"status": "two"}
        self.assertEqual([row["status"] for row in commands.Steps(work, {}).rows(lambda: None)], ["one", "two"])
        said = []
        commands.Steps(work, {}).show(said.append, lambda: None)
        self.assertEqual([line.strip() for line in said], ["status: one", "status: two"])
        self.assertEqual(commands.Steps(work, {"as-value": ""}).show(said.append, lambda: None), {"status": "two"})
        self.assertEqual(len(said), 2)

    def test_a_reading_of_the_processors(self):
        found = {"cpu-used": "7", "cpu-used-per-core": ["1", "13"], "free-memory": "2048"}
        run, _ = system.sample(lambda: found, {"cpu-used-per-core": lambda value: "%\n".join(value) + "%"})
        self.assertEqual(run({"once": "once"}, ()), "           cpu-used: 7\n  cpu-used-per-core: 1%\n                     13%\n        free-memory: 2048")
        self.assertEqual(run({"once": "once", "as-value": "as-value"}, ()), {"cpu-used": 7, "cpu-used-per-core": [1, 13], "free-memory": 2048})
        # The API has the texts, in the order of the listing.
        self.assertEqual(list(run({"once": ""}, ()).items()), list(found.items()))

    def test_what_a_monitor_tells_a_script(self):
        from openros_engine import seen
        for name, value, wanted, kind in (("uptime", "1m5s", "00:01:05", "Duration"), ("local-address", "10.0.0.1", "10.0.0.1", "Address"),
                                          ("nexthops", "", [], "list"), ("nexthops", "impl-null,16", ["impl-null", 16], "list"),
                                          ("mtu", "1492", 1492, "int"), ("running", "true", True, "bool"), ("status", "connected", "connected", "str"),
                                          (".id", "*F00002", "*F00002", "ItemId"), ("supported", ["1G-baseT-full"], ["1G-baseT-full"], "list")):
            with self.subTest(name=name):
                self.assertEqual((seen(name, value), type(seen(name, value)).__name__), (wanted, kind))

    def test_the_power_of_a_port_that_would_hang_is_not_switched(self):
        root = self.folder()
        for bus, driver in ((1, "ehci-pci"), (2, "xhci_hcd")):
            card = root / f"card{bus}"
            (card / f"usb{bus}").mkdir(parents=True)
            (root / "drivers" / driver).mkdir(parents=True)
            (card / "driver").symlink_to(root / "drivers" / driver)
            (root / f"usb{bus}").symlink_to(card / f"usb{bus}")
            self.put(root / f"{bus}-0:1.0/usb{bus}-port1/disable", "0")
        with patch.object(commands, "USB", root), patch.object(commands.time, "sleep") as sleep:
            commands.usb_power({"bus": "1", "slot": "1", "duration": "2s"}, [])
            sleep.assert_called_once_with(2)
            self.assertEqual((root / "1-0:1.0/usb1-port1/disable").read_text(), "0")
            for values in ({"bus": "2", "slot": "1"}, {"bus": "1", "slot": "9"}, {"bus": "1", "slot": "1", "duration": "2m"}):
                with self.subTest(values=values), self.assertRaises(engine.EngineError):
                    commands.usb_power(values, [])


class Watchdog(Folder):
    def test_the_one_in_the_kernel_is_the_last_choice(self):
        root = self.folder()
        with patch.object(watchdog, "CLASS", root / "class"), patch.object(watchdog, "DEVICES", root / "dev"):
            self.assertIsNone(watchdog.device())
            for name, identity in (("watchdog0", watchdog.SOFTWARE), ("watchdog1", "i6300ESB timer"), ("watchdog2", "no device file")):
                self.put(root / "class" / name / "identity", identity + "\n")
            self.put(root / "dev/watchdog0")
            self.assertEqual(watchdog.device().name, "watchdog0")
            self.put(root / "dev/watchdog1")
            self.assertEqual(watchdog.device().name, "watchdog1")

    def test_feeding_and_closing(self):
        path = self.folder() / "watchdog"
        self.put(path)
        on, off = {"watchdog-timer": True}, {"watchdog-timer": False}
        with patch.object(watchdog, "device", lambda: path), patch.object(watchdog.fcntl, "ioctl"):
            self.assertIsNone(watchdog.feed(None, off))
            timer = watchdog.feed(None, on)
            self.assertEqual(watchdog.feed(timer, on), timer)
            self.assertIsNone(watchdog.feed(timer, off))
        # The letter at the end keeps the device from firing.
        self.assertEqual(path.read_bytes(), b"\0\0V")
        with self.assertRaises(OSError):
            os.fstat(timer)

    def test_older_settings_do_not_start_it(self):
        old = {"schema": 1, "tables": {name: [{".id": "*1", **peripherals.DEFAULTS[name]}] if name in peripherals.SINGLE else []
                                       for name in (peripherals.GPS, peripherals.UPS)}}
        peripherals.DB.validate_settings(old)
        self.assertFalse(old["tables"][watchdog.WATCHDOG][0]["watchdog-timer"])
        self.assertFalse(old["tables"][peripherals.PLUGGED][0]["authorization"])
        self.assertTrue(peripherals.DB.empty()["tables"][watchdog.WATCHDOG][0]["watchdog-timer"])

    def test_new_usb_devices_can_wait_for_a_permission(self):
        root = self.folder()
        for name in ("usb1", "usb2", "1-1"):
            self.put(root / name / "authorized_default", "1")
        with patch.object(peripherals, "HUBS", root):
            peripherals._authorize(True)
        self.assertEqual([(root / name / "authorized_default").read_text() for name in ("usb1", "usb2", "1-1")], ["0", "0", "1"])


class KeyManagers(unittest.TestCase):
    FULL = {"address": "10.0.0.9", "kme-id": "kme.lab", "certificate": "own", "peer-sae-id": "far"}

    def tables(self, **values):
        return {keymat.BASE: [{".id": "*A", "name": "one", **keymat.DEFAULTS[keymat.BASE], **values}]}

    def test_an_entry_may_wait_for_its_values(self):
        for values in ({}, {"address": "10.0.0.9"}, {"disabled": False}, self.FULL):
            keymat._validate(self.tables(**values))
        for values in ({"address": "192.0.2.1"}, {"kme-id": "not a name"}, {"certificate": "../x"}, {"key-size": 16}, {"cache-size": 33}):
            with self.subTest(values=values), self.assertRaises(ValueError):
                keymat._validate(self.tables(**values))

    def test_an_entry_without_a_name_can_be_listed(self):
        store = system.Managers.__new__(system.Managers)
        store.first, store.spec = "default", {"explicit": ["type"]}
        for row, explicit in (({}, None), ({"name": "other"}, None), ({"name": "default"}, ["type"])):
            store.derive(row)
            self.assertEqual(row.get("_explicit"), explicit)

    def test_a_manager_that_waits_for_a_name_answers_in_words(self):
        with patch.object(keymat.DB, "read", lambda path: self.tables()[keymat.BASE]):
            self.assertEqual(commands.manager([{"_key": "*A"}])["name"], "one")
            with self.assertRaisesRegex(ValueError, "lacks a value"):
                commands.manager([{"_key": "draft-1"}])

    def test_nothing_asks_a_manager_that_is_not_complete(self):
        row = self.tables(disabled=False, address="10.0.0.9")[keymat.BASE][0]
        with patch.object(keymat, "_ask") as ask, self.assertRaisesRegex(ValueError, "KME ID"):
            keymat.keys(row, 1)
        ask.assert_not_called()

    def test_a_size_of_zero_is_the_usual_one(self):
        row = {**self.tables(**self.FULL, disabled=False)[keymat.BASE][0], "key-size": 0, "cache-size": 0}
        self.assertEqual((keymat.size(row), keymat.room(row)), (32, 1))
        answer = {"keys": [{"key_ID": "a", "key": "MDEyMw=="}]}
        with patch.object(keymat, "_ask", return_value=answer) as ask:
            self.assertEqual(keymat.keys(row, 1), [{"key-id": "a", "key": "MDEyMw=="}])
        self.assertEqual(ask.call_args[0][3], {"number": 1, "size": 256})

    def test_the_entry_of_a_new_router(self):
        first = keymat.DB.empty()["tables"][keymat.BASE]
        self.assertEqual([(row[".id"], row["name"], row["disabled"]) for row in first], [("*1", "default", True)])
        keymat._validate({keymat.BASE: first})
        store = system.stores()["system/keymat-provider"]
        with patch.object(store, "source", lambda: [*first, {**first[0], ".id": "*2B", "name": "two"}]):
            rows = store.rows()
        for row in rows:
            store.derive(row)
        # An export writes the values of the first one as if somebody had given them.
        self.assertEqual([row.get("_explicit") for row in rows], [["key-size", "qkd-cache-size", "qkd-certificate", "type"], None])


class Screens(Folder):
    def test_a_disabled_screen_is_told_to_init(self):
        root = self.folder()
        with patch.object(consoles, "RUN", root):
            consoles.boot([{"port": "tty3", "disabled": True}, {"port": "tty4", "disabled": False}])
            self.assertEqual([path.name for path in root.iterdir()], ["openros-console-off-tty3"])
            consoles._switch("tty3", False)
            self.assertEqual(list(root.iterdir()), [])


class Hardware(Folder):
    def test_a_device_follows_the_one_it_hangs_on(self):
        root = self.folder()
        cards, usb, scsi = root / "pci", root / "usb", root / "scsi"
        first, second = root / "sys/0000:00:01.0", root / "sys/0000:00:02.0"
        for path, vendor in ((first, "0x8086"), (second, "0x1234")):
            for name, value in (("vendor", vendor), ("device", "0x1111"), ("class", "0x010000"), ("revision", "0x02"), ("irq", "11"),
                                ("resource", "0x1f0 0x1f7 0x100\n0xc040 0xc04f 0x100\n0xfd000000 0xfdffffff 0x200\n")):
                self.put(path / name, value)
        self.put(first / "host0/0:0:0:0/vendor", "ATA     \n")
        self.put(first / "host0/0:0:0:0/model", "QEMU HARDDISK   \n")
        self.put(first / "host0/0:0:0:0/rev", "2.5+\n")
        (first / "host0/0:0:0:0/block/sda/sda1").mkdir(parents=True)
        for name in ("usb1", "usb1/1-1"):
            self.put(first / name / "idVendor", "0627")
            self.put(first / name / "idProduct", "0001")
        for folder, paths in ((cards, (first, second)), (scsi, (first / "host0/0:0:0:0",)), (usb, (first / "usb1", first / "usb1/1-1"))):
            folder.mkdir()
            for path in paths:
                (folder / path.name).symlink_to(path)
        real = resources.Path
        places = {"/sys/bus/pci/devices": cards, "/sys/bus/usb/devices": usb, "/sys/bus/scsi/devices": scsi}
        with patch.object(resources, "Path", lambda path, *more: real(places.get(str(path), path), *more)), \
                patch.object(resources, "_pci_names", lambda vendor, device: ("Maker", "") if vendor == "8086" else ("", "")):
            rows = system.hardware_rows()
        self.assertEqual([(row["location"], row["parent"]) for row in rows], [
            ("0000:00:01.0", None), ("usb1", "0000:00:01.0"), ("1-1", "usb1"), ("0:0:0:0", "0000:00:01.0"), ("0000:00:02.0", None)])
        self.assertEqual((rows[0]["vendor"], rows[-1]["vendor"], rows[0]["name"]), ("Maker", "0x1234", "devid:0x1111 (rev: 2)"))
        self.assertEqual((rows[0]["io"], rows[0]["memory"]), ("0xC040-0xC04F", "0xFD000000-0xFDFFFFFF"))
        self.assertEqual((rows[3]["name"], rows[3]["vendor"], rows[3]["device-path"]), ("QEMU HARDDISK    (rev: 2.5+)", "ATA     ", "sda1,sda"))

    def test_the_lights_of_a_keyboard_are_not_listed(self):
        root = self.folder()
        for name in ("input2::numlock", "input2::capslock", "board:green:lan"):
            self.put(root / name / "trigger", "[none] timer")
        with patch.object(hardware, "LED_DIR", root):
            self.assertEqual([row["leds"] for row, _, _ in hardware._devices(hardware.LEDS)], ["board:green:lan"])

    def test_the_listing_of_the_router_needs_no_window(self):
        # A listing that loads the windows takes a quarter of a second longer.
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import openros_facts, openros_system_views, openros_btrfs, openros_engine_system; "
                "sys.exit(any('winbox' in name for name in sys.modules))")
        done = subprocess.run([sys.executable, "-B", "-c", code, str(Path(system.__file__).parent)], stdin=subprocess.DEVNULL, timeout=60)
        self.assertEqual(done.returncode, 0)

    def test_the_load_is_a_share(self):
        self.assertTrue(0 <= facts.cpu_percent() <= 100)


if __name__ == "__main__":
    unittest.main()
