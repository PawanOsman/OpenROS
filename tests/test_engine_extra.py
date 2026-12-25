# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The console's files, containers, apps, IoT and LTE menus, and what their backends take."""
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import tty
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rootfs/usr/local/bin"))
import openros_containers as containers
import openros_dude as dude
import openros_engine as engine
import openros_engine_extra as extra
import openros_engine_menus as menus
import openros_engine_sections as engine_sections
import openros_extra_commands as commands
import openros_files as files
import openros_iot_lora as lora
import openros_iot_modbus as modbus
import openros_lte as lte
import openros_sections as registry
import openros_winbox_shell_files as shelf


class Management:
    """The management backend with rows in memory. What a menu takes is what the real registry says."""
    sections = registry

    def __init__(self, tables):
        self.tables, self.calls = tables, []

    def rows_for(self, menu):
        return [dict(row) for row in self.tables.get(menu, [])]

    def change(self, menu, verb, attrs):
        attrs = dict(attrs)
        self.calls.append((menu, verb, dict(attrs)))
        rows, ident = self.tables.setdefault(menu, []), attrs.pop(".id", None)
        if verb == "add":
            rows.append({".id": f"*{len(rows) + 1:X}", **attrs})
            return dict(rows[-1])
        for row in [row for row in rows if ident is None or row[".id"] == ident]:
            if verb == "remove":
                rows.remove(row)
            elif verb == "set":
                row.update(attrs)
            elif verb in ("enable", "disable"):
                row["disabled"] = verb == "disable"
        return {}


class Console(unittest.TestCase):
    def router(self, *names, **tables):
        """An engine with the stores of the named menus over a backend in memory."""
        backend = Management({menu.replace("__", "/"): rows for menu, rows in tables.items()})
        model = {name: dict(spec) for name, spec in engine.menus().items()}
        for name in names:
            # A store adds the settings of OpenROS to its menu. The model of the other tests stays as it is.
            model[name] = {**model[name], "props": {key: dict(prop) for key, prop in model[name]["props"].items()}, "order": [*model[name]["order"]],
                           **{verb: [*model[name][verb]] for verb in ("add", "set") if verb in model[name]}}
        for where in (engine, extra, commands, engine_sections, menus):
            for thing, value in (("menus", model), ("management", backend)):
                if hasattr(where, thing):
                    mock = patch.object(where, thing, return_value=value)
                    mock.start()
                    self.addCleanup(mock.stop)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        machine = engine.Engine({name: extra.MENUS[name]() if name in extra.MENUS else engine_sections.store(name) for name in names}, path=Path(folder.name) / "engine.json", version="RouterOS 7.24.8")

        return backend, lambda menu, *words: machine.command([*menu.split("/"), *words])


class Files(Console):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        _, self.run_line = self.router("file")
        for name, text in (("a.txt", "one\ntwo\nthree\n"), ("logs/b.txt", "deep")):
            (self.folder / name).parent.mkdir(exist_ok=True)
            (self.folder / name).write_text(text)
        for name, value in (("tree", self.tree), ("load", lambda name: (self.folder / name).read_bytes())):
            mock = patch.object(shelf, name, value)
            mock.start()
            self.addCleanup(mock.stop)

    def tree(self):
        found = []
        for at, path in enumerate(sorted(self.folder.rglob("*"))):
            name = path.relative_to(self.folder).as_posix()
            found.append({".id": f"*{at + 1:X}", "name": name, "type": "directory" if path.is_dir() else ".txt file",
                          "size": path.stat().st_size, "last-modified": "2026-12-24 10:00:00"})
        return found

    def names(self, *words):
        with extra.placed("print", list(words)) as rest:
            return [row["name"] for row in extra.Files().rows()], rest

    def test_a_listing_shows_all_and_path_one_directory(self):
        self.assertEqual(self.names(), (["a.txt", "logs", "logs/b.txt"], []))
        self.assertEqual(self.names("path=", "detail"), (["a.txt", "logs"], ["detail"]))
        self.assertEqual(self.names("path=logs"), (["logs/b.txt"], []))
        self.assertEqual(self.names("path=logs", "relative"), (["b.txt"], []))
        self.assertEqual(self.names("where", "relative"), (["a.txt", "logs", "logs/b.txt"], ["where", "relative"]))
        self.assertIsNone(extra.PLACE.get())

    def test_lines_of_a_file(self):
        self.assertEqual(str(self.run_line("file", "head", "a.txt", "n=2")), " one\n two")
        self.assertEqual(str(self.run_line("file", "tail", "a.txt", "n=2", "numbered")), " 2: two\n 3: three")
        self.assertEqual(self.run_line("file", "tail", "a.txt", "n=1", "as-value"), {"lines": ["three"]})
        with self.assertRaisesRegex(engine.EngineError, "out of range"):
            self.run_line("file", "head", "a.txt", "n=0")
        with self.assertRaisesRegex(engine.EngineError, "is a directory"):
            self.run_line("file", "head", "logs")

    def test_a_part_of_a_file(self):
        self.assertEqual(self.run_line("file", "read", "file=a.txt", "chunk-size=3", "offset=4", "as-value"), {"data": "two"})
        for words, reason in ((("file=a.txt",), "chunk size"), (("chunk-size=1",), "no such file"),
                              (("file=a.txt", "chunk-size=1", "offset=99"), "out of file bounds")):
            with self.subTest(words=words), self.assertRaisesRegex(engine.EngineError, reason):
                self.run_line("file", "read", *words)

    def test_bytes_that_are_no_text_are_refused(self):
        (self.folder / "raw.bin").write_bytes(b"\xff\xfe\x00")
        with self.assertRaisesRegex(engine.EngineError, "not text"):
            self.run_line("file", "read", "file=raw.bin", "chunk-size=3")
        with self.assertRaisesRegex(engine.EngineError, "not text"):
            self.run_line("file", "head", "raw.bin")

    def test_a_key_is_never_listed(self):
        (self.folder / "home.ovpn").write_text("private words")
        rows = {row["name"]: row for row in extra.Files().rows()}
        self.assertNotIn("contents", rows["home.ovpn"])
        self.assertIn("contents", rows["home.ovpn"]["_hidden"])
        self.assertEqual(rows["a.txt"]["contents"], "one\ntwo\nthree\n")

    def test_a_copy_asks_for_the_right_to_change(self):
        asked = []
        store = extra.Files()
        store.engine = type("Engine", (), {"permit": staticmethod(lambda: asked.append(1))})()
        with patch.object(files, "change") as change, patch.object(shelf, "check"):
            store.copy({"name": "c.txt"}, [{"_key": "a.txt"}])
        self.assertEqual((asked, change.call_args.args), ([1], ("file", "copy", {"name": "a.txt", "new-name": "c.txt"})))
        with self.assertRaisesRegex(engine.EngineError, "backup cannot be copied"):
            store.copy({"name": "c.txt"}, [{"_key": "a.backup"}])

    def test_a_directory_is_made_and_takes_no_contents(self):
        with patch.object(shelf, "make") as make:
            extra.Files().add({"type": "directory", "name": "/d1"})
        make.assert_called_once_with("d1")
        with self.assertRaisesRegex(engine.EngineError, "cannot set contents"):
            extra.Files().add({"name": "d2", "type": "directory", "contents": "x"})
        with self.assertRaisesRegex(engine.EngineError, "unknown file type"):
            extra.Files().add({"name": "d2", "type": "link"})


class Stores(Console):
    def container(self, **more):
        return {".id": "*1", "name": "web", "image": "a" * 64, "tag": "localhost/web:1", "memory-max": 64, "start-on-boot": False,
                "envlists": "", "mountlists": "", "state": "running", **more}

    def test_values_of_a_container(self):
        backend, run = self.router("container", container=[self.container()])
        run("container", "set", "web", "memory-high=48M", "stop-time=1m10s", "stop-signal=2-", "env=A=1,B=2,3", "tmpfs=/data/x:4M",
            "healthcheck-interval=30s", "cpu-list=cpu0")
        self.assertEqual(backend.calls[-1][2], {
            ".id": "*1", "memory-high": "48", "stop-time": "70", "stop-signal": "2", "env": "A=1\nB=2,3", "tmpfs": "/data/x:4",
            "healthcheck-interval": "30", "cpu-list": "0"})
        listed = str(run("container", "print", "detail"))
        for text in ("memory-high=48.0MiB", "stop-time=1m10s", "stop-signal=2-SIGINT", "remote-image=\"localhost/web:1\""):
            self.assertIn(text, listed)
        self.assertRegex(listed, r"0 R name")

    def test_an_export_has_no_environment(self):
        _, run = self.router("container", container=[self.container(env="TOKEN=", **{"healthcheck-status": "healthy"})])
        text = str(run("container", "export"))
        self.assertIn("name=web", text)
        self.assertNotIn("TOKEN", text)
        self.assertNotIn("healthcheck-status", text)

    def test_a_container_keeps_its_memory_limit(self):
        _, run = self.router("container", container=[self.container()])
        with self.assertRaisesRegex(engine.EngineError, "a memory limit"):
            run("container", "set", "web", "memory-max=unlimited")

    def test_commands_of_containers(self):
        backend, run = self.router("container", container=[self.container()])
        for verb, attrs in (("start", {}), ("stop", {}), ("restart", {}), ("kill", {"signal": "15"})):
            run("container", verb, "web", *(f"{key}={value}" for key, value in attrs.items()))
            self.assertEqual(backend.calls[-1], ("container", verb, {".id": "*1", **attrs}))
        with self.assertRaisesRegex(engine.EngineError, "no terminal"):
            run("container", "shell", "web")

    def test_a_program_in_a_container(self):
        _, run = self.router("container", container=[self.container()])
        with patch.object(containers, "shell", return_value="hello\n") as shell:
            self.assertEqual(str(run("container", "shell", "web", "cmd=ls /", "timeout=5s")), "hello")
        shell.assert_called_once_with("*1", "ls /", False, "", 5)

    def test_shared_limits(self):
        backend, run = self.router("container/config", container__config=[{".id": "*1", "total-memory-max": "", "total-swap-max": 0}])
        self.assertRegex(str(run("container/config", "print")), r"memory-max: unlimited[\s\S]*swap-max: 0")
        run("container/config", "set", "memory-max=100M")
        self.assertEqual(backend.calls[-1][2], {"total-memory-max": "100"})
        run("container/config", "set", "memory-max=unlimited")
        self.assertEqual(backend.calls[-1][2], {"total-memory-max": ""})

    def test_the_network_of_an_app_has_its_own_guard(self):
        backend, run = self.router("app", app=[{".id": "*1", "name": "web", "network-outgoing-access": False, "disabled": False}])
        run("app", "set", "web", "network-outgoing-access=yes")
        self.assertEqual(backend.calls, [("app/network", "set", {".id": "*1", "allow-outgoing-access": "true"})])

    def test_a_folder_waits_for_its_connection(self):
        backend, run = self.router("file/sync", file__sync=[])
        run("file/sync", "add", "remote-address=192.0.2.9", "mode=upload")
        self.assertEqual(backend.calls, [])
        self.assertIn("mode=upload", str(run("file/sync", "export")))

    def test_one_port_serves_a_lora_server_both_ways(self):
        backend, run = self.router("iot/lora/servers", iot__lora__servers=[])
        run("iot/lora/servers", "add", "name=s1", "address=192.168.1.9", "protocol=UDP", "up-port=1800")
        _, verb, attrs = backend.calls[-1]
        self.assertEqual((verb, attrs["protocol"], attrs["port"], attrs["up-port"]), ("add", "udp", "1800", "1800"))

    def test_mqtt_commands_take_the_name_of_a_broker(self):
        backend, run = self.router("iot/mqtt", iot__mqtt__brokers=[{".id": "*7", "name": "b1"}])
        run("iot/mqtt", "publish", "broker=b1", "topic=a", "message=b", "disconnect-after=yes")
        self.assertEqual(backend.calls, [("iot/mqtt/brokers", "publish", {".id": "*7", "topic": "a", "message": "b"}),
                                         ("iot/mqtt/brokers", "disconnect", {".id": "*7"})])
        run("iot/mqtt", "subscribe", "broker=b1", "topic=t")
        run("iot/mqtt", "unsubscribe", "broker=b1", "topic=t")
        self.assertEqual(backend.tables["iot/mqtt/subscriptions"], [])
        with self.assertRaisesRegex(engine.EngineError, "any value of broker"):
            run("iot/mqtt", "connect", "broker=other")

    def test_a_container_runs_in_the_background(self):
        backend, run = self.router("container", container=[self.container()])
        run("container", "run", "web", "detach", "cmd=/bin/sleep 5", "user=5")
        run("container", "run", "web", "detach=yes")
        self.assertEqual(backend.calls, [("container", "run", {".id": "*1", "cmd": "/bin/sleep 5", "user": "5"}), ("container", "run", {".id": "*1"})])
        for words in ((), ("detach=no",), ("tty", "detach"), ("cmd=/bin/sh",)):
            with self.subTest(words=words), self.assertRaisesRegex(engine.EngineError, "no terminal"):
                run("container", "run", "web", *words)

    def test_an_image_is_saved_and_never_downloaded(self):
        backend, run = self.router("container", container=[self.container()])
        run("container", "save", "web", "file=web.tar")
        self.assertEqual(backend.calls, [("container", "save", {".id": "*1", "file": "web.tar"})])
        for words, reason in ((("save", "web"), "argument.s. file"), (("save", "web", "commit", "file=web.tar"), "not what the container changed"),
                              (("save", "web", "file=web.tar", "name=a"), "not supported"), (("update", "web"), "does not download"),
                              (("update",), "argument.s. number")):
            with self.subTest(words=words), self.assertRaisesRegex(engine.EngineError, reason):
                run("container", *words)

    def test_the_state_of_a_synchronised_folder(self):
        _, run = self.router("file/sync", file__sync=[{".id": "*1", "mode": "push", "local-path": "a", "disabled": False, "status": "waiting", "comment": "x"},
                                                      {".id": "*2", "mode": "push", "local-path": "b", "disabled": True, "status": "waiting"}])
        self.assertEqual([line.rstrip() for line in str(run("file/sync", "monitor", "0", "once")).split("\n")], ["      ;;; x", "  status: waiting"])
        found = run("file/sync", "monitor", "0,1", "once", "as-value")
        self.assertEqual([(row.get("comment"), row["status"]) for row in found], [("x", "waiting"), (None, "disabled")])
        with self.assertRaisesRegex(engine.EngineError, "argument.s. numbers"):
            run("file/sync", "monitor", "once")
        with self.assertRaisesRegex(engine.EngineError, "file=a is not supported"):
            run("file/sync", "monitor", "0", "once", "file=a")

    def test_answers_without_the_hardware(self):
        _, run = self.router("interface/lte", "interface/lte/esim", "iot/bluetooth/connections", "iot/lora", "iot/modbus")
        for menu, words, reason in (("interface/lte", ("monitor", "0"), "no such item"), ("interface/lte", ("scan",), "argument.s. number"),
                                    ("interface/lte", ("at-chat", "0", "input=AT"), "no such item"),
                                    ("interface/lte/esim", ("esim-id",), "argument.s. interface"),
                                    ("interface/lte/esim", ("provision", "interface=lte1"), "any value of interface"),
                                    ("iot/bluetooth/connections", ("connect",), "no scanner is active"),
                                    ("iot/bluetooth/connections", ("read", "a"), "there is no connection"),
                                    ("iot/lora", ("send",), "no radio")):
            with self.subTest(menu=menu, words=words), self.assertRaisesRegex(engine.EngineError, reason):
                run(menu, *words)

    def test_new_messages_come_once(self):
        backend, run = self.router("iot/mqtt/subscriptions", iot__mqtt__subscriptions__data=[
            {".id": "*1", "time": "2026-12-24T10:00:00+00:00", "broker": "b", "topic": "t", "data": "one"}])
        asked = iter((True, True, True, True, False))
        found = []
        for row in run("iot/mqtt/subscriptions", "monitor-data", "interval=10ms").rows(lambda: next(asked, False)):
            found.append((row["topic"], row["data"]))
            backend.tables["iot/mqtt/subscriptions/data"] = [{".id": "*2", "time": "", "broker": "b", "topic": "t", "data": "two"}]
        self.assertEqual(found, [("t", "one"), ("t", "two")])

    def test_ip_type_auto_is_both_families(self):
        backend, run = self.router("interface/lte/apn", interface__lte__apn=[])
        run("interface/lte/apn", "add", "name=a", "apn=x.y")
        self.assertEqual(backend.calls[-1][2]["ip-type"], "ipv4v6")
        self.assertIn("ip-type=auto", str(run("interface/lte/apn", "print", "detail")))

    def test_every_menu_of_the_group_has_a_section(self):
        for name in extra.MENUS:
            with self.subTest(menu=name):
                self.assertIn(name, engine.menus())


class Beacons(Console):
    TAG = "15ff4f0901001234ff7f0080000a801a640100003f64"
    STATUS = "1116aafe20000b0c158000000064000003e9"

    def decode(self, data, *words):
        _, run = self.router("iot/bluetooth")
        return run("iot/bluetooth", "decode-ad", "data=" + data, *words)

    def shown(self, data):
        lines = []
        self.decode(data).show(lines.append, lambda: True)
        return [line.strip() for line in lines[0].splitlines()]

    def test_units_belong_to_the_console(self):
        tag = self.shown(self.TAG)
        self.assertEqual(tag[:10], ["type: mikrotik", "version: 1", "encrypted: no", "acc-x: 13.058g", "acc-y: -13.058g", "acc-z: 1.019g",
                                    "temperature: 26.5C", "uptime: 356s", "flags: reed-switch", "tilt"])
        self.assertEqual(tag[-1], "battery: 100%")
        self.assertIn("uptime: 100.1s", self.shown(self.STATUS))
        row = next(self.decode(self.STATUS).rows(lambda: True))
        self.assertEqual(row, {"type": "eddystone-tlm", "version": "0", "battery-voltage": "2.828", "temperature": "21.5", "packet-count": "100", "uptime": "100.1"})

    def test_a_script_gets_whole_numbers(self):
        found = self.decode(self.STATUS, "as-value").show(lambda text: self.fail(text), lambda: True)
        self.assertEqual({key: found[key] for key in ("battery-voltage", "temperature", "uptime")}, {"battery-voltage": 2828, "temperature": 21500, "uptime": 1001})
        found = self.decode(self.TAG, "as-value").show(lambda text: self.fail(text), lambda: True)
        self.assertEqual((found["acc-y"], found["encrypted"], found["flags"][:2]), (-13058, False, ["reed-switch", "tilt"]))

    def test_other_beacons(self):
        self.assertIn("uuid: 00010203-0405-0607-0809-0a0b0c0d0e0f", self.shown("1aff4c000215000102030405060708090a0b0c0d0e0f00010002c5"))
        self.assertIn("instance: 0a0b0c0d0e0f", self.shown("1516aafe00c5000102030405060708090a0b0c0d0e0f"))

    def test_data_that_is_no_beacon(self):
        for data, reason in (("", "data of an advertisement"), ("0g", "not hexadecimal"), ("020106", "no known beacon"), (self.TAG[:20], "no known beacon")):
            with self.subTest(data=data), self.assertRaisesRegex(engine.EngineError, reason):
                self.decode(data)
        with self.assertRaisesRegex(engine.EngineError, "key is not supported|key=.* is not supported") as refused:
            self.decode(self.TAG, "key=00112233")
        self.assertNotIn("00112233", str(refused.exception))


class Containers(unittest.TestCase):
    ROW = {".id": "*" + "A" * 16, "name": "web", "image": "a" * 64, **containers.DEFAULTS[containers.MAIN]}

    def data(self, **more):
        return {"schema": 1, "tables": {containers.MAIN: [{**self.ROW, **more}], containers.ENV: [], containers.MOUNTS: []}}

    def test_a_command_is_words_and_no_shell(self):
        self.assertEqual(containers._words("/bin/x 'a b' c"), ["/bin/x", "a b", "c"])
        for bad in ("", "'open", "a\nb", "x " * 70):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                containers._words(bad)

    def test_a_health_check_reaches_podman_as_words(self):
        for given, want in (("/bin/true", "CMD /bin/true"), ("/bin/x 0", json.dumps(["/bin/x", "0"])), ("CMD /bin/x 0", json.dumps(["/bin/x", "0"])),
                            ("CMD-SHELL test -f /a", json.dumps(["/bin/sh", "-c", "test -f /a"])), ("none", None)):
            with self.subTest(given=given):
                self.assertEqual(containers._test(given), want)
        for bad in ("CMD", "CMD-SHELL", "'/bin/x y'", "none now"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                containers._test(bad)

    def test_options(self):
        for key, value, want in (("user", "1000:100", "1000:100"), ("interface", "v1,v2", "v1,v2"), ("restart-interval", "10", 10),
                                 ("stop-on-unhealthy", "yes", True), ("stop-signal", "9-SIGKILL", "9")):
            with self.subTest(key=key):
                self.assertEqual(containers._option(key, value), want)
        for key, value in (("user", "0"), ("user", "root"), ("user", "1:0"), ("interface", "v1,v1"), ("interface", "a;b"),
                           ("healthcheck-interval", "1"), ("healthcheck-timeout", "61"), ("restart-interval", "-1")):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                containers._option(key, value)

    def test_variables_and_folders(self):
        clean = containers._normalize(containers.ENV, {"key": "Mixed_case", "value": ""})
        self.assertEqual(clean, {"key": "Mixed_case", "value": ""})
        self.assertEqual(containers._normalize(containers.MOUNTS, {"dst": "var/lib/x"}), {"dst": "/var/lib/x"})
        for key in ("PATH", "LD_PRELOAD", "a b"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                containers._normalize(containers.ENV, {"key": key})
        for dst in ("/proc", "/sys/x", "/dev", "/tmp/a", "/etc", "/run", "/a/../etc"):
            with self.subTest(dst=dst), self.assertRaises(ValueError):
                containers._normalize(containers.MOUNTS, {"dst": dst})

    def test_a_list_nobody_made_is_empty(self):
        containers.validate_settings(self.data(envlists="later", mountlists="later"))

    def test_shared_limits_are_numbers(self):
        containers.validate_settings({**self.data(), "totals": {"total-memory-max": 100}})
        for totals in ({"total-memory-max": "100"}, {"other": 1}, {"total-swap-max": -1}, []):
            with self.subTest(totals=totals), self.assertRaises(ValueError):
                containers.validate_settings({**self.data(), "totals": totals})

    def test_which_containers_are_watched(self):
        self.assertFalse(containers._watched(self.ROW))
        self.assertFalse(containers._watched({**self.ROW, "restart-interval": 5}))
        self.assertTrue(containers._watched({**self.ROW, "restart-interval": 5, "restart-policy": "always"}))
        self.assertTrue(containers._watched({**self.ROW, "healthcheck-cmd": "/bin/true"}))
        self.assertFalse(containers._watched({**self.ROW, "healthcheck-cmd": "none"}))

    def test_the_arguments_for_podman(self):
        plain = containers._switches({**self.ROW, "restart-policy": "on-failure", "restart-max-count": 3})
        self.assertIn("--no-healthcheck", plain)
        self.assertIn("--restart=on-failure:3", plain)
        own = containers._switches({**self.ROW, "restart-policy": "always", "restart-interval": 5, "healthcheck-cmd": "/bin/true"})
        self.assertIn("--health-cmd=CMD /bin/true", own)
        self.assertIn("--health-interval=disable", own)
        self.assertFalse([word for word in own if word.startswith("--restart") or word == "--no-healthcheck"])

    def test_which_containers_start_again(self):
        row = {**self.ROW, "restart-interval": 5}
        for policy, code, state, want in (("always", "0", {}, True), ("on-failure", "0", {}, False), ("on-failure", "1", {}, True),
                                          ("on-failure", "1", {"restarts": 2}, False), ("always", "137", {"held": True}, False)):
            with self.subTest(policy=policy, code=code, state=state), patch.object(containers, "_event"), \
                    patch.object(containers, "_podman", side_effect=lambda *args: code if args[0] == "container" else "") as podman:
                self.assertEqual(containers._again({**row, "restart-policy": policy, "restart-max-count": 2}, "cid", state), want)
                self.assertEqual(("start", "cid") in [call.args for call in podman.call_args_list], want)


class Backends(unittest.TestCase):
    def test_a_new_router_has_an_apn_profile_and_no_session(self):
        tables = lte.DB.empty()["tables"]
        lte.DB.validate_settings(lte.DB.empty())
        self.assertEqual([row["name"] for row in tables[lte.APN]], ["default"])
        self.assertEqual((tables[lte.SETTINGS][0]["mode"], tables[lte.SETTINGS][0]["apn-profile"]), ("off", "default"))

    def test_a_login_is_complete_before_it_is_used(self):
        profile = {"name": "a", "apn": "x.y", "authentication": "pap", "add-default-route": True, "default-route-distance": 2}
        lte._profile(profile)
        with self.assertRaises(ValueError):
            lte._credentials(profile)
        lte._credentials({**profile, "auth-operator": "00101", "user": "u", "password": "p"})
        with self.assertRaises(ValueError):
            lte._credentials({**profile, "auth-operator": "00101", "user": "u", "password": "p", "use-network-apn": True})

    def test_ranges_of_the_modbus_rules(self):
        self.assertEqual([str(part) for part in modbus._bounds({"ip-range": "192.0.2.0/24"})], ["192.0.2.0", "192.0.2.255"])
        self.assertEqual([str(part) for part in modbus._bounds({"ip-range": "192.0.2.4-192.0.2.9"})], ["192.0.2.4", "192.0.2.9"])
        for bad in ("192.0.2.9-192.0.2.4", "example", "2001:db8::/64"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                modbus._bounds({"ip-range": bad})

    def test_modbus_settings(self):
        tables = {modbus.BASE: [dict(modbus.DEFAULTS[modbus.BASE])], modbus.ACL: [
            {".id": "*1", "ip-range": "10.0.0.0/8", "allowed-function-codes": "3,16", **modbus.DEFAULTS[modbus.ACL]}]}
        modbus.validate(tables)
        for key, value in (("interframe-gap", 1001), ("tcp-port", 80)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                modbus.validate({**tables, modbus.BASE: [{**tables[modbus.BASE][0], key: value}]})
        tables[modbus.ACL][0]["allowed-function-codes"] = "0"
        with self.assertRaises(ValueError):
            modbus.validate(tables)

    def serve(self, answer):
        """A device that takes one request and answers it."""
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def work():
            peer, _ = listener.accept()
            with peer:
                self.request = peer.recv(300)
                peer.sendall(answer)
        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        return listener.getsockname()[1]

    def test_registers_of_another_device(self):
        port = self.serve(bytes.fromhex("0001 0000 0007 05 03 04 0102 fffe"))
        self.assertEqual(modbus.query("127.0.0.1", port, 5, 16, 2, 2), (0x102, 0xfffe))
        self.assertEqual(self.request, bytes.fromhex("0001 0000 0006 05 03 0010 0002"))
        for answer, reason in (("0001 0000 0003 05 83 02", "exception 2"), ("0001 0000 0005 05 03 02 0102", "not Modbus"), ("0002 0000 0007 05 03 04 0102 fffe", "not Modbus")):
            with self.subTest(answer=answer), self.assertRaisesRegex(ValueError, reason):
                modbus.query("127.0.0.1", self.serve(bytes.fromhex(answer)), 5, 16, 2, 2)

    def exchange(self, answer, function, data, **settings):
        device, port = os.openpty()
        self.addCleanup(os.close, device)
        self.addCleanup(os.close, port)
        tty.setraw(port)

        def work():
            self.request = os.read(device, 300)
            os.write(device, answer + modbus._crc(answer))
        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        with patch.object(modbus, "_serial") as serial:
            serial.return_value.__enter__.return_value = port
            serial.return_value.__exit__.return_value = False
            return modbus.exchange({**modbus.DEFAULTS[modbus.BASE], "hardware-port": "ttyS1", "disabled": True, "timeout": 1000, **settings}, 7, function, data)

    def test_a_request_over_the_serial_port(self):
        self.assertEqual(self.exchange(bytes.fromhex("0703020102"), 3, bytes.fromhex("00050001")), bytes.fromhex("020102"))
        self.assertEqual(self.request[:-2], bytes.fromhex("070300050001"))
        self.assertEqual(self.exchange(bytes.fromhex("0710000A0002"), 16, bytes.fromhex("000A000204 00010002")), bytes.fromhex("000A0002"))
        with self.assertRaisesRegex(ValueError, "exception 2"):
            self.exchange(bytes.fromhex("078602"), 6, bytes.fromhex("00050001"))

    def test_a_request_the_serial_port_does_not_get(self):
        plain = {**modbus.DEFAULTS[modbus.BASE], "hardware-port": "ttyS1", "disabled": True}
        with patch.object(modbus, "_serial", side_effect=AssertionError):
            for change, function, data, reason in (({"disabled": False}, 3, "00050001", "Disable it first"), ({"hardware-port": ""}, 3, "00050001", "Set hardware-port"),
                                                   ({}, 3, "0005", "how many to read"), ({}, 3, "0005007e", "how many to read"), ({}, 6, "00", "a value"),
                                                   ({}, 16, "000a00020400", "number of bytes"), ({}, 8, "00000000", "Choose function")):
                with self.subTest(function=function, data=data), self.assertRaisesRegex(ValueError, reason):
                    modbus.exchange({**plain, **change}, 7, function, bytes.fromhex(data))

    def test_the_dude_goes_to_a_file_and_back(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(dude.provider, "ETC", Path(folder)), \
                patch.object(dude.provider, "locked") as locked, patch.object(commands, "allowed") as allowed, \
                patch.object(shelf, "save") as save, patch.object(commands, "management_owner"):
            locked.return_value.__enter__.return_value = None
            locked.return_value.__exit__.return_value = False
            commands.dude_export({"backup-file": "net.conf"}, None)
            allowed.assert_called_once()
            name, data = save.call_args.args
            self.assertEqual((name, json.loads(data)["schema"]), ("net.conf", 1))
            dude.restore(data)
            self.assertEqual(dude.dump(), data)
            for bad in (b"no", b"[]", b'{"schema": 1, "tables": {}}'):
                with self.subTest(bad=bad), self.assertRaises((ValueError, KeyError)):
                    dude.restore(bad)
            # Another name would let those read it who may not read secrets.
            with self.assertRaisesRegex(engine.EngineError, "ends in .conf"):
                commands.dude_export({"backup-file": "net.txt"}, None)

    def test_a_lora_filter_may_have_no_range(self):
        self.assertEqual(lora._bounds(lora.JOIN, {"joineui-range": ""}), [])
        self.assertEqual(lora._bounds(lora.NET, {"netid-range": "00000a-00000f"}), [("00000A", "00000F")])
        with self.assertRaises(ValueError):
            lora._bounds(lora.NET, {"netid-range": "00000f-00000a"})


if __name__ == "__main__":
    unittest.main()
