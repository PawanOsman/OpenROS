# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The menus of the command engine that an OpenROS section serves by the names both have."""
from contextlib import contextmanager
from pathlib import Path
import re
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rootfs/usr/local/bin"))
import openros_engine as engine
import openros_engine_sections as sections
import openros_script as language


def field(key, **more):
    return {"key": key, "ro": False, "required": False, "secret": False, **more}


class Backend:
    """A section that keeps its rows in memory."""

    def __init__(self, path, fields, rows, actions=("add", "set", "remove")):
        self.page = {"path": path, "fields": fields, "actions": list(actions)}
        self.rows, self.calls = [dict(row) for row in rows], []

    def rows_for(self, base):
        return [dict(row) for row in self.rows]

    def change(self, base, verb, attrs):
        self.calls.append((verb, dict(attrs)))
        ident = attrs.pop(".id", None)
        if verb == "add":
            self.rows.append({".id": f"*{len(self.rows) + 1:X}", **attrs})
            return {}
        chosen = [row for row in self.rows if ident is None or row[".id"] == ident]
        if verb == "remove":
            self.rows = [row for row in self.rows if row not in chosen]
        for row in chosen:
            if verb in ("enable", "disable"):
                row["disabled"] = verb == "disable"
            elif verb == "set":
                row.update(attrs)
        return {}


class Sections(unittest.TestCase):
    def router(self, name, backend, spec=None):
        """An engine whose menu is served by a backend. The model is copied, since a store may add properties to it."""
        model = {**engine.menus()}
        model[name] = {**model[name], "props": {**model[name]["props"]}, "order": [*model[name]["order"]],
                       **{verb: [*model[name].get(verb, ())] for verb in ("add", "set")}, **(spec or {})}
        for where in (engine, sections):
            mock = patch.object(where, "menus", return_value=model)
            mock.start()
            self.addCleanup(mock.stop)
        mock = patch.object(sections, "management", return_value=backend)
        mock.start()
        self.addCleanup(mock.stop)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        store = sections.Section(name, model[name], backend.page)
        machine = engine.Engine({name: store}, path=Path(folder.name) / "engine.json", version="RouterOS 7.24.8")
        return lambda line: machine.command([*name.split("/"), *line.split()])

    def settings(self, fields, row, spec=None):
        backend = Backend("tool/graphing", fields, [row], ("set",))
        return backend, self.router("tool/graphing", backend, spec)

    def test_names_meet(self):
        pairs = sections.joined(["disabled", "channel.band", "channel.width", "security.x", "configuration.x", "mode"],
                                {"enabled", "channel-band", "width", "x", "ap-mode"}, [("mode", "ap-mode")])
        self.assertEqual(pairs, {"mode": "ap-mode", "disabled": "!enabled", "channel.band": "channel-band",
                                 "channel.width": "width"})

    def test_values_take_the_spelling_of_the_reference(self):
        for prop, value, want in (({"k": "bool"}, True, "true"), ({"k": "bool"}, "no", "false"), ({"k": "str"}, False, "no"),
                                  ({"k": "num"}, 7, "7"), ({"k": "str"}, ["a", "b"], "a,b"), ({"k": "str"}, "", None),
                                  ({"k": "str"}, {"a": 1}, None), ({"k": "enum", "w": ["on"]}, "other", "other")):
            with self.subTest(prop=prop, value=value):
                self.assertEqual(sections.plain(prop, value), want)

    def test_settings_go_to_the_backend_and_come_back(self):
        backend, run = self.settings([field("store-every"), field("page-refresh")], {"store-every": "5min", "page-refresh": 300})
        self.assertRegex(run("print"), r"store-every: 5min")
        self.assertIsNone(run("set store-every=hour"))
        self.assertEqual(backend.calls, [("set", {"store-every": "hour"})])
        self.assertRegex(run("print"), r"store-every: hour")

    def test_a_property_no_backend_has_keeps_its_usual_value(self):
        backend, run = self.settings([field("store-every")], {"store-every": "5min"})
        self.assertRegex(run("print"), r"page-refresh: 300")
        run("set page-refresh=300")
        with self.assertRaisesRegex(engine.EngineError, "page-refresh=60 is not supported"):
            run("set page-refresh=60")
        self.assertEqual([verb for verb, _ in backend.calls if _], [])

    def test_a_secret_is_taken_and_never_listed(self):
        backend, run = self.settings([field("store-every"), field("token", secret=True)], {"store-every": "5min", "token": "x1y2"})
        run("set token=fresh")
        self.assertEqual(backend.rows[0]["token"], "fresh")
        for line in ("print", "export", "export verbose"):
            self.assertNotIn("token", str(run(line)))

    def test_a_setting_of_openros_is_listed_when_it_is_not_as_it_was(self):
        backend, run = self.settings([field("store-every"), field("disk-limit")], {"store-every": "5min", "disk-limit": "10"},
                                     {"own": {"disk-limit": "10"}})
        self.assertNotIn("disk-limit", run("print"))
        run("set disk-limit=20")
        self.assertRegex(run("print"), r"disk-limit: 20")

    def items(self, **more):
        backend = Backend("ip/dhcp-server/network", [field("address", required=True), field("gateway"), field("comment")],
                          [{".id": "*A", "address": "192.0.2.0/24", "gateway": "192.0.2.1"}], **more)
        return backend, self.router("ip/dhcp-server/network", backend)

    def test_items_keep_the_number_of_the_engine(self):
        backend, run = self.items()
        self.assertEqual([(row[".id"], row["address"]) for row in run("print as-value")] if not isinstance(run("print as-value"), str)
                         else re.findall(r"\.id=(\*\w+);address=([0-9./]+)", run("print as-value")), [("*1", "192.0.2.0/24")])
        run("add address=198.51.100.0/24 gateway=198.51.100.1")
        self.assertEqual(backend.calls[-1], ("add", {"address": "198.51.100.0/24", "gateway": "198.51.100.1"}))
        run("remove 0")
        self.assertEqual([row["address"] for row in backend.rows], ["198.51.100.0/24"])

    def test_the_backend_checks_a_value_whose_kind_was_guessed(self):
        # The kind of the address was read off one listing. The backend decides about any other form.
        backend, run = self.items()
        run("add address=192.0.2.0-192.0.2.9")
        self.assertEqual(backend.rows[-1]["address"], "192.0.2.0-192.0.2.9")
        # A word that the reference refuses for certain does not get there.
        with self.assertRaisesRegex(ValueError, "^invalid value for argument address$"):
            run("add address=clients")

    def test_an_item_that_lacks_a_value_waits_for_it(self):
        backend, run = self.items()
        ident = run("add gateway=198.51.100.1")
        self.assertEqual((len(backend.rows), backend.calls), (1, []))
        self.assertIn("198.51.100.1", str(run("print detail")))
        self.assertIn("add gateway=198.51.100.1", str(run("export")))
        with self.assertRaisesRegex(engine.EngineError, "domain=x is not supported"):
            run(f"set {ident} domain=x")
        run(f"set {ident} comment=later")
        run(f"set {ident} address=198.51.100.0/24")
        self.assertEqual(backend.calls, [("add", {"address": "198.51.100.0/24", "gateway": "198.51.100.1",
                                                  "comment": "later"})])
        # The item keeps its number and its comment.
        listed = str(run("print show-ids"))
        self.assertRegex(listed, rf"(?s)later.*{re.escape(str(ident))} +198\.51\.100\.0/24")
        ident = run("add gateway=203.0.113.1")
        run(f"remove {ident}")
        self.assertNotIn("203.0.113.1", str(run("print detail")))
        self.assertEqual(len(backend.rows), 2)

    def test_a_change_may_read_other_menus(self):
        router = None

        class Reading(engine.Memory):
            def set(self, *args):
                seen.append([row["name"] for row in router.table("ip/pool", True)])
                return super().set(*args)

        seen, folder = [], Path(self.enterContext(tempfile.TemporaryDirectory()))
        router = engine.Engine({"system/identity": Reading([{"name": "a"}]), "ip/pool": engine.Memory([{"name": "p", "ranges": "192.0.2.1"}])},
                               folder / "engine.json")
        done = threading.Thread(target=router.command, args=(["system", "identity", "set", "name=b"],), daemon=True)
        done.start()
        done.join(10)
        self.assertFalse(done.is_alive(), "the change waits for its own lock")
        self.assertEqual(seen, [["p"]])
        self.assertEqual(router.command(["ip", "pool", "get", "p", "name"]), "p")

    def test_numbers_with_a_unit(self):
        for unit, value, want in (("KiB", "2M", "2048"), ("KiB", "7KiB", "7"), ("KiB", "7", "7"), ("B", "5k", "5000"), ("B", "10M", "10000000"),
                                  ("B", "2G", "2000000000"), ("B", "5000B", "5000"), ("B", "1KiB", "1024"), ("bps", "3M", "3000000"), ("ms", "40ms", "40")):
            self.assertEqual(engine.parse({"k": "num", "u": unit}, value), want, value + " in " + unit)
        for prop, value in (({"k": "num"}, "5k"), ({"k": "num", "u": "KiB"}, "5B"), ({"k": "num", "u": "ms"}, "5k"), ({"k": "num", "u": "B"}, "5T")):
            with self.subTest(value=value), self.assertRaises(engine.EngineError):
                engine.parse(prop, value)

    def test_a_group_of_names_is_written_once(self):
        words = ["name=a", "channel.band=x", "channel.width=20mhz", "security.wps=disable", "!security.pmf", "ssid=y", "security.ft=no",
                 "bcast.l1.priority=7", "bcast.l1.metric=1", "bcast.l2.metric=2", "ptp", "ptp.metric=3"]
        short = ["name=a", "channel.band=x", ".width=20mhz", "security.wps=disable", "!.pmf", "ssid=y", "security.ft=no",
                 "bcast.l1.priority=7", ".metric=1", "bcast.l2.metric=2", "ptp", "ptp.metric=3"]
        self.assertEqual(list(engine.shortened(words)), short)
        names = [word.lstrip("!").partition("=")[0] for word in words]
        spec = {"args": {"add": names}, "props": dict.fromkeys(names, {"k": "str"})}
        self.assertEqual(engine.Engine.spelled(spec, "add", short), words)
        with self.assertRaisesRegex(engine.EngineError, "bad parameter .band"):
            engine.Engine.spelled(spec, "add", ["name=a", ".band=x"])

    def test_missing_values_are_all_named(self):
        import openros_management
        with self.assertRaises(engine.EngineError) as caught:
            engine.Engine({"interface/vlan": engine.Memory([])}, Path(self.enterContext(tempfile.TemporaryDirectory())) / "engine.json").command(["interface", "vlan", "add"])
        self.assertEqual(str(caught.exception), "missing value(s) of argument(s) vlan-id interface")
        for text, want in ((str(caught.exception), "missing =vlan-id="), ("missing value(s) of argument(s) numbers", "missing =.id="),
                           ("bad parameter x", "unknown parameter x"), ("no such item", "no such item")):
            self.assertEqual(openros_management.refusal(ValueError(text)), want)

    def test_a_script_reads_a_share_in_parts(self):
        prop = engine.menus()["tool/netwatch"]["props"]["loss-percent"]
        self.assertEqual([engine.typed(prop, value) for value in ("33.3", "0", "100", "", None)], [333, 0, 1000, "", None])
        self.assertEqual(engine.typed({"k": "num", "u": "%"}, "33"), 33)

    def test_an_address_of_one_host_is_exported_without_its_mask(self):
        router = engine.Engine({"ip/address": engine.Memory([{"address": "192.0.2.9/32", "network": "192.0.2.9", "interface": "lo"},
                                                             {"address": "192.0.2.10/24", "network": "192.0.2.0", "interface": "lo"}])},
                               Path(self.enterContext(tempfile.TemporaryDirectory())) / "engine.json")
        text = str(router.command(["ip", "address", "export"]))
        self.assertIn("add address=192.0.2.9 interface=lo network=192.0.2.9", text)
        self.assertIn("add address=192.0.2.10/24 ", text)
        self.assertIn("address=192.0.2.9/32 ", str(router.command(["ip", "address", "export", "verbose"])))

    def test_a_whole_export(self):
        router = engine.Engine({"ip/dhcp-server": engine.Memory([{"name": "d", "interface": "lo", "address-pool": "p"}]),
                                "ip/pool": engine.Memory([{"name": "p", "ranges": "192.0.2.1"}]), "user": engine.Memory([{"name": "lab", "group": "full"}])},
                               Path(self.enterContext(tempfile.TemporaryDirectory())) / "engine.json")
        self.assertEqual(engine.follow(["export", "terse"]), ("", "export", ["terse"]))
        text = str(router.command(["export"]))
        # The accounts are left out, as on the reference. An export of the menu has them.
        self.assertNotIn("/user", text)
        self.assertIn("add name=p ranges=192.0.2.1", text)
        self.assertIn("name=lab", str(router.command(["user", "export"])))

    def test_an_export_makes_an_item_before_it_names_it(self):
        stores = {"interface/vlan": engine.Memory([{"name": "v2", "interface": "b1", "vlan-id": "6", ".about": "no\nlink"}]),
                  "interface/bridge": engine.Memory([{"name": "b1"}]), "ip/pool": engine.Memory([{"name": "p", "ranges": "192.0.2.1", "comment": "b1"}]),
                  "interface/list": engine.Memory([{"name": "l"}]), "interface/list/member": engine.Memory([{"list": "l", "interface": "v2"}])}
        router = engine.Engine(stores, Path(self.enterContext(tempfile.TemporaryDirectory())) / "engine.json")
        lines = str(router.command(["export"])).split("\n")
        self.assertEqual([line for line in lines if line.startswith("/")],
                         ["/interface bridge", "/interface vlan", "/interface list", "/ip pool", "/interface list member"])
        # What the router says about an item is a remark, which an import skips.
        self.assertEqual(lines[lines.index("/interface vlan") + 1:][:2], ["# no link", "add interface=b1 name=v2 vlan-id=6"])
        # A port that gets another name comes before what stands on it, and a list every router has does not.
        parts = {"v": [("add", ["interface=WAN", "name=v", "list=all"], "")], "l": [("set [ find name=all ]", ["name=all"], "")],
                 "e": [("set [ find default-name=ether1 ]", ["name=WAN"], "")]}
        self.assertEqual(list(engine.Engine.needed_first(parts)), ["e", "v", "l"])
        # Two menus that name each other keep their places.
        both = {"a": [("add", ["name=x", "to=y"], "")], "b": [("add", ["name=y", "to=x"], "")], "c": [("add", ["name=z", "on=y%z"], "")]}
        self.assertEqual(list(engine.Engine.needed_first(both)), ["b", "a", "c"])

    def test_a_value_that_is_there_already_is_no_change(self):
        class Strict(engine.Memory):
            def set(self, key, values, given):
                asked.append(sorted(given))
                return super().set(key, values, given)
        asked = []
        router = engine.Engine({"interface/list": Strict([{"name": "all", "comment": "every one", "builtin": "true"}, {"name": "l", "comment": "mine"}])},
                               Path(self.enterContext(tempfile.TemporaryDirectory())) / "engine.json")
        # An export with all values goes back in, also where the router owns the item.
        router.command(["interface", "list", "set", "all", "name=all", "comment=every one"])
        router.command(["interface", "list", "set", "l", "name=l", "comment=mine"])
        self.assertEqual(asked, [])
        router.command(["interface", "list", "set", "l", "name=l", "comment=other"])
        self.assertEqual(asked, [["comment"]])
        with self.assertRaisesRegex(ValueError, "built-in"):
            router.command(["interface", "list", "set", "all", "comment=other"])

    def test_a_refusal_repeats_no_secret(self):
        for key in ("password", "ipsec-secret", "ppk-secret", "private-key", "security.passphrase", "static-key-0", "trap-community", "sim-pin"):
            self.assertEqual(str(engine.unsupported(key, "hidden")), f"{key} is not supported by OpenROS yet")
        for key in ("key-size", "password-authentication", "enc-key-size", "host-key-type", "pinned"):
            self.assertEqual(str(engine.unsupported(key, "x")), f"{key}=x is not supported by OpenROS yet")

    def test_an_item_that_waits_lists_no_secret_and_keeps_it(self):
        backend = Backend("radius", [field("address", required=True), field("secret", secret=True), field("timeout")], [])
        run = self.router("radius", backend, {"required": []})
        ident = run("add secret=Lab-value-1 timeout=2s")
        for line in ("print detail", "print terse", "print value-list", "print as-value", "export", "export verbose", f"get {ident}"):
            self.assertNotIn("Lab-value-1", str(run(line)), line)
        # Another change and the value it waits for must not lose what is not listed.
        run(f"set {ident} timeout=3s")
        run(f"set {ident} address=192.0.2.9")
        self.assertEqual(backend.calls, [("add", {"address": "192.0.2.9", "secret": "Lab-value-1", "timeout": "3s"})])
        self.assertNotIn("Lab-value-1", str(run("export verbose")))

    def test_a_backend_that_refuses_leaves_everything_as_it_was(self):
        backend, run = self.items()
        backend.change = lambda *args: (_ for _ in ()).throw(ValueError("the network overlaps"))
        with self.assertRaisesRegex(ValueError, "the network overlaps"):
            run("add address=198.51.100.0/24")
        self.assertEqual(len(backend.rows), 1)

    def test_items_the_backend_makes_have_numbers_of_their_own(self):
        backend, run = self.items()
        backend.rows[0]["dynamic"] = True
        self.assertIn("*4000000A", str(run("print show-ids")))
        backend, run = self.items(actions=())
        self.assertIn("*A", str(run("print show-ids")))
        with self.assertRaisesRegex(engine.EngineError, "takes no new items"):
            run("add")

    def test_a_menu_without_a_backend(self):
        store = sections.Absent("tool/graphing", engine.menus()["tool/graphing"])
        self.assertEqual(store.rows(), [{"_key": ""}])
        store = sections.Absent("ip/dhcp-server/network", engine.menus()["ip/dhcp-server/network"])
        self.assertEqual(store.rows(), [])
        self.assertRaisesRegex(engine.EngineError, "not available", store.add, {})

    def test_every_menu_has_a_group_at_most(self):
        # A path in the table that no menu has would silently leave a group without its stores.
        names = engine.menus()
        for path, group in sections.PARTS.items():
            with self.subTest(path=path):
                self.assertTrue(any((name + "/").startswith(path + "/") for name in names), path)
                self.assertTrue(re.fullmatch(r"[a-z]+", group))

    def test_a_group_serves_its_menu(self):
        mark = object()
        with patch.dict(sections._parts, {"tools": {"tool/graphing": mark}}):
            self.assertIs(sections.store("tool/graphing"), mark)
        broken = types.SimpleNamespace(import_module=lambda name: (_ for _ in ()).throw(ModuleNotFoundError("x", name="other")))
        with patch.dict(sections._parts, clear=True), patch.object(sections, "importlib", broken):
            # Only the absence of the group's own module means that it has none.
            self.assertRaises(ModuleNotFoundError, sections.part, "tool/graphing")


class Count(language.Running):
    """A command that finds a number every time it is asked."""

    def __init__(self, values):
        self.last = int(values.get("count", 1 << 30))

    def rows(self, alive):
        for number in range(self.last):
            if not alive():
                return
            yield {"seq": number, "odd": number % 2 == 1}

    def show(self, put, alive):
        found = [row["seq"] for row in self.rows(alive)]
        put("\n".join(map(str, found)))
        return len(found)


class Commands(unittest.TestCase):
    """The table COMMANDS of the module of a group."""

    def setUp(self):
        self.calls = []

        def note(name):
            return lambda values, rows: self.calls.append((name, values, rows))

        table = {"": {"ping": (lambda values, rows: Count(values), ("address",), ("address", "count", "as-value"))},
                 "tool": {"wol": (note("wol"), ("interface",), ("interface", "mac", "as-value"))},
                 "tool/graphing": {"clear": (note("table"), (), ("numbers",)), "shake": (note("shake"), ("numbers",), ("numbers", "hard"))}}
        for mock in (patch.object(sections, "module", lambda title: types.SimpleNamespace(COMMANDS=table) if title == "tools" else None),):
            mock.start()
            self.addCleanup(mock.stop)
        store = types.SimpleNamespace(commands={"clear": (note("store"), (), ("numbers",))}, engine=None)
        self.router = engine.Engine({"tool/graphing": store}, Path(tempfile.mkdtemp()) / "engine.json")
        mock = patch.object(engine, "live", return_value=self.router)
        mock.start()
        self.addCleanup(mock.stop)

    def test_a_menu_without_rows_has_commands(self):
        self.router.command(["/tool", "wol", "ether1", "mac=02:00:00:00:00:01", "as-value"])
        self.assertEqual(self.calls, [("wol", {"interface": "ether1", "mac": "02:00:00:00:00:01", "as-value": "yes"}, None)])
        for words, said in ((["/tool", "wol", "ether1", "colour=red"], "bad parameter colour"),
                            (["/tool", "wol", "ether1", "ether2"], "bad parameter ether2")):
            with self.subTest(words=words), self.assertRaisesRegex(engine.EngineError, said):
                self.router.command(words)

    def test_a_command_asks_safe_mode(self):
        import openros_safemode as safe
        asked = []

        @contextmanager
        def guard(words):
            asked.append(words)
            raise ValueError("Command is not supported in Safe Mode")
            yield

        self.router.permit = lambda: None
        with patch.object(safe, "guard", guard):
            with self.assertRaisesRegex(ValueError, "not supported in Safe Mode"):
                self.router.command(["/tool", "wol", "ether1"])
            self.assertEqual((self.calls, asked), ([], [["tool", "wol", "ether1"]]))
            # What only looks at the router is not held up.
            self.assertIsInstance(self.router.command(["/ping", "192.0.2.1"]), language.Running)

    def test_the_store_comes_first(self):
        self.assertEqual(set(engine.commands("tool/graphing")), {"clear", "shake"})
        self.router.commands("tool/graphing")["clear"][0]({}, None)
        self.assertEqual(self.calls, [("store", {}, None)])

    def test_the_root_menu_has_ping(self):
        for line in ("/ping 192.0.2.1", "/ping 192.0.2.1 count=1", "/pin 192.0.2.1"):
            self.assertEqual(engine.split(line.split())[:2], ("", "ping"), line)
        self.assertTrue(engine.routes("ping 192.0.2.1"))
        # A command nobody made is left to whoever else has it.
        self.assertIsNone(engine.split(["/tool", "torch", "ether1"]))

    def test_a_menu_of_openros_keeps_its_path(self):
        self.assertIsNone(engine.split(["/tool", "wol", "print"]))
        self.assertIsNone(engine.split(["/tool/wol/wake-on-lan", "mac-address=02:00:00:00:00:01"]))

    def test_a_lasting_command_starts_with_its_caller(self):
        found = self.router.command(["/ping", "192.0.2.1", "count=2"])
        self.assertIsInstance(found, language.Running)
        said = []
        self.assertEqual(language.run(":return [/ping 192.0.2.1 count=2]", self.router.command, output=said.append, console=True), 2)
        # A console also shows what :return gives.
        self.assertEqual(said, ["0\n1", "2"])
        # A script without a console shows nothing, and ends at its own limit.
        said.clear()
        self.assertEqual(language.run(":return [/ping 192.0.2.1 count=2]", self.router.command, output=said.append), 2)
        self.assertEqual(said, [])
        with self.assertRaisesRegex(ValueError, "limit"):
            language.run("/ping 192.0.2.1", self.router.command, output=said.append, max_seconds=.05)

    def test_the_interfaces_get_rows(self):
        import openros_management as management

        def ask(attrs, **more):
            rows, changed = management.execute("/ping", {"address": "192.0.2.1", **attrs}, reference=True, **more)
            self.assertIsNone(changed)
            return list(rows)

        self.assertTrue(management.extra("/tool/wol") and management.extra("ping") and not management.extra("tool/torch"))
        self.assertEqual(ask({"count": 2}), [{"seq": "0", "odd": "false"}, {"seq": "1", "odd": "true"}])
        self.assertEqual(ask({"count": 1, ".proplist": "seq"}), [{"seq": "0"}])
        with patch.object(management, "REQUEST_TIME", .05), self.assertRaisesRegex(management.ApiError, "Session closed"):
            ask({})
        left = iter([False] * 3 + [True] * 2)
        self.assertEqual(len(ask({}, stopped=lambda: next(left))), 3)
        with self.assertRaisesRegex(management.ApiError, "unknown parameter colour"):
            ask({"colour": "red"})
        # Rows do not come over a connection anybody can read where the menu asks for one nobody can.
        with self.assertRaisesRegex(management.ApiError, "encrypted"):
            management.execute("tool/wol", {"interface": "ether1"}, reference=True)

    def test_the_right_to_test(self):
        import openros_scripts as scripts
        with self.assertRaisesRegex(ValueError, "policy denies testing"):
            scripts._engine(["/ping", "192.0.2.1"], [], "read,write")
        self.assertIsInstance(scripts._engine(["/ping", "192.0.2.1"], [], "read,test"), language.Running)


if __name__ == "__main__":
    unittest.main()
