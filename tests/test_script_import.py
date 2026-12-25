# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""An export of a whole router, read again by the script language."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sandbox  # noqa: E402,F401
import openros_config as config  # noqa: E402
import openros_engine as engine  # noqa: E402
import openros_engine_menus as menus  # noqa: E402
import openros_journal as journal  # noqa: E402
import openros_script as language  # noqa: E402
import openros_scripts as scripts  # noqa: E402

# A text with everything that an export writes in another way.
TEXT = 'a "b" \\ $c;[d]\n\t{e} ?=é, and more words, so that the line is broken'
SAMPLES = ("1", "5m", "192.0.2.1", "192.0.2.0/24", "02:00:00:00:00:01", "192.0.2.1-192.0.2.9", "2001:db8::1",
           "2001:db8::/64", "2026-12-24", "10:00:00", "7", "100", "1000", "lo")
# An export leaves secrets out, and an item of these menus is nothing without one. The clock is no configuration.
APART = ("system/ntp/key", "interface/wifi/security/multi-passphrase", "ip/socks/users", "routing/rip/keys", "system/clock")


def exported():
    menus = engine.menus()
    return [name for name in engine._exported if name not in engine._apart and name not in APART
            and "export" in menus[name]["verbs"] and not menus[name].get("export", {}).get("none")]


def sample(prop):
    """A value that a property does not have by itself."""
    if prop["k"] == "str" and not prop.get("w"):
        return TEXT
    for word in (*(prop.get("w") or ()), "yes", "no", *SAMPLES):
        try:
            value = engine.parse(prop, word)
        except ValueError:
            continue
        if value != prop.get("d", "false"):
            return value
    return None


def row(spec):
    # A property that depends on another one, or that an export never has, cannot come back. Nor can a dynamic item.
    names = [name for name in (spec["set"] if spec["single"] else spec["add"])
             if name not in spec.get("export", {}).get("never", ()) and "when" not in spec["props"][name] and name != "dynamic"]
    return {name: value for name in names if (value := sample(spec["props"][name])) is not None}


class Import(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # A store adds what only OpenROS has to its menu.
        stores = menus.stores()
        for name in stores:
            stores[name]

    def router(self, filled=False):
        """A router with a store in memory for every menu, with one item in each of them or with none."""
        stores = {}
        for name in exported():
            spec = engine.menus()[name]
            stores[name] = store = engine.Settings() if spec["single"] else engine.Memory()
            if filled and spec["single"]:
                store.items[""] = row(spec)
            elif filled and "add" in spec["verbs"]:
                store.add({**row(spec), **({"name": "lab list"} if name == "interface/list" else {})})
        return engine.Engine(stores, Path(self.enterContext(tempfile.TemporaryDirectory())) / "engine.json")

    def read(self, source, command, **controls):
        """Import a text as a file, and return what a console shows."""
        shown = []
        words = [name.replace("_", "-") + "=" + value for name, value in controls.items()]
        job = scripts.file_job("whole.rsc", scripts.import_options(["whole.rsc", *words])[1], source)
        self.failure = ""
        try:
            # The values of the items are made up: they name items that no menu has.
            with journal.quietly():
                language.run(job, command, {}, output=shown.append, console=True, max_steps=10**6)
        except language.ScriptError as exc:
            self.failure = str(exc)
        return shown

    def adapter(self, run):
        def command(words):
            return run(words)
        command.look, command.properties = scripts.look, scripts.properties
        return command

    def test_a_whole_router_comes_back(self):
        first = self.router(True)
        for mode in ([], ["terse"], ["verbose"]):
            text = first.export_text("", mode)
            self.assertGreater(text.count("\nadd ") + text.count(" add "), 250)
            second = self.router()
            command = self.adapter(second.command)
            with self.subTest(mode=mode, dry=True):
                shown = self.read(text, command, dry_run="yes", verbose="yes")
                self.assertEqual((self.failure, shown[-1]), ("", "No syntax errors found in the import file"))
                self.assertFalse(any(store.items for store in second.stores.values() if not isinstance(store, engine.Settings)))
            self.assertEqual(self.read(text, command), ["Script file loaded and executed successfully"], self.failure)
            for name, store in first.stores.items():
                found = list(second.stores[name].items.values())
                with self.subTest(mode=mode, menu=name):
                    self.assertEqual(len(found), len(store.items))
                    for wanted, item in zip(store.items.values(), found):
                        self.assertEqual({key: item.get(key) for key in wanted}, wanted)

    def test_what_an_export_is_made_of(self):
        said = []

        def record(words):
            said.append(words)
            return ["*1"] if "find" in words else None

        source = r'''# 2026-12-24 09:23:07 by RouterOS 7.24.8
# software id = AAAA-BBBB
#
/interface ethernet
set [ find default-name=ether1 ] auto-negotiation=no name=WAN

/ip hotspot profile
set [ find default=yes ] login-by=https
/ip firewall service-port
set ftp disabled=yes
# A comment between two commands
/port
set 0 baud-rate=9600 name=serial0
/routing bgp connection
add hold-time=30s input.allow-as=2 local.role=ebgp multihop=yes name=c \
    output.default-originate=always .redistribute=connected remote.address=\
    10.99.9.9 .as=65001
/caps-man channel
add comment="two \"words\" \\ \$x\r\n\t\?" !frequency name=\
    "a very long name that is broken in\
    to two parts"
/interface vlan add interface=ether1 name=v vlan-id=5
/ip firewall filter
add action=accept chain=input dst-address=!192.0.2.0/24 \
    src-address-list=!known
'''
        self.assertEqual(self.read(source, self.adapter(record)), ["Script file loaded and executed successfully"], self.failure)
        self.assertEqual([" ".join(words).replace("/ ", "/") for words in said], [
            "/interface ethernet find default-name=ether1", "/interface ethernet set *1 auto-negotiation=no name=WAN",
            "/ip hotspot profile find default=yes", "/ip hotspot profile set *1 login-by=https",
            "/ip firewall service-port set ftp disabled=yes", "/port set 0 baud-rate=9600 name=serial0",
            "/routing bgp connection add hold-time=30s input.allow-as=2 local.role=ebgp multihop=yes name=c "
            "output.default-originate=always .redistribute=connected remote.address=10.99.9.9 .as=65001",
            '/caps-man channel add comment=two "words" \\ $x\r\n\t? !frequency name=a very long name that is broken into two parts',
            "/interface vlan add interface=ether1 name=v vlan-id=5",
            "/ip firewall filter add action=accept chain=input dst-address=!192.0.2.0/24 src-address-list=!known"])

    def test_a_mistake_names_its_line(self):
        head = "# a comment\n/ip pool\nadd name=a ranges=192.0.2.1\nadd name=\\\n    b ranges=192.0.2.2\n"
        for line, said, kept in (
                ("add name=c ranges=nonsense", "Script Error: value of range expects range of ip addresses (/ip/pool/add (range); line 6)", 2),
                ("add name=c colour=red", "Script Error: bad parameter colour (line 6 column 22)", 2),
                ("add name=c ranges=192.0.2.3 comment=\"open", "Script Error: expected comment value (line 9 column 1)", 0),
                ("nonsense name=c", "Script Error: bad command name nonsense (line 6 column 1)", 2)):
            with self.subTest(line=line):
                router = self.router()
                shown = self.read(head + line + "\nadd name=d ranges=192.0.2.4\n", self.adapter(router.command))
                self.assertEqual((shown, len(router.stores["ip/pool"].items)), ([], kept))
                self.assertEqual(self.failure, said)

    def test_a_long_file_is_no_mistake(self):
        shown = self.read("# a comment that says a little more\n" * 9000 + ":put done", self.adapter(self.router().command))
        self.assertEqual((self.failure, shown[0]), ("", "done"))


class Plain(unittest.TestCase):
    """A file with nothing but settings may name every menu, not only those of an older export."""
    WHOLE = ("/system clock set time-zone-name=UTC", "/interface ethernet set ether1 comment=\"WAN - uplink\"",
             "# a note\n/ip address\nadd address=192.0.2.1/24 \\\n    interface=ether1\n/system identity\nset name=lab",
             "\ufeff/ip service set www-ssl disabled=no\r\n/tool graphing interface add interface=all\r\n",
             "/ip firewall filter set 0 comment=x", "/ip firewall filter remove [find comment=x]")
    OTHER = ("/system reboot", "/system identity set name=x\n/system shutdown", "/no such menu add x=1",
             "/system clock print", ":put 1", "/system identity set name=[/system reboot]", "/bin/sh -c reboot", "rm -rf x=1", "", "# only a note")

    def test_only_settings_count(self):
        for source in self.WHOLE:
            self.assertTrue(config.changes_settings(source), source)
        for source in self.OTHER:
            self.assertFalse(config.changes_settings(source), source)

    def test_the_command_engine_runs_what_an_older_export_does_not_have(self):
        ran = []
        with patch.object(config, "_legacy_source", lambda path: self.source), patch("openros_files.read", lambda menu: []), \
                patch.object(scripts, "evaluate", lambda job: ran.append((str(job), job.file_import.dry))):
            self.source = "/system identity set name=lab\n/system clock set time-zone-name=UTC\n"
            config._import(["file-name=clock.rsc"])
            config._import(["file-name=clock.rsc", "dry-run"])
            self.assertEqual(ran, [(self.source, False), (self.source, True)])
            for self.source in ("/system identity set name=x\n/system reboot\n", "/system identity set name=x\n/no such menu add x=1\n"):
                with self.assertRaisesRegex(ValueError, "line 2: unsupported configuration statement"):
                    config._import(["file-name=clock.rsc"])
        self.assertEqual(len(ran), 2)


if __name__ == "__main__":
    unittest.main()
