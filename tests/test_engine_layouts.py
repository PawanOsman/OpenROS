# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Every menu, given the items a new reference router has, must list and export them as that router does.

The rows are the recorded ones, so this tests how the engine draws a menu and not what an OpenROS backend holds.
"""
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "rootfs/usr/local/bin"))
import openros_engine as engine

STATE = json.loads((HERE.parent / "docs/reference/state-7.24.8.json").read_text(encoding="utf-8"))["menus"]
# What two linked routers at work listed: tools/reference_live.py. A + stands for items of more kinds, some of them disabled.
LIVE = json.loads((HERE.parent / "docs/reference/live-7.24.8.json").read_text(encoding="utf-8"))["menus"]
# Why a listing or an export is not the recorded one. An entry that no longer differs fails the test.
NOTICE = "the reference adds a notice of its own, whose text is not copied"
OTHER = "the listing shows values that the recorded rows do not have"
NAMED = "the fixed items are named by the menu's own store"
LISTINGS = {
    "interface/pptp-server/server": NOTICE, "iot/wiliot/options": "a property shown twice",
    "iot/wiliot/servers": NOTICE, "ip/cloud": NOTICE, "ip/cloud/advanced": NOTICE, "system/license": OTHER, "system/package/local-update/mirror": OTHER,
    "system/resource/irq": OTHER, "tool/traffic-generator/stats/latency-distribution": OTHER, "system/package/update": NOTICE, "system/regulatory": NOTICE,
}
# A new OpenROS has another value here than a new RouterOS, on purpose.
OWN = {"system/clock": "there is no service to ask for the time zone", "user/settings": "a password has a shortest length",
       "certificate/settings": "lists that are lost with a restart cannot be enforced"}
EXPORTS = {"iot/wiliot": "a property written twice", "iot/wiliot/options": "a property written twice", "ip/service": NAMED,
           "system/console": NAMED}
CUT = "the reference cuts one more heading although the table fits"
TWICE = "a property shown twice"
WORKING = {
    "certificate": {"print": CUT}, "interface/veth": {"print": CUT}, "interface/vrrp": {"print": CUT}, "ipv6/firewall/connection": {"print": CUT},
    "interface/bridge/port": {"print": CUT, "detail": "a value that the REST interface calls false"},
    "ip/ipsec/active-peers": {"detail": TWICE}, "ipv6/dhcp-client": {"detail": TWICE},
    "mpls/forwarding-table": dict.fromkeys(("print", "detail"), "two properties of one name"),
    "mpls/ldp": {"print": "room for a second letter"}, "mpls/ldp/accept-filter": {"print": "room for a second letter"},
    "routing/stats/memory": dict.fromkeys(("print", "detail"), "two rows with the same names, in either order"),
    "tool/sniffer/host": dict.fromkeys(("print", "detail"), "an item without a number"),
}


def store(name, recorded=None):
    rows = []
    for row in (STATE.get(name, {}).get("rows") if recorded is None else recorded) or []:
        rows.append({key: value for key, value in row.items() if key != ".id"})
        if ".id" in row:
            rows[-1]["_id"] = row[".id"]
    if engine.menus()[name]["single"]:
        return engine.Settings(rows[0] if rows else {})
    return engine.Memory(rows)


def text(value):
    """Without line endings, trailing spaces and the comment an export starts with, as the recording is kept."""
    lines = (line.rstrip() for line in value.replace("\r", "").split("\n"))
    return "\n".join(line for line in lines if not line.startswith("#")).strip("\n")


class Layouts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.machine = engine.Engine({name: store(name) for name in engine.menus()}, path=Path(folder.name) / "engine.json",
                                    version="RouterOS 7.24.8")

    def compare(self, kind, words, known):
        checked = 0
        for name, recorded in STATE.items():
            if recorded.get(kind) is None or "<varies>" in recorded[kind]:
                continue
            checked += 1
            with self.subTest(menu=name):
                same = text(str(self.machine.command([*name.split("/"), *words]))) == recorded[kind]
                if name in known:
                    self.assertFalse(same, "no longer differs: " + known[name])
                else:
                    self.assertEqual(text(str(self.machine.command([*name.split("/"), *words]))), recorded[kind])
        self.assertGreater(checked, 380)

    def test_listings(self):
        self.compare("print", ["print"], LISTINGS)

    def test_listings_of_working_routers(self):
        same, unlike = 0, {(name, kind) for name, kinds in WORKING.items() for kind in kinds}
        for router in ("a", "b", "a+", "b+"):
            with tempfile.TemporaryDirectory() as folder:
                machine = engine.Engine({name: store(name, LIVE.get(name, {}).get(router, {}).get("rows", [])) for name in engine.menus()},
                                        path=Path(folder) / "engine.json", version="RouterOS 7.24.8")
                for name, found in LIVE.items():
                    for kind in ("print", "detail"):
                        # A listing that never came out the same twice does not go with its rows.
                        if router not in found or found[router].get("moving"):
                            continue
                        wanted = text(found[router][kind])
                        shown = text(str(machine.command([*name.split("/"), "print", *(["detail"] if kind == "detail" else [])])))
                        if name in WORKING and kind in WORKING[name]:
                            unlike -= {(name, kind)} if shown != wanted else set()
                            continue
                        same += 1
                        with self.subTest(menu=name, router=router, kind=kind):
                            self.assertEqual(shown, wanted)
        self.assertEqual(unlike, set(), "no longer differs")
        self.assertGreater(same, 680)

    def test_exports(self):
        self.compare("export", ["export", "verbose"], EXPORTS)

    def test_a_new_router_exports_nothing_but_what_it_adds(self):
        # What a new router has is no change, so a compact export has no line for it.
        for name, spec in engine.menus().items():
            if name not in OWN and spec.get("loose") and (spec["single"] or "heads" in spec):
                with self.subTest(menu=name), self.machine.state() as data:
                    self.assertEqual(self.machine.commands_for(name, data, False), [])

    def test_the_model_reports_nothing_about_the_router(self):
        given = {}
        for path in (HERE.parent / "tools/layout").glob("*.json"):
            given.update({name: layout.get("defaults", {}) for name, layout in json.loads(path.read_text(encoding="utf-8")).items()})
        for name, spec in engine.menus().items():
            if spec.get("loose"):
                self.assertEqual([key for key, prop in spec["props"].items()
                                  if prop.get("ro") and prop.get("d", "false") != "false" and key not in given.get(name, {})], [], name)

    def test_notes_and_derived_values(self):
        machine = engine.Engine({"routing/rule": engine.Memory([
            {".about": "action must be specified", "comment": "lab", "dst-address": "192.0.2.0/24", "table": "main", "_derived": ("table",)}])},
            path=Path(self.enterContext(tempfile.TemporaryDirectory())) / "engine.json", version="RouterOS 7.24.8")

        def run(*words):
            return text(str(machine.command(["routing", "rule", *words])))
        # What the router says of an item stands above its comment, and is no property of a listing.
        self.assertRegex(run("print", "detail"), r"(?m)^.*0 .*;;; action must be specified\n +;;; lab\n")
        self.assertRegex(run("print", "brief"), r"(?m)^;;; action must be specified\n;;; lab\n0 ")
        self.assertIn("comment=action must be specified,lab ", run("print", "terse"))
        self.assertRegex(run("print", "value-list"), r"(?m)^ *;;; lab\n *;;; action must be specified\n")
        for style in ("detail", "brief", "terse", "value-list"):
            self.assertNotIn(".about", run("print", style))
        self.assertNotIn("must be specified", run("print", "detail", "proplist=dst-address"))
        self.assertEqual(machine.command(["routing", "rule", "get", "0", ".about"]), "action must be specified")
        # A line of the console calls it about, as a value, in a condition and in get.
        self.assertEqual(machine.command(["routing", "rule", "get", "0", "about"]), "action must be specified")
        [row] = machine.command(["routing", "rule", "print", "as-value"])
        self.assertEqual((row["about"], ".about" in row), ("action must be specified", False))
        self.assertEqual(machine.command(["routing", "rule", "print", "count-only", "where", "about~must"]), 1)
        self.assertRegex(run("print", "detail", "proplist=about"), r"(?m)^.*0 .*;;; action must be specified")
        for style in ("detail", "brief", "terse", "value-list"):
            self.assertNotIn("about", run("print", style))
        # What an item takes from another one is listed, and is neither exported nor copied.
        self.assertIn("table=main", run("print", "detail"))
        self.assertNotIn("table=", run("export", "verbose"))
        machine.command(["routing", "rule", "add", "copy-from=0", "interface=lo"])
        self.assertNotIn("table=", run("export"))

    def test_views(self):
        """print stats and the like, as the original lists a queue and a rule. The texts are recorded ones."""
        row = {"name": "labq", "target": "192.0.2.0/24", "max-limit": "10000000/1500000", "comment": "hi", "rate": "0/2100", "total-rate": "0",
               "packet-rate": "0/0", "total-packet-rate": "0", "queued-bytes": "0/0", "total-queued-bytes": "0", "queued-packets": "0/0",
               "total-queued-packets": "0", "bytes": "0/0", "total-bytes": "0", "packets": "0/0", "total-packets": "0",
               "dropped": "0/0", "total-dropped": "0"}
        machine = engine.Engine({"queue/simple": engine.Memory([row]), "ip/firewall/filter": engine.Memory([
            {"chain": "forward", "action": "accept", "bytes": "0", "packets": "0"}])},
            path=Path(self.enterContext(tempfile.TemporaryDirectory())) / "engine.json", version="RouterOS 7.24.8")

        def run(line):
            return text(str(machine.command(line.split())))
        stats = run("queue simple print stats")
        self.assertRegex(stats, r'^0  ;;; hi\n   name="labq" target=192\.0\.2\.0/24 rate=')
        self.assertIn(" dropped=0/0 total-dropped=0", stats)
        self.assertNotIn("max-limit", stats)
        for style in ("detail", "terse", "value-list"):
            self.assertEqual(run("queue simple print stats " + style), stats)
        # A table wins over the view, and shows none of its counters.
        self.assertIn("MAX-LIMIT", run("queue simple print stats brief"))
        self.assertNotIn("rate=", run("queue simple print detail"))
        self.assertNotIn("RATE", run("queue simple print proplist=name,rate"))
        self.assertRegex(run("queue simple print stats proplist=name,rate"), r'^0  ;;; hi\n   name="labq" rate=\S+$')
        self.assertEqual(run("queue simple print bytes").splitlines()[0], "Columns: NAME, TARGET, BYTES, TOTAL-BYTES")
        self.assertEqual(run("ip firewall filter print stats").splitlines(),
                         ["Columns: CHAIN, ACTION, BYTES, PACKETS", "0 forward  accept      0        0"])
        # The values of a listing are its columns, its flags and the comment.
        listed = machine.command(["queue", "simple", "print", "bytes", "as-value"])[0]
        self.assertTrue({"name", "target", "bytes", "total-bytes", "comment", ".id"} <= listed.keys())
        self.assertNotIn("max-limit", listed)
        with self.assertRaisesRegex(engine.EngineError, "bad parameter status"):
            run("queue simple print status")
        for count, want in ((0, "0"), (64000, "64k"), (1500000, "1500k"), (10 ** 7, "10M"), (10 ** 9, "1G"), (1234567, "1234567")):
            self.assertEqual(engine.speed(count), want)
        for count, want in ((0, "0bps"), (1952, "1952bps"), (2100, "2.1kbps"), (25 * 10 ** 6, "25.0Mbps")):
            self.assertEqual(engine.bitrate(count), want)
        self.assertEqual(engine.shown({"k": "str", "f": "speed"}, "10000000/1500000"), "10M/1500k")

    def test_the_model_has_no_value_made_for_one_item(self):
        # A key or an address the recorded router made up must not become the usual value of every router.
        for name, spec in engine.menus().items():
            for key, prop in spec["props"].items():
                with self.subTest(menu=name, property=key):
                    self.assertFalse(re.fullmatch(r"[A-Za-z0-9+/]{43}=", prop.get("d", "")))
                    if key.endswith(("private-key", "preshared-key", "secret", "passphrase")) and prop["k"] != "bool":
                        self.assertEqual(prop.get("d", ""), "")


if __name__ == "__main__":
    unittest.main()
