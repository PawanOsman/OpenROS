# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The command engine against answers recorded from the reference router, and its own rules.

engine_reference.json holds command lines and what the reference answered to each, recorded in the
lab that tools/reference_lab.py runs. The engine here has a store in memory in place of each backend.
"""
import json
from pathlib import Path
import re
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "rootfs/usr/local/bin"))
sys.path.insert(0, str(HERE))
import engine_fixture as fixture
import openros_engine as engine
import openros_script as language

# Lines the engine answers differently, each with its reason. A line that is in a transcript more than
# once is named by its place there, counted from 0. "then" puts the router back in step with the
# recording. An entry that no longer differs fails the test: delete it.
GATEWAY = ("the reference keeps a gateway that was set to nothing as 0.0.0.0 and exports it as \"\"; "
           "this router keeps such a route without a gateway")
KNOWN = {
    ("exp2", "/interface print"): {"why": "the interface menu is not one of the engine's menus yet"},
    ("exp2", "/system script run lab-script"): {"why": "running a script belongs to the script repository"},
    ("exp3", "/interface bridge add name=b2 protocol-mode=mstp"): {
        "why": "the lab refused this bridge and still spent an item id on it",
        "then": ["/interface bridge remove b2"]},
    ("exp3", "/ip firewall address-list print detail"): {
        "why": "a timeout counts down on the reference; the clock of this fixture stands still"},
    ("exp4", "/ip pool print from=b"): {
        "why": "the reference lists from= in an older table with fixed columns"},
    ("exp12", ":local a 5; :put $a-3"): {
        "why": "the reference refuses a variable that runs into an operator; this interpreter subtracts"},
    **{place: {"why": "after a reset the reference lists log=no and an empty log-prefix on the rule"}
       for place in (("exp13", 22), ("exp13", 24), ("exp14", 31), ("exp14", 33))},
    **{("exp13", at): {"why": "a reset leaves the reference with a list that has no name; OpenROS refuses the reset"}
       for at in (51, 52, 53, 54)},
    **{("exp13", at): {"why": "a reset leaves the reference with an entry for 0.0.0.0; OpenROS refuses the reset"}
       for at in (63, 64)},
    **{("exp13", at): {"why": "a reset leaves the reference with a member of no list; OpenROS refuses the reset"}
       for at in (76, 77)},
    ("exp8", "/ip pool print where n=a"): {
        "why": "the reference lists every row for a condition on a name it does not know; this engine lists none"},
    **{place: {"why": "the lab marks filter rules as invalid by a rule its listings do not give away"}
       for place in (("exp8", 102), ("exp8", 107), ("exp9", 60))},
    **{("exp11", at): {"why": GATEWAY} for at in (32, 33, 38)},
    ("text", "/system scheduler print value-list"): {"why": "the clock of this fixture stands at another day"},
    ("text", 22): {"why": "the reference gives a tab no width when it measures a column, and cuts the next heading for it"},
    ("text", "/system scheduler export"): {
        "why": "the reference writes a tab as four spaces; here it stays a tab, so that an import brings it back"},
}


class Recorded(unittest.TestCase):
    def test_reference_answers(self):
        data = json.loads((HERE / "engine_reference.json").read_text(encoding="utf-8"))
        lines = differing = 0
        with fixture.recorded():
            for transcript in data["transcripts"]:
                run = fixture.router()
                for at, entry in enumerate(transcript["lines"]):
                    got, failed = run(entry["line"])
                    same = failed == entry["failed"] and (failed or fixture.mask(got) == fixture.mask(entry["out"]))
                    known = KNOWN.get((transcript["name"], entry["line"])) or KNOWN.get((transcript["name"], at))
                    lines += 1
                    with self.subTest(transcript=transcript["name"], line=entry["line"]):
                        if known:
                            differing += 1
                            self.assertFalse(same, "no longer differs: " + known["why"])
                            for line in known.get("then", ()):
                                self.assertFalse(run(line)[1])
                        elif failed or entry["failed"]:
                            self.assertEqual(failed, entry["failed"], got)
                        else:
                            self.assertEqual(fixture.mask(got), fixture.mask(entry["out"]))
        self.assertGreater(lines, 1050)
        self.assertEqual(differing, 29)


class Values(unittest.TestCase):
    def test_spellings(self):
        props = engine.menus()["ip/dns/static"]["props"]
        for given, kept, read in (("01:00:00", "1h", "01:00:00"), ("1d", "1d", "1d00:00:00"),
                                  ("90", "1m30s", "00:01:30"), ("1w2d", "1w2d", "1w2d00:00:00")):
            with self.subTest(given=given):
                self.assertEqual(engine.parse(props["ttl"], given, "ttl"), kept)
                self.assertEqual(engine.typed(props["ttl"], kept), read)
        self.assertEqual(engine.compact(31_250_000_000), "31s250ms")
        self.assertEqual(str(engine.clock(31_250_000_000)), "00:00:31.250")
        self.assertEqual(engine.parse(props["disabled"], "yes", "disabled"), "true")
        self.assertEqual(engine.shown(props["disabled"], "true"), "yes")
        # The reference also takes an IPv4 address in its short forms.
        self.assertEqual(engine.parse(props["address"], "1.2.3", "address"), "1.2.0.3")
        # Pool ranges as the reference lists them: lowest first, one address alone, a whole network as a prefix.
        ranges = engine.menus()["ip/pool"]["props"]["ranges"]
        for given, kept in (("10.0.0.9-10.0.0.1", "10.0.0.1-10.0.0.9"), ("10.0.0.5-10.0.0.5", "10.0.0.5"),
                            ("192.0.2.40-192.0.2.41", "192.0.2.40/31"), ("10.5.1.0-10.5.1.255", "10.5.1.0/24"),
                            ("10.5.1.7/24", "10.5.1.0/24"), ("10.5.1.1-10.5.1.255", "10.5.1.1-10.5.1.255"),
                            ("10.5.0.2-10.5.0.50,10.5.1.0/24", "10.5.0.2-10.5.0.50,10.5.1.0/24")):
            with self.subTest(given=given):
                self.assertEqual(engine.parse(ranges, given, "ranges"), kept)
        for wrong in ("maybe", "2"):
            with self.assertRaises(engine.EngineError):
                engine.parse(props["disabled"], wrong, "disabled")
        with self.assertRaises(engine.EngineError):
            engine.parse(props["address"], "10.0.0.256", "address")

    def test_export_lines_wrap(self):
        words = [f"property-{at}=value-{at}" for at in range(8)]
        lines = engine.wrap("add", words)
        self.assertGreater(len(lines), 1)
        self.assertTrue(all(len(line) <= engine.EXPORT_WIDTH + 1 for line in lines))
        self.assertTrue(all(line.endswith("\\") for line in lines[:-1]))
        self.assertTrue(all(line.startswith("    ") for line in lines[1:]))
        # A line breaks between two words or right after key=. Joined again it is the command.
        self.assertEqual(re.sub(r"\\\n +", "", "\n".join(lines)), "add " + " ".join(words))
        self.assertEqual(engine.quote("two words"), '"two words"')
        self.assertEqual(engine.quote("plain"), "plain")
        # A blank a line is cut before is no indentation.
        for at in range(60, 90):
            text = "x" * at + " " + "y" * 30
            lines = engine.wrap("add", ['comment="' + text + '"'])
            joined = "".join(line.removesuffix("\\").removeprefix("    ") for line in lines[:]).replace("\\_", " ")
            self.assertTrue(joined.endswith(text + '"'), (at, lines))
            self.assertFalse(any(line.startswith("     ") for line in lines), lines)

    def test_one_command_that_can_run_nothing_else(self):
        # Safe Mode lets such a line through to the engine, which asks Safe Mode itself.
        for line in ("/ip pool print", "/system identity set name=lab", "ip pool add name=a ranges=10.0.0.1 comment=x",
                     "/ip firewall filter remove 0", "/interface bridge print detail where name=br1\n"):
            with self.subTest(line=line):
                self.assertTrue(engine.alone(line))
        for line in ("", ":put 1", "/ip pool remove [find]", "/ip pool print; /system reboot",
                     "/ip pool set a comment=$x", "/ip pool print\n/system reboot", "/ip pool { print }",
                     "/system script add name=a source={:put 1}", "/ip pool set a comment=x\\", "/system sections print"):
            with self.subTest(line=line):
                self.assertFalse(engine.alone(line))

    def test_console_lines_the_engine_takes(self):
        for line in ("/ip address print", "/ip dns set servers=192.0.2.1", "/ip firewall filter add chain=input",
                     "/system identity export", "/ip address nosuchverb", "/interface nosuchverb"):
            with self.subTest(line=line):
                self.assertTrue(engine.routes(line))
        for line in (":put 1", "/system sections print", "/ip address", ""):
            with self.subTest(line=line):
                self.assertFalse(engine.routes(line))
        self.assertEqual(engine.split(["/ip", "pool", "add", "name=a"]), ("ip/pool", "add", ["name=a"]))
        self.assertEqual(engine.split(["/ip/pool/print"]), ("ip/pool", "print", []))
        self.assertIsNone(engine.split(["/ip", "pool", "name=print"]))


class Router(unittest.TestCase):
    def setUp(self):
        self.run_line = fixture.router()

    def ok(self, line):
        out, failed = self.run_line(line)
        self.assertFalse(failed, f"{line}: {out}")
        return out

    def refused(self, line):
        out, failed = self.run_line(line)
        self.assertTrue(failed, f"{line} was accepted: {out}")
        return out

    def test_export_imports_again(self):
        for line in ("/system identity set name=edge-1",
                     "/ip dns set servers=192.0.2.53,192.0.2.54 allow-remote-requests=yes",
                     '/ip dns static add name=www.lab.test address=10.0.0.5 ttl=1h comment="two words"',
                     "/ip dns static add name=old.lab.test address=10.0.0.6 disabled=yes",
                     "/ip pool add name=clients ranges=10.9.0.10-10.9.0.99,10.9.1.10-10.9.1.99",
                     "/interface bridge add name=br-lan igmp-snooping=yes",
                     "/interface vlan add name=guests vlan-id=30 interface=br-lan",
                     "/interface list add name=LAN comment=inside",
                     "/ip address add address=10.9.0.1/24 interface=br-lan",
                     "/ip route add dst-address=10.50.0.0/24 gateway=10.0.2.2 distance=5",
                     "/ip firewall address-list add list=trusted address=192.0.2.0/24",
                     "/ip firewall filter add chain=input action=accept src-address-list=trusted",
                     "/ip firewall filter add chain=input action=drop protocol=tcp dst-port=22,8291 disabled=yes",
                     '/system script add name=hello source=":put \\"hello world\\""',
                     "/system scheduler add name=hourly interval=1h on-event=hello"):
            self.ok(line)
        menus = ("system identity", "ip dns", "ip pool", "interface bridge", "interface vlan", "interface list",
                 "ip address", "ip route", "ip firewall address-list", "ip firewall filter", "system script",
                 "system scheduler")
        exported = {menu: self.ok(f"/{menu} export") for menu in menus}
        self.assertIn('add address=10.0.0.5 comment="two words" name=www.lab.test ttl=1h type=A',
                      exported["ip dns"])
        self.assertEqual(exported["ip pool"],
                         "/ip pool\nadd name=clients ranges=10.9.0.10-10.9.0.99,10.9.1.10-10.9.1.99")
        other = fixture.router()
        for menu in menus:
            out, failed = other(exported[menu])
            self.assertFalse(failed, f"{menu}: {out}")
        for menu in menus:
            with self.subTest(menu=menu):
                self.assertEqual(other(f"/{menu} export"), (exported[menu], False))

    def test_tables_have_the_shape_rest_returns(self):
        self.ok("/ip pool add name=a ranges=10.0.0.1")
        self.ok("/ip pool add name=b ranges=10.0.0.2 comment=second")
        machine = self.run_line.engine
        first, second = machine.table("ip/pool")
        self.assertEqual(first, {".id": "*1", "name": "a", "ranges": "10.0.0.1",
                                 "total": "1", "used": "0", "available": "1"})
        self.assertEqual((second[".id"], second["comment"]), ("*2", "second"))
        settings = machine.table("ip/dns")
        self.assertEqual(len(settings), 1)
        self.assertNotIn(".id", settings[0])
        self.assertEqual((settings[0]["allow-remote-requests"], settings[0]["cache-max-ttl"]), ("false", "1w"))
        for name in machine.stores:
            for row in machine.table(name):
                with self.subTest(menu=name):
                    self.assertNotIn(".nextid", row)
                    self.assertTrue(all(isinstance(value, str) and not key.startswith("_")
                                        for key, value in row.items()), row)

    def test_services_are_set_and_never_added(self):
        # The name stands for the service, not for a session on it. The older word for the networks still works.
        self.ok("/ip service set ssh port=2222 address=10.0.0.5,fd00::/8")
        self.ok("/ip service disable winbox")
        listed = self.ok("/ip service export")
        self.assertIn("set ssh available-from=10.0.0.5/32,fd00::/8 port=2222\n", listed + "\n")
        self.assertIn("set winbox disabled=yes\n", listed + "\n")
        self.assertNotIn("www-ssl", listed)
        self.ok("/ip service reset ssh")
        self.ok("/ip service enable winbox")
        self.assertNotIn("/ip service", self.ok("/ip service export"))
        self.assertIn("set www-ssl", self.ok("/ip service export verbose"))
        self.refused("/ip service add name=x port=1")
        self.refused("/ip service set ssh port=0")
        self.refused("/ip service set *39 port=1")
        self.refused("/ip service set ssh address=10.0.0.1 available-from=10.0.0.2")
        # The older name of the property is read, and not listed.
        self.assertEqual(self.ok(":put [/ip service get ssh address]"), self.ok(":put [/ip service get ssh available-from]"))
        self.assertIn(";address=", self.ok(":put [/ip service get ssh]"))
        self.assertNotIn(" address=", self.ok("/ip service print detail"))

    def test_numbers_come_from_the_last_listing(self):
        for name in "abc":
            self.ok(f"/ip pool add name={name} ranges=10.0.0.{ord(name)}")
        self.assertEqual(self.ok("/ip pool print where name=c").splitlines()[1][:4], "0  c")
        # Number 0 is still c, though a listing of the whole menu would call it 2.
        self.ok("/ip pool set 0 comment=third")
        self.assertEqual(self.ok(":put [/ip pool get c comment]"), "third")
        self.assertEqual(self.ok("/ip pool print where name=a").splitlines()[1][:4], "1  a")
        self.ok("/ip pool print")
        self.ok("/ip pool remove 0")
        self.refused("/ip pool set 0 comment=gone")
        self.assertEqual(self.ok(":put [/ip pool print count-only]"), "2\n2")
        self.assertEqual(self.ok(":put [:len [/ip pool find]]"), "2")
        # A listing in another order keeps each row's number.
        self.ok("/ip pool add name=a ranges=10.0.0.100")
        self.ok("/ip pool print")
        def listed(line):
            return [row[:4] for row in self.ok(line).splitlines()[1:] if not row.startswith(";;;")]

        self.assertEqual(listed("/ip pool print order-by=name"), ["2  a", "0  b", "1  c"])
        self.assertEqual(listed("/ip pool print order-by=-ranges"), ["2  a", "1  c", "0  b"])
        self.assertEqual(self.ok(":put [/ip pool print as-value proplist=name order-by=-name]"),
                         ".id=*3;comment=third;name=c;.id=*2;name=b;.id=*4;name=a")
        self.refused("/ip pool print order-by=nosuch")
        self.ok("/ip pool remove a")
        # An empty find result changes nothing and is no error.
        self.ok("/ip pool remove [find name=nosuch]")
        self.assertEqual(self.ok("/ip pool print count-only"), "2")

    def test_wrong_commands_fail(self):
        self.ok("/ip pool add name=a ranges=10.0.0.1")
        for line in ("/ip pool add name=a ranges=10.0.0.2", "/ip pool add ranges=10.0.0.300",
                     "/ip pool set a nosuch=1",
                     "/ip pool set nosuch comment=x", "/ip pool print bogus", "/ip pool nosuchverb",
                     "/ip address add address=10.1.1.1/24", "/ip address add address=10.1.1.1/24 interface=nosuch",
                     "/interface vlan add name=v1 vlan-id=5000 interface=ether1",
                     "/interface bridge add name=b1 mtu=99999", "/ip firewall filter add action=accept",
                     "/ip firewall filter add chain=input layer7-protocol=nosuch",
                     "/system identity set name=\"\"", "/system identity find", "/ip dns print detail",
                     ":put [/ip pool find !name]", "/interface list remove all", "/ip nosuchmenu print"):
            with self.subTest(line=line):
                self.refused(line)
        self.assertEqual(self.ok("/ip pool export"), "/ip pool\nadd name=a ranges=10.0.0.1")
        self.assertEqual(self.ok("/ip address print where nosuch=1"), "")


class Limited(engine.Memory):
    """A backend that can apply these properties, and nothing else."""
    owned = frozenset({"name", "ranges", "address", "type"})


class Backends(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.store, self.names = Limited(), Limited()
        self.machine = self.engine()

    def engine(self, numbers=None):
        return engine.Engine({"ip/pool": self.store, "ip/dns/static": self.names},
                             path=self.folder / "engine.json", numbers=numbers)

    def test_what_a_backend_cannot_apply_is_refused(self):
        run = self.machine.command
        # A comment has no effect to apply, so the engine keeps it.
        run(["/ip", "pool", "add", "name=a", "ranges=10.0.0.1", "comment=first"])
        with self.assertRaisesRegex(engine.EngineError, "next-pool=a is not supported by OpenROS yet"):
            run(["/ip", "pool", "add", "name=b", "ranges=10.0.0.2", "next-pool=a"])
        with self.assertRaisesRegex(engine.EngineError, "not supported by OpenROS yet"):
            run(["/ip", "pool", "set", "a", "next-pool=a"])
        self.assertEqual(self.store.rows(), [{"name": "a", "ranges": "10.0.0.1", "_key": "1"}])
        # A default is what the router does anyway. Anything else would read back as if it were in force.
        run(["/ip", "dns", "static", "add", "name=a.lab", "address=10.0.0.1", "ttl=1d", "disabled=no"])
        for word in ("ttl=1h", "disabled=yes", "match-subdomain=yes"):
            with self.subTest(word=word), self.assertRaisesRegex(engine.EngineError, "not supported by OpenROS yet"):
                run(["/ip", "dns", "static", "set", "a.lab", word])
        self.assertEqual(self.names.rows(), [{"name": "a.lab", "address": "10.0.0.1", "_key": "1"}])
        exported = run(["/ip", "pool", "export"])
        self.assertRegex(exported, r"\A# \d{4}-\d\d-\d\d \d\d:\d\d:\d\d by OpenROS\S* ?\S*\n#\n")
        self.assertEqual(fixture.text(exported), "/ip pool\nadd comment=first name=a ranges=10.0.0.1")
        # The comment and the item id are the engine's own, kept across processes.
        again = self.engine()
        self.assertEqual(again.table("ip/pool")[0]["comment"], "first")
        self.assertEqual(again.command(["/ip", "pool", "find"]), [language.ItemId("*1")])
        again.command(["/ip", "pool", "remove", "a"])
        again.command(["/ip", "pool", "add", "name=c", "ranges=10.0.0.3"])
        self.assertEqual(self.engine().table("ip/pool"), [{".id": "*2", "name": "c", "ranges": "10.0.0.3"}])

    def test_item_numbers_follow_a_console_session(self):
        token = "ab" * 32
        with patch.object(engine, "NUMBERS", self.folder / "numbers"):
            path = engine.numbers(token)
            self.assertNotIn(token, str(path))
            self.assertIsNone(engine.numbers("../../etc/passwd"))
            self.assertIsNone(engine.numbers(""))
            for name in "abc":
                self.machine.command(["/ip", "pool", "add", f"name={name}", "ranges=10.0.0.1"])
            # Each console line is a process of its own. The numbers of a listing reach the next one.
            self.engine(path).command(["/ip", "pool", "print", "where", "name=c"])
            self.engine(path).command(["/ip", "pool", "remove", "0"])
            self.assertEqual([row["name"] for row in self.machine.table("ip/pool")], ["a", "b"])
            # Another session never listed the menu, so its numbers count through it.
            other = engine.numbers("cd" * 32)
            self.engine(other).command(["/ip", "pool", "remove", "0"])
            self.assertEqual([row["name"] for row in self.machine.table("ip/pool")], ["b"])
            engine.forget(token)
            self.assertFalse(path.exists())


class Policies:
    """The table of bridge switching policies, as the sections store keeps it, applied to the lab's bridges."""
    PATH = "interface/bridge/settings"

    def __init__(self, backend):
        self.backend, self.rows, self.count = backend, [], 0

    def _load(self):
        return {"tables": {self.PATH: [dict(row) for row in self.rows]}}

    def change(self, path, verb, attrs):
        self.backend.asked.append((path, verb, attrs.get("bridge", attrs.get(".id"))))
        if verb == "add":
            if any(row["bridge"] == attrs["bridge"] for row in self.rows):
                raise ValueError("Invalid or duplicate bridge policy")
            self.count += 1
            row = {".id": f"*P{self.count}", **attrs}
            self.rows.append(row)
        else:
            row = next(row for row in self.rows if row[".id"] == attrs[".id"])
            if verb == "remove":
                self.rows.remove(row)
                row = {"bridge": row["bridge"]}
            else:
                row.update(attrs)
        link = self.backend.system.links[row["bridge"]]
        # The kernel has a number of its own for a protocol that a program runs.
        link.update({"stp_state": str(int(row.get("stp", False)) + int(row.get("rstp", False))),
                     "multicast_snooping": str(int(row.get("igmp-snooping", True))),
                     "vlan_filtering": str(int(row.get("vlan-filtering", False)))})


class Backend:
    """Stands in for the management layer the live adapters call. It keeps pools and links and what it was asked."""

    def __init__(self, system):
        self.pools, self.following, self.links, self.used, self.asked, self.system = {}, {}, {}, set(), [], system
        self.routes, self.members = {}, {}
        self.addresses, self.off, self.peers = [("ether1", "10.0.2.15/24")], [], {}
        self.sections = Policies(self)

    def addresses_off(self):
        return list(self.off)

    def address_peers(self):
        return self.peers

    def rows_for(self, base):
        if base == "ip/route":
            # A route is in the table when it is on and names a way out.
            return [{".id": ident, **{key: value for key, value in route.items() if key != "disabled"},
                     "disabled": route.get("disabled") == "yes",
                     "active": route.get("disabled") != "yes" and bool(route.get("gateway") or route.get("interface"))}
                    for ident, route in self.routes.items()]
        if base == "ip/address":
            return [{"interface": interface, "address": address, "network": self.peers.get(interface, {}).get(address, address.split("/")[0])}
                    for interface, address in self.addresses]
        if base == "interface/list/member":
            return [{".id": ident, **row, "disabled": row.get("disabled") == "yes"}
                    for ident, row in self.members.items()]
        if base == "ip/pool/used":
            return []
        return [{".id": "*" + name, "name": name, "ranges": ranges,
                 **({"next-pool": self.following[name]} if name in self.following else {})} for name, ranges in self.pools.items()]

    def change(self, base, verb, attrs):
        self.asked.append((base, verb))
        if base == "ip/route":
            attrs = dict(attrs)
            if verb == "remove":
                del self.routes[attrs[".id"]]
            else:
                # The backend keeps no property that has no value.
                key = attrs.pop(".id", f"*R{len(self.routes) + 1}")
                route = {**self.routes.get(key, {}), **attrs}
                self.routes[key] = {name: value for name, value in route.items() if value != ""}
        elif base == "interface/list/member":
            attrs = dict(attrs)
            if verb == "add":
                self.members[f"*{len(self.members) + 1}"] = attrs
                return {".id": f"*{len(self.members)}"}
            if verb == "set":
                self.members[attrs.pop(".id")].update(attrs)
            else:
                del self.members[attrs[".id"]]
        elif verb == "add":
            self.pools[attrs["name"]] = attrs["ranges"]
        else:
            if attrs[".id"][1:] in self.used:
                raise ValueError("pool is in use")
            del self.pools[attrs[".id"][1:]]

    def network_rows(self, base):
        return [{".id": "*" + name, "name": name, **link} for name, link in self.links.items() if link["base"] == base]

    def network_change(self, base, verb, attrs):
        self.asked.append((base, verb))
        if verb == "add":
            self.links[attrs["name"]] = {"base": base, "disabled": attrs.get("disabled") == "yes",
                                         **{key: attrs[key] for key in ("vlan-id", "interface") if key in attrs}}
            self.system.links[attrs["name"]] = {"mac": "02:00:00:00:00:01", "mtu": "1500", "running": True}
            if base == "interface/bridge":
                # A Linux bridge as the kernel makes it.
                self.system.links[attrs["name"]].update({"bridge": True, "stp_state": "0", "vlan_filtering": "0",
                                                         "multicast_snooping": "1", "ageing_time": "30000"})
            return {".id": "*" + attrs["name"]}
        else:
            if any(row["bridge"] == attrs[".id"][1:] for row in self.sections.rows):
                raise ValueError("Remove related VXLAN endpoints or bridge policies first")
            del self.links[attrs[".id"][1:]]
            del self.system.links[attrs[".id"][1:]]

    def cli(self, *words):
        self.asked.append(words)
        if words[:2] == ("ip", "address"):
            pair, extra = tuple(word.split("=", 1)[1] for word in words[3:5]), words[5:]
            for word in extra:
                if word.startswith("network="):
                    self.peers.setdefault(pair[0], {})[pair[1]] = word.removeprefix("network=")
            wanted = {"add": "disable" if "disabled=yes" in extra else "enable"}.get(words[2], words[2])
            for kept in (self.addresses, self.off):
                if pair in kept:
                    kept.remove(pair)
            if wanted != "remove":
                (self.off if wanted == "disable" else self.addresses).append(pair)
        elif words[:3] in (("ip", "pool", "set"), ("ip", "pool", "add")):
            name, given = words[3].removeprefix("name="), dict(word.split("=", 1) for word in words[3:] if "=" in word)
            if given.get("name", name) != name:
                self.following = {given["name"] if key == name else key: given["name"] if value == name else value
                                  for key, value in self.following.items()}
                self.pools[given["name"]], name = self.pools.pop(name), given["name"]
            self.pools[name] = given.get("ranges", self.pools.get(name))
            if "next-pool" in given:
                self.following[name] = given["next-pool"]
                if given["next-pool"] == "none":
                    del self.following[name]
        elif words[0] == "interface" and words[1] in ("bridge", "vlan") and words[2] == "set":
            # A new tag or parent of a VLAN.
            self.links[words[3]].update(word.split("=", 1) for word in words[4:])
        elif words[:2] in (("interface", "enable"), ("interface", "disable")):
            self.links[words[2]]["disabled"] = words[1] == "disable"
        elif words[:2] == ("interface", "set"):
            self.system.links[words[2]]["mtu"] = words[3].removeprefix("mtu=")


    def rename(self, old, new, others, restore):
        """What openros_rename does. It sees the file that the engine has open."""
        router = engine.HELD.engine
        others()
        self.asked.append(("rename", old, new, "interface/vlan" in router.open))
        self.links[new], self.system.links[new] = self.links.pop(old), self.system.links.pop(old)
        for row in self.sections.rows:
            row["bridge"] = new if row["bridge"] == old else row["bridge"]


class Adapters(unittest.TestCase):
    """The adapters of the running router, on a backend that can do what the real one can."""

    def setUp(self):
        import openros_engine_menus as menus
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        system = fixture.Lab()
        self.backend = Backend(system)
        mock = patch.object(menus, "management", return_value=self.backend)
        mock.start()
        self.addCleanup(mock.stop)
        self.enterContext(patch("openros_rename.rename", self.backend.rename))
        stores = {"ip/pool": menus.Pools(), "interface/bridge": menus.Bridges(), "interface/vlan": menus.Vlans(),
                  "ip/route": menus.Routes(), "ip/address": menus.Addresses(), "interface/list": fixture.Lists(),
                  "interface/list/member": menus.Members()}
        for store in stores.values():
            store.system = system
        self.machine = engine.Engine(stores, path=Path(folder.name) / "engine.json")

    def run_line(self, line):
        return self.machine.command(line.split())

    def test_pool(self):
        self.run_line("/ip pool add name=a ranges=10.0.0.1-10.0.0.9 comment=first")
        self.run_line("/ip pool set a ranges=10.0.0.1-10.0.0.20")
        self.assertEqual(self.backend.pools, {"a": "10.0.0.1-10.0.0.20"})
        self.assertEqual(self.backend.asked[-1], ("ip", "pool", "set", "a", "ranges=10.0.0.1-10.0.0.20"))
        # The comment and the item id stay with a pool that gets a new name.
        self.run_line("/ip pool set a name=b")
        self.assertEqual(self.machine.table("ip/pool"),
                         [{".id": "*1", "name": "b", "ranges": "10.0.0.1-10.0.0.20", "comment": "first",
                           "total": "20", "used": "0", "available": "20"}])
        # The backend keeps one address as a range of one. It lists as the address.
        self.run_line("/ip pool add name=one ranges=10.0.0.40")
        self.assertEqual((self.backend.pools["one"], self.machine.command("/ip pool get one ranges".split())),
                         ("10.0.0.40-10.0.0.40", ["10.0.0.40"]))
        # A whole network is one range to the backend, and lists as the network however it was given.
        self.run_line("/ip pool add name=net ranges=10.0.1.0/24")
        self.run_line("/ip pool add name=pair ranges=192.0.2.40-192.0.2.41")
        self.assertEqual((self.backend.pools["net"], self.backend.pools["pair"]),
                         ("10.0.1.0-10.0.1.255", "192.0.2.40-192.0.2.41"))
        listed = {row["name"]: (row["ranges"], row["total"]) for row in self.machine.table("ip/pool")}
        self.assertEqual((listed["net"], listed["pair"]), (("10.0.1.0/24", "256"), ("192.0.2.40/31", "2")))
        # Several ranges reach the backend each as first-last and list in the reference's spelling.
        self.run_line("/ip pool add name=many ranges=10.0.2.1,10.0.2.8/30,10.0.2.20-10.0.2.29")
        self.assertEqual(self.backend.asked[-1], ("ip", "pool", "add", "name=many",
                                                  "ranges=10.0.2.1-10.0.2.1,10.0.2.8-10.0.2.11,10.0.2.20-10.0.2.29"))
        listed = {row["name"]: (row["ranges"], row["total"]) for row in self.machine.table("ip/pool")}
        self.assertEqual(listed["many"], ("10.0.2.1,10.0.2.8/30,10.0.2.20-10.0.2.29", "15"))
        self.backend.used.add("b")
        with self.assertRaisesRegex(ValueError, "pool is in use"):
            self.run_line("/ip pool remove b")
        # A next pool is the name of a pool there is. "none" takes it away.
        self.run_line("/ip pool add name=d ranges=10.0.0.30 next-pool=b")
        self.assertEqual(self.backend.asked[-1][-1], "next-pool=b")
        self.assertEqual(self.machine.command("/ip pool get d next-pool".split()), "b")
        self.run_line("/ip pool set d next-pool=none")
        self.assertEqual(self.backend.asked[-1], ("ip", "pool", "set", "d", "next-pool=none"))
        with self.assertRaisesRegex(engine.EngineError, "does not match any value of next-pool"):
            self.run_line("/ip pool set d next-pool=x")
        # A pool may follow itself, also under a new name.
        self.run_line("/ip pool set d next-pool=d")
        self.run_line("/ip pool set d name=e")
        self.assertEqual(self.machine.command("/ip pool get e next-pool".split()), "e")

    def test_route(self):
        self.run_line("/ip route add dst-address=10.50.0.0/24 gateway=10.0.2.2 disabled=yes comment=lab")
        self.assertEqual(self.backend.routes, {"*R1": {"dst-address": "10.50.0.0/24", "gateway": "10.0.2.2",
                                                       "disabled": "yes", "comment": "lab"}})
        row = self.machine.table("ip/route")[0]
        self.assertEqual((row[".id"], row["disabled"], row["distance"] if "distance" in row else None),
                         ("*80000001", "true", None))
        # Enabling names a value no row keeps. It still has to reach the backend.
        self.run_line("/ip route enable *80000001")
        self.assertEqual(self.backend.routes["*R1"]["disabled"], "no")
        row = self.machine.table("ip/route")[0]
        self.assertEqual((row["active"], row["distance"], row["gateway"]), ("true", "1", "10.0.2.2"))
        self.run_line("/ip route set *80000001 distance=5 gateway=lo")
        self.assertEqual((self.backend.routes["*R1"]["distance"], self.backend.routes["*R1"]["interface"]), ("5", "lo"))
        self.run_line("/ip route disable *80000001")
        self.assertEqual(self.backend.routes["*R1"]["disabled"], "yes")
        self.run_line("/ip route set *80000001 scope=20 target-scope=5")
        self.assertEqual((self.backend.routes["*R1"]["scope"], self.backend.routes["*R1"]["target-scope"]), ("20", "5"))
        # A route may name no way out. It is kept, and it is in no table.
        self.run_line("/ip route enable *80000001")
        self.run_line("/ip route set *80000001 gateway=")
        self.assertEqual(self.backend.routes["*R1"], {"dst-address": "10.50.0.0/24", "disabled": "no", "comment": "lab",
                                                      "distance": "5", "scope": "20", "target-scope": "5"})
        row = self.machine.table("ip/route")[0]
        self.assertEqual((row["inactive"], row["gateway"], row["immediate-gw"], "active" in row, row["scope"]),
                         ("true", "", "", False, "20"))
        self.assertIn('gateway="" immediate-gw=""', " ".join(self.run_line("/ip route print detail").split()))
        self.assertEqual(self.run_line("/ip route export").splitlines()[-1],
                         "add comment=lab distance=5 dst-address=10.50.0.0/24 scope=20 target-scope=5")
        self.run_line("/ip route set *80000001 gateway=10.0.2.2%ether1")
        self.assertEqual((self.backend.routes["*R1"]["gateway"], "interface" in self.backend.routes["*R1"]),
                         ("10.0.2.2%ether1", False))
        with self.assertRaisesRegex(engine.EngineError, "any value of gateway"):
            self.run_line("/ip route set *80000001 gateway=nodev")
        # What a route is, and not what it has, is a word without a value.
        self.run_line("/ip route set *80000001 blackhole distance=7")
        self.assertEqual(self.backend.routes["*R1"]["blackhole"], "yes")
        self.run_line("/ip route set *80000001 !blackhole")
        self.assertEqual(self.backend.routes["*R1"]["blackhole"], "no")
        # A reset keeps where the route goes and its comment. The distance is the usual one again.
        self.run_line("/ip route reset *80000001")
        self.assertEqual(self.backend.routes["*R1"], {"dst-address": "10.50.0.0/24", "disabled": "no", "comment": "lab",
                                                      "distance": "1", "blackhole": "no"})
        self.run_line("/ip route set *80000001 distance=7")
        self.run_line("/ip route unset *80000001 distance")
        self.assertEqual(self.backend.routes["*R1"]["distance"], "1")
        self.run_line("/ip route remove *80000001")
        self.assertEqual(self.backend.routes, {})

    def test_address(self):
        self.run_line("/ip address add address=10.9.0.1/24 interface=lo disabled=yes comment=off")
        self.assertEqual(self.backend.asked[-1],
                         ("ip", "address", "add", "interface=lo", "address=10.9.0.1/24", "disabled=yes"))
        self.assertEqual((self.backend.addresses, self.backend.off),
                         ([("ether1", "10.0.2.15/24")], [("lo", "10.9.0.1/24")]))
        row = self.machine.table("ip/address")[-1]
        self.assertEqual((row["disabled"], row["comment"], row["network"]), ("true", "off", "10.9.0.0"))
        ident = row[".id"]
        self.run_line(f"/ip address enable {ident}")
        self.assertEqual(self.backend.asked[-1], ("ip", "address", "enable", "interface=lo", "address=10.9.0.1/24"))
        row = self.machine.table("ip/address")[-1]
        self.assertEqual((row[".id"], row.get("disabled", "false"), row["comment"]), (ident, "false", "off"))
        self.run_line(f"/ip address set {ident} disabled=yes")
        self.assertEqual(self.backend.asked[-1], ("ip", "address", "disable", "interface=lo", "address=10.9.0.1/24"))
        # An address has nothing to change in place. The new one is added before the old one goes, and the
        # row keeps its id, its comment and that it is off.
        self.run_line(f"/ip address set {ident} address=10.9.0.2/24")
        self.assertEqual(self.backend.asked[-2:],
                         [("ip", "address", "add", "interface=lo", "address=10.9.0.2/24", "disabled=yes"),
                          ("ip", "address", "remove", "interface=lo", "address=10.9.0.1/24")])
        row = self.machine.table("ip/address")[-1]
        self.assertEqual((row[".id"], row["address"], row["disabled"], row["comment"]),
                         (ident, "10.9.0.2/24", "true", "off"))
        self.run_line(f"/ip address remove {ident}")
        self.assertEqual((self.backend.addresses, self.backend.off), ([("ether1", "10.0.2.15/24")], []))
        # An address without a network of its own can name the other end of a link, and keeps it until it gets one.
        self.run_line("/ip address add address=10.9.0.1/32 interface=lo network=10.9.0.9")
        seen = []
        for words in ("address=10.9.0.5/32", "network=10.9.0.8", "address=10.9.3.5/24", "network=10.9.7.7", "address=10.9.3.6/32"):
            row = self.machine.table("ip/address")[-1]
            seen.append(row["network"])
            self.run_line(f"/ip address set {row['.id']} {words}")
        seen.append(self.machine.table("ip/address")[-1]["network"])
        self.assertEqual(seen, ["10.9.0.9", "10.9.0.9", "10.9.0.8", "10.9.3.0", "10.9.3.0", "10.9.3.0"])

    def test_list_member(self):
        self.run_line("/interface list add name=lab")
        self.run_line("/interface list member add list=lab interface=ether1 comment=up")
        self.assertEqual(self.backend.members, {"*1": {"list": "lab", "interface": "ether1", "comment": "up"}})
        for words, reason in (("list=lab interface=ether1", "already in the list"),
                              ("list=none interface=lo", "cannot add to builtin list"),
                              ("list=all interface=lo", "cannot add to builtin list"),
                              ("list=lab interface=nodev", "any value of interface")):
            with self.subTest(words=words), self.assertRaisesRegex(engine.EngineError, reason):
                self.run_line("/interface list member add " + words)
        row = self.machine.table("interface/list/member")[0]
        self.run_line(f"/interface list member disable {row['.id']}")
        self.assertEqual((self.backend.asked[-1], self.backend.members["*1"]["disabled"]),
                         (("interface/list/member", "set"), "yes"))
        self.run_line(f"/interface list member set {row['.id']} interface=lo")
        row = self.machine.table("interface/list/member")[0]
        self.assertEqual((row["list"], row["interface"], row["disabled"], row["comment"]), ("lab", "lo", "true", "up"))
        self.assertEqual(self.run_line("/interface list member export").splitlines()[-1],
                         "add comment=up disabled=yes interface=lo list=lab")
        self.run_line(f"/interface list member remove {row['.id']}")
        self.assertEqual(self.backend.members, {})

    def test_bridge_and_vlan(self):
        self.run_line("/interface bridge add name=br1")
        self.run_line("/interface vlan add name=v10 vlan-id=10 interface=br1 mtu=1400 comment=lab")
        self.assertEqual(self.backend.links["v10"], {"base": "interface/vlan", "disabled": False,
                                                     "vlan-id": "10", "interface": "br1"})
        self.assertEqual(self.backend.asked[-1], ("interface", "set", "v10", "mtu=1400"))
        row = self.machine.table("interface/vlan")[0]
        self.assertEqual({key: row[key] for key in ("name", "vlan-id", "interface", "mtu", "disabled", "comment")},
                         {"name": "v10", "vlan-id": "10", "interface": "br1", "mtu": "1400", "disabled": "false",
                          "comment": "lab"})
        self.run_line("/interface vlan disable v10")
        self.run_line("/interface bridge disable br1")
        self.assertEqual(self.backend.asked[-2:], [("interface", "disable", "v10"), ("interface", "disable", "br1")])
        self.assertEqual(self.machine.table("interface/bridge")[0]["disabled"], "true")
        self.run_line("/interface vlan enable v10")
        self.run_line("/interface vlan set v10 mtu=1300 comment=changed")
        self.assertEqual(self.backend.asked[-2:], [("interface", "enable", "v10"), ("interface", "set", "v10", "mtu=1300")])
        # Back to the usual MTU, and a set that names what the VLAN already has.
        self.run_line("/interface vlan set v10 mtu=1500")
        self.assertEqual(self.backend.asked[-1], ("interface", "set", "v10", "mtu=1500"))
        self.run_line("/interface vlan set v10 name=v10 vlan-id=10 interface=br1 disabled=no")
        self.assertEqual(self.backend.asked[-1], ("interface", "set", "v10", "mtu=1500"))
        # A new tag, a new parent and a new name go to the backend, which keeps what is on the VLAN.
        ident = self.machine.table("interface/vlan")[0][".id"]
        self.run_line("/interface vlan set v10 vlan-id=11")
        self.assertEqual(self.backend.asked[-1], ("interface", "vlan", "set", "v10", "vlan-id=11"))
        self.run_line("/interface vlan set v10 name=v11 interface=ether1 comment=moved")
        self.assertEqual(self.backend.asked[-2:], [("interface", "vlan", "set", "v10", "interface=ether1"),
                                                   ("rename", "v10", "v11", True)])
        row = self.machine.table("interface/vlan")[0]
        self.assertEqual({key: row[key] for key in (".id", "name", "vlan-id", "interface", "comment")},
                         {".id": ident, "name": "v11", "vlan-id": "11", "interface": "ether1", "comment": "moved"})
        # What the backend cannot apply is refused, and nothing is asked of it.
        asked = list(self.backend.asked)
        for line, why in (("/interface bridge add name=br3 protocol-mode=mstp", "failure: mstp requires vlan-filtering"),
                          ("/interface bridge set br1 protocol-mode=mstp", "failure: mstp requires vlan-filtering"),
                          ("/interface bridge set br1 mtu=1400", "not supported by OpenROS yet"), ("/interface vlan set v11 arp=proxy-arp", "not supported by OpenROS yet")):
            with self.subTest(line=line), self.assertRaisesRegex(engine.EngineError, why):
                self.run_line(line)
        self.assertEqual(self.backend.asked, asked)
        # A bridge keeps mtu=auto. What the system reports is its actual MTU.
        self.run_line("/interface bridge enable br1")
        bridge = self.machine.table("interface/bridge")[0]
        self.assertEqual((bridge["mtu"], bridge["actual-mtu"]), ("auto", "1500"))

    def test_bridge_policy(self):
        policy = self.backend.sections
        # A new bridge starts without snooping and with the rapid spanning tree, as the reference's does.
        # A bridge whose policy is refused goes away again.
        with patch.object(policy, "change", side_effect=ValueError("refused")), self.assertRaisesRegex(engine.EngineError, "refused"):
            self.run_line("/interface bridge add name=br0")
        self.assertNotIn("br0", self.backend.links)
        self.run_line("/interface bridge add name=br1")
        self.assertEqual(policy.rows, [{".id": "*P1", "bridge": "br1", "stp": True, "rstp": True, "mstp": False, "igmp-snooping": False,
                                        "vlan-filtering": False}])
        row = self.machine.table("interface/bridge")[0]
        self.assertEqual((row["protocol-mode"], row["igmp-snooping"], row["vlan-filtering"]), ("rstp", "false", "false"))
        # Another setting leaves the mode alone, whichever it is. Only going back to the usual one brings back the first.
        for line, mode in (("set br1 protocol-mode=none", "none"), ("set br1 igmp-snooping=yes", "none"), ("set br1 vlan-filtering=yes", "none"),
                           ("unset br1 protocol-mode", "rstp"), ("set br1 protocol-mode=none vlan-filtering=no", "none"), ("reset br1", "rstp")):
            with self.subTest(line=line):
                self.run_line("/interface bridge " + line)
                self.assertEqual((self.machine.table("interface/bridge")[0]["protocol-mode"], policy.rows[0]["rstp"]), (mode, mode == "rstp"))
        self.run_line("/interface bridge set br1 protocol-mode=stp igmp-snooping=yes")
        row = self.machine.table("interface/bridge")[0]
        self.assertEqual((row["protocol-mode"], row["igmp-snooping"], policy.rows[0]["stp"]), ("stp", "true", True))
        # The rapid protocol comes on top of the other.
        self.run_line("/interface bridge set br1 protocol-mode=rstp")
        self.assertEqual((policy.rows[0]["stp"], policy.rows[0]["rstp"]), (True, True))
        self.assertEqual(self.machine.table("interface/bridge")[0]["protocol-mode"], "rstp")
        self.run_line("/interface bridge set br1 protocol-mode=stp")
        self.assertEqual((policy.rows[0]["stp"], policy.rows[0]["rstp"]), (True, False))
        # Nothing to change asks nothing.
        asked = list(self.backend.asked)
        self.run_line("/interface bridge set br1 protocol-mode=stp")
        self.assertEqual(self.backend.asked, asked)
        # The policy names its bridge and follows it to a new name.
        self.run_line("/interface bridge set br1 name=br2")
        self.assertEqual([(row["bridge"], row["stp"], row["igmp-snooping"]) for row in policy.rows], [("br2", True, True)])
        self.assertEqual(self.machine.table("interface/bridge")[0]["protocol-mode"], "stp")
        self.assertEqual(self.backend.asked[-1][:3], ("rename", "br1", "br2"))
        # A bridge that runs as the kernel made it needs no policy.
        self.run_line("/interface bridge add name=plain igmp-snooping=yes protocol-mode=none")
        self.assertEqual([row["bridge"] for row in policy.rows], ["br2"])
        self.run_line("/interface bridge remove br2")
        self.assertEqual((policy.rows, sorted(self.backend.links)), ([], ["plain"]))


class Sessions(unittest.TestCase):
    def test_a_session_has_the_name_that_the_interface_list_gives_it(self):
        rows = [{"dynamic": "true", "interface": "ppp12", "actual-interface": "ppp12"},
                {"dynamic": "true", "gateway": "10.0.0.1%orsstp0,ppp12", "immediate-gw": "10.0.0.1%orsstp0,ppp12"},
                {"dynamic": "false", "gateway": "ppp12", "immediate-gw": "ppp12"},
                {"dynamic": "true", "interface": "ppp1"}, {"dynamic": "true", "interface": "my-ppp12"}]
        with patch("openros_winbox_interfaces_windows.tunnels", return_value=({}, {"ppp12": "<pppoe-a>", "orsstp0": "<sstp-b>"})) as asked, \
                patch("openros_ovpn.shared", return_value={}):
            engine.by_session_name(rows[4:], ("interface",))
            asked.assert_not_called()
            engine.by_session_name(rows, ("interface", "actual-interface", "gateway", "immediate-gw"))
            asked.assert_called_once()
        self.assertEqual(rows, [
            {"dynamic": "true", "interface": "<pppoe-a>", "actual-interface": "<pppoe-a>"},
            {"dynamic": "true", "gateway": "10.0.0.1%<sstp-b>,<pppoe-a>", "immediate-gw": "10.0.0.1%<sstp-b>,<pppoe-a>"},
            {"dynamic": "false", "gateway": "ppp12", "immediate-gw": "<pppoe-a>"},
            {"dynamic": "true", "interface": "ppp1"}, {"dynamic": "true", "interface": "my-ppp12"}])


class Locks(unittest.TestCase):
    def test_two_clients_that_save_at_once_wait_for_each_other(self):
        """WinBox holds the write lock when it calls the engine, and a backend takes that lock below the engine."""
        done, meet = [], threading.Barrier(2, timeout=5)

        class Store:
            @staticmethod
            def change(name, verb, args):
                with engine.WRITE_LOCK:
                    time.sleep(.05)
                    done.append(name)

        with tempfile.TemporaryDirectory() as folder:
            router = engine.Engine({"ip/pool": engine.Memory()}, path=Path(folder) / "engine.json", permit=lambda: None)

            def change(name, verb, args):
                with router.state():
                    Store.change(name, verb, args)
            router.change = change

            def api():
                meet.wait()
                for _ in range(5):
                    router.command(["ip", "pool", "add", "name=a", "ranges=10.0.0.1"])

            def winbox():
                meet.wait()
                for _ in range(5):
                    with engine.WRITE_LOCK:
                        router.command(["ip", "pool", "add", "name=b", "ranges=10.0.0.2"])
            threads = [threading.Thread(target=work, daemon=True) for work in (api, winbox)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(10)
            self.assertFalse(any(thread.is_alive() for thread in threads), "two changes wait for each other for ever")
        self.assertEqual(len(done), 10)


class Refusals(unittest.TestCase):
    """What the reference refuses is refused in its words. See refusals() in tools/reference_model.py."""

    def setUp(self):
        stores = {name: engine.Settings() if engine.menus()[name]["single"] else engine.Memory() for name in (
            "ip/pool", "ip/dhcp-server", "ip/dns", "ip/ipsec/peer", "queue/type", "queue/simple")}
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.engine = engine.Engine(stores, path=Path(folder.name) / "engine.json", version="RouterOS 7.24.8")
        mock = patch.object(self.engine, "names", lambda menu: [row["name"] for row in stores[menu].items.values()])
        mock.start()
        self.addCleanup(mock.stop)
        for name in ("lab1", "lab2", "other"):
            self.run_line(f"ip/pool add name={name} ranges=192.0.2.1")

    def run_line(self, line):
        path, *words = line.split()
        return self.engine.command([*path.split("/"), *words])

    def refused(self, line):
        with self.assertRaises(engine.EngineError) as raised:
            self.run_line(line)
        return str(raised.exception)

    def test_a_value_that_names_an_item(self):
        check = lambda value: self.engine.checked("ip/dhcp-server", "address-pool", value)
        for value, said in (("nosuch", "input does not match any value of address-pool"),
                            ("lab", "ambiguous value of address-pool, more than one possible value matches input")):
            with self.subTest(value=value), self.assertRaisesRegex(engine.EngineError, f"^{said}$"):
                check(value)
        self.assertEqual([check(value) for value in ("lab1", "oth", "static-only", "static", "*7")],
                         ["lab1", "other", "static-only", "static-only", "*7"])

    def test_a_name_goes_with_its_item(self):
        line = "ip/dhcp-server add name={} interface=*1 address-pool=lab1"
        self.run_line(line.format("a"))
        self.run_line("ip/pool set lab1 name=lab9")
        self.assertEqual(self.refused(line.format("b")), "input does not match any value of address-pool")

    def test_words_numbers_and_nothing(self):
        for menu, key, value, said in (
                ("ip/dns", "cache-size", "zz", "value of cache-size contains invalid trailing characters"),
                ("ip/dns", "cache-size", "1", "value of cache-size out of range (64..4294967295)"),
                ("ip/dns", "allow-remote-requests", "1", "invalid value of allow-remote-requests, must be either yes or no"),
                ("ip/ipsec/peer", "disabled", "", "invalid value of disabled, must be either yes or no"),
                ("queue/simple", "max-limit", "5M/zz", "value of download-max-limit contains invalid trailing characters"),
                ("queue/simple", "max-limit", "5M/", "separator character should not be last in the value of max-limit"),
                ("queue/simple", "priority", "1/9", "value of download-priority out of range (1..8)")):
            with self.subTest(key=key, value=value):
                verb = "set" if engine.menus()[menu]["single"] else "add"
                self.assertEqual(self.refused(f"{menu} {verb} {key}={value}"), said)
        for menu, key, value in (("queue/simple", "max-limit", "5M"), ("queue/simple", "max-limit", "5M/10M"), ("queue/simple", "priority", "1/8")):
            self.assertEqual(self.engine.checked(menu, key, value), value)
        # A word with a value of its own behind it.
        self.assertEqual(self.engine.checked("certificate", "subject-alt-name", "IP:192.0.2.1,DNS:a.example"), "IP:192.0.2.1,DNS:a.example")

    def test_a_name_that_is_taken(self):
        for line, said in (("ip/pool add name=lab1 ranges=192.0.2.2", "failure: pool with such name exists"),
                           ("ip/pool set lab2 name=lab1", "failure: pool with such name exists"),
                           ("queue/type add name=a kind=pfifo", "failure: name already used")):
            with self.subTest(line=line):
                if line.startswith("queue"):
                    self.run_line(line)
                self.assertEqual(self.refused(line), said)

    def test_undo_brings_back_what_there_was(self):
        import openros_journal as journal
        line = "ip/dhcp-server add name=s interface=*1 address-pool=gone"
        self.assertEqual(self.refused(line), "input does not match any value of address-pool")
        with journal.quietly():
            self.run_line(line)

    def test_a_secret_is_not_in_the_text(self):
        for menu, keys in engine.refusals("ip/dns") and engine._refusals["menus"].items():
            for key, entry in keys.items():
                if engine.PRIVATE.search(key) and entry[0] is not None:
                    with self.subTest(menu=menu, key=key):
                        self.assertNotIn("Qx7", engine.refused(menu, key, "Qx7"))
                        self.assertNotIn("'Q'", engine.refused(menu, key, "Qx7"))

    def test_a_hardware_address_in_any_form(self):
        for value in ("02:00:00:00:00:AB", "02-00-00-00-00-ab", "0200.0000.00ab", "0200000000ab", "2:0:0:0:0:ab"):
            self.assertEqual(engine.parse({"k": "mac"}, value, "mac-address"), "02:00:00:00:00:AB")
        for value in ("", "2:0:0:0:0", "02:00:00:00:00:0G", "0200.0000", "200.0.ab", "02:00:00:00:00:001"):
            with self.subTest(value=value), self.assertRaises(engine.EngineError):
                engine.parse({"k": "mac"}, value, "mac-address")

    def test_no_fixed_word_is_an_item_of_the_recorded_router(self):
        """A name such as ether1 among the fixed words shows a property that names items, and another router has others."""
        own = {"ether1", "lo", "serial0", "default-anonymous"}
        for menu, keys in engine.refusals("ip/dns") and engine._refusals["menus"].items():
            for key, entry in keys.items():
                if entry[6] == 3 and not entry[8:]:
                    self.assertEqual(own & set(engine._refusals["words"][entry[7]]), set(), f"{menu} {key}")
        machine = engine.Engine({name: engine.Memory() for name in ("interface", "queue/tree", "port", "user-manager/user/group")})
        for menu, key, name in (("queue/tree", "parent", "bridge1"), ("system/console", "port", "usb1"), ("user-manager/user", "group", "guests")):
            with self.subTest(menu=menu, key=key):
                machine.names = lambda _menu, name=name: [name]
                self.assertEqual(machine.checked(menu, key, name), name)
                with self.assertRaises(engine.EngineError):
                    machine.checked(menu, key, "nosuch")

    def test_the_reference_took_what_it_listed(self):
        """The check refuses no value of a recorded router. These are its own, and no command can give them."""
        folder = HERE.parent / "docs/reference"
        state, shapes = [json.loads((folder / f"{name}-7.24.8.json").read_text(encoding="utf-8"))["menus"] for name in ("state", "shapes")]
        names = ["ether1", "lo", *sorted(set(re.findall(r"\blab[a-z0-9]+", json.dumps([state, shapes]))))]
        machine, found, seen = engine.Engine({}), set(), 0

        class Every(dict):
            def __contains__(self, name):
                return True

        machine.stores, machine.names = Every(), lambda menu: names
        for name, menu in engine.menus().items():
            shape, settable = shapes.get(name, {}), {*menu["set"], *(menu.get("add") or ())}
            for row in (*(state.get(name, {}).get("rows") or ()), *(shape.get(part) or {} for part in ("row", "full", "given"))):
                for key, value in row.items():
                    if key in settable and isinstance(value, str) and "<" not in value:
                        seen += 1
                        try:
                            self.assertEqual(machine.checked(name, key, value), value)
                        except engine.EngineError:
                            found.add((name, key, value))
        self.assertGreater(seen, 4000)
        self.assertEqual(found - {("iot/lora/servers", "key", "")}, {("ip/dns/static", "type", "(unknown)"), ("ip/route", "distance", "0"), ("ipv6/route", "distance", "0"),
                                 ("port/remote-access", "ip-port", "0"), ("tool/traffic-generator/stream", "packet-size", "65550")})


class Placed(unittest.TestCase):
    """What the console says about a value, with its place."""

    def test_the_answers_of_the_reference(self):
        run = fixture.router()
        run("/ip/pool/add name=a ranges=192.0.2.1 comment=abc")
        for line, said in (
                ("/ip/firewall/filter/add chain=input action=zz", "syntax error (line 1 column 44)"),
                (':local v zz; /ip/firewall/filter/add chain=input action=$v',
                 "input does not match any value of action (/ip/firewall/filter/add (action); line 1)"),
                ("/ip/pool/add name=b ranges=zz", "value of range expects range of ip addresses (/ip/pool/add (range); line 1)"),
                ("/ip/pool/add name=a ranges=192.0.2.2", "failure: pool with such name exists (/ip/pool/add; line 1)"),
                ("/ip/pool/find foo=1", "bad parameter foo (line 1 column 20)"),
                ("/ip/pool/find foo=1 name=1", "bad parameter foo (line 1 column 20)"),
                ("/ip/pool/find !foo", "syntax error (line 1 column 15)"),
                ("/ip/pool/set a zz", "bad parameter zz (line 1 column 18)"),
                ("/ip/pool/remove a zz", "bad parameter zz (line 1 column 21)"),
                ("/ip/pool/remove", "Script Error: missing value(s) of argument(s) numbers (/ip/pool/remove; line 1)"),
                ("/ip/firewall/filter/comment", "Script Error: missing value(s) of argument(s) comment numbers (/ip/firewall/filter/comment; line 1)"),
                ("/ip/dns/print where name=x", "bad parameter where (line 1 column 20)"),
                ("/ip/dns/set zz", "bad parameter zz (line 1 column 15)"),
                ("/ip/pool/get 0 .id", "input does not match any value of value-name (/ip/pool/get (value-name); line 1)")):
            with self.subTest(line=line):
                self.assertEqual(run(line)[0], said)

    def test_a_name_with_nothing_behind_it_is_not_given(self):
        run = fixture.router()
        run("/ip/pool/add name=a ranges=192.0.2.1 comment=abc")
        run("/ip/pool/set a name= comment=")
        self.assertEqual(run(':put "$[/ip/pool/get a comment]"')[0], "abc")
        run('/ip/pool/set a comment=""')
        self.assertEqual(run(':put "$[/ip/pool/get a comment]"')[0], "")

    def test_an_error_for_each_kind_of_value(self):
        said = engine.refused("ip/dhcp-server/lease", "address", "zz")
        place = "(/ip/dhcp-server/lease/add ({}); line 1)"
        run = lambda words: (_ for _ in ()).throw(engine.EngineError(said))
        with self.assertRaises(language.ScriptError) as raised:
            language.run("/ip/dhcp-server/lease/add address=zz", run, {}, console=True)
        self.assertEqual(str(raised.exception), "\r\n".join((
            "invalid value for argument address:", "    invalid value for argument ip-address " + place.format("ip-address"),
            "    input does not match any value of pool " + place.format("pool"))) + " " + place.format("address"))


class Read(unittest.TestCase):
    def test_a_script_reads_what_the_recorded_router_gave_one(self):
        recorded = Path(__file__).resolve().parents[1] / "docs/reference/values-7.24.8.json"
        if not recorded.exists():
            self.skipTest("the recording is not part of this tree")
        # What counts or changes by itself, and values the recorded router wrote another way than its own listing.
        moving = {"system/history", "system/resource/irq", "routing/stats/step", "routing/stats/process", "routing/ospf/lsa"}
        apart = {("interface/ethernet", "rx-packet"), ("interface/ethernet", "tx-packet"), ("ip/route", "immediate-gw"), ("ipv6/route", "immediate-gw"),
                 ("ipv6/firewall/address-list", "timeout"), ("mpls/traffic-eng/tunnel", "auto-bandwidth-range"),
                 ("routing/bgp/connection", "remote.address"), ("tool/traffic-generator/packet-template", "assumed-raw-header")}
        checked = 0
        for menu, props in json.loads(recorded.read_text(encoding="utf-8"))["menus"].items():
            for key, samples in props.items():
                prop = engine.menus().get(menu, {"props": {}})["props"].get(key)
                if prop is None or menu in moving or (menu, key) in apart or prop["k"] == "flag":
                    continue
                for written, kind, text in samples:
                    if written is None or written.startswith("*"):
                        continue
                    found = engine.typed(prop, written)
                    seen = language.kind(found)
                    seen += ":" + (language.kind(found[0]) if found else "nothing") if seen == "array" else ""
                    if (seen, language.text(found)) != (kind, text):
                        self.fail(f"/{menu} {key}: {written!r} is {kind} {text!r}, here {seen} {language.text(found)!r}")
                    checked += 1
        self.assertGreater(checked, 5000)

    def test_what_a_value_is_to_a_script(self):
        for menu, key, value, wanted in (
                ("snmp", "trap-generators", "start-trap,interfaces", ["start-trap", "interfaces"]), ("snmp", "trap-target", "", []),
                ("snmp", "src-address", "::", "::"), ("system/clock", "gmt-offset", "+02:00", 7200),
                ("system/clock", "gmt-offset", "-03:30", -12600), ("interface", "mtu", "1500", 1500), ("interface", "mtu", "auto", 0),
                ("container/config", "memory-high", "unlimited", 0), ("queue/simple", "max-limit", "5500000/1234567", "5500k/1234567"),
                ("queue/simple", "rate", "0/0", "0bps/0bps")):
            with self.subTest(menu=menu, key=key, value=value):
                self.assertEqual(engine.typed(engine.menus()[menu]["props"][key], value), wanted)
        for menu, key, value, kind in (("system/clock", "time", "10:20:30", "time"), ("system/resource", "uptime", "1d2h", "time"),
                                       ("routing/route", "dst-address", "192.0.2.0/24", "ip-prefix"), ("routing/route", "nexthop-id", "*A", "id"),
                                       ("routing/id", "dynamic-id", "192.0.2.1", "ip"), ("routing/route", "immediate-gw", "192.0.2.1%ether1", "array")):
            with self.subTest(menu=menu, key=key):
                self.assertEqual(language.kind(engine.typed(engine.menus()[menu]["props"][key], value)), kind)


class Clearing(unittest.TestCase):
    def test_only_a_menu_that_can_unset_takes_an_empty_number_or_switch(self):
        import openros_sections as sections
        page = {"fields": [{"key": key, "type": kind, "ro": False, "required": key == "id"}
                           for key, kind in (("hold", "number"), ("bfd", "bool"), ("id", "number"), ("name", "string"))]}
        self.assertEqual(sections._validate(page, {"hold": "", "bfd": "", "name": ""}, clears=True),
                         {"hold": "", "bfd": "", "name": ""})
        for values, options in (({"hold": ""}, {}), ({"bfd": ""}, {}), ({"id": ""}, {"clears": True}),
                                ({"id": "1", "hold": ""}, {"clears": True, "creating": True})):
            with self.subTest(values=values), self.assertRaises(ValueError):
                sections._validate(page, values, **options)


if __name__ == "__main__":
    unittest.main()
