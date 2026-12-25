# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The console's interface menus: their rows, the items that wait for something, and the commands that watch a link."""
import itertools
import json
from pathlib import Path
import shlex
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rootfs/usr/local/bin"))
sys.path.insert(0, str(ROOT / "tests"))
import engine_fixture
import openros_engine_interfaces as menus
import openros_hardware as hardware
import openros_interfaces as links
import openros_interfaces_monitor as monitor
import openros_redundancy as redundancy
import openros_script_bindings as bindings
import openros_vrrp as vrrp
from openros_engine import Engine, EngineError, Incomplete


class Stores(unittest.TestCase):
    def store(self, kind, *arguments, **data):
        """A store with a state of its own."""
        found = kind(*arguments)
        found.engine = SimpleNamespace(open=data, stores={getattr(found, "menu", ""): found})
        return found

    def mock(self, where, name, *arguments, **options):
        return self.enterContext(patch.object(where, name, *arguments, **options))

    def test_item_numbers_stay_with_their_interface(self):
        engine = SimpleNamespace(open={})
        self.assertEqual(menus.numbered(engine, ["ether2", "ether1", "lo"]), {"lo": "*1", "ether1": "*2", "ether2": "*3"})
        self.assertEqual(menus.numbered(engine, ["ether1", "br1", "lo"]), {"lo": "*1", "ether1": "*2", "br1": "*4"})
        self.assertEqual(menus.numbered(engine, ["ether2"]), {"ether2": "*3"})
        self.assertNotEqual(menus.foreign("*D2"), "*2")

    def test_times_of_a_tunnel(self):
        self.assertEqual(menus.keepalive("90"), "1m30s,10")
        self.assertEqual(menus.keepalive("10s,3"), "10s,3")
        self.assertEqual((menus.keepalive(""), menus.keepalive("disabled")), ("", "disabled"))
        with self.assertRaises(EngineError):
            menus.keepalive("often")
        self.assertEqual((menus.milliseconds("1s500ms"), menus.short("1500"), menus.short("0")), ("1500", "1s500ms", "0ms"))

    def test_a_port_that_its_guard_closed(self):
        rapid = {"guarded": True, "rstp": True, "edge": False}
        port = {**links.PORT, "interface": "a", "bridge": "br1", "disabled": False, "managed": True, "inactive": False, "status": "3",
                "hw": links.YES, "forwarding": "false", "role": "disabled port", "rapid": rapid}
        self.mock(links, "ports", side_effect=lambda: [dict(port)])
        self.mock(links.net, "command", return_value="[]")
        row, = self.store(menus.Ports, "interface/bridge/port").rows()
        self.assertEqual((row["inactive"], row["status"]), ("true", "inactive"))
        self.assertIn("BPDU guard", row[".about"])
        self.assertNotIn("role", row)

    def test_an_export_names_the_protocol_of_a_bridge_that_is_not_the_usual_one(self):
        spec, words = menus.Bridge().spec, Engine.__new__(Engine).export_words
        self.assertEqual({mode: [word for word in words(spec, {"name": "br1", "protocol-mode": mode}, False) if "mode" in word]
                          for mode in ("rstp", "stp", "none")}, {"rstp": [], "stp": ["protocol-mode=stp"], "none": ["protocol-mode=none"]})

    def test_a_bridge_says_that_its_protocol_did_not_start(self):
        for live, text in (({"stp-missing": "none"}, "without one"), ({"stp-missing": "stp"}, "first spanning tree"),
                           ({"stp-silent": True}, "stay closed"), ({}, None)):
            row = {"name": "br1", "protocol-mode": "none" if "stp-missing" in live else "rstp"}
            with self.subTest(live=live), patch.object(menus.Bridges, "rows", return_value=[row]), \
                    patch.object(links, "view", return_value=([{"name": "br1", "kind": "bridge", **live}], [])):
                store = menus.Bridge()
                row, = store.rows()
                with patch.object(menus.Bridges, "derive"):
                    store.derive(row)
                self.assertEqual(row["protocol-mode"], "rstp")
                # To set the mode again tries again.
                self.assertEqual(Engine.differing(store.spec, (), {**row, "_key": "br1"}, {"protocol-mode": "rstp"}),
                                 {"protocol-mode": "rstp"} if "stp-missing" in live else {})
                self.assertIn(text, row[".about"]) if text else self.assertNotIn(".about", row)

    def test_a_port_keeps_its_place_in_the_list(self):
        port = {**links.PORT, "bridge": "br1", "disabled": False, "managed": True, "inactive": True, "status": "", "hw": links.YES}
        self.mock(links, "ports", side_effect=lambda: [{**port, "interface": name} for name in ("a", "b", "c")])
        store = self.store(menus.Ports, "interface/bridge/port")
        store.move("c", "a")
        self.assertEqual([row["interface"] for row in store.rows()], ["c", "a", "b"])
        store.move("c", None)
        self.assertEqual([row["interface"] for row in store.rows()], ["a", "b", "c"])
        self.assertEqual(store.renamed("a", "z"), "z")
        self.assertEqual(store.engine.open["interface/bridge/port"]["order"], ["z", "b", "c"])
        row = store.rows()[-1]
        self.assertEqual((row["horizon"], row["status"], row["inactive"]), ("none", "inactive", "true"))
        self.assertNotIn("role", row)

    def test_what_waits_for_a_port_is_tried_again(self):
        self.mock(links.net, "load", return_value={"ports": {"a": "br1"}})
        self.mock(links, "_exists", side_effect=lambda name: name != "gone")
        menus.waiting("br1", ["a", "br1", "gone"])
        with self.assertRaisesRegex(Incomplete, "b is not a port of br1"):
            menus.waiting("br1", ["a", "b"])
        ready = []

        def add(values):
            if not ready:
                raise Incomplete("not yet")
            return "*7"

        entry = {"drafts": {"draft-1": {"bridge": "br1"}}, "ids": {"draft-1": 5}, "extra": {"draft-1": {"comment": "lab"}}}
        engine = SimpleNamespace(open={"menu": entry}, stores={"menu": SimpleNamespace(add=add)})
        menus.settle(engine, "menu", "another")
        self.assertIn("draft-1", entry["drafts"])
        ready.append(True)
        menus.settle(engine, "menu")
        self.assertEqual(entry, {"drafts": {}, "ids": {"*7": 5}, "extra": {"*7": {"comment": "lab"}}})

    def test_keys_of_a_peer_are_for_those_who_may_read_them(self):
        peer = {".id": "*1", "interface": "wg1", "public-key": "P", "private-key": "secret", "preshared-key": "", "disabled": False,
                "allowed-address": "192.0.2.1/32", "name": "peer1", "about": "a note"}
        self.mock(links.net, "load", return_value={})
        self.mock(links, "peers", return_value=[peer])
        store = self.store(menus.Peers, "interface/wireguard/peers")
        trusted = self.mock(menus.windows(), "trusted", return_value=True)
        row, = store.rows()
        self.assertEqual((row["private-key"], row[".about"]), ("secret", "a note"))
        self.assertNotIn("about", row)
        trusted.return_value = False
        row, = store.rows()
        self.assertNotIn("secret", json.dumps(row))
        self.assertEqual(row["_hidden"].keys(), {"private-key", "preshared-key"})

    def test_a_link_without_a_port_shows_its_key_to_the_same(self):
        store = self.store(menus.Macsec, "interface/macsec")
        made = store.prepare({"interface": "ether1"}, None, {})
        self.assertRegex(made["cak"] + made["ckn"], "^[0-9A-F]{96}$")
        self.assertEqual(store.prepare({"interface": "ether1"}, {"cak": "1"}, {}), {"interface": "ether1"})
        trusted = self.mock(menus.windows(), "trusted", return_value=False)
        row = dict(made)
        store.derive(row)
        self.assertNotIn("cak", row)
        self.assertTrue(row[".about"])
        trusted.return_value = True
        row = dict(made)
        store.derive(row)
        self.assertEqual((row["cak"], row["status"]), (made["cak"], "inactive"))

    def test_words_of_vrrp(self):
        store = self.store(menus.Vrrp, "interface/vrrp")
        wanted = store.prepare({"interval": "1500ms", "group-master": "self"}, None, {"interval": "1500ms", "group-master": "self"})
        self.assertEqual(wanted, {"interval": "1s500ms", "group-authority": "self"})
        self.assertEqual(store.prepare({"group-authority": "none"}, None, {}), {"group-authority": ""})


COPPER = "10baseT/Half 10baseT/Full 100baseT/Half 100baseT/Full 1000baseT/Full"


class Keepalives(unittest.TestCase):
    """A tunnel that has no keepalive, from the command that says so to an import of its export."""

    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        engine_fixture.private(self, str(self.folder))
        self.enterContext(patch.object(links, "view", side_effect=lambda: (list(self.made.values()), {})))
        self.enterContext(patch.object(links, "change", side_effect=self.change))
        self.empty()

    def empty(self):
        """A router without a tunnel."""
        self.made, self.number = {}, getattr(self, "number", 0) + 1
        self.router = Engine({KIND[0]: menus.Tunnel(KIND[0], kind) for kind, KIND in menus.KINDS.items() if kind in links.TUNNELS},
                             path=self.folder / f"engine-{self.number}.json")

    def change(self, kind, verb, dev, attrs):
        """In place of the kernel: the options are kept as openros_interfaces keeps them."""
        old = self.made.get(dev, {**links.OPTIONS[kind], "kind": kind, "disabled": False, "running": False, "mtu": "0"})
        row = {**old, **attrs}
        self.made.pop(dev, None)
        self.made[row["name"]] = row
        return row["name"]

    def run_line(self, line):
        return self.router.command(shlex.split(line))

    def export(self, menu):
        path = "/" + menu.replace("/", " ") + " "
        return [line.removeprefix(path) for line in self.run_line(f"/{menu} export terse").split("\n") if line.startswith(path)]

    def keepalive(self, menu):
        with self.router.state() as data:
            row, = self.router.rows(menu, data)
        return row.get("keepalive")

    def test_a_new_tunnel_has_the_usual_one(self):
        for menu, usual in (("interface/gre", "10s,10"), ("interface/6to4", None)):
            with self.subTest(menu):
                self.run_line(f"/{menu} add name=t1 remote-address=192.0.2.2")
                self.assertEqual(self.keepalive(menu), usual)
                self.assertEqual(self.made["t1"]["keepalive"], usual or "")
                self.assertEqual(self.export(menu), [f"add {'' if usual else '!keepalive '}name=t1 remote-address=192.0.2.2"])
                self.empty()

    def test_none_stays_none_after_an_import(self):
        for menu, far in (("interface/gre", "192.0.2.2"), ("interface/ipip", "192.0.2.2"), ("interface/6to4", "192.0.2.2"),
                          ("interface/gre6", "2001:db8::2"), ("interface/ipipv6", "2001:db8::2")):
            with self.subTest(menu):
                self.run_line(f"/{menu} add name=t1 remote-address={far} !keepalive")
                self.assertIsNone(self.keepalive(menu))
                line, = self.export(menu)
                self.assertIn("!keepalive", line.split())
                self.empty()
                self.run_line(f"/{menu} {line}")
                self.assertEqual((self.made["t1"]["keepalive"], self.keepalive(menu), self.export(menu)), ("", None, [line]))
                self.empty()

    def test_an_item_that_was_not_complete_at_first(self):
        for menu, first, later in (("interface/6to4", "name=t1", "remote-address=192.0.2.2"),
                                   ("interface/gre6", "name=t1 remote-address=192.0.2.2", "remote-address=2001:db8::2")):
            for words, wanted in (("!keepalive", None), ("keepalive=20s,3", "20s,3")):
                with self.subTest(menu, words=words):
                    self.run_line(f"/{menu} add {first} {words}")
                    self.assertEqual((self.made, self.keepalive(menu)), ({}, wanted))
                    self.run_line(f"/{menu} set t1 {later}")
                    self.assertEqual((self.made["t1"]["keepalive"], self.keepalive(menu)), (wanted or "", wanted))
                    line, = self.export(menu)
                    self.empty()
                    self.run_line(f"/{menu} {line}")
                    self.assertEqual(self.keepalive(menu), wanted)
                    self.empty()

    def test_turned_on_and_off(self):
        self.run_line("/interface/ipip add name=t1 remote-address=192.0.2.2")
        for words, wanted in (("!keepalive", None), ("keepalive=5", "5s,10"), ("comment=x", "5s,10"), ("!keepalive comment=y", None)):
            self.run_line("/interface/ipip set t1 " + words)
            self.assertEqual(self.keepalive("interface/ipip"), wanted)
        with self.assertRaisesRegex(EngineError, "keepalive-interval is out of range"):
            self.run_line("/interface/ipip set t1 keepalive=0s,3")

    def test_eoip_says_it_in_another_way(self):
        store = menus.Eoip("interface/eoip", "1458")
        self.assertEqual(store.attributes({}, ["keepalive"]), {"keepalive": "disabled"})
        self.assertEqual(store.attributes({"keepalive": "10s,3"}, ["keepalive"]), {"keepalive": "10s,3"})
        row = {"keepalive": "disabled"}
        store.derive(row)
        self.assertNotIn("keepalive", row)


class Negotiation(unittest.TestCase):
    """What a port offers to the other end, and which part of it somebody has set."""

    def test_names_of_link_modes(self):
        self.assertEqual(hardware.mode_names(COPPER), hardware.USUAL_MODES)
        self.assertEqual(hardware.mode_names("2500baseT/Full 40000baseSR4/Full 100000baseLR4_ER4/Full 10000baseKR/Full"),
                         "2.5G-baseT,40G-baseSR4-LR4,100G-baseSR4-LR4")
        self.assertEqual(hardware.mode_names(None), "")
        # A window lists the same modes by their number.
        self.assertEqual({str(n): name for n, name in menus.windows().LINK_MODES["map"].items()}["25"], "40G baseSR4 LR4")

    def row(self, own=None, **driver):
        driver = {"negotiates": True, "supported": COPPER, "advertise": hardware.USUAL_MODES, "auto-negotiation": True, **driver}
        return {**driver, **hardware._negotiation(driver, own or {})}

    def test_a_driver_that_does_not_negotiate(self):
        port = {"negotiates": False, "supported": None, "advertise": "", "auto-negotiation": False}
        row = self.row(**port)
        self.assertEqual((row["auto-negotiation"], row["advertise"]), (True, hardware.USUAL_MODES))
        self.assertIs(self.row({"auto-negotiation": False, "speed": 1000}, **port)["auto-negotiation"], False)

    def test_what_waits_until_the_port_negotiates_again(self):
        row = self.row({"advertise": "1G-baseT-full"}, **{"auto-negotiation": False, "advertise": ""})
        self.assertEqual((row["auto-negotiation"], row["advertise"]), (False, "1G-baseT-full"))

    def test_what_the_driver_is_told(self):
        with patch.object(hardware, "_tool") as tool, patch.object(hardware, "_ethtool", return_value={"Supported link modes": COPPER}):
            hardware._ethernet("ether2", {"auto-negotiation": True, "advertise": "100M-baseT-full,1G-baseT-full"})
            self.assertEqual(" ".join(tool.call_args[0]), "-s ether2 autoneg on advertise 10baseT/Half off 10baseT/Full off "
                             "100baseT/Half off 100baseT/Full on 1000baseT/Full on")
            hardware._ethernet("ether2", {"auto-negotiation": False, "speed": 100, "duplex": "full", "advertise": "1G-baseT-full"})
            self.assertNotIn("advertise", tool.call_args[0])
            with self.assertRaisesRegex(ValueError, "does not have every link mode"):
                hardware._ethernet("ether2", {"advertise": "10G-baseT"})

    def test_an_export_names_what_somebody_set(self):
        port = {**links.OPTIONS["ethernet"], "name": "ether2", "default-name": "ether2", "kind": "ethernet", "mac-address": "02:00:00:00:00:02",
                "permanent-mac-address": "02:00:00:00:00:02", "mtu": "1500", "disabled": False, "running": True, "slave": False,
                "arp": "enabled", "supported": COPPER, "advertise": "1G-baseT-full", "auto-negotiation": True, "rx-flow-control": "on",
                "tx-flow-control": "on"}
        store = menus.Ethernet("interface/ethernet")

        def words(**more):
            with patch.object(store, "found", return_value=[{**port, **more}]):
                store.engine = SimpleNamespace(open={})
                row, = store.rows()
            return {key: value for key, value in row["_usual"].items() if row.get(key) != value}.keys()
        # What the driver does by itself is not a setting.
        self.assertEqual(words(), {"disable-running-check"})
        self.assertEqual(words(saved="advertise=1G-baseT-full"), {"disable-running-check", "advertise"})
        self.assertEqual(words(**{"mac-address": "02:00:00:00:00:09", "name": "wan", "disabled": True}),
                         {"disable-running-check", "mac-address", "name", "disabled"})


class Routers(unittest.TestCase):
    """VRRP: what keepalived is told, and what is said about each virtual router."""
    LINKS = {"ether1": {"link_type": "ether", "flags": ["MULTICAST", "UP", "LOWER_UP"]},
             "ether2": {"link_type": "ether", "flags": ["MULTICAST", "UP"]},
             "ether3": {"link_type": "ether", "flags": ["MULTICAST", "UP", "LOWER_UP"], "master": "br1"}}

    def router(self, name="v1", **values):
        return {".id": "*" + name.upper(), "name": name, "interface": "ether1", "comment": "", **redundancy.DEFAULTS[redundancy.VRRP],
                "disabled": False, **{key.replace("_", "-"): value for key, value in values.items()}}

    def test_settings(self):
        for text, kept in (("1500ms", "1.5s"), ("1", "1s"), ("00:00:02", "2s"), ("10ms", "0.01s")):
            self.assertEqual(vrrp.clean("interval", text), kept)
        for key, value in (("interval", "0"), ("interval", "5m"), ("password", "abcdefghi"), ("password", 'a"b'), ("password", "a\\b"),
                           ("password", "a\nb"), ("password", "\u00e4"), ("group-authority", "a b"), ("authentication", "md5"),
                           ("arp", "reply-only"), ("connection-tracking-port", "0")):
            with self.assertRaises(ValueError, msg=(key, value)):
                vrrp.clean(key, value)
        self.assertEqual((vrrp.clean("password", "a b#!c"), vrrp.clean("remote-address", "0.0.0.0")), ("a b#!c", ""))
        for wrong in ({"authentication": "ah"}, {"interval": "41s"}, {"version": 2, "interval": "1.5s"}, {"group_authority": "v1"},
                      {"address": "192.0.2.1", "arp": "disabled"}, {"address": "192.0.2.1", "v3_protocol": "ipv6"}):
            with self.assertRaises(ValueError, msg=wrong):
                vrrp.check(self.router(**wrong))
        vrrp.check(self.router(version=2, authentication="simple", interval="200s"))

    def test_a_file_of_an_older_version(self):
        old = {key: value for key, value in self.router(address="192.0.2.1").items() if key not in vrrp.LATER or key == "address"}
        old[".id"] = "*12345678"
        tables = {path: [] for path in redundancy.LIMITS}
        tables[redundancy.PROXY] = [{".id": "*00000001", **redundancy.DEFAULTS[redundancy.PROXY]}]
        tables[redundancy.VRRP] = [old]
        redundancy.validate_settings({"schema": 1, "tables": tables})
        self.assertEqual(old.keys() & {"password", "arp"}, set())
        row = vrrp.upgraded(tables, redundancy.VRRP)[redundancy.VRRP][0]
        self.assertEqual((row["address"], row["authentication"], vrrp.own(row)), ("192.0.2.1", "none", False))

    def test_what_a_router_waits_for(self):
        config = {"addresses": [["v1", "192.0.2.1/32"], ["v2", "192.0.2.2/32"], ["v3", "2001:db8::1/64"]]}
        self.assertIsNone(vrrp.obstacle(self.router(), [], self.LINKS, config))
        for why, router in (("disabled", self.router(disabled=True)), ("unavailable", self.router(interface="ether9")),
                            ("unavailable", self.router(interface="ether3")), ("no-address", self.router("v3")),
                            ("no-address", self.router("v4")), ("no-group", self.router(group_authority="v2")),
                            ("no-password", self.router(version=2, authentication="simple"))):
            self.assertEqual(vrrp.obstacle(router, [router], self.LINKS, config), why)
        leader = self.router("v2", group_authority="self")
        member = self.router(group_authority="v2")
        self.assertIsNone(vrrp.obstacle(member, [leader, member], self.LINKS, config))
        self.assertEqual(vrrp.obstacle(member, [{**leader, "disabled": True}, member], self.LINKS, config), "no-group")
        # An IPv6 router always has the link-local address that belongs to its number.
        self.assertIsNone(vrrp.obstacle(self.router("v4", v3_protocol="ipv6"), [], self.LINKS, config))
        found = {"v1": {"192.0.2.1/32"}}
        states = [vrrp.state(self.router(**more), [], running, self.LINKS, config, found) for running, more in
                  ((True, {}), (False, {}), (True, {"interface": "ether2"}))]
        self.assertEqual(states, ["address-active", "unavailable", "link-down"])
        self.assertEqual(vrrp.state(self.router(), [], True, self.LINKS, config, {"v1": set()}), "waiting")

    def test_what_keepalived_is_told(self):
        config = {"addresses": [["v1", "192.0.2.1/24"], ["v1", "2001:db8::5/64"], ["v2", "2001:db8::1/64"], ["ether1", "192.0.2.9/24"]]}
        routers = [self.router(group_authority="self", version=2, authentication="simple", password="a b"),
                   self.router("v2", v3_protocol="ipv6", vrid=9, group_authority="v1", interval="1.5s", preemption_mode=False),
                   self.router("v3")]
        text = "\n".join(vrrp.instances(routers, self.LINKS, config))
        self.assertEqual(text.count("vrrp_instance "), 2)
        for part in ("    use_vmac v1\n    authentication {\n        auth_type PASS\n        auth_pass \"a b\"\n    }\n"
                     "    virtual_ipaddress {\n        192.0.2.1/24\n    }\n    virtual_ipaddress_excluded {\n        2001:db8::5/64\n    }",
                     "    advert_int 1.5\n    use_vmac v2\n    nopreempt\n    virtual_ipaddress {\n"
                     "        fe80::200:5eff:fe00:209/64\n        2001:db8::1/64\n    }",
                     "vrrp_sync_group OG_0 {\n    group {\n        OR_V1\n        OR_V2\n    }\n}"):
            self.assertIn(part, text)
        self.assertEqual((vrrp.mac(routers[0]), vrrp.mac(routers[1])), ("00:00:5E:00:01:01", "00:00:5E:00:02:09"))

    def test_a_script_runs_once_for_each_change(self):
        rows = [self.router(on_master="m", on_backup="b", on_fail="f")]
        self.enterContext(patch.object(vrrp, "rows", side_effect=lambda: rows))
        state = self.enterContext(patch.object(redundancy, "read"))
        watch, seen = bindings.Bindings(), []
        for now in ("waiting", "waiting", "address-active", "address-active", "link-down", "disabled", "waiting"):
            state.return_value = [{**rows[0], "state": now}]
            seen.append([event[0] for event in watch._vrrp()])
        self.assertEqual(seen, [[], [], ["vrrp-master"], [], ["vrrp-fail"], [], ["vrrp-backup"]])
        rows.append(self.router("v2", on_fail="f", on_master="m"))
        state.return_value = [{**rows[0], "state": "waiting"}, {**rows[1], "state": "no-address"}]
        self.assertEqual(watch._vrrp(), [])
        state.return_value[1]["state"] = "address-active"
        self.assertEqual(watch._vrrp(), [("vrrp-master", "v2", "m", {}, ("vrrp", "v2"))])
        # After a restart of the router the first state is news. After one of the scheduler it is not.
        for boot, found in ((True, ["v1", "v2"]), (False, [])):
            self.assertEqual([event[1] for event in bindings.Bindings(boot)._vrrp()], found)


class Commands(unittest.TestCase):
    ROWS = [{".id": "*1", "name": "a", "up": True, "speed": 2100, "modes": ["10M", "1G"]}, {".id": "*2", "name": "bridge", "speed": 7}]

    def run_command(self, entry, *words, rows=({"name": "a"},)):
        work, names = entry[0], entry[1]
        values = dict(word.split("=") if "=" in word else (word, "yes") for word in words)
        self.assertLessEqual({name for name in values if name in monitor.ONCE}, set(names))
        return work(values, list(rows))

    def test_a_reading_has_a_column_for_each_interface(self):
        text = monitor.listing(self.ROWS)
        self.assertEqual(text.split("\n"), ["   name: a    bridge", "     up: yes        ", "  speed: 2100 7     ", "  modes: 10M        ",
                                            "         1G         "])
        self.assertEqual(monitor.listing(self.ROWS[1:], True, {"speed": lambda value: f"{value}bps"}).split("\n"),
                         ["   name: bridge", "  speed:   7bps"])
        self.assertEqual(text.rows, [{".id": "*1", "modes": ["10M", "1G"], "name": "a", "speed": 2100, "up": True},
                                     {".id": "*2", "name": "bridge", "speed": 7}])

    def test_once_and_as_value(self):
        entry = monitor.monitor(lambda values, rows: [dict(row) for row in self.ROWS[:len(rows)]])
        self.assertEqual(self.run_command(entry, "once"), monitor.listing(self.ROWS[:1]))
        self.assertEqual(self.run_command(entry, "once", "as-value", "proplist=speed,up"), {".id": "*1", "speed": 2100, "up": True})
        self.assertEqual(len(self.run_command(entry, "as-value", rows=self.ROWS)), 2)
        with self.assertRaisesRegex(EngineError, "numbers"):
            self.run_command(entry, "once", rows=())
        for word in ("do=:put 1", "file=a", "append=a"):
            with self.assertRaises(EngineError):
                self.run_command(entry, "once", word)
        # REST and the API name the word without a value, and take texts.
        self.assertEqual(entry[0]({"once": ""}, [{}]), [{"name": "a", "up": "true", "speed": "2100", "modes": "10M,1G"}])

    def test_a_comment_stands_above_the_columns(self):
        entry = monitor.monitor(lambda values, rows: [dict(row) for row in self.ROWS])
        rows = [{".id": "*1", "name": "a", "comment": "to the office"}, {".id": "*2", "name": "bridge"}]
        shown = self.run_command(entry, "once", rows=rows)
        above = shown.split("   name:")[0]
        # It is as wide as the values, so it goes on in the next line.
        self.assertEqual("".join(above.split()).replace(";;;", ""), "totheoffice")
        self.assertNotIn("comment", shown)
        self.assertEqual(self.run_command(entry, "once", "as-value", rows=rows)[0]["comment"], "to the office")

    def test_a_monitor_goes_on_until_it_is_stopped(self):
        entry = monitor.monitor(lambda values, rows: [dict(self.ROWS[1])])
        self.mock_sleep = self.enterContext(patch.object(monitor.time, "sleep"))
        watch = self.run_command(entry, "interval=100ms")
        self.assertEqual(list(itertools.islice(watch.rows(lambda: True), 2)), [
            {".section": "0", "name": "bridge", "speed": "7"}, {".section": "1", "name": "bridge", "speed": "7"}])
        shown = []
        self.run_command(entry, "interval=100ms", "duration=0").show(shown.append, lambda: True)
        self.assertEqual(shown, [])

    def test_traffic_is_what_two_readings_differ_by(self):
        def reading(count):
            return [{"name": name, "kind": kind, **{f"{side}-{key}": count * factor for side in ("rx", "tx")
                     for key in ("packets", "bytes", "drops", "errors")}, "tx-queue-drops": 0}
                    for name, kind, factor in (("ether1", "ethernet", 1), ("ether2", "ethernet", 2), ("br1", "bridge", 5))]

        windows = SimpleNamespace(everything=unittest.mock.Mock(side_effect=[reading(100), reading(200)] * 3))
        rows = [{".id": f"*{at}", "name": name} for at, name in enumerate(("ether1", "ether2", "br1"), 2)]
        self.enterContext(patch.object(monitor, "windows", return_value=windows))
        self.enterContext(patch.object(monitor, "live", return_value=SimpleNamespace(table=lambda *_: rows)))
        self.enterContext(patch.object(monitor.time, "sleep"))
        self.enterContext(patch("openros_ppp_names.device"))
        clock = self.enterContext(patch.object(monitor.time, "monotonic", side_effect=[0, 2, 0, 2, 0, 2]))
        first, total = monitor.traffic({"interface": "*2,aggregate"}, None)
        self.assertEqual((first["name"], first["rx-bits-per-second"], first["tx-packets-per-second"]), ("ether1", 400, 50))
        # A bridge carries what its ports do, and counts no frame twice.
        self.assertEqual((total["rx-bits-per-second"], "name" in total), (1200, False))
        for wrong in ("gone", ""):
            with self.assertRaises(EngineError):
                monitor.traffic({"interface": wrong}, None)
        self.assertTrue(clock.called)

    def test_private_keys_of_a_file(self):
        self.enterContext(patch.object(monitor, "windows", return_value=SimpleNamespace(trusted=lambda: False)))
        for work in (monitor.wireguard_export, monitor.client_config):
            with self.assertRaisesRegex(EngineError, "private keys"):
                work({}, [{"name": "wg1", "_key": "*1"}])


if __name__ == "__main__":
    unittest.main()
