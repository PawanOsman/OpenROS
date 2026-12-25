# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The console's menus of the small IP services and SNMP: their rows, the items that wait, and their commands."""
from copy import deepcopy
from datetime import datetime, timedelta
import json
from pathlib import Path
import subprocess
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rootfs/usr/local/bin"))
import openros_engine_ip as menus
import openros_flow as flow
import openros_sections as sections
import openros_shares as shares
import openros_snmp as snmp
import openros_socks as socks
from openros_engine import EngineError, Incomplete
from openros_engine_menus import DnsStatic


class Backend:
    """The rows of some menus and the changes asked for."""
    sections = sections

    def __init__(self, **tables):
        self.tables, self.changes = {name.replace("__", "/").replace("_", "-"): rows for name, rows in tables.items()}, []

    def rows_for(self, menu):
        return deepcopy(self.tables.get(menu, []))

    def change(self, menu, verb, attrs):
        self.changes.append((menu, verb, attrs))
        return {".id": attrs.get(".id", "*9")}


class Case(unittest.TestCase):
    def mock(self, where, name, *arguments, **options):
        return self.enterContext(patch.object(where, name, *arguments, **options))

    def backend(self, **tables):
        found = Backend(**tables)
        self.mock(menus, "management", lambda: found)
        for area in ("system", "sections"):
            self.enterContext(patch(f"openros_engine_{area}.management", lambda: found))
        return found

    def store(self, name):
        return menus.MENUS[name](name)


class Values(Case):
    def test_hours_of_a_day(self):
        self.assertEqual(menus.spans("07:00-21:30,22:00-24:00"), "7h-21h30m,22h-1d")
        self.assertEqual((menus.spans("none"), menus.spans(""), menus.clocks("", "mon")), ("", "", ""))
        self.assertEqual(menus.clocks("7h-21h30m,22h-1d", "mon"), "07:00-21:30,22:00-24:00")
        for wrong in ("7h", "9h-8h", "1h-2d", "7h-7h30s", "soon-later"):
            with self.assertRaises(EngineError, msg=wrong):
                menus.clocks(wrong, "mon")

    def test_a_pause_says_how_long_it_lasts(self):
        self.assertEqual(menus.pause(""), {"pause-till": None})
        found = menus.pause((datetime.now().astimezone() + timedelta(minutes=10)).isoformat())
        self.assertRegex(found["pause-left"], "^(10m|9m5[0-9]s)$")
        self.assertEqual(menus.pause("2020-01-01T00:00:00+00:00")["pause-left"], menus.span(0))

    def test_ip_settings_are_written_in_the_units_of_the_backend(self):
        row = menus.settings({"arp-timeout": 90, "icmp-rate-mask": "6168"})
        self.assertEqual((row["arp-timeout"], row["icmp-rate-mask"]), ("1m30s", "0x1818"))
        self.assertIs(row["ipv4-fast-path-active"], False)
        self.assertEqual(menus.settings_write({"arp-timeout": "1m30s", "icmp-rate-mask": "0x1818"}, "set"),
                         {"arp-timeout": "90", "icmp-rate-mask": "6168"})
        with self.assertRaises(EngineError):
            menus.settings_write({"icmp-rate-mask": "all"}, "set")

    def test_an_exporter_without_an_address_of_its_own(self):
        for version in ("IPFIX", "ipfix", "10"):
            self.assertEqual(menus.flow_target({"version": version, "src-address": ""}), {"version": "ipfix", "src-address": "0.0.0.0"})
        self.assertEqual(menus.flow_target_write({"version": "ipfix", "src-address": "0.0.0.0"}, "add"),
                         {"version": "ipfix", "src-address": ""})
        self.assertIn("ipfix", flow.VERSIONS)

    def test_the_name_cache_tells_what_is_its_own(self):
        def row(name, kind, data, source, ttl="1h"):
            return {".id": "*A" + name, "name": name, "type": kind, "data": data, "source": source, "ttl": ttl}
        self.backend(ip__dns__cache=[row("a.test", "A", "192.0.2.1", "static"), row("t.test", "TXT", "hello", "static"),
                                     row("s.test", "SRV", "1 2 5 a.test.", "static"), row("no.test", "ANY", "NXDOMAIN", "negative"),
                                     row("b.test", "A", "192.0.2.2", "cache", "59s"), row("b.test", "AAAA", "NODATA", "negative")])
        found = [{key: value for key, value in one.items() if not key.startswith("_")} for one in self.store("ip/dns/cache/all").rows()]
        self.assertEqual(found, [
            {"name": "a.test", "ttl": "0s", "static": "true", "type": "A", "data": "192.0.2.1"},
            {"name": "1.2.0.192.in-addr.arpa", "ttl": "0s", "static": "true", "type": "PTR", "data": "a.test."},
            {"name": "t.test", "ttl": "0s", "static": "true", "type": "TXT"},
            {"name": "s.test", "ttl": "0s", "static": "true", "type": "SRV", "data": "5 a.test."},
            {"name": "no.test", "ttl": "1h", "static": "false", "negative": "true"},
            {"name": "b.test", "ttl": "59s", "static": "false", "type": "A", "data": "192.0.2.2"},
            {"name": "b.test", "ttl": "1h", "static": "false", "negative": "true", "type": "AAAA"}])
        self.assertEqual([one["name"] for one in self.store("ip/dns/cache").rows()], ["a.test", "t.test", "s.test", "b.test"])

    def test_a_block_list_says_why_it_has_no_names(self):
        row = {".id": "*1", "disabled": False, "url": "https://lists.example.test/a", "ssl-verify": True, "match-count": 0, "name-count": 0}
        self.backend(ip__dns__adlist=[{**row, "problem": "The server does not answer"}, {**row, ".id": "*2", "problem": ""}])
        first, second = self.store("ip/dns/adlist").rows()
        self.assertEqual((first[".about"], second.get(".about")), ("The server does not answer", None))
        # The usual check of the certificate is not listed, as on the reference.
        self.assertNotIn("ssl-verify", first)

    def test_a_dynamic_name_update_needs_an_interval(self):
        self.assertEqual(menus.cloud({"ddns-enabled": False, "ddns-update-interval": 300})["ddns-update-interval"], "none")
        self.assertEqual(menus.cloud({"ddns-enabled": True, "ddns-update-interval": 300})["ddns-update-interval"], "5m")
        self.assertEqual(menus.cloud_write({"ddns-enabled": "auto", "ddns-update-interval": "5m"}, "set"),
                         {"ddns-enabled": "false", "ddns-update-interval": "300"})
        with self.assertRaises(EngineError):
            menus.cloud_write({"ddns-update-interval": "none"}, "set")


class Sharing(Case):
    def tables(self, server=(), share=(), user=()):
        return {shares.SERVER: [{"enable": False, "automatic": True, "domain": "MSHOME", "interfaces": "lan1",
                                 "allowed-address": "192.168.1.0/24", **dict(server)}],
                shares.SHARE: [{"name": "docs", "directory": "docs", "disabled": False, "read-only": False, **dict(share)}],
                shares.USER: [{"name": "ann", "disabled": False, "read-only": False, "password": "a-long-password", **dict(user)}]}

    def test_the_server_runs_only_when_somebody_can_use_a_share(self):
        self.assertTrue(shares._ready(self.tables()))
        for part in ({"server": {"automatic": False}}, {"server": {"interfaces": ""}}, {"share": {"disabled": True}},
                     {"share": {"invalid-users": "ann"}}, {"user": {"password": ""}}, {"user": {"disabled": True}}):
            self.assertFalse(shares._ready(self.tables(**part)), part)
        self.assertTrue(shares._ready(self.tables(server={"automatic": False, "enable": True}, share={"valid-users": "ann"})))

    def test_a_new_router_shares_nothing(self):
        tables = {shares.SERVER: [{**shares.DEFAULTS[shares.SERVER], "automatic": True}],
                  shares.SHARE: [{**shares.DEFAULTS[shares.SHARE], "name": "pub", "directory": "pub"}],
                  shares.USER: [{**shares.DEFAULTS[shares.USER], "name": "guest", "disabled": False}]}
        shares._validate(tables)
        self.assertFalse(shares._ready(tables))

    def test_every_word_of_the_switch(self):
        self.mock(menus.windows(), "settled", return_value=lambda *_: {})
        for word, wanted in (("yes", ("true", "false")), ("auto", ("false", "true")), ("no", ("false", "false"))):
            attrs = menus.smb_write({"enable": word}, "set")
            self.assertEqual((attrs["enable"], attrs["automatic"]), wanted)
            self.assertEqual(menus.windows().smb_state(attrs), word)
        with self.assertRaises(EngineError):
            menus.smb_write({"enable": "maybe"}, "set")

    def test_a_share_asks_for_encryption_and_waits_for_a_folder(self):
        store = self.store("ip/smb/shares")
        with self.assertRaisesRegex(Incomplete, "directory"):
            store.complete({"name": "docs"})
        self.assertEqual(store.complete({"name": "docs", "directory": "/docs"})["require-encryption"], "true")
        self.assertEqual(store.complete({"name": "docs", "directory": "/docs", "require-encryption": "false"})["require-encryption"], "false")
        self.assertEqual(menus.folder({"directory": "docs"}), {"directory": "/docs"})
        self.assertEqual(menus.folder_write({"directory": "/docs/"}, "add"), {"directory": "docs"})


class Communities(Case):
    NAME = "a-long-community-name"

    def data(self, *rows, **settings):
        return {"schema": 1, "settings": {**snmp.DEFAULT, **settings},
                "communities": [dict(snmp.FACTORY), *({".id": f"*0000001{at}", "security": "none", "disabled": False, **row}
                                                      for at, row in enumerate(rows))]}

    def test_a_community_without_addresses_lets_nobody_in(self):
        data = self.data({"name": "short", "addresses": snmp.ANYWHERE}, enabled=True, **{"src-address": "192.168.1.1"})
        snmp.validate_settings(data)
        self.assertEqual(snmp._active(data), [])
        self.assertFalse(snmp._ready(data))
        data["communities"][1]["addresses"] = "192.168.1.0/24"
        with self.assertRaisesRegex(ValueError, "at least 16 characters") as refused:
            snmp.validate_settings(data)
        self.assertNotIn("short", str(refused.exception))
        data["communities"][1]["name"] = self.NAME
        snmp.validate_settings(data)
        self.assertTrue(snmp._ready(data))

    def test_the_whole_internet_is_no_source(self):
        self.assertEqual((snmp._sources(""), snmp._sources("::/0")), (snmp.ANYWHERE, snmp.ANYWHERE))
        self.assertEqual(snmp._sources("192.168.2.0/24,192.168.1.5"), "192.168.1.5/32,192.168.2.0/24")
        self.assertEqual(snmp._sources("10.0.0.0/8"), "10.0.0.0/8")
        for wide in ("0.0.0.0/0", "128.0.0.0/1", "192.168.1.0/24,192.168.1.5"):
            with self.assertRaises(ValueError, msg=wide):
                snmp._sources(wide)

    def test_no_listing_of_the_backend_has_a_name(self):
        row = snmp._public(self.data({"name": self.NAME, "addresses": "192.168.1.0/24"})["communities"][1])
        self.assertNotIn(self.NAME, json.dumps(row))
        self.assertEqual((row["name-set"], row["default"]), (True, False))
        self.assertTrue(snmp._public(snmp.FACTORY)["default"])

    def test_the_console_shows_names_to_those_who_may_read_keys(self):
        public = [snmp._public(row) for row in self.data({"name": self.NAME, "addresses": "192.168.1.0/24"})["communities"]]
        self.backend(snmp__community=public, snmp=[{**snmp.DEFAULT, **snmp.TRAPS, "enabled": True}])
        self.mock(snmp, "names", lambda: {public[0][".id"]: "public", public[1][".id"]: self.NAME, "trap-community": self.NAME})
        trusted = self.mock(menus.windows(), "trusted", return_value=True)
        communities, settings = self.store("snmp/community"), self.store("snmp")
        first, second = communities.rows()
        self.assertEqual((first["name"], second["name"]), ("public", self.NAME))
        self.assertIn(".about", first)
        self.assertNotIn(".about", second)
        self.assertEqual(settings.rows()[0]["trap-community"], self.NAME)
        trusted.return_value = False
        for store in (communities, settings):
            for row in store.rows():
                # The engine puts the usual values in first. A hidden name must not become one of them.
                row = {"name": "public", "trap-community": "public", **row}
                store.derive(row)
                self.assertNotIn(self.NAME, json.dumps(row))
                hidden, = row["_hidden"]
                self.assertNotIn(hidden, row)

    def test_a_user_of_version_3_waits_for_its_passwords(self):
        store = self.store("snmp/community")
        with self.assertRaisesRegex(Incomplete, "name"):
            store.complete({"addresses": "192.168.1.0/24"})
        with self.assertRaisesRegex(Incomplete, "authentication-password"):
            store.complete({"name": "reader", "security": "private"})
        self.assertFalse(set(store.complete({"name": "public2"})) & set(menus.KEYS))

    def test_a_trap_keeps_its_community_off_the_command_line(self):
        data = self.data({"name": self.NAME, "addresses": "192.168.1.0/24"}, **{
            **snmp.TRAPS, "trap-target": "192.168.1.9,192.168.1.10", "trap-version": "2", "trap-community": self.NAME})
        snmp.validate_settings(data)
        seen, written = [], []
        self.mock(snmp, "_binary", side_effect=lambda name: "/usr/bin/" + name)
        self.mock(snmp.storage, "_write", side_effect=lambda path, content: written.append(content.decode()))
        self.mock(snmp.tempfile, "TemporaryDirectory").return_value.__enter__.return_value = "/run/somewhere"
        self.mock(snmp.subprocess, "run", side_effect=lambda words, **_: seen.append(words) or SimpleNamespace(returncode=0))
        snmp._trap(data, lambda version: ["", ".1.3.6.1"])
        self.assertEqual([words[1] for words in seen], ["192.168.1.9", "192.168.1.10"])
        self.assertNotIn(self.NAME, json.dumps(seen))
        self.assertEqual(written, [f"defVersion 2c\ndefCommunity {self.NAME}\n"])
        with self.assertRaisesRegex(ValueError, "trap-target"):
            snmp._trap(self.data(), None)

    def test_a_trap_carries_only_what_fits_its_type(self):
        self.mock(snmp, "_locked")
        self.mock(snmp, "_load", return_value=self.data())
        for wrong in (("1.3.6", "integer", "x"), ("1.3.6", "integer", "4294967295"), ("1.3.6", "ip-address", "1.2.3"),
                      ("system", "string", "x"), ("1.3.6", "string", "a\nb"), ("1.3.6", "word", "x"), ("1.3.6", "unsigned", "-1")):
            with self.assertRaises(ValueError) as refused:
                snmp.send_trap(*wrong)
            self.assertNotIn("trap-target", str(refused.exception), wrong)
        # This one is well formed, and only then the missing target counts.
        with self.assertRaisesRegex(ValueError, "trap-target"):
            snmp.send_trap("1.3.6", "integer", "-5")

    def test_only_traps_that_are_sent_can_be_chosen(self):
        for name, value in (("trap-version", "3"), ("trap-generators", "interfaces"), ("trap-target", "224.0.0.1")):
            with self.assertRaises(ValueError, msg=name):
                snmp._clean(snmp.SNMP, {name: value})
        with self.assertRaisesRegex(ValueError, "no community") as refused:
            snmp.validate_settings(self.data(**{**snmp.TRAPS, "trap-community": self.NAME}))
        self.assertNotIn(self.NAME, str(refused.exception))


class Addresses(Case):
    def test_socks_rules_take_networks_and_ranges(self):
        self.assertTrue(socks._covers("", "192.0.2.1") and socks._covers("192.0.2.0/24", "192.0.2.1"))
        self.assertFalse(socks._covers("192.0.2.0/24", "198.51.100.1"))
        self.assertEqual((socks._ports("80"), socks._ports("1000-2000")), ((80, 80), (1000, 2000)))
        self.assertTrue(socks._within("", 1) and socks._within("1000-2000", 2000))
        self.assertFalse(socks._within("1000-2000", 2001))
        for wrong in ("2000-1000", "0", "70000", "80-"):
            with self.assertRaises(ValueError, msg=wrong):
                socks._ports(wrong)

    def test_a_new_user_of_the_socks_server_can_sign_in_at_once(self):
        backend = self.backend()
        store = self.store("ip/socks/users")
        store.add(store.complete({"name": "me", "password": "correct horse battery"}))
        [(menu, verb, attrs)] = backend.changes
        self.assertEqual((menu, verb, attrs["disabled"], attrs["only-one"]), ("ip/socks/users", "add", "no", "no"))

    def test_the_socks_server_says_why_nobody_can_use_it(self):
        for row, note in (({"status": "waiting for a user"}, "no user is enabled"), ({"status": "waiting for an access rule"}, "no access rule"),
                          ({"status": "listening"}, "without encryption"), ({"status": "listening", "local-address": "127.0.0.1"}, "127.0.0.1 only")):
            with self.subTest(row=row):
                self.assertIn(note, menus.socks({"enabled": True, "local-address": "0.0.0.0", **row})["_about"])
        self.assertIsNone(menus.socks({"enabled": False, "local-address": "0.0.0.0", "status": "disabled"})["_about"])

    def test_the_size_of_the_proxy_cache(self):
        import openros_engine_proxy as proxy
        self.assertEqual([proxy.sized({"max-cache-size": size})["max-cache-size"] for size in ("4096", "none", "unlimited")],
                         ["4096KiB", "none", "unlimited"])
        self.assertEqual([proxy.sized_write({"max-cache-size": size}, "set")["max-cache-size"] for size in ("4096KiB", "4096", "none")],
                         ["4096", "4096", "none"])

    def test_a_published_address_needs_no_mac_address(self):
        store = self.store("ip/arp")
        with self.assertRaisesRegex(Incomplete, "address"):
            store.complete({"interface": "lan1"})
        with self.assertRaisesRegex(Incomplete, "mac-address"):
            store.complete({"interface": "lan1", "address": "192.0.2.1", "mac-address": "00:00:00:00:00:00"})
        found = store.complete({"interface": "lan1", "address": "192.0.2.1", "published": "true", "mac-address": "00:00:00:00:00:00"})
        self.assertNotIn("mac-address", found)
        waiting = {"dynamic": "true", "mac-address": "00:00:00:00:00:00"}
        store.derive(waiting)
        self.assertNotIn("mac-address", waiting)
        waiting = {"interface": "lan1"}
        store.derive(waiting)
        self.assertEqual(waiting, {"interface": "lan1", "complete": "false", "dhcp": "false", "dynamic": "false", "vrf": "main"})

    def test_flows_go_to_one_host(self):
        def tables(address):
            return {flow.BASE: [dict(flow.DEFAULTS[flow.BASE])],
                    flow.TARGET: [{**flow.DEFAULTS.get(flow.TARGET, {}), "dst-address": address, "port": 2055, "version": "9"}]}
        for fits in ("192.168.1.9", "203.0.113.9"):
            flow._validate(tables(fits))
        for wrong in ("224.0.0.1", "0.0.0.0", "169.254.1.1", "255.255.255.255"):
            with self.assertRaises(ValueError, msg=wrong):
                flow._validate(tables(wrong))

    def test_a_static_name_waits_for_its_data(self):
        store = DnsStatic()
        for values, lacks in (({"name": "a.test"}, "address"), ({"type": "MX"}, "mx-exchange"), ({"type": "TXT"}, None),
                              ({"cname": "b.test"}, None), ({"type": "A", "address": "192.0.2.1"}, None)):
            self.assertEqual(store.lacks(values), lacks, values)
        row = {"type": "A"}
        store.derive(row)
        self.assertEqual(row, {"type": "(unknown)", "_derived": ("type",)})

    def test_new_data_changes_the_type_of_a_static_name(self):
        store, sent = DnsStatic(), []
        self.mock(store, "edit", side_effect=lambda verb, **words: sent.append((verb, words)))
        row = {"_key": "*1", "name": "a.test", "type": "CNAME", "cname": "b.test", "ttl": "1d", "disabled": "false"}

        def change(**given):
            given = {name.replace("_", "-"): value for name, value in given.items()}
            wanted = {key: value for key, value in {**row, **given}.items() if key != "_key"}
            made = store.prepare(wanted, row, given)
            store.set("*1", made, set(given))
            return made
        self.assertEqual({key: value for key, value in change(mx_preference="7").items() if key[:2] == "mx" or key in ("type", "cname")},
                         {"type": "MX", "mx-preference": "7", "mx-exchange": "b.test"})
        verb, words = sent[-1]
        self.assertEqual((verb, words["type"], words["mx-preference"], words["mx-exchange"]), ("set", "MX", "7", "b.test"))
        self.assertEqual((change(address="2001:db8::1")["type"], change(address="192.0.2.1")["type"]), ("AAAA", "A"))
        self.assertEqual(change(cname="c.test")["type"], "CNAME")
        self.assertNotIn("type", store.turned({"type": "CNAME"}, {"cname": "c.test"}))
        change(comment="only this")
        self.assertEqual(sent[-1], ("set", {".id": "*1", "comment": "only this"}))
        # A second kind of data is refused, not dropped.
        with self.assertRaises(EngineError):
            change(cname="c.test", ns="d.test")


class Commands(Case):
    def setUp(self):
        self.mock(menus, "act", side_effect=lambda work, *arguments: work(*arguments))

    def run_command(self, menu, command, values=None, rows=()):
        return menus.COMMANDS[menu][command][0](values or {}, list(rows))

    def test_a_pause_ends_when_it_was_told_to(self):
        backend = self.backend()
        rows = [{"_key": "*1"}]
        self.run_command("ip/kid-control", "pause", {"duration": "10m"}, rows)
        self.run_command("ip/kid-control", "pause", {}, rows)
        self.run_command("ip/kid-control", "resume", {}, rows)
        self.assertEqual(backend.changes, [("ip/kid-control", "set", {".id": "*1", "pause-duration": "600s", "paused": "true"}),
                                           ("ip/kid-control", "set", {".id": "*1", "pause-duration": "", "paused": "true"}),
                                           ("ip/kid-control", "resume", {".id": "*1"})])
        later = datetime.fromtimestamp(time.time() + 3600).strftime("%Y-%m-%d %H:%M:%S")
        self.run_command("ip/kid-control", "pause", {"till": later}, rows)
        self.assertRegex(backend.changes[-1][2]["pause-duration"], "^(3600|35[0-9]{2})s$")
        count = len(backend.changes)
        for wrong in ({"till": "2020-01-01"}, {"till": "soon"}, {"duration": "0s"}, {"duration": "1m", "till": later}):
            with self.assertRaises(EngineError, msg=wrong):
                self.run_command("ip/kid-control", "pause", wrong, rows)
        self.assertEqual(len(backend.changes), count)

    def test_the_way_of_a_packet(self):
        command = self.enterContext(patch("openros_network.command"))
        command.return_value = json.dumps([{"dst": "192.0.2.1", "gateway": "10.0.0.1", "dev": "lan1"}])
        self.assertEqual(menus.way({"dst-ip": "192.0.2.1", "src-ip": "10.0.0.2"}, []),
                         [{"status": "ok", "interface": "lan1", "nexthop": "10.0.0.1"}])
        self.assertEqual(command.call_args.args, ("ip", "-j", "-4", "route", "get", "192.0.2.1", "from", "10.0.0.2"))
        command.return_value = json.dumps([{"type": "blackhole", "dst": "192.0.2.1"}])
        self.assertEqual(menus.way({"dst-ip": "192.0.2.1"}, []), [{"status": "failed"}])
        command.side_effect = subprocess.SubprocessError
        self.assertEqual(menus.way({"dst-ip": "192.0.2.1"}, []), [{"status": "failed"}])
        command.reset_mock()
        for wrong in ({}, {"dst-ip": "-6"}, {"dst-ip": "192.0.2.1", "src-ip": "lan1"}):
            with self.assertRaises(EngineError, msg=wrong):
                menus.way(wrong, [])
        command.assert_not_called()

    def test_only_enabled_lists_are_paused(self):
        self.backend(ip__dns__adlist=[{".id": "*1", "disabled": False}, {".id": "*2", "disabled": True}])
        change = self.enterContext(patch("openros_resolver.change"))
        self.run_command("ip/dns/adlist", "pause", {"duration": "5m"})
        change.assert_called_once_with("ip/dns/adlist", "pause", {".id": "*1", "pause-duration": 300})

    def test_every_command_of_the_table_is_one_of_the_reference(self):
        from openros_engine import menus as known
        for menu, commands in menus.COMMANDS.items():
            self.assertLessEqual(commands.keys(), set(known()[menu]["verbs"]), menu)


if __name__ == "__main__":
    unittest.main()
