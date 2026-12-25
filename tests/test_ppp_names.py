# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The interface of a PPP user has the name of the user's entry. No daemon, no interface and no system command."""
import contextlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "rootfs/usr/local/bin"), str(ROOT / "tests")]
import openros_engine as engine
import openros_ovpn as ovpn
import openros_ppp_follow as follow
import openros_ppp_names as names
import openros_ppp_tunnels as tunnels
import openros_provider as provider
import openros_rename as rename
import openros_tools_live as live
import openros_winbox_forms as forms

PPPOE, SSTP = "interface/pppoe-server", "interface/sstp-server"


def entry(name, user, ident="*1", **more):
    return {".id": ident, "name": name, "user": user, "disabled": False, **more}


class Kernel(unittest.TestCase):
    """The PPP interfaces of a router, with a directory for each."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.links, self.asked, self.refuses = {}, [], set()
        (self.root / "net").mkdir()
        (self.root / "run").mkdir()
        for target, attribute, value in ((names, "SYS", self.root / "net"), (names, "RUN", self.root / "run"), (names, "FILE", self.root / "ppp-tunnels.json"),
                                         (names, "_run", self.run_), (names, "present", self.present), (names, "_born", {}), (names, "_there", set()),
                                         (names.syslog, "syslog", lambda *args: None), (names.syslog, "openlog", lambda *args: None),
                                         (provider, "locked", lambda name: contextlib.nullcontext()),
                                         (ovpn.DB, "load", lambda: {ovpn.SERVER: [], ovpn.BIND: [], ovpn.CLIENT: []}), (ovpn, "read", lambda path: [])):
            self.enterContext(patch.object(target, attribute, value))

    def entries(self, **tables):
        self.tables = {f"interface/{service}-server": rows for service, rows in tables.items()}
        names.FILE.write_text(json.dumps({"tables": self.tables}))

    def up(self, name, index):
        self.links[name] = {"ifname": name, "ifindex": index, "altnames": []}
        (self.root / "net" / name).mkdir()
        (self.root / "net" / name / "ifindex").write_text(f"{index}\n")
        (self.root / "net" / name / "flags").write_text("0x1091\n")

    def down(self, name):
        del self.links[name]
        for path in (self.root / "net" / name).iterdir():
            path.unlink()
        (self.root / "net" / name).rmdir()

    def present(self, name):
        return next((link["ifname"] for link in self.links.values() if name in (link["ifname"], *link["altnames"])), name)

    def run_(self, *args, **more):
        self.asked.append(args)
        if args[:2] == ("ip", "-j"):
            return types.SimpleNamespace(returncode=0, stdout=json.dumps(list(self.links.values())), stderr="")
        if any(word in args for word in self.refuses):
            return types.SimpleNamespace(returncode=2, stdout="", stderr="refused by the test")
        if args[:3] == ("ip", "link", "set"):
            link = self.links.pop(args[4])
            link["ifname"] = args[6]
            self.links[args[6]] = link
            (self.root / "net" / args[4]).rename(self.root / "net" / args[6])
        elif args[:3] == ("ip", "link", "property"):
            wanted = self.links[args[5]]["altnames"]
            wanted.append(args[7]) if args[3] == "add" else wanted.remove(args[7])
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")


class Names(Kernel):
    def test_the_entry_of_a_user(self):
        tables = {PPPOE: [entry("off", "one", disabled=True), entry("there", "one", service="there"), entry("office", "one")]}
        for service, user, called, wanted in (("pppoe", "one", "", "there"), ("pppoe", "one", "there", "there"), ("pppoe", "one", "lab", "office"),
                                              ("pppoe", "two", "", None), ("l2tp", "one", "", None)):
            self.assertEqual((names.entry(tables, service, user, called) or {}).get("name"), wanted)

    def test_only_names_that_an_interface_can_have(self):
        rows = [entry(name, "one") for name in ("office", "a-name-that-is-too-long", "two words", "ppp4", "orpptp0")]
        self.assertEqual(names.names({SSTP: rows, "interface/pptp-client": [{"name": "pt1"}]}), {"office"})

    def test_an_interface_has_both_names(self):
        self.up("ppp3", 7)
        self.assertTrue(names.give("ppp3", "office"))
        self.assertEqual((self.links["office"]["altnames"], names.born("office"), names.born("ether1")), (["ppp3"], "ppp3", "ether1"))
        # The next session of the user gets the name when the first one has ended, whatever number it has.
        self.up("ppp4", 9)
        self.assertFalse(names.give("ppp4", "office"))
        self.down("office")
        self.assertTrue(names.give("ppp4", "office"))
        self.assertEqual(names.born("office"), "ppp4")

    def test_the_name_of_another_interface_is_not_taken(self):
        self.up("ppp3", 7)
        self.up("ether9", 2)
        with self.assertRaisesRegex(ValueError, "another interface has the name ether9"):
            names.give("ppp3", "ether9")

    def test_an_interface_that_cannot_keep_its_former_name_goes_back(self):
        self.up("ppp3", 7)
        self.refuses.add("altname")
        with self.assertRaisesRegex(ValueError, "refused by the test"):
            names.give("ppp3", "office")
        self.assertEqual(list(self.links), ["ppp3"])


class Logins(Kernel):
    def arrive(self, device="ppp3", user="one", service="pppoe", called="lab"):
        ended = []
        with patch.dict(os.environ, {"IFNAME": device, "PEERNAME": user, "OPENROS_SERVICE": service, "OPENROS_CALLED": called, "PPPD_PID": "4711"}), \
                patch.object(names.os, "kill", lambda *args: ended.append(args)):
            names.arrive()
        return ended

    def test_pppd_asks_before_the_link_goes_up(self):
        self.entries(pppoe=[entry("office", "one")])
        self.up("ppp3", 7)
        self.up("ppp4", 8)
        self.assertEqual((self.arrive(), self.arrive("ppp4", "two")), ([], []))
        self.assertEqual(sorted(self.links), ["office", "ppp4"])

    def test_no_link_without_the_name_its_rules_have(self):
        self.entries(pppoe=[entry("office", "one")])
        self.up("ppp3", 7)
        self.refuses.add("set")
        self.assertEqual(self.arrive(), [(4711, signal.SIGTERM)])

    def test_the_sessions_of_accel_ppp(self):
        self.entries(sstp=[entry("office", "one"), entry("a-name-that-is-too-long", "two", "*2")])
        self.up("orsstp0", 7)
        self.up("orsstp1", 8)
        with patch.object(tunnels, "_sessions", lambda service: [{"user": "one", "interface": "orsstp0"}, {"user": "two", "interface": "orsstp1"}]):
            names.settle(patience=0)
        self.assertEqual(sorted(self.links), ["office", "orsstp1"])

    def test_the_next_session_of_a_user_takes_the_name_over(self):
        self.entries(pppoe=[entry("office", "one")])
        self.up("office", 7)
        self.up("ppp4", 8)
        with patch.object(tunnels, "_pppd_rows", lambda service: [{"user": "one", "service": "lab", "interface": "ppp4"}] if service == "pppoe" else []):
            names.settle(patience=0)
            self.assertEqual(sorted(self.links), ["office", "ppp4"])
            self.down("office")
            names.settle(patience=0)
        self.assertEqual(list(self.links), ["office"])

    def test_an_entry_for_a_user_who_is_there(self):
        self.entries(pppoe=[entry("office", "one")])
        self.up("ppp4", 8)
        with patch.object(tunnels, "_pppd_rows", lambda service: [{"user": "one", "service": "lab", "interface": "ppp4"}] if service == "pppoe" else []):
            names.settle(patience=0)
            self.assertEqual(list(self.links), ["ppp4"], "pppd names each login itself")
            names.settle(every=True, patience=0)
        self.assertEqual(list(self.links), ["office"])

    def test_who_has_to_call_again(self):
        def left(**now):
            after = [{**entry("office", "one", service=""), **now}] if now != {"gone": True} else []
            return names.left({PPPOE: [entry("office", "one", service="")]}, {PPPOE: after})
        for now, wanted in (({"comment": "x"}, None), ({"name": "home"}, "home"), ({"user": "two"}, "office"), ({"disabled": True}, "office"), ({"gone": True}, "office")):
            self.assertEqual(left(**now), {("pppoe", "office", wanted)} if wanted else set())
        self.assertEqual(names.left({PPPOE: [entry("office", "one", disabled=True)]}, {PPPOE: []}), set())

    def test_nothing_passes_before_the_name_is_there(self):
        self.entries(sstp=[entry("office", "one")], pptp=[entry("a-name-that-is-too-long", "one")])
        for service in ("sstp", "pptp"):
            (self.root / "run" / service).mkdir()
            (self.root / "run" / service / "accounts").write_text("one * word 10.7.0.11\ntwo * word 10.7.0.12\n")
        sent = []
        with patch.object(names, "_run", lambda *args, input="": sent.append(input) or types.SimpleNamespace(returncode=0)):
            names.gate()
            self.entries()
            names.gate()
        self.assertIn('iifname "orsstp*" ip saddr @sstp drop', sent[0])
        self.assertIn('oifname "orsstp*" ip daddr @sstp drop', sent[0])
        self.assertIn("10.7.0.11", sent[0])
        self.assertNotIn("10.7.0.12", sent[0])
        self.assertNotIn("pptp", sent[0])
        self.assertNotIn("drop", sent[1])


class Arguments(Kernel):
    """The names that a listing shows, in a setting and in a command."""

    def setUp(self):
        super().setUp()
        self.entries(pppoe=[entry("office", "one"), entry("a-name-that-is-too-long", "two", "*2")])
        self.enterContext(patch.object(engine, "session_names", lambda: {"ppp2": "<pppoe-two>"}))
        self.enterContext(patch.object(ovpn.DB, "load", lambda: {ovpn.SERVER: [{".id": "*1", "name": "work"}], ovpn.CLIENT: [],
                                                                 ovpn.BIND: [{"name": "four", "server": "work"}]}))
        self.up("ppp2", 3)

    def test_a_setting_cannot_name_what_goes_with_the_user(self):
        for key in ("interface", "in-interface", "out-interface", "gateway", "target", "parent", "interfaces", "filter-interface"):
            self.assertIn("/interface pppoe-server add name=NAME user=USER service=SERVICE", names.why_not(key, "<pppoe-two>") or "", key)
        self.assertIn("/interface l2tp-server add name=NAME user=USER gives", names.why_not("interface", "ether1,!<l2tp-x>"))
        self.assertIn("Use work for all of them", names.why_not("in-interface", "four"))
        self.assertIn("share its interface", names.why_not("in-interface", "<ovpn-x>"))
        self.assertIn("at most 15", names.why_not("in-interface", "a-name-that-is-too-long"))

    def test_everything_else_is_as_before(self):
        for key, value in (("in-interface", "office"), ("in-interface", "nothing0"), ("in-interface", "!work"), ("comment", "<pppoe-two>"), ("name", "<pppoe-two>"),
                           ("gateway", "10.0.0.1@main"), ("gateway", "fe80::1%ether1"), ("target", "10.0.0.0/24,office"), ("parent", "global")):
            self.assertIsNone(names.why_not(key, value), (key, value))

    def test_the_console_and_winbox_tell_why(self):
        with self.assertRaisesRegex(engine.EngineError, "in-interface=<pppoe-two> is not supported by OpenROS. This interface is there only until the user goes"):
            engine.Engine.lasting("in-interface", "<pppoe-two>")
        with self.assertRaisesRegex(ValueError, "gives it a lasting name"):
            forms.kept({"in-interface": "<pppoe-two>"})
        self.assertEqual(forms.kept({"in-interface": "office", "disabled": "true"}), {"in-interface": "office", "disabled": "true"})

    def test_a_command_finds_the_device(self):
        self.assertEqual([names.device(name) for name in ("<pppoe-two>", "ppp2", "nothing0", "")], ["ppp2", "ppp2", "nothing0", ""])
        with patch.object(live.socket, "if_nametoindex", {"ppp2": 3}.__getitem__):
            self.assertEqual(live.device("<pppoe-two>")[0], "ppp2")
        with self.assertRaisesRegex(names.Unusable, "share its interface. Use work"):
            names.device("four")

    def test_the_queue_of_a_user_has_the_name_of_the_interface(self):
        def queue(name, interface="ppp2"):
            row = {"user": "two", "service": "pppoe", "interface": interface, "address": "10.7.0.9", "name": name, "bytes": [0, 0], "local": "",
                   "caller": "", "menu": "", "id": "", "secret": {}, "ipv6": None, "profile": {"rate-limit": "1M/2M"}}
            return [(row["name"], row["target"]) for row in follow.wanted([row])["queues"]]
        self.assertEqual((queue("<pppoe-two>"), queue("office", "office")), ([("<pppoe-two>", "ppp2")], [("office", "office")]))


class Renamed(unittest.TestCase):
    def test_a_client_and_a_server_of_openvpn_may_have_one_name(self):
        def found(own):
            data = {"tables": {rename.OVPN: [{"name": "x", "vrf": "main"}], "interface/ovpn-server": [{"server": "x"}],
                               "interface/ovpn-client": [{"name": "z" if own else "x"}]}}
            with patch.object(ovpn, "own", lambda row: own):
                after = rename._renamed("ovpn", data, "x", "y")[0]["tables"]
            return after["interface/ovpn-client"][0]["name"], after[rename.OVPN][0]["name"], after["interface/ovpn-server"][0]["server"]
        self.assertEqual((found(True), found(False)), (("z", "y", "y"), ("y", "x", "x")))


@unittest.skipUnless(Path("/proc/uptime").exists(), "needs the clock of Linux")
class Calls(unittest.TestCase):
    """openros-ppp-dial, with a sleep that only tells how long it was asked to wait."""

    def test_a_program_that_ends_at_once_is_not_started_again_at_once(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root.chmod(0o755)
        (root / "sleep").write_text(f'#!/bin/sh\necho "$1" >> {root}/slept\n')
        (root / "sleep").chmod(0o755)

        def call():
            subprocess.run(["sh", str(ROOT / "rootfs/usr/local/bin/openros-ppp-dial"), str(root / "called"), "sh", "-c", f"echo called >> {root}/done"],
                           check=True, env={"PATH": f"{root}:/usr/bin:/bin"}, timeout=20)
        slept = lambda: [int(line) for line in (root / "slept").read_text().split()] if (root / "slept").exists() else []
        call()
        self.assertEqual(slept(), [])
        call()
        self.assertEqual(len(slept()), 1)
        self.assertIn(slept()[0], (9, 10))
        # The one of another pppd, and one that was long ago.
        now = int(float(Path("/proc/uptime").read_text().split()[0]))
        for text in (f"1 {now}", f"{os.getpid()} {now - 60}"):
            (root / "called").write_text(text + "\n")
            call()
        self.assertEqual(len(slept()), 1)
        self.assertEqual((root / "done").read_text().count("called"), 4)


if __name__ == "__main__":
    unittest.main()
