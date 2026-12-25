#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The program behind the rapid spanning tree and MSTP, as far as it goes without a bridge in the kernel."""
from contextlib import contextmanager, redirect_stderr
import copy
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rootfs/usr/local/bin"))
import openros_interfaces as links
import openros_mstp as mstp
import openros_rstp as rstp
import openros_rstpd as rapid
import openros_switching as switching

TREE = {"role": "alternate", "state": "discarding", "id": 0x4001, "cost": 20000, "vector": [0x4001 << 48, 0, 0x4001 << 48, 0x8001], "hops": 19,
        "forwards": 0, "discards": 1, "changes": 0, "changed": 3}
INSIDE = {"heard": "designated", "info": "received", "migration": "SENSING", "topology": "ACTIVE", "flags": dict.fromkeys(rapid.FLAGS, False),
          "timers": dict.fromkeys(rapid.TIMERS, 0), "said": [[1, 0, 1, 0, 1, 0x8001, 0x8001, 0, 5120, 512, 3840, 20]] * 3}
PORT = {"enabled": True, "guarded": False, "flooded": False, "role": "root", "state": "forwarding", "id": 0x8001, "cost": 20000, "edge": False,
        "auto-edge": True, "point-to-point": True, "rstp": True, "vector": [1, 0, 1, 0, 1, 0x8001, 0x8001], "times": [0, 20, 2, 15, 20], "tx": 1,
        "rx": 9, "tx-tc": 0, "rx-tc": 0, "forwards": 1, "discards": 0, "changes": 0, "changed": None, "internal-cost": 20000, "internal": False,
        "inside": INSIDE, "trees": {"1": TREE}}


class Machine(unittest.TestCase):
    """A folder for the files of the program, and one that looks like the kernel's list of interfaces."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.run, self.net = Path(folder.name) / "run", Path(folder.name) / "net"
        for name, value in (("RUN", self.run), ("STATE", self.run / "state"), ("LOCK", self.run / "running"), ("SYS", self.net)):
            change = patch.object(rapid, name, value)
            change.start()
            self.addCleanup(change.stop)
        (self.run / "state").mkdir(parents=True)
        for number, name in enumerate(("br1", "ether1", "ether2"), 11):
            self.put(name, "ifindex", number)
        self.put("br1", "bridge/stp_state", 2)
        self.several = self.enterContext(patch.object(rapid, "by_instance", return_value=False))

    def put(self, dev, name, value):
        path = self.net / dev / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{value}\n")

    def say(self, **more):
        port = {**PORT, **more.pop("port", {})}
        data = {"serial": 1, "at": int(time.monotonic()), "identifier": 5, "root": 1, "root-cost": 20000, "root-port": 12, "regional": 5,
                "internal-cost": 0, "digest": "0f" * 16, "trees": {"1": {"identifier": 6, "root": 1, "cost": 20000, "port": 12}}, "ports": {"12": port}, **more}
        (self.run / "state/11").write_text(json.dumps(data))
        return rapid.status(11)


class Frames(unittest.TestCase):
    def test_the_length_field_ends_a_frame(self):
        body = rstp.LLC + bytes(36)
        whole = rapid.GROUP + bytes(6) + struct.pack(">H", len(body)) + body
        self.assertEqual(rapid.payload(whole + bytes(7)), body)
        for bad in (b"", whole[:20], whole[:-1], bytes(6) + whole[6:], whole[:12] + b"\0\3" + body, whole[:12] + b"\x08\0" + body):
            self.assertIsNone(rapid.payload(bad))

    def test_a_message_of_the_kernel_that_is_cut_off(self):
        whole = rapid.attribute(3, b"ether1\0") + rapid.attribute(10, b"\1\0\0\0")
        self.assertEqual(rapid.attributes(whole), {3: b"ether1\0", 10: b"\1\0\0\0"})
        for bad in (whole[:-2], b"\2\0\3\0", b"\xff\xff\3\0"):
            with self.assertRaises(RuntimeError):
                rapid.attributes(bad)


class Status(Machine):
    def test_a_good_word(self):
        self.assertEqual(self.say()["ports"]["12"]["role"], "root")
        self.assertEqual(self.say()["ports"]["12"]["trees"]["1"]["hops"], 19)
        self.assertEqual(self.say(digest="", trees={}, port={"trees": {}})["trees"], {})

    def test_what_the_program_says_is_a_good_word(self):
        """The report of a bridge of each protocol passes the check, and has a value for every column of the menus."""
        for several in (None, {"name": "x", "revision": 1, "hops": 20, "vlans": [[100, 100, 1]], "instances": {"1": 0x4000}}):
            with self.subTest(several=several):
                tree = Mock(options={"serial": 7}, several=several)
                kind, more = (mstp, {"flush": Mock(), "vlans": {100: 1}, "instances": {1: 0x4000}}) if several else (rstp, {"flush": Mock()})
                tree.bridge = kind.Bridge(0x8000 << 48 | 5, send=Mock(), state=Mock(), **more)
                port = kind.Port(12, 1, **({"instances": {1: (0x40, 300)}} if several else {}))
                tree.bridge.add(port)
                tree.bridge.enable(12, True)
                for _ in range(4):
                    tree.bridge.tick()
                tree.inside = rapid.Tree.inside
                (self.run / "state/11").write_text(json.dumps(rapid.Tree.report(tree)))
                found = rapid.status(11)
                self.assertEqual([found["identifier"], found["ports"]["12"]["role"], sorted(found["trees"])],
                                 [0x8000 << 48 | 5, "designated", ["1"] if several else []])
                text = links.inside(found["ports"]["12"])
                self.assertIn(" role:Designated (Disabled) pathcost 20000 ", text)
                self.assertEqual(len(text.split("\n")), 11)

    def test_nothing_but_a_good_word_is_believed(self):
        self.assertIsNone(rapid.status(11))
        for more in ({"at": int(time.monotonic()) - 60}, {"at": int(time.monotonic()) + 60}, {"root": -1}, {"root": 1 << 64}, {"root": "1"}, {"root": True},
                     {"ports": []}, {"ports": {"12": 1}}, *({"port": {key: value}} for key, value in (
                         ("role", "king"), ("state", "open"), ("vector", [1]), ("vector", ["a"] * 7), ("times", [0, 20]), ("tx", 1.5), ("tx", None),
                         ("edge", 1), ("changed", "x"), ("internal", 1), ("inside", {}), ("inside", {**INSIDE, "heard": "x"}),
                         ("inside", {**INSIDE, "said": [[1] * 12] * 2}), ("inside", {**INSIDE, "timers": {}}), ("trees", {"1": {}}), ("trees", {"x": TREE}),
                         ("trees", {"1": {**TREE, "vector": [1]}}), ("trees", {"1": {**TREE, "hops": "1"}}))),
                     {"digest": "zz" * 16}, {"digest": None}, {"trees": {"1": {}}}, {"trees": []}):
            with self.subTest(more=more):
                self.assertIsNone(self.say(**more))
        for text in ("", "[]", "{}", "[" * 100000, "\xff"):
            (self.run / "state/11").write_text(text, encoding="latin-1")
            self.assertIsNone(rapid.status(11))

    def test_a_link_to_another_file_is_not_followed(self):
        self.say()
        (self.run / "state/11").rename(self.run / "real")
        os.symlink(self.run / "real", self.run / "state/11")
        self.assertIsNone(rapid.status(11))
        (self.run / "state/11").unlink()
        os.mkfifo(self.run / "state/11")
        self.assertIsNone(rapid.status(11))


class Options(Machine):
    def config(self, bridge=None, **port):
        return {"links": {"br1": {"name": "br1", "kind": "bridge", "options": bridge or {}}}, "ports": {"ether1": "br1", "ether2": "br1"},
                "options": {"ether2": {"bridge-port": {"bridge": "br1", "options": {name.replace("_", "-"): value for name, value in port.items()}}}}}

    def written(self):
        return json.loads((self.run / "11").read_text())

    def test_the_options_go_by_the_numbers_of_the_interfaces(self):
        config = self.config({"transmit-hold-count": "3", "port-cost-mode": "short"}, edge="yes-discover", path_cost="100000", priority="0x40",
                             bpdu_guard="true")
        serial = rapid.write(config, "br1")
        self.assertEqual(self.written(), {"serial": serial, "hold": 3, "cost-mode": "short", "ports": {"13": {
            "priority": 0x40, "path-cost": 100000, "internal-path-cost": 0, "mst": {}, "edge": "yes-discover", "point-to-point": "auto", "restricted-role": False, "restricted-tcn": False,
            "bpdu-guard": True}}})
        # The same once more writes nothing. Anything else has a later serial.
        self.assertEqual(rapid.write(config, "br1"), serial)
        self.assertGreater(rapid.write(self.config(), "br1"), serial)
        self.assertEqual(self.written()["ports"], {})

    def test_a_bridge_with_instances_has_them_written_too(self):
        config = self.config({"region-name": "x", "region-revision": "7", "msti": {
            "1": {"priority": "0x4000", "vlan-mapping": "100,200-210"}, "2": {"priority": "0x8000", "vlan-mapping": "300", "disabled": links.YES}}},
            internal_path_cost="300")
        config["options"]["ether2"]["mst"] = {"1": {"priority": "0x40"}, "2": {"priority": "0x20", "disabled": links.YES}}
        rapid.write(config, "br1")
        self.assertNotIn("mst", self.written())
        self.assertEqual(self.written()["ports"]["13"]["mst"], {})
        self.several.return_value = True
        rapid.write(config, "br1")
        self.assertEqual(self.written()["mst"], {"name": "x", "revision": 7, "hops": 20, "vlans": [[100, 100, 1], [200, 210, 1]], "instances": {"1": 0x4000}})
        self.assertEqual((self.written()["ports"]["13"]["mst"], self.written()["ports"]["13"]["internal-path-cost"]), ({"1": [0x40, 0]}, 300))

    def test_a_bridge_that_left_the_protocol_is_forgotten(self):
        with patch.object(rapid, "launch") as launch:
            rapid.write(self.config(), "br1")
            rapid.settle(self.config())
            launch.assert_called_once_with()
            self.put("br1", "bridge/stp_state", 0)
            rapid.settle(self.config())
            launch.assert_called_once_with()
        self.assertFalse((self.run / "11").exists())

    def test_two_bridges_at_once_get_one_program(self):
        # The first asked a moment ago. Its program comes up, and a second supervisor would take the first one away.
        for found, up, started in ((0, [False, True], 0), (1, [], 1)):
            with self.subTest(found=found), patch.object(rapid.subprocess, "run", return_value=Mock(returncode=found)), \
                    patch.object(rapid, "running", side_effect=up), patch.object(rapid.subprocess, "Popen") as start:
                rapid.launch()
                self.assertEqual(start.call_count, started)

    def test_the_cost_of_a_link(self):
        for speed, long, short in ((10, 2000000, 100), (100, 200000, 19), (1000, 20000, 4), (10000, 2000, 2), (-1, 20000, 4), ("", 20000, 4)):
            self.put("ether1", "speed", speed)
            self.assertEqual([rapid.path_cost("ether1", mode) for mode in ("long", "short")], [long, short])

    def test_what_only_the_rapid_protocol_knows(self):
        config = self.config({"transmit-hold-count": "3"}, edge="no", path_cost="70000", restricted_tcn="false")
        self.assertEqual(links.only_rapid(config, "br1"), ["transmit-hold-count", "edge of ether2", "path-cost over 65535 of ether2"])
        self.assertEqual(links.only_rapid(self.config(), "br1"), [])
        for state, refused in ((0, False), (1, True), (2, False)):
            self.put("br1", "bridge/stp_state", state)
            with patch.object(links, "SYS", self.net), patch.object(links, "_ip"):
                if refused:
                    with self.assertRaisesRegex(ValueError, "Only protocol-mode=rstp and mstp know edge"):
                        links._port(config, "ether2", {"edge": "no"})
                else:
                    links._port(config, "ether2", {"edge": "no"})


class Events(unittest.TestCase):
    def test_a_port_that_lost_a_vlan_is_still_a_port(self):
        """With both the kernel says that the port of the bridge family is gone. Only the interface itself tells them apart."""
        def link(master, family=0):
            return rapid.LINK.pack(family, 1, 12, 0, 0) + rapid.attribute(rapid.IFNAME, b"ether2\0") + (
                rapid.attribute(rapid.MASTER, struct.pack("=I", master)) if master else b"")
        for master, stays in ((11, True), (0, False), (13, False)):
            daemon, tree = rapid.Daemon.__new__(rapid.Daemon), Mock()
            daemon.links, daemon.trees, daemon.kernel = {12: rapid.Link(link(11))}, {11: tree}, Mock()
            answer = link(master)
            daemon.kernel.recv.return_value = rapid.HEADER.pack(rapid.HEADER.size + len(answer), rapid.NEWLINK, 0, 1, 0) + answer
            daemon.event(rapid.DELLINK, link(11, rapid.socket.AF_BRIDGE))
            with self.subTest(master=master):
                self.assertEqual((tree.leave.called, daemon.links[12].master), (not stays, 11 if stays else 0))
        # An interface that is gone altogether is no port either.
        daemon.links, daemon.kernel.recv.return_value = {12: rapid.Link(link(11))}, rapid.HEADER.pack(rapid.HEADER.size + 4, 2, 0, 1, 0) + struct.pack("=i", -19)
        self.assertFalse(daemon.stays(12))


class Folders(unittest.TestCase):
    def test_a_strict_umask_does_not_lock_the_program_out(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory())) / "openros-rstp"
        self.addCleanup(os.umask, os.umask(0o077))
        with patch.multiple(rapid, RUN=folder, STATE=folder / "state"), patch.object(rapid.os, "chown"):
            rapid.folders()
            rapid.folders()
        self.assertEqual([oct(path.stat().st_mode & 0o777) for path in (folder, folder / "state")], ["0o755", "0o755"])


class Policies(unittest.TestCase):
    """What a bridge runs after its policy was applied."""

    def setUp(self):
        self.on, self.off, self.command, self.halt, self.several = Mock(), Mock(), Mock(), Mock(), Mock(return_value=False)
        for place, name, value in ((rapid, "turn_on", self.on), (rapid, "turn_off", self.off), (switching.net, "command", self.command),
                                   (rapid, "halt", self.halt), (rapid, "by_instance", self.several),
                                   (switching.net, "load", Mock(return_value={"links": {}, "ports": {}, "settings": {}})),
                                   (links, "only_rapid", Mock(return_value=[]))):
            change = patch.object(place, name, value)
            change.start()
            self.addCleanup(change.stop)

    def test_a_saved_bridge_without_a_mode_has_none(self):
        """From before there was a rapid one: no policy at all, one that names other settings, and one with the first protocol."""
        for saved, stp in ((None, False), ({"bridge": "br1", "vlan-filtering": True}, False), ({"bridge": "br1", "stp": False}, False),
                           ({"bridge": "br1", "stp": True}, True)):
            for why in ("boot", "change"):
                with self.subTest(saved=saved, why=why), switching.purpose(why):
                    switching._settings("br1", saved)
                    self.off.assert_called_with("br1", stp, False)
                    self.assertIn(("stp_state", int(stp)), list(zip(self.command.call_args.args, self.command.call_args.args[1:])))
        self.on.assert_not_called()
        self.halt.assert_not_called()

    def test_the_vlans_leave_the_ports_while_the_instances_come_and_go(self):
        """The kernel changes that only for ports without a VLAN. The ports are closed for as long."""
        order = Mock()
        for name in ("on", "off", "halt", "command"):
            order.attach_mock(getattr(self, name), name)
        vlans = [{"ifname": "ether1", "vlans": [{"vlan": 1, "flags": ["PVID", "Egress Untagged"]}, {"vlan": 100, "vlanEnd": 110}]},
                 {"ifname": "br1", "vlans": [{"vlan": 1}]}, {"ifname": "ether9", "vlans": [{"vlan": 5}]}]
        self.command.side_effect = lambda *args, **more: json.dumps(vlans) if args[1:3] == ("-j", "vlan") else ""
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (folder / "br1/brif/ether1").mkdir(parents=True)
        self.enterContext(patch.object(switching, "SYS", folder))
        out = ["vlan del dev ether1 vid 1", "vlan del dev ether1 vid 100-110"]
        back = ["vlan add dev ether1 vid 1 pvid untagged", "vlan add dev ether1 vid 100-110"]

        def done():
            steps = [" ".join(map(str, call.args)).removeprefix("bridge ") if call[0] == "command" else call[0] for call in order.mock_calls]
            order.reset_mock()
            self.command.reset_mock()
            return [step for step in steps if not step.startswith("-j")]
        row = {"bridge": "br1", "stp": True, "rstp": True, "mstp": True, "vlan-filtering": True}
        switching._settings("br1", row)
        steps = done()
        self.assertIn("vlan_filtering 1", steps[1])
        self.assertEqual([steps[0], *steps[2:]], ["halt", *out, "ip link set dev br1 type bridge mst_enabled 1", *back, "on"])
        self.several.return_value = True
        switching._settings("br1", row)
        self.assertEqual(len(done()), 2)
        switching._settings("br1", {"bridge": "br1"})
        steps = done()
        self.assertEqual(steps[:-1], ["halt", *out, "ip link set dev br1 type bridge mst_enabled 0", *back, "off"])
        self.assertIn("vlan_filtering 0", steps[-1])

    def test_the_vlans_come_back_when_the_kernel_has_no_instances(self):
        def command(*args, **more):
            if "mst_enabled" in args:
                raise ValueError("Error: bridge: MST not supported")
            return json.dumps([{"ifname": "ether1", "vlans": [{"vlan": 7}]}]) if "-j" in args else ""
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (folder / "br1/brif/ether1").mkdir(parents=True)
        self.command.side_effect = command
        with patch.object(switching, "SYS", folder), self.assertRaisesRegex(ValueError, "MST"):
            switching._instances("br1", True)
        self.assertEqual(self.command.call_args.args, ("bridge", "vlan", "add", "dev", "ether1", "vid", "7"))

    def test_mstp_needs_filtering(self):
        for row, bad in (({"mstp": True, "rstp": True, "stp": True}, True), ({"mstp": True, "vlan-filtering": True}, True),
                         ({"mstp": True, "rstp": True, "stp": True, "vlan-filtering": True}, False)):
            tables = {name: [] for name in switching.SCHEMAS}
            tables[switching.SETTINGS] = [{"bridge": "br1", **row}]
            with self.subTest(row=row):
                if bad:
                    with self.assertRaises(ValueError):
                        switching.validate(tables)
                else:
                    switching.validate(tables)

    def test_who_goes_on_without_the_program(self):
        self.on.side_effect = ValueError("not part of this image")
        row = {"bridge": "br1", **switching.NEW}
        with switching.purpose("new"):
            switching._settings("br1", row)
        for why in ("change", "boot"):
            with self.subTest(why=why), switching.purpose(why), self.assertRaisesRegex(ValueError, "not part"):
                switching._settings("br1", row)
        # After a restart the ports are closed and nothing waits for the program.
        self.assertEqual([call.kwargs for call in self.on.call_args_list], [{}, {}, {"wait": 0}])

    def test_the_policy_of_a_bridge_that_is_gone_stops_nothing(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(switching, "SYS", Path(folder)), patch.object(switching, "apply") as apply, \
                redirect_stderr(io.StringIO()) as said:
            switching.boot({"bridge": "br1", **switching.NEW})
            apply.assert_not_called()
            self.assertIn("no bridge br1", said.getvalue())

    def test_a_bridge_is_unserved_only_when_it_is_set_to_the_protocol(self):
        import openros_sections as sections
        for saved, state, found in (({"stp": True, "rstp": True}, "0", "rstp"), ({"stp": True, "rstp": True}, "2", ""),
                                    ({"stp": True, "rstp": True, "mstp": True}, "1", "mstp"),
                                    ({"stp": True}, "1", ""), ({"stp": False, "rstp": False}, "0", ""), (None, "0", "")):
            rows = [{".id": "*1", "bridge": "br1", **saved}] if saved else []
            with self.subTest(saved=saved, state=state), patch.object(switching, "_value", return_value=state), \
                    patch.object(sections, "_load", return_value={"tables": {switching.SETTINGS: rows}}):
                self.assertEqual(switching.unserved("br1"), found)


class Instances(Machine):
    """The entries of a bridge for each instance, and of its ports."""

    def setUp(self):
        super().setUp()
        self.config = {"links": {"br1": {"name": "br1", "kind": "bridge"}, "br2": {"name": "br2", "kind": "bridge"}},
                       "ports": {"ether1": "br1", "ether2": "br2"}, "options": {}, "settings": {}}
        self.modes = {"br1": "mstp", "br2": "rstp"}

        @contextmanager
        def network():
            config = copy.deepcopy(self.config)
            yield config
            self.config = config

        def view():
            return [*({"name": name, "kind": "bridge", "protocol-mode": mode, "priority": "0x8000", "disabled": False, "mac-address": "02:00:00:00:00:05"}
                      for name, mode in self.modes.items()),
                    *({"name": name, "kind": "ethernet", "disabled": False, "running": True} for name in ("ether1", "ether2"))], self.config
        for place, name, value in ((links, "network", network), (links, "view", view), (links, "SYS", self.net),
                                   (links.net, "load", lambda: self.config)):
            self.enterContext(patch.object(place, name, value))

    def add(self, **attrs):
        return links.change_msti("add", None, {name.replace("_", "-"): value for name, value in attrs.items()})

    def seen(self):
        return [(row["bridge"], row["identifier"], row["priority"], row["vlan-mapping"], row["dynamic"], row["disabled"]) for row in links.msti_rows()]

    def test_the_first_tree_has_what_is_in_no_instance(self):
        self.assertEqual(self.seen(), [("br1", "0", "0x8000", "1-4094", True, False)])
        first = self.add(bridge="br1", identifier="2", priority="0xa000", vlan_mapping="205,200-210")
        self.add(bridge="br1", identifier="1", vlan_mapping="100", disabled="false")
        self.add(bridge="br2", identifier="1", vlan_mapping="100")
        self.assertEqual(self.seen(), [
            ("br1", "0", "0x8000", "1-99,101-199,211-4094", True, False), ("br1", "2", "0xa000", "200-210", False, False),
            ("br1", "1", "0x8000", "100", False, False), ("br2", "1", "0x8000", "100", False, False)])
        # Off, it gives its VLANs back. Another number leaves it in its place.
        key = links.change_msti("set", first, {"disabled": "true", "identifier": "3"})
        self.assertEqual(self.seen()[:2], [("br1", "0", "0x8000", "1-99,101-4094", True, False), ("br1", "3", "0xa000", "200-210", False, True)])
        self.assertEqual(links.instances(self.config, "br1")["instances"], {"1": 0x8000})
        links.change_msti("remove", key, {})
        self.assertEqual([row[1] for row in self.seen()], ["0", "1", "1"])
        self.assertEqual([row["used"] for row in links.msti_rows()], [True, True, False])

    def test_what_an_instance_cannot_be(self):
        key = self.add(bridge="br1", identifier="1", vlan_mapping="100")
        before = copy.deepcopy(self.config)
        for text, attrs in (("already exists", {"identifier": "1", "vlan_mapping": "7"}), ("already assigned", {"identifier": "2", "vlan_mapping": "90-100"}),
                            ("highest bits", {"identifier": "2", "vlan_mapping": "7", "priority": "0x1234"}), ("from 1 to 31", {"identifier": "32", "vlan_mapping": "7"}),
                            ("VLAN IDs", {"identifier": "2", "vlan_mapping": ""}), ("value of bridge", {"bridge": "ether1", "identifier": "2", "vlan_mapping": "7"})):
            with self.subTest(attrs=attrs), self.assertRaisesRegex(ValueError, text):
                self.add(**{"bridge": "br1", **attrs})
        cist = links.msti_rows()[0][".id"]
        for verb in ("set", "remove"):
            with self.assertRaisesRegex(ValueError, "as long as"):
                links.change_msti(verb, cist, {})
        self.assertEqual(self.config, before)
        self.assertEqual(links.change_msti("set", key, {"vlan-mapping": "100-101"}), key)

    def test_a_port_has_its_usual_values_in_an_instance(self):
        def seen():
            return [(row["interface"], row["identifier"], row["priority"], row["internal-path-cost"], row["dynamic"]) for row in links.override_rows()]
        self.add(bridge="br1", identifier="1", vlan_mapping="100")
        self.assertEqual(seen(), [("ether1", "1", "0x80", "", True)])
        key = links.change_override("add", None, {"interface": "ether1", "identifier": "1", "priority": "0x40", "internal-path-cost": "300"})
        self.assertEqual(seen(), [("ether1", "1", "0x40", "300", False)])
        self.assertEqual(links.overrides(self.config, "ether1"), {"1": [0x40, 300]})
        for text, attrs in (("already added", {}), ("not an mstp", {"interface": "ether2"}), ("no such port", {"interface": "ether9"}),
                            ("steps of 16", {"identifier": "2", "priority": "0x41"}), ("from 1", {"identifier": "2", "internal-path-cost": "200000001"})):
            with self.subTest(attrs=attrs), self.assertRaisesRegex(ValueError, text):
                links.change_override("add", None, {"interface": "ether1", "identifier": "1", "priority": "0x40", **attrs})
        # One for an instance that is not there waits for it.
        links.change_override("add", None, {"interface": "ether1", "identifier": "9"})
        self.assertEqual([row["used"] for row in links.override_rows()], [True, False])
        links.change_override("remove", key, {})
        self.assertEqual(seen(), [("ether1", "9", "0x80", "", False), ("ether1", "1", "0x80", "", True)])

    def test_the_state_of_an_instance(self):
        self.add(bridge="br1", identifier="1", vlan_mapping="100", priority="0x4000")
        top = 0x4001 << 48 | 9
        self.say(trees={"1": {"identifier": 0x4001 << 48 | 5, "root": top, "cost": 300, "port": 12}},
                 port={"trees": {"1": {**TREE, "role": "root", "vector": [top, 0, top, 0x8002]}}})
        cist, own = map(links.instance_facts, links.msti_rows())
        self.assertEqual((own["bridge-id"], own["root-bridge"], own["regional-root-bridge-id"], own["root-path-cost"], own["root-port"], own["port-count"]),
                         ("0x4000.00:00:00:00:00:05", False, "0x4001.00:00:00:00:00:09", 300, "ether1", 1))
        self.assertEqual((cist["root-port"], cist["designated-port-count"]), ("ether1", 0))
        facts = links.override_facts(links.override_rows()[0])
        self.assertEqual([facts[name] for name in ("role", "internal-root-path-cost", "designated-bridge-id", "designated-port-id", "tx-bpdu")],
                         ["root", "300", "0x4001.00:00:00:00:00:09", "0x80.2", "1"])


if __name__ == "__main__":
    unittest.main()
