# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""A wire of /interface/vpls as a bridge port: it has a device only at times, and its entry in the bridge stays."""
from contextlib import contextmanager
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rootfs/usr/local/bin"))
import openros_interfaces as links
import openros_mpls_pw as pw
import openros_mpls_vpls as vpls
import openros_network as net
import openros_sections as sections
import openros_switching as switching


def wire(number=1, **values):
    return vpls.canonical({".id": f"*{number}", "name": f"vpls{number}", "remote-peer": "192.0.2.2", "vpls-id": number, "disabled": False, **values})


class LabelsThatStay(unittest.TestCase):
    """ldpd keeps the label of a wire to itself when the other end did not answer its last withdrawal."""

    PEER = "192.0.2.2"

    def setUp(self):
        self.labels, self.now, self.count, self.session, self.there, self.asked = vpls.Labels(), 100.0, 0, "1-646", {1, 2}, 0

    def sessions(self):
        self.asked += 1
        return {self.PEER: (self.session, self.count)} if self.session else {}

    def look(self, *rows, after=2.0):
        """One look of the worker, and what it would send again."""
        self.now += after
        due = self.labels.follow(list(rows), self.sessions, lambda: {(self.PEER, number) for number in self.there}, self.now)
        self.labels.sent(due)
        return [row["vpls-id"] for row in due]

    def looks(self, *rows):
        return [number for _ in range(5) for number in self.look(*rows)]

    def test_the_end_that_removed_the_wire_second_sends_it_again(self):
        self.assertEqual(self.looks(wire(1)), [])
        self.there, self.count = set(), 1
        self.assertEqual(self.look(), [])
        # Not before the other end has the wire again, and then only once.
        self.assertEqual(self.looks(wire(1, comment="again")), [])
        self.there = {1}
        self.assertEqual(self.looks(wire(1)), [1])
        self.assertEqual(self.looks(wire(1)), [])

    def test_an_answered_withdrawal_needs_nothing(self):
        self.looks(wire(1))
        self.count = 1
        self.look()
        self.count = 0
        self.assertEqual(self.looks(wire(1)), [])

    def test_the_answer_may_take_a_moment(self):
        self.looks(wire(1))
        self.count = 1
        self.assertEqual(self.look(wire(1, mtu=1400)), [])
        self.count = 0
        self.assertEqual(self.looks(wire(1, mtu=1400)), [])

    def test_a_wire_that_went_and_came_back_between_two_looks(self):
        self.looks(wire(1))
        self.count = 1
        self.assertEqual(self.looks(wire(1)), [1])
        self.assertEqual(self.looks(wire(1)), [])

    def test_a_router_that_never_answers_is_not_asked_for_ever(self):
        self.looks(wire(1), wire(2))
        self.count = 1
        sent = 0
        for _ in range(20):
            again = len(self.look(wire(1), wire(2)))
            self.count += again
            sent += again
        self.assertEqual(sent, 2)

    def test_only_the_wire_that_was_gone(self):
        self.looks(wire(1), wire(2))
        self.count = 1
        self.look(wire(2))
        self.assertEqual(self.looks(wire(1), wire(2)), [1])
        # What was never answered in this session does not count for the next wire.
        self.count = 2
        self.look(wire(1))
        self.count = 1
        self.assertEqual(self.looks(wire(1), wire(2)), [])

    def test_a_new_session_begins_without_old_withdrawals(self):
        self.looks(wire(1))
        self.count = 1
        self.look()
        self.session, self.count = "2-646", 0
        self.assertEqual(self.looks(wire(1)), [])
        self.count = 1
        self.look()
        self.session = ""
        self.assertEqual(self.looks(wire(1)), [])

    def test_a_worker_that_starts_later(self):
        # It does not know what happened before it, so an open withdrawal may belong to any wire.
        self.count = 1
        self.assertEqual(self.looks(wire(1)), [1])
        self.labels, self.count = vpls.Labels(), 0
        self.assertEqual(self.looks(wire(1)), [])

    def test_nothing_is_asked_without_a_wire(self):
        self.looks(wire(1, disabled=True))
        self.assertEqual(self.asked, 0)

    def test_what_ldpd_gets(self):
        import openros_routing as routing
        row, sent = wire(1), []
        with tempfile.TemporaryDirectory() as folder, patch.object(routing, "LOCK", Path(folder) / "lock"), \
                patch.object(routing, "_vty", side_effect=lambda *words: sent.append(words)), patch.object(vpls.syslog, "syslog"):
            with patch.object(vpls, "_configured", return_value=[]):
                self.assertFalse(vpls._offer([row], [row]))
            with patch.object(vpls, "_configured", return_value=[row]), (Path(folder) / "lock").open("a") as lock:
                vpls.fcntl.flock(lock, vpls.fcntl.LOCK_EX)
                # Somebody changes the settings of FRR just now.
                self.assertFalse(vpls._offer([row], [row]))
                vpls.fcntl.flock(lock, vpls.fcntl.LOCK_UN)
                self.assertEqual(sent, [])
                self.assertTrue(vpls._offer([row], [row]))
        self.assertEqual(sent, [("ldpd", "configure terminal", f"l2vpn {vpls._service(row)} type vpls", "member pseudowire vpls1", "no pw-id 1", "pw-id 1")])

    def test_the_counts_of_a_session(self):
        import openros_routing as routing
        peer = {"state": "OPERATIONAL", "tcpLocalPort": 38983, "tcpRemotePort": 646, "sentMessages": [{"labelMapping": 9}, {"labelWithdraw": 5}],
                "receivedMessages": [{"labelWithdraw": 7}, {"labelRelease": 3}]}
        with patch.object(routing, "_run", return_value=json.dumps({self.PEER: peer, "192.0.2.3": {"state": "PRESENT"}})):
            self.assertEqual(vpls._sessions(), {self.PEER: ("38983-646", 2)})


class Settings(unittest.TestCase):
    def test_a_wire_needs_no_bridge(self):
        self.assertNotIn("bridge", wire())
        self.assertNotIn("bridge", wire(bridge=""))
        with self.assertRaises(ValueError):
            wire(bridge="vpls1")

    def test_wires_without_a_bridge_are_services_of_their_own(self):
        self.assertEqual(len({vpls._service(row) for row in (wire(1), wire(2), wire(3, bridge="br1"))}), 3)
        self.assertEqual(vpls._service(wire(3, bridge="br1")), vpls._service(wire(4, bridge="br1")))

    def test_the_bridge_of_the_wire_gives_way_to_a_port_entry(self):
        status, observed = {}, ({"a": {"destination": "192.0.2.2", "vcId": 1, "localLabel": 20, "remoteLabel": 21, "localVcType": "Ethernet",
                                        "remoteVcType": "Ethernet", "localControlWord": 0, "remoteControlWord": 0, "localIfMtu": 1500,
                                        "remoteIfMtu": 1500}},
                                {"vpls1": {"peerId": "192.0.2.2", "vcId": 1, "VpnName": vpls._service(wire(bridge="br1"))}},
                                {("192.0.2.2", "192.0.2.2")}, set(), 100, set(), {20: 1}, {})
        for entry, bridge in ((False, "br1"), (True, None)):
            with self.subTest(entry=entry), patch.object(links, "is_port", return_value=entry), \
                    patch.object(vpls, "_transport", return_value=("ether1", "02:00:00:00:00:01", [])):
                found = vpls._desired(wire(bridge="br1", **{"bridge-cost": 5}), observed, status)
                self.assertEqual((found.get("bridge"), "bridge-cost" in found, "bridge-horizon" in found), (bridge, not entry, not entry))

    def test_another_name_for_a_wire_that_runs(self):
        old, new = wire(), wire(name="far")
        there = {"vpls1", vpls._peer(old)}
        with tempfile.TemporaryDirectory() as root, patch.object(pw, "SYS", Path(root)), \
                patch.object(vpls, "_existing", side_effect=lambda row: row if row["name"] == "vpls1" else self.fail("asked for the new name")), \
                patch.object(vpls, "_withdraw") as withdraw, patch.object(vpls, "_check_ports"), patch.object(vpls.os, "access", return_value=True), \
                patch.object(vpls.shutil, "which", return_value="tc"), patch.object(net, "load", return_value={"links": {}, "ports": {}}), \
                patch.object(vpls.provider, "worker"), patch("openros_mpls.allot"), patch("openros_mpls.DB"), \
                patch.object(switching, "check_vlans") as vlans:
            for name in there:
                (Path(root) / name).mkdir()
            vpls.prepare_change([old], [new])
            withdraw.assert_called_once_with(old)
            vlans.assert_called_once_with({"vpls1"})
            (Path(root) / "far").mkdir()
            with self.assertRaisesRegex(ValueError, "already in use"):
                vpls.prepare_change([old], [new])


class Ports(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.sys, self.wires = root / "sys", [wire(1), wire(2, bridge="br1")]
        (self.sys / "br1/bridge").mkdir(parents=True)
        self.config = {"links": {"br1": {"name": "br1", "kind": "bridge", "options": {}}}, "ports": {}, "options": {}, "settings": {}}
        for module in (links, switching):
            self.enterContext(patch.object(module, "SYS", self.sys))
        self.enterContext(patch.object(vpls, "_configured", side_effect=lambda: self.wires))
        self.enterContext(patch.object(net, "load", side_effect=lambda: json.loads(json.dumps(self.config))))
        self.enterContext(patch.object(net, "atomic", side_effect=lambda path, text: setattr(self, "config", json.loads(text))))
        self.command = self.enterContext(patch.object(net, "command", return_value="[]"))
        self.enterContext(patch.object(links, "network", self.network))
        for name in ("openros_snooping", "openros_rstpd"):
            self.enterContext(patch(name + ".settle"))
        self.enterContext(patch.object(sections, "_load", side_effect=lambda: {"tables": self.tables}))
        self.tables = {}

    @contextmanager
    def network(self):
        yield self.config

    def commands(self):
        return [" ".join(map(str, call.args)) for call in self.command.call_args_list]

    def test_an_entry_for_a_wire_without_a_device(self):
        links.change_port("add", None, {"interface": "vpls1", "bridge": "br1", "horizon": "3", "path-cost": "9"})
        self.assertEqual(self.config["ports"], {"vpls1": "br1"})
        self.assertEqual(links.port_options(self.config, "vpls1"), {"horizon": "3", "path-cost": "9"})
        self.assertEqual(self.commands(), [])
        links.change_port("set", "vpls1", {"horizon": "4"})
        links.change_port("disable", "vpls1", {})
        self.assertEqual((self.config["ports"], links.is_port("vpls1")), ({}, True))
        links.change_port("enable", "vpls1", {})
        self.assertEqual(links.port_options(self.config, "vpls1"), {"horizon": "4", "path-cost": "9"})
        links.change_port("remove", "vpls1", {})
        self.assertEqual((self.config["ports"], self.config.get("options", {}), self.commands()), ({}, {}, []))

    def test_what_is_refused(self):
        links.change_port("add", None, {"interface": "vpls1", "bridge": "br1"})
        for name, text in (("vpls1", links.TAKEN), ("vpls2", links.TAKEN), ("vpls3", "No such interface")):
            with self.subTest(name), self.assertRaisesRegex(ValueError, text):
                links.change_port("add", None, {"interface": name, "bridge": "br1"})
        with self.assertRaisesRegex(ValueError, "by its own settings"):
            links.change_port("remove", "vpls2", {})
        with self.assertRaises(ValueError):
            links.change_port("set", "vpls1", {"path-cost": "0x"})

    def test_a_device_joins_with_all_that_is_saved(self):
        links.change_port("add", None, {"interface": "vpls1", "bridge": "br1", "horizon": "3", "path-cost": "9"})
        self.tables = {switching.VLANS: [{".id": "*1", "bridge": "br1", "tagged": "vpls1", "vlan-ids": "20-21"}]}
        links.join("vpls1")
        self.assertEqual(self.commands(), [])  # It is gone again.
        (self.sys / "vpls1").mkdir()
        links.join("vpls1")
        self.assertEqual(self.commands()[:3], [
            "ip link set dev vpls1 master br1", "ip link set dev vpls1 type bridge_slave isolated on", "ip link set dev vpls1 type bridge_slave cost 9"])
        self.assertIn("bridge vlan add dev vpls1 vid 20-21", self.commands())

    def test_a_wire_that_is_no_port_stays_alone(self):
        links.join("vpls1")
        self.assertEqual(self.commands(), [])

    def test_a_vlan_of_a_port_that_is_away_does_not_stop_the_start(self):
        links.change_port("add", None, {"interface": "vpls1", "bridge": "br1"})
        switching.apply(switching.VLANS, None, {".id": "*1", "bridge": "br1", "tagged": "vpls1", "vlan-ids": "20"})
        self.assertNotIn("bridge vlan add dev vpls1 vid 20", self.commands())
        with self.assertRaisesRegex(ValueError, "already attached"):
            switching.apply(switching.VLANS, None, {".id": "*2", "bridge": "br1", "tagged": "ether9", "vlan-ids": "20"})

    def test_the_entry_goes_with_the_wire(self):
        links.change_port("add", None, {"interface": "vpls1", "bridge": "br1", "comment": "far"})
        renamed = [{**self.wires[0], "name": "site"}, self.wires[1]]
        vpls.follow(self.wires, renamed)
        self.assertEqual((self.config["ports"], [*self.config["options"]]), ({"site": "br1"}, ["site"]))
        vpls.follow(renamed, renamed[1:])
        self.assertEqual((self.config["ports"], self.config.get("options", {})), ({}, {}))

    def test_a_wire_with_its_own_bridge_is_a_dynamic_port(self):
        self.assertEqual(links._own_ports([], {}), {"vpls2": ("br1", {
            "path-cost": "", "pvid": "1", "horizon": "1", "learn": "yes", "point-to-point": "yes"})})
        self.assertEqual(links._own_ports([], {"vpls2": "br1"}), {})


if __name__ == "__main__":
    unittest.main()
