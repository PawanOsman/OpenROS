# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
import errno
import json
from pathlib import Path
import random
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_mrp as mrp
import openros_mvrpd as mvrpd


class Frames(unittest.TestCase):
    def test_a_frame_of_the_standard(self):
        # New for 1, JoinIn for 2, JoinEmpty for 3 and Leave for 4 in one vector, and In for 100 in another.
        frame, = mrp.pack({1: mrp.NEW, 2: mrp.JOIN_IN, 3: mrp.JOIN_EMPTY, 4: mrp.LEFT, 100: mrp.IN}, True)
        self.assertEqual(frame.hex(), "00" "0102" "2004" "0001" "09b4" "2001" "0064" "48" "0000" "0000")
        self.assertEqual(mrp.unpack(frame + bytes(20)), (True, [(1, 0), (2, 1), (3, 3), (4, 5), (100, 2)]))
        self.assertEqual(mrp.unpack(mrp.pack({}, True)[0]), (True, []))

    def test_many_vlans_take_several_frames(self):
        for step in (1, 2, 3):
            events = {vid: vid % 6 for vid in range(1, 4095, step)}
            frames = mrp.pack(events)
            self.assertLessEqual(max(map(len, frames)), 1500)
            self.assertEqual(dict(sum((mrp.unpack(frame)[1] for frame in frames), [])), events)

    def test_nothing_harmful_comes_out_of_strange_frames(self):
        chance = random.Random(3)
        good = mrp.pack({vid: 1 for vid in range(1, 300, 7)}, True)[0]
        for _ in range(3000):
            data = bytearray(good if chance.random() < .7 else chance.randbytes(chance.randrange(200)))
            for _ in range(chance.randrange(5)):
                if data:
                    data[chance.randrange(len(data))] = chance.randrange(256)
            _, found = mrp.unpack(bytes(data[:chance.randrange(len(data) + 1)]))
            self.assertTrue(all(vid in mrp.VLANS and 0 <= event < 6 for vid, event in found))
        # 8191 values that begin at the last VLAN there is, and an event that does not exist.
        self.assertEqual(mrp.unpack(bytes.fromhex("0001021fff0ffe") + bytes(2731)), (False, [(4094, 0)]))
        self.assertEqual(mrp.unpack(bytes.fromhex("00010200030001ff00000000")), (False, []))
        # Another kind of attribute is passed over.
        self.assertEqual(mrp.unpack(bytes.fromhex("000206" "0001" "010203040506" "24" "0000" "0102" "0001" "0005" "24" "0000" "0000")), (False, [(5, 1)]))


class World:
    """Bridges with wires between them, in a time of their own."""

    def __init__(self, bridges, wires):
        self.now, self.wires, self.queue, self.down, self.shut = 0.0, {}, [], set(), set()
        self.bridges = {name: mrp.Bridge(lambda key, vid, name=name: (name, key) not in self.shut, 0) for name in bridges}
        for one, other in wires:
            for here, there in ((one, other), (other, one)):
                self.wires[here] = there
                name, key = here
                self.bridges[name].ports[key] = mrp.Port(lambda data, here=here: self.send(here, data), 0)

    def send(self, here, data):
        if here not in self.down and self.wires[here] not in self.down:
            self.queue.append((self.wires[here], data))

    def static(self, name, **ports):
        for key, vids in ports.items():
            self.bridges[name].ports[None if key == "own" else key].configure(vids)
        self.bridges[name].spread()

    def run(self, seconds):
        until = self.now + seconds
        while self.now < until:
            self.now += .02
            for bridge in self.bridges.values():
                bridge.run(self.now)
            queue, self.queue = self.queue, []
            for (name, key), data in queue:
                if self.bridges[name].ports[key].receive(data, self.now):
                    self.bridges[name].spread()

    def learned(self, name, key):
        return self.bridges[name].ports[key].learned()


class Protocol(unittest.TestCase):
    def setUp(self):
        random.seed(5)

    def test_two_with_the_same_vlans(self):
        world = World("ab", [(("a", "x"), ("b", "x"))])
        for name in "ab":
            world.static(name, x={1, 100}, own={1, 100})
        world.run(1)
        self.assertEqual(world.bridges["a"].rows()[0], (None, 1, "IN", "QA", mrp.NEW))
        world.run(40)
        # What the reference lists for the port and for the bridge itself.
        self.assertEqual([row for row in world.bridges["a"].rows() if row[0]], [("x", 1, "IN", "QA", mrp.JOIN_IN), ("x", 100, "IN", "QA", mrp.JOIN_IN)])
        self.assertEqual(world.learned("a", "x"), set())

    def test_a_vlan_goes_through_a_bridge_in_the_middle_and_away_again(self):
        world = World("abc", [(("a", "x"), ("b", "x")), (("b", "y"), ("c", "x"))])
        world.static("a", own={1, 200}, x={1, 200})
        for name, ports in (("b", "xy"), ("c", "x")):
            world.static(name, own={1}, **dict.fromkeys(ports, {1}))
        world.run(3)
        self.assertEqual(world.learned("b", "x"), {200})
        self.assertEqual(world.learned("c", "x"), {200})
        # Nobody behind the bridge in the middle wants it, so the way to it does not carry it back.
        self.assertEqual(world.learned("b", "y"), set())
        rows = {row[:2]: row[2:] for row in world.bridges["b"].rows()}
        self.assertEqual(rows["x", 200][:2], ("IN", "VO"))
        self.assertEqual(rows["y", 200][:2], ("MT", "QA"))
        world.static("c", own={1, 200}, x={1, 200})
        world.run(3)
        self.assertEqual((world.learned("b", "x"), world.learned("b", "y")), ({200}, {200}))
        world.run(60)
        self.assertEqual((world.learned("b", "x"), world.learned("b", "y")), ({200}, {200}))
        world.static("a", own={1}, x={1})
        world.static("c", own={1}, x={1})
        world.run(30)
        for name, key in (("b", "x"), ("b", "y"), ("c", "x"), ("a", "x")):
            self.assertEqual(world.learned(name, key), set())

    def test_who_is_silent_for_long_is_forgotten(self):
        world = World("ab", [(("a", "x"), ("b", "x"))])
        world.static("a", x={1, 7}, own={7})
        world.run(2)
        self.assertEqual(world.learned("b", "x"), {1, 7})
        world.down.add(("a", "x"))
        world.run(18)
        self.assertEqual(world.learned("b", "x"), set())

    def test_lost_frames_do_not_end_a_registration(self):
        world, chance = World("ab", [(("a", "x"), ("b", "x"))]), random.Random(1)
        send, world.send = world.send, None
        world.send = lambda here, data: chance.random() < .2 or send(here, data)
        for port, here in ((world.bridges["a"].ports["x"], ("a", "x")), (world.bridges["b"].ports["x"], ("b", "x"))):
            port.send = lambda data, here=here: world.send(here, data)
        world.static("a", x={1, 7}, own={7})
        world.run(20)
        self.assertEqual(world.learned("b", "x"), {1, 7})

    def test_a_closed_port_neither_asks_nor_passes_on(self):
        world = World("abc", [(("a", "x"), ("b", "x")), (("b", "y"), ("c", "x"))])
        world.static("a", own={9}, x={9})
        world.shut.add(("b", "x"))
        world.bridges["b"].spread()
        world.run(5)
        self.assertEqual((world.learned("b", "x"), world.learned("c", "x")), ({9}, set()))
        world.shut.clear()
        world.bridges["b"].spread()
        world.run(2)
        self.assertEqual(world.learned("c", "x"), {9})

    def test_the_options_of_a_port(self):
        world = World("ab", [(("a", "x"), ("b", "x"))])
        port, other = world.bridges["a"].ports["x"], world.bridges["b"].ports["x"]
        world.static("b", own={5, 6, 7}, x={5, 6, 7})
        port.configure({1}, forbidden={6})
        world.run(3)
        self.assertEqual(port.learned(), {5, 7})
        port.configure({1}, fixed=True)
        world.run(20)
        self.assertEqual((port.learned(), other.learned()), (set(), {1}))
        port.configure({1}, silent=True)
        world.run(20)
        self.assertEqual((port.learned(), other.learned()), ({5, 6, 7}, set()))
        # What the port did not hear or say for a while is made up for at once.
        port.configure({1})
        world.run(1)
        self.assertEqual((port.learned(), other.learned()), ({5, 6, 7}, {1}))
        port.configure({1}, fixed=True)
        world.run(1)
        port.configure({1})
        world.run(1)
        self.assertEqual(port.learned(), {5, 6, 7})
        # A VLAN that a port never gets is not asked for there either.
        world.bridges["a"].ports[None].configure({30, 31})
        port.configure({1}, forbidden={30})
        world.bridges["a"].spread()
        self.assertEqual(port.declared(), {1, 31})


class Program(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.place, self.net = folder / "run", folder / "net"
        for name, index in (("br", 9), ("p1", 3), ("p2", 4)):
            (self.net / name).mkdir(parents=True)
            (self.net / name / "ifindex").write_text(f"{index}\n")
        for name in ("p1", "p2"):
            (self.net / name / "brport").mkdir()
            (self.net / name / "brport/state").write_text("3\n")
            (self.net / name / "carrier").write_text("1\n")
            (self.net / "br/brif" / name).mkdir(parents=True)
        for owner, name, value in ((mvrpd, "RUN", self.place), (mvrpd, "STATE", self.place / "state"), (mvrpd, "SYS", self.net)):
            self.enterContext(patch.object(owner, name, value))
        (self.place / "state").mkdir(parents=True)
        self.told = []
        # {number of a port: {VLAN ID: whether it is more than a tagged member}}
        self.kernel = {3: {1: True}, 4: {1: True}}
        self.enterContext(patch.object(mvrpd, "member", self.member))
        self.enterContext(patch.object(mvrpd, "present", lambda conn, index: dict(self.kernel[index])))
        self.enterContext(patch.object(mvrpd, "TURN", self.place / "turn"))
        mvrpd.TURN.touch()
        self.enterContext(patch.object(mvrpd.Wire, "open", lambda wire: None))
        self.daemon = self.enterContext(patch.object(mvrpd.rapid, "netlink")) and mvrpd.Daemon()
        self.daemon.events.recvfrom.side_effect = BlockingIOError

    def member(self, conn, kind, index, first, last):
        new = kind == mvrpd.rapid.NEWVLAN
        self.told.append((new, index, first, last))
        for vid in range(first, last + 1):
            self.kernel[index].update({vid: False}) if new else self.kernel[index].pop(vid)
        return 0

    def options(self, serial, **ports):
        usual = {"forbidden": [], "fixed": False, "silent": False, "shared": False}
        names = {"3": "p1", "4": "p2"}
        fresh = self.place / "9.new"
        fresh.write_text(json.dumps({
            "serial": serial, "static": [[1, 1]], "forbidden": [], "instances": [],
            "ports": {index: {**usual, "name": names[index], "static": static} for index, static in (("3", ports["p1"]), ("4", ports["p2"]))}}))
        fresh.rename(self.place / "9")
        self.daemon.options()
        return self.daemon.bridges[9]

    def hear(self, vlans, index, events):
        for frame in mrp.pack(events):
            if vlans.bridge.ports[index].receive(frame, mvrpd.time.monotonic()):
                vlans.bridge.spread()
        self.assertTrue(self.daemon.step())

    def test_a_port_gets_the_vlans_of_the_neighbour_and_loses_only_them(self):
        vlans = self.options(1, p1=[[1, 1]], p2=[[1, 1]])
        self.hear(vlans, 3, {vid: mrp.JOIN_IN for vid in (1, 20, 21, 22, 40)})
        self.assertEqual(self.told, [(True, 3, 20, 22), (True, 3, 40, 40)])
        self.assertEqual(mvrpd.learned("br"), {("p1", 20), ("p1", 21), ("p1", 22), ("p1", 40)})
        self.assertEqual(mvrpd.lists("br"), {"br": ({1, 20, 21, 22, 40}, {1}), "p1": ({1}, {1, 20, 21, 22, 40}), "p2": ({1, 20, 21, 22, 40}, {1})})
        self.assertIn(("p1", 20, "IN", "Very anxious Observer", "New"), mvrpd.attributes("br"))
        # An entry of the administrator takes one of them over, and it stays when the neighbour leaves.
        self.told.clear()
        vlans = self.options(2, p1=[[1, 1], [40, 40]], p2=[[1, 1]])
        self.daemon.step()
        self.assertEqual(self.told, [])
        self.hear(vlans, 3, {vid: mrp.LEFT for vid in (20, 21, 22, 40)})
        vlans.bridge.run(mvrpd.time.monotonic() + 1.5)
        self.daemon.step()
        self.assertEqual(self.told, [(False, 3, 20, 22)])

    def test_the_configuration_has_its_turn(self):
        vlans = self.options(1, p1=[[1, 1]], p2=[[1, 1]])
        self.hear(vlans, 3, {30: mrp.NEW, 31: mrp.NEW})
        self.told.clear()
        with mvrpd.alone(), mvrpd.alone():
            # What the bridge loses for a moment comes back only after that.
            self.kernel[3] = {1: True}
            self.assertFalse(self.daemon.step())
        self.assertEqual(self.told, [])
        self.assertTrue(self.daemon.step())
        self.assertEqual(self.told, [(True, 3, 30, 31)])
        # The untagged frames of the port belong to one of them now, which is no longer up to the neighbour.
        self.told.clear()
        with mvrpd.alone():
            self.kernel[3][30] = True
        self.hear(vlans, 3, {30: mrp.LEFT, 31: mrp.LEFT})
        vlans.bridge.run(mvrpd.time.monotonic() + 1.5)
        self.daemon.step()
        self.assertEqual(self.told, [(False, 3, 31, 31)])
        with mvrpd.TURN.open() as turn:
            mvrpd.fcntl.flock(turn, mvrpd.fcntl.LOCK_SH)
            with self.assertRaisesRegex(ValueError, "does not answer"), mvrpd.alone(0):
                pass

    def test_the_next_program_goes_on_from_what_the_last_one_did(self):
        self.hear(self.options(1, p1=[[1, 1]], p2=[[1, 1]]), 3, {30: mrp.NEW, 31: mrp.NEW})
        self.told.clear()
        self.daemon = mvrpd.Daemon()
        self.daemon.events.recvfrom.side_effect = BlockingIOError
        vlans = self.options(2, p1=[[1, 1]], p2=[[1, 1]])
        self.assertEqual(vlans.wires[3].given, {30, 31})
        self.assertTrue(vlans.due())
        self.hear(vlans, 3, {31: mrp.JOIN_IN})
        self.assertEqual(self.told, [(False, 3, 30, 30)])

    def test_the_end_takes_them_all_away(self):
        self.hear(self.options(1, p1=[[1, 1]], p2=[[1, 1]]), 4, {30: mrp.NEW})
        self.told.clear()
        (self.place / "9").unlink()
        self.assertFalse(self.daemon.options())
        self.assertEqual((self.told, self.daemon.bridges, [*(self.place / "state").iterdir()]), ([(False, 4, 30, 30)], {}, []))

    def test_a_link_that_goes_takes_its_vlans_along(self):
        vlans = self.options(1, p1=[[1, 1]], p2=[[1, 1]])
        vlans.wires[3].sock = Mock()
        self.hear(vlans, 3, {30: mrp.NEW})
        (self.net / "p1/carrier").write_text("0\n")
        vlans.look()
        self.daemon.step()
        self.assertEqual(self.told[-1], (False, 3, 30, 30))
        self.assertEqual(vlans.bridge.ports[4].declared(), {1})

    def test_an_instance_of_mstp_has_its_own_open_ports(self):
        with patch.object(mvrpd, "tree_states", lambda conn: {3: {1: 4}, 4: {1: 3}}):
            vlans = self.options(1, p1=[[1, 1]], p2=[[1, 1]])
            vlans.configure({**vlans.options, "instances": [[30, 39, 1]]})
            self.assertEqual([vlans.forwards(3, vid) for vid in (1, 30, 40)], [True, False, True])
            self.hear(vlans, 3, {30: mrp.NEW, 40: mrp.NEW})
            self.assertEqual(vlans.bridge.ports[4].declared(), {1, 40})

    def test_the_kernel_may_refuse_only_what_is_gone(self):
        vlans = self.options(1, p1=[[1, 1]], p2=[[1, 1]])
        for error, fine in ((errno.ENODEV, True), (errno.EPERM, False)):
            with patch.object(mvrpd, "member", lambda *args, error=error: error), self.subTest(error):
                if fine:
                    self.hear(vlans, 3, {50: mrp.NEW})
                else:
                    self.assertRaises(OSError, self.hear, vlans, 3, {51: mrp.NEW})

    def test_a_port_where_devices_sign_in_hears_only_those_that_did(self):
        """The packet filter as the kernel lists it: a chain of the guard of p1, and the addresses that it lets in."""
        one, two = bytes([2, 0, 0, 0, 0, 1]), bytes([2, 0, 0, 0, 0, 2])
        put = mvrpd.attribute
        for hook in (put(3, b"p1\0"), put(4, put(1, b"p7\0") + put(1, b"p1\0"))):
            chains = [{1: b"filter\0", 3: b"rx\0", 4: put(3, b"p2\0")}, {1: b"openros_dot1x_AB\0", 3: b"tx\0", 4: put(3, b"p2\0")},
                      {1: b"openros_dot1x_AB\0", 3: b"rx\0", 4: hook}]
            entries = [{3: put(1, put(1, put(1, one)))}]
            with patch.object(mvrpd, "rules", lambda kind, body=b"": iter(chains if kind == 4 else entries)):
                self.assertEqual([mvrpd.admitted("p1", one), mvrpd.admitted("p1", two), mvrpd.admitted("p2", two)], [True, False, True])
                entries.clear()
                self.assertFalse(mvrpd.admitted("p1", one))
        with patch.object(mvrpd, "rules", side_effect=OSError):
            self.assertFalse(mvrpd.admitted("p2", one))
        self.assertIn('"' + mvrpd.GUARD.decode() + '"', Path(mvrpd.__file__).with_name("openros_wifi_ports.py").read_text())

    def test_a_frame_from_somebody_else_is_not_read(self):
        vlans = self.options(1, p1=[[1, 1]], p2=[[1, 1]])
        frame = mrp.GROUP + bytes([2, 0, 0, 0, 0, 1]) + b"\x88\xf5" + mrp.pack({30: mrp.NEW})[0]
        for admitted, expected in ((False, set()), (True, {30})):
            vlans.wires[3].sock = Mock(recv=Mock(side_effect=[frame, BlockingIOError]))
            with patch.object(mvrpd, "admitted", return_value=admitted) as asked:
                self.daemon.frames(vlans, vlans.wires[3])
            asked.assert_called_once_with("p1", bytes([2, 0, 0, 0, 0, 1]))
            self.assertEqual(vlans.bridge.ports[3].learned(), expected)

    def test_a_report_of_another_form_counts_for_nothing(self):
        self.hear(self.options(1, p1=[[1, 1]], p2=[[1, 1]]), 3, {30: mrp.NEW})
        path = self.place / "state/9"
        good = json.loads(path.read_text())
        self.assertTrue(mvrpd.status(9))
        for wrong in ({"at": "1"}, {"at": 0}, {"rows": [[3, 1, 0, 99, 0]]}, {"rows": [[3, 1, 0, 0]]}, {"rows": 5}, {"given": {"x": []}}, {"given": {"3": [[5, 4]]}},
                      {"given": {"3": [[0, 4]]}}, {"given": {"3": [["a", 4]]}}):
            with self.subTest(wrong):
                path.write_text(json.dumps({**good, **wrong}))
                self.assertIsNone(mvrpd.status(9))
        path.write_text("[" * 100000)
        self.assertIsNone(mvrpd.status(9))


if __name__ == "__main__":
    unittest.main()
