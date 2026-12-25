# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The spanning tree without a kernel: bridges that are joined by wires in memory, second by second."""
from pathlib import Path
import random
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_rstp as rstp


class Old:
    """A neighbour that only knows the protocol of 1998: it sends configuration BPDUs and reads no others."""

    def __init__(self, net, name, identifier):
        self.net, self.name, self.identifier, self.best, self.heard = net, name, identifier, None, []

    def receive(self, port, data):
        self.heard.append(data[6])
        if data[6] == rstp.CONFIG:
            message = rstp.parse(data, 0)
            self.best = min(self.best or message.vector, message.vector)

    def tick(self):
        if self.net.clock % 2 == 0 and not (self.best and self.best[0] < self.identifier):
            self.net.put(self.name, 1, rstp.LLC + struct.pack(">HBBBQIQHHHHH", 0, 0, 0, 0, self.identifier, 0, self.identifier, 0x8001,
                                                              0, 20 * 256, 2 * 256, 15 * 256))


class Net:
    """Bridges by name, and the wires between their ports."""

    def __init__(self, test, seed=0):
        self.test, self.random, self.clock = test, random.Random(seed), 0
        self.bridges, self.wires, self.queue, self.open, self.flushed, self.frames = {}, {}, [], {}, [], []

    def bridge(self, name, priority=0x8000, **more):
        number = len(self.bridges) + 1
        self.bridges[name] = rstp.Bridge(rstp.identity(priority, f"02:00:00:00:00:{number:02x}"),
                                         send=lambda port, data: self.put(name, port.key, data),
                                         state=lambda port, state: self.open.__setitem__((name, port.key), state),
                                         flush=lambda port: self.flushed.append((name, port.key)), **more)
        return self.bridges[name]

    def port(self, name, number, up=False, **more):
        port = self.bridges[name].add(rstp.Port(number, number, **more))
        if up:
            self.bridges[name].enable(number, True)
        return port

    def join(self, *ends):
        for end, far in (ends, ends[::-1]):
            self.wires[end] = far
        for name, number in ends:
            if isinstance(self.bridges[name], rstp.Bridge):
                if number not in self.bridges[name].ports:
                    self.port(name, number)
                self.bridges[name].enable(number, False)
        for name, number in ends:
            if isinstance(self.bridges[name], rstp.Bridge):
                self.bridges[name].enable(number, True)

    def cut(self, end, seen=True):
        """seen: both ends notice that the link is gone."""
        ends = end, self.wires.pop(end)
        self.wires.pop(ends[1])
        self.queue = [(end, data) for end, data in self.queue if end not in ends]
        for name, number in ends if seen else ():
            self.bridges[name].enable(number, False)

    def put(self, name, number, data):
        self.frames.append((self.clock, name, number, data))
        if (name, number) in self.wires:
            self.queue.append((self.wires[name, number], data))

    def settle(self):
        """Deliver what is on its way, in any order that keeps the one of each wire. No loop may be there after any frame."""
        while self.queue:
            end = self.random.choice(sorted({end for end, _ in self.queue}))
            (name, number), data = self.queue.pop(next(at for at, (to, _) in enumerate(self.queue) if to == end))
            self.bridges[name].receive(number, data)
            self.check()

    def run(self, seconds=1):
        for _ in range(seconds):
            self.clock += 1
            for bridge in self.random.sample(list(self.bridges.values()), len(self.bridges)):
                bridge.tick()
                self.check()
                self.settle()

    def check(self):
        """There is no circle of links that forward at both ends."""
        parent = {name: name for name in self.bridges}

        def top(name):
            while parent[name] != name:
                name = parent[name]
            return name
        for end, far in self.wires.items():
            if end < far and all(self.open.get(side, rstp.FORWARDING) == rstp.FORWARDING for side in (end, far)):
                one, two = top(end[0]), top(far[0])
                self.test.assertNotEqual(one, two, f"a loop over {end} and {far} after {self.clock} s")
                parent[one] = two

    def joined(self):
        """The bridges that reach each other."""
        found = {name: {name} for name in self.bridges}
        for end, far in self.wires.items():
            if all(self.open.get(side, rstp.FORWARDING) == rstp.FORWARDING for side in (end, far)):
                group = found[end[0]] | found[far[0]]
                for name in group:
                    found[name] = group
        return max(map(len, found.values()))

    def roles(self, name):
        return {key: port.role for key, port in self.bridges[name].ports.items()}


class Frames(unittest.TestCase):
    def frame(self, version=2, kind=2, flags=0x0E, times=(0, 20, 2, 15), more=b"\0"):
        return rstp.LLC + struct.pack(">HBBBQIQHHHHH", 0, version, kind, flags, 1, 5, 2, 0x8001, *(int(v * 256) for v in times)) + more

    def test_what_is_no_bpdu(self):
        good = self.frame()
        self.assertEqual(rstp.parse(good, 9).vector, (1, 5, 2, 0x8001, 9))
        for bad in (b"", good[:6], good[:38], b"\xaa" + good[1:], good[:3] + b"\0\1" + good[5:], self.frame(kind=7), self.frame(version=0),
                    self.frame(0, 0, more=b"")[:37], self.frame(0, 0, times=(20, 20, 2, 15))):
            self.assertIsNone(rstp.parse(bad, 9), bad)
        for size in range(len(good)):
            rstp.parse(good[:size], 9)
        self.assertEqual(rstp.parse(rstp.LLC + b"\0\0\0\x80", 9).type, rstp.TCN)

    def test_noise_does_no_harm(self):
        noise = random.Random(4)
        net = Net(self)
        net.bridge("a")
        net.port("a", 1, up=True)
        for _ in range(3000):
            data = bytearray(self.frame(noise.randrange(4), noise.choice((0, 2, 0x80)), noise.randrange(256)))
            for _ in range(noise.randrange(6)):
                data[noise.randrange(3, len(data))] = noise.randrange(256)
            net.bridges["a"].receive(1, bytes(data[:noise.randrange(len(data) + 1)]))
            if noise.random() < .1:
                net.run()

    def test_values_are_brought_into_limits(self):
        self.assertEqual(rstp.parse(self.frame(times=(0, 255, 0, 0)), 1).times, (0, 40, 1, 4))
        # Without a role it is read as a frame of the older protocol, which has no proposals.
        message = rstp.parse(self.frame(flags=0x02 | 0x01), 1)
        self.assertEqual((message.type, message.role, message.flags), (rstp.CONFIG, rstp.DESIGNATED, rstp.TC))
        # MSTP begins with the same fields.
        self.assertEqual(rstp.parse(self.frame(version=3, more=b"\0" * 80), 1).type, rstp.RST)


class Trees(unittest.TestCase):
    def ring(self, seed=0, names="abc"):
        net = Net(self, seed)
        for name in names:
            net.bridge(name)
        for name, far in zip(names, names[1:] + names[0]):
            net.join((name, 1), (far, 2))
        return net

    def test_a_port_without_a_bridge(self):
        """It forwards after three seconds, as the reference does. Without that discovery it takes much longer."""
        for more, seconds in (({}, 3), ({"edge": True}, 0), ({"auto_edge": False, "point_to_point": False}, 22)):
            net = Net(self)
            net.bridge("a")
            port = net.port("a", 1, up=True, **more)
            net.run(seconds - 1)
            if seconds:
                self.assertFalse(port.forwarding, more)
                net.run()
            self.assertTrue(port.forwarding, more)
            net.bridges["a"].enable(1, False)
            self.assertEqual((port.role, port.state), (rstp.DISABLED, rstp.DISCARDING))

    def test_two_bridges_agree_at_once(self):
        net = Net(self)
        net.bridge("a")
        net.bridge("b")
        net.join(("a", 1), ("b", 1))
        net.run(2)
        self.assertEqual((net.roles("a"), net.roles("b")), ({1: rstp.DESIGNATED}, {1: rstp.ROOT}))
        self.assertEqual(net.joined(), 2)
        self.assertEqual(net.bridges["b"].root_priority[:2], (net.bridges["a"].identifier, 20000))

    def test_a_ring(self):
        for seed in range(12):
            net = self.ring(seed)
            net.run(8)
            self.assertEqual((net.joined(), net.roles("a")), (3, {1: rstp.DESIGNATED, 2: rstp.DESIGNATED}))
            self.assertEqual((net.roles("b")[2], net.roles("c")[1]), (rstp.ROOT, rstp.ROOT))
            self.assertEqual({net.roles("b")[1], net.roles("c")[2]}, {rstp.DESIGNATED, rstp.ALTERNATE})
            # Everything still reaches everything a moment after one link is gone, and the same when it is back.
            for end, far in ((("a", 1), ("b", 2)), (("b", 1), ("c", 2))):
                net.flushed.clear()
                net.cut(end)
                net.run(3)
                self.assertEqual(net.joined(), 3)
                net.join(end, far)
                net.run(8)
                self.assertEqual(net.joined(), 3)
            self.assertTrue(net.flushed)

    def test_a_neighbour_that_is_silent(self):
        """A link that is gone without a sign is given up after three hellos."""
        net = self.ring()
        net.run(8)
        net.cut(("a", 1), seen=False)
        net.run(3)
        self.assertLess(net.joined(), 3)
        net.run(5)
        self.assertEqual(net.joined(), 3)

    def test_a_port_that_waits_for_a_bridge(self):
        """Without edge detection a port behind which nobody speaks stays closed on a link for two, and opens on one for more."""
        net = Net(self)
        net.bridge("a"), net.bridge("b")
        net.port("a", 1, up=True, auto_edge=False), net.port("a", 2, up=True, auto_edge=False, point_to_point=False)
        net.run(60)
        ports = net.bridges["a"].ports
        self.assertEqual([ports[1].state, ports[2].state], [rstp.DISCARDING, rstp.FORWARDING])
        net.join(("a", 1), ("b", 1))
        net.run(3)
        self.assertEqual([ports[1].state, net.joined()], [rstp.FORWARDING, 2])

    def test_a_link_that_comes_back_without_a_sign(self):
        """Nobody can know of such a loop before the next frame of a neighbour. It ends with that frame."""
        net = self.ring()
        net.run(8)
        net.cut(("b", 1), seen=False)
        net.run(30)
        net.wires.update({("b", 1): ("c", 2), ("c", 2): ("b", 1)})
        check, net.check = net.check, lambda: None
        net.run(2)
        net.check = check
        net.run(10)
        self.assertEqual(net.joined(), 3)

    def test_any_network(self):
        for seed in range(25):
            net, choice = Net(self, seed), random.Random(seed)
            names = "abcdef"[:choice.randrange(3, 7)]
            for name in names:
                net.bridge(name, choice.choice((0x1000, 0x8000, 0xF000)))
            wires = [(choice.choice(names), choice.choice(names)) for _ in range(9)]
            wires += list(zip(names, names[1:]))
            ends = {name: 0 for name in names}
            joined = []
            for one, two in wires:
                if one == two:
                    continue
                pair = []
                for name in (one, two):
                    ends[name] += 1
                    pair.append((name, ends[name]))
                net.join(*pair)
                joined.append(pair)
                net.run(choice.randrange(3))
            net.run(40)
            self.assertEqual(net.joined(), len(names), seed)
            for _ in range(6):
                pair = choice.choice(joined)
                if pair[0] in net.wires:
                    net.cut(pair[0], seen=choice.random() < .7)
                else:
                    net.join(*pair)
                net.run(choice.randrange(12))
            for pair in joined:
                if pair[0] not in net.wires:
                    net.join(*pair)
            net.run(40)
            self.assertEqual(net.joined(), len(names), seed)
            root = min(bridge.identifier for bridge in net.bridges.values())
            self.assertEqual({bridge.root_priority[0] for bridge in net.bridges.values()}, {root})

    def test_two_links_between_two_bridges(self):
        net = Net(self)
        for name in "ab":
            net.bridge(name)
        net.join(("a", 1), ("b", 2))
        net.join(("a", 2), ("b", 1))
        net.run(8)
        # The port with the lower number at the root's side decides.
        self.assertEqual(net.roles("b"), {2: rstp.ROOT, 1: rstp.ALTERNATE})
        net.cut(("a", 1))
        net.run(1)
        self.assertEqual((net.roles("b")[1], net.joined()), (rstp.ROOT, 2))

    def test_a_hub(self):
        """Two ports of one bridge on one shared link: one of them is the spare."""
        net = Net(self)
        net.bridge("a")
        net.port("a", 1, up=True, point_to_point=False)
        net.port("a", 2, up=True, point_to_point=False)
        net.join(("a", 1), ("a", 2))
        net.run(30)
        self.assertEqual(net.roles("a"), {1: rstp.DESIGNATED, 2: rstp.BACKUP})

    def test_a_port_that_hears_itself(self):
        net = Net(self)
        net.bridge("a")
        port = net.port("a", 1, up=True)
        net.run(5)
        self.assertTrue(port.forwarding)
        net.wires["a", 1] = "a", 1
        net.check = lambda: None
        net.run(3)
        for _ in range(60):
            net.run()
            self.assertFalse(port.learning)
        net.wires.clear()
        net.run(4)
        self.assertTrue(port.forwarding)

    def test_the_older_protocol(self):
        net = Net(self)
        net.bridge("a", 0x9000)
        old = net.bridges["o"] = Old(net, "o", rstp.identity(0x8000, "02:00:00:00:00:99"))
        net.join(("a", 1), ("o", 1))
        net.run(10)
        port = net.bridges["a"].ports[1]
        self.assertEqual((port.role, port.send_rstp, port.forwarding), (rstp.ROOT, False, True))
        # An older bridge that still calls itself the root is answered in its own protocol.
        net.bridges["a"].configure(identifier=rstp.identity(0x1000, "02:00:00:00:00:01"))
        net.run(2)
        old.best = None
        net.run(4)
        old.heard.clear()
        old.best = None
        net.run(2)
        self.assertEqual((port.role, set(old.heard)), (rstp.DESIGNATED, {rstp.CONFIG}))

    def test_a_guarded_port(self):
        net = Net(self)
        net.bridge("a")
        net.bridge("b", 0x1000)
        port = net.port("a", 1, guard=True)
        net.join(("a", 1), ("b", 1))
        net.run(30)
        self.assertEqual((port.guarded, port.role, port.state), (True, rstp.DISABLED, rstp.DISCARDING))
        net.cut(("a", 1))
        net.bridges["a"].enable(1, True)
        net.run(4)
        self.assertTrue(port.forwarding)

    def test_a_port_that_may_not_lead_to_the_root(self):
        net = Net(self)
        net.bridge("a")
        net.bridge("b", 0x1000)
        port = net.port("a", 1, restricted_role=True)
        net.join(("a", 1), ("b", 1))
        net.run(30)
        self.assertEqual((port.role, port.state), (rstp.ALTERNATE, rstp.DISCARDING))
        self.assertIsNone(net.bridges["a"].root_port)

    def test_a_topology_change_travels(self):
        for restricted, forgotten in ((False, True), (True, False)):
            net = Net(self)
            for name in "abc":
                net.bridge(name)
            net.port("b", 1, restricted_tcn=restricted)
            net.join(("a", 1), ("b", 2))
            net.join(("b", 1), ("c", 1))
            net.run(8)
            net.flushed.clear()
            net.port("c", 7, up=True, auto_edge=False, point_to_point=False)
            net.run(24)
            self.assertEqual((("a", 1) in net.flushed or ("b", 2) in net.flushed), forgotten)

    def test_too_many_frames(self):
        """While a port gets more than is read, what it told before is not forgotten, and it opens nothing."""
        net = Net(self)
        net.bridge("a")
        net.bridge("b", 0x1000)
        for number in (1, 2):
            net.join(("a", number), ("b", number))
        net.run(8)
        spare = net.bridges["a"].ports[2]
        self.assertEqual(spare.role, rstp.ALTERNATE)
        net.cut(("a", 2), seen=False)
        spare.flooded = True
        net.run(60)
        self.assertEqual((spare.role, spare.state), (rstp.ALTERNATE, rstp.DISCARDING))
        spare.flooded = False
        net.run(12)
        self.assertTrue(spare.forwarding)

    def test_no_more_frames_than_allowed(self):
        net = self.ring()
        net.run(30)
        count = {}
        for second, name, number, _ in net.frames:
            count[second, name, number] = count.get((second, name, number), 0) + 1
        self.assertLessEqual(max(count.values()), 7)

    def test_the_values_of_a_bridge(self):
        net = self.ring()
        net.run(8)
        net.bridges["c"].configure(identifier=rstp.identity(0x1000, "02:00:00:00:00:03"))
        net.run(8)
        self.assertEqual((net.roles("c"), net.joined()), ({1: rstp.DESIGNATED, 2: rstp.DESIGNATED}, 3))
        self.assertEqual(rstp.text(net.bridges["c"].identifier), "0x1000.02:00:00:00:00:03")
        net.cut(("b", 1))
        net.bridges["b"].remove(1)
        net.run(8)
        self.assertEqual(set(net.bridges["b"].ports), {2})


if __name__ == "__main__":
    unittest.main()
