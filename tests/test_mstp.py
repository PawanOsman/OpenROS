# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The multiple spanning trees without a kernel: regions, instances, and neighbours that know neither."""
from pathlib import Path
import random
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import openros_mstp as mstp
import openros_rstp as rstp
from test_rstp import Net as Plain, Old

VLANS = {100: 1, 200: 2}


class Net(Plain):
    """Bridges with several trees. What counts is each VLAN: 1 is in no instance."""

    def region(self, name, priority=0x8000, vlans=VLANS, priorities=None, called="r", revision=1, **more):
        number = len(self.bridges) + 1
        found = self.bridges[name] = mstp.Bridge(
            rstp.identity(priority, f"02:00:00:00:00:{number:02x}"), send=lambda port, data: self.put(name, port.key, data),
            state=lambda port, msti, state: self.open.__setitem__((name, port.key, msti), state),
            flush=lambda port: self.flushed.append((name, port.key)), name=called, revision=revision, vlans=vlans,
            instances={msti: (priorities or {}).get(msti, 0x8000) for msti in set(vlans.values())}, **more)
        found.vlans = vlans
        return found

    def port(self, name, number, up=False, **more):
        if not isinstance(self.bridges[name], mstp.Bridge):
            return super().port(name, number, up, **more)
        port = self.bridges[name].add(mstp.Port(number, number, **more))
        if up:
            self.bridges[name].enable(number, True)
        return port

    def join(self, *ends):
        for name, number in ends:
            if isinstance(self.bridges[name], mstp.Bridge) and number not in self.bridges[name].ports:
                self.port(name, number)
            if isinstance(self.bridges[name], mstp.Bridge):
                self.bridges[name].enable(number, False)
        super().join(*ends)
        for name, number in ends:
            if isinstance(self.bridges[name], mstp.Bridge):
                self.bridges[name].enable(number, True)

    def forwards(self, end, vid):
        bridge = self.bridges[end[0]]
        key = (*end, bridge.vlans.get(vid, 0)) if isinstance(bridge, mstp.Bridge) else end
        return self.open.get(key, rstp.FORWARDING) == rstp.FORWARDING

    def groups(self, vid):
        parent = {name: name for name in self.bridges}

        def top(name):
            while parent[name] != name:
                name = parent[name]
            return name
        for end, far in self.wires.items():
            if end < far and self.forwards(end, vid) and self.forwards(far, vid):
                one, two = top(end[0]), top(far[0])
                self.test.assertNotEqual(one, two, f"a loop of VLAN {vid} over {end} and {far} after {self.clock} s")
                parent[one] = two
        return len({top(name) for name in parent})

    def check(self):
        for vid in (1, *VLANS):
            self.groups(vid)

    def roles(self, name, msti=0):
        return {key: port.trees[msti].role for key, port in self.bridges[name].ports.items()}


class Frames(unittest.TestCase):
    def test_the_digest_of_the_standard(self):
        """The values of table 13-2, and the one that the reference shows for VLAN 100 in instance 1."""
        self.assertEqual(mstp.digest({}).hex().upper(), "AC36177F50283CD4B83821D8AB26DE62")
        self.assertEqual(mstp.digest(dict.fromkeys(range(1, 4095), 1)).hex().upper(), "E13A80F11ED0856ACD4EE3476941C73B")
        self.assertEqual(mstp.digest({100: 1}).hex(), "342cd2b5032c494578d4d70aab2782d5")

    def test_what_a_bridge_sends_is_read_back(self):
        net = Net(self)
        net.region("a", priorities={1: 0x4000})
        net.port("a", 1, up=True, instances={1: (0x40, 700)})
        data = net.frames[-1][3]
        self.assertEqual(len(data), 3 + 102 + 2 * 16)
        bridge = net.bridges["a"]
        found = mstp.parse(data, 9, bridge.region, 20)
        self.assertTrue(found.internal)
        self.assertEqual(found.vector, (bridge.identifier, 0, bridge.identifier, 0, bridge.identifier, 0x8001, 9))
        one = found.instances[1]
        self.assertEqual((one.role, one.vector, one.times), (mstp.DESIGNATED, (bridge.own(1), 0, bridge.own(1), 0x4001, 9), (20,)))
        self.assertEqual(bridge.own(1) >> 48, 0x4001)
        # To another region it is the message of one bridge, and an RSTP bridge reads the same beginning.
        other = mstp.parse(data, 9, mstp.region("x", 0, {}), 20)
        self.assertFalse(other.internal or other.instances)
        self.assertEqual(rstp.parse(data, 9).vector, (bridge.identifier, 0, bridge.identifier, 0x8001, 9))

    def test_noise_does_no_harm(self):
        noise, net = random.Random(7), Net(self)
        net.region("a")
        net.region("b", priority=0x1000)
        net.port("a", 1, up=True)
        net.port("b", 1, up=True)
        good = [data for _, name, _, data in net.frames if name == "b"]
        for _ in range(3000):
            data = bytearray(noise.choice(good))
            for _ in range(noise.randrange(6)):
                data[noise.randrange(3, len(data))] = noise.randrange(256)
            net.bridges["a"].receive(1, bytes(data[:noise.choice((len(data), noise.randrange(len(data) + 1)))]))
            if noise.random() < .1:
                net.run()
        for size in range(len(good[0])):
            mstp.parse(good[0][:size], 1, net.bridges["a"].region, 20)


class Trees(unittest.TestCase):
    def pair(self, wires=2, seed=0, **more):
        """Two bridges that lead one instance each, with several wires between them."""
        net = Net(self, seed)
        net.region("a", priority=0x1000, priorities={1: 0x4000}, **more)
        net.region("b", priorities={2: 0x4000}, **more)
        for number in range(1, wires + 1):
            net.join(("a", number), ("b", number))
        return net

    def test_each_instance_has_its_own_root(self):
        net = self.pair()
        net.run(3)
        self.assertEqual(net.roles("a"), dict.fromkeys((1, 2), mstp.DESIGNATED))
        self.assertEqual(net.roles("a", 1), dict.fromkeys((1, 2), mstp.DESIGNATED))
        self.assertEqual(net.roles("a", 2), {1: mstp.ROOT, 2: mstp.ALTERNATE})
        self.assertEqual(net.roles("b", 1), {1: mstp.ROOT, 2: mstp.ALTERNATE})
        self.assertEqual([net.groups(vid) for vid in (1, 100, 200)], [1, 1, 1])

    def test_the_instances_use_different_wires(self):
        """The priority of a port in one instance moves that one alone, and it comes back over the other wire."""
        for seed in range(8):
            net = Net(self, seed)
            net.region("a", priority=0x1000, priorities={1: 0x1000, 2: 0x1000})
            net.region("b")
            net.port("a", 2, instances={2: (0x10, 0)})
            net.join(("a", 1), ("b", 1))
            net.join(("a", 2), ("b", 2))
            net.run(4)
            self.assertEqual(net.roles("b", 1), {1: mstp.ROOT, 2: mstp.ALTERNATE})
            self.assertEqual(net.roles("b", 2), {1: mstp.ALTERNATE, 2: mstp.ROOT})
            self.assertEqual([[net.forwards(("b", port), vid) for port in (1, 2)] for vid in (100, 200)], [[True, False], [False, True]])
            net.cut(("a", 2))
            net.settle()
            self.assertEqual(net.roles("b", 2), {1: mstp.ROOT, 2: mstp.DISABLED})
            self.assertEqual([net.groups(vid) for vid in (1, 100, 200)], [1, 1, 1], "at once")
            net.join(("a", 2), ("b", 2))
            net.run(4)
            self.assertEqual(net.roles("b", 2), {1: mstp.ALTERNATE, 2: mstp.ROOT})

    def test_a_cost_inside_the_region(self):
        net = Net(self)
        net.region("a", priority=0x1000, priorities={1: 0x1000, 2: 0x1000})
        net.region("b")
        net.port("b", 1, internal_cost=20000, instances={1: (0x80, 50000)})
        net.join(("a", 1), ("b", 1))
        net.join(("a", 2), ("b", 2))
        net.run(4)
        self.assertEqual(net.roles("b", 1), {1: mstp.ALTERNATE, 2: mstp.ROOT})
        self.assertEqual(net.roles("b", 2), {1: mstp.ROOT, 2: mstp.ALTERNATE})
        self.assertEqual(net.bridges["b"].roots[1][0][1], 20000)

    def test_another_configuration_is_another_region(self):
        """The name, the revision and the VLANs have to be the same. Otherwise every VLAN goes the way of the CIST."""
        for more in ({"called": "x"}, {"revision": 2}, {"vlans": {100: 1, 200: 1}}):
            net = Net(self)
            net.region("a", priority=0x1000)
            net.region("b", **{"priorities": {1: 0x1000}, **more})
            for number in (1, 2):
                net.join(("a", number), ("b", number))
            net.run(40)
            self.assertEqual(net.roles("b"), {1: mstp.ROOT, 2: mstp.ALTERNATE})
            self.assertEqual(net.roles("b", 1), {1: mstp.MASTER, 2: mstp.ALTERNATE})
            self.assertEqual(net.roles("a", 1), {1: mstp.DESIGNATED, 2: mstp.DESIGNATED})
            self.assertEqual([net.groups(vid) for vid in (1, 100, 200)], [1, 1, 1])
            self.assertFalse(net.bridges["b"].ports[1].info_internal)

    def test_the_older_protocols(self):
        for seed in range(6):
            net = Net(self, seed)
            net.region("a", priority=0x1000)
            net.region("b")
            net.bridge("c", 0x0000)
            for ends in ((("a", 1), ("b", 1)), (("b", 2), ("c", 1)), (("c", 2), ("a", 2))):
                net.join(*ends)
            net.run(40)
            self.assertEqual([net.groups(vid) for vid in (1, 100, 200)], [1, 1, 1])
            # The bridge outside is the root of the CIST, and the region has one way to it.
            self.assertEqual(sorted(net.roles("a", 1).values()) + sorted(net.roles("b", 1).values()),
                             [mstp.DESIGNATED, mstp.MASTER, mstp.ALTERNATE, mstp.ROOT] if net.roles("b", 1)[2] == mstp.ALTERNATE
                             else [mstp.DESIGNATED, mstp.MASTER, mstp.DESIGNATED, mstp.ROOT])
        net = Net(self)
        net.region("a")
        net.bridges["old"] = Old(net, "old", rstp.identity(0xF000, "02:00:00:00:00:77"))
        net.join(("a", 1), ("old", 1))
        net.run(4)
        net.put("old", 1, rstp.LLC + struct.pack(">HBBBQIQHHHHH", 0, 0, 0, 0, 1 << 48 | 5, 0, 1 << 48 | 5, 0x8001, 0, 20 * 256, 2 * 256, 15 * 256))
        net.settle()
        net.bridges["old"].heard.clear()
        net.run(8)
        self.assertTrue(net.bridges["old"].heard)
        self.assertNotIn(rstp.RST, net.bridges["old"].heard)

    def test_any_network(self):
        """Whatever is joined and cut: never a loop in any VLAN, and in the end every VLAN reaches every bridge."""
        for seed in range(60):
            net = Net(self, seed)
            names = "abcdef"[:net.random.randrange(2, 7)]
            for name in names:
                if net.random.random() < .2:
                    net.bridge(name, net.random.choice((0x1000, 0x8000)))
                else:
                    net.region(name, net.random.choice((0x1000, 0x8000, 0xF000)), called=net.random.choice("rrrrs"),
                               priorities={msti: net.random.choice((0x1000, 0x8000)) for msti in (1, 2)})
            number, wires = dict.fromkeys(names, 0), []

            def join():
                one, two = net.random.sample(names, 2)
                ends = []
                for name in (one, two):
                    number[name] += 1
                    more = {}
                    if isinstance(net.bridges[name], mstp.Bridge) and net.random.random() < .5:
                        more = {"instances": {net.random.choice((1, 2)): (net.random.choice((0x10, 0x80)), net.random.choice((0, 5, 90000)))}}
                    net.port(name, number[name], cost=net.random.choice((200, 20000)), **more)
                    ends.append((name, number[name]))
                wires.append(ends)
                net.join(*ends)
                net.settle()
            for _ in range(len(names) + 3):
                join()
                net.run(net.random.randrange(3))
            for _ in range(6):
                if net.random.random() < .5 and wires:
                    ends = wires.pop(net.random.randrange(len(wires)))
                    net.cut(ends[0], seen=net.random.random() < .8)
                    net.settle()
                else:
                    join()
                net.run(net.random.randrange(9))
            net.run(130)
            apart = {name: name for name in names}

            def top(name):
                while apart[name] != name:
                    name = apart[name]
                return name
            for end, far in net.wires.items():
                apart[top(end[0])] = top(far[0])
            wanted = len({top(name) for name in names})
            self.assertEqual([net.groups(vid) for vid in (1, 100, 200)], [wanted] * 3, seed)

    def test_other_values(self):
        """Other instances, and another place for a VLAN: the ports close first, and all of it comes up again."""
        net = self.pair()
        net.run(5)
        edge = net.port("a", 9, up=True)
        net.run(5)
        self.assertTrue(edge.oper_edge)
        for name in "ab":
            bridge = net.bridges[name]
            bridge.vlans = {200: 3}
            bridge.configure(name="r", revision=2, vlans={200: 3}, instances={3: 0x1000 if name == "b" else 0x8000})
            net.check()
            self.assertEqual(sorted(net.bridges[name].ports[1].trees), [0, 3])
            net.settle()
        self.assertEqual(net.open["a", 9, 3], mstp.FORWARDING, "nobody waits behind a port without a bridge")
        net.run(20)
        self.assertEqual(net.bridges["b"].roots[3][2], None)
        self.assertEqual([net.groups(vid) for vid in (1, 100, 200)], [1, 1, 1])

    def test_a_guard_and_a_loop_on_one_port(self):
        net = Net(self)
        net.region("a")
        net.port("a", 1, up=True, guard=True)
        net.region("b")
        net.port("b", 1, up=True)
        net.bridges["a"].receive(1, net.frames[-1][3])
        self.assertTrue(net.bridges["a"].ports[1].guarded)
        self.assertEqual({net.open["a", 1, msti] for msti in (0, 1, 2)}, {mstp.DISCARDING})
        port = net.port("b", 2, up=True)
        for _ in range(8):
            net.run()
            net.bridges["b"].receive(2, [data for _, name, number, data in net.frames if (name, number) == ("b", 2)][-1])
        self.assertEqual({tree.state for tree in port.trees.values()}, {mstp.DISCARDING})

    def test_hops_end_old_news(self):
        """A chain longer than the hops: whoever is behind it hears of no root there and is one."""
        net = Net(self)
        for name in "abcdefghi":
            net.region(name, priority=0x1000 if name == "a" else 0x8000, hops=6)
        for name, far in zip("abcdefgh", "bcdefghi"):
            net.join((name, 1), (far, 2))
        net.run(40)
        roots = {name: net.bridges[name].roots[0][0][0] for name in "abcdefghi"}
        self.assertEqual(roots["f"], net.bridges["a"].identifier)
        self.assertNotEqual(roots["i"], net.bridges["a"].identifier)

    def test_a_topology_change_stays_in_its_instance(self):
        net = self.pair(3)
        net.run(20)
        before = {(name, msti): sum(port.trees[msti].changes for port in net.bridges[name].ports.values()) for name in "ab" for msti in (0, 1, 2)}
        self.assertTrue(all(before.values()))
        net.flushed.clear()
        net.cut(("a", 3))  # An alternate port everywhere.
        net.run(5)
        after = {(name, msti): sum(port.trees[msti].changes for port in net.bridges[name].ports.values()) for name in "ab" for msti in (0, 1, 2)}
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
