# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""next-pool of address pools and the comment of a VRF, which are saved only when set."""
import ipaddress as ip
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1] / "rootfs/usr/local/bin"))
import sandbox  # noqa: E402,F401
import openros_config as config
import openros_dhcp as dhcp
import openros_network as net


class Pools(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for module in (net, config):
            self.enterContext(patch.object(module, "STATE", root / "network.json"))
        self.enterContext(patch.object(net, "restart_dns"))
        self.state = net.load()
        self.pool("add", name="a", ranges="192.0.2.50-192.0.2.59")
        self.pool("add", name="b", ranges="192.0.2.10-192.0.2.19,192.0.2.55-192.0.2.64")

    def pool(self, action, *args, **words):
        return net.dhcp(self.state, "pool", action, list(args), {key.replace("_", "-"): value for key, value in words.items()})

    def ranges(self, name):
        return [f"{low}-{high}" for low, high in dhcp.spans(self.state, name)]

    def test_the_next_pool_comes_after_the_first(self):
        self.assertEqual(self.ranges("a"), ["192.0.2.50-192.0.2.59"])
        self.pool("set", "a", next_pool="b")
        # What both pools have is handed out once.
        self.assertEqual(self.ranges("a"), ["192.0.2.50-192.0.2.59", "192.0.2.10-192.0.2.19", "192.0.2.60-192.0.2.64"])
        self.state["addresses"] = [["lan", "192.0.2.1/24"]]
        self.assertEqual(dhcp.span(self.state, "lan", "a")[:2], (ip.IPv4Address("192.0.2.10"), ip.IPv4Address("192.0.2.64")))

    def test_pools_can_follow_each_other(self):
        self.pool("set", "a", next_pool="b")
        self.pool("set", "b", next_pool="a")
        self.assertEqual(net.pool_chain(self.state, "b"), ["b", "a"])

    def test_names_follow(self):
        self.pool("set", "a", next_pool="b")
        self.state["servers"]["lan"] = {"address-pool": "b", "name": "one", "interface": "lan"}
        self.pool("set", "b", name="c")
        self.assertEqual((self.state["pool-next"], self.state["servers"]["lan"]["address-pool"]), ({"a": "c"}, "c"))
        with self.assertRaisesRegex(ValueError, "in use"):
            self.pool("remove", "c")
        with self.assertRaisesRegex(ValueError, "There is a pool a"):
            self.pool("set", "c", name="a")
        with self.assertRaisesRegex(ValueError, "no pool x"):
            self.pool("set", "c", next_pool="x")

    def test_saved_only_when_set(self):
        self.assertNotIn("pool-next", self.state)
        self.pool("set", "a", next_pool="b")
        self.assertEqual(self.pool("print")[0]["next-pool"], "b")
        self.assertIn('/ip pool set name=a next-pool=b', self.exported())
        self.pool("set", "a", next_pool="none")
        self.assertNotIn("pool-next", self.state)

    def exported(self):
        net.STATE.write_text(json.dumps(self.state))
        return list(config.export_lines())

    def test_the_comment_of_a_vrf(self):
        with patch.object(net, "create_link"), patch.object(net, "command", return_value="[]"):
            net.add_vrf(self.state, {"name": "red", "table": "1001", "comment": "a b"})
            self.assertEqual(self.state["vrf-comments"], {"red": "a b"})
            self.assertIn('/interface vrf add name=red disabled=no table=1001 comment="a b"', self.exported())
            net.set_vrf(self.state, "set", ["red"], {"comment": ""})
            self.assertNotIn("vrf-comments", self.state)
            with self.assertRaisesRegex(ValueError, "one line"):
                net.set_vrf(self.state, "set", ["red"], {"comment": "a\nb"})

    def retable(self, table, fail=(), mappings=()):
        """Give the VRF red another table. Returns the commands. fail: the commands that do not work the first time."""
        import openros_mpls as mpls
        root, done, fail = Path(self.enterContext(tempfile.TemporaryDirectory())), [], list(fail)
        for name in ("ifindex", "lower_lan", "lower_wan"):
            (root / "red").mkdir(exist_ok=True)
            (root / "red" / name).write_text("7\n")

        def command(*args, **_):
            done.append(" ".join(map(str, args)))
            if done[-1] in fail:
                fail.remove(done[-1])
                raise ValueError("refused")
            return "[]"
        with patch.object(net, "command", command), patch.object(net, "routing_tables", return_value={"other": 3000}), \
                patch.object(net, "route", lambda row, config: done.append(f"route {row['dst-address']} {net._table_id(config, 'red')}")), \
                patch.object(mpls.DB, "load", return_value={mpls.LOCAL: [], mpls.REMOTE: list(mappings)}), \
                patch.object(net, "Path", lambda first, *more: root if first == "/sys/class/net" else Path(first, *more)):
            try:
                net.set_vrf(self.state, "set", ["red"], {"table": table})
            except ValueError as exc:
                return str(exc), done
            return None, done

    def test_another_table_for_a_vrf(self):
        self.state["links"] = {name: {"kind": "vrf", "name": name, "table": table, "disabled": False}
                               for name, table in (("red", "1001"), ("blue", "1002"))}
        self.state["ports"] = {"lan": "red", "wan": "red"}
        self.state["routes"] = [{"dst-address": "10.0.0.0/8", "routing-table": "red"}, {"dst-address": "10.1.0.0/16"},
                                {"dst-address": "10.2.0.0/16", "routing-table": "red", "disabled": True}]
        before = json.dumps(self.state)
        for table, text in (("1002", "unique"), ("254", "unique"), ("3000", "/routing/table"), ("0", "integer"), ("$(id)", "integer")):
            error, done = self.retable(table)
            self.assertIn(text, error)
            self.assertEqual((done, json.dumps(self.state)), ([], before))
        self.assertIn("MPLS", self.retable("2000", mappings=[{"vrf": "red"}])[0])
        self.assertEqual(self.retable("1001"), (None, []))

        def made(old, new):
            return ["ip link del dev red", f"ip -4 route flush table {old}", f"ip -6 route flush table {old}",
                    f"ip link add name red index 7 type vrf table {new}", "ip link set dev red up",
                    "ip link set dev lan master red", "ip link set dev wan master red", f"route 10.0.0.0/8 {new}"]
        self.assertEqual(self.retable("2000", mappings=[{"vrf": "red", "disabled": True}, {"vrf": "main"}]), (None, made(1001, 2000)))
        self.assertEqual(self.state["links"]["red"]["table"], "2000")
        before = json.dumps(self.state)
        for at, step in enumerate(made(2000, 2001)[:-1]):
            error, done = self.retable("2001", fail=[step])
            self.assertEqual((error, json.dumps(self.state)), ("refused", before))
            self.assertEqual(done[-8:], made(2001, 2000))


class LeasesInLists(unittest.TestCase):
    """The clients of the DHCP server in address lists, whose entries end by themselves."""

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.leases = root / "leases"
        self.saved = []
        for target, key, value in ((net, "STATE", root / "network.json"), (dhcp, "LEASES", self.leases), (dhcp, "BOUND", root / "bound.json"),
                                   (dhcp, "_lists", lambda lists, before, mark="": self.saved.append(lists) or len(lists))):
            self.enterContext(patch.object(target, key, value))
        self.enterContext(patch.object(dhcp, "HOSTS", root / "hosts"))
        opened = Path.open
        self.enterContext(patch.object(Path, "open", lambda path, *mode, **more: opened(
            root / path.name if path.parent == Path("/run") else path, *mode, **more)))
        self.state = net.load()
        self.state["addresses"] = [["lan", "192.0.2.1/24"]]
        self.state["servers"] = {"lan": {"name": "one", "interface": "lan", "address-lists": "clients", "disabled": False}}
        self.state["leases"] = {"02:00:00:00:00:01": {"address": "192.0.2.10", "mac-address": "02:00:00:00:00:01", "server": "one",
                                                      "address-lists": "fixed"}}

    def bound(self, left):
        end = int(time.time()) + left if left else 0
        self.leases.write_text(f"{end} 02:00:00:00:00:01 192.0.2.10 * *\n")
        with patch.object(dhcp, "origin", return_value="one"):
            return dhcp.wanted(self.state)[2]

    def test_an_entry_never_lasts_longer_than_nft_takes(self):
        for left in (0, 400 * 86400):
            self.assertEqual(self.bound(left), {("clients", "192.0.2.10"): dhcp.LIFE, ("fixed", "192.0.2.10"): dhcp.LIFE})
        self.assertLessEqual(max(self.bound(600).values()), 600)
        self.assertLess(dhcp.RENEW, dhcp.LIFE)

    def test_long_leases_are_renewed(self):
        with (patch("openros_provider.worker") as worker, patch.object(dhcp, "origin", return_value="one"),
              patch.object(net, "load", return_value=self.state), patch.object(dhcp.time, "sleep") as sleep):
            self.bound(600)
            self.assertFalse(dhcp.carry())
            worker.assert_not_called()
            self.bound(0)
            self.assertTrue(dhcp.carry())
            worker.assert_called_once()
            # The worker goes on for as long as there is such a lease.
            sleep.side_effect = [None, self.bound(600) and None]
            dhcp.keep_listed()
            sleep.assert_called_once_with(dhcp.RENEW)
        self.assertEqual(len(self.saved), 3)


if __name__ == "__main__":
    unittest.main()
