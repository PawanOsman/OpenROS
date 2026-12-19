# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Typed DHCP views, capability reporting, and guarded configuration writes."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_winbox_dhcp as dhcp
import openros_winbox_objects as objects
from openros_winbox_objects import B, U, S, M2, STD_ID, DISABLED, DYNAMIC, ADD, SET, REMOVE


class DHCPViews(unittest.TestCase):
    @patch.object(objects, "cli")
    def test_client_server_views(self, cli):
        pages = [entry["c"][0] for entry in dhcp.menus()]
        self.assertEqual([tuple(p["path"]) for p in pages], list(dhcp.PATHS))
        self.assertEqual([bool(p.get("nonaddable")) for p in pages], [True, False, False])
        self.assertEqual([p["c"][-1]["type"] for p in pages], ["enable", "enable", "dynamic"])
        editable = [[f["id"] for f in p["c"][:-1] if not f.get("ro")] for p in pages]
        self.assertEqual(editable, [[], ["s1", "s2", "s3", "s4", "s5", "s6"], ["s1", "s2", "s5"]])
        cli.return_value = [{"interface": "eth0", "status": "bound", "address": "10.0.2.15/24"}]
        client = dhcp.records("ip/dhcp-client")[0]
        cli.assert_called_with("ip", "dhcp-client", "print")
        self.assertEqual(objects.M2.parse(client.fields.serialize()).get(2), b"bound")
        cli.return_value = [{"name": "office", "interface": "lan", "address-pool": "pool", "disabled": True}]
        server = dhcp.records("ip/dhcp-server")[0]
        self.assertEqual(server.fields.get(3), "pool")
        self.assertTrue(server.fields.get(objects.DISABLED))

    @patch.object(objects, "cli")
    def test_paged_lease_snapshot_and_stable_identity(self, cli):
        base = "ip/dhcp-server/lease"
        path = next(k for k, v in dhcp.PATHS.items() if v == base)
        cli.return_value = [{"address": f"192.0.2.{n}", "mac-address": f"02:00:00:00:00:0{n}",
                             "dynamic": True, "status": "bound"} for n in (1, 2)]
        service = objects.ObjectService()
        first = objects.M2().add(objects.U, objects.LIMIT, 1)
        with patch.object(objects, "records", dhcp.records):
            page = service.list(path, base, first, objects.M2())
            self.assertEqual(page.get(objects.COUNT), 2)
            lease, = page.get(objects.OBJECTS)
            self.assertTrue(lease.get(objects.DYNAMIC))
            cursor = objects.M2().add(objects.U, objects.CURSOR, page.get(objects.CURSOR))
            last = service.list(path, base, cursor, objects.M2())
            self.assertTrue(last.get(objects.FINISHED))
            self.assertEqual(last.get(objects.OBJECTS)[0].get(1), "192.0.2.2")
            cli.assert_called_once_with("ip", "dhcp-server", "lease", "print")
        cli.return_value[0]["address"] = "192.0.2.100"
        self.assertEqual(lease.get(objects.STD_ID), dhcp.records(base)[0].id)


class DHCPWrites(unittest.TestCase):
    def setUp(self):
        self.service = objects.ObjectService()
        self.rows = {base: [] for base in dhcp.PATHS.values()}
        self.writes = []

        def backend(*args):
            if args[-1] == "print":
                return self.rows["/".join(args[:-1])]
            self.writes.append(args)
        patcher = patch.object(objects, "cli", backend)
        patcher.start()
        self.addCleanup(patcher.stop)

    def request(self, path, op, req, reject=False):
        before = len(self.writes)
        reply = self.service.handle((84, path), op, M2.parse(req.serialize()), M2())
        if reject:
            self.assertIsNotNone(reply.get(objects.SYS_ERRNO))
            self.assertEqual(len(self.writes), before)
        else:
            self.assertIsNone(reply.get(objects.SYS_ERRNO), reply.get(objects.SYS_ERRSTR))
        return reply.get(STD_ID)

    def test_capabilities(self):
        for path, base in dhcp.PATHS.items():
            reply = self.service.handle(path, 0xfe0001, M2(), M2())
            writes = {r.get(STD_ID) for r in reply.get(objects.OBJECTS) if r.get(1) == 128}
            self.assertEqual(writes, dhcp.WRITABLE[base])

    def test_server_add_edit_toggle_remove(self):
        req = (M2().add(S, 1, "office").add(S, 2, "lan").add(S, 3, "pool")
               .add(S, 4, "4h").add(S, 5, "192.0.2.1").add(S, 6, "1.1.1.1,9.9.9.9"))
        ident = self.request(52, ADD, req)
        self.assertEqual(ident, objects.number("ip/dhcp-server/lan"))
        self.assertEqual(self.writes.pop(), ("ip", "dhcp-server", "add", "interface=lan", "name=office",
                                             "address-pool=pool", "lease-time=4h", "disabled=no",
                                             "gateway=192.0.2.1", "dns=1.1.1.1,9.9.9.9"))
        self.rows[dhcp.SERVER] = [{"name": "office", "interface": "lan", "address-pool": "pool"}]
        self.request(52, SET, M2().add(U, STD_ID, ident).add(S, 4, "1d"))
        self.assertIn("lease-time=1d", self.writes.pop())
        self.request(52, SET, M2().add(U, STD_ID, ident).add(B, DISABLED, True))
        self.assertEqual(self.writes.pop(), ("ip", "dhcp-server", "disable", "interface=lan"))
        self.request(52, REMOVE, M2().add(U, STD_ID, ident))
        self.assertEqual(self.writes.pop(), ("ip", "dhcp-server", "remove", "interface=lan"))

    def test_server_rejects_conflicts_and_invalid_fields(self):
        self.rows[dhcp.SERVER] = [{"name": "office", "interface": "lan", "address-pool": "pool"}]
        self.rows[dhcp.CLIENT] = [{"interface": "wan", "disabled": False}]
        for interface in ("lo", "lan", "office", "wan", "lan;reboot"):
            self.request(52, ADD, M2().add(S, 2, interface).add(S, 3, "pool"), reject=True)
        for extra in ((S, 1, "office"), (S, 4, "24h;reboot"), (S, 2, "other"), (S, 9, "bad"),
                      (S, 5, "not-an-ip"), (U, DISABLED, 1), (U, STD_ID, 13)):
            self.request(52, ADD, M2().add(S, 2, "eth2").add(S, 3, "pool").add(*extra), reject=True)
        self.request(52, REMOVE, M2().add(U, STD_ID, 42), reject=True)

    def test_reservation_and_dynamic_lease_guard(self):
        mac, address = "02:00:00:00:00:ab", "192.0.2.20"
        req = M2().add(S, 1, address).add(S, 2, mac.upper()).add(S, 5, "office")
        ident = self.request(53, ADD, req)
        self.assertEqual(self.writes.pop(), ("ip", "dhcp-server", "lease", "add", "mac-address=" + mac,
                                             "address=" + address, "server=office"))
        self.rows[dhcp.LEASE] = [{"address": address, "mac-address": mac, "dynamic": True}]
        self.request(53, ADD, req, reject=True)
        self.request(53, REMOVE, M2().add(U, STD_ID, ident), reject=True)
        self.rows[dhcp.LEASE][0]["dynamic"] = False
        self.request(53, REMOVE, M2().add(U, STD_ID, ident))
        self.assertEqual(self.writes.pop(), ("ip", "dhcp-server", "lease", "remove", "mac-address=" + mac))
        self.rows[dhcp.LEASE].clear()
        self.request(53, ADD, req.add(B, DYNAMIC, True), reject=True)
        for bad in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "invalid"):
            self.request(53, ADD, M2().add(S, 1, address).add(S, 2, bad), reject=True)

    @patch.object(dhcp, "management_config")
    def test_client_toggle_protects_management_address(self, config):
        self.rows[dhcp.CLIENT] = [{"interface": "wan", "disabled": False, "address": "10.0.2.15/24"}]
        ident = objects.number("ip/dhcp-client/wan")
        disable = M2().add(U, STD_ID, ident).add(B, DISABLED, True)
        for listen in ("10.0.2.15", "0.0.0.0"):
            config.return_value = {"OPENROS_LISTEN": listen}
            self.request(51, SET, disable, reject=True)
        config.return_value = {}
        self.request(51, SET, disable)
        self.assertEqual(self.writes.pop(), ("ip", "dhcp-client", "disable", "interface=wan"))
        self.rows[dhcp.CLIENT][0]["disabled"] = True
        enable = M2().add(U, STD_ID, ident).add(B, DISABLED, False)
        self.rows[dhcp.SERVER] = [{"interface": "wan", "name": "office"}]
        self.request(51, SET, enable, reject=True)
        self.rows[dhcp.SERVER].clear()
        self.request(51, SET, enable)
        self.assertEqual(self.writes.pop(), ("ip", "dhcp-client", "enable", "interface=wan"))
        self.request(51, REMOVE, M2().add(U, STD_ID, ident), reject=True)


if __name__ == "__main__":
    unittest.main()
