# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Offline M2 tests with the real network edit functions and no system commands."""
import base64
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_network as network
import openros_winbox_objects as wb
from openros_winbox_gui import menus
from openros_winbox_objects import M2, U, S, UINTS, STD_ID, SYS_ERRNO

WG, PEERS, POOL = (20, 210), (20, 211), (84, 2)
PRIVATE, PUBLIC, REMOTE, PSK = [base64.b64encode(bytes([n]) * 32).decode() for n in range(1, 5)]


class NetworkObjects(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(network, "KEYS", root / "keys"))
        self.enterContext(patch.object(network, "STATE", root / "network.json"))
        self.enterContext(patch.object(network, "restart_dns"))
        self.command = self.enterContext(patch.object(network, "command", side_effect=self.fake_command))
        self.cli = self.enterContext(patch.object(wb, "cli", side_effect=self.edit))
        self.state = network.load()
        self.session = wb.ObjectService()

    def fake_command(self, *args, stdin=None):
        if args == ("wg", "genkey"):
            return PRIVATE
        if args == ("wg", "pubkey"):
            self.assertEqual(stdin, PRIVATE + "\n")
            return PUBLIC
        if args[:2] == ("wg", "show"):
            self.assertEqual(args[3:], ("public-key",))
            return PUBLIC
        self.assertIn(args[:2], (("ip", "link"), ("wg", "set")))
        return ""

    def edit(self, *args):
        self.assertNotIn(PRIVATE, repr(args))
        self.assertNotIn(PSK, repr(args))
        words = [arg for arg in args if "=" not in arg]
        fields = dict(arg.split("=", 1) for arg in args if "=" in arg)
        return network.edit(self.state, words, fields)

    def call(self, path, cmd, req=None, *, fail=False):
        request = M2.parse((req or M2()).serialize())
        response = self.session.handle(path, cmd, request, M2())
        data = response.serialize()
        self.assertNotIn(PRIVATE.encode(), data)
        self.assertNotIn(PSK.encode(), data)
        self.assertEqual(response.has(SYS_ERRNO), fail, response.get(wb.SYS_ERRSTR))
        return M2.parse(data)

    @staticmethod
    def ref(ident):
        return M2().add(U, STD_ID, ident)

    def test_capabilities_match_menu_and_dhcp(self):
        pages = {tuple(target["path"]): target for entry in menus()
                 for target in entry["c"] if target.get("path")}
        for path, writes in [(WG, {wb.ADD, wb.REMOVE}), (PEERS, {wb.ADD, wb.REMOVE}),
                             (POOL, {wb.ADD, wb.REMOVE}), ((84, 51), {wb.SET}),
                             ((84, 52), {wb.ADD, wb.SET, wb.REMOVE}), ((84, 53), {wb.ADD, wb.REMOVE})]:
            caps = self.call(path, 0xFE0001).get(wb.OBJECTS)
            self.assertEqual({r.get(STD_ID) for r in caps if r.get(1) == 128}, writes)
            self.assertFalse(pages[path].get("ro"))
            self.assertEqual(bool(pages[path].get("nonaddable")), wb.ADD not in writes)
        self.assertTrue(next(f for f in pages[WG]["c"] if f.get("id") == "s3")["ro"])

    def test_interface_and_peer_lifecycle_keeps_local_keys_private(self):
        add = M2().add(S, 1, "wbtun0").add(U, 2, 51829)
        ident = self.call(WG, wb.ADD, add).get(STD_ID)
        keyfile = network.KEYS / "wbtun0.key"
        self.assertEqual(keyfile.read_text().strip(), PRIVATE)
        self.state["links"]["wbtun0"]["private-key"] = PRIVATE
        row = self.call(WG, wb.GET, self.ref(ident))
        self.assertEqual((row.get(1), row.get(2), row.get(3)), (b"wbtun0", 51829, PUBLIC.encode()))
        self.assertEqual(self.call(WG, wb.ADD, add, fail=True).get(SYS_ERRNO), wb.DUPLICATE)
        peer = (M2().add(S, 1, "wbtun0").add(S, 2, "192.0.2.3/24,2001:db8::9/128")
                .add(S, 3, "[2001:db8::1]:51821").add(S, 4, REMOTE).add(U, 5, 25))
        peer_id = self.call(PEERS, wb.ADD, peer).get(STD_ID)
        self.state["peers"]["wbtun0/" + REMOTE]["preshared-key"] = PSK
        row, = self.call(PEERS, wb.LIST).get(wb.OBJECTS)
        self.assertEqual(row.get(STD_ID), peer_id)
        self.assertEqual(row.get(2), b"192.0.2.0/24,2001:db8::9/128")
        self.assertEqual((row.get(3), row.get(4), row.get(5)), (b"[2001:db8::1]:51821", REMOTE.encode(), 25))
        self.assertEqual(self.call(PEERS, wb.ADD, peer, fail=True).get(SYS_ERRNO), wb.DUPLICATE)
        self.call(PEERS, wb.REMOVE, self.ref(peer_id))
        self.assertFalse(self.state["peers"])
        self.call(WG, wb.REMOVE, self.ref(ident))
        self.assertFalse(keyfile.exists())
        self.assertFalse(self.state["links"])
        self.assertEqual(self.call(WG, wb.REMOVE, self.ref(ident), fail=True).get(SYS_ERRNO), wb.NO_ITEM)

    def test_pool_endianness_and_in_use_guard(self):
        addresses = [0x0A0200C0, 0x1D0200C0]
        req = M2().add(S, 0xA, "office").add(UINTS, 0xB, addresses)
        ident = self.call(POOL, wb.ADD, req).get(STD_ID)
        self.assertEqual(self.state["pools"]["office"], "192.0.2.10,192.0.2.29")
        self.assertEqual(self.call(POOL, wb.GET, self.ref(ident)).get(0xB), addresses)
        self.assertEqual(self.call(POOL, wb.ADD, req, fail=True).get(SYS_ERRNO), wb.DUPLICATE)
        self.state["servers"]["lan"] = {"address-pool": "office"}
        self.call(POOL, wb.REMOVE, self.ref(ident), fail=True)
        self.state["servers"].clear()
        self.call(POOL, wb.REMOVE, self.ref(ident))
        self.assertFalse(self.state["pools"])

    def test_invalid_operations_have_no_backend_side_effects(self):
        for req in (M2().add(S, 1, "../test"), M2().add(S, 1, "wb0").add(U, 2, 65536),
                    M2().add(S, 1, "wb0").add(S, 3, PRIVATE), M2().add(S, 1, "wb0").add(U, 1, 0)):
            self.call(WG, wb.ADD, req, fail=True)
        for extra in ((S, 3, "bad endpoint"), (U, 5, 65536), (S, 6, PSK), (S, 4, REMOTE)):
            req = M2().add(S, 1, "wb0").add(S, 2, "192.0.2.9/32").add(S, 4, REMOTE)
            self.call(PEERS, wb.ADD, req.add(*extra), fail=True)
        for span in ([], [1], [1, 0], [1, 2, 3, 4]):
            self.call(POOL, wb.ADD, M2().add(S, 0xA, "office").add(UINTS, 0xB, span), fail=True)
        for path in (WG, PEERS, POOL):
            self.call(path, wb.SET, self.ref(1), fail=True)
            self.call(path, wb.ADD, self.ref(1), fail=True)
            self.call(path, wb.REMOVE, self.ref(1).add(S, 1, "eth0"), fail=True)
        self.cli.assert_not_called()
        self.command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
