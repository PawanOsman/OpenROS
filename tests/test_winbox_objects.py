# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""M2 codec, field translation, cursor and object tests without network access."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import sandbox  # noqa: E402,F401
import openros_firewall
import openros_winbox_objects as wb
from openros_winbox_codec import M2, STD_ID, T_IP6_ARRAY, T_STRING, T_MESSAGE_ARRAY, T_DWORD, SYS_ERRNO


class WinBoxObjects(unittest.TestCase):
    def setUp(self):
        self.session = wb.ObjectService()

    def test_nested_messages_and_distinct_ipv6_addresses(self):
        addrs = [bytes(16), bytes(range(16))]
        items = [M2().add(T_STRING, 1, b"test"), M2().add(T_IP6_ARRAY, 2, addrs)]
        encoded = M2().add(T_MESSAGE_ARRAY, wb.OBJECTS, items).serialize()
        parsed = M2.parse(encoded)
        self.assertEqual(parsed.serialize(), encoded)
        self.assertEqual(parsed.get(wb.OBJECTS)[1].get(2), addrs)
        for damaged in (encoded[:-1], encoded + b"\x00", b"M2\x01"):
            with self.assertRaises(ValueError):
                M2.parse(damaged)

    def test_ipv4_and_netmask_byte_order(self):
        obj = wb.network(M2(), 1, 3, "192.0.2.3/24")
        self.assertEqual(obj.one(T_DWORD, 1), 0x030200C0)
        self.assertEqual(obj.one(T_DWORD, 3), 0x00FFFFFF)
        self.assertEqual(wb.cidr(M2.parse(obj.serialize()), 1, 3), "192.0.2.3/24")

    def test_gre_and_ethernet_in_same_list(self):
        links = [{"ifname": "gre0", "ifindex": 7, "link_type": "gre", "flags": [], "mtu": 1476,
                  "address": "0.0.0.0"},
                 {"ifname": "eth0", "ifindex": 2, "link_type": "ether", "flags": ["UP"],
                  "operstate": "UP", "mtu": 1500, "address": "aa:bb:cc:dd:ee:ff"}]
        with patch.object(wb, "command", return_value=json.dumps(links)):
            rows = wb.interface_rows()
        self.assertIsNone(rows[0].fields.get(0x3E9))
        self.assertEqual(rows[1].fields.get(0x3E9), bytes.fromhex("aabbccddeeff"))
        self.assertEqual([r.id for r in rows], [7, 2])

    def test_cursor_is_scoped_single_use_snapshot(self):
        path = (20, 0)
        rows = [wb.Record(M2().add(T_DWORD, STD_ID, ident), {}) for ident in (7, 2)]
        with patch.object(wb, "records", return_value=rows):
            first = self.session.handle(path, wb.LIST, M2().add(T_DWORD, wb.LIMIT, 1), M2())
            cookie = first.get(wb.CURSOR)
            self.assertEqual(first.get(wb.COUNT), 2)
            self.assertTrue(cookie)
            next_page = M2().add(T_DWORD, wb.CURSOR, cookie)
            other = wb.ObjectService().handle(path, wb.LIST, next_page, M2())
            self.assertEqual(other.get(SYS_ERRNO), wb.NO_ITEM)
            last = self.session.handle(path, wb.LIST, next_page, M2())
            self.assertEqual(last.get(wb.OBJECTS)[0].get(STD_ID), 2)
            self.assertFalse(last.has(wb.CURSOR))
            self.assertTrue(self.session.handle(path, wb.LIST, next_page, M2()).has(SYS_ERRNO))

    def test_bad_write_is_rejected_before_any_cli(self):
        # A value given twice, an action nobody knows, and a chain of the wrong type.
        good = M2().add(T_STRING, 0x27, "forward")
        with patch.object(openros_firewall, "_commit") as commit, patch.object(wb, "change") as change:
            for invalid in (wb.copy_fields(good).add(T_DWORD, 0x28, 10).add(T_DWORD, 0x28, 11), wb.copy_fields(good).add(T_DWORD, 0x28, 999),
                            M2().add(T_DWORD, 0x27, 1).add(T_DWORD, 0x28, 10)):
                result = self.session.handle((20, 3), wb.ADD, invalid, M2())
                self.assertTrue(result.has(SYS_ERRNO))
                self.assertNotIn("unavailable", str(result.get(0xFF0009)))
            commit.assert_not_called()
            change.assert_not_called()

    def test_read_only_capabilities_exclude_writes(self):
        # System resources and the log are views. Packages accept a few named
        # actions on existing rows but never row creation or deletion.
        for path in ((24, 2), (3, 4)):
            caps = self.session.handle(path, 0xFE0001, M2(), M2()).get(wb.OBJECTS)
            ids = {c.get(STD_ID) for c in caps}
            self.assertIn(wb.LIST, ids)
            self.assertFalse(ids & {wb.ADD, wb.SET, wb.REMOVE})
            self.assertFalse([c for c in caps if c.get(1) != 64])
            for cmd in (wb.ADD, wb.SET, wb.REMOVE):
                self.assertTrue(self.session.handle(path, cmd, M2(), M2()).has(SYS_ERRNO))
        caps = self.session.handle((24, 23), 0xFE0001, M2(), M2()).get(wb.OBJECTS)
        self.assertFalse({c.get(STD_ID) for c in caps} & {wb.ADD, wb.REMOVE})
        with patch.object(wb, "change") as change, patch.object(wb.sections.sections, "change") as section:
            for cmd in (wb.ADD, wb.REMOVE):
                self.assertTrue(self.session.handle((24, 23), cmd, M2(), M2()).has(SYS_ERRNO))
            change.assert_not_called()
            section.assert_not_called()


if __name__ == "__main__":
    unittest.main()
