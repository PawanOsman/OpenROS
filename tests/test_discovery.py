# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Neighbors that tell of themselves by MNDP, LLDP and CDP."""
import ipaddress
import json
from pathlib import Path
import struct
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_discovery as discovery  # noqa: E402
import openros_discovery_frames as frames  # noqa: E402
import openros_dns_static as static  # noqa: E402

MAC = bytes.fromhex("020000000011")
ME = {"identity": "far", "version": "0.5", "platform": "OpenROS", "description": "OpenROS 0.5 x86-64", "interval": 30, "enabled": 0x14,
      "chassis": bytes.fromhex("020000000001")}
USUAL = {**discovery.MORE, **discovery.DEFAULT, "discovery-interface-list": "all"}
LINK = discovery.Link("ether2", MAC, ipaddress.ip_interface("10.9.0.2/24"), ipaddress.ip_address("fd09::2"), 3, 1500, "", "", 1,
                      ((100, "v100"),), (1000, True, True))


class Frames(unittest.TestCase):
    def test_what_one_router_says_the_other_reads(self):
        row, holds = frames.read(frames.lldp(LINK, ME, USUAL))
        self.assertEqual(holds, 121)
        self.assertEqual({key: row[key] for key in ("mac-address", "identity", "interface-name", "ip-address", "ipv6-address", "system-caps",
                                                    "system-caps-enabled", "lldp-chassis-id", "lldp-chassis-id-subtype", "lldp-port-id-subtype")}, {
            "mac-address": "02:00:00:00:00:11", "identity": "far", "interface-name": "ether2", "ip-address": "10.9.0.2",
            "ipv6-address": "fd09::2", "system-caps": "bridge,router", "system-caps-enabled": "bridge,router",
            "lldp-chassis-id": "02:00:00:00:00:01", "lldp-chassis-id-subtype": "mac-address", "lldp-port-id-subtype": "interface-name"})
        # A name of any length: the checksum of an odd packet differs.
        for name in ("far", "near", "far away"):
            with self.subTest(name=name):
                row, holds = frames.read(frames.cdp(LINK, {**ME, "identity": name}))
                self.assertEqual((holds, row["identity"], row["platform"], row["version"], row["ip-address"], row["ipv6-address"]),
                                 (120, name, "OpenROS", "0.5", "10.9.0.2", "fd09::2"))

    def test_the_additions_that_can_be_chosen(self):
        plain = frames.lldp(LINK, ME, {**USUAL, "lldp-med": False})
        self.assertNotIn(b"\xfe", plain[14 + 40:])
        chosen = {"lldp-med-net-policy-vlan": "20", "lldp-mac-phy-config": True, "lldp-max-frame-size": True, "lldp-vlan-info": True}
        frame = frames.lldp(LINK, ME, {**USUAL, **chosen})
        for part in ("0080c2010001", "0080c203006404" + b"v100".hex(), "00120f010300 00001e".replace(" ", ""), "00120f0405ee", "0012bb01000304",
                     "0012bb0201" + (1 << 22 | 20 << 9).to_bytes(3, "big").hex()):
            with self.subTest(part=part):
                self.assertIn(bytes.fromhex(part), frame)
        self.assertIsNotNone(frames.read(frame))

    def test_a_broken_frame_says_nothing(self):
        for frame in (frames.lldp(LINK, ME, USUAL), frames.cdp(LINK, ME)):
            for size in range(0, len(frame) - 2, 3):
                found = frames.read(frame[:size])
                self.assertTrue(found is None or found[0]["discovered-by"] == "lldp", size)
            for at in range(12, len(frame)):
                changed = bytearray(frame)
                changed[at] ^= 0xFF
                frames.read(bytes(changed))
        self.assertIsNone(frames.read(frames.CDP_GROUP + bytes(6) + frames.cdp(LINK, ME)[12:]))
        # The first three fields have a fixed order.
        head = frames.LLDP_GROUP + MAC + b"\x88\xcc"
        self.assertIsNone(frames.read(head + frames._tlv(2, b"\x05x") + frames._tlv(1, b"\x07x") + frames._tlv(3, b"\0\x78") + b"\0\0"))
        row, holds = frames.read(head + frames._tlv(1, b"\x07\x1b[2J") + frames._tlv(2, b"\x05x") + frames._tlv(3, b"\0\0") + b"\0\0")
        self.assertEqual((row["lldp-chassis-id"], holds), ("[2J", 0))

    def test_the_filter_in_the_kernel(self):
        code, count = frames._sieve()
        self.assertEqual(len(code), 8 * count)

        def passes(frame, tagged=0):
            at, value = 0, 0
            while True:
                kind, yes, no, number = struct.unpack_from("=HBBI", code, 8 * at)
                at += 1
                if kind == 0x06:
                    return number
                if kind == 0x15:
                    at += yes if value == number else no
                elif number == 0xFFFFF030:
                    value = tagged
                else:
                    value = int.from_bytes(frame[number:number + {0x20: 4, 0x28: 2}[kind]], "big")
        for frame in (frames.lldp(LINK, ME, USUAL), frames.cdp(LINK, ME)):
            self.assertEqual((passes(frame), passes(frame, 1)), (frames.LARGEST, 0))
        self.assertEqual(passes(b"\xff" * 12 + b"\x08\x00" + bytes(40)), 0)


class Neighbors(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(discovery, "CACHE", folder / "neighbors"))
        self.enterContext(patch.object(static, "NEIGHBORS", folder / "names"))

    def hear(self, *packets, links=None, settings=USUAL, seen=None):
        """What is known after these frames came to ether2."""
        seen = {} if seen is None else seen
        links = links or {"ether2": LINK._replace(mac=bytes(6), master="br1")}
        waiting = [(packet, ("ether2", 3, way, 1, b"")) for packet, way in packets]
        sock = Mock(**{"recvfrom.side_effect": lambda size: waiting.pop(0) if waiting else (_ for _ in ()).throw(BlockingIOError)})
        discovery._hear(sock, "ether2", links, seen, settings)
        return seen

    def rows(self, seen, settings=USUAL, **options):
        data = {"updated": time.monotonic(), "links": ["ether3", "ether2"], "rows": list(seen.values())}
        discovery.CACHE.write_text(json.dumps(data))
        with patch.object(discovery, "_settings", return_value=settings), patch.object(discovery.net, "command", return_value="[]"), \
                patch.object(discovery.provider, "locked", return_value=__import__("contextlib").nullcontext()):
            return discovery.neighbors(**options)

    def test_all_protocols_make_one_neighbor(self):
        seen = self.hear((frames.lldp(LINK, ME, USUAL), 2), (frames.cdp(LINK, ME), 2), (frames.cdp(LINK._replace(mac=bytes(5) + b"\x02"), ME), 4))
        self.assertEqual(len(seen), 2)
        row, = self.rows(seen)
        self.assertEqual((row["discovered-by"], row["ports"], row["identity"], row["platform"], row["system-caps"]),
                         ("cdp,lldp", "ether2,br1", "far", "OpenROS", "bridge,router"))
        self.assertEqual([row["discovered-by"] for row in self.rows(seen, independent=True)], ["lldp", "cdp"])
        # The bridge hears the same neighbor by MNDP.
        with patch.object(discovery.Path, "read_text", return_value="0.5"):
            packet = discovery.build_packet("br1", MAC, LINK.v4.ip, 1, LINK.v6)
        peer = discovery._parse(packet, ipaddress.ip_address("10.9.0.2"), "br1", bytes(6))
        seen["br1", "10.9.0.2", "mndp"] = {"row": peer, "last": time.monotonic(), "hold": 90}
        row, = self.rows(seen)
        self.assertEqual((row["discovered-by"], row["ports"], row["ipv6-address"], row["interface-name"]),
                         ("cdp,lldp,mndp", "ether2,br1", "fd09::2", "br1"))
        self.assertEqual(self.rows(seen, {**USUAL, "mode": "tx-only"}), [])
        self.assertEqual(self.rows(seen, {**USUAL, "protocol": "cdp"})[0]["discovered-by"], "cdp")

    def test_a_farewell_and_a_full_table(self):
        frame = frames.lldp(LINK, ME, USUAL)
        seen = self.hear((frame, 2))
        at = frame.index(b"\x06\x02\x00\x79")
        self.assertEqual(self.hear((frame[:at + 2] + b"\0\0" + frame[at + 4:], 2), seen=seen), {})
        with patch.object(discovery, "LINK_ROOM", 1):
            seen = self.hear((frame, 2), (frame[:6] + b"\x02" * 6 + frame[12:], 2))
        self.assertEqual(len(seen), 1)
        self.assertEqual(self.hear((frame, 2), settings={**USUAL, "mode": "tx-only"}), {})

    def test_names_of_neighbors(self):
        given = {**USUAL, "add-dns-entries": True}
        data = {"links": ["ether2"], "rows": list(self.hear((frames.lldp(LINK, ME, USUAL), 2)).values())}
        self.assertEqual(discovery.named(USUAL, data), [])
        discovery._tell_names(given, data)
        self.assertEqual([(row["name"], row["type"], row["address"], row["ttl"]) for row in static.neighbors()],
                         [("far.lan", "A", "10.9.0.2", "90s"), ("far.lan", "AAAA", "fd09::2", "90s")])
        # Only one word can be a name, so that nobody takes the name of another host.
        for name in ("www.example", "a b", "-x", ""):
            data["rows"][0]["row"]["identity"] = name
            with self.subTest(name=name):
                self.assertEqual(discovery.named(given, data), [])

    def test_the_settings(self):
        def check(**given):
            discovery._validate({discovery.SETTINGS: [{**discovery.DEFAULT, **{key.replace("_", "-"): value for key, value in given.items()}}]})
        for given in ({}, {"protocol": ""}, {"protocol": "mndp"}, {"discover_interval": "1m30s"}, {"lldp_med_net_policy_vlan": "4094"}):
            with self.subTest(given=given):
                check(**given)
        for given in ({"protocol": "edp"}, {"discover_interval": "4s"}, {"discover_interval": "soon"}, {"lldp_med_net_policy_vlan": "4095"},
                      {"add_dns_entries_suffix": "a b"}, {"add_dns_entries_suffix": ""}, {"mode": "both"}):
            with self.subTest(given=given), self.assertRaises(ValueError):
                check(**given)

    def test_a_bridge_leaves_the_frames_to_its_ports(self):
        links = {"ether2": LINK._replace(master="br1"), "br1": LINK._replace(name="br1", kind="bridge"), "br2": LINK._replace(name="br2", kind="bridge")}
        self.assertEqual(discovery._wired(links), {"ether2", "br2"})


if __name__ == "__main__":
    unittest.main()
