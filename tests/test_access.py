# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""PPP account and profile names: a fresh router must accept its own defaults. No system commands."""
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_access as access
import openros_accounting as accounting
import openros_dhcp as dhcp
import openros_lines as lines
import openros_network as network
import openros_ppp_tunnels as tunnels
import openros_pppoe as pppoe
import openros_provider as provider
import openros_routing_l2tp as l2tp
import openros_routing_sstp as sstp
import openros_userman_counts as asked


class AccessNames(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(access, "STATE", root / "access.json"))
        self.enterContext(patch.object(access, "LOCK", root / "access.lock"))
        self.enterContext(patch.object(provider, "ETC", root))
        self.enterContext(patch.object(provider, "RUN", root))

    def test_factory_settings_are_valid(self):
        # The built-in profile is named default, and every PPP service refers to it.
        data = access._initial()
        access.validate_settings(data)
        self.assertEqual([row["name"] for row in access._load()["tables"][access.PROFILE]], ["default", "default-encryption"])
        for module in (lines, tunnels, pppoe, l2tp, sstp):
            with self.subTest(module=module.__name__):
                module.DB.validate_settings(module.DB.empty())

    def test_default_is_a_profile_and_never_an_account(self):
        for name in ("default", "office", "a.b-c_d@e"):
            self.assertEqual(access._label(name, profile=True), name)
        # DEFAULT is the catch-all entry of the RADIUS users file.
        for name in ("DEFAULT", "default", "Default"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "simple account or profile name"):
                access._label(name)
        for name in ("", "-x", "a b", "a/b", "x" * 64, None, 7):
            for profile in (False, True):
                with self.subTest(name=name, profile=profile), self.assertRaises(ValueError):
                    access._label(name, profile=profile)

    def test_only_ppp_profile_fields_accept_default(self):
        self.assertEqual(access._normalize(access.PROFILE, {"name": "default"}), {"name": "default"})
        self.assertEqual(access._normalize(access.SECRET, {"name": "alice", "profile": "default"}),
                         {"name": "alice", "profile": "default"})
        for path, attrs in ((access.SECRET, {"name": "DEFAULT"}), (access.SECRET, {"name": "default"}),
                            (access.USER, {"name": "DEFAULT"}), (access.USER, {"name": "default"}),
                            (access.CLIENT, {"name": "DEFAULT"})):
            with self.subTest(path=path, attrs=attrs), self.assertRaisesRegex(ValueError, "simple account"):
                access._normalize(path, attrs)

    def test_accounts_and_a_dhcp_server_share_a_pool(self):
        config = {"pools": {"lan": "192.0.2.2,192.0.2.9"}, "servers": {"s": {"address-pool": "lan"}}, "addresses": [["br", "192.0.2.2/24"]],
                  "leases": {"02:00:00:00:00:01": {"address": "192.0.2.5"}}}
        self.enterContext(patch.object(network, "load", lambda: config))
        self.enterContext(patch.object(access, "_save", lambda data, files: access._commit({access.STATE: access.json.dumps(data).encode()})))
        follow = self.enterContext(patch.object(network, "follow_accounts"))
        access.change(access.PROFILE, "add", {"name": "vpn", "local-address": "192.0.2.1", "remote-address": "lan"})
        self.assertFalse(follow.called)
        ident = [access.change(access.SECRET, "add", {"name": name, "password": "correct-horse-battery", "profile": "vpn"})[".id"]
                 for name in ("anna", "ben", "carl")][0]
        self.assertEqual(follow.call_count, 3)
        # Neither the address of the router nor one that is kept for a client.
        found = access.taken()
        self.assertEqual(len(found), 3)
        self.assertFalse(found & {access.ipaddress.IPv4Address(f"192.0.2.{last}") for last in (1, 2, 5)})
        ranges = list(dhcp.without(dhcp.spans(config, "lan"), found))
        self.assertEqual(sum(int(last) - int(first) + 1 for first, last in ranges), 8 - 3)
        self.assertFalse(any(first <= address <= last for first, last in ranges for address in found))
        access.change(access.SECRET, "set", {".id": ident, "remote-address": "198.51.100.7"})
        self.assertEqual((len(access.taken()), follow.call_count), (2, 4))
        # Another service that takes addresses without telling the DHCP server gets no such pool.
        self.assertEqual((access._pools(), list(access._pools(shared=True))), ({}, ["lan"]))


class Asked(unittest.TestCase):
    """What the RADIUS server of the User Manager counted for a router."""
    SECRET = b"0123456789abcdef"

    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(asked, "FILE", folder / "counts"))

    def packet(self, question, numbers, secret=SECRET):
        body = b"".join(bytes((26, 12)) + (11344).to_bytes(4, "big") + bytes((kind, 6)) + number.to_bytes(4, "big") for kind, number in numbers.items())
        head = bytes((2, question[1])) + (20 + len(body)).to_bytes(2, "big")
        return head + hashlib.md5(head + question[4:20] + body + secret).digest() + body

    def test_only_the_server_that_was_asked_can_answer(self):
        question = asked.question("192.0.2.7", self.SECRET)
        self.assertEqual((question[0], int.from_bytes(question[2:4], "big")), (12, len(question)))
        self.assertIn(bytes((167, 6, 192, 0, 2, 7)), question)
        right = self.packet(question, {128: 9, 130: 5})
        self.assertEqual(asked.answer(right, question, self.SECRET), {128: 9, 130: 5})
        for wrong in (self.packet(question, {128: 9}, b"another"), right[:-1], b"", right[:1] + bytes((question[1] ^ 1,)) + right[2:]):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                asked.answer(wrong, question, self.SECRET)

    def test_the_numbers_of_a_server_that_ends_are_kept(self):
        self.assertEqual(asked.live("192.0.2.7"), dict.fromkeys(asked.FIELDS, 0))
        text = asked.config()
        self.assertIn("ipaddr = 127.0.0.1", text)
        peer = {".id": "*1", "name": "nas", "address": "192.0.2.7"}
        data = {"ledger-key": "00", "tables": {"user-manager/router": [peer]}}
        rows, saved = accounting._History(totals={"*1/nas": {"access-requests": 4}}), []
        with patch.object(asked, "live", return_value={"access-requests": 9, "access-failures": 5, "broken-requests": 0, "unknown-requests": 0}), \
                patch.object(accounting, "_rows", return_value=rows), patch.object(accounting, "_save", lambda data, rows: saved.append(dict(rows.totals))):
            accounting.reset_router(data, peer)
            record = [dict(peer)]
            with patch.object(accounting, "_expire"), patch.object(accounting.limits, "policies"):
                data["tables"][accounting.subscriber.ASSIGN] = []
                accounting.enrich(data, record, True)
            self.assertEqual((record[0]["access-requests"], record[0]["access-failures"], record[0]["coa-ack"]), (0, 0, 0))
            asked.keep(data)
            self.assertEqual((rows.totals["*1/nas"]["access-requests"], len(saved)), (0, 2))
            self.assertFalse(asked.FILE.exists())
            asked.keep(data)
        self.assertEqual(len(saved), 2)


if __name__ == "__main__":
    unittest.main()
