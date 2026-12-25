# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Typed WinBox windows: the wire encoding, edits, and rules every window definition must keep."""
import contextlib
import io
import re
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

BIN = Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"
sys.path.insert(0, str(BIN))
import openros_winbox_forms as forms  # noqa: E402
from openros_winbox_codec import M2, T_BOOL as B, T_DWORD as U, T_DWORD_ARRAY as UINTS, T_STRING as S  # noqa: E402
from openros_winbox_forms import F, negated, optional, static  # noqa: E402


class Fixed(forms.Names):
    """References without a running system."""

    def table(self, path):
        pairs = {(20, 0): {1: "lo", 2: "ether1"}, (20, 101): {0: "main", 7: "guest"}}.get(tuple(path), {})
        return pairs, {name: number for number, name in pairs.items()}


def sent(node, value):
    msg = M2()
    forms.encode(node, value, msg, Fixed())
    return {number: item for _, number, item in msg.items}


def back(node, value):
    msg = M2()
    forms.encode(node, value, msg, Fixed())
    return forms.decode(node, M2.parse(msg.serialize()), Fixed())


SOURCE = optional("Src. Address", "b1a2", negated("bc8", F("", "network", "u32", maskid="u33", range=1)), "src-address")
STATE = optional("State", "b1a1", negated("be2", F("", "set", "u81", values=static(
    n0="invalid", n1="established", n2="related", n3="new", n8="untracked"))), "connection-state")


class Encoding(unittest.TestCase):
    """The expected numbers were read from a RouterOS 7.24.8 router over the same protocol."""

    def test_a_network_in_a_range_field_travels_as_its_first_and_last_address(self):
        self.assertEqual(sent(SOURCE, "10.1.0.0/16"), {0x32: 266, 0x33: 4294902026, 0xC8: False, 0x1A2: True})
        self.assertEqual(sent(SOURCE, "!10.2.0.5-10.2.0.9"), {0x32: 83886602, 0x33: 150995466, 0xC8: True, 0x1A2: True})

    def test_a_range_beyond_32_bits_is_left_out(self):
        node = F("Memory", "numberrangelist", "U10", "memory", radix=16, postfix="hex")
        self.assertEqual(sent(node, "0xFEBC0000-0xFEBC0FFF,0x380000000000-0x380000003FFF"), {0x10: [0xFEBC0000, 0xFEBC0FFF]})

    def test_lists_of_states_and_ports(self):
        self.assertEqual(sent(STATE, "!related,new"), {0x81: 12, 0xE2: True, 0x1A1: True})
        ports = optional("Dst. Port", "b1b8", negated("bd8", F("", "numberrangelist", "U63")), "dst-port")
        self.assertEqual(sent(ports, "80,8000-8080")[0x63], [80, 80, 8000, 8080])

    def test_an_address_keeps_its_mask(self):
        address = F("Address", "network", "u1", "address", maskid="u3")
        self.assertEqual(sent(address, "10.0.2.15/24"), {1: 251789322, 3: 16777215})

    def test_an_address_states_its_family_and_vrf(self):
        node = F("Gateway", "addr", "m5", "gateway")
        for value, wanted in (("10.0.2.2", {0xFEFF1F: 1, 0xFEFF20: 33685514}), ("router.lan", {0xFEFF26: "router.lan"}),
                              ("02:00:00:00:00:0A", {0xFEFF2F: bytes.fromhex("02000000000A")}),
                              ("ether1", {0xFEFF1F: 9, 0xFEFF22: 2}),
                              ("192.0.2.1@guest", {0xFEFF1F: 1, 0xFEFF20: 16908480, 0xFEFF23: 7})):
            with self.subTest(value=value):
                self.assertEqual({number: item for _, number, item in sent(node, value)[5].items}, wanted)
        self.assertEqual(sent(node, "::1")[5].one(U, 0xFEFF1F), 2)

    def test_tuples_inside_a_tuple_share_a_separator(self):
        halves = [F("", "tuple", c=[F("", "string", f"s{2 * n + 1}"), F("", "string", f"s{2 * n + 2}")], sep=":") for n in range(2)]
        node = F("Redirect", "tuple", None, "redirect", halves, sep=":")
        self.assertEqual(sent(node, "a:b:c:d"), {1: "a", 2: "b", 3: "c", 4: "d"})
        self.assertEqual((back(node, "a:b:c:d"), sent(node, "a:b")), ("a:b:c:d", {1: "a", 2: "b"}))

    def test_lists_that_are_a_mask_or_hold_ranges(self):
        bits = F("Protocols", "multibits", "u11", "protocols", [F("", "enm", values=static(n0="cdp", n1="lldp", n2="mndp"))])
        self.assertEqual(sent(bits, "cdp,mndp"), {0x11: 5})
        self.assertEqual(back(bits, "cdp,mndp"), "cdp,mndp")
        pool = F("Addresses", "multinetwork", "Ub", "ranges", [F("", "network", range=1)])
        self.assertEqual(len(sent(pool, "192.0.2.10-192.0.2.20,10.5.1.0/24")[0xB]), 4)
        self.assertEqual(back(pool, "192.0.2.10-192.0.2.20,10.5.1.0/24,10.0.0.1"), "192.0.2.10-192.0.2.20,10.5.1.0/24,10.0.0.1")
        size = F("Max. Size", "enm", "u4", "size", [F("", "number")], values=static(n0="unlimited"))
        self.assertEqual([back(size, value) for value in ("unlimited", "512")], ["unlimited", "512"])

    def test_route_targets_and_marks_on_a_number(self):
        targets = F("Import", "multi", "M7", "import", [F("", "addr", allow="R")])
        self.assertEqual(sent(targets, "65000:1,10.0.0.1:2")[7][0].get(forms.TARGET), "65000:1")
        self.assertEqual(back(targets, "65000:1,10.0.0.1:2"), "65000:1,10.0.0.1:2")
        self.assertEqual(sent(F("Server", "addr", "m8"), "10.0.0.1:53")[8].get(forms.HOST), "10.0.0.1:53")
        mark = F("E", "flag", "u2c2108", "established", val=6)
        self.assertEqual([sent(mark, value) for value in ("true", "false")], [{0x2C2108: 6}, {0x2C2108: 0}])

    def test_flags_that_must_and_must_not_be_set(self):
        """The numbers are the ones the reference sends for these rules."""
        node = negated("bd3", F("TCP Flags", "multitristate", "u56", None, [
            F("", "tristate", values=static("fin", "syn", "rst", "psh", "ack"))], maskid="u57"))
        for value, wire in (("syn", {0x56: 2, 0xD3: False}), ("syn,!ack", {0x56: 2, 0x57: 16, 0xD3: False}),
                            ("!syn", {0x57: 2, 0xD3: False}), ("!fin,!syn,rst", {0x56: 4, 0x57: 3, 0xD3: False})):
            self.assertEqual((sent(node, value), back(node, value)), (wire, value))
        for wire in ([(U, 0x56, 2), (B, 0xD3, True)], [(U, 0x56, 1 << 9)], [(U, 0x57, 1 << 31)]):
            msg = M2()
            for item in wire:
                msg.add(*item)
            with self.assertRaises(ValueError):
                forms.decode(node, msg, Fixed())

    def test_every_value_comes_back_as_it_was_written(self):
        for node, values in (
                (SOURCE, ["10.1.0.0/16", "!10.2.0.5-10.2.0.9", "192.0.2.1"]), (STATE, ["established,related", "!invalid"]),
                (F("A", "network", "u1", maskid="u3"), ["10.0.2.15/24", "192.0.2.1/32"]),
                (F("A", "network6", "a1", maskid="u3"), ["2001:db8::1/64"]),
                (F("A", "addr", "m1"), ["192.0.2.1", "2001:db8::/48", "fe80::1%ether1", "192.0.2.1@guest", "ether1"]),
                (F("A", "interval", "u1"), ["1m30s", "0s", "1w2d"]), (F("A", "interval", "u1", scale=100), ["10s", "500ms"]),
                (F("A", "macaddr", "r1"), ["02:00:00:00:00:01"]), (F("A", "clocktime", "u1"), ["23:59:01"]),
                (F("A", "clockdate", "u1"), ["2026-12-24"]), (F("A", "numberrange", "u1", highid="u2"), ["5", "1-65535"]),
                (F("A", "enm", "u1", values=forms.default(0, "none", forms.INTERFACES)), ["none", "ether1"]),
                (F("A", "multi", "M1", c=[F("", "addr")]), ["192.0.2.1,2001:db8::1"]),
                (F("A", "multistring", "S1", c=[F("", "string")]), ["a,b"]),
                (F("A", "multinetwork", "U1", maskid="U2"), ["10.0.0.0/8,192.0.2.0/24"]),
                (F("A", "multinetwork", "U1", maskid="U2", c=[F("", "network", range=1)]),
                 ["10.0.0.0/8,192.0.2.4", "192.0.2.5-192.0.2.9"]),
                (F("A", "multinumberrange", "U1", c=[F("", "numberrange")]), ["1-5,9"]),
                (F("A", "multinumberrange", "U1", c=[F("", "numberrange")], id2="U2"), ["1-5,9", "64-1500"]),
                (F("A", "multimacnetwork", "R1", c=[F("", "macnetwork")], maskid="R2"),
                 ["02:00:00:00:00:01,02:00:00:00:00:00/FF:FF:FF:00:00:00"]),
                (F("A", "multinetwork6", "A1", c=[F("", "network6")], maskid="U2"), ["2001:db8::/32,fe80::1/128"]),
                (F("A", "ipaddrandport", "u1", portid="u2"), ["192.0.2.1:443"]), (F("A", "stringarray", "S1"), ["a,b"]),
                (F("A", "integer", "u1"), ["-61", "7"]), (F("A", "number", "u1"), ["4294967235"]),
                (F("A", "bool", "b1"), ["true", "false"]), (F("A", "bool", "b1", inv=1), ["true", "false"])):
            for value in values:
                with self.subTest(kind=node["type"], value=value):
                    self.assertEqual(back(node, value), value)

    def test_an_age_is_a_point_in_the_uptime(self):
        original, forms.uptime = forms.uptime, lambda: 3269
        try:
            left, seen = F("Expires After", "age", "u6c", "expires-after"), F("Last Seen", "age", "u7", "last-seen", _past=1)
            self.assertEqual((sent(left, "23h5m38s"), sent(seen, "1m")), ({0x6C: 86407}, {7: 3209}))
            self.assertEqual((back(left, "23h5m38s"), back(seen, "1m")), ("23h5m38s", "1m"))
        finally:
            forms.uptime = original

    def test_sizes_and_times_are_read_as_the_console_writes_them(self):
        self.assertEqual(forms.count("10M", {}), 10_000_000)
        self.assertEqual(forms.count("64.0KiB", {}), 65536)
        self.assertEqual(forms.seconds("1d02:03:04"), 93784)
        self.assertRaises(ValueError, forms.seconds, "soon")


class Edits(unittest.TestCase):
    def setUp(self):
        self.page = forms.T("Test", "map", (9, 9), "test", [SOURCE, forms.ENABLE, forms.REMARK, F("Later", "number", "u9", **{"def": 5}),
                                                          F("Speed", "opt", "b8", None, [F("", "string", "s8")])])

    def attrs(self, *fields, **options):
        msg = M2()
        for field in fields:
            msg.add(*field)
        return forms.request_attrs(self.page, msg, Fixed(), **options)

    def test_clearing_an_optional_value_unsets_it(self):
        self.assertEqual(self.attrs((B, 0x1A2, False)), {"src-address": ""})

    def test_an_inverted_optional_field_says_when_it_is_not_set(self):
        node = F("Admin. MAC Address", "opt", "b65", "admin-mac", [F("", "macaddr", "r65")], inv=1)
        self.page["c"].append(node)
        for row, wire in (({"admin-mac": "02:00:00:00:00:01"}, {(B, 0x65): False, (forms.R, 0x65): b"\x02\0\0\0\0\x01"}),
                          ({"admin-mac": ""}, {(B, 0x65): True}), ({}, {(B, 0x65): True})):
            msg = forms.fill({"type": "map", "c": [node]}, row, M2(), Fixed())
            self.assertEqual({(kind, number): value for kind, number, value in msg.items}, wire)
        self.assertEqual(self.attrs((B, 0x65, True)), {"admin-mac": ""})
        self.assertEqual(self.attrs((B, 0x65, False), (forms.R, 0x65, b"\x02\0\0\0\0\x01")), {"admin-mac": "02:00:00:00:00:01"})

    def test_a_change_of_one_part_keeps_the_rest_of_the_value(self):
        """Measured on the reference: an address that is sent without its netmask keeps the netmask it has."""
        address = F("Address", "network", "u1", "address", maskid="u3")
        ports = negated("b9", F("Port", "numberrange", "u5", "port", highid="u6"))
        either = F("Pool", "union", None, "pool", [F("", "ipaddr", "u7"), F("", "string", "s8")])
        limit = F("Limit", "tuple", None, "limit", [F("", "number", "u10"), F("", "number", "u11")], sep="/")
        page = {"type": "map", "c": [address, dict(ports, _key="port"), either, limit]}
        low = forms.low
        saved = M2()
        for item in ((U, 1, low("192.0.2.1")), (U, 3, low("255.255.255.0")), (B, 9, True), (U, 5, 80), (U, 6, 90), (S, 8, "main"),
                     (U, 0x10, 4), (U, 0x11, 6)):
            saved.add(*item)

        def change(*items):
            msg = M2()
            for item in items:
                msg.add(*item)
            return forms.request_attrs(page, forms.whole(page, msg, lambda: saved), Fixed())
        for items, expected in (
                ([(U, 1, low("192.0.2.2"))], {"address": "192.0.2.2/24"}), ([(U, 3, low("255.255.0.0"))], {"address": "192.0.2.1/16"}),
                ([(U, 6, 99)], {"port": "!80-99"}), ([(B, 9, False)], {"port": "80-90"}), ([(U, 7, low("192.0.2.9"))], {"pool": "192.0.2.9"}),
                ([(U, 0x11, 9)], {"limit": "4/9"}), ([], {})):
            with self.subTest(items=items):
                self.assertEqual(change(*items), expected)

    def test_a_switch_nothing_serves_is_accepted_at_its_default_only(self):
        for kind in ("bool", "flag"):
            self.page["c"][-1:] = [F("Extra", kind, "bba", **{"def": 1})]
            for creating in (True, False):
                self.assertEqual(self.attrs((B, 0xBA, True), creating=creating), {})
            with self.assertRaisesRegex(ValueError, "Extra is not available"):
                self.attrs((B, 0xBA, False), creating=True)
            # An existing item never had a value here, so the client sends back what an empty field gives.
            self.assertEqual(self.attrs((B, 0xBA, False)), {})

    def test_a_secret_is_removed_only_when_the_client_says_so(self):
        self.page["c"].append(F("Key", "secret", "s77", "key"))
        self.assertEqual(self.attrs((S, 0x77, "")), {})
        self.assertEqual(self.attrs((UINTS, forms.CLEARED, [S | 0x77])), {"key": ""})

    def test_the_unserved_part_of_a_field_is_not_dropped(self):
        self.page["c"].append(F("AS", "tuple", None, None, [F("", "number", "u78", "as"), F("Sub AS", "number", "u79")]))
        self.assertEqual(self.attrs((U, 0x78, 65000), (U, 0x79, 0)), {"as": "65000"})
        self.assertRaisesRegex(ValueError, "Sub AS is not available", self.attrs, (U, 0x78, 65000), (U, 0x79, 7))

    def test_a_new_form_can_name_an_entry_only_the_reference_has(self):
        profile = F("Profile", "enm", "u12", "profile", values={"type": "dynamic", "path": [20, 101]}, **{"def": forms.NONE - 1})
        fixed = F("Mode", "enm", "u13", "mode", values=static("a", "b"), **{"def": 7})
        self.assertEqual(forms.shown(profile, forms.NONE - 1, Fixed()), "")
        for node, value in ((profile, 9), (fixed, 7)):
            self.assertRaisesRegex(ValueError, "Unknown choice", forms.shown, node, value, Fixed())

    def test_a_new_item_is_enabled_when_the_client_says_so(self):
        done = []
        for menu, kept in (("interface/l2tp-client", {"name": "x", "disabled": "false"}), ("ip/pool", {"name": "x"})):
            page = forms.T("New", "map", (9, 6), menu, [F("Name", "string", "s10", "name"), forms.ENABLE],
                           change=lambda verb, attrs, row: done.append(attrs) or {".id": "*1"})
            with patch.object(forms, "tables", lambda: {(9, 6): [page]}):
                forms.handle((9, 6), forms.ADD, M2().add(S, 0x10, "x").add(B, forms.DISABLED, False), M2())
            self.assertEqual(done.pop(), kept)

    def test_one_number_can_serve_fields_of_two_types(self):
        self.page["c"] += [F("Size", "opt", "b46", None, [F("", "number", "u46", "size")]), F("Tag", "string", "s46", "tag")]
        self.assertEqual(self.attrs((B, 0x46, True), (U, 0x46, 5), (S, 0x46, "t")), {"size": "5", "tag": "t"})
        self.assertRaisesRegex(ValueError, "Duplicate", self.attrs, (S, 0x46, "t"), (S, 0x46, "u"))
        msg = M2()
        for node, value in zip(self.page["c"][-2:], ("5", "t")):
            forms.encode(node, value, msg, Fixed())
        self.assertEqual(sorted(item[0] for item in msg.items), sorted((B, U, S)))

    def test_a_field_the_client_lists_as_cleared_is_unset(self):
        # Two numbers stand for one range: either of them names the field. A field that is only absent stays.
        self.assertEqual(self.attrs((UINTS, forms.CLEARED, [U | 0x32, S | forms.COMMENT])), {"src-address": "", "comment": ""})
        self.assertEqual(self.attrs((UINTS, forms.CLEARED, [U | 0x999])), {})

    def test_a_table_and_its_settings_can_share_a_path(self):
        table = forms.T("Rows", "map", (9, 7), None, [F("Name", "string", "s1", "name")],
                        rows=lambda: [{".id": "*1", "name": "row"}])
        settings = forms.T("Settings", "item", (9, 7), None, [F("Size", "number", "u2", "size")], rows=lambda: [{"size": "4"}])
        original, forms.tables = forms.tables, lambda: {(9, 7): [settings, table]}
        try:
            self.assertEqual([row.data.get("name") for row in forms.records((9, 7))], ["row"])
            self.assertEqual([row.fields.get(2) for row in forms.records((9, 7), settings=True)], [4])
        finally:
            forms.tables = original

    def test_tabs_that_extend_a_generic_tab(self):
        done = []

        def change(kind):
            return lambda verb, attrs, row: done.append((kind, verb, attrs, row and row[".id"])) or {".id": "*9"}
        name = F("Name", "string", "s10", "name")
        generic = forms.T("All", "map", (9, 5), None, [name, forms.ENABLE, F("type", "number", "u1", nonpublic=1)],
                          generic="link", typeon="type", nonaddable=1, change=change("all"),
                          rows=lambda: [{".id": "*1", "name": "a"}, {".id": "*2", "name": "b"}])
        vlan = forms.T("VLAN", "map", None, None, [F("VLAN ID", "number", "u5", "vlan-id")], inherit="link", typevalue=30,
                       change=change("vlan"), rows=lambda: [{".id": "*2", "name": "b", "vlan-id": "7"}])
        middle = forms.T("Dial", "map", None, None, [], inherit="link", generic="dial", typeon="type",
                         typevalue=forms.NONE, nonaddable=1)
        client = forms.T("Client", "map", None, None, [F("User", "string", "s6", "user")], inherit="dial", typevalue=18,
                         change=change("client"), rows=lambda: [{".id": "*3", "name": "c", "user": "u"}])
        originals = forms.windows
        forms.windows = lambda: [forms.W("Links", [generic, vlan]), forms.W("Dial", [middle, client])]
        forms.tables.cache_clear()
        try:
            rows = {row.id: row.fields for row in forms.records((9, 5))}
            self.assertEqual([(rows[n].get(1), rows[n].get(5), rows[n].get(6)) for n in (1, 2, 3)],
                             [(None, None, None), (30, 7, None), (18, None, "u")])
            for number, value, fields in ((1, "all", {"name": "z"}), (2, "vlan", {"name": "z"}), (3, "client", {"name": "z"})):
                forms.handle((9, 5), forms.SET, M2().add(U, forms.STD_ID, number).add(S, 0x10, "z"), M2())
                self.assertEqual(done.pop(), (value, "set", fields, f"*{number}"))
            forms.handle((9, 5), forms.ADD, M2().add(U, 1, 18).add(S, 0x10, "new").add(S, 6, "me"), M2())
            self.assertEqual(done.pop(), ("client", "add", {"name": "new", "user": "me"}, None))
            with self.assertRaisesRegex(Exception, "no new items"):
                forms.handle((9, 5), forms.ADD, M2().add(U, 1, 99), M2())
        finally:
            forms.windows = originals
            forms.tables.cache_clear()

    def test_a_type_inside_a_type_does_not_claim_other_rows(self):
        """The number that tells one radio chip from another is the VLAN ID in the rows of a VLAN."""
        done = []

        def change(kind):
            return lambda verb, attrs, row: done.append((kind, attrs)) or {".id": "*9"}
        tabs = [forms.T("All", "map", (9, 5), None, [F("type", "number", "u1", nonpublic=1)], generic="link", typeon="type",
                        nonaddable=1),
                forms.T("VLAN", "map", None, None, [F("VLAN ID", "number", "u5", "vlan-id")], inherit="link", typevalue=30,
                        change=change("vlan"), rows=lambda: [{".id": "*2", "vlan-id": "10"}]),
                forms.T("Radio", "map", None, None, [F("chip", "number", "u5", nonpublic=1)], inherit="link", generic="radio",
                        typeon="chip", typevalue=35, change=change("radio")),
                forms.T("Radio (one chip)", "map", None, None, [F("Gain", "number", "u6", "gain")], inherit="radio", typevalue=10,
                        change=change("chip"), rows=lambda: [{".id": "*3", "gain": "1"}])]
        originals = forms.windows
        forms.windows = lambda: [forms.W("Links", tabs)]
        forms.tables.cache_clear()
        try:
            forms.records((9, 5))
            forms.handle((9, 5), forms.SET, M2().add(U, forms.STD_ID, 2).add(U, 5, 11), M2())
            forms.handle((9, 5), forms.ADD, M2().add(U, 1, 30).add(U, 5, 10), M2())
            forms.handle((9, 5), forms.ADD, M2().add(U, 1, 35).add(U, 5, 10).add(U, 6, 2), M2())
            self.assertEqual(done, [("vlan", {"vlan-id": "11"}), ("vlan", {"vlan-id": "10"}), ("chip", {"gain": "2"})])
        finally:
            forms.windows = originals
            forms.tables.cache_clear()

    def test_a_tab_for_every_kind_leaves_the_type_to_the_tab_of_the_kind(self):
        """The queues of an interface are listed for all of them, by a group that comes before the one of its kind."""
        done = []

        def change(kind):
            return lambda verb, attrs, row: done.append((kind, verb, row[".id"])) or {}
        every = [{".id": "*1", "name": "port"}, {".id": "*2", "name": "wire"}]
        generic = forms.T("All", "map", (9, 5), None, [F("Name", "string", "s10", "name"), forms.ENABLE,
                          F("type", "number", "u1", nonpublic=1)], generic="link", typeon="type", nonaddable=1,
                          change=change("all"), rows=lambda: every)
        queues = forms.T("Queues", "map", (9, 5), None, [F("Queue", "string", "s7", "queue")], _type=(1, forms.NONE),
                         rows=lambda: [{**row, "queue": "fifo"} for row in every])
        wire = forms.T("Wire", "map", None, None, [F("Peer", "string", "s6", "peer")], inherit="link", typevalue=47,
                       change=change("wire"), rows=lambda: [{".id": "*2", "name": "wire", "peer": "far"}])
        originals = forms.windows
        forms.windows = lambda: [forms.W("Links", [generic, queues]), forms.W("Wires", [wire])]
        forms.tables.cache_clear()
        try:
            for filled in (True, False):
                self.assertEqual({row.id: row.fields.get(1) for row in forms.records((9, 5), filled=filled)},
                                 {1: forms.NONE, 2: 47})
            forms.handle((9, 5), forms.SET, M2().add(U, forms.STD_ID, 2).add(B, 0xFE000A, True), M2())
            self.assertEqual(done, [("wire", "disable", "*2")])
        finally:
            forms.windows = originals
            forms.tables.cache_clear()

    def test_two_tables_can_name_each_other(self):
        def tab(name, path, other, key, value):
            return forms.T(name, "map", path, None, [F("Name", "string", "s1", "name"),
                           F(key, "enm", "u2", key.lower(), values={"type": "dynamic", "path": list(other)})],
                           rows=lambda: [{".id": "*1", "name": name.lower(), key.lower(): value}])
        originals = forms.windows
        forms.windows = lambda: [forms.W("Both", [tab("Box", (9, 7), (9, 8), "Layer", "layer"),
                                                  tab("Layer", (9, 8), (9, 7), "Box", "box")])]
        forms.tables.cache_clear()
        try:
            for path in ((9, 7), (9, 8)):
                self.assertEqual([row.fields.get(2) for row in forms.records(path)], [1])
        finally:
            forms.windows = originals
            forms.tables.cache_clear()

    def test_a_value_nothing_uses_is_refused_and_its_default_is_not(self):
        self.assertEqual(self.attrs((U, 9, 5), (B, forms.DISABLED, True)), {"disabled": "true"})
        self.assertRaisesRegex(ValueError, "Later is not available", self.attrs, (U, 9, 6))
        self.page["c"].append(F("Trap", "enm", "u77", values={"type": "dynamic", "path": [20, 101]}))
        self.assertEqual(self.attrs((U, 0x77, 0), (B, forms.DISABLED, False)), {"disabled": "false"})

    def test_an_inverted_value_needs_a_property_that_can_be_inverted(self):
        self.page["c"].append(forms.negated("b78", F("Protocol", "number", "u79", "protocol")))
        self.assertEqual(self.attrs((U, 0x79, 6), (B, 0x78, False), (B, forms.DISABLED, False)),
                         {"disabled": "false", "protocol": "6"})
        self.assertRaisesRegex(ValueError, "Inverting Protocol is not available", self.attrs, (U, 0x79, 6), (B, 0x78, True))

    def test_a_range_needs_both_ends(self):
        node = F("Addresses", "multinetwork", "U3", "ranges", [F("", "network", range=1)])
        self.assertEqual(back(node, "10.0.0.1-10.0.0.9"), "10.0.0.1-10.0.0.9")
        msg = M2().add(UINTS, 3, [1, 2, 3])
        self.assertRaisesRegex(ValueError, "first and the last", forms.decode, node, msg, Fixed())

    def test_the_client_never_gets_private_attributes(self):
        self.assertNotIn("'_", str(forms.public(self.page)))


class Interfaces(unittest.TestCase):
    def test_a_link_keeps_its_number_whether_it_is_connected_or_not(self):
        links = types.ModuleType("openros_winbox_vpn_data")
        kernel = [(1, "lo"), (2, "ether1"), (9, "ppp0")]
        links.entries = lambda: ({"to-isp": 0x40000005}, {"ppp0": "to-isp"})
        with (patch.dict(sys.modules, openros_winbox_vpn_data=links),
              patch.object(forms.socket, "if_nameindex", lambda: kernel)):
            self.assertEqual(forms.interfaces(), {"lo": 1, "ether1": 2, "to-isp": 0x40000005})
            self.assertEqual(forms.Names().table((20, 0))[0][0x40000005], "to-isp")
            self.assertEqual(forms.ident({"type": "map", "_ident": "interface"}, {".id": "*7", "name": "to-isp"}), 0x40000005)
            links.entries, errors = Mock(side_effect=RuntimeError("no answer")), io.StringIO()
            with contextlib.redirect_stderr(errors):
                self.assertEqual([forms.interfaces()["ether1"] for _ in range(2)], [2, 2])
            self.assertEqual(errors.getvalue().count("no answer"), 1)


class Groups(unittest.TestCase):
    def load(self):
        errors = io.StringIO()
        forms.windows.cache_clear()
        self.addCleanup(forms.windows.cache_clear)
        with contextlib.redirect_stderr(errors):
            return forms.windows(), errors.getvalue()

    def test_every_group_of_windows_loads(self):
        found, errors = self.load()
        self.assertEqual(errors, "")
        self.assertTrue(found)

    def test_a_broken_group_is_left_out_alone(self):
        good = types.SimpleNamespace(WINDOWS=[forms.W("Good", [])])

        def load(name):
            if name == "openros_winbox_ip_windows":
                raise AttributeError("a fault in this group")
            if name == "openros_winbox_vpn_windows":
                raise ModuleNotFoundError("no such library", name="some_library")
            if name == "openros_winbox_extra_windows":
                return good
            raise ModuleNotFoundError(name=name)
        with patch.object(forms, "import_module", load):
            found, errors = self.load()
        self.assertEqual(found, good.WINDOWS)
        for text in ("openros_winbox_ip_windows", "a fault in this group", "openros_winbox_vpn_windows"):
            self.assertIn(text, errors)


class Commands(unittest.TestCase):
    def test_a_query_runs_in_the_background_and_pages(self):
        def work(task):
            for n in range(3):
                task.row({"n": n})
            task.status = {"n": 3}
            task.wait(5)
        page = forms.command("Test", "query", (9, 8), work, [F("N", "number", "u1", "n")], [F("N", "number", "u1", "n")],
                             autoscroll=1, status=[F("Total", "number", "u7", "n")])
        tasks, original = forms.Tasks(), forms.tables
        forms.tables = lambda: {(9, 8): [page]}
        try:
            ident = forms.run(tasks, (9, 8), forms.START, M2(), M2()).one(U, forms.STD_ID)
            task = tasks.active[ident]
            while not task.status:
                task.wait(0.01)
            reply = forms.run(tasks, (9, 8), forms.LIST, M2().add(U, forms.STD_ID, ident).add(U, forms.CURSOR, 1), M2())
            rows = reply.get(0xFE0002)
            self.assertEqual([row.get(1) for row in rows], [1, 2])
            self.assertEqual((rows[-1].get(7), reply.get(forms.CURSOR)), (3, 3))
            self.assertFalse(reply.has(forms.ENDED))
            forms.run(tasks, (9, 8), forms.CANCEL, M2().add(U, forms.STD_ID, ident), M2())
            self.assertTrue(task.stopped.is_set())
            self.assertFalse(tasks.active)
        finally:
            forms.tables = original


    def test_a_command_works_for_the_account_that_started_it(self):
        import openros_system_accounts as accounts
        found = []
        before = accounts.ACTING.set("guest")
        try:
            task = forms.Task({}, {}, lambda _task: found.append(accounts.ACTING.get()))
        finally:
            accounts.ACTING.reset(before)
        task.thread.join(5)
        self.assertEqual(found, ["guest"])

    def test_a_command_for_chosen_rows_gets_their_numbers(self):
        """The list of rows has the number of the field that names a running command, but another type."""
        found = []
        page = forms.command("Test", "action", (9, 8), lambda task: found.append(task.attrs), [
            F("Rows", "multinumber", "Ufe0001", "rows", [F("", "number")]), F("N", "number", "u1", "n")], [])
        tasks, original = forms.Tasks(), forms.tables
        forms.tables = lambda: {(9, 8): [page]}
        try:
            request = M2().add(forms.UINTS, forms.STD_ID, [4, 7]).add(U, 1, 5)
            ident = forms.run(tasks, (9, 8), forms.START, request, M2()).one(U, forms.STD_ID)
            tasks.active[ident].thread.join(5)
            self.assertEqual(found, [{"rows": "4,7", "n": "5"}])
        finally:
            forms.tables = original

    def test_a_command_that_ends_says_so_once(self):
        page = forms.command("Test", "query", (9, 8), lambda task: task.row({"n": 7}), [F("N", "number", "u1", "n")],
                             [F("N", "number", "u1", "n")], autoscroll=1)
        button = forms.T("Settings", "item", (9, 8), "test", [F("N", "number", "u5", "n")], run={forms.START: "start"})
        whole = forms.command("Whole", "query", (9, 6), lambda task: task.row({"n": 9}), c=[F("N", "number", "u1", "n")],
                              start=forms.NONE)
        tasks, original = forms.Tasks(), forms.tables
        forms.tables = lambda: {(9, 8): [button, page], (9, 6): [whole]}
        try:
            self.assertTrue(forms.runs((9, 8), forms.START, M2().add(U, 1, 5)))
            self.assertFalse(forms.runs((9, 8), forms.START, M2()))
            ident = forms.run(tasks, (9, 8), forms.START, M2(), M2()).one(U, forms.STD_ID)
            tasks.active[ident].thread.join(5)
            reply = forms.run(tasks, (9, 8), forms.LIST, M2().add(U, forms.STD_ID, ident), M2())
            self.assertEqual((reply.get(forms.ENDED), reply.has(forms.CURSOR), len(reply.get(0xFE0002))), (True, False, 1))
            with self.assertRaisesRegex(Exception, "not running"):
                forms.run(tasks, (9, 8), forms.LIST, M2().add(U, forms.STD_ID, ident), M2())
            self.assertEqual(forms.run(tasks, (9, 6), forms.LIST, M2(), M2()).get(0xFE0002)[0].get(1), 9)
        finally:
            forms.tables = original


def walk(nodes, trail=()):
    for node in nodes:
        yield node, trail
        yield from walk(forms.children(node), trail + (node,))


class Definitions(unittest.TestCase):
    """Rules for every window module. They fail with the window, the tab and the field."""

    def pages(self):
        for window in forms.windows():
            for page in window["c"]:
                yield "/".join(filter(None, (window.get("group"), window["name"], page.get("title")))), page

    def test_identifiers_are_well_formed_and_match_their_type(self):
        for where, page in self.pages():
            for part in ("c", "request", "status"):
                for node, _ in walk(page.get(part) or ()):
                    if isinstance(node.get("id"), str):
                        with self.subTest(where=where, field=node.get("name")):
                            if node["id"][1:] == "f" * 8:
                                # Only a column here: each kind of row overrides it with a field of its own.
                                self.assertNotIn("_key", node)
                                continue
                            self.assertRegex(node["id"], r"^[busqramBUSQRAM][0-9a-f]{1,6}$")

    def test_every_bound_field_names_a_property_of_its_menu(self):
        import openros_engine
        import openros_sections
        for where, page in self.pages():
            menu = page.get("_menu")
            if not menu or page.get("_rows"):
                continue
            engine, registry = openros_engine.menus().get(menu), openros_sections.registry().get(menu)
            with self.subTest(where=where):
                self.assertTrue(engine or registry, "No such menu: " + menu)
            known = {".id", ".about", "disabled", "comment", "dynamic", "invalid", "name", "default-name"}
            if registry:
                known |= {field["key"] for field in registry["fields"]}
            if engine:
                known |= set(engine["props"])
            for node in forms.bindings(page):
                if "_read" not in node and node["_key"] not in known and not node.get("ro"):
                    with self.subTest(where=where, field=node.get("name")):
                        self.fail("Not a property of " + menu + ": " + node["_key"])

    def test_text_is_our_own_and_short(self):
        # Labels are names. A sentence belongs to whoever wrote it, so none may be carried over.
        for where, page in self.pages():
            for node, _ in walk(page["c"]):
                with self.subTest(where=where, field=node.get("name")):
                    self.assertLess(len(str(node.get("name", ""))), 60)

    def test_menus_use_one_name_for_each_window(self):
        # Two windows of one name are for two kinds of hardware: each has its own condition.
        names = [(window.get("group", ""), window["name"], str(window.get("pred"))) for window in forms.windows()]
        self.assertEqual(len(names), len(set(names)))


class Everything(forms.Names):
    """A router on which each table has the items that somebody asks for."""

    def table(self, path):
        return self.cache.setdefault(tuple(path), (Asked("item"), Asked(1)))


class Asked:
    def __init__(self, answer):
        self.answer = answer

    def get(self, key):
        return None if key == forms.NONE else self.answer


class StartValueTests(unittest.TestCase):
    def test_no_window_refuses_what_the_router_starts_it_with(self):
        """An empty form that somebody opens and saves sends the values it came with. A name may be missing then."""
        import openros_webfig as webfig
        import openros_winbox_objects as objects
        with patch.object(forms, "Names", Everything):
            seen, wrong = 0, []
            for key in objects._starts():
                path = tuple(map(int, key.split(",")))
                values = webfig.plain(objects.fresh(path))
                for page in forms.tables().get(path, ()):
                    if page["type"] != "map" or page.get("nonaddable") or page.get("ro"):
                        continue
                    for code, value in values.items():
                        seen += 1
                        try:
                            forms.request_attrs(page, webfig.received({code: value}), Everything())
                        except ValueError as exc:
                            if "Required" not in str(exc):
                                wrong.append(f"{page.get('_menu') or key} {page.get('title')} {code}={value}: {exc}")
                        except Exception as exc:
                            wrong.append(f"{page.get('_menu') or key} {code}={value}: {type(exc).__name__} {exc}")
        self.assertGreater(seen, 1000)
        self.assertEqual(wrong, [])

    def test_a_window_that_only_shows_says_so(self):
        from openros_winbox_codec import M2, T_STRING
        page = forms.tables()[24, 38][0]
        self.assertEqual((page["_menu"], page["_change"]), (None, None))
        with patch.object(forms, "records", lambda path, settings=False: []), self.assertRaisesRegex(ValueError, "only shows"):
            forms.handle((24, 38), forms.ITEM_SET, M2().add(T_STRING, 1, "x"), M2())


if __name__ == "__main__":
    unittest.main()
