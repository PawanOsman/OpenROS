# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What two linked routers know about each other: the lines that bring a session up, and the lists of peers, link states,
labels and routes."""
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "rootfs/usr/local/bin"), str(ROOT / "tests")]
import sandbox  # noqa: E402,F401
import openros_engine as engine  # noqa: E402
import openros_engine_menus as menus  # noqa: E402
import openros_engine_routing as stores  # noqa: E402
import openros_interfaces as links  # noqa: E402
import openros_mpls as mpls  # noqa: E402
import openros_mpls_vpls as vpls  # noqa: E402
import openros_network as net  # noqa: E402
import openros_routing as routing  # noqa: E402
import openros_routing_isis as isis  # noqa: E402
import openros_routing_multicast as multicast  # noqa: E402
import openros_routing_policy as policy  # noqa: E402
import openros_routing_views as views  # noqa: E402
import openros_winbox_routing_data as windows  # noqa: E402
import test_engine_routing as base  # noqa: E402

BGP, PEER = base.BGP, {key: value for key, value in base.PEER.items() if key != "remote-as"}


class Lines(unittest.TestCase):
    """What FRR gets for the settings that the original takes."""

    def test_a_peer_without_its_number(self):
        for role, word in (("ebgp", "external"), ("ibgp", "internal")):
            with self.subTest(role=role):
                self.assertIn(f"neighbor 10.0.0.2 remote-as {word}", base.frr(INSTANCE=[BGP], BGP=[{**PEER, "local-role": role}]))
        self.assertIn("neighbor 10.0.0.2 remote-as 65020", base.frr(INSTANCE=[BGP], BGP=[base.PEER]))

    def test_bfd_is_switched_on_before_it_gets_its_times(self):
        rows = {"ROUTER": [{"name": "o1", "router-id": "1.1.1.1"}], "AREA": [{"name": "a0", "instance": "o1", "area-id": "0.0.0.0"}],
                "OSPF": [{"area": "a0", "interfaces": "ether2", "use-bfd": True}],
                "BFD": [{"interfaces": "ether2", "min-rx": 200, "min-tx": 200, "multiplier": 5}]}
        now, before = base.frr(**rows), base.frr({"legacy_links": True}, **rows)
        profile = next(line for line in now if line.startswith("ip ospf bfd profile "))
        self.assertEqual(now[now.index(profile) - 1], "ip ospf bfd")
        self.assertNotIn("ip ospf bfd", before)
        self.assertEqual([line for line in now if line != "ip ospf bfd"], before)

    def test_isis_tells_both_forms_of_a_metric(self):
        rows = {"ISIS": [{"name": "i1", "afi": "ip", "areas": "49.0001", "system-id": "0102.0304.0506"}],
                "INTERFACES": [{"instance": "i1", "interfaces": "ether2", "levels": "l1,l2"}]}
        self.assertIn("metric-style transition", base.frr(**rows))
        self.assertNotIn("metric-style transition", base.frr({"legacy_links": True}, **rows))

    def test_the_address_of_a_candidate_names_its_interface(self):
        for path, more in ((multicast.BSR, {}), (multicast.RP, {"group": "224.0.0.0/4"})):
            row = {".id": "*1", "disabled": False, "instance": "p1", **more}
            with self.subTest(path=path):
                self.assertEqual(policy.canonical(path, {**row, "address": "1.1.1.1%lo1"})["address"], "1.1.1.1%lo1")
                with self.assertRaises(ValueError):
                    policy.canonical(path, {**row, "address": "1.1.1.1%lo 1"})

    def test_a_renamed_interface_is_followed_there(self):
        import openros_rename
        kept = {path: [{"address": "1.1.1.1%lo1"}, {"address": "1.1.1.1"}] for path in (multicast.BSR, multicast.RP)}
        after, changed = openros_rename.rewrite(kept, openros_rename.places("frr"), "lo1", "core")
        self.assertEqual([row["address"] for path in kept for row in after[path]], ["1.1.1.1%core", "1.1.1.1"] * 2)
        self.assertEqual(sorted(changed), sorted(kept))

    def test_an_interface_that_is_not_there(self):
        store = stores.stores()["routing/pimsm/bsr/candidate"]
        store.system = SimpleNamespace(interfaces=lambda: {"lo1": {}})
        store.check({}, None, {"address": "1.1.1.1%lo1"})
        with self.assertRaisesRegex(engine.EngineError, "^invalid interface value$"):
            store.check({}, None, {"address": "1.1.1.1%nope"})

    def test_a_connection_needs_its_role(self):
        self.assertEqual(engine.menus()["routing/bgp/connection"]["required"], ["name", "instance", "local.role"])

    def test_a_wire_tells_its_state(self):
        rows = {"LDP": [{"lsr-id": "1.1.1.1", "transport-addresses": "1.1.1.1", "afi": "ip"}],
                "VPLS": [{"name": "vw1", "remote-peer": "2.2.2.2", "vpls-id": 7}]}
        self.assertNotIn("pw-status disable", base.frr(**rows))
        self.assertIn("pw-status disable", base.frr({"legacy_wires": True}, **rows))
        self.assertIn("pw-status disable", base.frr({"legacy_links": True}, **rows))

    def test_the_files_of_older_releases(self):
        data = base.tables(
            ROUTER=[{"name": "o1", "router-id": "1.1.1.1"}], AREA=[{"name": "a0", "instance": "o1", "area-id": "0.0.0.0"}],
            OSPF=[{"area": "a0", "interfaces": "ether2", "use-bfd": True}], BFD=[{"interfaces": "ether2", "multiplier": 5}],
            LDP=[{"lsr-id": "1.1.1.1", "transport-addresses": "1.1.1.1", "afi": "ip"}],
            VPLS=[{"name": "vw1", "remote-peer": "2.2.2.2", "vpls-id": 7}])
        config = self.enterContext(patch.object(routing, "CONFIG", Path(self.enterContext(tempfile.TemporaryDirectory())) / "frr.conf"))
        self.enterContext(patch.object(routing, "_read", lambda path: path.read_bytes()))
        seen = set()
        for options in ({}, {"legacy_wires": True}, {"legacy_links": True}, {"legacy_labels": True}):
            with self.subTest(options=options):
                text = routing._render(data, policy.Plan(data, **options))
                seen.add(text)
                config.write_text("hostname x\n" + text)
                self.assertEqual(routing._startup()[3], data)
        self.assertGreaterEqual(len(seen), 3)


NEIGHBORS = """Area i1:
 System Id           Interface   L  State        Holdtime SNPA
 0000.0000.0002      ether2      1  Up            27       5254.0079.0102
 0000.0000.0002      ether2      2  Initializing  27       5254.0079.0102
 0000.0000.0003      averylongname13  Up            27
Area other:
 0000.0000.0009      ether3      1  Up            27       5254.0079.0109
"""
DATABASE = """Area i1:
IS-IS Level-1 link-state database:
LSP ID                  PduLen  SeqNumber   Chksum  Holdtime  ATT/P/OL
0000.0000.0001.00-00 *     78   0x00000019  0x2905    1185    1/0/0
  Protocols Supported: IPv4, IPv6
  Area Address: 49.0001
  IS Reachability: 0000.0000.0002.05 (Metric: 20)
  Extended Reachability: 0000.0000.0002.05 (Metric: 100)
  IP Reachability: 10.9.0.0/24 (Metric: 20)
  Extended IP Reachability: 10.9.0.0/24 (Metric: 100) Down
  MT IPv6 Reachability: fd09::/64 (Metric: 10)

IS-IS Level-2 link-state database:
LSP ID                  PduLen  SeqNumber   Chksum  Holdtime  ATT/P/OL
0000.0000.0002.00-00      106   0x0000001a  0x70a9    (59)    0/0/0
  Area Address: 49.0001
"""


class Isis(unittest.TestCase):
    """isisd gives as JSON only one of two entries with the same name, so its lists are read as they are printed."""

    def rows(self, work, text):
        return work(lambda daemon, command: text, routing._item, {"i1"})

    def test_a_neighbor_for_each_level(self):
        rows = self.rows(isis.neighbors, NEIGHBORS)
        self.assertEqual([(row["interface"], row["level-type"], row.get("snpa") or "", row["state"]) for row in rows], [
            ("ether2", "l1", "52:54:00:79:01:02", "up"), ("ether2", "l2", "52:54:00:79:01:02", "init"), ("averylongname1", "l1,l2", "", "up")])
        self.assertEqual(len({row[".id"] for row in rows}), 3)

    def test_link_states_with_their_contents(self):
        first, second = self.rows(isis.database, DATABASE)
        self.assertEqual({key: first[key] for key in ("level", "lsp-id", "sequence", "checksum", "age", "inactive")}, {
            "level": "l1", "lsp-id": "0000.0000.0001.00-00", "sequence": "0x19", "checksum": "0x2905", "age": 1185, "inactive": False})
        self.assertEqual(first["body"].splitlines(), [
            "areas: 49.0001", "nlpid: IP IP6", "is-reach:", "    0000.0000.0002.05 20", "ip-reach:", "    10.9.0.0/24 20",
            "is-reach-ext:", "    0000.0000.0002.05 100", "ip-reach-ext:", "    10.9.0.0/24 100 down", "ip6-reach:", "    fd09::/64 10"])
        self.assertEqual((second["level"], second["sequence"], second["age"], second["inactive"]), ("l2", "0x1A", 0, True))

    def test_nothing_without_an_instance(self):
        data = base.tables(ISIS=[{"name": "i1", "afi": "ip", "areas": "49.0001", "system-id": "0102.0304.0506", "disabled": True}])
        self.assertEqual(isis.read(isis.BASE + "/neighbor", None, None, data, self.fail), [])


class LinkStates(unittest.TestCase):
    """The contents of an OSPF link state in lines of name=value."""

    def test_a_router(self):
        body = {"options": "*|-|-|-|-|-|E|-", "flags": 3, "routerLinks": {
            "link1": {"linkType": "Stub Network", "networkAddress": "1.1.1.1", "networkMask": "255.255.255.255", "tos0Metric": 1},
            "link0": {"linkType": "a Transit Network", "designatedRouterAddress": "10.9.0.2", "routerInterfaceAddress": "10.9.0.1", "tos0Metric": 1}}}
        self.assertEqual(views.lsa_text(2, "router", body).splitlines(), [
            "options=E bits=B|E", "    type=network id=10.9.0.2 data=10.9.0.1 metric=1",
            "    type=stub id=1.1.1.1 data=255.255.255.255 metric=1"])

    def test_the_other_kinds(self):
        for version, kind, body, lines in (
                (2, "network", {"networkMask": 24, "attachedRouters": ["1.1.1.1", "2.2.2.2"]},
                 ["netmask=255.255.255.0", "    router-id=1.1.1.1", "    router-id=2.2.2.2"]),
                (2, "inter-area-prefix", {"networkMask": 24, "tos0Metric": 3}, ["netmask=255.255.255.0", "metric=3"]),
                (2, "external", {"options": "*|-|-|-|-|-|E|-", "networkMask": 24, "metricType": "E1", "metric": 20, "forwardAddress": "0.0.0.0",
                                 "externalRouteTag": 0},
                 ["options=E", "netmask=255.255.255.0", "forwarding-address=0.0.0.0", "metric=20 type-1", "route-tag=0"]),
                (3, "inter-area-prefix", {"prefix": "fd07::1/128", "metric": 1}, ["prefix=fd07::1", "metric=1"])):
            with self.subTest(version=version, kind=kind):
                self.assertEqual(views.lsa_text(version, kind, body).splitlines(), lines)

    def test_a_kind_that_nobody_knows(self):
        self.assertIsNone(views.lsa_text(2, "opaque-link", {}))


class Told(unittest.TestCase):
    """What the peers of BGP say, and what they hear."""
    ROW = {".id": "*1", "name": "c1-1", "instance": "b1", "vrf": "default", "table": "main", "established": True, "met": True, "stopped": False,
           "limit-exceeded": False, "ebgp": True, "ibgp": False, "local-role": "ebgp", "local-as": 65001, "remote-as": 65002,
           "remote-address": "10.9.0.2%ether2", "local-address": "10.9.0.1", "local-id": "1.1.1.1", "local-afi": "ip", "uptime": "45s",
           "ends": ("10.9.0.1", 179, "10.9.0.2", 40000), "last-started": 0}

    def test_a_path(self):
        for given, wanted in (("65001 65002", "sequence 65001 65002"), ("65001 {65003,65004}", "sequence 65001 set 65003 65004"), ("", "")):
            with self.subTest(given):
                self.assertEqual(stores.told(given), wanted)

    def sessions(self, *rows):
        with patch.object(windows, "session_rows", return_value=list(rows)), \
                patch.object(stores, "processes", return_value=[{"id": "bgpd", "pid": "77"}]), \
                patch.object(views, "traffic", return_value={self.ROW["ends"]: (1002, 681)}):
            return stores.sessions()

    def test_a_session_says_what_belongs_to_which_end(self):
        row, = self.sessions(self.ROW)
        self.assertEqual({key: row[key] for key in ("local.as", "remote.as", "local.bytes", "remote.bytes", "input.procid", "local.cluster-id")}, {
            "local.as": 65001, "remote.as": 65002, "local.bytes": 1002, "remote.bytes": 681, "input.procid": "77", "local.cluster-id": "1.1.1.1"})
        self.assertIsNone(row["local.role"])  # The flags say it.
        self.assertNotIn("vrf", row)

    def test_a_peer_that_never_answered_has_no_session(self):
        off = {**self.ROW, "established": False}
        self.assertEqual(self.sessions({**off, "met": False}), [])
        lost, = self.sessions({key: value for key, value in off.items() if key != "last-started"} | {"last-stopped": 5000})
        self.assertRegex(lost["last-stopped"], r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$")
        self.assertNotIn("uptime", lost)

    def test_what_a_peer_hears(self):
        said = {"advertisedRoutes": {
            "1.1.1.1/32": {"path": "", "origin": "incomplete", "nextHop": "0.0.0.0", "metric": 0, "locPrf": 100},
            "10.5.0.0/24": {"path": "65002", "origin": "IGP", "nextHop": "10.9.0.2", "metric": 7}}}
        for inside in (False, True):
            peer = {**self.ROW, "ebgp": not inside, "ibgp": inside}
            with self.subTest(inside=inside), patch.object(windows, "session_rows", return_value=[peer]), \
                    patch.object(routing, "_show", return_value=said):
                rows = {row["dst"]: row for row in stores.advertisements()}
                self.assertEqual(rows["1.1.1.1"]["nexthop"], "10.9.0.1")
                self.assertEqual(rows["1.1.1.1"]["as-path"], "" if inside else "sequence 65001")
                self.assertEqual(rows["1.1.1.1"]["local-pref"], 100 if inside else None)
                self.assertIsNone(rows["1.1.1.1"]["med"])
                self.assertEqual((rows["10.5.0.0/24"]["origin"], rows["10.5.0.0/24"]["med"], rows["1.1.1.1"]["origin"]), ("0", 7, "2"))

    def test_paths_belong_to_the_peer_that_told_them(self):
        path = {"peerId": "10.9.0.2", "path": "65002", "nexthops": [{"ip": "10.9.0.2"}]}
        table = {"default": {"routes": {"10.5.0.0/24": [path, {"peerId": "(unspec)", "nexthops": [{"ip": "0.0.0.0"}]}]}}}
        with patch.object(views, "_route_snapshot", return_value=table):
            self.assertEqual(views.heard(None, "ip"), {("main", "10.5.0.0/24", "10.9.0.2", "10.9.0.2"): path})

    def test_the_bytes_of_a_connection(self):
        """This process stands for bgpd, with a connection to itself."""
        with socket.create_server(("127.0.0.1", 0)) as server, socket.create_connection(server.getsockname()) as near:
            far = server.accept()[0]
            with far:
                near.sendall(b"x" * 321)
                far.recv(1000)
                found = views.traffic(os.getpid())
                if not found:
                    self.skipTest("This kernel lends no sockets here")
                self.assertEqual(found[(*near.getsockname(), *near.getpeername())][0], 321)
                self.assertEqual(found[(*far.getsockname(), *far.getpeername())][1], 321)
        self.assertEqual(views._plain("::ffff:10.0.0.1"), "10.0.0.1")
        self.assertEqual(views._plain("fe80::1%ether2"), "fe80::1")

    def test_the_address_that_a_connection_speaks_from(self):
        store, asked = stores.Connection.__new__(stores.Connection), []
        store.spoken = {}

        def command(*args, **_):
            asked.append(args)
            return json.dumps([{"dst": args[4], "prefsrc": "10.9.0.1"}])
        with patch.object(stores.network, "command", command):
            for _ in range(2):
                self.assertEqual(store.speaker({"remote-address": "10.9.0.2", "interface": "ether2"}, "red"), "10.9.0.1")
            self.assertIsNone(store.speaker({"remote-address": "10.9.0.0/24"}, "default"))
        self.assertEqual(asked, [("ip", "-j", "route", "get", "10.9.0.2", "vrf", "red", "dev", "ether2")])


class Waiting(unittest.TestCase):
    """Routes that a better one keeps out of the table of Linux."""
    SAID = {"default": {
        "10.5.0.0/24": [
            {"protocol": "bgp", "installed": True, "distance": 200, "nexthops": [
                {"ip": "2.2.2.2", "active": True}, {"ip": "10.9.0.2", "interfaceName": "ether2", "active": True, "resolver": True}]},
            {"protocol": "ospf", "distance": 110, "nexthops": [{"ip": "10.9.0.2", "interfaceName": "ether2", "active": True}]}],
        "10.6.0.0/24": [
            {"protocol": "connected", "installed": True, "distance": 0, "nexthops": [{"interfaceName": "ether3", "active": True}]},
            {"protocol": "ospf", "distance": 110, "nexthops": [{"interfaceName": "ether3", "active": True}]},
            {"protocol": "bgp", "distance": 20, "nexthops": [{"ip": "10.8.0.9"}]}]}}

    def setUp(self):
        with patch.object(views, "_route_snapshot", return_value=self.SAID):
            self.offered = views.offers(None, "ip")

    def test_they_are_listed_with_their_way(self):
        self.assertEqual([(row["dst-address"], row["belongs-to"], row["gateway"], row["immediate-gateway"], row["candidate"], row["active"])
                          for row in views.losing(self.offered)], [
            ("10.5.0.0/24", "ospf", "10.9.0.2", "10.9.0.2%ether2", True, False),
            ("10.6.0.0/24", "bgp", "10.8.0.9", "", False, False)])

    def test_a_router_behind_another_one(self):
        self.assertEqual(views.recursive(self.offered), {("main", "10.5.0.0/24"): {"10.9.0.2%ether2": "2.2.2.2"}})


    def test_a_path_that_bgp_did_not_choose(self):
        paths = [{"bestpath": True, "valid": True, "peerId": "10.9.0.2", "nexthops": [{"ip": "10.9.0.2", "used": True}]},
                 {"valid": True, "peerId": "10.8.0.2", "pathFrom": "external", "nexthops": [{"ip": "10.8.0.2", "used": True}]},
                 {"valid": True, "peerId": "(unspec)", "nexthops": [{"ip": "0.0.0.0", "used": True}]}]
        with patch.object(views, "_route_snapshot", return_value={"default": {"routes": {"10.5.0.0/24": paths}}}):
            row, = views.unchosen(None, "ip", [], lambda table, gateway: "ether3")
        self.assertEqual((row["gateway"], row["immediate-gateway"], row["distance"], row["candidate"]), ("10.8.0.2", "10.8.0.2%ether3", 20, True))

    def table(self, kept, offered=(), addresses=()):
        """/ip route with these routes of the backend, by network and origin."""
        shown = {"dynamic": True, "active": True, "routing-table": "main"}
        backend = SimpleNamespace(rows_for=lambda base: [{".id": f"*{place}", **shown, **row} for place, row in enumerate(kept)])
        with patch.object(menus, "management", return_value=backend), patch.object(menus.Routes, "offered", staticmethod(lambda family: list(offered))), \
                patch.object(routing, "_running", return_value=False), patch.object(net, "command", return_value=json.dumps(list(addresses))), \
                patch.object(net, "load", return_value={"links": {}}), patch("openros_route_check.nobody", return_value=False):
            return {(row["dst-address"], next((key for key in ("bgp", "ospf", "connect", "static") if row.get(key)), "")): row
                    for row in menus.Routes().rows()}

    def test_the_list_has_them_beside_the_active_one(self):
        rows = self.table([
            {"dst-address": "10.5.0.0/24", "gateway": "10.9.0.2", "interface": "ether2", "immediate-gateway": "10.9.0.2%ether2", "belongs-to": "bgp"},
            {"dst-address": "10.6.0.0/24", "interface": "ether3", "immediate-gateway": "ether3", "belongs-to": "kernel", "pref-source": "10.6.0.1"},
            {"dst-address": "9.9.9.9/32", "gateway": "10.9.0.2", "interface": "ether2", "belongs-to": "220", "routing-table": "220"}], self.offered)
        self.assertEqual({key: row["active"] for key, row in rows.items()}, {
            ("10.5.0.0/24", "bgp"): "true", ("10.6.0.0/24", "connect"): "true", ("10.5.0.0/24", "ospf"): "false", ("10.6.0.0/24", "bgp"): "false"})
        self.assertEqual((rows["10.5.0.0/24", "bgp"]["gateway"], rows["10.5.0.0/24", "bgp"]["distance"]), ("2.2.2.2", "200"))
        waits, dead = rows["10.5.0.0/24", "ospf"], rows["10.6.0.0/24", "bgp"]
        self.assertEqual((waits["immediate-gw"], waits["distance"], waits["inactive"]), ("10.9.0.2%ether2", "110", "false"))
        self.assertEqual(("immediate-gw" in dead, dead["inactive"]), (False, "true"))

    def test_an_address_of_its_own_is_a_network(self):
        rows = self.table([], addresses=[
            {"ifname": "lo", "operstate": "UNKNOWN", "addr_info": [{"local": "7.7.7.7", "prefixlen": 32}]},
            {"ifname": "lo1", "operstate": "UP", "addr_info": [{"local": "1.1.1.1", "prefixlen": 32}, {"local": "10.1.0.1", "prefixlen": 24}]},
            {"ifname": "ppp0", "operstate": "UNKNOWN", "addr_info": [{"local": "10.7.0.1", "address": "10.7.0.2", "prefixlen": 32}]}])
        self.assertEqual([(key, row["gateway"], row["local-address"]) for key, row in rows.items()],
                         [(("1.1.1.1/32", "connect"), "lo1", "1.1.1.1%lo1")])

    def test_the_rest_of_a_delegated_prefix_ends_here(self):
        import openros_dhcp6_client as dhcp6
        client, done = dhcp6.Client.__new__(dhcp6.Client), []
        client.rest = "2001:db8::/56"
        with patch.object(dhcp6, "_ip", lambda *args: done.append(args[2:5])):
            client.drop("2001:db8:1::/56", 600)
            client.drop("2001:db8:1::/56", 600)
            client.drop(None)
        self.assertEqual(done, [("del", "blackhole", "2001:db8::/56"), ("replace", "blackhole", "2001:db8:1::/56"),
                                ("replace", "blackhole", "2001:db8:1::/56"), ("del", "blackhole", "2001:db8:1::/56")])


class Neighbors(unittest.TestCase):
    def test_ospf(self):
        row = {"address": "10.9.0.2%ether2", "interface": "ether2", "adjacency": "36s", "timeout": "34s", "ls-retransmits": 0, "ls-requests": 2,
               "dr": "2.2.2.2", "dr-address": "10.9.0.2", "bdr": "0.0.0.0", "state": "Full"}
        with patch.object(windows, "ospf_neighbor_rows", return_value=[row]):
            found, = stores.adjacencies()
        self.assertEqual((found["address"], found["dr"], found["bdr"], found["ls-requests"], found["timeout"]), ("10.9.0.2", "10.9.0.2", "0.0.0.0", 2, "34s"))
        self.assertNotIn("ls-retransmits", found)

    def test_rip_and_pim(self):
        said = [{"ifname": "ether2", "addr_info": [{"local": "10.9.0.1", "prefixlen": 24}, {"local": "fe80::1", "prefixlen": 64}]},
                {"ifname": "ether3", "addr_info": [{"local": "1.1.1.1", "prefixlen": 32}, {"local": "fe80::2", "prefixlen": 64}]}]
        rows = [{"address": "10.9.0.2", "last-update": "13s", "packets-bad": 0, "entries-bad": 1}, {"address": "fe80::9", "last-update": "1s"}]
        with patch.object(stores.network, "command", return_value=json.dumps(said)), \
                patch.object(windows, "rip_neighbor_rows", return_value=rows), \
                patch.object(routing, "read", return_value=[{"rp": "1.1.1.1", "group": "239.1.1.1"}, {"rp": "2.2.2.2", "group": "239.2.2.2"}]):
            first, second = stores.listeners()
            self.assertEqual((first["address"], second["address"], first["entries-bad"]), ("10.9.0.2%ether2", "fe80::9", 1))
            self.assertNotIn("packets-bad", first)
            here, there = stores.joined()
        self.assertEqual((here["rp-local"], here["rp"], here["rpf"], there["rp"]), (True, None, None, "2.2.2.2"))
        self.assertNotIn("rp-local", there)

    def test_ldp(self):
        store = stores.stores()["mpls/ldp/neighbor"]
        wires = {policy.VPLS: [{"remote-peer": "2.2.2.2"}]}
        with patch.object(windows, "configured", return_value=wires):
            found = store.read({".id": "*1", "peer": "2.2.2.2", "transport": "2.2.2.2", "session-state": "operational", "operational": True,
                                "passive": False, "dynamic": True, "send-targeted": True})
        self.assertEqual((found["peer"], found["vpls"], found["operational"], found["path-vector-limit"], found["sending-targeted-hello"]),
                         ("2.2.2.2:0", "true", "true", "0", "true"))
        self.assertNotIn("send-targeted", found)


class Counted(unittest.TestCase):
    def test_who_brings_routes(self):
        data = {**{path: [] for path in policy.SPECS}, policy.ROUTER: [{"name": "o3", "version": 3}, {"name": "o1", "version": 2}],
                policy.RIP_INSTANCE: [{"name": "r1", "disabled": True}], policy.BGP: [{"name": "c1"}]}
        with patch.object(windows, "configured", return_value=data), patch.object(windows, "session_rows", return_value=[Told.ROW]):
            self.assertEqual(stores.owners(), {("ospf", "ipv6", "main"): "o3", ("ospf", "ip", "main"): "o1",
                                               ("bgp", "ip", "main", "10.9.0.2"): ("bgp-IP-10.9.0.2", "c1-1")})

    def test_the_memory_of_the_programs(self):
        said = ("System allocator statistics:\n  Total heap allocated:  > 2GB\n--- qmem libfrr ---\n"
                "Type                          : Current#   Size       Total     Max#  MaxBytes\n"
                "Link Node                     :      312     24        7488      400      9600\n"
                "Stream                        :        4 variable      33120       9     70000\n"
                "Unused thing                  :        0     40           0       1        40\n")
        twice = [{"id": "ldpd", "pid": "1"}, {"id": "ldpd", "pid": "2"}]
        with patch.object(stores, "processes", return_value=twice), patch.object(routing, "_vty", return_value=said):
            rows = stores.memory()
        self.assertEqual([(row["name"], row["objects"], row["object-size"], row["used"], row["_id"]) for row in rows],
                         [("Link Node", "312", "24", "7488", "*1"), ("Stream", "4", None, "33120", "*2")])


class Labels(unittest.TestCase):
    SAID = {"2.2.2.2:7": {"destination": "2.2.2.2", "vcId": 7, "localLabel": 18, "localVcType": "Ethernet", "localGroupID": 0, "localIfMtu": 1500,
                          "remoteLabel": 16, "remoteVcType": "Ethernet", "remoteGroupID": 0, "remoteIfMtu": 1400}}

    def wires(self, side, said):
        with patch.object(routing, "_running", return_value=True), patch.object(routing, "_vty", return_value=json.dumps(said)):
            return stores.wires(side)

    def test_the_labels_of_wires(self):
        near, = self.wires("local", self.SAID)
        self.assertEqual((near["label"], near["pw-fec"], near["inactive"]), ("18", "800005080000000000000007010405DC", False))
        far, = self.wires("remote", self.SAID)
        self.assertEqual((far["label"], far["pw-fec"][-4:]), ("16", f"{1400:04X}"))
        half = {"2.2.2.2:7": {**self.SAID["2.2.2.2:7"], "remoteLabel": "unassigned"}}
        self.assertTrue(self.wires("local", half)[0]["inactive"])
        self.assertEqual(self.wires("remote", half), [])

    def test_the_way_of_a_label_is_one_text(self):
        class Rows:
            def rows_for(self, path):
                return [{".id": "*1", "label": 16, "type": "ldp", "prefix": "2.2.2.2/32", "nexthops": "10.9.0.2", "interface": "ether2", "out-label": out}
                        for out in (None, "0", "19/20")]
        with patch.object(stores, "management", return_value=Rows()), patch.object(stores, "wires", return_value=[]):
            rows = stores.forwarding()
        self.assertEqual([row["nexthops"] for row in rows], [
            f"{{ label={label}; nh=10.9.0.2; interface=ether2 }}" for label in ("impl-null", "expl-null", "19")])
        self.assertEqual((rows[0]["prefix"], rows[0]["ldp"], rows[0]["vpls"]), ("2.2.2.2", True, False))

    def test_one_address_stands_without_its_length(self):
        for given, wanted in (("2.2.2.2/32", "2.2.2.2"), ("10.0.0.0/24", "10.0.0.0/24"), ("fd00::1/128", "fd00::1"), (None, "")):
            with self.subTest(given):
                self.assertEqual(stores.alone(given), wanted)


class Wires(unittest.TestCase):
    """A wire between two routers over an ordinary network."""
    ROW = {".id": "*1", "name": "vw1", "remote-peer": "2.2.2.2", "vpls-id": 7, "mtu": 1500, "disabled": False}
    HOSTS = {"2.2.2.2/32": [(188, "ether2", "10.9.0.2", (), True)]}

    def test_a_next_hop_object_is_one_way(self):
        def route(*attrs, kind=1):
            body = b"".join(struct.pack("=HH", 4 + len(value), key) + value + b"\0" * (-len(value) % 4) for key, value in attrs)
            return struct.pack("=8BI", socket.AF_INET, 32, 0, 0, 254, 188, 0, kind, 0) + body
        where, gateway, device, group = (1, b"\x02\x02\x02\x02"), (5, b"\x0a\x09\x00\x02"), (4, struct.pack("=i", 7)), (30, struct.pack("=I", 126))
        with patch.object(mpls, "_dump", return_value=[route(where, group, gateway, device), route(where, group), route(where, gateway, device),
                                                       route(where, gateway, device, kind=6)]):
            self.assertEqual([single for _, (*_, single) in mpls._routes(socket.AF_INET)], [True, False, True, False])

    def test_what_is_kept_for_a_wire_comes_with_its_device(self):
        config = {"addresses": [["vw1", "10.88.0.1/24"], ["ether2", "10.9.0.1/24"], ["vw1", "fd88::1/64"]], "ports": {}, "routes": [{"interface": "vw1"}],
                  "dhcp": {}, "queues": {"q": {"target": "vw1"}}, "servers": {"vw1": {}}, "address-peers": {}}
        done = []
        with patch.object(net, "load", return_value=config), patch.object(net, "address", lambda *args: done.append(args[:2])), \
                patch.object(net, "settle_routes", lambda c: done.append("routes")), patch.object(net, "shape", lambda q: done.append(q["target"])), \
                patch.object(net, "restart_dns", lambda c: done.append("server")), patch.object(links, "print", lambda *_, **__: None, create=True):
            links.equip("vw1")
        self.assertEqual(done, [("vw1", "10.88.0.1/24"), ("vw1", "fd88::1/64"), "routes", "vw1", "server"])

    def test_an_address_waits_for_the_device(self):
        with patch.object(links, "wires", return_value={"vw9": {}}), patch.object(net, "command", side_effect=ValueError("asked")), \
                patch("openros_pppoe.guard_interface"), patch("openros_vrrp.virtual", return_value=False):
            self.assertEqual(net.address("vw9", "10.88.0.1/24"), ["vw9", "10.88.0.1/24"])
            with self.assertRaisesRegex(ValueError, "asked"):
                net.address("vw8", "10.88.0.1/24")

    def test_its_address_is_listed_meanwhile(self):
        class Rows:
            def rows_for(self, path):
                return [{"interface": "ether2", "address": "10.9.0.1/24"}]

            def address_peers(self):
                return {}

            def addresses_off(self):
                return []
        config = {"addresses": [["vw1", "10.88.0.1/24"], ["vw1", "fd88::1/64"], ["gone", "10.1.0.1/24"]]}
        with patch.object(menus, "management", return_value=Rows()), patch.object(links, "wires", return_value={"vw1": {}}), \
                patch("openros_vrrp.rows", return_value=[]), patch.object(net, "load", return_value=config):
            rows = menus.Addresses.rows(menus.Addresses.__new__(menus.Addresses))
        self.assertEqual([row["_key"] for row in rows], ["ether2 10.9.0.1/24", "vw1 10.88.0.1/24"])

    def transport(self, mtu, table="main", **options):
        """The way to the other end over an interface with this MTU, and what became of the MTU of the wire."""
        def command(*args, **_):
            if "neigh" in args:
                return json.dumps([{"dst": "10.9.0.2", "dev": "ether2", "lladdr": "52:54:00:00:00:02", "state": ["REACHABLE"]}])
            return json.dumps([{"dst": "2.2.2.2", "gateway": "10.9.0.2", "dev": "ether2", "table": table}])
        row = {**self.ROW, "mtu": options.pop("size", 1500)}
        with patch.object(net, "command", command), patch.object(vpls.pw, "_text", lambda dev, key: {"mtu": mtu, "carrier": "1"}[key]):
            dev, mac, stack = vpls._transport(row, "2.2.2.2", "2.2.2.2", {("2.2.2.2", "ether2")}, self.HOSTS, {}, **options)
        self.assertEqual((dev, mac, stack), ("ether2", "52:54:00:00:00:02", []))
        return row["mtu"]

    def test_what_its_monitor_tells(self):
        import openros_engine_vpn as vpn
        row = {"running": True, "remote-label": 19, "local-label": 18, "remote-group": 0, "transport-interface": "ether2",
               "transport-next-hop": "10.9.0.2", "transport-labels": ""}
        for labels, shown in (("", "impl-null"), ("20/21", "20,21")):
            self.assertEqual(vpn.negotiated({**row, "transport-labels": labels}, {})["nexthops"],
                             f"{{ label={shown}; nh=10.9.0.2%ether2; interface=ether2 }}")
        self.assertEqual(vpn.negotiated({"state": "LDP daemon stopped"}, {})["remote-status"], "LDP daemon stopped")
        self.assertEqual(vpn.negotiated(row, {"disabled": "true"}), {})

    def test_the_port_is_as_large_as_the_way_allows(self):
        for mtu, size, wanted in (("1500", 1500, 1482), ("1600", 1500, 1500), ("1500", 1400, 1400)):
            with self.subTest(mtu=mtu, size=size):
                self.assertEqual(self.transport(mtu, size=size, fit=True), wanted)
        for options in ({"mtu": "580", "fit": True}, {"mtu": "1500"}):  # A service of BGP has the size that its peers agreed on.
            with self.subTest(options), self.assertRaisesRegex(vpls.Unavailable, "MTU"):
                self.transport(**options)

    def test_a_policy_of_ipsec_does_not_change_the_way(self):
        self.assertEqual(self.transport("1600", table="220"), 1500)
        with self.assertRaisesRegex(vpls.Unavailable, "not reachable"):
            self.transport("1600", table="77")


if __name__ == "__main__":
    unittest.main()
