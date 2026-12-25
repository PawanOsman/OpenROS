# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""PPP, IPsec, MPLS and OpenFlow windows, and what they added to their menus. No system commands."""
import contextlib
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_access as access  # noqa: E402
import openros_firewall as firewall  # noqa: E402
import openros_ike as ike  # noqa: E402
import openros_ipsec as ipsec  # noqa: E402
import openros_lines as lines  # noqa: E402
import openros_names as names  # noqa: E402
import openros_network as net  # noqa: E402
import openros_dhcp_client as dhcp_client  # noqa: E402
import openros_dns_proxy as dns_proxy  # noqa: E402
import openros_ppp_dns as peer_dns  # noqa: E402
import openros_ppp_options as options  # noqa: E402
import openros_ppp_tunnels as tunnels  # noqa: E402
import openros_provider as provider  # noqa: E402
import openros_sections as sections  # noqa: E402
import openros_winbox_vpn_data as data  # noqa: E402
import openros_winbox_vpn_ipsec as window  # noqa: E402

CLIENT = {"interfaces": "eth5", "user": "alice", "password": "only-a-test-value"}


class LinkNames(unittest.TestCase):
    """The optional interface name of PPPoE clients, PPP clients and PPP servers."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.sys = self.root / "net"
        (self.sys / "eth0").mkdir(parents=True)
        for target, attribute, value in (
                (access, "STATE", self.root / "access.json"), (net, "STATE", self.root / "network.json"),
                (firewall, "STATE", self.root / "firewall.json"), (sections, "STORE", self.root / "sections.json"),
                (provider, "ETC", self.root), (provider, "RUN", self.root), (lines, "SYS", self.sys),
                (lines, "RUN", self.root / "lines"), (lines, "LAST_OFFER", self.root / "offers.json"),
                (access, "_locked", contextlib.nullcontext)):
            self.enterContext(patch.object(target, attribute, value))

    def add(self, **attrs):
        return lines.change(lines.ETHER, "add", {**CLIENT, **attrs})

    def test_an_entry_without_a_name_keeps_its_device_name(self):
        row = self.add()
        self.assertEqual(row.get("name"), None)
        shown = lines.read(lines.ETHER)[0]
        self.assertEqual(shown["name"], "op" + row[".id"][1:].lower())
        self.assertNotIn("name", lines.DB.load()[lines.ETHER][0])
        self.assertNotIn("password", shown)

    def test_a_name_is_checked_like_other_interface_names(self):
        for name in ("a b", "x" * 16, "-x", "a:b", "lo", "all"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.add(name=name)
        with self.assertRaisesRegex(ValueError, "already have interface with name"):
            self.add(name="eth0")
        net.STATE.write_text(json.dumps({"links": {"br7": {"kind": "bridge", "name": "br7"}}}))
        with self.assertRaisesRegex(ValueError, "already have interface with name"):
            self.add(name="br7")
        self.assertEqual(lines.read(lines.ETHER), [])

    def test_a_name_is_used_once_in_all_three_menus(self):
        self.assertEqual(self.add(name="wan-dsl")["name"], "wan-dsl")
        with self.assertRaisesRegex(ValueError, "name of its own"):
            lines.change(lines.IN, "add", {"port": "ttyUSB0", "name": "wan-dsl"})

    def test_a_rename_is_refused_while_a_setting_names_the_interface(self):
        row = self.add(name="wan-dsl")
        with patch.object(net, "check_features"):
            firewall.STATE.write_text(json.dumps({"next_id": 2, "address-list": [], "rules": [
                {".id": "*1", "chain": "forward", "action": "accept", "in-interface": "wan-dsl"}]}))
            with patch.object(firewall, "_load", lambda: json.loads(firewall.STATE.read_text())):
                with self.assertRaisesRegex(ValueError, "name the interface wan-dsl"):
                    lines.change(lines.ETHER, "set", {".id": row[".id"], "name": "dsl2"})
            firewall.STATE.unlink()
            net.STATE.write_text(json.dumps({"addresses": [["wan-dsl", "192.0.2.1/24"]]}))
            with self.assertRaisesRegex(ValueError, "name the interface wan-dsl"):
                lines.change(lines.ETHER, "set", {".id": row[".id"], "name": "dsl2"})
            net.STATE.unlink()
            self.assertEqual(lines.change(lines.ETHER, "set", {".id": row[".id"], "name": "dsl2"})["name"], "dsl2")


class LiveAccounts(unittest.TestCase):
    """PPP accounts of a running PPTP server. The daemon, its sessions and its control channel are stand-ins."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder = self.root / "tunnels/pptp"
        self.folder.mkdir(parents=True)
        self.ended, self.sessions, self.gates = [], [], []
        for target, attribute, value in (
                (access, "STATE", self.root / "access.json"), (provider, "ETC", self.root), (provider, "RUN", self.root),
                (access, "_locked", contextlib.nullcontext), (access, "_ppp_files", lambda *args: {}),
                (tunnels, "RUN", self.root / "tunnels"), (tunnels, "_owned", lambda folder: {"pid": 1}),
                (tunnels.entries, "gate", lambda: self.gates.append(self.users())),
                (tunnels, "_sessions", lambda service: self.sessions),
                (tunnels, "_terminate", lambda service, session: self.ended.append(session["user"])),
                (net, "command", lambda *args, **kwargs: json.dumps(
                    [{"addr_info": [{"local": "192.168.7.1", "prefixlen": 24}]}]))):
            self.enterContext(patch.object(target, attribute, value))
        access.change(access.PROFILE, "add", {"name": "dial", "local-address": "10.9.0.1"})
        self.one = self.account("alice", "10.9.0.10")
        self.two = self.account("bob", "10.9.0.11")
        tables = tunnels.DB.empty()["tables"]
        tables[tunnels.PPTP][0].update({"enabled": True, "legacy-mode": True, "listen-address": "192.168.7.1",
                                        "allowed-addresses": "192.168.7.0/24", "local-address": "10.9.0.1",
                                        "default-profile": "dial"})
        tunnels.DB.path.write_text(json.dumps({"schema": 1, "tables": tables}))
        self.sessions = [{"user": "alice", "session-id": "0" * 16}, {"user": "bob", "session-id": "1" * 16}]

    def account(self, name, address):
        return access.change(access.SECRET, "add", {
            "name": name, "password": "only-a-test-value", "service": "pptp", "profile": "dial",
            "remote-address": address})[".id"]

    def users(self):
        return {line.split()[0]: line.split()[3] for line in (self.folder / "accounts").read_text().splitlines()}

    def stored(self):
        return {row["name"] for row in access._load()["tables"][access.SECRET] if not row["disabled"]}

    def test_a_new_account_can_log_in_and_nobody_is_disconnected(self):
        self.account("carol", "10.9.0.12")
        self.assertEqual(self.users(), {"alice": "10.9.0.10", "bob": "10.9.0.11", "carol": "10.9.0.12"})
        # What stops a user whose interface has no name yet knows the new addresses too.
        self.assertEqual(self.gates[-1], self.users())
        self.assertEqual(self.ended, [])
        self.assertEqual(stat.S_IMODE((self.folder / "accounts").stat().st_mode), 0o600)

    def test_a_changed_disabled_or_removed_account_loses_its_session(self):
        access.change(access.SECRET, "set", {".id": self.one, "remote-address": "10.9.0.20"})
        self.assertEqual((self.users()["alice"], self.ended), ("10.9.0.20", ["alice"]))
        access.change(access.SECRET, "disable", {".id": self.one})
        self.assertEqual((set(self.users()), self.ended), ({"bob"}, ["alice", "alice"]))
        access.change(access.SECRET, "enable", {".id": self.one})
        self.assertEqual((set(self.users()), len(self.ended)), ({"alice", "bob"}, 2))
        access.change(access.SECRET, "remove", {".id": self.two})
        self.assertEqual((set(self.users()), self.ended[-1]), ({"alice"}, "bob"))

    def test_bad_changes_are_refused_before_anything_is_saved(self):
        self.account("carol", "10.9.0.12")
        before = self.users(), self.stored()
        profile = next(r[".id"] for r in access._load()["tables"][access.PROFILE] if r["name"] == "dial")
        for path, attrs, message in (
                (access.PROFILE, {".id": profile, "local-address": "300.1.1.1"}, ""),
                (access.SECRET, {".id": self.one, "remote-address": "192.168.7.1"}, "one of this router"),
                (access.SECRET, {".id": self.one, "remote-address": "10.9.0.11"}, "unique remote-address")):
            with self.subTest(attrs=attrs), self.assertRaisesRegex(ValueError, message):
                access.change(path, "set", attrs)
        self.assertEqual((self.users(), self.stored(), self.ended), (*before, []))

    def test_a_user_can_have_an_address_of_the_network_that_calls_come_from(self):
        access.change(access.SECRET, "set", {".id": self.one, "remote-address": "192.168.7.9"})
        self.assertEqual(self.users()["alice"], "192.168.7.9")

    def test_a_running_server_hears_of_a_changed_profile(self):
        profile, told = next(r[".id"] for r in access._load()["tables"][access.PROFILE] if r["name"] == "dial"), []
        (self.folder / "settings").write_text(json.dumps(tunnels.DB.load()[tunnels.PPTP][0]))
        self.enterContext(patch.object(tunnels, "_owned", lambda folder: {"pid": 1, "secret": "only-a-test-value"}))
        with patch.object(tunnels, "_control", lambda folder, owner, *words: told.append(words)):
            access.change(access.PROFILE, "set", {".id": profile, "dns-server": "10.9.0.53"})
        self.assertEqual((told, self.ended), ([("reload",)], []))
        self.assertIn("10.9.0.53", (self.folder / "config").read_text())
        # One that cannot be told is reported.
        with patch.object(tunnels, "_control", side_effect=ValueError("no answer")), \
                self.assertRaisesRegex(ValueError, "still uses the former profile"):
            access.change(access.PROFILE, "set", {".id": profile, "dns-server": "10.9.0.54"})

    def test_a_server_that_keeps_its_old_accounts_is_reported(self):
        self.account("carol", "10.9.0.12")
        before, write = self.users(), tunnels.storage._write

        def broken(path, data, mode=0o600):
            write(path, data, mode)
            if path.parent == self.folder and b"dave" in data:
                raise OSError("The directory could not be flushed")
        with patch.object(tunnels.storage, "_write", broken):
            with self.assertRaisesRegex(ValueError, "are saved, but the running PPTP server still uses the old ones"):
                self.account("dave", "10.9.0.13")
        self.assertEqual(self.users(), before)
        self.assertIn("dave", self.stored())

    def test_a_removed_user_who_stays_connected_is_reported(self):
        def refused(service, session):
            raise ValueError("The concentrator rejected the session disconnect")
        with patch.object(tunnels, "_terminate", refused):
            with self.assertRaisesRegex(ValueError, "bob is still connected over PPTP"):
                access.change(access.SECRET, "remove", {".id": self.two})
        self.assertNotIn("bob", self.users())
        self.assertNotIn("bob", self.stored())

    def test_a_binding_blocks_its_user_or_changes_nothing(self):
        path = "interface/pptp-server"
        self.account("carol", "10.9.0.12")
        bound = tunnels.change(path, "add", {"name": "in-bob", "user": "bob"})[".id"]
        with patch.object(tunnels, "_terminate", side_effect=ValueError("rejected")):
            with self.assertRaisesRegex(ValueError, "Nothing was changed: bob is still connected"):
                tunnels.change(path, "disable", {".id": bound})
        self.assertIn("bob", self.users())
        self.assertFalse(tunnels.DB.load()[path][0]["disabled"])
        tunnels.change(path, "disable", {".id": bound})
        self.assertEqual((set(self.users()), self.ended), ({"alice", "carol"}, ["bob"]))


class BuiltInProfiles(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for target, attribute, value in ((access, "STATE", self.root / "access.json"), (provider, "ETC", self.root),
                                         (provider, "RUN", self.root), (access, "_locked", contextlib.nullcontext),
                                         (access, "_ppp_files", lambda *args: {})):
            self.enterContext(patch.object(target, attribute, value))

    def names(self):
        return [row["name"] for row in access._load()["tables"][access.PROFILE]]

    def older(self, *profiles):
        saved = access._initial()
        saved["tables"][access.PROFILE] = [{".id": "*1", "name": "default"}, *(
            {".id": f"*{n:X}", "name": name, **more} for n, (name, more) in enumerate(profiles, 33))]
        saved["next"] = 64
        access.STATE.write_text(json.dumps(saved))
        access.STATE.chmod(0o600)

    def test_settings_of_an_older_version_get_the_second_one(self):
        self.older(("office", {}))
        self.assertEqual(self.names(), ["default", "default-encryption", "office"])
        rows = access._load()["tables"][access.PROFILE]
        self.assertEqual(len({row[".id"] for row in rows}), 3)
        self.assertEqual(rows[2][".id"], "*21")

    def test_an_own_profile_of_that_name_keeps_its_settings(self):
        self.older(("default-encryption", {"idle-timeout": 300}))
        self.assertEqual([(row["name"], row.get("idle-timeout")) for row in access._load()["tables"][access.PROFILE]],
                         [("default", None), ("default-encryption", 300)])

    def test_they_can_be_changed_but_not_removed_or_renamed(self):
        for row in access._load()["tables"][access.PROFILE]:
            ident = {".id": row[".id"]}
            with self.assertRaisesRegex(ValueError, "built-in"):
                access.change(access.PROFILE, "remove", ident)
            with self.assertRaisesRegex(ValueError, "built-in"):
                access.change(access.PROFILE, "set", {**ident, "name": "other"})
            access.change(access.PROFILE, "set", {**ident, "name": row["name"], "comment": "office"})
        self.assertEqual(self.names(), ["default", "default-encryption"])

    def test_the_window_refers_to_them_by_fixed_numbers(self):
        access.change(access.PROFILE, "add", {"name": "office"})
        rows = [access._public(access.PROFILE, row) for row in access._load()["tables"][access.PROFILE]]
        with patch.object(data, "call", lambda menu: rows):
            shown = [(row["name"], row[".id"], row["default"], row["use-encryption"]) for row in data.profiles()]
        self.assertEqual(shown[:2], [("default", "*0", True, "default"), ("default-encryption", "*FFFFFFFE", True, "yes")])
        self.assertEqual(shown[2][1:], (rows[2][".id"], False, "default"))

    def test_segments_of_every_ppp_link_are_limited_to_the_route(self):
        with patch.object(net, "command") as command:
            options.limit_segments()
        text = command.call_args.kwargs["stdin"]
        self.assertEqual(command.call_args.args, ("nft", "-f", "-"))
        for direction in ("oif", "iif"):
            self.assertIn(f"meta {direction}type ppp tcp flags & (syn|rst) == syn tcp option maxseg size set rt mtu", text)

    def test_numbers_of_a_new_link_do_not_change_a_saved_one(self):
        old = {**tunnels.DB.empty()["tables"][tunnels.PPTP][0], "max-mtu": 1400, "keepalive-timeout": 15}
        tables = tunnels.DB.empty()["tables"]
        self.assertEqual((tables[tunnels.PPTP][0]["max-mtu"], tables[tunnels.PPTP][0]["keepalive-timeout"]), (1450, 30))
        tables[tunnels.PPTP] = [old]
        tunnels.DB.path.write_text(json.dumps({"schema": 1, "tables": tables}))
        self.assertEqual(tunnels.DB.load()[tunnels.PPTP], [old])


class PeerServers(unittest.TestCase):
    """DNS servers of the router's own PPP links."""

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.links = {"wan-dsl": 7, "ppp-lte": 8}
        self.enterContext(patch.object(peer_dns, "FOLDER", root / "dns"))
        self.enterContext(patch.object(peer_dns.socket, "if_nametoindex", self.index))
        # The servers of a mobile modem come from a fixed path in /run.
        self.enterContext(patch.object(dns_proxy, "Path", lambda path: root / Path(path).name))
        self.plan = {"dynamic": False, "servers": [], "explicit": False}

    def index(self, name):
        if name not in self.links:
            raise OSError("no such device")
        return self.links[name]

    def up(self, dev, **env):
        with patch.dict(peer_dns.os.environ, env, clear=True):
            peer_dns.publish(dev)

    def test_servers_are_used_while_the_link_is_up(self):
        self.up("wan-dsl", DNS1="192.0.2.1", DNS2="198.51.100.1")
        self.up("ppp-lte", DNS1="203.0.113.5", DNS2="192.0.2.1")
        self.assertEqual(peer_dns.servers(), ["203.0.113.5", "192.0.2.1", "198.51.100.1"])
        self.assertEqual(set(dns_proxy._servers(self.plan)), set(peer_dns.servers()))
        self.assertEqual((peer_dns.FOLDER / "wan-dsl").stat().st_mode & 0o777, 0o644)
        peer_dns.withdraw("ppp-lte")
        self.assertEqual(peer_dns.servers(), ["192.0.2.1", "198.51.100.1"])

    def test_a_link_that_died_or_came_back_lends_no_servers(self):
        self.up("wan-dsl", DNS1="192.0.2.1")
        self.links["wan-dsl"] = 9
        self.assertEqual(peer_dns.servers(), [])
        del self.links["wan-dsl"]
        self.assertEqual(peer_dns.servers(), [])

    def test_only_unicast_servers_are_taken(self):
        for value in ("127.0.0.1", "0.0.0.0", "224.0.0.1", "169.254.1.1", "255.255.255.255", "192.0.2.1 x", "fe80::1", ""):
            with self.subTest(value=value):
                self.up("wan-dsl", DNS1="192.0.2.1")
                self.up("wan-dsl", DNS1=value)
                self.assertEqual(peer_dns.servers(), [])
        self.up("wan-dsl", DNS1="192.0.2.1")
        for content in ("7 127.0.0.1", "7 junk", "seven 192.0.2.1", "7", ""):
            with self.subTest(content=content):
                (peer_dns.FOLDER / "wan-dsl").write_text(content)
                self.assertEqual(peer_dns.servers(), [])

    def test_the_servers_are_listed_but_not_kept_with_the_leases(self):
        self.up("wan-dsl", DNS1="192.0.2.1")
        config = {"dns": {"servers": ["198.51.100.9"]}}
        with patch.object(dhcp_client, "_peers", return_value=[]), \
                patch.object(dhcp_client, "PEER_DNS", peer_dns.FOLDER.parent / "peers"):
            self.assertEqual(dhcp_client.dynamic_dns(config), ["192.0.2.1"])
            dhcp_client._write_dns(config)
            self.assertEqual(dhcp_client.PEER_DNS.read_text(), "nameserver 198.51.100.9\n")



class Tunnels(unittest.TestCase):
    """IPsec settings and what strongSwan is given. No daemon runs."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        run = self.root / "run"
        self.applied = []
        for target, attribute, value in (
                (ipsec, "RUN", run), (ipsec, "CONFIG", run / "swanctl.conf"), (ipsec, "STATE", self.root / "ipsec.json"),
                (names, "FILE", self.root / "names.json"), (names, "TROUBLE", self.root / "trouble.json"),
                (ipsec, "CERTS", self.root / "certs"), (ike, "RUN", run), (ike, "OWNER", run / "owner"),
                (ike, "VICI", run / "vici"), (ike, "apply", lambda *args: self.applied.append(args))):
            self.enterContext(patch.object(target, attribute, value))

    def add(self, path, **attrs):
        return ipsec.change(path, "add", {key.replace("_", "-"): value for key, value in attrs.items()})

    def peer(self, name="far", address="192.0.2.2", **attrs):
        peer = self.add(ipsec.PEER, name=name, address=address, **attrs)
        self.add(ipsec.IDENTITY, peer=name, secret=(name + "-test-value-").ljust(40, "x"))
        return peer

    def policy(self, peer="far", src="10.1.0.0/24", dst="10.2.0.0/24", tunnel=True, **attrs):
        return self.add(ipsec.POLICY, peer=peer, src_address=src, dst_address=dst, tunnel=tunnel, **attrs)

    def config(self):
        return ipsec.CONFIG.read_text()

    def test_a_peer_connects_once_it_has_an_identity_and_a_policy(self):
        def status():
            return ipsec.read(ipsec.PEER)[0]["status"]
        self.add(ipsec.PEER, name="far", address="192.0.2.2/32")
        self.assertEqual((status(), self.applied[-1][1]), ("waiting for identity", False))
        self.add(ipsec.IDENTITY, peer="far", secret="x" * 40)
        self.assertEqual((status(), self.applied[-1][1]), ("waiting for policy", False))
        row = self.policy()
        self.assertEqual((status(), self.applied[-1][1]), ("service stopped", True))
        self.assertIn("remote_addrs = 192.0.2.2\n", self.config())
        self.assertIn(f"reqid = {ike.reqid(row)}\n", self.config())
        self.assertNotIn("secret", ipsec.read(ipsec.IDENTITY)[0])

    def test_traffic_of_an_enabled_policy_is_guarded_before_the_peer_can_connect(self):
        self.add(ipsec.PEER, name="far", address="192.0.2.2")
        row = self.policy()
        guards, connect, *_ = self.applied[-1]
        self.assertEqual(([guard[".id"] for guard in guards], connect), ([row[".id"]], False))
        ipsec.change(ipsec.POLICY, "disable", {".id": row[".id"]})
        self.assertEqual(self.applied[-1][0], [])

    def test_an_edit_that_changes_no_tunnel_leaves_the_daemon_alone(self):
        self.peer()
        row = self.policy()
        ipsec.change(ipsec.POLICY, "set", {".id": row[".id"], "comment": "to the branch"})
        self.assertEqual(self.applied[-1][1:3], (True, False))
        ipsec.change(ipsec.POLICY, "set", {".id": row[".id"], "dst-address": "10.3.0.0/24"})
        self.assertEqual(self.applied[-1][1:3], (True, True))

    def ended(self, change):
        """The connections of the peer far that a change ends."""
        name = ipsec._name(next(row for row in ipsec.read(ipsec.PEER) if row["name"] in ("far", "away")))
        closed = []
        with patch.object(ipsec, "_sessions", return_value={7: {"name": name}, 8: {"name": "openros-00000000"}}), \
                patch.object(ipsec, "_close", closed.extend):
            change()
        return closed

    def test_a_connection_ends_with_what_it_stands_for(self):
        # strongSwan leaves a connection alone that the other end started.
        peer = self.peer(passive=True)
        policy, identity = self.policy(), ipsec.read(ipsec.IDENTITY)[0]
        def edit(path, row, verb="set", **attrs):
            return lambda: ipsec.change(path, verb, {".id": row[".id"], **{key.replace("_", "-"): value for key, value in attrs.items()}})
        for change in (edit(ipsec.PEER, peer, comment="x"), edit(ipsec.PEER, peer, name="away"), edit(ipsec.POLICY, policy, comment="x"),
                       lambda: self.policy("away", src="10.3.0.0/24", dst="10.4.0.0/24")):
            self.assertEqual(self.ended(change), [])
        for change in (edit(ipsec.IDENTITY, identity, secret="another-test-value-".ljust(40, "y")),
                       edit(ipsec.POLICY, policy, dst_address="10.5.0.0/24"), edit(ipsec.POLICY, policy, "disable"),
                       edit(ipsec.PEER, peer, "disable")):
            self.assertEqual(self.ended(change), [7])
        # A peer that is off has no connection to end.
        self.assertEqual(self.ended(edit(ipsec.PEER, peer, "enable")), [])
        self.assertEqual(self.ended(edit(ipsec.IDENTITY, identity, "remove")), [7])

    def point(self, **found):
        """Give names of peers an address, and tell the tunnels as the scheduler does."""
        names._save(names.FILE, {name + ".lab/0": {"now": address} for name, address in found.items()})
        with patch.object(ipsec, "_sessions", lambda: {}):
            ipsec.follow()

    def held(self):
        return {row["name"]: row.get("held", "") for row in ipsec.read(ipsec.PEER)}

    def test_a_peer_with_a_name_accepts_nobody_until_it_has_an_address(self):
        self.peer(address="far.lab")
        self.policy()
        self.assertEqual(self.held(), {"far": "the address of far.lab is not known yet"})
        self.assertNotIn("remote_addrs", self.config())
        # The traffic of its policy does not leave in the clear while it waits.
        self.assertEqual(len(self.applied[-1][0]), 1)
        self.assertEqual(ipsec.read(ipsec.PEER)[0]["address"], "far.lab")

    def test_a_peer_with_a_name_has_to_show_the_address_that_the_name_has_now(self):
        self.peer(address="far.lab")
        self.policy()
        for address, before in (("192.0.2.2", "192.0.2.3"), ("192.0.2.3", "192.0.2.2")):
            self.point(far=address)
            config = self.config()
            self.assertEqual(self.held(), {"far": ""})
            self.assertIn(f"remote_addrs = {address}\n", config)
            # Both the remote side and its secret are for this identity only.
            self.assertGreaterEqual(config.count(f"= {address}\n"), 3)
            self.assertNotIn(before, config)
            self.assertNotIn("%any", config.partition("remote {")[2].partition("}")[0])

    def test_a_name_cannot_take_the_address_of_another_peer(self):
        self.peer("other", "192.0.2.3")
        self.peer(address="far.lab")
        self.policy("other", dst="10.3.0.0/24")
        self.policy()
        self.point(far="192.0.2.3")
        self.assertEqual(self.held(), {"other": "", "far": "the address 192.0.2.3 of far.lab belongs to another peer"})
        self.assertEqual(self.config().count("remote_addrs = "), 1)
        self.point(far="192.0.2.2")
        self.assertEqual(self.held(), {"other": "", "far": ""})

    def test_connections_to_a_former_address_end(self):
        self.peer(address="far.lab")
        self.policy()
        self.point(far="192.0.2.2")
        closed, name = [], ipsec._name(ipsec.read(ipsec.PEER)[0])
        with patch.object(ipsec, "_sessions", lambda: {3: {"name": name, "remote-host": "192.0.2.2"}}), \
                patch.object(ipsec, "_close", lambda stale: closed.append(sorted(stale))):
            ipsec.follow()
            names._save(names.FILE, {"far.lab/0": {"now": "192.0.2.3", "other": "192.0.2.2"}})
            ipsec.follow()
        self.assertEqual(closed, [[], [3]])

    def test_a_tunnel_that_moves_is_protected_at_both_addresses(self):
        item = {"secret": "x" * 40, "remote": "peer.lab", "protocols": ["gre"], "port": "any", "local": "192.0.2.1", "family": 4}
        ipsec.tunnels("ip", {"gre1": item})
        self.assertFalse(ipsec.covers("ip", "gre1"))
        ends = []
        for entry in ({"now": "192.0.2.2"}, {"now": "192.0.2.2", "other": "192.0.2.3"}, {"now": "192.0.2.3", "other": "192.0.2.2"},
                      {"now": "192.0.2.3"}):
            names._save(names.FILE, {"peer.lab/4": entry})
            with patch.object(ipsec, "_sessions", lambda: {}):
                ipsec.follow()
            ends.append(sorted(str(guard["remote"]) for guard in self.applied[-1][0]))
            self.assertTrue(ipsec.covers("ip", "gre1"))
            self.assertEqual(self.config().count("remote_addrs = "), 1)
        self.assertEqual(ends, [["192.0.2.2/32"], ["192.0.2.2/32", "192.0.2.3/32"], ["192.0.2.2/32", "192.0.2.3/32"], ["192.0.2.3/32"]])

    def test_policies_that_share_traffic_are_refused(self):
        self.peer()
        self.peer("other", "192.0.2.3")
        self.policy(protocol="udp", dst_port="1701", src_port="1701")
        self.policy("other", protocol="tcp")
        for attrs in ({}, {"protocol": "udp"}, {"dst": "10.2.0.128/25", "protocol": "tcp"}):
            with self.subTest(attrs=attrs), self.assertRaisesRegex(ValueError, "conflict"):
                self.policy("other", **attrs)
        self.policy("other", protocol="udp", dst_port="53")

    def test_a_policy_without_a_tunnel_is_for_the_endpoints_only(self):
        self.peer(local_address="192.0.2.1")
        for src, dst in (("10.1.0.0/24", "10.2.0.0/24"), ("192.0.2.1/32", "192.0.2.9/32"), ("192.0.2.7/32", "192.0.2.2/32")):
            with self.subTest(src=src, dst=dst), self.assertRaisesRegex(ValueError, "tunnel=yes"):
                self.policy(src=src, dst=dst, tunnel=False)
        self.policy(src="192.0.2.1/32", dst="192.0.2.2/32", tunnel=False)
        self.assertIn("mode = transport", self.config())
        self.assertEqual([str(end) for end in self.applied[-1][0][0]["carrier"]], ["192.0.2.1", "192.0.2.2"])

    def test_algorithms(self):
        proposal = {"encr-algorithms": "aes-128-cbc,aes-256-gcm", "auth-algorithms": "sha512", "pfs-group": "ecp384"}
        self.assertEqual(ipsec._esp(proposal), "aes256gcm16-ecp384, aes128-sha512-ecp384")
        self.assertEqual(ipsec._esp({**proposal, "encr-algorithms": "aes-128-gcm", "pfs-group": "none"}), "aes128gcm16")
        for path, attrs, message in (
                (ipsec.PROPOSAL, {"encr_algorithms": "3des"}, "3des is not secure"),
                (ipsec.PROPOSAL, {"auth_algorithms": "md5"}, "md5 is not secure"),
                (ipsec.PROPOSAL, {"encr_algorithms": "aes-128-cbc", "auth_algorithms": ""}, "all but GCM"),
                (ipsec.PROFILE, {"dh_group": "modp2048,modp1024"}, "modp1024 is not secure"),
                (ipsec.PROFILE, {"hash_algorithms": "sha256,sha512"}, "choose one"),
                (ipsec.PEER, {"address": "192.0.2.2", "exchange_mode": "aggressive"}, "Aggressive mode")):
            with self.subTest(attrs=attrs), self.assertRaisesRegex(ValueError, message):
                self.add(path, name="bad", **attrs)

    def test_nothing_but_checked_text_reaches_the_configuration(self):
        for value in ("192.0.2.2}\nx {", "a b.example", "$(id).example", "192.0.2.0/24", "%any", "192.0.2.300", "a..b.example"):
            with self.subTest(address=value), self.assertRaises(ValueError):
                self.add(ipsec.PEER, name="far", address=value)
        self.add(ipsec.PEER, name="far", address="vpn.example.net")
        names.FILE.write_text(json.dumps({"vpn.example.net/0": {"now": "192.0.2.2"}}))
        for value in ("fqdn:a b.example", "user-fqdn:a}b@example.net", "key-id:", "%any", "ignore", "x\n.example"):
            with self.subTest(identity=value), self.assertRaises(ValueError):
                self.add(ipsec.IDENTITY, peer="far", secret="x" * 40, my_id=value)
        self.add(ipsec.IDENTITY, peer="far", secret="x" * 40, my_id="key-id:}\"#", remote_id="user-fqdn:a@example.net")
        self.policy()
        self.assertIn("id = @#7d2223\n", self.config())
        self.assertIn("id = a@example.net\n", self.config())

    def test_a_default_entry_stays_and_a_used_one_is_not_removed(self):
        self.peer()
        for path, ident, message in ((ipsec.PROFILE, "*00000001", "cannot be removed"),
                                     (ipsec.PEER, ipsec.read(ipsec.PEER)[0][".id"], "in use")):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, message):
                ipsec.change(path, "remove", {".id": ident})
        with self.assertRaisesRegex(ValueError, "keeps its name"):
            ipsec.change(ipsec.PROPOSAL, "set", {".id": "*00000002", "name": "other"})

    def test_a_template_sets_the_limits_of_its_group(self):
        self.add(ipsec.GROUP, name="branches")
        self.add(ipsec.POLICY, template=True, group="branches", src_address="10.1.0.0/16")
        self.assertEqual([(row["group"], row["src-address"]) for row in ipsec.read(ipsec.POLICY)],
                         [("default", "::/0"), ("branches", "10.1.0.0/16")])
        self.peer()
        ipsec.change(ipsec.IDENTITY, "set", {".id": ipsec.read(ipsec.IDENTITY)[0][".id"], "policy-template-group": "branches"})
        self.policy()
        with self.assertRaisesRegex(ValueError, "No enabled template of the policy group branches"):
            self.policy(src="10.7.0.0/24", dst="10.8.0.0/24")

    def test_settings_of_an_older_version(self):
        """A peer held its one policy itself, and the service was off until it was switched on."""
        old = {"schema": 1, "tables": {
            ipsec.PROFILE: [{".id": "*0000000A", "name": "p", "hash-algorithms": "sha256", "prf-algorithms": "sha256",
                             "encryption-algorithm": "aes-256", "dh-group": "ecp256", "lifetime": "8h", "dpd-interval": "30s"}],
            ipsec.PROPOSAL: [{".id": "*0000000B", "name": "q", "encr-algorithms": "aes-256-gcm", "pfs-group": "ecp256",
                              "lifetime": "1h", "disabled": False}],
            ipsec.PEER: [{".id": "*0000000C", "name": "far", "address": "192.0.2.2", "local-address": "192.0.2.1",
                          "profile": "p", "proposal": "q", "local-ts": "10.1.0.0/24", "remote-ts": "10.2.0.0/24",
                          "disabled": False}],
            ipsec.IDENTITY: [{".id": "*0000000D", "peer": "far", "secret": "x" * 40, "disabled": False}]}}
        ipsec.STATE.write_text(json.dumps(old))
        ipsec.validate_settings(old)
        self.assertIn("local-ts", old["tables"][ipsec.PEER][0])
        self.assertFalse(ipsec.read(ipsec.SETTINGS)[0]["enabled"])
        policy = ipsec.read(ipsec.POLICY)[1]
        self.assertEqual([policy[key] for key in ("peer", "src-address", "dst-address", "proposal", "tunnel")],
                         ["far", "10.1.0.0/24", "10.2.0.0/24", "q", True])
        ipsec.STATE.write_text(json.dumps({**old, "enabled": True}))
        self.assertTrue(ipsec.read(ipsec.SETTINGS)[0]["enabled"])

    def test_messages_to_the_daemon(self):
        message = {"ike": "a", "list": ["x", "\u00fc"], "child": {"empty": "", "deep": {"n": "1"}}, "last": "z" * 300}
        self.assertEqual(ike._unpack(ike._pack(message)), message)
        for data in (b"\3\5ab", b"\2", b"\5\0\1a", b"\x09", ike._pack(message)[:-1]):
            with self.subTest(data=data[:8]), self.assertRaises(ValueError):
                ike._unpack(data)

    def test_guard_terms(self):
        self.peer()
        self.policy(protocol="udp", dst_port="53")
        guard = self.applied[-1][0][0]
        self.assertEqual(ike._match(guard, True), "ip saddr 10.1.0.0/24 ip daddr 10.2.0.0/24 meta l4proto 17 th dport 53")
        self.assertEqual(ike._match(guard, False), "ip saddr 10.2.0.0/24 ip daddr 10.1.0.0/24 meta l4proto 17 th sport 53")


class Forms(unittest.TestCase):
    """What the PPP and IPsec windows do with a form before a menu sees it."""

    def test_a_value_without_a_choice_is_taken_or_refused(self):
        rules = {"mrru": ("disabled", "1600"), "tie-breaker": ("",)}
        attrs = {"mrru": "1600", "name": "x"}
        data.settle(attrs, rules, "add")
        self.assertEqual(attrs, {"name": "x"})
        for given, message in (({"mrru": "1600"}, "always disabled"), ({"tie-breaker": "1"}, "not available")):
            with self.subTest(given=given), self.assertRaisesRegex(ValueError, message):
                data.settle(dict(given), rules, "set")

    def menu(self, *refusals):
        """A menu that refuses the given commands once each, and the commands that it got."""
        calls, left = [], list(refusals)

        def call(menu, verb="print", attrs=None):
            calls.append(verb)
            if left and left[0][0] == verb:
                raise ValueError(left.pop(0)[1])
            return {".id": "*1", **(attrs or {})}
        self.enterContext(patch.object(data, "call", call))
        return calls

    def test_a_running_link_is_off_only_while_it_is_edited(self):
        row = {".id": "*1", "disabled": False}
        calls = self.menu(("set", "Disable the client first"))
        data.saver("x/y")("set", {"mtu": "1400"}, row)
        self.assertEqual(calls, ["set", "disable", "set", "enable"])

    def test_a_wrong_value_does_not_interrupt_the_link(self):
        calls = self.menu(("set", "MTU out of range"))
        with self.assertRaisesRegex(ValueError, "out of range"):
            data.saver("x/y")("set", {"mtu": "1"}, {".id": "*1", "disabled": False})
        self.assertEqual(calls, ["set"])

    def test_the_link_comes_back_after_a_refused_edit(self):
        calls = self.menu(("set", "Disable the client first"), ("set", "no such profile"))
        with self.assertRaisesRegex(ValueError, "no such profile"):
            data.saver("x/y")("set", {"profile": "z"}, {".id": "*1", "disabled": False})
        self.assertEqual(calls, ["set", "disable", "set", "enable"])

    def test_an_entry_that_cannot_start_is_not_left_behind(self):
        calls = self.menu(("enable", "no route"))
        with self.assertRaisesRegex(ValueError, "Add it disabled"):
            data.saver("x/y")("add", {"name": "a"}, None)
        self.assertEqual(calls, ["add", "enable", "remove"])

    def test_a_client_file(self):
        attrs, blocks, ignored = data.ovpn_profile(
            "client\nremote vpn.example.test 1195 udp4\nremote other 1\ndev tun\ncipher AES-256-GCM\nauth SHA256\n"
            "tls-version-min 1.3\nredirect-gateway def1\nfrobnicate 1 # note\n<ca>\nPEM\n</ca>\n")
        self.assertEqual(attrs, {"connect-to": "vpn.example.test", "port": "1195", "protocol": "udp", "mode": "ip", "cipher": "aes256-gcm",
                                 "auth": "sha256", "tls-version": "only-1.3", "add-default-route": "true",
                                 "don-t-add-pushed-routes-route-nopull": "false"})
        self.assertEqual((blocks["ca"].strip(), ignored), ("PEM", ["frobnicate"]))

    def test_a_client_file_that_needs_more_is_refused(self):
        for text, message in (("client\n", "no server"), ("remote a\n<tls-crypt>\nx\n</tls-crypt>\n", "tls-crypt"),
                              ("remote a\ntls-auth ta.key 1\n", "tls-auth")):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, message):
                data.ovpn_profile(text)

    def test_a_policy_template_takes_what_an_untouched_form_holds(self):
        kept = {"template": "true", "group": "g", "src-address": "10.0.0.0/8", "disabled": "true", "comment": "x"}
        attrs = {**kept, "action": "encrypt", "src-port": "0", "tunnel": "false"}
        window.policy(attrs, None)
        self.assertEqual(attrs, kept)
        with self.assertRaisesRegex(ValueError, "no action"):
            window.policy({"template": "true", "action": "discard"}, None)

    def test_the_hidden_panes_of_an_identity_are_left_out(self):
        attrs = {"auth-method": "pre-shared-key", "secret": "only-a-test-value", "key": "k", "certificate": "none", "_my-id-kind": "fqdn",
                 "_my-id-name": "a.test"}
        window.identity(attrs, None)
        self.assertEqual(attrs, {"secret": "only-a-test-value", "my-id": "fqdn:a.test"})
        for bad, message in (({"auth-method": "eap"}, "not available"), ({"auth-method": "pre-shared-key"}, "Enter the pre-shared key"),
                             ({"auth-method": "pre-shared-key", "secret": "x", "_remote-id-kind": "ignore"}, "always checked")):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                window.identity(dict(bad), None)

    def test_a_known_secret_need_not_be_entered_again(self):
        attrs = {"comment": "x"}
        window.identity(attrs, {"auth-method": "pre-shared-key", "has-secret": True})
        self.assertEqual(attrs, {"comment": "x"})

    def test_an_identity_as_the_window_shows_it(self):
        for stored, kind, name, address in (("", "auto", None, None), ("fqdn:a.test", "fqdn", "a.test", None),
                                            ("address:10.0.0.1", "address", None, "10.0.0.1"), ("10.0.0.1", "address", None, "10.0.0.1")):
            with self.subTest(stored=stored):
                self.assertEqual([window.shown_id("my-id", part)["read"]({"my-id": stored}) for part in ("kind", "name", "address")],
                                 [kind, name, address])


if __name__ == "__main__":
    unittest.main()
