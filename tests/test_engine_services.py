# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The stores of the address, certificate, hotspot and login services over a backend with fixed rows, the DHCP relay, the
questions of the setup commands, and the signing of a request."""
import copy
from contextlib import nullcontext
from datetime import datetime, timezone
import ipaddress as ip
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import sandbox  # noqa: E402,F401
import openros_certificates as certificates
import openros_crl as crl
import openros_dhcp_relay as relay
import openros_dialogue as dialogue
import openros_engine as engine
import openros_engine_sections as sections
import openros_engine_services as services
import openros_hotspot as hotspot
import openros_management as management
import openros_subscriber as subscriber
import openros_winbox_services_windows as windows

UM = "user-manager"


class Router(unittest.TestCase):
    """rows: what the backend lists. A change is noted, and an item that is added or set is listed from then on."""
    rows = {}

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.tables = {menu: [dict(row) for row in rows] for menu, rows in self.rows.items()}
        self.changes, model = [], copy.deepcopy(engine.menus())
        for where, name, value in ((management, "rows_for", lambda menu: [dict(row) for row in self.tables.get(menu, [])]),
                                   (management, "change", self.change), (management, "execute", self.refuse)):
            self.enterContext(patch.object(where, name, value))
        for where in (engine, sections, sys.modules["openros_engine_system"]):
            self.enterContext(patch.object(where, "menus", return_value=model))
        self.machine = engine.Engine(services.stores(), path=self.folder / "engine.json", version="RouterOS 7.24.8")

    def refuse(self, *_):
        raise AssertionError("a store must not go through the console again")

    def change(self, menu, verb, attrs):
        self.changes.append((verb, dict(attrs)))
        rows, attrs = self.tables.setdefault(menu, []), dict(attrs)
        if verb == "add":
            rows.append({".id": f"*{len(rows) + 1:X}", **attrs})
            return {".id": rows[-1][".id"]}
        row = next((row for row in rows if row.get(".id") == attrs.get(".id")), None)
        if verb == "set":
            (row or rows[0]).update(attrs)
        elif verb == "remove":
            rows.remove(row)
        return None

    def line(self, text):
        """A line of the console: the menu, a space, and the command with its arguments."""
        menu, *words = text.split(" ")
        return self.machine.command([*menu.split("/"), *words])

    def text(self, line):
        return " ".join(str(self.line(line)).split())


class UserManager(Router):
    rows = {UM + "/limitation": [], UM + "/profile": [], UM + "/user": [], UM + "/user/group": [
                {".id": "*1", "name": "default", "outer-auths": "pap", "inner-auths": "ttls-pap", "attributes": "", "default": True}]}

    def test_the_two_ends_of_a_limit_are_one_value_of_the_backend(self):
        self.line(UM + "/limitation add name=ten download-limit=10000000000 rate-limit-rx=10M rate-limit-tx=20M uptime-limit=1d")
        made = self.changes[-1][1]
        self.assertEqual((made["download-upload-limit"], made["rx-tx-rate-limit"], made["session-limit"]), ("10000000000/0", "10M/20M", "86400"))
        # The other end stays as it was.
        self.line(UM + "/limitation set 0 rate-limit-tx=30M")
        self.assertEqual(self.changes[-1][1], {".id": "*1", "rx-tx-rate-limit": "10M/30M"})
        shown = self.text(UM + "/limitation print detail")
        self.assertIn("download-limit=10000000000B upload-limit=0B", shown)
        self.assertIn("rate-limit-rx=10000000B rate-limit-tx=30000000B", shown)

    def test_a_moment_goes_to_the_backend_in_utc(self):
        attrs = services.limitation_write({"name": "a", "reset-counters-start-time": "2026-01-31 08:00:00"}, "add")
        value = attrs["reset-counters-start-time"]
        self.assertRegex(value, r"^2026-01-3[01]T[0-9:]{8}Z$")
        # The backend takes it, and it is the same moment when it comes back, also without the letter of older settings.
        subscriber.period({"reset-counters-interval": "monthly", "reset-counters-start-time": value}, 1_800_000_000)
        for stored in (value, value.rstrip("Z")):
            self.assertEqual(services.limitation({"name": "a", "reset-counters-start-time": stored})["reset-counters-start-time"],
                             "2026-01-31 08:00:00")
        with self.assertRaisesRegex(engine.EngineError, "is a moment such as"):
            services.limitation_write({"reset-counters-start-time": "soon"}, "set")

    def test_a_profile_is_shown_to_users_under_its_own_name(self):
        self.line(UM + "/profile add name=Gold validity=30d starts-when=first-auth")
        made = self.changes[-1][1]
        self.assertEqual((made["name-for-users"], made["validity"], made["starts-when"]), ("Gold", "2592000", "first-accounting"))
        self.assertIn('name="Gold" validity=4w2d name-for-users="Gold" starts-when=first-auth', self.text(UM + "/profile print detail"))

    def test_the_hours_and_days_of_a_limit(self):
        row = {"from-time": "08:00", "till-time": "17:30", "weekdays": "fri,mon"}
        self.assertEqual(services.window(row), {"from-time": "8h", "till-time": "17h30m", "weekdays": "monday,friday"})
        self.assertEqual(services.window({})["till-time"], "23h59m59s")

    def test_a_password_is_never_told(self):
        self.tables[UM + "/user"] = [{".id": "*1", "name": "a", "group": "default", "shared-users": 1, "password-set": True, "password": "hidden"}]
        for line in ("print detail", "print", "export"):
            self.assertNotIn("hidden", self.text(UM + "/user " + line))

    def test_settings_of_before_get_the_built_in_groups(self):
        data = {"next": 9, "tables": {subscriber.ATTRIBUTE: [{"value-type": "ipaddr", "packet-types": "Access-Accept"}],
                                      subscriber.GROUP: [{".id": "*1", "name": "old", "inner-auths": "pap,peap-mschap2"}]}}
        subscriber.upgrade(data)
        groups = {row["name"]: row for row in data["tables"][subscriber.GROUP]}
        self.assertEqual(set(groups), {"old", *subscriber.BUILT_IN})
        self.assertEqual((groups["old"]["outer-auths"], groups["old"]["inner-auths"]), ("pap,chap", "ttls-pap,peap-mschap2"))
        self.assertEqual(data["tables"][subscriber.ATTRIBUTE], [{"value-type": "ip-address", "packet-types": "access-accept"}])

    def test_the_next_profile_follows_one_that_is_removed(self):
        first, second = ({"user": "a", "profile": "p", "_since": 5}, {"user": "a", "profile": "p", "_since": 0, "_queue": "waiting"})
        tables = {subscriber.ASSIGN: [first, second], subscriber.PLAN: [{"name": "p", "validity": 0, "starts-when": "assigned"}]}
        tables[subscriber.ASSIGN].remove(first)
        subscriber.removed(tables, first, 77)
        self.assertEqual(second, {"user": "a", "profile": "p", "_since": 77})


class Others(Router):
    rows = {"radius": [], "tr069-client": [{".id": "*1", "enabled": False, "client-certificate": "", "periodic-inform-interval": 86400}],
            "ip/dhcp-relay": [], "interface/dot1x/client": [], "interface/dot1x/server": [], "interface/dot1x/state": []}

    def test_a_port_is_configured_as_on_the_reference(self):
        self.line("interface/dot1x/server add interface=ether2")
        verb, made = self.changes[0]
        self.assertEqual((verb, made["interface"]), ("add", "ether2"))
        self.assertFalse(made.keys() & {"aaa", "bridge", "about"})
        self.assertIn(self.tables["interface/dot1x/server"][0].get("disabled"), ("no", "false", False))
        self.tables["interface/dot1x/server"][0].update({"disabled": False, "reauth-timeout": 7200, "about": "The port is closed, for a test"})
        self.assertIn(";;; The port is closed, for a test", self.text("interface/dot1x/server print detail"))
        self.assertIn("reauth-period=2h", self.text("interface/dot1x/server print detail"))
        self.assertNotIn("reauth-timeout", self.text("interface/dot1x/server export"))
        # What only OpenROS has still works.
        self.line("interface/dot1x/server set 0 aaa=office bridge=lan")
        self.assertEqual({key: self.changes[-1][1].get(key) for key in ("aaa", "bridge")}, {"aaa": "office", "bridge": "lan"})

    def test_the_state_of_a_port_in_the_words_of_the_reference(self):
        row = {"role": "server", "status": "waiting", "authorized": False, "carrier": True}
        self.tables["interface/dot1x/state"] = [
            {**row, ".id": "*1", "interface": "ether2"}, {**row, ".id": "*2", "interface": "ether3", "authorized": True, "status": "authorized"},
            {**row, ".id": "*3", "interface": "ether4", "carrier": False}, {**row, ".id": "*4", "interface": "ether5", "status": "disabled"},
            {**row, ".id": "*5", "interface": "ether6", "role": "client"}]
        self.assertEqual([(row["interface"], row["status"]) for row in self.line("interface/dot1x/server/state print as-value")],
                         [("ether2", "un-authorized"), ("ether3", "authorized"), ("ether4", "iface-down")])

    def test_a_server_that_is_asked(self):
        self.line("radius add address=192.0.2.1 service=ppp timeout=300ms")
        self.assertEqual((self.changes[-1][1]["service"], self.changes[-1][1]["timeout"]), ("ppp", "300ms"))
        self.line("radius set 0 timeout=2s service=")
        self.assertEqual((self.changes[-1][1]["service"], self.changes[-1][1]["timeout"]), ("incoming", "2"))
        self.line("radius add address=192.0.2.2 service=ppp,hotspot")
        self.assertEqual(self.changes[-1][1]["service"], "ppp,hotspot")
        self.line("radius add address=192.0.2.3 service=dot1x,wireless")
        self.assertEqual(set(self.changes[-1][1]["service"].split(",")), {"wireless", "dot1x"})
        for service in ("dhcp", "login", "ipsec"):
            with self.subTest(service), self.assertRaisesRegex(engine.EngineError, f"service={service} is not supported by OpenROS: "):
                self.line(f"radius add address=192.0.2.2 service={service}")
        with self.assertRaisesRegex(engine.EngineError, "can be forged"):
            self.line("radius set 0 require-message-auth=no")

    def test_the_management_client(self):
        self.assertIn("periodic-inform-interval: 1d", self.text("tr069-client print"))
        self.line("tr069-client set periodic-inform-interval=2h client-certificate=none")
        # There is no client certificate yet, so that word changes nothing.
        self.assertEqual(self.changes[-1], ("set", {"periodic-inform-interval": "7200"}))
        with self.assertRaises(engine.EngineError):
            self.line("tr069-client set check-certificate=no")
        self.line("tr069-client reset-tr069-config")
        self.assertEqual(self.changes[-1], ("reset-tr069-config", {}))

    def test_a_relay_without_an_address_of_its_own(self):
        self.line("ip/dhcp-relay add name=r interface=lan dhcp-server=192.0.2.9 delay-threshold=2s")
        made = self.changes[-1][1] if self.changes[-1][0] == "add" else self.changes[-2][1]
        self.assertEqual((made.get("local-address", ""), made["delay-threshold"]), ("", "2s"))
        self.line("ip/dhcp-relay set 0 delay-threshold=none")
        self.assertEqual(self.changes[-1][1]["delay-threshold"], "")

    def test_a_setting_of_ours_that_begins_like_another(self):
        self.tables["ip/dhcp-server"] = [{".id": "*1", "name": "lan", "interface": "ether1", "dhcp-option": "", "dhcp-option-set": ""}]
        self.tables["ip/dhcp-server/option/sets"] = [{".id": "*1", "name": "all", "options": ""}]
        self.line("ip/dhcp-server set lan dhcp-option=phones dhcp-option-s=all")
        self.assertEqual({key: value for key, value in self.changes[-1][1].items() if key.startswith("dhcp-option")},
                         {"dhcp-option": "phones", "dhcp-option-set": "all"})

    def test_a_wired_port_waits_for_the_authority(self):
        # The router's own table of stores does this for each of them.
        self.machine.stores["interface/dot1x/client"].engine = self.machine
        self.line("interface/dot1x/client add interface=ether1 eap-methods=eap-peap identity=lab password=secret-word-1")
        self.assertEqual(self.changes, [], "OpenROS cannot use this item yet")
        self.assertIn('identity="lab"', self.text("interface/dot1x/client print detail"))
        self.assertIn("waits for ca-certificate and server-name interface", self.text("interface/dot1x/client print detail"))
        # Without TLS there is no authority to wait for.
        self.line("interface/dot1x/client add interface=ether1 eap-methods=eap-mschapv2 identity=x password=secret-word-1")
        verb, given = self.changes[-1]
        self.assertEqual((verb, given["eap-methods"], given["identity"]), ("add", "eap-mschapv2", "x"))
        self.changes.clear()
        self.line("interface/dot1x/client add interface=ether2 eap-methods=eap-mschapv2 identity=y")
        self.assertEqual(self.changes, [], "without a password it waits")
        self.assertIn("waits for password", self.text("interface/dot1x/client print detail"))


HARDWARE = bytes.fromhex("020000000001")


def asked(*items, hops=0, waited=0, via=bytes(4)):
    head = bytes((1, 1, 6, hops)) + b"\1\2\3\4" + struct.pack("!HH", waited, 0) + bytes(12) + via + HARDWARE.ljust(16, b"\0") + bytes(192) + relay.MAGIC
    return relay.message(head, [(53, b"\1"), *items])


class HotspotProfile(Router):
    rows = {"ip/hotspot/profile": [{**hotspot.DEFAULTS[hotspot.PROFILE], ".id": "*1", "name": "default", "comment": "", "default": True, "about": ""},
                                   {**hotspot.DEFAULTS[hotspot.PROFILE], ".id": "*2", "name": "hall", "comment": "", "default": False,
                                    "hotspot-address": "10.5.50.1", "ssl-certificate": "hs", "login-by": "https,http-pap,mac-cookie,trial,http-chap,cookie,mac",
                                    "about": "readable passwords"},
                                   {**hotspot.DEFAULTS[hotspot.PROFILE], ".id": "*3", "name": "open", "comment": "", "default": False,
                                    "login-by": "http-chap", "about": ""}]}

    def test_the_ways_to_sign_in_have_the_order_of_the_reference(self):
        shown = self.text("ip/hotspot/profile print detail")
        self.assertIn("login-by=mac,cookie,http-chap,https,http-pap,trial,mac-cookie", shown)
        self.assertIn(";;; readable passwords", shown)
        self.assertRegex(shown, "name=\"open\"[^;]* login-by=http-chap split-user-domain=no use-radius=no")
        self.assertIn("login-by=mac,cookie,http-chap,https,http-pap,trial,mac-cookie", self.text("ip/hotspot/profile export terse"))

    def test_they_are_taken_and_others_are_not(self):
        for ways in ("http-pap,http-chap", "cookie,http-chap", ""):
            self.line(f"ip/hotspot/profile set 1 login-by={ways}")
            self.assertEqual(set(self.changes[-1][1]["login-by"].split(",")), set(ways.split(",")))
        with self.assertRaises(engine.EngineError):
            self.line("ip/hotspot/profile set 1 login-by=http")


def answered(*items, address="10.0.0.5", flags=0):
    head = (bytes((2, 1, 6, 1)) + b"\1\2\3\4" + struct.pack("!HH", 0, flags) + bytes(4) + ip.IPv4Address(address).packed + bytes(4)
            + ip.IPv4Address("10.0.0.1").packed + HARDWARE.ljust(16, b"\0") + bytes(192) + relay.MAGIC)
    return relay.message(head, [(53, b"\2"), *items])


class Relay(unittest.TestCase):
    row = {"interface": "lan", "local-address": "10.0.0.1", "wait": 0}

    def test_a_request_gets_the_address_of_the_relay(self):
        packet = relay.request(self.row, asked())
        self.assertEqual((packet[3], packet[24:28]), (1, bytes((10, 0, 0, 1))))
        self.assertEqual(relay.options(packet), [(53, b"\1")])
        # One that another relay passed on keeps the address of that one.
        packet = relay.request(self.row, asked(hops=1, via=bytes((10, 9, 0, 1))))
        self.assertEqual((packet[3], packet[24:28]), (2, bytes((10, 9, 0, 1))))

    def test_where_the_client_is_goes_along(self):
        row = {**self.row, "add-relay-info": True}
        self.assertEqual(relay.options(relay.request(row, asked()))[-1], (82, b"\1\3lan\2\6" + HARDWARE))
        packet = relay.request({**row, "relay-info-remote-id": "house 7"}, asked())
        self.assertEqual(relay.options(packet)[-1], (82, b"\1\3lan\2\7house 7"))
        # A client cannot say that itself.
        self.assertIsNone(relay.request(row, asked((82, b"\1\3wan"))))

    def test_what_is_not_passed_on(self):
        for data in (b"", asked()[:200], answered(), asked(hops=16), asked(via=bytes((10, 0, 0, 1)))):
            self.assertIsNone(relay.request(self.row, data))
        with self.assertRaises(ValueError):
            relay.options(asked()[:240] + b"\x35\x09\1")
        self.assertIsNone(relay.request({**self.row, "wait": 3}, asked(waited=2)))
        self.assertIsNotNone(relay.request({**self.row, "wait": 3}, asked(waited=3)))

    def test_the_answer_for_the_client(self):
        packet, hardware, target = relay.reply(answered((82, b"\1\3lan")))
        self.assertEqual((relay.options(packet), hardware, target), ([(53, b"\2")], HARDWARE, bytes((10, 0, 0, 5))))
        self.assertIsNone(relay.reply(answered(flags=0x8000))[2])
        with self.assertRaises(ValueError):
            relay.reply(asked())
        frame = relay.datagram(bytes((10, 0, 0, 1)), target, packet)
        self.assertEqual(sum(struct.unpack("!10H", frame[:20])) % 0xFFFF, 0, "the sum of the header is right")
        self.assertEqual((struct.unpack("!H", frame[2:4])[0], frame[20:24]), (len(frame), struct.pack("!HH", 67, 68)))


class Questions(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(windows, "printed", lambda menu: {
            "ip/address": [{"interface": "lan", "address": "10.0.0.1/24"}], "interface": [{"name": "lan"}]}.get(menu, [])))
        self.made = self.enterContext(patch("openros_management.cli"))
        self.enterContext(patch("openros_safemode.consistent", nullcontext))

    def talk(self, answers):
        """Answer the questions by their label, and with what is offered otherwise. Returns what else was said."""
        talk, said, answers = dialogue.ask(windows.DHCP_SETUP, windows.dhcp_setup, ["lan"]), [], {key: list(value) for key, value in answers.items()}
        try:
            item = next(talk)
            while True:
                if isinstance(item, str):
                    said.append(item)
                    item = next(talk)
                    continue
                answer = answers[item.label].pop(0) if answers.get(item.label) else item.text
                item = talk.send(answer)
        except StopIteration:
            return said

    def test_enter_takes_what_is_offered(self):
        self.assertEqual(self.talk({}), [])
        words = self.made.call_args[0]
        self.assertLessEqual({"interface=lan", "network=10.0.0.0/24", "gateway=10.0.0.1", "ranges=10.0.0.2-10.0.0.254"}, set(words))

    def test_a_wrong_answer_is_asked_again(self):
        said = self.talk({"dhcp server interface": ["wan", "lan"], "dns servers": ["one", "9.9.9.9"], "send dns": ["maybe", "yes"]})
        self.assertEqual(said, ["There is no such interface", "Answer yes or no", "Enter an IPv4 address"])
        self.assertIn("dns=9.9.9.9", self.made.call_args[0])

    def test_the_other_interfaces_send_the_caller_to_a_console(self):
        rows, _ = management.execute("ip/dhcp-server/setup", {}, encrypted=True, reference=True)
        with self.assertRaisesRegex(management.ApiError, "on a console"):
            list(rows)

    def test_only_these_commands_ask(self):
        self.assertIsNone(dialogue.asked(["ip", "dhcp-server", "print"]))
        self.assertIsNone(dialogue.asked(["ip", "address", "setup"]))


class Words(unittest.TestCase):
    """What the menus say in the words of the reference."""

    def test_an_interface_that_carries_nothing(self):
        silent = {"about": "The interface has no link", "status": "stopped"}
        self.assertEqual(services.dhcp_client(silent)[".about"], "Interface not active")
        self.assertEqual(services.quiet(silent, "Interface not running"), "Interface not running")
        self.assertEqual(services.quiet({"about": "no pool"}, "Interface not running"), "no pool")

    def test_the_route_of_one_host_has_no_length(self):
        self.assertEqual(services.lease({"routes": "192.0.2.1/32,192.0.2.0/24"})["routes"], "192.0.2.1,192.0.2.0/24")

    def test_a_sign_in_names_what_is_missing(self):
        with self.assertRaisesRegex(engine.EngineError, r"^missing value\(s\) of argument\(s\) ip$"):
            services.sign_in({"user": "g1"}, [])

    def test_a_setting_that_is_taken_away_gets_its_usual_value(self):
        store = services.MENUS["ip/hotspot/user/profile"]("ip/hotspot/user/profile")
        self.assertEqual(store.prepare({"name": "a"}, {"name": "a", "open-status-page": "http-login"}, {}), {"name": "a", "open-status-page": "always"})
        self.assertEqual(store.prepare({"name": "a"}, {"name": "a"}, {}), {"name": "a"})
        self.assertEqual(store.prepare({"name": "a"}, None, {}), {"name": "a"})

    def test_a_matcher_of_all_servers_says_so_only_in_an_export(self):
        self.assertEqual(services.dhcp_matcher({"server": "all", "address-pool": "a"}),
                         {"address-pool": "a", "server": None, "_written": {"server": "all"}})
        self.assertEqual(services.dhcp_matcher({"server": "s1"}), {"address-pool": ""})

    def test_a_queue_that_is_not_there(self):
        with patch.object(services, "management", lambda: type("Menus", (), {"rows_for": staticmethod(lambda menu: [{"name": "mine"}])})):
            fine = {"queue-type": "mine", "parent-queue": "none", "insert-queue-before": "bottom", "rate-limit": "1M 2M 1M 5s"}
            self.assertEqual(services.limited(dict(fine), "set"), fine)
            for wrong in ({"queue-type": "other"}, {"parent-queue": "other"}, {"insert-queue-before": "other"}):
                with self.subTest(wrong=wrong), self.assertRaisesRegex(engine.EngineError, "input does not match any value of queue"):
                    services.limited(wrong, "set")
            with self.assertRaisesRegex(engine.EngineError, "invalid rate-limit"):
                services.limited({"rate-limit": "fast"}, "set")


@unittest.skipIf(os.getuid(), "the folder of the certificates belongs to root")
class Requests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        (self.folder / "certs").mkdir()
        for target, key, value in ((crl, "CERTS", self.folder / "certs"), (crl.provider, "ETC", self.folder),
                                   (crl.provider, "locked", lambda name: nullcontext())):
            self.enterContext(patch.object(target, key, value))
        certificates.add({"name": "ca", "common-name": "ca", "key-usage": "key-cert-sign,crl-sign"})
        certificates.sign("ca", "", [], lambda step: None)

    def sign(self, builder, key=None, digest=hashes.SHA256()):
        made = builder.sign(key or ec.generate_private_key(ec.SECP256R1()), digest)
        with patch.object(certificates, "_read_file", return_value=made.public_bytes(serialization.Encoding.PEM)):
            return certificates.sign_request("a.csr", "ca", 30)

    @staticmethod
    def request(name="web.example.org"):
        return x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)]))

    def test_the_answer_to_a_request(self):
        names = x509.SubjectAlternativeName([x509.DNSName("web.example.org")])
        made = self.sign(self.request().add_extension(names, False))
        row = next(row for row in certificates.rows() if row["name"] == made["name"])
        self.assertEqual((row["name"], row["ca"], row["issued"], row["private-key"], row["subject-alt-name"]),
                         ("web.example.org", "ca", True, False, "DNS:web.example.org"))
        self.assertLessEqual((datetime.fromisoformat(row["invalid-after"]) - datetime.now(timezone.utc)).days, 30)
        with self.assertRaisesRegex(ValueError, "same common name"):
            self.sign(self.request())

    def test_a_new_certificate_starts_what_waited_for_it(self):
        import openros_listeners as listeners
        with patch.object(listeners, "ready") as ready:
            certificates.add({"name": "web", "common-name": "router"})
            certificates.sign("web", "", [], lambda step: None)
            ready.assert_called_once_with()
            ready.side_effect = ValueError("wrong settings")
            certificates.add({"name": "second", "common-name": "second"})
            self.assertEqual(certificates.sign("second", "", [], lambda step: None)["name"], "second")

    def test_the_authorities_of_the_image_are_listed(self):
        found = certificates.describe(certificates._load("ca"), "ca-0")
        store = services.MENUS["certificate/builtin"]("certificate/builtin")
        with patch.object(certificates, "builtin", return_value=[{**found, "serial-number": "ABC", "dynamic": True}]):
            text = engine.Engine({store.name: store}, path=self.folder / "engine.json").command(["certificate", "builtin", "print", "detail"])
        words = " ".join(str(text).split())
        self.assertIn(f'0 common-name="ca" subject-alt-name="" issuer={found["issuer"]} key-type=', words)
        self.assertIn(f'serial-number="0abc" akid="" skid={found["skid"].upper()}', words)

    def test_nobody_becomes_an_authority_that_way(self):
        with self.assertRaises(ValueError):
            self.sign(self.request().add_extension(x509.BasicConstraints(True, None), True))
        self.assertEqual([row["name"] for row in certificates.rows()], ["ca"])


if __name__ == "__main__":
    unittest.main()
