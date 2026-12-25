# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""DHCP, certificate, hotspot, RADIUS, User Manager, 802.1X and TR-069 windows. No system commands."""
import contextlib
from datetime import datetime, timezone
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import sandbox  # noqa: E402,F401
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization as ser  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
import openros_certificates as certificates  # noqa: E402
import openros_crl as crl  # noqa: E402
import openros_dhcp as dhcp  # noqa: E402
import openros_hotspot as hotspot  # noqa: E402
import openros_hotspot_radius  # noqa: E402
import openros_leases as leases  # noqa: E402
import openros_radius as radius  # noqa: E402
import openros_subscriber as subscriber  # noqa: E402
import openros_webcache as webcache  # noqa: E402
import openros_winbox_forms as forms  # noqa: E402
import openros_winbox_services_windows as windows  # noqa: E402
from openros_winbox_codec import M2, T_BOOL as B, T_DWORD as U, T_MESSAGE as MSG, T_STRING as S  # noqa: E402


class Router(unittest.TestCase):
    """Menus with fixed rows. Commands are only noted."""
    rows = {}

    def setUp(self):
        self.calls = []
        self.tables = {path: [dict(row) for row in rows] for path, rows in self.rows.items()}
        self.enterContext(patch.object(windows, "printed", lambda path: self.tables.get(path, [])))
        self.enterContext(patch.object(windows, "execute", self.execute))
        self.enterContext(patch("openros_management.cli", lambda *words: self.calls.append(words)))
        self.enterContext(patch("openros_management.management_config", lambda: {"OPENROS_LISTEN": "10.0.0.1"}))
        self.enterContext(patch("openros_safemode.consistent", contextlib.nullcontext))

    def execute(self, path, attrs=None):
        self.calls.append((path, attrs))
        return 200, {".id": "*1"}


class DHCPWizard(Router):
    rows = {"ip/address": [{"interface": "lan", "address": "192.168.5.1/24", "disabled": False}],
            "ip/pool": [{"name": "dhcp_pool1"}], "ip/dhcp-server": [{"interface": "guests", "name": "dhcp1", "disabled": True}]}

    def test_pages_of_a_network_on_the_interface(self):
        values = {"interface": "lan"}
        self.assertEqual(windows.dhcp_setup(1, values), 2)
        self.assertEqual(values["network"], "192.168.5.0/24")
        self.assertEqual(windows.dhcp_setup(2, values), 3)
        self.assertEqual(values["gateway"], "192.168.5.1")
        self.assertEqual(windows.dhcp_setup(3, values), 5, "a local network needs no relay")
        self.assertEqual(values["ranges"], "192.168.5.2-192.168.5.254")
        self.assertEqual([windows.dhcp_setup(5, values), windows.dhcp_setup(6, values), windows.dhcp_setup(7, values)], [6, 7, 8])
        self.assertIsNone(windows.dhcp_setup(8, values))
        (words,) = self.calls
        self.assertEqual(words[:4], ("ip", "dhcp-server", "setup", "add"))
        self.assertLessEqual({"interface=lan", "address-pool=dhcp_pool2", "name=dhcp2", "gateway=192.168.5.1", "lease-time=30m"}, set(words))
        self.assertFalse([word for word in words if word.startswith(("relay=", "no-dns="))])

    def test_a_network_behind_a_relay_asks_for_it(self):
        values = {"interface": "lan", "network": "10.9.0.0/24", "gateway": "10.9.0.1"}
        page, note = windows.dhcp_setup(3, values)
        self.assertEqual((page, values["relay"]), (4, "10.9.0.1"))
        self.assertIn("relay", note)
        with self.assertRaises(ValueError):
            windows.dhcp_setup(4, {**values, "relay": "0.0.0.0"})
        values.update({"send-dns": "false", "ranges": "10.9.0.10-10.9.0.20"})
        self.assertEqual(windows.dhcp_setup(6, values), 8, "without DNS there are no servers to list")
        windows.dhcp_setup(8, values)
        self.assertLessEqual({"relay=10.9.0.1", "no-dns=yes"}, set(self.calls[0]))

    def test_wrong_answers_create_nothing(self):
        for page, values in ((1, {}), (1, {"interface": "guests"}), (2, {"interface": "lan", "network": "10.9.0.0/31"}),
                             (3, {"interface": "lan", "network": "10.9.0.0/24", "gateway": "10.8.0.1"}),
                             (5, {"interface": "lan", "network": "10.9.0.0/24", "ranges": ""})):
            with self.subTest(page=page, values=values), self.assertRaises(ValueError):
                windows.dhcp_setup(page, dict(values))
        self.assertEqual(self.calls, [])

    def test_the_exchange_carries_page_note_and_values(self):
        fields = [forms.F("Text", "string", "s1", "text")]
        run = windows.wizard(fields, lambda page, values: None if page == 2 else (2, values["text"] + " noted"))
        reply = M2()
        run(M2().add(U, windows.PAGE, 1).add(MSG, windows.STATE, M2().add(S, 1, "hello")), reply, None)
        self.assertEqual((reply.one(U, windows.PAGE), reply.one(S, windows.NOTE)), (2, "hello noted"))
        self.assertEqual(reply.one(MSG, windows.STATE).one(S, 1), "hello")
        done = M2()
        run(M2().add(U, windows.PAGE, 2), done, None)
        self.assertTrue(done.one(B, windows.FINISHED))


class DHCPChanges(Router):
    def test_ranges_leave_out_the_addresses_in_use(self):
        import ipaddress as ip
        self.assertEqual(windows._gaps(ip.ip_network("10.0.0.0/29"), [ip.ip_address("10.0.0.3")]), "10.0.0.1-10.0.0.2,10.0.0.4-10.0.0.6")
        self.assertEqual(windows._gaps(ip.ip_network("10.0.0.0/30"), [ip.ip_address("10.0.0.1"), ip.ip_address("10.0.0.2")]), "")

    def test_the_client_that_gives_the_management_address_stays(self):
        change, row = windows.dhcp("ip/dhcp-client"), {".id": "*7", "address": "10.0.0.1/24"}
        for name, attrs in (("release", {}), ("remove", {}), ("disable", {}), ("set", {"comment": "x"})):
            with self.subTest(name=name), self.assertRaises(ValueError):
                change(name, attrs, row)
        self.assertEqual(self.calls, [])
        change("release", {}, {".id": "*7", "address": "10.0.9.1/24"})
        self.assertEqual(self.calls, [("ip", "dhcp-client", "release", "numbers=*7")])

    def test_what_a_lease_cannot_be_is_refused(self):
        with self.assertRaises(ValueError):
            windows.lease_address("pool1", {})

    def sent(self, window, title, row):
        """What the router hears when a client saves a row again that it got from the router."""
        page, msg, names = next(page for page in window["c"] if page.get("title") == title), M2(), forms.Names()
        lookup = forms.lookup
        self.enterContext(patch.object(forms, "lookup", lambda path: [] if path == (20, 9) else lookup(path)))
        for node in forms.bindings(page):
            if node.get("_key") in row and "_mark" not in node:
                value = node["_read"](row) if "_read" in node else row[node["_key"]]
                forms.encode(node, forms.text(value), msg, names)
        heard = forms.request_attrs(page, msg, names)
        self.assertEqual({key: heard.get(key) for key in row}, row)

    def test_what_the_windows_of_dhcp_carry(self):
        self.sent(windows.DHCP_CLIENT, "DHCP Client", {"use-peer-ntp": "false", "add-default-route": "special-classless", "dscp": "46",
                                                       "vlan-priority": "5", "check-gateway": "ping", "default-route-tables": "default:9"})
        self.sent(windows.DHCP_SERVER, "DHCP", {"address-lists": "clients,homes", "server-address": "10.0.0.1", "delay-threshold": "3s",
                                                "add-arp": "true", "add-dns-entries": "true", "add-dns-entries-suffix": "home",
                                                "bootp-lease-time": "lease-time", "authoritative": "after-10sec-delay",
                                                "insert-queue-before": "bottom", "allow-dual-stack-queue": "false"})
        self.sent(windows.DHCP_SERVER, "Leases", {"address-lists": "fixed", "rate-limit": "2M/10M", "insert-queue-before": "first",
                                                  "allow-dual-stack-queue": "false", "parent-queue": "none",
                                                  "routes": "10.1.0.0/24 10.0.0.9 1,10.2.0.0/24 10.0.0.9 2"})
        self.sent(windows.DHCP_RELAY, "DHCP Relay", {"dhcp-server-vrf": "", "delay-threshold": "3s", "local-address-as-src-ip": "true",
                                                     "relay-info-remote-id": "building-7"})

    def test_what_the_windows_of_the_hotspot_carry(self):
        self.sent(windows.HOTSPOT_WINDOW, "Servers", {"login-timeout": "30s", "address-pool": "none"})
        self.sent(windows.HOTSPOT_WINDOW, "Server Profiles", {
            "login-by": "mac,cookie,http-chap,https,http-pap,trial,mac-cookie", "mac-auth-mode": "mac-as-username-and-password", "install-hotspot-queue": "true",
            "rate-limit": "5M/9M", "http-cookie-lifetime": "1d", "split-user-domain": "true", "trial-uptime-limit": "10m",
            "trial-uptime-reset": "2h", "use-radius": "true", "radius-default-domain": "lab", "radius-location-id": "1",
            "radius-location-name": "hall", "radius-mac-format": "XX-XX-XX-XX-XX-XX", "radius-accounting": "false",
            "radius-interim-update": "5m", "nas-port-type": "ethernet"})
        self.sent(windows.HOTSPOT_WINDOW, "Server Profiles", {"radius-interim-update": "received", "hotspot-address": "0.0.0.0"})
        self.sent(windows.HOTSPOT_WINDOW, "Server Profiles", {"login-by": "cookie,http-chap"})
        with patch.object(windows, "printed", lambda path: [{".id": "*1", "name": "hall", "about": "readable passwords"}]):
            page = next(page for page in windows.HOTSPOT_WINDOW["c"] if page.get("title") == "Server Profiles")
            msg = M2()
            forms.fill(page, forms.printed(page)[0], msg, forms.Names())
            self.assertEqual(msg.get(forms.NOTES), ["readable passwords"])
        self.assertEqual(set(windows.MAC_FORMS), set(openros_hotspot_radius.MAC_FORMATS))
        for form in windows.MAC_FORMS:
            self.sent(windows.HOTSPOT_WINDOW, "Server Profiles", {"radius-mac-format": form})
        self.sent(windows.HOTSPOT_WINDOW, "User Profiles", {
            "address-pool": "none", "add-mac-cookie": "false", "mac-cookie-timeout": "1d", "incoming-filter": "up", "outgoing-filter": "down",
            "incoming-packet-mark": "a", "outgoing-packet-mark": "b", "open-status-page": "http-login", "transparent-proxy": "true",
            "insert-queue-before": "bottom", "parent-queue": "none", "advertise": "true", "advertise-url": "example.org/a,example.org/b",
            "advertise-interval": "30m,10m", "advertise-timeout": "never", "on-login": ":log info x"})
        self.sent(windows.HOTSPOT_WINDOW, "IP Bindings", {"to-address": "10.9.0.7", "type": "bypassed"})
        self.sent(windows.HOTSPOT_WINDOW, "Walled Garden", {"method": "GET", "path": "/a*", "dst-host": "*.example.org"})
        self.sent(windows.HOTSPOT_WINDOW, "Walled Garden IP List", {"src-address-list": "!staff", "dst-address-list": "free"})

    def test_the_proxy_of_the_hotspot_is_one_property_with_two_fields(self):
        row = {".id": "*1", "http-proxy": "10.1.1.1:3128"}
        for attrs, wanted in (({"http-proxy 2": "8080"}, "10.1.1.1:8080"), ({"http-proxy 0": "10.1.1.2"}, "10.1.1.2:3128"),
                              ({"http-proxy 0": "0.0.0.0", "http-proxy 2": "0"}, "0.0.0.0:0")):
            windows._profile_change("set", dict(attrs), row)
            self.assertEqual(self.calls[-1], ("ip/hotspot/profile/set", {".id": "*1", "http-proxy": wanted}))
        windows._profile_change("add", {"name": "p"}, None)
        self.assertEqual(self.calls[-1], ("ip/hotspot/profile/add", {"name": "p"}))
        heard = len(self.calls)
        self.assertIsNone(windows._profile_change("set", {"http-proxy 0": "10.1.1.1"}, row))
        self.assertEqual(len(self.calls), heard)

    def test_the_buttons_that_ask_another_ca(self):
        page = next(page for page in windows.CERTIFICATES["c"] if page.get("title") == "Certificates")
        with patch("openros_certificates.change", side_effect=self.execute), patch("openros_admin.record"):
            page["_run"][14](M2().add(S, 0x1f5, "router.example.org").add(S, 0x1f6, "https://acme.example/directory"), None, None)
            self.assertEqual(self.calls, [("add-acme", {"domain-names": "router.example.org", "directory-url": "https://acme.example/directory"})])
        with patch("openros_certificates.change", side_effect=ValueError("The server did not answer")), self.assertRaisesRegex(ValueError, "did not"):
            page["_run"][14](M2().add(S, 0x1f5, "router.example.org"), None, None)

    def test_clients_learn_the_router_as_dns_server_when_it_answers_them(self):
        def option(**dns):
            return dhcp.network_options({"dns": dns}, {}, {})[0][6]
        self.assertEqual(option(**{"allow-remote-requests": True, "servers": ["9.9.9.9"]}), ("0.0.0.0,9.9.9.9", False))
        self.assertEqual(option(**{"allow-remote-requests": True}), ("0.0.0.0", False))
        self.assertEqual(option(), ("", False))


class Certificates(unittest.TestCase):
    ROW = {"name": "web", "key": "*0123456789AB", "common-name": "web.lab", "country": "de", "key-usage": "digital-signature,tls-server",
           "subject-alt-name": "DNS:web.lab,IP:10.0.0.1"}

    def test_a_template_is_checked(self):
        certificates.check(self.ROW)
        for wrong in ({"country": "deu"}, {"digest-algorithm": "md5"}, {"key-size": "1024"}, {"key-usage": "encipher-only"},
                      {"key-usage": "fly"}, {"days-valid": 0}, {"common-name": "x" * 65}, {"subject-alt-name": "DNS:a b"},
                      {"crl-hosts": "a,b,c,d,e"}, {"name": "../x"}):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                certificates.check({**self.ROW, **wrong})

    def test_extensions_follow_the_key_usage(self):
        public = ec.generate_private_key(ec.SECP256R1()).public_key()
        leaf = {type(item): item for item, _ in certificates.extensions(self.ROW, public)}
        self.assertFalse(leaf[x509.BasicConstraints].ca)
        self.assertEqual(leaf[x509.SubjectAlternativeName].get_values_for_type(x509.DNSName), ["web.lab"])
        self.assertIn(x509.oid.ExtendedKeyUsageOID.SERVER_AUTH, leaf[x509.ExtendedKeyUsage])
        authority = {type(item): item for item, _ in certificates.extensions({"key-usage": "key-cert-sign,crl-sign"}, public)}
        self.assertTrue(authority[x509.BasicConstraints].ca)
        self.assertNotIn(x509.ExtendedKeyUsage, authority)

    def test_a_sealed_key_opens_with_its_passphrase_only(self):
        key = ec.generate_private_key(ec.SECP256R1())
        data = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(b"open sesame"))
        self.assertEqual(certificates.parse(data, "open sesame")[1][0].private_numbers(), key.private_numbers())
        for phrase in ("", "wrong"):
            with self.subTest(phrase=phrase), self.assertRaises(ValueError):
                certificates.parse(data, phrase)
        with self.assertRaises(ValueError):
            certificates.parse(b"no certificate", "")

    def test_saved_lists_of_the_version_before_still_load(self):
        data = crl.DB.empty()
        crl.validate_settings(data)
        data["tables"].pop(crl.ENTRIES)
        crl.validate_settings(data)


class Hotspot(Router):
    rows = {"ip/dns": [{"servers": ["9.9.9.9"], "allow-remote-requests": False}]}

    def test_wizard_pages(self):
        values = {"interface": "guests"}
        self.assertEqual(windows.hotspot_setup(1, values), 2)
        self.assertEqual(values["network"], "10.5.50.1/24")
        self.assertEqual(windows.hotspot_setup(2, values), 3)
        self.assertEqual(values["ranges"], "10.5.50.2-10.5.50.254")
        self.assertEqual(windows.hotspot_setup(3, values)[0], 4)
        self.assertEqual(windows.hotspot_setup(4, values), 6, "no certificate to import")
        self.assertEqual(windows.hotspot_setup(6, values), 7)
        self.assertEqual(values["dns"], "9.9.9.9")
        for page, wrong in ((2, {"network": "10.0.0.1/24"}), (2, {"network": "10.5.50.0/24"}), (6, {"smtp": "10.1.1.1"}),
                            (8, {"dns-name": "login"}), (9, {"password": "short"})):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                windows.hotspot_setup(page, {**values, **wrong})
        self.assertEqual(self.calls, [])

    def test_a_failure_takes_back_what_was_made(self):
        def execute(path, attrs=None):
            self.calls.append((path, attrs))
            if path == "ip/hotspot/user/add":
                raise ValueError("no")
            return 200, {".id": "*" + str(len(self.calls))}
        self.tables["ip/dhcp-server"] = [{"interface": "guests"}]
        with patch.object(windows, "execute", execute), self.assertRaises(ValueError):
            windows.hotspot_setup(9, {"interface": "guests", "network": "10.5.50.1/24", "masquerade": "true", "password": "a-long-password"})
        paths = [call[0] for call in self.calls]
        made = [path[:-4] for path in paths if path.endswith("/add")]
        gone = [path[:-7] for path in paths if path.endswith("/remove")]
        self.assertEqual(gone, made[-2::-1], "in reverse, without the one that failed")
        self.assertEqual(self.calls[-2:], [("ip", "dns", "set", "servers=9.9.9.9", "allow-remote-requests=no"),
                                           ("ip", "address", "remove", "address=10.5.50.1/24", "interface=guests")])

    def test_values_that_reach_the_packet_filter(self):
        self.assertEqual(hotspot._span("10.0.0.7/24"), "10.0.0.0/24")
        self.assertEqual(hotspot._ports("80,8000-8010"), "{ 80, 8000-8010 }")
        for call, wrong in ((hotspot._span, "10.0.0.9-10.0.0.1"),
                            (hotspot._span, "any"), (hotspot._ports, "90-80"), (hotspot._ports, "0")):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                call(wrong)

    def test_a_walled_garden_entry_waits_for_the_address_of_its_host(self):
        row = {"src-address": "!10.0.0.5", "dst-address": "", "dst-port": "", "dst-host": "example.com"}
        self.assertIsNone(hotspot._match(row, {}))
        self.assertEqual(hotspot._match(row, {"example.com": ["10.1.1.1"]}),
                         "ip saddr != 10.0.0.5/32 meta l4proto tcp tcp dport { 80, 443 } ip daddr { 10.1.1.1 } ")

    def test_sessions_that_ended_still_count_against_the_user(self):
        tables = {hotspot.USERS: [{"name": "ann"}], hotspot.USAGE: []}
        now = time.monotonic()
        gone = {"user": "ann", "since": now - 60, "until": now + 60, "count": [100, 1, 50, 2], "waived": [0] * 5}
        hotspot._book(tables, [gone])
        used = hotspot._used(tables, "ann", [{**gone, "waived": [0, 100, 0, 0, 0]}])
        self.assertAlmostEqual(used[0], 120, delta=2)
        self.assertEqual(used[1:], [100, 2, 100, 4])
        limits = {"limit-uptime": "", "limit-bytes-in": "", "limit-bytes-out": "", "limit-bytes-total": "200"}
        self.assertFalse(hotspot._left(limits, used))
        self.assertTrue(hotspot._left({**limits, "limit-bytes-total": "201"}, used))

    def test_saved_tables_of_the_version_before_still_load(self):
        data = hotspot.DB.empty()
        data["tables"].pop(hotspot.USAGE)
        hotspot.validate_settings(data)
        self.assertEqual(data["tables"][hotspot.USAGE], [])


class Logins(Router):
    def test_the_service_of_a_radius_server(self):
        for value, service in (("", "incoming"), ("ppp", "ppp"), ("hotspot", "hotspot"), ("ppp,hotspot", "ppp,hotspot"),
                               ("ppp,wireless,dot1x", "ppp,wireless,dot1x")):
            result = {}
            windows._radius_service(value, result)
            self.assertEqual(result, {"service": service})
        for value in ("login", "ppp,dhcp", "ipsec"):
            with self.subTest(value), self.assertRaisesRegex(ValueError, "not supported by OpenROS: "):
                windows._radius_service(value, {})

    def test_the_timeout_of_a_radius_server(self):
        self.assertEqual([windows._milliseconds({"timeout": value}) for value in ("300ms", 3, "3")], [300, 3000, 3000])

    def test_rejected_logins_get_no_attributes(self):
        row = {"authentication-port": 1812, "src-address": "10.0.0.1", "ttls-certificate": ""}
        text = radius._config(row, [])
        self.assertRegex(text, r"always reject \{\s*rcode = reject")
        self.assertRegex(text.partition("Post-Auth-Type REJECT {")[2], r"^(?s:.{0,250})\n\s*update \{\s*&reply: !\* ANY")

    def test_time_windows_of_a_profile(self):
        self.assertEqual([windows._clock(value) for value in ("8h", "23h59m59s", "0")], ["08:00", "24:00", "00:00"])
        for wrong in ("8h30s", "25h"):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                windows._clock(wrong)
        for attrs, wanted in (({"till-time": "18h"}, ("08:00", "18:00")), ({"from-time": "0", "till-time": "0"}, ("", ""))):
            made = dict(attrs)
            with patch.object(windows, "manager", lambda table: lambda verb, attrs, row: attrs):
                windows._binding_change("set", made, {"from-time": "08:00", "till-time": "24:00"})
            self.assertEqual((made["from-time"], made["till-time"]), wanted)

    def test_rates_and_details_of_a_user(self):
        self.assertEqual([windows.short(value) for value in ("0", "2000000000", "1500000", "1500", "7")], ["0", "2G", "1500k", "1500", "7"])
        found = windows._details({"attributes-details": "Session-Timeout:60,Framed-IP-Address:10.0.0.9,Filter-Id:a"},
                                 {"Session-Timeout": "uint32", "Framed-IP-Address": "ip-address", "Filter-Id": "string"})
        self.assertEqual(found, "Session-Timeout:60:uint32:0x0000003c,Framed-IP-Address:10.0.0.9:ip-address:0x0a000009,Filter-Id:a:string:0x61")

    def test_the_state_of_a_session(self):
        self.assertEqual(windows._session_state({"status": "active"}), "start")
        self.assertEqual(windows._session_state({"status": "closed", "last-interval": 60, "terminate-cause": "local-inactivity"}), "start,interim,expired")

    def test_a_batch_refuses_names_that_are_easy_to_guess(self):
        kinds = set(subscriber.CHARACTERS)
        for number, length, prefix, characters in ((0, 12, "", kinds), (257, 12, "", kinds), (1, 2, "", kinds), (1, 11, "", kinds),
                                                   (1, 12, "", set()), (1, 12, "", {"runes"}), (1, 3, "a-long-prefix-", kinds)):
            with self.subTest(number=number, length=length, characters=characters), self.assertRaises(ValueError):
                subscriber.batch(number, length, prefix, characters, "", {})


class Ports(Router):
    def test_a_new_port_is_on_at_once_and_needs_nothing_else(self):
        seen = []

        def menu(path, **new):
            return lambda verb, attrs, _row: seen.append((path, new, verb, attrs))
        with patch.object(windows, "menu", menu):
            change = windows.live("interface/dot1x/server", dict)
            change("add", {"interface": "lan"}, None)
            change("set", {"comment": "x"}, {".id": "*1"})
            self.assertEqual(seen, [("interface/dot1x/server", {"disabled": "no"}, "add", {"interface": "lan"}),
                                    ("interface/dot1x/server", {}, "set", {"comment": "x"})])
        with self.assertRaises(ValueError):
            windows._new_supplicant({"eap-methods": "eap-peap"})
        plain = {"interface": "lan", "eap-methods": "eap-mschapv2", "identity": "x", "password": "secret-word-1"}
        self.assertIs(windows._new_supplicant(plain), plain)


class Remote(Router):
    rows = {"tr069-client": [{"acs-url": "https://10.3.0.1:7547/acs"}]}

    def test_a_request_password_opens_the_way_back_for_that_server_only(self):
        attrs = {"connection-request-username": "acs", "connection-request-password": "a-request-password"}
        with patch.object(windows, "_source", lambda peer, vrf="main": "10.3.0.9"):
            windows._tr069_change("set", attrs, None)
        self.assertEqual((attrs["connection-request-address"], attrs["connection-request-url"], attrs["connection-request-enabled"]),
                         ("10.3.0.1", "https://10.3.0.9/cwmp/request", "yes"))
        attrs = {"connection-request-username": ""}
        windows._tr069_change("set", attrs, None)
        self.assertEqual(attrs["connection-request-enabled"], "no")
        self.tables["tr069-client"] = [{"acs-url": ""}]
        with self.assertRaises(ValueError):
            windows._tr069_change("set", {"connection-request-password": "a-request-password"}, None)


class ShownValues(Router):
    """What a window shows for something the router does not do, and what it accepts back."""
    def test_a_missing_feature_is_shown_as_off_and_stays_off(self):
        field = windows.absent("Accounting", "bool", "b3")
        self.assertEqual(field["_read"]({}), "false")
        for value in ("", "false"):
            field["_write"](value, {})
        with self.assertRaisesRegex(ValueError, "Accounting is not available"):
            field["_write"]("true", {})

    def test_leases_are_kept_by_default_where_there_is_a_disk(self):
        for persistent, config, seconds in ((True, {"servers": {"lan": {}}}, 300), (True, {}, 0), (False, {"servers": {"lan": {}}}, 0),
                                            (True, {"servers": {"lan": {}}, "dhcp-config": {leases.KEY: "never"}}, 0),
                                            (True, {"servers": {"lan": {}}, "dhcp-config": {leases.KEY: "1h"}}, 3600)):
            with self.subTest(persistent=persistent, config=config), \
                    patch.object(leases.storage, "status", lambda: {"persistent": persistent}):
                self.assertEqual(leases._seconds(config), seconds)

    def test_new_defaults_leave_saved_settings_alone(self):
        data = webcache.DB.empty()
        row = data["tables"][webcache.PROXY][0]
        self.assertEqual((row["port"], row["cache-administrator"], row["cache-hit-dscp-tos"]), (8080, "webmaster", 4))
        for key in ("cache-administrator", "cache-hit-dscp-tos"):
            row.pop(key)
        row.update(port=8444)
        webcache.validate_settings(data)
        self.assertEqual((row["port"], row["cache-administrator"], row["cache-hit-dscp-tos"]), (8444, "", 0))
        data = hotspot.DB.empty()
        data["tables"][hotspot.GROUPS][0].pop("status-autorefresh")
        hotspot.validate_settings(data)
        self.assertEqual(data["tables"][hotspot.GROUPS][0]["status-autorefresh"], "none")


if __name__ == "__main__":
    unittest.main()
