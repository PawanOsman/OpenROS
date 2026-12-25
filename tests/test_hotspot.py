# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The hotspot: one-time passwords, the walled garden for http, RADIUS messages, addresses, queues and rules of the guests."""
import contextlib
import copy
import hashlib
import hmac
import io
import ipaddress as ip
import json
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import sandbox  # noqa: E402,F401
import openros_hotspot as hotspot
import openros_hotspot_hosts as hosts
import openros_hotspot_page as page
import openros_hotspot_radius as radius
import openros_hotspot_web as web

SECRET = b"a secret of the test"


def table(**rows):
    """The tables of a router with one server and one user. Give more rows by the last word of their menu."""
    tables = copy.deepcopy(hotspot.DB.empty()["tables"])
    kinds = {"server": hotspot.BASE, "user": hotspot.USERS, "group": hotspot.GROUPS, "wall": hotspot.WALL, "ipwall": hotspot.IPWALL}
    for number, (kind, row) in enumerate({"server": {"name": "hs", "interface": "guests", "disabled": False},
                                          "group": {"name": "slow", "rate-limit": "1M/2M"},
                                          "user": {"name": "ann", "profile": "slow"}, **rows}.items(), 1):
        path = kinds[kind]
        tables[path].append({**hotspot.DEFAULTS[path], "comment": "", ".id": f"*{number:X}F", **row})
    return tables


def session(**more):
    return {".id": "*1", "user": "ann", "server": "hs", "address": "10.5.50.7", "to": "10.9.0.7", "mac-address": "02:00:00:00:00:07",
            "until": time.monotonic() + 60, "since": time.monotonic(), **more}


class Passwords(unittest.TestCase):
    def test_the_digits_of_the_standard(self):
        # The key of the examples in RFC 6238, and the last six of their eight digits.
        key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        for seconds, digits in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")):
            self.assertEqual(hotspot.one_time(key, seconds // 30), digits)

    def test_a_code_counts_once(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(hotspot, "CODES", Path(folder) / "codes"), \
                patch.object(hotspot.storage, "_write", lambda path, data: path.write_bytes(data)):
            user = {".id": "*1", "otp-secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}
            now = int(time.time()) // 30
            code = hotspot.one_time(user["otp-secret"], now)
            self.assertFalse(hotspot._once(user, "000000" if code != "000000" else "000001"))
            self.assertTrue(hotspot._once(user, code))
            self.assertFalse(hotspot._once(user, code))
            self.assertFalse(hotspot._once(user, hotspot.one_time(user["otp-secret"], now - 1)), "an older one is over too")
            self.assertFalse(hotspot._once(user, "\N{ARABIC-INDIC DIGIT ONE}23456"))


class Tables(unittest.TestCase):
    def test_an_older_disk_gets_the_user_of_the_trials(self):
        data = hotspot.DB.empty()
        tables = data["tables"]
        tables[hotspot.USERS] = [{**hotspot.DEFAULTS[hotspot.USERS], ".id": "*5", "name": "default-trial", "comment": ""}]
        for path, key in ((hotspot.PROFILE, "http-proxy"), (hotspot.GROUPS, "transparent-proxy"), (hotspot.USERS, "otp-secret")):
            for row in tables[path]:
                row.pop(key, None)
        hotspot.validate_settings(data)
        self.assertEqual([(row[".id"], row["name"]) for row in tables[hotspot.USERS]], [("*0", "default-trial"), ("*5", "default-trial1")])
        self.assertEqual(tables[hotspot.PROFILE][0]["http-proxy"], "0.0.0.0:0")
        self.assertIs(tables[hotspot.GROUPS][0]["transparent-proxy"], False)

    def test_what_a_profile_refuses(self):
        for key, wrong in (("http-proxy", "10.0.0.1"), ("http-proxy", "127.0.0.1:80"), ("http-proxy", "10.0.0.1:0"), ("login-by", "https,http"),
                           ("login-by", "http-pap,http-pap"), ("trial-user-profile", "nobody")):
            tables = table()
            tables[hotspot.PROFILE][0][key] = wrong
            with self.subTest(key=key, wrong=wrong), self.assertRaises(ValueError):
                hotspot._validate(tables)

    def test_a_profile_without_a_value_has_the_usual_one(self):
        attrs = dict.fromkeys(("trial-user-profile", "trial-uptime-limit", "http-proxy", "rate-limit", "dns-name"), "")
        hotspot._prepare(hotspot.PROFILE, attrs)
        self.assertEqual(attrs, {"trial-user-profile": "default", "trial-uptime-limit": "30m", "http-proxy": "0.0.0.0:0", "rate-limit": "", "dns-name": ""})

    def test_a_pool_of_the_hotspot_stays(self):
        with patch.object(hotspot.DB, "load", lambda: table(group={"name": "slow", "address-pool": "guests"})):
            self.assertTrue(hotspot.names_pool("guests"))
            self.assertFalse(hotspot.names_pool("other"))
        with patch.object(hotspot.DB, "load", side_effect=OSError):
            self.assertFalse(hotspot.names_pool("guests"))

    def test_sizes_count_in_thousands(self):
        attrs = {"limit-bytes-in": "100M", "limit-bytes-out": "2k", "limit-bytes-total": "0"}
        hotspot._prepare(hotspot.USERS, attrs)
        self.assertEqual((attrs["limit-bytes-in"], attrs["limit-bytes-out"], attrs["limit-bytes-total"]), ("100000000", "2000", ""))

    def test_the_queues_of_guests_and_of_a_server(self):
        tables = table()
        tables[hotspot.PROFILE][0].update({"install-hotspot-queue": True, "rate-limit": "5M/9M"})
        with patch.object(hotspot, "_enabled", lambda t: t[hotspot.BASE]):
            rows = hotspot.queue_rows(tables, [session()])
        self.assertEqual([(row["name"], row["target"], row["max-limit"]) for row in rows],
                         [("<hotspot-ann>", "10.9.0.7", "1000000/2000000"), ("hs-<hs>", "guests", "5000000/9000000")])

    def test_guests_are_led_to_the_chains_of_their_profile(self):
        tables = table(group={"name": "slow", "incoming-filter": "up", "outgoing-filter": "down"})
        with tempfile.NamedTemporaryFile() as there, patch.object(hotspot, "SESSIONS", Path(there.name)), \
                patch.object(hotspot.DB, "load", lambda: tables), patch.object(hotspot, "_sessions", lambda: [session()]):
            self.assertEqual(hotspot.filter_rules(), [
                {"chain": "hotspot", "src-address": "10.9.0.7", "action": "jump", "jump-target": "up"},
                {"chain": "hotspot", "dst-address": "10.9.0.7", "action": "jump", "jump-target": "down"}])

    def test_devices_that_an_entry_lets_through(self):
        tables, sent = table(), []
        entry = {"server": "all", "disabled": False}
        tables[hotspot.BIND] = [{".id": f"*{number}", **entry, **row} for number, row in enumerate((
            {"type": "regular", "address": "10.9.0.8"}, {"type": "bypassed", "address": "10.9.0.8-10.9.0.9"},
            {"type": "bypassed", "mac-address": "02:00:00:00:00:07"}), 1)]
        near = [("10.9.0.7", "02:00:00:00:00:07", []), ("10.9.0.8", "02:00:00:00:00:08", []), ("10.9.0.20", "02:00:00:00:00:20", [])]
        with contextlib.ExitStack() as stack:
            for name, value in (("_enabled", lambda t: t[hotspot.BASE]), ("_snapshot", lambda: None), ("_known", dict), ("_hits", lambda: None), ("_hosts", list),
                                ("_named_lists", lambda t: {}), ("_translate", lambda *a: {}), ("_tell_firewall", lambda *a: []),
                                ("_neighbors", lambda server: near), ("_state", lambda path, empty: empty)):
                stack.enter_context(patch.object(hotspot, name, value))
            stack.enter_context(patch.object(hotspot.net, "command", lambda *a, stdin: sent.append(stdin)))
            stack.enter_context(patch.object(hotspot.storage, "_write", lambda path, data: None))
            hotspot._policy(tables, [])
        said = sent[0]
        self.assertRegex(said, r"add element inet \S+ passed1F \{ 10\.9\.0\.7 \}\n")
        at = [said.index(text) for text in ("bind1F ip saddr 10.9.0.8/32 return", "bind1F ip saddr 10.9.0.8-10.9.0.9 update @passed1F { ip saddr } accept",
                                            "bind1F ether saddr 02:00:00:00:00:07 update @passed1F { ip saddr } accept")]
        self.assertEqual(at, sorted(at))
        # The way back knows no hardware address. It goes by where the device was seen.
        back = [line.split(" back1F ")[1] for line in said.splitlines() if " back1F " in line and " rule " in line]
        self.assertEqual(back, ["ip daddr @passed1F accept", "ip daddr 10.9.0.8/32 return", "ip daddr 10.9.0.8-10.9.0.9 accept"])
        # The router itself is open to them before the others hear no.
        lines = [line for line in said.splitlines() if " input " in line]
        self.assertLess(next(at for at, line in enumerate(lines) if line.endswith("jump bind1F")), next(at for at, line in enumerate(lines) if "reject" in line))

    def test_the_web_proxy_of_signed_in_guests(self):
        kept = {}

        def listed(menu, chain):
            return [{key: value for key, value in row.items() if key not in (".id", "menu", "chain")} for row in json.loads(kept[hotspot.SHOWN])
                    if (row["menu"], row["chain"]) == (menu, chain)]

        def rules(port, **profile):
            tables = table(group={"name": "slow", "transparent-proxy": True})
            tables[hotspot.PROFILE][0].update({"hotspot-address": "10.5.50.1", **profile})
            sent = []
            kept.clear()
            with contextlib.ExitStack() as stack:
                for name, value in (("_enabled", lambda t: t[hotspot.BASE]), ("_snapshot", lambda: None), ("_known", dict), ("_hits", lambda: None), ("_hosts", list),
                                    ("_named_lists", lambda t: {}), ("_translate", lambda *a: {}), ("_tell_firewall", lambda *a: []),
                                    ("_web_port", lambda: port), ("_state", lambda path, empty: empty)):
                    stack.enter_context(patch.object(hotspot, name, value))
                stack.enter_context(patch.object(hotspot.net, "command", lambda *a, stdin: sent.append(stdin)))
                stack.enter_context(patch.object(hotspot.storage, "_write", lambda path, data: kept.update({path: data})))
                hotspot._policy(tables, [session()], {("rule", "B0000001"): (0, 0)})
            return [line for line in sent[0].splitlines() if "tcp dport 80 " in line and "10.9.0.7" in line or "ct status dnat" in line]
        self.assertEqual(rules(0), [])
        accept, redirect = rules(8080)
        self.assertRegex(accept, r"ip saddr \{ 10.9.0.7 \} tcp dport 8080 ct status dnat counter packets 0 bytes 0 accept")
        self.assertRegex(redirect, r'tcp dport 80 counter packets 0 bytes 0 redirect to :8080 comment "hs:B[0-9A-F]{7}"$')
        self.assertEqual(listed("nat", "hs-auth"), [{"action": "redirect", "protocol": "tcp", "dst-address": "!10.5.50.1", "dst-port": "80", "to-ports": "8080"}])
        other, = rules(8080, **{"http-proxy": "10.1.1.1:3128"})
        self.assertIn("dnat ip to 10.1.1.1:3128 ", other)
        self.assertEqual(listed("nat", "hs-auth"), [{"action": "dst-nat", "protocol": "tcp", "dst-address": "!10.5.50.1", "dst-port": "80",
                                                     "to-addresses": "10.1.1.1", "to-ports": "3128"}])
        self.assertEqual([row["action"] for row in listed("filter", "forward")], ["jump", "reject"])
        # A guest hears no at once.
        refused = [{"action": "reject", "protocol": "tcp", "reject-with": "tcp-reset"}, {"action": "reject", "reject-with": "icmp-net-prohibited"}]
        self.assertEqual((listed("filter", "hs-unauth"), listed("filter", "hs-input")[-2:]), (refused, refused))
        numbers = [row[".id"] for row in json.loads(kept[hotspot.SHOWN])]
        self.assertEqual(len(numbers), len(set(numbers)))


GUEST, HARDWARE, HOME = "10.5.50.7", "02:00:00:00:00:07", "10.5.50.1"
PASSWORD = "a password for the test"


class Talk(hotspot.Portal):
    """One request to a page of the portal without a network."""
    def __init__(self, server, raw):
        self.server, self.client_address, self.rfile, self.wfile = server, (GUEST, 1), io.BytesIO(raw), io.BytesIO()
        self.handle_one_request()
        head, _, self.body = self.wfile.getvalue().decode().partition("\r\n\r\n")
        lines = head.split("\r\n")
        self.status = int(lines[0].split()[1])
        self.said = dict(line.split(": ", 1) for line in lines[1:])


class SignIn(unittest.TestCase):
    """The pages with and without encryption, and what a guest can do on each."""
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("SESSIONS", "KEPT", "HOSTS", "TRIALS", "CODES", "MET"):
            self.enterContext(patch.object(hotspot, name, folder / name.lower()))
        salt = bytes(16)
        self.tables = table(user={"name": "ann", "profile": "slow", "password": salt.hex() + ":" + hotspot._hash(PASSWORD.encode(), salt)})
        self.tables[hotspot.READABLE] = [{".id": "*1", "name": "ann", "password": PASSWORD}]
        self.tables[hotspot.PROFILE][0]["hotspot-address"] = HOME
        for name, value in (("_enabled", lambda t: t[hotspot.BASE]), ("_neighbors", lambda server: [(GUEST, HARDWARE, ["REACHABLE"])]),
                            ("_policy", lambda *args: None), ("_listed", lambda t, sessions: None),
                            ("_save", lambda t: None), ("_counters", dict), ("_tell_names", lambda t: None)):
            self.enterContext(patch.object(hotspot, name, value))
        self.enterContext(patch.object(hotspot.DB, "load", lambda: copy.deepcopy(self.tables)))
        self.enterContext(patch.object(hotspot.provider, "locked", lambda *args: contextlib.nullcontext()))
        self.enterContext(patch.object(hotspot.storage, "_write", lambda path, data: path.write_bytes(data)))
        for name in ("server_bind", "server_activate"):
            self.enterContext(patch.object(hotspot.Listener, name, lambda server: None))
        self.enterContext(patch.object(hotspot.ThreadingHTTPServer, "__init__", lambda server, *args, **more: setattr(server, "socket", Mock())))

    def listener(self, ways, secure=False):
        self.tables[hotspot.PROFILE][0]["login-by"] = ways
        server = self.tables[hotspot.BASE][0]
        return hotspot.Listener(server, hotspot._profile(self.tables, server), object() if secure else None)

    def get(self, server, path="/", host=None, cookie=""):
        return Talk(server, (f"GET {path} HTTP/1.1\r\nHost: {host or HOME}\r\n" + (f"Cookie: {cookie}\r\n" if cookie else "") + "\r\n").encode())

    def post(self, server, password, path="/login", origin=None, user="ann"):
        body = urlencode({"username": user, "password": password})
        origin = origin or ("https://" if server.tls else "http://") + HOME
        return Talk(server, (f"POST {path} HTTP/1.1\r\nHost: {HOME}\r\nOrigin: {origin}\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                             f"Content-Length: {len(body)}\r\n\r\n{body}").encode())

    def answer(self, asked, password=PASSWORD):
        """What a browser makes of a page."""
        ident, challenge = re.search(r"chapId = (\d+), chapChallenge = \[([\d, ]+)\]", asked.body).groups()
        return hashlib.md5(bytes([int(ident)]) + password.encode() + bytes(map(int, challenge.split(",")))).hexdigest()

    def signed(self):
        return [(row["user"], row["by"]) for row in hotspot._sessions()]

    def refused(self, asked, why="The username or the password is wrong."):
        """The guest sees the form again and why."""
        self.assertEqual((asked.status, re.findall('<p role="alert">([^<]*)</p>', asked.body), self.signed()), (200, [why], []))
        self.assertNotIn("Set-Cookie", asked.said)

    def test_with_https_alone_nobody_signs_in_over_http(self):
        server = self.listener("https,cookie,trial")
        for host in (None, "example.org"):
            asked = self.get(server, host=host)
            self.assertEqual((asked.status, asked.said["Location"]), (302, f"https://{HOME}/"))
        for path in ("/login", "/trial"):
            self.assertEqual(self.post(server, PASSWORD, path).status, 403)
        self.assertEqual(self.signed(), [])

    def test_a_challenge_is_answered_once(self):
        server = self.listener("http-chap,https")
        self.assertEqual(self.get(server, host="example.org").said["Location"], f"https://{HOME}/", "browsers are led to the better page")
        asked = self.get(server)
        self.assertEqual(asked.status, 200)
        word = re.search('<script nonce="([^"]+)">', asked.body)[1]
        self.assertIn(f"script-src 'nonce-{word}'", asked.said["Content-Security-Policy"])
        self.assertNotIn('name="password"', asked.body.split("<script")[0], "without its script the form has no password to send")
        self.assertEqual(self.answer(self.get(server)), self.answer(asked), "a second look does not spoil the first page")
        right = self.answer(asked)
        done = self.post(server, right)
        self.assertEqual((done.status, self.signed()), (200, [("ann", "http-chap")]))
        self.assertRegex(done.said["Set-Cookie"], "^guest=[0-9a-f]{64}; Path=/; Max-Age=[0-9]+; HttpOnly; SameSite=Strict$")
        hotspot.SESSIONS.unlink()
        self.refused(self.post(server, right))
        self.get(server)
        self.refused(self.post(server, right))

    def test_what_http_chap_refuses(self):
        for what, make in (("a readable password", lambda asked: PASSWORD), ("a wrong password", lambda asked: self.answer(asked, "a password for the tesT")),
                           ("nothing", lambda asked: "")):
            server = self.listener("http-chap")
            with self.subTest(what):
                self.refused(self.post(server, make(self.get(server))))
        server = self.listener("http-chap")
        self.refused(self.post(server, self.answer(self.get(server)), user="bob"))
        self.tables[hotspot.READABLE] = []
        self.refused(self.post(server, self.answer(self.get(server))))

    def test_http_pap_and_its_page(self):
        server = self.listener("http-pap")
        asked = self.get(server, host="example.org")
        self.assertEqual(asked.said["Location"], f"http://{HOME}/login")
        asked = self.get(server, host=HOME + ":64872")
        self.assertIn('name="password"', asked.body)
        self.assertNotIn("<script", asked.body)
        self.refused(self.post(server, PASSWORD + "!"))
        self.assertEqual(self.post(server, PASSWORD, origin="https://example.org").status, 200, "a page elsewhere may hold the form")
        self.assertEqual(self.signed(), [("ann", "http-pap")])

    def test_a_sign_in_by_address_and_what_follows(self):
        server = self.listener("http-pap")
        self.refused(self.get(server, "/login?" + urlencode({"username": "ann", "password": PASSWORD + "!"})))
        asked = self.get(server, "/login?" + urlencode({"username": "ann", "password": PASSWORD, "dst": "", "popup": "true"}))
        self.assertIn("Connected as ann.", asked.body)
        self.assertEqual(self.signed(), [("ann", "http-pap")])
        since = hotspot._sessions()[0]["since"]
        for path in ("/", "/status", "/login", "/login?username=bob&password=x"):
            self.assertIn("Connected as ann.", self.get(server, path).body, path)
        self.assertEqual(hotspot._sessions()[0]["since"], since, "nobody signs in twice")
        self.assertEqual(self.get(server, "/other.html").status, 404)
        self.assertIn('name="password"', self.get(server, "/logout").body)
        self.assertEqual(self.signed(), [])

    def test_the_devices_and_what_they_moved(self):
        tables, moved = self.tables, {}
        with patch.object(hotspot, "_counters", lambda: moved), patch("openros_dhcp.lease_rows", lambda config: {}), \
                patch.object(hotspot.net, "load", dict):
            tables[hotspot.BASE][0]["idle-timeout"] = "5m"
            moved = {("came4F", GUEST): [300, 3], ("went4F", GUEST): [70, 1]}
            tables[hotspot.BASE][0][".id"] = "*4F"
            row, = hotspot.read(hotspot.HOST)
            self.assertEqual([row[key] for key in ("authorized", "bytes-in", "packets-in", "bytes-out", "packets-out", "idle-timeout", "uptime")],
                             [False, 300, 3, 70, 1, "00:05:00", "00:00:00"])
            self.assertNotIn("keepalive-timeout", row)
            server = self.listener("http-pap")
            self.get(server, "/login?" + urlencode({"username": "ann", "password": PASSWORD}))
            # The table of the kernel is new, and counts from the beginning.
            moved = {("came4F", GUEST): [400, 4]}
            row, = hotspot.read(hotspot.HOST)
            self.assertEqual([row.get(key) for key in ("authorized", "bytes-in", "bytes-out", "idle-timeout", "keepalive-timeout")],
                             [True, 700, 70, None, "00:02:00"])

    def test_the_page_with_encryption_wants_its_own_form(self):
        server = self.listener("https", secure=True)
        self.assertIn('name="password"', self.get(server, "/login?" + urlencode({"username": "ann", "password": PASSWORD})).body)
        self.assertEqual(self.post(server, PASSWORD, origin="https://example.org").status, 403)
        self.assertEqual(self.signed(), [])
        self.post(server, PASSWORD)
        self.assertNotIn("Connected", self.get(server, "/logout").body, "without the cookie it knows nobody")
        self.assertEqual(self.signed(), [("ann", "https")])
        self.assertNotIn("Connected", self.get(self.listener("https,http-pap"), "/").body)

    def test_both_ways_on_one_page(self):
        server = self.listener("http-chap,http-pap")
        self.assertEqual(self.post(server, self.answer(self.get(server))).status, 200)
        self.assertEqual(self.signed(), [("ann", "http-chap")])
        hotspot.SESSIONS.unlink()
        asked = self.get(server)
        self.assertIn('name="password"', asked.body.split("<script")[0], "a browser without scripts still gets in")
        self.assertEqual(self.post(server, PASSWORD).status, 200)
        self.assertEqual(self.signed(), [("ann", "http-pap")])

    def test_https_works_beside_them(self):
        server = self.listener("http-chap,https,http-pap,cookie", secure=True)
        asked = self.get(server)
        self.assertNotIn("<script", asked.body)
        self.assertEqual(self.post(server, PASSWORD, origin="http://" + HOME).status, 403)
        done = self.post(server, PASSWORD)
        self.assertRegex(done.said["Set-Cookie"], "^__Host-guest=.*; Secure; HttpOnly")
        self.assertEqual(self.signed(), [("ann", "https")])

    def test_a_cookie_stays_on_its_page(self):
        ways = "cookie,http-pap,https"
        server, other = self.listener(ways), self.listener(ways, secure=True)
        token = re.search("guest=([0-9a-f]+)", self.post(server, PASSWORD).said["Set-Cookie"])[1]
        hotspot.SESSIONS.unlink()
        self.get(other, cookie="__Host-guest=" + token)
        self.assertEqual(self.signed(), [])
        self.get(server, cookie="guest=" + token)
        self.assertEqual(self.signed(), [("ann", "cookie")])
        self.assertTrue(all(row["plain"] for row in hotspot._cookies()))

    def test_a_network_that_knows_its_devices(self):
        server = self.listener("mac")
        self.assertEqual(self.get(server, host="example.org").said["Location"], f"http://{HOME}/login")
        asked = self.get(server)
        self.assertNotIn("<form", asked.body)
        self.refused(self.post(server, PASSWORD))
        self.assertEqual(hotspot._pages({"login-by": ""}), [False])

    def test_the_digits_of_the_moment_in_an_answer(self):
        key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.tables[hotspot.USERS][-1]["otp-secret"] = key
        server = self.listener("http-chap")
        self.refused(self.post(server, self.answer(self.get(server))))
        code = hotspot.one_time(key, int(time.time()) // 30)
        self.post(server, self.answer(self.get(server), PASSWORD + code))
        self.assertEqual(self.signed(), [("ann", "http-chap")])
        hotspot.SESSIONS.unlink()
        self.refused(self.post(server, self.answer(self.get(server), PASSWORD + code)))

    def test_a_radius_server_gets_the_answer_and_not_the_password(self):
        self.tables[hotspot.PROFILE][0]["use-radius"] = True
        server, asked = self.listener("http-chap"), []
        def talk(row, port, code, attributes, password, wanted):
            asked.append((attributes, password))
            radius.packet(code, attributes, SECRET, password)
            return 2, []
        with patch.object(radius, "servers", lambda realm: [{"authentication-port": 1812}]), patch.object(radius, "_talk", talk):
            page_ = self.get(server)
            said = self.answer(page_, "known elsewhere")
            self.assertEqual(self.post(server, said, user="eve").status, 200)
        (attributes, password), = asked
        self.assertIsNone(password)
        found, at = {}, 0
        while at < len(attributes):
            found[attributes[at]] = attributes[at + 2:at + attributes[at + 1]]
            at += attributes[at + 1]
        self.assertEqual(found[3][1:].hex(), said)
        self.assertEqual(hashlib.md5(found[3][:1] + b"known elsewhere" + found[60]).digest(), found[3][1:])
        self.assertNotIn(2, found)
        self.assertEqual(self.signed(), [("eve", "http-chap")])

    def test_the_script_of_the_page(self):
        node = shutil.which("node") or shutil.which("nodejs")
        if not node:
            self.skipTest("no engine for scripts here")
        ident, challenge = 200, bytes(range(240, 256))
        words = ["", "a", "p\N{LATIN SMALL LETTER A WITH DIAERESIS}ss \N{SNOWMAN}", *("x" * size for size in range(30, 125))]
        stub = ("const made = {}, knob = {disabled: true}, box = {name: 'password', removeAttribute(key) { delete this[key]; }}; let submit;"
                "const document = {forms: [{querySelector: what => what === 'button' ? knob : box, append() {},"
                "addEventListener(kind, call) { submit = call; }}], createElement: () => made};")
        script = re.search(r"<script[^>]*>(.*)</script>", page.sign_in(["http-chap"], False, (ident, challenge))[0], re.S)[1]
        ask = (f"console.log(JSON.stringify({json.dumps(words)}.map(word => {{ box.value = word; submit(); return made.value; }})"
               ".concat([box.name || '', made.name, knob.disabled])));")
        found = json.loads(subprocess.run([node, "-e", stub + script + ask], capture_output=True, check=True, timeout=60).stdout)
        self.assertEqual(found, [page.answer(ident, word, challenge).hex() for word in words] + ["", "password", False])


class Readable(unittest.TestCase):
    """The passwords that http-chap needs are kept only as long as it is there."""
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(hotspot.provider, "ETC", folder))
        self.enterContext(patch.object(hotspot.provider, "RUN", folder))
        self.enterContext(patch.object(hotspot, "RUN", folder / "hotspot"))
        self.enterContext(patch.object(hotspot, "SPARE", folder / "hotspot/readable"))
        self.enterContext(patch.object(hotspot, "_apply", lambda t, old: None))

    def kept(self):
        return {row["name"]: row["password"] for row in hotspot.DB.load()[hotspot.READABLE]}

    def ways(self, value):
        hotspot.change(hotspot.PROFILE, "set", {".id": "*1", "login-by": value})

    def test_from_the_first_profile_to_the_last(self):
        old = hotspot.change(hotspot.USERS, "add", {"name": "old", "password": PASSWORD})
        self.assertNotIn(PASSWORD, hotspot.DB.path.read_text())
        self.ways("https,http-pap")
        new = hotspot.change(hotspot.USERS, "add", {"name": "new", "password": PASSWORD})
        self.assertEqual(self.kept(), {})
        self.ways("http-chap")
        hotspot.change(hotspot.USERS, "set", {".id": new[".id"], "password": PASSWORD + "2"})
        self.assertEqual(self.kept(), {"new": PASSWORD + "2"})
        hotspot.change(hotspot.USERS, "set", {".id": new[".id"], "name": "newer", "comment": "desk"})
        self.assertEqual(self.kept(), {"newer": PASSWORD + "2"})
        self.assertNotIn(PASSWORD, repr([hotspot.DB.read(path) for path in hotspot.SCHEMAS if path in hotspot.DEFAULTS]))
        tables = hotspot.DB.load()
        tables[hotspot.BASE].append({**hotspot.DEFAULTS[hotspot.BASE], ".id": "*7", "name": "hs", "interface": "guests", "disabled": False})
        self.assertEqual([hotspot._unreadable(tables, user) for user in tables[hotspot.USERS]], [False, True, False])
        hotspot.change(hotspot.USERS, "set", {".id": old[".id"], "password": PASSWORD})
        self.ways("http-chap,https")
        self.assertEqual(sorted(self.kept()), ["newer", "old"])
        hotspot.change(hotspot.USERS, "remove", {".id": old[".id"]})
        self.assertEqual(sorted(self.kept()), ["newer"])
        self.ways("https")
        self.assertEqual(self.kept(), {})
        self.assertNotIn(PASSWORD, hotspot.DB.path.read_text())

    def test_an_undo_brings_them_back(self):
        self.ways("http-chap")
        users = [hotspot.change(hotspot.USERS, "add", {"name": name, "password": PASSWORD + name}) for name in ("ann", "bob", "eve")]
        self.ways("https")
        hotspot.change(hotspot.USERS, "set", {".id": users[0][".id"], "name": "anna"})
        hotspot.change(hotspot.USERS, "set", {".id": users[1][".id"], "password": PASSWORD + "new"})
        hotspot.change(hotspot.USERS, "remove", {".id": users[2][".id"]})
        self.assertEqual((self.kept(), hotspot.SPARE.stat().st_mode & 0o777), ({}, 0o600))
        self.assertEqual(list(json.loads(hotspot.SPARE.read_text())), [users[0][".id"]], "nothing of a user or a password that is gone")
        self.ways("https,http-chap")
        self.assertEqual(self.kept(), {"anna": PASSWORD + "ann"})

    def test_an_older_disk_has_none(self):
        data = hotspot.DB.empty()
        del data["tables"][hotspot.READABLE]
        hotspot.validate_settings(data)
        self.assertEqual(data["tables"][hotspot.READABLE], [])

    def test_a_new_profile_has_https_alone(self):
        self.assertEqual({row["login-by"] for row in (hotspot.DB.load()[hotspot.PROFILE][0], hotspot.change(hotspot.PROFILE, "add", {"name": "p"}))}, {"https"})
        self.ways("")
        self.assertEqual(hotspot.DB.load()[hotspot.PROFILE][0]["login-by"], "")


class Garden(unittest.TestCase):
    def row(self, **more):
        return {**hotspot.DEFAULTS[hotspot.WALL], ".id": "*1", **more}

    def test_entries(self):
        for wrong in ({"method": "GET;"}, {"dst-host": ":("}, {"path": "index"}, {"method": "CONNECT", "path": "/a"}):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                web.validate(self.row(**wrong))
        self.assertTrue(web.matches("*.example.org", "www.example.org"))
        self.assertFalse(web.matches("*.example.org", "example.com"))
        self.assertTrue(web.matches(":^/a[0-9]+$", "/a12"))

    def test_the_first_entry_counts(self):
        entries = [self.row(path="/private*", action="deny"), self.row(**{"dst-host": "www.example.org", "method": "get"}),
                   self.row(**{"dst-host": "other.example.org", "src-address": "!10.0.0.0/8"})]
        with patch.object(web, "resolve", lambda host: ["198.51.100.7"]):
            def ask(method, host, path, port=80):
                row, address = web.find(entries, "10.5.50.7", method, host, path, port)
                return row and row["action"], address
            self.assertEqual(ask("GET", "www.example.org", "/"), ("allow", "198.51.100.7"))
            self.assertEqual(ask("GET", "www.example.org", "/private/x"), ("deny", None))
            self.assertEqual(ask("POST", "www.example.org", "/"), (None, None))
            self.assertEqual(ask("GET", "other.example.org", "/"), (None, None), "this guest is in the excluded network")

    def test_a_name_never_leads_to_the_router(self):
        def names(host, *rest):
            return [(0, 0, 0, "", (address, 80)) for address in ("10.5.50.1", "127.0.0.1", "169.254.169.254", "198.51.100.7")]
        with patch.object(hosts, "here", lambda dev=None: [ip.IPv4Interface("10.5.50.1/24")]), patch.object(web.socket, "getaddrinfo", names):
            self.assertEqual(web.resolve("example.org"), ["198.51.100.7"])


class Messages(unittest.TestCase):
    def reply(self, code, ident, authenticator, attributes, signed=True):
        head = struct.pack("!BBH", code, ident, 20 + len(attributes) + 18 * signed)
        if signed:
            attributes = b"\x50\x12" + hmac.digest(SECRET, head + authenticator + b"\x50\x12" + bytes(16) + attributes, "md5") + attributes
        return head + hashlib.md5(head + authenticator + attributes + SECRET).digest() + attributes

    def test_a_password_is_hidden_as_the_standard_says(self):
        # The example of RFC 2865, 7.1.
        authenticator = bytes.fromhex("0f403f9473978057bd83d5cb98f4227a")
        self.assertEqual(radius.hidden(b"arctangent", b"xyzzy5461", authenticator).hex(), "0212" + "0dbe708d93d413ce3196e43f782a0aee")

    def test_only_a_signed_answer_counts(self):
        data, ident, authenticator = radius.packet(1, radius.attribute(1, "ann"), SECRET, b"pw")
        self.assertEqual(len(data), struct.unpack("!H", data[2:4])[0])
        self.assertNotIn(b"pw", data[20:])
        granted = radius.attribute(27, 600) + radius.attribute(8, "1M/2M", radius.MIKROTIK)
        right = self.reply(2, ident, authenticator, granted)
        self.assertEqual(radius.answer(right, ident, authenticator, SECRET, (2, 3)), (2, [(27, struct.pack("!I", 600)), ((14988, 8), b"1M/2M")]))
        for wrong in (self.reply(2, ident, authenticator, granted, signed=False), self.reply(2, ident ^ 1, authenticator, granted),
                      right[:-1] + bytes((right[-1] ^ 1,)), right[:30], b""):
            self.assertIsNone(radius.answer(wrong, ident, authenticator, SECRET, (2, 3)))
        self.assertIsNone(radius.answer(right, ident, authenticator, b"another secret", (2, 3)))
        report = self.reply(5, ident, authenticator, b"", signed=False)
        self.assertEqual(radius.answer(report, ident, authenticator, SECRET, (5,)), (5, []))

    def test_what_becomes_of_a_request_is_counted(self):
        import openros_radius_counters as counters
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(counters, "FILE", folder / "counters"))
        self.enterContext(patch.object(counters, "HOSTAPD", folder / "hostapd"))
        said = []

        def server(sock):
            while said:
                data, peer = sock.recvfrom(4096)
                for answer in said.pop(0):
                    sock.sendto(self.reply(answer, data[1], data[4:20], b"") if answer else b"nonsense", peer)

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            row = {".id": "*1", "address": "127.0.0.1", "secret": SECRET.decode(), "timeout": "50ms"}
            port = sock.getsockname()[1]
            # An answer at once, one that comes to the second question after a wrong one, a refusal, and silence.
            for answers, code in (([[2]], 2), ([[0], [2]], 2), ([[3]], 3), ([[], [], []], None)):
                said[:] = answers
                thread = threading.Thread(target=server, args=(sock,))
                thread.start()
                found = radius._talk(row, port, 1, radius.attribute(1, "ann"), b"pw", (2, 3))
                thread.join()
                self.assertEqual(found and found[0], code)
        found = counters.read("*1", "127.0.0.1", port)
        self.assertLess(found.pop("rtt"), 200)
        self.assertEqual(found, {"pending": 0, "requests": 4, "accepts": 2, "rejects": 1, "resends": 3, "timeouts": 1, "bad-replies": 1})
        # hostapd has counters of its own, which begin again with the program.
        lines = """radiusAuthServerAddress=127.0.0.1
            radiusAuthClientServerPortNumber=1812
            radiusAuthClientRoundTripTime=3
            radiusAuthClientAccessRequests=9
            radiusAuthClientAccessAccepts=4
            radiusAccClientRequests=70
            radiusAuthServerAddress=192.0.2.1
            radiusAuthClientServerPortNumber=1812
            radiusAuthClientAccessRequests=1""".replace(" ", "").splitlines()
        (folder / "hostapd/ports/1/ctrl").mkdir(parents=True)
        (folder / "hostapd/ports/1/ctrl/ether2").touch()
        with patch.object(counters, "_control", lambda place: lines):
            self.assertEqual([counters.read("*2", "127.0.0.1", 1812)[name] for name in ("requests", "accepts", "rtt")], [9, 4, 30])
            counters.reset()
            self.assertEqual({*counters.read("*2", "127.0.0.1", 1812).values(), *counters.read("*1", "127.0.0.1", port).values()}, {0})
            lines[3] = "radiusAuthClientAccessRequests=2"
            self.assertEqual(counters.read("*2", "127.0.0.1", 1812)["requests"], 2)

    def test_what_an_answer_grants(self):
        number = struct.Struct("!I").pack
        granted = radius.grant([(27, number(60)), (85, number(300)), ((14988, 17), number(5)), ((14988, 18), number(1)), ((14988, 19), b"vip"),
                                (8, ip.IPv4Address("10.99.5.5").packed), (25, b"a"), (25, b"b"), (99, b"?")])
        self.assertEqual(granted, {"session-timeout": 60, "interim": 300, "limit-bytes-total": str(2 ** 32 + 5), "address-list": "vip",
                                   "address": "10.99.5.5", "class": "190361190362"})
        self.assertEqual(radius.grant([((14122, 7), number(1000)), ((14122, 8), number(2000))]), {"rate-limit": "1000/2000"})
        self.assertNotIn("address", radius.grant([(8, b"\xff\xff\xff\xfe")]), "the server leaves the address to the router")
        with self.assertRaises(radius.Denied):
            radius.grant([(8, bytes((127, 0, 0, 1)))])

    def test_ethernet_addresses(self):
        self.assertEqual([radius.mac_text("02:00:5e:0a:0b:0c", form) for form in radius.MAC_FORMATS], [
            "02:00:5E:0A:0B:0C", "02-00-5E-0A-0B-0C", "02 00 5E 0A 0B 0C", "0200:5E0A:0B0C", "02005E-0A0B0C", "02005E:0A0B0C", "02005E0A0B0C"])


class Addresses(unittest.TestCase):
    def test_the_first_free_address(self):
        config = {"pools": {"a": "10.9.0.1-10.9.0.2", "b": "10.9.1.1-10.9.1.3"}, "pool-next": {"a": "b"}}
        with patch.object(hosts.net, "load", lambda: config), patch.object(hosts, "in_use", lambda: {"10.9.0.1"}):
            self.assertEqual(hosts.free("a", ()), "10.9.0.2")
            with self.assertRaisesRegex(ValueError, "no pool"):
                hosts.free("c", ())
            with self.assertRaisesRegex(ValueError, "no free address"):
                hosts.free("b", {"10.9.1.1", "10.9.1.2", "10.9.1.3"})

    def test_a_question_for_an_address(self):
        own = bytes.fromhex("020000000001")
        guest = bytes.fromhex("020000000007")
        frame = b"\xff" * 6 + guest + b"\x08\x06" + hosts.REQUEST + guest + ip.IPv4Address("192.168.55.5").packed + bytes(6) + ip.IPv4Address("192.168.55.1").packed
        asked = hosts.asked(frame, own)
        self.assertIsNotNone(asked)
        self.assertIn("192.168.55.1", map(str, asked))
        for wrong in (frame[:30], frame.replace(hosts.REQUEST, hosts.REPLY), frame.replace(guest, own)):
            self.assertIsNone(hosts.asked(wrong, own))


if __name__ == "__main__":
    unittest.main()
