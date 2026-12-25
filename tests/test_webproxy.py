# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The HTTP proxy: what it forwards, keeps and refuses. Servers of the tests listen on 127.0.0.2, which counts as a stranger."""
import asyncio
import ipaddress as ip
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import time
import unittest
from email.utils import formatdate
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1] / "rootfs/usr/local/bin"))
import openros_files as files
import openros_provider as provider
import openros_storage as storage
import openros_webproxy as webproxy
import openros_webproxy_server as server

SETTINGS = {"src-address": "::", "anonymous": False, "parent-proxy": "::", "parent-proxy-port": 0, "cache-administrator": "webmaster",
            "max-cache-object-size": 2048, "max-client-connections": 600, "max-server-connections": 600,
            "serialize-connections": False, "always-from-cache": False, "cache-hit-dscp": 4}
STRANGER = "127.0.0.2"
real_own = server.own


def config(access=(), direct=(), cache=(), limit=1 << 20, fresh=259200, **settings):
    def rows(given):
        return [{".id": f"*{n + 1:X}", "action": "allow", "disabled": False, **row} for n, row in enumerate(given)]
    return {"settings": {**SETTINGS, **settings}, "access": rows(access), "direct": rows(direct), "cache": rows(cache),
            "cache-limit": limit, "max-fresh": fresh}


class Rules(unittest.TestCase):
    def fits(self, row, **facts):
        usual = {"src-address": ip.ip_address("192.0.2.7"), "dst-address": ip.ip_address("198.51.100.1"), "local-port": 8080,
                 "dst-port": 80, "dst-host": "www.example.org", "method": "GET", "path": "/a/file.zip"}
        return server.Rule({".id": "*1", **row}).fits({**usual, **facts})

    def test_each_matcher_and_its_opposite(self):
        for key, yes, no in (("src-address", "192.0.2.0/24", "192.0.2.8"), ("src-address", "192.0.2.1-192.0.2.9", "10.0.0.0/8"),
                             ("dst-address", "198.51.100.1", "::/0"), ("dst-port", "80,8000-8010", "443"),
                             ("dst-host", "*.example.org", "example.org"), ("dst-host", "WWW.example.?rg", "*.example"),
                             ("dst-host", ":^www", ":^example"), ("path", "*.zip", "*.exe"), ("path", ":zip$", ":^zip"),
                             ("method", "get", "CONNECT"), ("local-port", "8080", "3128")):
            with self.subTest(key=key, yes=yes):
                self.assertTrue(self.fits({key: yes}))
                self.assertFalse(self.fits({key: "!" + yes}))
                self.assertFalse(self.fits({key: no}))
                self.assertTrue(self.fits({key: "!" + no}))

    def test_a_tunnel_has_no_path(self):
        for path in ("/x", "!/x", "*"):
            self.assertFalse(self.fits({"path": path}, path=None))

    def test_wildcards_take_no_long_time(self):
        started = time.monotonic()
        self.assertFalse(server.Glob("*a" * 200 + "b").fits("a" * 16000))
        self.assertFalse(server.Glob(":(a|a)*(a|a)*(a|a)*b$").fits("a" * 16000))
        self.assertLess(time.monotonic() - started, 2)


class Addresses(unittest.TestCase):
    def test_addresses_of_the_router_are_closed(self):
        for text in ("127.0.0.1", "127.9.9.9", "0.0.0.0", "0.1.2.3", "::1", "::", "::ffff:127.0.0.1", "224.0.0.1", "ff02::1",
                     "255.255.255.255", "2002:7f00:1::", "64:ff9b::7f00:1"):
            with self.subTest(text):
                self.assertTrue(server.closed(server.bare(text)))

    def test_addresses_of_one_link_are_closed(self):
        for text in ("169.254.169.254", "169.254.1.1", "fe80::1", "fe80::1%eth0", "64:ff9b::a9fe:a9fe", "100.100.100.200", "fd00:ec2::254"):
            with self.subTest(text):
                self.assertTrue(server.closed(server.bare(text)))

    def test_an_own_address_is_found_by_the_kernel(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            try:
                probe.connect(("192.0.2.1", 9))
            except OSError:
                self.skipTest("this machine has no route")
            mine = probe.getsockname()[0]
        self.assertTrue(server.closed(server.bare(mine)))
        self.assertFalse(server.closed(server.bare("192.0.2.1")))


class Origin:
    """A small server that says what it was asked."""

    def __init__(self):
        self.asked, self.answers = [], {}

    async def __aenter__(self):
        self.server = await asyncio.start_server(self.serve, STRANGER, 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_):
        self.server.close()

    async def serve(self, reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            text = head.decode("latin-1")
            size = next((int(line[15:]) for line in text.split("\r\n") if line.lower().startswith("content-length:")), 0)
            body = await reader.readexactly(size) if size else b""
            if "transfer-encoding: chunked" in text.lower():
                body = await reader.readuntil(b"0\r\n\r\n")
            self.asked.append((text, body))
            path = text.split(" ")[1]
            answer = self.answers.get(path, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            answer = answer(text) if callable(answer) else answer
            writer.write(answer)
            await writer.drain()
        except (EOFError, OSError):
            pass
        finally:
            writer.close()


class Proxying(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        patch = mock.patch.object(server, "own", lambda address: real_own(address) and str(address) != STRANGER)
        patch.start()
        self.addCleanup(patch.stop)
        self.origin = await Origin().__aenter__()
        self.at = f"http://{STRANGER}:{self.origin.port}"
        self.names = {}

    async def asyncTearDown(self):
        await self.origin.__aexit__()
        if hasattr(self, "listening"):
            self.listening.close()

    async def start(self, given=None, folder=None):
        self.proxy = server.Proxy(given or config(), folder)
        real = self.proxy.resolve

        async def resolve(host, port):
            return [server.bare(text) for text in self.names[host]] if host in self.names else await real(host, port)
        self.proxy.resolve = resolve
        self.listening = await asyncio.start_server(self.proxy.client, "127.0.0.1", 0, limit=server.HEAD_LIMIT)
        self.port = self.listening.sockets[0].getsockname()[1]

    async def raw(self, data, wait=5):
        """Everything that comes back until the proxy closes the connection."""
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        writer.write(data if isinstance(data, bytes) else data.encode("latin-1"))
        try:
            async with asyncio.timeout(wait):
                return (await reader.read()).decode("latin-1")
        finally:
            writer.close()

    async def get(self, url, *lines, method="GET", body=""):
        extra = "".join(line + "\r\n" for line in lines)
        return await self.raw(f"{method} {url} HTTP/1.1\r\nHost: ignored.test\r\nConnection: close\r\n{extra}\r\n{body}")

    def status(self, answer):
        return int(answer.split(" ")[1])

    # ---- forwarding ----
    async def test_a_page_is_fetched_and_the_head_is_made_anew(self):
        await self.start()
        answer = await self.get(self.at + "/a?b=c", "Proxy-Authorization: Basic x", "Connection: x-gone", "X-Gone: 1", "X-Kept: 2")
        self.assertEqual(self.status(answer), 200)
        self.assertTrue(answer.endswith("\r\n\r\nhello"))
        self.assertIn("Via: 1.1 ", answer)
        asked = self.origin.asked[0][0]
        self.assertTrue(asked.startswith("GET /a?b=c HTTP/1.1\r\nHost: " + STRANGER))
        for word in ("ignored.test", "Proxy-Authorization", "X-Gone"):
            self.assertNotIn(word, asked)
        self.assertIn("X-Kept: 2", asked)
        self.assertIn("X-Forwarded-For: 127.0.0.1", asked)
        self.assertIn("X-Proxy-ID: " + self.proxy.identity, asked)

    async def test_an_anonymous_proxy_says_nothing_of_itself(self):
        await self.start(config(anonymous=True))
        answer = await self.get(self.at + "/", "X-Forwarded-For: 192.0.2.1")
        for word in ("Via", "X-Forwarded-For", "X-Proxy-ID"):
            self.assertNotIn(word, self.origin.asked[0][0])
            self.assertNotIn(word, answer)

    async def test_a_redirected_connection_is_served_by_its_host_line(self):
        await self.start()
        answer = await self.raw(f"GET /x HTTP/1.1\r\nHost: {STRANGER}:{self.origin.port}\r\nConnection: close\r\n\r\n")
        self.assertEqual(self.status(answer), 200)
        for lines in ("", "Host: a.test\r\nHost: b.test\r\n", "Host: a.test/../\r\n", "Host: u@a.test\r\n"):
            self.assertEqual(self.status(await self.raw(f"GET /x HTTP/1.1\r\n{lines}Connection: close\r\n\r\n")), 400)

    async def test_bodies_go_both_ways(self):
        await self.start()
        self.assertEqual(self.status(await self.get(self.at + "/", "Content-Length: 4", method="POST", body="data")), 200)
        self.assertEqual(self.origin.asked[0][1], b"data")
        await self.get(self.at + "/", "Transfer-Encoding: chunked", method="PUT", body="3\r\nabc\r\n0\r\n\r\n")
        self.assertEqual(self.origin.asked[1][1], b"3\r\nabc\r\n0\r\n\r\n")
        self.origin.answers["/c"] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\nX-T: 1\r\n\r\n"
        self.assertTrue((await self.get(self.at + "/c")).endswith("\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\n"))
        self.origin.answers["/e"] = b"HTTP/1.0 200 OK\r\n\r\nuntil the end"
        self.assertTrue((await self.get(self.at + "/e")).endswith("d\r\nuntil the end\r\n0\r\n\r\n"))

    async def test_one_connection_takes_several_requests(self):
        await self.start()
        one = f"GET {self.at}/ HTTP/1.1\r\nHost: a\r\n\r\n"
        answer = await self.raw(one * 2 + one.replace("Host: a", "Host: a\r\nConnection: close"))
        self.assertEqual(answer.count("HTTP/1.1 200 OK"), 3)

    # ---- the router itself ----
    async def test_no_name_or_spelling_leads_to_the_router(self):
        await self.start()
        self.names["evil.test"] = ["127.0.0.1"]
        self.names["mixed.test"] = [STRANGER, "::1"]
        self.names["mapped.test"] = ["::ffff:127.0.0.1"]
        self.names["cloud.test"] = ["169.254.169.254"]
        for host in ("127.0.0.1", "localhost", "127.1", "2130706433", "0x7f000001", "0177.0.0.1", "0", "0.0.0.0", "[::1]",
                     "[::ffff:127.0.0.1]", "[::]", "evil.test", "EVIL.test.", "mixed.test", "mapped.test", "cloud.test",
                     "169.254.169.254", "[fe80::1]"):
            with self.subTest(host):
                self.assertEqual(self.status(await self.get(f"http://{host}:{self.port}/")), 403)
                self.assertEqual(self.status(await self.get(f"{host}:443", method="CONNECT")), 403)
        self.assertEqual(self.origin.asked, [])

    async def test_a_connection_that_ends_at_the_router_is_dropped(self):
        # The address was free when it was checked, and belongs to the router when it is used.
        await self.start()
        with mock.patch.object(server, "own", lambda address: False):
            self.assertEqual(self.status(await self.get(f"http://127.0.0.1:{self.port}/")), 403)

    async def test_a_parent_is_not_a_way_around(self):
        await self.start(config(**{"parent-proxy": STRANGER, "parent-proxy-port": self.origin.port}))
        for host in ("127.0.0.1", "localhost", "2130706433", "[::1]", "169.254.169.254"):
            self.assertEqual(self.status(await self.get(f"http://{host}/")), 403)
        self.assertEqual(self.status(await self.get("http://name.test/x")), 200)
        self.assertTrue(self.origin.asked[0][0].startswith("GET http://name.test/x HTTP/1.1\r\nHost: name.test\r\n"))
        self.proxy.configure(config(**{"parent-proxy": "127.0.0.1", "parent-proxy-port": self.port}))
        self.assertEqual(self.status(await self.get("http://name.test/x")), 403)

    async def test_the_direct_list_goes_past_the_parent(self):
        await self.start(config(direct=[{"dst-host": STRANGER}], **{"parent-proxy": STRANGER, "parent-proxy-port": 1}))
        self.assertEqual(self.status(await self.get(self.at + "/")), 200)
        self.assertEqual(self.proxy.control("hits", "direct"), {"*1": 1})
        self.names["other.test"] = [STRANGER]
        self.assertEqual(self.status(await self.get(f"http://other.test:{self.origin.port}/")), 504)

    # ---- tunnels ----
    async def test_a_tunnel_needs_a_port_that_is_open(self):
        await self.start()
        target = f"{STRANGER}:{self.origin.port}"
        self.assertEqual(self.status(await self.get(target, method="CONNECT")), 403)
        # That a client may use the proxy says nothing of other ports.
        self.proxy.configure(config([{"src-address": "127.0.0.0/8"}]))
        self.assertEqual(self.status(await self.get(target, method="CONNECT")), 403)
        self.proxy.configure(config([{"dst-port": str(self.origin.port)}]))
        answer = await self.raw(f"CONNECT {target} HTTP/1.1\r\n\r\nGET /in HTTP/1.1\r\nHost: x\r\n\r\n")
        self.assertTrue(answer.startswith("HTTP/1.1 200 Connection established\r\n\r\nHTTP/1.1 200 OK"))
        self.assertTrue(self.origin.asked[0][0].startswith("GET /in "))
        await asyncio.sleep(.05)
        self.assertEqual(self.proxy.links, {})

    async def test_what_a_tunnel_may_not_name(self):
        await self.start(config([{"method": "CONNECT"}]))
        for target in ("a.test", "a.test:0", "a.test:99999", "a.test:80:80", "/x", "u@a.test:443", "http://a.test:443", ":443", "a..b:443"):
            self.assertEqual(self.status(await self.get(target, method="CONNECT")), 400)

    # ---- messages that two programs could read differently ----
    async def test_unclear_requests_are_refused(self):
        await self.start()
        url = self.at + "/"
        for head in (f"POST {url} HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n",
                     f"POST {url} HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n",
                     f"POST {url} HTTP/1.1\r\nContent-Length: +4\r\n", f"POST {url} HTTP/1.1\r\nContent-Length : 4\r\n",
                     f"POST {url} HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n", f"POST {url} HTTP/1.0\r\nTransfer-Encoding: chunked\r\n",
                     f"POST {url} HTTP/1.1\r\nTransfer-Encoding: xchunked\r\n", f"GET {url} HTTP/1.1\r\nA: 1\r\n folded: 2\r\n",
                     f"GET {url} HTTP/1.1\r\nA: 1\n2\r\n", f"GET {url} HTTP/1.1\r\nA: 1\r2\r\n", f"GET {url} HTTP/1.1\r\nA: \0\r\n",
                     f"GET  {url} HTTP/1.1\r\n", f"GET {url} HTTP/2.0\r\n", f"GET {url}\r\n", f"G\tT {url} HTTP/1.1\r\n",
                     f"GET http://u:p@{STRANGER}/ HTTP/1.1\r\n", "GET http:///x HTTP/1.1\r\n", "GET http://a.test:x/ HTTP/1.1\r\n",
                     "GET http://a%00b/ HTTP/1.1\r\n", "GET http://a.test\\@b/ HTTP/1.1\r\n", f"GET {url} HTTP/1.1\r\n" + "A: 1\r\n" * 200):
            with self.subTest(head[:90]):
                answer = await self.raw(head + "\r\nabcd")
                self.assertEqual(self.status(answer), 400)
                self.assertEqual(answer.count("HTTP/1.1 "), 1)
        self.assertEqual(self.status(await self.raw(f"GET {url} HTTP/1.1\r\nA: " + "a" * 70000 + "\r\n\r\n")), 431)
        self.assertEqual(self.status(await self.get("ftp://a.test/")), 501)
        self.assertEqual(self.origin.asked, [])

    async def test_a_bad_chunk_ends_the_connection(self):
        await self.start()
        for body in ("zz\r\n", "3\r\nabcd\r\n", "-1\r\n", "ffffffffff\r\n"):
            answer = await self.get(self.at + "/", "Transfer-Encoding: chunked", method="POST", body=body + "GET / HTTP/1.1\r\n\r\n")
            self.assertEqual((self.status(answer), answer.count("HTTP/1.1 ")), (400, 1))

    async def test_unclear_answers_are_not_passed_on(self):
        await self.start()
        for number, answer in enumerate((b"nonsense\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
                                         b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\na",
                                         b"HTTP/1.1 101 Switching\r\n\r\n", b"HTTP/1.1 100 Continue\r\n\r\n" * 40, b"",
                                         b"HTTP/1.1 200 OK\r\nA: b\rc\r\n\r\n")):
            self.origin.answers[f"/{number}"] = answer
            with self.subTest(answer[:60]):
                self.assertEqual(self.status(await self.get(f"{self.at}/{number}")), 502)

    async def test_a_refusal_shows_no_markup_of_the_client(self):
        await self.start(config([{"action": "deny"}]))
        answer = await self.get("http://a.test/<script>alert(1)</script>")
        self.assertEqual(self.status(answer), 403)
        self.assertNotIn("<script>", answer)
        self.assertIn("webmaster", answer)

    async def test_a_request_that_comes_back_is_stopped(self):
        await self.start()
        self.assertEqual(self.status(await self.get(self.at + "/", "X-Proxy-ID: other, " + self.proxy.identity)), 508)

    # ---- rules ----
    async def test_the_first_rule_that_fits_decides(self):
        await self.start(config([{"path": "/open*"}, {"path": "/old", "action": "redirect", "action-data": "new.test/x"},
                                 {"path": "/add", "action": "url-append", "action-data": "?by=proxy"}, {"action": "deny"}]))
        self.assertEqual(self.status(await self.get(self.at + "/open/1")), 200)
        answer = await self.get(self.at + "/old")
        self.assertEqual(self.status(answer), 302)
        self.assertIn("\r\nLocation: http://new.test/x\r\n", answer)
        self.assertEqual(self.status(await self.get(self.at + "/add")), 200)
        self.assertTrue(self.origin.asked[-1][0].startswith("GET /add?by=proxy "))
        self.assertEqual(self.status(await self.get(self.at + "/other")), 403)
        self.assertEqual(self.proxy.control("hits", "access"), {"*1": 1, "*2": 1, "*3": 1, "*4": 1})
        self.proxy.control("reset", ["access", "*1"])
        self.assertEqual(self.proxy.control("hits", "access")["*1"], 0)
        self.proxy.control("reset", ["access", None])
        self.assertEqual(set(self.proxy.control("hits", "access").values()), {0})

    async def test_a_second_address_is_no_way_around_a_rule(self):
        await self.start(config([{"dst-address": "198.51.100.0/24", "action": "deny"}]))
        self.names["a.test"], self.names["b.test"] = ["198.51.100.1", STRANGER], [STRANGER, "198.51.100.1"]
        self.assertEqual(self.status(await self.get(f"http://a.test:{self.origin.port}/")), 403)
        with mock.patch.object(asyncio, "open_connection", wraps=asyncio.open_connection) as opened:
            port, self.origin.port = self.origin.port, 1
            self.assertEqual(self.status(await self.get("http://b.test:1/")), 504)
            self.assertNotIn("198.51.100.1", [call.args[0] for call in opened.call_args_list])
            self.origin.port = port

    async def test_limits(self):
        await self.start(config(**{"max-client-connections": 1}))
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        await asyncio.sleep(.05)
        with self.assertRaises((ConnectionError, IndexError)):
            self.status(await self.get(self.at + "/"))
        writer.close()
        self.proxy.configure(config(**{"max-server-connections": 0}))
        await asyncio.sleep(.05)
        self.assertEqual(self.status(await self.get(self.at + "/")), 503)

    async def test_serialized_requests_wait_for_each_other(self):
        busy = []

        class Slow(Origin):
            async def serve(self, reader, writer):
                busy.append(busy[-1] + 1 if busy else 1)
                await asyncio.sleep(.05)
                await super().serve(reader, writer)
                busy.append(busy[-1] - 1)
        async with Slow() as slow:
            await self.start(config(**{"serialize-connections": True}))
            answers = await asyncio.gather(*(self.get(f"http://{STRANGER}:{slow.port}/{n}") for n in range(4)))
        self.assertEqual({self.status(answer) for answer in answers}, {200})
        self.assertEqual(max(busy), 1)
        self.assertEqual(self.proxy.locks, {})

    # ---- the cache ----
    def page(self, *lines, body=b"kept"):
        return b"".join([b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nDate: %b\r\n" % (len(body), formatdate(usegmt=True).encode()),
                         *(line.encode() + b"\r\n" for line in lines), b"\r\n", body])

    async def test_what_is_kept_and_what_is_not(self):
        await self.start()
        old = "Last-Modified: " + formatdate(time.time() - 864000, usegmt=True)
        for name, lines, kept in (("fresh", ["Cache-Control: max-age=60"], True), ("guess", [old], True), ("none", [], False),
                                  ("private", ["Cache-Control: private, max-age=60"], False), ("store", ["Cache-Control: no-store"], False),
                                  ("cookie", ["Cache-Control: max-age=60", "Set-Cookie: a=b"], False),
                                  ("vary", ["Cache-Control: max-age=60", "Vary: Cookie"], False), ("zero", ["Cache-Control: max-age=0"], False),
                                  ("twice", ["Cache-Control: max-age=60", "Cache-Control: max-age=0"], False),
                                  ("past", ["Expires: 0"], False), ("coding", ["Cache-Control: max-age=60", "Vary: Accept-Encoding"], True)):
            self.origin.answers["/" + name] = self.page(*lines)
            before = len(self.origin.asked)
            with self.subTest(name):
                first, second = await self.get(f"{self.at}/{name}"), await self.get(f"{self.at}/{name}")
                self.assertTrue(first.endswith("\r\n\r\nkept") and second.endswith("\r\n\r\nkept"))
                self.assertEqual(len(self.origin.asked) - before, 1 if kept else 2)
                self.assertEqual("\r\nAge: " in second, kept)
        self.assertEqual(self.proxy.totals["hits"], 3)
        self.assertEqual(self.proxy.lookups["successes"], 3)
        self.assertEqual({row["uri"] for row in self.proxy.control("contents")}, {f"{self.at}/{name}" for name in ("fresh", "guess", "coding")})

    async def test_requests_that_do_not_use_the_cache(self):
        await self.start(config(cache=[{"path": "/no*", "action": "deny"}]))
        self.origin.answers.update(dict.fromkeys(("/a", "/no1"), self.page("Cache-Control: max-age=60")))
        await self.get(self.at + "/a")
        for lines, method in ((["Authorization: Basic x"], "GET"), (["Range: bytes=0-1"], "GET"), (["Content-Length: 0"], "POST"),
                              (["Cache-Control: no-store"], "GET"), (["Cache-Control: no-cache"], "GET"), (["Pragma: no-cache"], "GET")):
            before = len(self.origin.asked)
            await self.get(self.at + "/a", *lines, method=method)
            self.assertEqual(len(self.origin.asked), before + 1, lines)
        self.proxy.configure(config(**{"always-from-cache": True}))
        before = len(self.origin.asked)
        await self.get(self.at + "/a", "Cache-Control: no-cache")
        self.assertEqual(len(self.origin.asked), before)
        self.proxy.configure(config(cache=[{"path": "/no*", "action": "deny"}]))
        for _ in range(2):
            await self.get(self.at + "/no1")
        self.assertEqual(self.proxy.lookups["denied"], 2)
        self.assertIn("504", (await self.get(self.at + "/new", "Cache-Control: only-if-cached"))[:20])

    async def test_an_old_page_is_asked_for_again(self):
        await self.start()
        asked = []

        def answer(text):
            asked.append("If-None-Match" in text)
            return (b"HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=60\r\n\r\n" if asked[-1]
                    else self.page("Cache-Control: max-age=60", 'ETag: "v1"'))
        self.origin.answers["/e"] = answer
        await self.get(self.at + "/e")
        next(iter(self.proxy.cache.entries.values())).since -= 100
        self.assertTrue((await self.get(self.at + "/e")).endswith("\r\n\r\nkept"))
        self.assertTrue((await self.get(self.at + "/e")).endswith("\r\n\r\nkept"))
        self.assertEqual(asked, [False, True])
        self.assertEqual(self.proxy.refreshes["response-max-age"], 1)
        same = await self.get(self.at + "/e", 'If-None-Match: "v1"')
        self.assertEqual(self.status(same), 304)
        self.assertTrue(same.endswith("\r\n\r\n"))

    async def test_the_cache_stays_in_its_room(self):
        await self.start(config(limit=10000))
        for name in range(5):
            self.origin.answers[f"/{name}"] = self.page("Cache-Control: max-age=60", body=b"x" * 3000)
            await self.get(f"{self.at}/{name}")
        self.assertEqual([entry.key[0][-1] for entry in self.proxy.cache.entries.values()], ["2", "3", "4"])
        self.assertEqual(self.proxy.cache.used, 9000)
        self.origin.answers["/big"] = self.page("Cache-Control: max-age=60", body=b"x" * 11000)
        await self.get(self.at + "/big")
        self.assertEqual(self.proxy.inserts["no-memory"], 1)
        self.proxy.configure(config(limit=20000, **{"max-cache-object-size": 1}))
        await self.get(self.at + "/big")
        self.assertEqual(self.proxy.inserts["too-large"], 1)
        self.proxy.control("evict", self.proxy.control("contents")[0][".id"])
        self.assertEqual(self.proxy.cache.used, 6000)
        self.proxy.configure(config(limit=0))
        self.assertEqual((self.proxy.cache.used, self.proxy.control("status")["status"]), (0, "passthrough"))
        self.assertEqual(self.proxy.held, 0)

    async def test_a_cache_on_disk_outlives_the_program(self):
        import os
        with tempfile.TemporaryDirectory() as name:
            folder = os.open(name, os.O_RDONLY | os.O_DIRECTORY)
            self.addCleanup(os.close, folder)
            await self.start(folder=folder)
            self.proxy.cache.take(self.proxy.cache.load())
            self.origin.answers["/d"] = self.page("Cache-Control: max-age=60")
            await self.get(self.at + "/d")
            kept = os.listdir(name)
            self.assertEqual(len(kept), 1)
            Path(name, "stranger").write_text("x")
            os.symlink("/etc/passwd", Path(name, "0" * 64))
            again = server.Cache(folder)
            again.take(again.load())
            self.assertEqual([entry.key[0] for entry in again.entries.values()], [self.at + "/d"])
            self.assertEqual(os.listdir(name), kept)
            Path(name, kept[0]).write_bytes(b"{}\nbroken")
            before = len(self.origin.asked)
            self.assertTrue((await self.get(self.at + "/d")).endswith("\r\n\r\nkept"))
            self.assertEqual(len(self.origin.asked), before + 1)

    async def test_connections_are_listed_and_can_be_dropped(self):
        await self.start()
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        await asyncio.sleep(.05)
        row, = self.proxy.control("connections")
        self.assertEqual((row["client"], row["src-address"], row["state"]), (True, "127.0.0.1", "rx header"))
        self.proxy.control("drop", row[".id"])
        self.assertEqual(await reader.read(), b"")
        writer.close()
        with self.assertRaises(ValueError):
            self.proxy.control("drop", row[".id"])

    async def test_what_makes_no_progress_ends(self):
        await self.start()
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        await asyncio.sleep(.05)
        next(iter(self.proxy.links.values())).touched -= 31
        real = asyncio.sleep
        with mock.patch.object(server.asyncio, "sleep", lambda _: real(0)):
            watching = asyncio.create_task(self.proxy.watch())
            self.assertEqual(await reader.read(), b"")
            watching.cancel()
        writer.close()

    async def test_a_client_from_outside_needs_a_rule(self):
        outside = mock.patch.object(server, "nearby", lambda address: False)
        outside.start()
        self.addCleanup(outside.stop)
        self.enterContext(mock.patch.object(server.syslog, "syslog"))
        await self.start()
        self.assertEqual(self.status(await self.get(self.at + "/")), 403)
        self.assertIn("needs a rule in /ip/proxy/access", server.syslog.syslog.call_args[0][1])
        for _ in range(9):
            await self.get(self.at + "/")
        self.assertEqual(server.syslog.syslog.call_count, 5)
        self.proxy.configure(config(access=[{"src-address": "127.0.0.0/8"}]))
        self.assertEqual(self.status(await self.get(self.at + "/")), 200)

    async def test_only_a_rule_that_names_tunnels_opens_a_port(self):
        self.enterContext(mock.patch.object(server.syslog, "syslog"))
        await self.start()
        for rule, status in (({"method": "!GET"}, 403), ({"src-address": "127.0.0.1"}, 403), ({"method": "connect"}, 200),
                             ({"dst-port": str(self.origin.port)}, 200)):
            self.proxy.configure(config(access=[rule]))
            with self.subTest(rule):
                answer = await self.raw(f"CONNECT {STRANGER}:{self.origin.port} HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.0\r\n\r\n")
                self.assertEqual(self.status(answer), status)
        self.assertIn("only ports 443 and 563 are open", server.syslog.syslog.call_args[0][1])


class Settings(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("etc", "run", "files"):
            (root / name).mkdir(mode=0o700)
        for module, key, value in ((provider, "ETC", root / "etc"), (provider, "RUN", root / "run"), (files, "DIRECTORY", root / "files"),
                                   (webproxy, "RUN", root / "run"), (webproxy, "STATE", root / "run/settings"),
                                   (webproxy, "OWNER", root / "run/owner"), (webproxy, "CONTROL", root / "run/control"),
                                   (webproxy, "DISK", root / "disk")):
            self.enterContext(mock.patch.object(module, key, value))
        self.started, self.stopped, self.asked = [], [], []
        self.enterContext(mock.patch.object(webproxy, "_start", self.started.append))
        self.enterContext(mock.patch.object(webproxy, "_stop", lambda: self.stopped.append(1)))
        self.enterContext(mock.patch.object(webproxy, "_owner", lambda: None))
        self.enterContext(mock.patch.object(webproxy.syslog, "syslog"))
        self.root = root

    def set(self, **attrs):
        return webproxy.change(webproxy.PROXY, "set", {key.replace("_", "-"): value for key, value in attrs.items()})

    def add(self, path=webproxy.ACCESS, **attrs):
        return webproxy.change(path, "add", {key.replace("_", "-"): value for key, value in attrs.items()})

    def test_nothing_runs_and_nothing_is_saved_before_the_administrator_asks(self):
        webproxy.boot()
        self.assertEqual((self.started, webproxy.read(webproxy.PROXY)[0]["status"]), ([], "stopped"))
        self.assertFalse(webproxy.DB.path.exists())
        self.assertFalse(webproxy.DEFAULTS[webproxy.PROXY]["enabled"])

    def test_what_a_setting_may_be(self):
        for good in ({"port": "8080,3128"}, {"port": ""}, {"src_address": "192.0.2.1"}, {"parent_proxy": "2001:db8::1"}, {"max_cache_size": "none"},
                     {"max_cache_size": "4096"}, {"max_fresh_time": "2d3h"}, {"cache_path": "web-proxy"}):
            with self.subTest(good):
                self.set(**good)
        self.assertEqual(webproxy.read(webproxy.PROXY)[0]["port"], "8080")
        for bad in ({"port": "0"}, {"port": "80,80000"}, {"port": "x"}, {"src_address": "fe80::1%eth0"}, {"src_address": "name"},
                    {"parent_proxy": "proxy.test"}, {"parent_proxy": "224.0.0.1"}, {"parent_proxy_port": 65536}, {"cache_hit_dscp": 64},
                    {"max_cache_size": "0"}, {"max_cache_size": "much"}, {"max_client_connections": 0}, {"cache_path": "../etc"},
                    {"cache_path": "/rw/files"}, {"cache_path": ".x"}, {"max_fresh_time": "soon"}, {"cache_administrator": "x" * 256}):
            with self.subTest(bad), self.assertRaises(ValueError):
                self.set(**bad)

    def test_what_a_rule_may_be(self):
        self.add(src_address="192.0.2.0/24", dst_port="80,8000-8010", local_port="!8080", action="deny")
        self.assertEqual(self.add(local_port="0")["local-port"], "")
        for bad in ({"action": "drop"}, {"action": "redirect"}, {"action": "redirect", "action_data": "a b"}, {"action_data": "x"},
                    {"src_address": "192.0.2.300"}, {"dst_port": "9-3"}, {"dst_host": ":("}, {"method": "GET POST"}, {"local_port": "65536"},
                    {"local_port": "x"}, {"action": "url-append", "action_data": "x\r\ny"}):
            with self.subTest(bad), self.assertRaises(ValueError):
                self.add(**bad)
        with self.assertRaises(ValueError):
            self.add(webproxy.CACHE, action="redirect")
        with self.assertRaisesRegex(ValueError, "^src-address: Use an address"):
            self.add(src_address="secret")

    def test_a_redirect_is_kept_as_the_reference_does(self):
        row = self.add(action="redirect", action_data="HTTP://192.0.2.1/x")
        self.assertEqual(row["action-data"], "192.0.2.1/x")
        self.assertEqual(self.add(action="redirect", action_data="https://a.test/")["action-data"], "https://a.test/")
        self.assertEqual(self.add(action="url-append", action_data="http://a.test/")["action-data"], "http://a.test/")
        webproxy.change(webproxy.ACCESS, "set", {".id": row[".id"], "action": "deny"})
        self.assertEqual(webproxy.read(webproxy.ACCESS)[0]["action-data"], "")

    def test_rules_move(self):
        a, b, c = (self.add(comment=name)[".id"] for name in "abc")
        def order():
            return "".join(row["comment"] for row in webproxy.read(webproxy.ACCESS))
        for ident, destination, expected in ((c, a, "cab"), (c, "end", "abc"), (a, c, "bac"), (a, a, "bac")):
            webproxy.change(webproxy.ACCESS, "move", {".id": ident, "destination": destination})
            self.assertEqual(order(), expected)
        for ident, destination in (("*1", a), (a, "*1")):
            with self.assertRaisesRegex(ValueError, "no such item"):
                webproxy.change(webproxy.ACCESS, "move", {".id": ident, "destination": destination})
        self.assertEqual(order(), "bac")

    def test_a_start_that_fails_saves_nothing(self):
        with mock.patch.object(webproxy, "_start", side_effect=ValueError("Port 8080 is in use by another service")):
            with self.assertRaisesRegex(ValueError, "in use"):
                self.set(enabled=True)
        self.assertFalse(webproxy.read(webproxy.PROXY)[0]["enabled"])

    def firewall(self, *rules):
        storage._write(provider.ETC / "firewall.json", json.dumps({"rules": [{"table": "filter", "chain": "input", **rule} for rule in rules]}).encode())
        with mock.patch.object(webproxy, "_firewalls", lambda real=webproxy._firewalls: real()[:1]):
            return bool(webproxy.warning())

    def test_the_note_about_an_open_proxy(self):
        self.assertFalse(self.firewall())
        self.set(enabled=True)
        self.assertTrue(webproxy.syslog.syslog.called)
        drop = {"action": "drop"}
        for rules, open_ in (((), True), ((drop,), False), (({"action": "drop", "protocol": "udp"},), True),
                             (({"action": "accept", "connection-state": "established,related"}, drop), False),
                             (({"action": "accept", "protocol": "tcp", "dst-port": "8080"}, drop), True),
                             (({"action": "accept", "protocol": "tcp", "dst-port": "22"}, drop), False),
                             (({"action": "accept", "src-address": "192.168.0.0/16"}, drop), False),
                             (({"action": "drop", "in-interface": "wan"},), False), (({"action": "drop", "src-address": "192.0.2.1"},), True),
                             (({"action": "drop", "disabled": True},), True), (({"action": "drop", "chain": "forward"},), True)):
            with self.subTest(rules):
                self.assertEqual(self.firewall(*rules), open_)
        rule = self.add(src_address="192.168.0.0/16")
        self.assertTrue(self.firewall())
        self.add(action="deny")
        self.assertFalse(self.firewall())
        webproxy.change(webproxy.ACCESS, "set", {".id": rule[".id"], "src-address": ""})
        self.assertTrue(self.firewall())

    def test_the_error_page_follows_the_file(self):
        self.set(enabled=True)
        webproxy.STATE.write_text("{}")
        self.enterContext(mock.patch.object(files.safe, "guard", mock.MagicMock()))

        def page():
            return self.started[-1]["page"]
        files.save(files.PAGE, b"one")
        self.assertEqual(page(), "one")
        before = len(self.started)
        files.save("webproxy/other.html", b"x")
        self.assertEqual(len(self.started), before)
        ident = next(row for row in files.tree() if row["name"] == "webproxy/other.html")[".id"]
        files.change("file", "set", {".id": ident, "contents": "three"})
        files.change("file", "remove", {"name": files.PAGE})
        self.assertEqual(page(), "")
        files.change("file", "set", {".id": ident, "name": files.PAGE})
        self.assertEqual(page(), "three")
        files.change("file", "set", {"name": "webproxy", "new-name": "away"})
        self.assertEqual(page(), "")
        files.change("file", "copy", {"name": "away", "new-name": "webproxy"})
        self.assertEqual(page(), "three")
        files.save(files.PAGE, b"x" * (files.MAX_FILE + 1))
        self.assertEqual(page(), "")
        self.assertTrue(any("is not used" in call[0][1] for call in webproxy.syslog.syslog.call_args_list))
        files.save(files.PAGE, b"\xff\xfe")
        self.assertEqual(page(), "")
        with mock.patch.object(webproxy, "follow", side_effect=ValueError("no")), mock.patch.object(files.syslog, "syslog") as log:
            files.save(files.PAGE, b"kept")
        self.assertEqual(files.load(files.PAGE), b"kept")
        log.assert_called_once()
        webproxy.change(webproxy.PROXY, "reset-html", {})
        self.assertEqual(page(), server.PAGE)

    def test_a_page_that_is_a_link_is_not_read(self):
        (self.root / "files/webproxy").mkdir(mode=0o700)
        os.symlink("/etc/passwd", self.root / "files" / files.PAGE)
        self.set(enabled=True)
        self.assertEqual(self.started[-1]["page"], "")

    def test_settings_of_an_older_or_damaged_file(self):
        self.set(enabled=True)
        saved = json.loads(webproxy.DB.path.read_text())
        webproxy.validate_settings(saved)
        for change in ({"port": 8080}, {"enabled": "yes"}, {"extra": 1}, {"cache-path": "../x"}):
            wrong = json.loads(json.dumps(saved))
            wrong["tables"][webproxy.PROXY][0].update(change)
            with self.subTest(change), self.assertRaises(ValueError):
                webproxy.validate_settings(wrong)
        self.assertEqual(webproxy.DB.path.stat().st_mode & 0o777, 0o600)

    def test_a_cache_on_disk_needs_a_disk(self):
        with mock.patch.object(storage, "status", lambda: {"persistent": False}), self.assertRaisesRegex(ValueError, "data disk"):
            webproxy._folder("web-proxy")
        self.assertFalse((self.root / "disk/web-proxy").exists())


if __name__ == "__main__":
    unittest.main()
