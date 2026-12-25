# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""DNS over HTTPS: the client, against a server of its own that also breaks the rules."""
import datetime
import ipaddress
from pathlib import Path
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_dns_static as static  # noqa: E402
import openros_doh as doh  # noqa: E402

TYPE = b"application/dns-message"


def frame(kind, flags, stream, body=b""):
    return struct.pack("!I", len(body))[1:] + bytes([kind, flags]) + struct.pack("!I", stream) + body


# :status 200, and content-type as plain text.
GOOD = b"\x20\x88\x0f\x10" + bytes([len(TYPE)]) + TYPE


class Server:
    """Answers each question with its own bytes in capital letters. ways(number of the connection) says how."""

    def __init__(self, root, protocols=("h2",), way="good", where=("127.0.0.1", 0)):
        self.way, self.seen, self.connections, self.live = way, [], 0, []
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(root / "cert.pem", root / "key.pem")
        self.context.set_alpn_protocols(list(protocols))
        self.sock = socket.create_server(where)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def close(self):
        self.sock.close()
        for conn in self.live:
            conn.close()

    def answer(self, body):
        return body.upper()

    def accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self.serve, args=(conn, self.connections), daemon=True).start()

    def serve(self, conn, number):
        try:
            with self.context.wrap_socket(conn, server_side=True) as stream:
                self.live.append(stream)
                file = stream.makefile("rb")
                (self.http2 if stream.selected_alpn_protocol() == "h2" else self.http1)(stream, file, number)
        except (OSError, struct.error, ValueError):
            pass

    def http1(self, stream, file, number):
        while line := file.readline():
            fields = {}
            while (row := file.readline()) != b"\r\n":
                name, _, value = row.partition(b":")
                fields[name.lower()] = value.strip()
            body = file.read(int(fields[b"content-length"]))
            self.seen.append((line, fields, body))
            answer = self.answer(body)
            way = self.way
            if way == "late":
                time.sleep(5)
            if way == "silent end":
                return
            head = b"HTTP/1.1 200 OK\r\nContent-Type: " + TYPE + b"; charset=x\r\n"
            if way == "chunked":
                stream.sendall(b"HTTP/1.1 100 Continue\r\n\r\n" + head + b"Transfer-Encoding: chunked\r\n\r\n2;x=y\r\n" + answer[:2]
                               + b"\r\n%x\r\n" % (len(answer) - 2) + answer[2:] + b"\r\n0\r\nTrailer: 1\r\n\r\n")
            elif way == "until the end":
                stream.sendall(head + b"\r\n" + answer)
                return
            elif way == "too long":
                stream.sendall(head + b"Content-Length: 9999999\r\n\r\n")
            elif way == "both":
                stream.sendall(head + b"Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
            elif way == "short":
                stream.sendall(head + b"Content-Length: 50\r\n\r\nab")
                return
            elif way == "headers":
                stream.sendall(b"HTTP/1.1 200 OK\r\n" + b"X: y\r\n" * 200 + b"\r\n")
            elif way == "noise":
                stream.sendall(b"SSH-2.0-x\r\n")
            elif way == "status":
                stream.sendall(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\nContent-Length: 0\r\n\r\n")
            else:
                stream.sendall(head + b"Content-Length: %d\r\n\r\n" % len(answer) + answer)

    def http2(self, stream, file, number):
        assert file.read(24) == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        way, parts, lock = self.way, {}, threading.Lock()

        def send(*frames):
            with lock:
                stream.sendall(b"".join(frames))
        send(frame(4, 0, 0, struct.pack("!HI", 3, 4 if way == "few" else 100)))
        while head := file.read(9):
            size, kind, flags, at = int.from_bytes(head[:3], "big"), head[3], head[4], int.from_bytes(head[5:], "big")
            body = file.read(size)
            if kind == 1:
                parts[at] = body
            if kind != 0 or not flags & 1:
                continue
            self.seen.append((at, parts.pop(at), body))
            answer = self.answer(body)
            if way == "good" or way == "few":
                threading.Timer(.02, send, (frame(1, 4, at, GOOD), frame(0, 1, at, answer))).start()
            elif way == "cut":
                # Padding, a priority, a continuation, an interim answer, trailers and a ping in between.
                send(frame(1, 4, at, b"\x08\x03100"), frame(1, 0x28, at, b"\x02\0\0\0\0\x10" + GOOD[:3] + b"\0\0"), frame(9, 4, at, GOOD[3:]),
                     frame(6, 0, 0, b"12345678"), frame(0, 8, at, b"\x03" + answer[:1] + b"\0\0\0"), frame(99, 0, at, b"?"),
                     frame(0, 0, at, answer[1:]), frame(1, 5, at, b"\x00\x01a\x01b"))
            elif way == "refuse once" and number == 1:
                send(frame(3, 0, at, struct.pack("!I", 7)))
            elif way == "leave once" and number == 1:
                send(frame(7, 0, 0, struct.pack("!II", 0, 0)))
            elif way == "gone once" and number == 1:
                return
            elif way.endswith("once"):
                send(frame(1, 4, at, GOOD), frame(0, 1, at, answer))
            elif way == "late":
                pass
            elif way == "reset":
                send(frame(3, 0, at, struct.pack("!I", 2)))
            elif way == "push":
                send(frame(5, 4, at, b"\0\0\0\x02\x88"))
            elif way == "large frame":
                send(struct.pack("!I", 1 << 20)[1:] + bytes([0, 0]) + struct.pack("!I", at))
            elif way == "table":
                send(frame(1, 4, at, b"\xc0"))
            elif way == "table size":
                send(frame(1, 4, at, b"\x3f\xe1\x1f\x88"))
            elif way == "number":
                send(frame(1, 4, at, b"\xff" * 12))
            elif way == "headers":
                send(frame(1, 0, at, b"\x20" * 9), *[frame(9, 0, at, b"\x20" * 16000)] * 6)
            elif way == "padding":
                send(frame(1, 4, at, GOOD), frame(0, 9, at, b"\x09ab"))
            elif way == "too long":
                send(frame(1, 4, at, GOOD), *[frame(0, 0, at, b"x" * 16000)] * 5)
            elif way == "status":
                send(frame(1, 5, at, b"\x8d"))
            elif way == "kind":
                send(frame(1, 4, at, b"\x88"), frame(0, 1, at, answer))
            elif way == "empty":
                send(frame(1, 5, at, GOOD))


class Doh(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        key, now = ec.generate_private_key(ec.SECP256R1()), datetime.datetime.now(datetime.UTC)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "doh.test")])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(5)
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("doh.test"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
                .add_extension(x509.BasicConstraints(True, None), True).sign(key, hashes.SHA256()))
        (cls.root / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (cls.root / "key.pem").write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    def trusted(self):
        return ssl.create_default_context(cafile=str(self.root / "cert.pem"))

    def server(self, way="good", protocols=("h2",)):
        server = Server(self.root, protocols, way)
        self.addCleanup(server.close)
        return server

    def client(self, server, host="doh.test", path="/dns-query", **words):
        words = {"context": self.trusted, "addresses": lambda host: ["127.0.0.1"], "timeout": 3, **words}
        client = doh.Client(f"https://{host}:{server.port}{path}", **words)
        self.addCleanup(client.close)
        return client

    def test_http2_sends_what_the_standard_asks(self):
        server = self.server()
        client = self.client(server, path="/q?a=b")
        self.assertEqual([client.ask(b"abc"), client.ask(b"def")], [b"ABC", b"DEF"])
        self.assertEqual((server.connections, [row[0] for row in server.seen]), (1, [1, 3]))
        head = doh.headers(server.seen[0][1])
        self.assertEqual(head, {":method": "POST", ":scheme": "https", ":path": "/q?a=b", ":authority": f"doh.test:{server.port}",
                                "accept": TYPE.decode(), "content-type": TYPE.decode(), "content-length": "3"})

    def test_many_questions_share_the_connections(self):
        for protocols, way, most in ((("h2",), "good", 1), (("h2",), "few", 5), (("http/1.1",), "good", 5)):
            with self.subTest(protocols=protocols, way=way):
                server, found = self.server(way, protocols), []
                client = self.client(server, connections=5)
                client.ask(b"first")
                threads = [threading.Thread(target=lambda n=n: found.append((n, client.ask(b"q%d" % n)))) for n in range(40)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()
                self.assertEqual(sorted(found), [(n, b"Q%d" % n) for n in range(40)])
                self.assertLessEqual(server.connections, most)

    def test_all_that_http2_allows_is_understood(self):
        self.assertEqual(self.client(self.server("cut")).ask(b"abc"), b"ABC")

    def test_an_unanswered_question_is_asked_again(self):
        for way in ("refuse once", "leave once", "gone once"):
            with self.subTest(way):
                server = self.server(way)
                client = self.client(server)
                self.assertEqual((client.ask(b"abc"), client.ask(b"d"), server.connections), (b"ABC", b"D", 2))

    def test_a_server_that_breaks_the_rules(self):
        for way in ("reset", "push", "large frame", "table", "table size", "number", "headers", "padding", "too long", "status", "kind",
                    "empty"):
            with self.subTest(way):
                start = time.monotonic()
                with self.assertRaises(doh.Failure):
                    self.client(self.server(way)).ask(b"abc")
                self.assertLess(time.monotonic() - start, 2)
        for way in ("too long", "both", "short", "headers", "noise", "status", "silent end"):
            with self.subTest("HTTP/1.1 " + way), self.assertRaises(doh.Failure):
                self.client(self.server(way, ("http/1.1",))).ask(b"abc")

    def test_http1(self):
        server = self.server(protocols=("http/1.1",))
        client = self.client(server)
        self.assertEqual([client.ask(b"abc"), client.ask(b"def")], [b"ABC", b"DEF"])
        self.assertEqual((server.connections, server.seen[0][0]), (1, b"POST /dns-query HTTP/1.1\r\n"))
        self.assertEqual(server.seen[0][1][b"host"], b"doh.test:%d" % server.port)
        self.assertEqual([self.client(self.server(way, ("http/1.1",))).ask(b"abc") for way in ("chunked", "until the end")], [b"ABC"] * 2)

    def test_time_is_limited(self):
        for protocols in (("h2",), ("http/1.1",)):
            server, start = self.server("late", protocols), time.monotonic()
            client = self.client(server, timeout=.3)
            with self.assertRaisesRegex(doh.Failure, "in time"):
                client.ask(b"abc")
            self.assertLess(time.monotonic() - start, 1)
            # The way to a server that said nothing may be gone. The next question takes another connection.
            server.way = "good"
            client.timeout = 3
            self.assertEqual((client.ask(b"abc"), server.connections), (b"ABC", 2))

    def test_only_so_many_wait(self):
        client = self.client(self.server("late"), queries=2, timeout=.5)
        threads = [threading.Thread(target=lambda: self.assertRaises(doh.Failure, client.ask, b"a")) for _ in range(2)]
        for thread in threads:
            thread.start()
        time.sleep(.1)
        with self.assertRaisesRegex(doh.Failure, "too many"):
            client.ask(b"b")
        for thread in threads:
            thread.join()

    def test_the_certificate(self):
        server = self.server()
        for words, said in (({"context": ssl.create_default_context}, "certificate"), ({"host": "other.test"}, "certificate")):
            with self.assertRaisesRegex(doh.Failure, said):
                self.client(server, **words).ask(b"abc")
        self.assertEqual(server.seen, [])
        self.assertEqual(self.client(server, host="127.0.0.1").ask(b"abc"), b"ABC")
        from openros_dns_proxy import Trust
        self.assertEqual(self.client(server, host="other.test", context=lambda: Trust(None).context(False)).ask(b"abc"), b"ABC")
        with self.assertRaisesRegex(doh.Failure, "trusted certificates"):
            self.client(server, context=lambda: Trust(None).context(True)).ask(b"abc")

    def test_trust_comes_from_the_part_that_is_root(self):
        import openros_dns_proxy as proxy
        server = self.server()
        for told, good in (({"builtin": False, "own": (self.root / "cert.pem").read_text()}, True), ({"builtin": False, "own": ""}, False),
                           ({"builtin": True, "own": ""}, False), ({"builtin": True, "own": (self.root / "cert.pem").read_text()}, True), ({}, False)):
            with self.subTest(told=str(told)[:40]):
                ours, theirs = socket.socketpair()
                with ours, theirs:
                    threading.Thread(target=lambda: (proxy._get(ours), proxy._put(ours, told)), daemon=True).start()
                    trust = proxy.Trust(theirs)
                    client = self.client(server, context=lambda: trust.context(True))
                    if good:
                        self.assertEqual(client.ask(b"abc"), b"ABC")
                    else:
                        self.assertRaises(doh.Failure, client.ask, b"abc")

    def test_a_server_that_is_not_there(self):
        with socket.create_server(("127.0.0.1", 0)) as sock:
            port = sock.getsockname()[1]
        asked = []
        client = doh.Client(f"https://doh.test:{port}/", context=self.trusted, addresses=lambda host: asked.append(host) or ["127.0.0.1"], timeout=1)
        self.addCleanup(client.close)
        for _ in range(5):
            with self.assertRaisesRegex(doh.Failure, "cannot be reached"):
                client.ask(b"abc")
        # Not tried again for each question of the same second.
        self.assertEqual(asked, ["doh.test"])
        client.close()
        with self.assertRaises(doh.Failure):
            client.ask(b"abc")

    def test_the_address_of_a_server(self):
        for url, want in (("https://a.test", ("a.test", 443, "/")), ("https://A.test.:8443/q?x=1", ("a.test", 8443, "/q?x=1")),
                          ("https://192.0.2.1/dns-query", ("192.0.2.1", 443, "/dns-query")),
                          ("https://[2001:db8::1]/q", ("2001:db8::1", 443, "/q")), ("https://dns/q", ("dns", 443, "/q"))):
            self.assertEqual(doh.endpoint(url), want)
        for url in ("x", "http://a.test/q", "https://", "https://a.test/q,https://b.test/q", "https://u:p@a.test/", "https://a.test/#x",
                    "https://a.test:0x/", "https://a.test:99999/", "https://a.test:/", "https://a b/", "https://a.test/\r\nX: y",
                    "https://192.0.2/", "https://1.2.3.256/", "https://-a.test/", "https://a..test/", "https://a,b/", "https://[fe80::1%25x]/",
                    "https://" + "a" * 64 + ".test/", "https://a.test/" + "x" * 1024, "https://\u00e4.test/", None):
            with self.subTest(str(url)[:40]), self.assertRaises(ValueError):
                doh.endpoint(url)
        self.assertEqual(doh.Client("https://[2001:db8::1]:8443/q", context=None, addresses=None).authority, "[2001:db8::1]:8443")

    def test_texts_in_the_short_code(self):
        # From the examples of RFC 7541.
        for data, text in (("f1e3c2e5f23a6ba0ab90f4ff", "www.example.com"), ("a8eb10649cbf", "no-cache"), ("6402", "302"),
                           ("aec3771a4b", "private"), ("640eff", "307"), ("d07abe941054d444a8200595040b8166e082a62d1bff",
                                                                          "Mon, 21 Oct 2013 20:13:21 GMT"),
                           ("9d29ad171863c78f0b97c8e9ae82ae43d3", "https://www.example.com"), ("9bd9ab", "gzip")):
            self.assertEqual(doh._unpacked(bytes.fromhex(data)), text)
        self.assertIsNone(doh._unpacked(b"\xff\xff\xff\xff"))
        self.assertEqual(doh.headers(bytes.fromhex("4882640258 85aec3771a4b".replace(" ", ""))), {":status": "302", "cache-control": "private"})
        self.assertEqual(len(doh.STATIC), 61)


class Settings(unittest.TestCase):
    def test_off_until_a_server_is_named(self):
        limits = static.limits({})
        self.assertEqual(limits["doh"], {"url": "", "verify": False, "connections": 5, "queries": 50, "timeout": 5})
        self.assertIsNone(limits["vrf"])

    def test_values(self):
        dns = {}
        static.change(dns, {"use-doh-server": "https://a.test/q", "verify-doh-cert": "yes", "doh-timeout": "999ms", "vrf": "main",
                            "doh-max-server-connections": "5", "doh-max-concurrent-queries": "60"})
        self.assertEqual(dns, {"use-doh-server": "https://a.test/q", "verify-doh-cert": True, "doh-timeout": "999ms",
                               "doh-max-concurrent-queries": "60"})
        self.assertIsNone(static.warning(static.settings(dns)))
        static.change(dns, {"verify-doh-cert": "no"})
        self.assertIn("not checked", static.warning(static.settings(dns)))
        static.change(dns, dict.fromkeys(dns, ""))
        self.assertEqual(dns, {})
        for name, value in (("doh-max-server-connections", "0"), ("doh-max-concurrent-queries", "0"), ("doh-timeout", "0s"),
                            ("doh-timeout", "61s"), ("use-doh-server", "http://a.test"), ("verify-doh-cert", "maybe"), ("vrf", "a b")):
            with self.subTest(name), self.assertRaises(ValueError):
                static.change({}, {name: value})


if __name__ == "__main__":
    unittest.main()
