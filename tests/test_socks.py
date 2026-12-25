# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The SOCKS5 service of the router, and Socksify with it and with another server."""
import asyncio
import contextlib
import json
from pathlib import Path
import socket
import time
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1] / "rootfs/usr/local/bin"))
import sandbox  # noqa: E402,F401
import openros_provider as provider  # noqa: E402
import openros_socks as socks  # noqa: E402

SECRET = "correct horse"


def free_port():
    with socket.create_server(("127.0.0.1", 0)) as door:
        return door.getsockname()[1]


class Server:
    """A SOCKS5 server somewhere else. It answers what a test wants, and connects everything to one place."""

    def __init__(self, place, methods=(0,), user=None, code=0, bound=b"\x01\0\0\0\0", silent=False):
        self.place, self.methods, self.user, self.code, self.bound, self.silent = place, methods, user, code, bound, silent
        self.asked, self.offered = [], []

    async def __call__(self, reader, writer):
        with contextlib.suppress(asyncio.IncompleteReadError, OSError):
            await self.talk(reader, writer)
        writer.close()

    async def talk(self, reader, writer):
        _, count = await reader.readexactly(2)
        offered = await reader.readexactly(count)
        self.offered.append(offered)
        if self.silent:
            await reader.read(1)
        chosen = next((m for m in self.methods if m in offered), 255)
        writer.write(bytes((5, chosen)))
        if chosen == 2:
            name = await reader.readexactly((await reader.readexactly(2))[1])
            word = await reader.readexactly((await reader.readexactly(1))[0])
            good = (name, word) == self.user
            writer.write(bytes((1, not good)))
            if not good:
                return
        elif chosen == 255:
            return
        request = await reader.readexactly(10)
        self.asked.append((request[:4], socket.inet_ntoa(request[4:8]), int.from_bytes(request[8:], "big")))
        writer.write(bytes((5, self.code, 0)) + self.bound + b"\0\0")
        if self.code:
            return
        there = await asyncio.open_connection(*self.place)
        with contextlib.suppress(asyncio.CancelledError):
            await socks._transfer((reader, writer), there, {"tx": 0, "rx": 0})
        there[1].close()


class Socksify(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(provider, "ETC", folder))
        self.enterContext(patch.object(provider, "RUN", folder))
        self.enterContext(patch.object(socks, "boot"))
        self.enterContext(patch.object(socks, "_target", lambda cfg, sock: self.dest))
        self.dest, self.doors = ("192.0.2.80", 8080), []
        self.echo = await self.listen(self.answer)

    async def asyncTearDown(self):
        for door in self.doors:
            door.close()

    async def answer(self, reader, writer):
        writer.write(b"echo " + await reader.read(100))
        writer.write_eof()
        writer.close()

    async def listen(self, serve):
        door = await asyncio.start_server(serve, "127.0.0.1", 0)
        self.doors.append(door)
        return door.sockets[0].getsockname()

    def item(self, **more):
        return {".id": "*1", "name": "a", "port": free_port(), "socks5-server": "192.0.2.9", "socks5-port": 1080, "disabled": False,
                "connection-timeout": 5, "dst-port": 443, **more}

    async def start(self, *items, **base):
        tables = socks.DB.empty()["tables"]
        tables[socks.CLIENT] = [{**item, ".id": f"*{at}"} for at, item in enumerate(items, 1)]
        tables[socks.BASE][0].update(base)
        service = socks.Service(tables)
        await service.start()
        self.addAsyncCleanup(service.close)
        return service

    async def ask(self, port, text=b"hello"):
        reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 5)
        writer.write(text)
        writer.write_eof()
        with contextlib.suppress(ConnectionError):
            return await asyncio.wait_for(reader.read(), 10)
        return b""

    async def through(self, server, **more):
        """One connection through a server. The server is on this host, so its address stands for one elsewhere."""
        _, port = await self.listen(server)
        item = self.item(**{"socks5-port": port, **more})
        with patch.object(socks, "_outside", lambda row: True):
            service = await self.start({**item, "socks5-server": "127.0.0.1"})
            return await self.ask(item["port"]), service

    async def test_connections_go_through_the_other_server(self):
        login = {"socks5-user": "me", "socks5-password": SECRET}
        for server, more, offered in (
                (Server(self.echo), {}, b"\0"), (Server(self.echo), login, b"\0\2"),
                (Server(self.echo, (2,), (b"me", SECRET.encode())), login, b"\0\2"),
                (Server(self.echo, bound=b"\x03\x05proxy"), {}, b"\0"), (Server(self.echo, bound=b"\x04" + b"\1" * 16), {}, b"\0")):
            found, service = await self.through(server, **more)
            self.assertEqual(found, b"echo hello")
            self.assertEqual((server.offered, server.asked), ([offered], [(b"\5\1\0\1", *self.dest)]))
            self.assertEqual((service.status["faults"], service.status["clients"]), ({}, {"*1": 0}))

    async def test_what_goes_wrong_is_said(self):
        login = {"socks5-user": "me", "socks5-password": SECRET}
        for server, more, text in (
                (Server(self.echo, (2,)), {}, "none of our ways"), (Server(self.echo, (2,), (b"me", b"other")), login, "refuses the user"),
                (Server(self.echo, code=2), {}, "code 2"), (Server(self.echo, bound=b"\x09"), {}, "cannot be read"),
                (Server(self.echo, silent=True), {"connection-timeout": 1}, "in time")):
            found, service = await self.through(server, **more)
            self.assertEqual(found, b"")
            self.assertIn(text, service.status["faults"]["*1"])
            self.assertNotIn(SECRET, service.status["faults"]["*1"])
        found, service = await self.through(Server(self.echo), **{"socks5-port": free_port()})
        self.assertIn("No connection to the SOCKS5 server", service.status["faults"]["*1"])

    async def test_only_redirected_connections_and_no_circle(self):
        server = Server(self.echo)
        with patch.object(socks, "_target", side_effect=ValueError("No redirect rule sent this connection")):
            found, service = await self.through(server)
        self.assertEqual((found, server.offered, service.status["faults"]), (b"", [], {}))
        port = free_port()
        self.dest = ("127.0.0.1", port)
        found, service = await self.through(server, **{"socks5-port": port})
        self.assertIn("SOCKS5 server itself", service.status["faults"]["*1"])

    async def test_a_port_in_use_stops_only_its_item(self):
        good, bad = self.item(name="good"), self.item(name="bad")
        with socket.create_server(("0.0.0.0", bad["port"])):
            service = await self.start(bad, good)
            self.assertEqual(list(service.status["faults"]), ["*1"])
            (await asyncio.open_connection("127.0.0.1", good["port"]))[1].close()
        await service.follow()
        self.assertEqual((service.status["faults"], service.missing), ({}, []))
        (await asyncio.open_connection("127.0.0.1", bad["port"]))[1].close()

    async def test_the_service_of_this_router_works_as_before(self):
        row = {"name": "me", "password": SECRET}
        socks._prepare(socks.USERS, row)
        base = free_port()
        item = self.item(**{"socks5-server": "127.0.0.1", "socks5-port": base, "socks5-user": "me", "socks5-password": SECRET})
        self.dest = self.echo
        tables = socks.DB.empty()["tables"]
        tables[socks.BASE][0].update({"enabled": True, "port": base, "local-address": "127.0.0.1", "interface": "lo"})
        tables[socks.USERS] = [{".id": "*1", "only-one": True, "disabled": False, **row}]
        tables[socks.ACCESS] = [{".id": "*1", "action": "allow", "disabled": False}]
        tables[socks.CLIENT] = [item]
        self.assertEqual([cfg["interface"] for cfg in socks._config(tables)], ["lo", "lo"])
        with patch.object(socks, "_endpoints", return_value={self.echo}):
            service = socks.Service(tables)
            await service.start()
            self.addAsyncCleanup(service.close)
            self.assertEqual(await self.ask(item["port"]), b"echo hello")
            self.assertEqual((service.status["accepted"], service.status["hits"]), (1, {"*1": 1}))
        with patch.object(socks, "_endpoints", return_value=set()):
            self.assertEqual(await self.ask(item["port"]), b"")
        self.assertEqual(service.status["denied"], 1)

    async def test_a_client_of_the_network(self):
        row = {"name": "me", "password": SECRET}
        socks._prepare(socks.USERS, row)
        tables = socks.DB.empty()["tables"]
        tables[socks.BASE][0].update(enabled=True, port=free_port())
        tables[socks.USERS] = [{".id": "*1", "only-one": False, "disabled": False, **row}]
        tables[socks.ACCESS] = [{".id": "*1", "action": "allow", "src-address": "127.0.0.0/8", "disabled": False}]
        self.enterContext(patch.object(socks, "_endpoints", return_value=set()))
        self.enterContext(patch.object(socks, "STATUS", provider.ETC / "status"))
        service = socks.Service(tables)
        await service.start()
        self.addAsyncCleanup(service.close)

        async def through(host, text=SECRET):
            there = await asyncio.open_connection("127.0.0.1", tables[socks.BASE][0]["port"])
            name = host.encode()
            there[1].write(b"\5\1\2" + b"\1\2me" + bytes((len(text),)) + text.encode() + b"\5\1\0\3" + bytes((len(name),)) + name
                           + self.echo[1].to_bytes(2, "big"))
            with contextlib.suppress(asyncio.IncompleteReadError):
                await there[0].readexactly(2)
                if (await there[0].readexactly(2))[1]:
                    return "refused", there
                return (await there[0].readexactly(10))[1], there
            return "closed", there
        # The router itself is closed, whatever the name leads to.
        self.assertEqual((await through("localhost"))[0], 2)
        with patch.object(socks, "_leads", return_value="open"):
            code, link = await through("localhost")
            self.assertEqual(code, 0)
            tried = service.attempts["127.0.0.1"][:]
            self.assertEqual(((await through("localhost"))[0], service.attempts), (0, {"127.0.0.1": tried}))
            self.assertEqual((await through("localhost", "another word"))[0], "refused")
        service.publish("listening", set())
        listed = json.loads(socks.STATUS.read_text())["links"][0]
        self.assertEqual((listed["type"], listed["dst-address"], listed["dst-port"], listed["user"]), ("out", *self.echo, "me"))
        # A rule that is taken away ends what it let through, and a change of the port takes a new start.
        now = json.loads(json.dumps(tables))
        now[socks.ACCESS][0]["dst-address"] = "192.0.2.0/24"
        self.assertTrue(service.renew(now))
        self.assertEqual(await asyncio.wait_for(link[0].read(), 5), b"")
        now = json.loads(json.dumps(now))
        now[socks.BASE][0]["port"] += 1
        self.assertFalse(service.renew(now))

    async def test_how_many_passwords_one_address_can_try(self):
        row = {"name": "me", "password": SECRET}
        socks._prepare(socks.USERS, row)
        service = socks.Service(socks.DB.empty()["tables"])
        checked = self.enterContext(patch.object(socks, "_authenticated", side_effect=lambda account, word: word == SECRET.encode()))
        # A name that does not exist costs the same work, and is refused even with a password that fits.
        self.assertEqual([await service.knows(None, SECRET.encode(), "192.0.2.1") for _ in range(16)], [False] * 16)
        self.assertEqual(checked.call_count, 16)
        with self.assertRaisesRegex(ValueError, "Login attempt limit"):
            await service.knows(row, SECRET.encode(), "192.0.2.1")
        self.assertTrue(await service.knows(row, SECRET.encode(), "192.0.2.2"))
        service.attempts = {f"192.0.2.{n}": [time.monotonic()] * 10 for n in range(10, 20)}
        with self.assertRaisesRegex(ValueError, "Login attempt limit"):
            await service.knows(row, b"another word", "192.0.2.3")

    def test_where_a_rule_leads(self):
        def answers(*words):
            if "address" in words:
                return json.dumps([{}, {"addr_info": [{"local": "10.0.0.1"}]}])
            return json.dumps([{"type": "broadcast"} if words[-1] == "10.0.0.255" else {"type": "local"} if words[-1] == "10.7.0.1" else {}])

        def leads(dest, port=443, source="10.0.0.9", at="0.0.0.0"):
            return socks._leads({"local-address": at}, source, dest, port)
        self.enterContext(patch.object(socks, "_endpoints", return_value={("127.0.0.1", 443), ("0.0.0.0", 443), ("10.0.0.7", 443)}))
        self.enterContext(patch.object(socks.net, "command", side_effect=answers))
        self.assertEqual({leads(dest) for dest in ("203.0.113.9", "10.0.0.2", "10.0.0.7")}, {"open"})
        for dest, port in (("127.0.0.1", 53), ("127.0.0.1", 443), ("127.0.0.2", 443), ("0.0.0.0", 443), ("169.254.1.1", 80), ("224.0.0.1", 80),
                           ("10.0.0.1", 80), ("10.0.0.1", 443), ("10.7.0.1", 80), ("10.0.0.255", 80), ("255.255.255.255", 80)):
            with self.subTest(dest=dest, port=port):
                self.assertEqual(leads(dest, port), "")
        self.assertEqual((leads("127.0.0.1", source="127.0.0.1"), leads("127.0.0.1", 53, source="127.0.0.1")), ("managed", ""))
        # A server at one address leads where it always did, whatever its rules say.
        self.assertEqual([leads(dest, source="127.0.0.1", at="127.0.0.1") for dest in ("127.0.0.1", "10.0.0.7", "203.0.113.9", "10.0.0.2")],
                         ["managed", "managed", "", ""])

    def test_a_saved_server_at_one_address_stays_as_it_was(self):
        self.enterContext(patch.object(socks, "_endpoints", return_value={("127.0.0.1", 443)}))
        tables = socks.DB.empty()["tables"]
        row = {"name": "me", "password": SECRET}
        socks._prepare(socks.USERS, row)
        tables[socks.BASE][0].update({"enabled": True, "local-address": "127.0.0.1", "interface": "lo", "max-connections": 16, "port": free_port()})
        tables[socks.USERS] = [{".id": "*1", "only-one": True, "disabled": False, **row}]
        tables[socks.ACCESS] = [{".id": "*1", "action": "allow", "src-address": "127.0.0.1", "disabled": False}]
        socks.DB.path.write_text(json.dumps({"schema": 1, "tables": tables}))
        [cfg] = socks._config(socks.DB.load())
        self.assertEqual([cfg[key] for key in ("local-address", "interface", "max-connections")], ["127.0.0.1", "lo", 16])
        with self.assertRaisesRegex(ValueError, "managed HTTPS services only"):
            socks.change(socks.ACCESS, "add", {"src-address": "127.0.0.1", "dst-address": "10.0.0.0/8", "action": "allow", "disabled": False})
        socks.change(socks.ACCESS, "add", {"src-address": "127.0.0.1", "dst-address": "127.0.0.1", "dst-port": "443", "action": "allow",
                                           "disabled": False})

    def test_a_server_for_the_network_needs_a_user_and_a_rule(self):
        def now():
            return socks.read(socks.BASE)[0]["status"], [cfg["port"] for cfg in socks._config(socks.DB.load())]
        self.enterContext(patch.object(socks, "STATUS", provider.ETC / "status"))
        self.assertEqual([socks.read(socks.BASE)[0][key] for key in ("enabled", "local-address", "interface")], [False, "0.0.0.0", ""])
        port = free_port()
        with socket.create_server(("0.0.0.0", 0)) as door, self.assertRaisesRegex(ValueError, "cannot be used"):
            socks.change(socks.BASE, "set", {"enabled": True, "port": door.getsockname()[1]})
        socks.change(socks.BASE, "set", {"enabled": True, "port": port})
        self.assertEqual(now(), ("waiting for a user", []))
        user = socks.change(socks.USERS, "add", {"name": "me", "password": SECRET})
        self.assertEqual((user["disabled"], user["only-one"], now()), (False, False, ("waiting for an access rule", [])))
        socks.change(socks.ACCESS, "add", {"src-address": "10.0.0.0/24", "action": "deny", "disabled": False})
        self.assertEqual(now(), ("waiting for an access rule", []))
        for more in ({"dst-address": "10.9.0.0/24"}, {"dst-port": "80-90"}, {}):
            socks.change(socks.ACCESS, "add", {"src-address": "10.0.0.0/24", "action": "allow", "disabled": False, **more})
        self.assertEqual(now(), ("unavailable", [port]))
        service = socks.Service(socks.DB.load())
        socks.change(socks.USERS, "set", {".id": user[".id"], "disabled": True})
        self.assertEqual(now(), ("waiting for a user", []))
        self.assertFalse(service.renew(socks.DB.load()))
        socks.change(socks.USERS, "set", {".id": user[".id"], "disabled": False})
        # Users and rules can change while the server runs.
        socks.change(socks.ACCESS, "add", {"src-address": "10.0.1.0/24", "action": "allow", "disabled": False})
        for wrong in ({"version": "4"}, {"authentication-method": "none"}, {"local-address": "127.0.0.1"}, {"max-connections": 501}):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                socks.change(socks.BASE, "set", wrong)

    async def test_settings_are_checked_and_saved(self):
        def add(**more):
            return socks.change(socks.CLIENT, "add", {"name": "a", "disabled": False, "port": free_port(), "socks5-server": "192.0.2.9",
                                                      **{key.replace("_", "-"): value for key, value in more.items()}})
        for more in ({"socks5_server": "127.0.0.2"}, {"socks5_server": "0.0.0.0"}, {"socks5_server": "224.0.0.1"}, {"socks5_server": "proxy.example"},
                     {"socks5_password": SECRET}, {"socks5_user": "a\nb", "socks5_password": SECRET},
                     {"socks5_user": "x" * 256, "socks5_password": SECRET}, {"dst_address": "10.0.0.1"}, {"connection_timeout": 0}, {"port": 0},
                     {"socks5_port": 70000}):
            with self.subTest(more=more), self.assertRaises(ValueError) as caught:
                add(**more)
            self.assertNotIn(SECRET, str(caught.exception))
        self.assertEqual(socks.DB.load()[socks.CLIENT], [])
        # The service of this router is off. An item for it needs an account there.
        with self.assertRaisesRegex(ValueError, "existing account"):
            add(socks5_server="127.0.0.1")
        with socket.create_server(("0.0.0.0", 0)) as door, self.assertRaisesRegex(ValueError, "cannot be used"):
            add(port=door.getsockname()[1])
        port = free_port()
        made = add(port=port, socks5_user="me", socks5_password=SECRET, connection_timeout=3000)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            add(name="b", port=port)
        self.assertNotIn("socks5-password", made)
        [row] = socks.read(socks.CLIENT)
        self.assertEqual((row["password-set"], row["status"], row["last-error"]), (True, "stopped", ""))
        self.assertNotIn(SECRET, str(row))
        self.assertEqual(socks.DB.path.stat().st_mode & 0o777, 0o600)
        with socket.create_server(("0.0.0.0", port)):
            # The worker has the port open already.
            socks.change(socks.CLIENT, "set", {".id": made[".id"], "socks5-user": "", "socks5-password": ""})
        self.assertFalse(socks.read(socks.CLIENT)[0]["password-set"])

    async def test_a_port_can_be_used_again_at_once(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.enterContext(patch.object(socks, "STATUS", Path(folder.name) / "status.json"))
        row = self.item(name="a")
        values = {key: value for key, value in row.items() if key != ".id"}
        made = socks.change(socks.CLIENT, "add", values)
        service = await self.start(row)
        service.publish("listening", set())
        # The service closes the port of a removed item only at its next look.
        socks.change(socks.CLIENT, "remove", {".id": made[".id"]})
        socks.change(socks.CLIENT, "add", values)
        await service.close()
        status = json.loads(socks.STATUS.read_text())
        self.assertEqual(status["ports"], [row["port"]])
        for stale in ({**status, "stamp": status["stamp"] - 5}, {**status, "ports": None}, []):
            socks.STATUS.write_text(json.dumps(stale))
            self.assertEqual(socks._held(), set())


if __name__ == "__main__":
    unittest.main()
