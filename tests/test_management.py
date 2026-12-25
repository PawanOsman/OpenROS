# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Offline management contract tests. Never bind a port or run the host CLI."""
import argparse
import base64
import importlib.machinery
import importlib.util
import io
import ipaddress
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

BIN = Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"
sys.path.insert(0, str(BIN))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import engine_fixture
import openros_admin as admin
import openros_conntrack as conntrack
import openros_engine_menus as engine_menus
import openros_firewall as firewall
import openros_firewall_rules as firewall_rules
import openros_ipv6 as ipv6
import openros_management as management
import openros_provider as provider
import openros_sign_in as sign_in
import openros_system_accounts as accounts


def load(name):
    loader = importlib.machinery.SourceFileLoader(name, str(BIN / name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


web, wire, winbox, mndp = map(load, ("openros-api", "openros-rosapi", "openros-winbox", "openros-mndp"))


class MemorySocket:
    def __init__(self, data):
        self.incoming = io.BytesIO(data)
        self.outgoing = bytearray()

    def recv(self, size):
        return self.incoming.read(size)

    def sendall(self, buf):
        self.outgoing.extend(buf)

    def makefile(self, *args):
        return self.incoming

    def settimeout(self, seconds):
        pass

    def getpeername(self):
        return "127.0.0.1", 40000


class ManagementTests(unittest.TestCase):
    def setUp(self):
        mock_cli = patch.object(management, "cli", return_value=[
            {"name": "lan", "mtu": "1500"}, {"name": "wan", "mtu": "1400"}])
        self.cli = mock_cli.start()
        self.addCleanup(mock_cli.stop)
        # The web handler consults saved service tables: never the ones of the machine running the tests.
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for name in ("ETC", "RUN"):
            mock = patch.object(provider, name, Path(folder.name))
            mock.start()
            self.addCleanup(mock.stop)
        # Nor the files of the firewall, among them the locks a rule takes while it looks up its names.
        for module, names in ((firewall, ("STATE", "NAMES", "TIMED", "ROUTES", "GROUPS")), (firewall_rules, ("NUMBERS",)),
                              (conntrack, ("STATE",)), (ipv6, ("STATE", "RUN")), (accounts, ("LOGINS", "PRESENT"))):
            for name in names:
                mock = patch.object(module, name, Path(folder.name) / f"{module.__name__}-{name.lower()}")
                mock.start()
                self.addCleanup(mock.stop)
        mock = patch.object(admin, "HISTORY", Path(folder.name) / "history.json")
        mock.start()
        self.addCleanup(mock.stop)
        # The command engine saves item ids of its own and asks the system for its interfaces.
        engine_fixture.private(self, folder.name)
        links = {name: {"mac": "", "mtu": "1500", "running": True, "bridge": False, "master": ""}
                 for name in ("lan", "wan")}
        mock = patch.object(engine_menus.System, "interfaces", return_value=links)
        mock.start()
        self.addCleanup(mock.stop)

    def http(self, method, path, payload=None, *, auth=True, csrf=True, origin=None, more=(), kind="application/json"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode() if payload is not None else b""
        headers = [f"{method} {path} HTTP/1.0", "Host: localhost", f"Content-Length: {len(body)}", *more]
        if kind:
            headers.append("Content-Type: " + kind)
        if auth:
            headers.append("Authorization: Basic " + base64.b64encode(b"root:mock").decode())
        if csrf:
            headers.append("X-OpenROS-Request: 1")
        if origin:
            headers.append("Origin: " + origin)
        sock = MemorySocket(("\r\n".join(headers) + "\r\n\r\n").encode() + body)
        with patch.object(management, "verify_password", side_effect=lambda u, p: u == "root" and p == "mock"), \
                patch.object(management, "account_revision", return_value=b"active"), patch.object(sign_in, "say"):
            web.Handler(sock, ("127.0.0.1", 1234), None)
        head, data = bytes(sock.outgoing).split(b"\r\n\r\n", 1)
        self.assertNotIn(b"Access-Control-Allow-Origin", head)
        return int(head.split()[1]), json.loads(data) if data[:1] in (b"{", b"[", b'"') else data.decode()

    def backend(self):
        """Answer REST with what the backends keep, as the windows read it. test_engine_sections has the other shape."""
        for module in (web, wire):
            mock = patch.object(module, "execute", side_effect=lambda *args, reference=False, **more: management.execute(*args, **more))
            mock.start()
            self.addCleanup(mock.stop)

    def test_authentication_precedes_every_resource(self):
        for path in ("/", "/webfig/", "/api/monitor", "/api/dashboard", "/rest/interface",
                     "/api/features", "/rest/system/script", "/rest/interface/wireguard"):
            self.assertEqual(self.http("GET", path, auth=False)[0], 401)
        self.assertEqual(self.http("POST", "/api/exec", {"cmd": "openros interface print"}, auth=False)[0], 401)
        self.cli.assert_not_called()

    def test_csrf_and_command_authorization(self):
        payload = {"cmd": "openros interface print"}
        self.assertEqual(self.http("POST", "/api/exec", payload, csrf=False)[0], 403)
        self.assertEqual(self.http("POST", "/api/exec", payload, origin="https://untrusted.invalid")[0], 403)
        for cmd in ("openros system reboot", "openros system backup save", "openros user add", "openros password"):
            self.assertGreaterEqual(self.http("POST", "/api/exec", {"cmd": cmd})[0], 400)
        self.assertGreaterEqual(self.http("GET", "/rest/system/identity/set?name=changed")[0], 400)
        self.cli.assert_not_called()
        self.assertEqual(self.http("POST", "/api/exec", payload, origin="http://localhost")[0], 200)
        self.cli.assert_called_once_with("interface", "print")

    def test_a_program_needs_no_header_of_ours(self):
        """What a browser sends with every request of a page keeps the check. Our own page adds the header."""
        with patch.object(web, "rest", return_value={}) as served:
            for method, path in (("POST", "/rest/ip/pool/print"), ("PUT", "/rest/ip/pool"), ("PATCH", "/rest/ip/pool/*1"), ("DELETE", "/rest/ip/pool/*1")):
                self.assertLess(self.http(method, path, {}, csrf=False)[0], 300)
            self.assertEqual(self.http("POST", "/rest/ip/pool/print", csrf=False, kind=None)[0], 200)
            served.reset_mock()
            for header in ("Origin: http://localhost", "Origin: null", "Origin: https://untrusted.invalid", "Referer: http://localhost/webfig/",
                           "Sec-Fetch-Site: same-origin", "Sec-Fetch-Site: none", "Sec-Fetch-Mode: cors", "Cookie: other=1"):
                for method in ("POST", "PUT", "PATCH", "DELETE"):
                    with self.subTest(header=header, method=method):
                        self.assertEqual(self.http(method, "/rest/ip/pool/*1", {}, csrf=False, more=[header])[0], 403)
            # Outside of /rest/, and without credentials in the request, nothing changes.
            for path in ("/api/exec", "/webfig/session", "/rest", "/api/../rest/ip/pool/print"):
                with self.subTest(path=path):
                    self.assertEqual(self.http("POST", path, {}, csrf=False)[0], 403)
            self.assertEqual(self.http("POST", "/rest/ip/pool/print", {}, csrf=False, auth=False)[0], 401)
            served.assert_not_called()

    def test_a_body_says_that_it_is_json(self):
        """A plain form of a foreign page cannot send this type without asking first, and nobody answers that."""
        body = b'{"name": "x"}'
        with patch.object(web, "rest", return_value={}) as served:
            for kind in (None, "text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "application/JSON2"):
                for data in (body, b"") if kind else (body,):
                    with self.subTest(kind=kind, body=data):
                        code, answer = self.http("POST", "/rest/ip/pool/add", data, csrf=False, kind=kind)
                        self.assertEqual((code, answer["error"], answer["message"]), (415, 415, "Unsupported Media Type"))
                        self.assertIn("Content-Type: application/json", answer["detail"])
            served.assert_not_called()
            self.assertEqual(self.http("POST", "/rest/ip/pool/add", body, csrf=False, kind="application/json; charset=utf-8")[0], 200)
            for data in (b"{", b"[]", b"null", b'"a"'):
                self.assertEqual(self.http("POST", "/rest/ip/pool/add", data, csrf=False),
                                 (400, {"detail": "Invalid JSON", "error": 400, "message": "Bad Request"}))

    def test_other_origins_get_no_permission(self):
        """http() checks each answer for Access-Control-Allow-Origin."""
        for path in ("/rest/ip/pool", "/api/exec", "/webfig/session"):
            code, answer = self.http("OPTIONS", path, csrf=False, more=["Access-Control-Request-Method: POST", "Origin: https://untrusted.invalid"])
            self.assertEqual(code, 501)
        source = "".join((BIN / name).read_text(encoding="utf-8") for name in ("openros-api", "openros_webfig.py")).lower()
        self.assertNotIn("access-control-allow", source)

    def test_errors_of_rest(self):
        self.assertEqual(self.http("GET", "/rest/interface", auth=False), (401, {"error": 401, "message": "Unauthorized"}))
        self.assertEqual(self.http("GET", "/api/monitor", auth=False), (401, {"error": "Sign in with a user name and a password of this router"}))
        for method, path, code, detail in (
                ("GET", "/rest/foo", 400, "no such command or directory (foo)"),
                ("GET", "/rest/ip", 400, "no such command or directory (print)"),
                ("GET", "/rest/put", 400, "no such command"),
                ("GET", "/rest/ip/address/print", 400, "no such command"),
                ("GET", "/rest/interface/nosuch", 400, "no such command or directory (nosuch)"),
                ("GET", "/rest/ip/address/lan", 400, "no such command prefix"),
                ("GET", "/rest/interface/*99", 404, None),
                ("POST", "/rest/ip/pool", 400, "no such command"),
                ("POST", "/rest/ip/pool/foo", 400, "no such command"),
                ("POST", "/rest/foo/bar", 400, "no such command or directory (foo)"),
                ("PATCH", "/rest/ip/pool", 400, "missing or invalid resource identifier"),
                ("DELETE", "/rest/interface/nosuch", 400, "missing or invalid resource identifier"),
                ("PUT", "/rest/ip/pool/*1", 400, "missing or invalid resource identifier"),
                ("PUT", "/rest/put", 400, "missing or invalid resource identifier")):
            with self.subTest(method=method, path=path):
                message = {400: "Bad Request", 404: "Not Found"}[code]
                self.assertEqual(self.http(method, path, None if method == "GET" else {}),
                                 (code, {**({"detail": detail} if detail else {}), "error": code, "message": message}))

    def test_an_item_by_its_name(self):
        code, row = self.http("GET", "/rest/interface/lo")
        self.assertEqual((code, row.get("name")), (200, "lo"), row)
        self.assertEqual(self.http("GET", "/rest/interface/lo?.proplist=name"), (200, {"name": "lo"}))
        self.assertEqual(self.http("GET", "/rest/interface/" + row[".id"])[1]["name"], "lo")
        real = web.execute
        # The change itself would reach the computer that runs the test.
        with patch.object(web, "execute", side_effect=lambda path, *given, **options: [] if path == "interface/set" else real(path, *given, **options)) as call:
            self.http("PATCH", "/rest/interface/lo", {"comment": "own"})
        self.assertEqual(call.call_args_list[-1].args[:2], ("interface/set", {"comment": "own", ".id": row[".id"]}))

    def test_rest_query_projection_and_stable_ids(self):
        self.backend()
        code, rows = self.http("GET", "/rest/interface?name=lan&.proplist=name,.id")
        self.assertEqual(code, 200)
        self.assertEqual(len(rows), 1)
        ident = rows[0][".id"]
        self.assertEqual(rows[0], {"name": "lan", ".id": ident})
        self.cli.return_value.reverse()
        self.assertEqual(self.http("GET", "/rest/interface/" + ident)[1]["name"], "lan")
        self.assertEqual(self.http("GET", "/rest/interface/*missing")[0], 404)
        self.assertEqual(self.http("PATCH", "/rest/interface/" + ident, {"mtu": 1492})[0], 200)
        self.cli.assert_called_with("interface", "set", "lan", "mtu=1492")

    def test_rest_nat_lifecycle(self):
        self.backend()
        path = "/rest/ip/firewall/nat"
        rule = {"action": "dst-nat", "chain": "dstnat", "protocol": "tcp", "in-interface": "wan",
                "dst-port": "443", "to-addresses": "192.0.2.20", "to-ports": "8443"}
        with patch("openros_firewall.change", return_value={".id": "*2"}) as change:
            self.assertEqual(self.http("PUT", path, rule), (201, {".id": "*2"}))
            change.assert_called_once_with("nat", "add", rule, None)
            self.assertEqual(self.http("DELETE", path + "/*2")[0], 204)
            change.assert_called_with("nat", "remove", {}, "*2")
            self.assertEqual(self.http("PUT", path, {**rule, "unknown": 1})[0], 400)
            self.assertEqual(change.call_count, 2)

    def test_firewall_address_list(self):
        import openros_safemode as safe
        import openros_sections as sections
        record = {"list": "clients", "address": "192.0.2.0/24"}
        rule = {"chain": "forward", "action": "accept", "src-address-list": "clients"}
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(firewall, "STATE", Path(folder) / "firewall.json"), \
                patch.object(firewall, "_apply") as apply, patch.object(safe, "guard") as guard, \
                patch.object(firewall, "_listing", return_value=[]), \
                patch.object(firewall, "_nft", side_effect=ValueError("No such file or directory")), \
                patch.object(sections, "remember_native"):
            # The command engine edits the firewall in its own transaction: one lock, one nftables load.
            code, created = self.http("PUT", "/rest/ip/firewall/address-list", record)
            self.assertEqual(code, 201)
            self.assertEqual({key: created[key] for key in (".id", "list", "address", "disabled", "dynamic")},
                             {".id": "*1", **record, "disabled": "false", "dynamic": "false"})
            guard.assert_called_once_with(["ip", "firewall", "address-list", "add"])
            management.execute("/ip/firewall/filter/add", rule)
            saved = json.loads((Path(folder) / "firewall.json").read_text())
            self.assertEqual(saved["address-list"], [{".id": "*1", **record}])
            self.assertEqual(saved["rules"], [{".id": "*2", **rule}])
            self.assertEqual(apply.call_count, 2)
            # A property the firewall cannot enforce is refused. Nothing is saved for it.
            for refused in ({"chain": "forward", "action": "tarpit"}, {"chain": "forward", "tls-host": "example.com"},
                            {"chain": "forward", "nosuch": "1"}, {"action": "accept"}):
                with self.subTest(refused=refused):
                    self.assertEqual(self.http("PUT", "/rest/ip/firewall/filter", refused)[0], 400)
            self.assertEqual(apply.call_count, 2)
            code, rows = self.http("GET", "/rest/ip/firewall/filter")
            self.assertEqual((code, [row["src-address-list"] for row in rows]), (200, ["clients"]))
            # Turning a rule off and on again reaches the firewall both times.
            target = "/rest/ip/firewall/filter/" + rows[0][".id"]
            self.assertEqual(self.http("PATCH", target, {"disabled": True})[0], 200)
            self.assertIs(json.loads((Path(folder) / "firewall.json").read_text())["rules"][0]["disabled"], True)
            self.assertEqual(self.http("PATCH", target, {"disabled": False})[0], 200)
            self.assertNotIn("disabled", json.loads((Path(folder) / "firewall.json").read_text())["rules"][0])
            self.assertEqual(apply.call_count, 4)
            self.assertEqual(self.http("DELETE", "/rest/ip/firewall/filter/" + rows[0][".id"])[0], 204)
            self.assertEqual(json.loads((Path(folder) / "firewall.json").read_text())["rules"], [])
        self.cli.assert_not_called()

    def test_rest_network_only_public_fields(self):
        self.backend()
        import openros_winbox_objects as wb
        path = "/rest/interface/wireguard"
        row = {"name": "tun0", "listen-port": 13231, "public-key": "public",
               "private-key": "private", "preshared-key": "hidden"}
        with patch.object(wb, "cli", return_value=[row]) as cli:
            code, rows = self.http("GET", path)
            self.assertEqual(code, 200)
            self.assertEqual(set(rows[0]), {".id", "name", "listen-port", "public-key"})
            cli.reset_mock()
            for key in ("private-key", "preshared-key", "public-key", "key", "command"):
                self.assertEqual(self.http("PUT", path, {"name": "wg0", key: "blocked"})[0], 400)
            self.assertEqual(self.http("DELETE", path + "/" + rows[0][".id"], csrf=False, origin="http://localhost")[0], 403)
            cli.assert_not_called()
            self.assertEqual(self.http("DELETE", path + "/" + rows[0][".id"])[0], 204)
            cli.assert_called_with("interface", "remove", "tun0")

    def test_rest_dhcp_uses_typed_fields(self):
        self.backend()
        path = "/rest/ip/dhcp-server"
        body = {"name": "office", "interface": "br1", "address-pool": "range", "disabled": True}
        self.cli.return_value = {".id": "*1A", **body}
        code, result = self.http("PUT", path, body)
        self.assertEqual((code, result[".id"]), (201, "*1A"))
        # The section schema checks names and types. The values then reach the
        # same network transaction and conflict checks as the local console.
        self.cli.assert_called_once_with("ip", "dhcp-server", "add", "name=office", "interface=br1",
                                         "address-pool=range", "disabled=true")
        self.assertEqual(self.http("PATCH", path + "/*1A", {"disabled": False})[0], 200)
        self.cli.assert_called_with("ip", "dhcp-server", "set", "numbers=*1A", "disabled=false")
        self.cli.reset_mock()
        for method, target, payload in (("PUT", path, dict(body, disabled="maybe")),
                                        ("PUT", path, dict(body, command="reboot")),
                                        ("PATCH", path + "/office", {"disabled": True}),
                                        ("DELETE", path + "/*1A", {"name": "office"}),
                                        ("PUT", path + "/config", {"store-leases-disk": "never"})):
            with self.subTest(method=method, target=target, payload=payload):
                self.assertGreaterEqual(self.http(method, target, payload)[0], 400)
        self.cli.assert_not_called()

    def test_jobs_require_csrf_and_safe_mode_guard(self):
        path = "/rest/system/script"
        job = {"name": "test", "source": ':local x 1' + "\n" + ':put $x'}
        saved = []

        def repository(args):
            # The command engine lists the repository before and after a change.
            if args[0] == "print":
                return [dict(row) for row in saved]
            saved.append({".id": "*1", **dict(arg.split("=", 1) for arg in args[1:])})
            return {".id": "*1"}

        def changes():
            return [call.args[0] for call in store.call_args_list if call.args[0][0] != "print"]

        with patch("openros_scripts.repository", side_effect=repository) as store, \
             patch.object(management.safe, "guard") as guard:
            self.assertEqual(self.http("PUT", path, job, csrf=False, origin="http://localhost")[0], 403)
            self.assertEqual(self.http("GET", path + "/run")[0], 400)
            self.assertEqual(self.http("POST", path + "/run", {"source": ":put 1"})[0], 400)
            self.assertEqual(self.http("PUT", path, dict(job, writer="other"))[0], 400)
            self.assertEqual(changes(), [])
            code, created = self.http("PUT", path, job)
            self.assertEqual((code, created[".id"], created["name"], created["source"]),
                             (201, "*1", "test", job["source"]))
            guard.assert_called_once_with(["system", "script", "add"])
            self.assertEqual(changes(), [["add", "name=test", "source=" + job["source"], "owner=admin"]])
            guard.side_effect = ValueError("Safe Mode")
            self.assertEqual(self.http("DELETE", path + "/*1")[0], 400)
            self.assertEqual(len(changes()), 1)

    def test_ipv6_routes_and_dynamic_entry_protection(self):
        self.backend()
        path = "/rest/ipv6/route"
        route = {"dst-address": "2001:db8:10::/64", "interface": "lan"}
        static = {".id": "*0123456789AB", **route, "dynamic": False}
        self.cli.return_value = static
        self.assertEqual(self.http("PUT", path, route)[0], 201)
        self.cli.assert_called_once_with("ipv6", "route", "add", "dst-address=2001:db8:10::/64", "interface=lan")
        self.cli.return_value = [static, {"dst-address": "fe80::/64", "interface": "lan", "dynamic": True}]
        rows = self.http("GET", path)[1]
        self.assertEqual([row["dynamic"] for row in rows], ["false", "true"])
        # Only a managed route ID reaches the network transaction, which looks
        # it up among saved static routes. Nothing else selects a route here.
        self.cli.reset_mock()
        for method, target, payload in (("PUT", path, dict(route, command="reboot")),
                                        ("DELETE", path + "/*1", None),
                                        ("DELETE", path + "/" + static[".id"], {"dst-address": "::/0"}),
                                        ("PATCH", path + "/" + static[".id"], {"dynamic": "no"})):
            with self.subTest(method=method, target=target, payload=payload):
                self.assertEqual(self.http(method, target, payload)[0], 400)
        self.cli.assert_not_called()
        self.cli.side_effect = management.ApiError("No unique managed static route. Use its ID, table and metric")
        self.assertEqual(self.http("DELETE", path + "/" + rows[1][".id"])[0], 400)
        self.cli.side_effect = None
        self.assertEqual(self.http("DELETE", path + "/" + static[".id"])[0], 204)
        self.cli.assert_called_with("ipv6", "route", "remove", "numbers=" + static[".id"])

    def test_dhcp_network_and_dns_attributes(self):
        self.backend()
        path = "/rest/ip/dhcp-server/network"
        network = {"address": "192.0.2.0/24", "gateway": "192.0.2.1"}
        saved = {".id": "*2B", **network}
        self.cli.return_value = saved
        self.assertEqual(self.http("PUT", path, network), (201, saved))
        self.cli.assert_called_once_with("ip", "dhcp-server", "network", "add",
                                         "address=192.0.2.0/24", "gateway=192.0.2.1")
        # The network transaction owns duplicate detection. Its refusal is an
        # ordinary client error and the reply never reports a created object.
        self.cli.side_effect = management.ApiError("duplicate DHCP network")
        self.assertEqual(self.http("PUT", path, network), (400, {"detail": "duplicate DHCP network", "error": 400, "message": "Bad Request"}))
        self.cli.side_effect = None
        # dns-server is the RouterOS spelling of the saved dns field.
        for key in ("dns", "dns-server"):
            self.assertEqual(self.http("PATCH", path + "/*2B", {key: "192.0.2.53"})[0], 200)
            self.cli.assert_called_with("ip", "dhcp-server", "network", "set", "numbers=*2B", "dns=192.0.2.53")
        self.assertEqual(self.http("DELETE", path + "/*2B")[0], 204)
        self.cli.assert_called_with("ip", "dhcp-server", "network", "remove", "numbers=*2B")
        self.cli.reset_mock()
        for method, target, payload in (("PUT", path, dict(network, command="reboot")),
                                        ("PATCH", path + "/192.0.2.0", {"dns": "192.0.2.53"}),
                                        ("PATCH", path + "/*2B;reboot", {"dns": "192.0.2.53"}),
                                        ("DELETE", path + "/*2B", {"address": "192.0.2.0/24"})):
            with self.subTest(method=method, target=target, payload=payload):
                self.assertGreaterEqual(self.http(method, target, payload)[0], 400)
        self.cli.assert_not_called()
        self.assertEqual(self.http("PATCH", "/rest/ip/dns", {"allow-remote-requests": True})[0], 200)
        self.cli.assert_any_call("ip", "dns", "set", "allow-remote-requests=yes")
        # A setting OpenROS cannot apply is refused. It never reads back as if it were in force.
        self.cli.reset_mock()
        code, answer = self.http("PATCH", "/rest/ip/dns", {"no-such-setting": 4096})
        self.assertEqual((code, answer["error"], "no-such-setting" in answer["detail"]), (400, 400, True))
        self.assertNotIn("set", [call.args[2] for call in self.cli.call_args_list])

    def test_wire_query_and_error_tags(self):
        self.backend()
        words = [["/login", "=name=root", "=password=mock", ".tag=first"],
                 ["/interface/print", "?name=wan", "?>mtu=1450", "?#|", "=.proplist=name", ".tag=q"],
                 ["/system/unsupported/print", ".tag=unsupported"]]
        sock = MemorySocket(b"".join(map(wire.enc_sentence, words)))
        with patch.object(management, "verify_password", return_value=True), patch.object(management, "account_revision", return_value=b"active"):
            wire.session(sock)
        out = MemorySocket(sock.outgoing)
        self.assertEqual(wire.read_sentence(out), ["!done", ".tag=first"])
        for name in ("lan", "wan"):
            self.assertEqual(wire.read_sentence(out), ["!re", ".tag=q", "=name=" + name])
        self.assertEqual(wire.read_sentence(out), ["!done", ".tag=q"])
        trap = wire.read_sentence(out)
        self.assertEqual(trap[:2], ["!trap", ".tag=unsupported"])
        self.assertEqual(wire.read_sentence(out), ["!done", ".tag=unsupported"])
        self.cli.assert_called_once_with("interface", "print")

    def test_scripts_of_netwatch_have_lines(self):
        with patch.object(management, "_engine", return_value=([], None)) as reached:
            for key in ("up-script", "down-script", "test-script"):
                management.execute("/tool/netwatch/add", {"host": "192.0.2.7", key: ":log info a\r\n:log info b"}, encrypted=True)
            self.assertEqual(reached.call_count, 3)
            for attrs in ({"comment": "a\nb"}, {"up-script": "a\0b"}):
                with self.assertRaises(management.ApiError):
                    management.execute("/tool/netwatch/add", {"host": "192.0.2.7", **attrs}, encrypted=True)
            self.assertEqual(reached.call_count, 3)

    def test_the_user_for_the_history_ends_with_the_request(self):
        self.backend()
        seen = []
        self.cli.side_effect = lambda *args: seen.append(web.ACTOR.get()) or []
        self.assertEqual(self.http("GET", "/rest/interface")[0], 200)
        self.assertIsNone(web.ACTOR.get())
        sock = MemorySocket(b"".join(map(wire.enc_sentence, (["/login", "=name=root", "=password=mock"], ["/interface/print"]))))
        with patch.object(management, "verify_password", return_value=True), patch.object(management, "account_revision", return_value=b"active"):
            wire.session(sock)
        self.assertIsNone(wire.ACTOR.get())
        self.assertEqual(seen, [("rest", "admin"), ("api", "admin")])

    def test_account_rotation_closes_wire_session(self):
        sock = MemorySocket(wire.enc_sentence(["/login", "=name=root", "=password=mock"]) +
                            wire.enc_sentence(["/interface/print"]))
        with patch.object(management, "verify_password", return_value=True), patch.object(
                management, "account_revision", side_effect=[b"original", b"replaced"]):
            wire.session(sock)
        out = MemorySocket(sock.outgoing)
        self.assertEqual(wire.read_sentence(out), ["!done"])
        self.assertEqual(wire.read_sentence(out)[0], "!fatal")
        self.cli.assert_not_called()

    def test_no_credential_fallback(self):
        with patch.object(management, "SHADOW") as shadow:
            for record in ("", "root::", "root:!:", "root:*:", "root:$6$test:0::99999::::"):
                shadow.read_text.return_value = record
                for user in ("admin", "root", "guest"):
                    self.assertFalse(management.verify_password(user, ""))
                    self.assertFalse(management.verify_password(user, "mock"))
            shadow.read_text.side_effect = FileNotFoundError()
            self.assertFalse(management.verify_password("root", "mock"))
        store = Mock()
        store.read_text.side_effect = FileNotFoundError()
        self.assertEqual(winbox.load_users(store), {})
        store.write_text.assert_not_called()
        for user, password in (("admin", ""), ("@groups", "a long enough password")):
            with self.assertRaises(ValueError):
                winbox.set_user_password({}, user, password)

    def test_a_new_password_keeps_the_group_of_a_user(self):
        limited = {"id": 4, "group": "read", "address": "192.0.2.0/24", "expired": True, "salt": "00", "xg": "00"}
        users = {"viewer": dict(limited)}
        winbox.set_user_password(users, "viewer", "a long enough password")
        self.assertEqual({key: users["viewer"].get(key) for key in ("id", "group", "address", "expired")},
                         {"id": 4, "group": "read", "address": "192.0.2.0/24", "expired": None})
        self.assertNotEqual(users["viewer"]["xg"], "00")

    def test_unauthenticated_wire_commands_rejected(self):
        sock = MemorySocket(wire.enc_sentence(["/interface/print"]))
        wire.session(sock)
        self.assertEqual(wire.read_sentence(MemorySocket(sock.outgoing))[0], "!fatal")
        self.cli.assert_not_called()
        with self.assertRaises(management.ApiError):
            wire.read_sentence(MemorySocket(wire.enc_len(65537)))

    def test_listener_policy_and_config(self):
        conf = Mock()
        conf.read_text.return_value = "OPENROS_LISTEN=192.0.2.1\nOPENROS_MNDP=1\nOTHER=ignored"
        with patch.dict(management.os.environ, {}, clear=True):
            self.assertEqual(management.management_config(conf), {"OPENROS_LISTEN": "192.0.2.1", "OPENROS_MNDP": "1"})
        parser = argparse.ArgumentParser()
        with patch.object(management, "management_config", return_value={}):
            management.add_listener_options(parser)
        args = parser.parse_args([])
        args.tls_port = 443
        self.assertTrue(args.listen.is_loopback)
        self.assertEqual(management.listeners(args, 80), [(80, None)])
        args.listen = ipaddress.IPv4Address("192.0.2.1")
        with self.assertRaises(SystemExit):
            management.listeners(args, 80)
        args.tls_cert, args.tls_key = "cert", "key"
        with patch.object(management.ssl, "SSLContext") as ctx:
            self.assertEqual(management.listeners(args, 80), [(443, ctx.return_value)])
            ctx.return_value.load_cert_chain.assert_called_once_with("cert", "key")

    def test_discovery_selects_configured_interface(self):
        import openros_discovery as discovery
        links = [{"ifname": "bond0", "flags": ["BROADCAST"], "address": "00:01:02:03:04:06", "addr_info": []},
                 {"ifname": "lan", "flags": ["BROADCAST"], "address": "00:01:02:03:04:05",
                  "addr_info": [{"local": "192.0.2.1", "prefixlen": 24}]},
                 {"ifname": "wan", "flags": ["BROADCAST"], "address": "00:01:02:03:04:07",
                  "addr_info": [{"local": "198.51.100.2", "prefixlen": 24}]},
                 {"ifname": "ptp", "flags": ["POINTOPOINT"], "address": "00:01:02:03:04:08",
                  "addr_info": [{"local": "192.0.2.1", "prefixlen": 24}]}]
        row = dict(discovery.DEFAULT, **{"discovery-interface-list": "management"})
        with patch.object(discovery.net, "command", return_value=json.dumps(links)) as command:
            found = discovery._links(row, listen="192.0.2.1")
            self.assertEqual({name: (link.v4, link.mac) for name, link in found.items()},
                             {"lan": (ipaddress.IPv4Interface("192.0.2.1/24"), bytes.fromhex("000102030405"))})
            self.assertEqual(discovery._links(row, listen="192.0.2.2"), {})
            # Announcements are opt-in. The default selects no interface at all.
            command.reset_mock()
            self.assertEqual(discovery.DEFAULT["discovery-interface-list"], "none")
            self.assertEqual(discovery._links(discovery.DEFAULT, listen="192.0.2.1"), {})
            # The lists that are always there, a list with those it includes, and every other interface.
            lists = {"all": {"wan0", "lan0"}, "dynamic": set(), "none": set(), "inside": {"lan0"}}
            with patch("openros_firewall_rules.members", side_effect=lambda names: {name: lists[name] for name in names}), \
                    patch("openros_sections._load", return_value={"tables": {"interface/list": [{"name": "inside"}]}}):
                for name, wanted in (("all", {"wan0", "lan0"}), ("!none", {"wan0", "lan0"}), ("!dynamic", {"wan0", "lan0"}), ("dynamic", set()),
                                     ("inside", {"lan0"}), ("!inside", {"wan0"})):
                    with self.subTest(name=name):
                        self.assertEqual(discovery._members(name), wanted)
                for name in ("outside", "!outside"):
                    with self.subTest(name=name), self.assertRaises(ValueError):
                        discovery._members(name)
            command.assert_not_called()
        # The boot launcher runs the same process as the live settings.
        self.assertIs(mndp.main, discovery.main)


if __name__ == "__main__":
    unittest.main()
