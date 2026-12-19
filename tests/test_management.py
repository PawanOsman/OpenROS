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
import unittest
from unittest.mock import Mock, patch

BIN = Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"
sys.path.insert(0, str(BIN))
import openros_management as management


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


class ManagementTests(unittest.TestCase):
    def setUp(self):
        mock_cli = patch.object(management, "cli", return_value=[
            {"name": "lan", "mtu": "1500"}, {"name": "wan", "mtu": "1400"}])
        self.cli = mock_cli.start()
        self.addCleanup(mock_cli.stop)

    def http(self, method, path, payload=None, *, auth=True, csrf=True, origin=None):
        body = json.dumps(payload).encode() if payload is not None else b""
        headers = [f"{method} {path} HTTP/1.0", "Host: localhost",
                   "Content-Type: application/json", f"Content-Length: {len(body)}"]
        if auth:
            headers.append("Authorization: Basic " + base64.b64encode(b"root:mock").decode())
        if csrf:
            headers.append("X-OpenROS-Request: 1")
        if origin:
            headers.append("Origin: " + origin)
        sock = MemorySocket(("\r\n".join(headers) + "\r\n\r\n").encode() + body)
        with patch.object(web, "verify_password", side_effect=lambda u, p: u == "root" and p == "mock"):
            web.Handler(sock, ("127.0.0.1", 1234), None)
        head, data = bytes(sock.outgoing).split(b"\r\n\r\n", 1)
        self.assertNotIn(b"Access-Control-Allow-Origin", head)
        return int(head.split()[1]), json.loads(data)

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

    def test_rest_query_projection_and_stable_ids(self):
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
        self.cli.return_value = {".id": "*2"}
        path = "/rest/ip/firewall/nat"
        rule = {"action": "dst-nat", "chain": "dstnat", "protocol": "tcp", "in-interface": "wan",
                "dst-port": "443", "to-addresses": "192.0.2.20", "to-ports": "8443"}
        self.assertEqual(self.http("PUT", path, rule), (201, {".id": "*2"}))
        self.cli.assert_called_once_with("ip", "firewall", "nat", "add",
                                         *(f"{k}={v}" for k, v in rule.items()))
        self.assertEqual(self.http("DELETE", path + "/*2")[0], 200)
        self.cli.assert_called_with("ip", "firewall", "nat", "remove", "id=*2")
        self.assertEqual(self.http("PUT", path, {**rule, "unknown": 1})[0], 400)

    def test_firewall_address_list(self):
        self.cli.return_value = {".id": "*3"}
        record = {"list": "clients", "address": "192.0.2.0/24"}
        self.assertEqual(self.http("PUT", "/rest/ip/firewall/address-list", record)[0], 201)
        self.cli.assert_called_once_with("ip", "firewall", "address-list", "add",
                                         "list=clients", "address=192.0.2.0/24")
        management.execute("/ip/firewall/filter/add", {"chain": "forward", "action": "accept",
                                                       "src-address-list": "clients"})
        self.cli.assert_called_with("ip", "firewall", "filter", "add", "chain=forward",
                                    "action=accept", "src-address-list=clients")

    def test_rest_network_only_public_fields(self):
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
            self.assertEqual(self.http("DELETE", path + "/" + rows[0][".id"], csrf=False)[0], 403)
            cli.assert_not_called()
            self.assertEqual(self.http("DELETE", path + "/" + rows[0][".id"])[0], 200)
            cli.assert_called_with("interface", "remove", "tun0")

    def test_rest_dhcp_uses_typed_fields(self):
        import openros_winbox_objects as wb
        body = {"name": "office", "interface": "br1", "address-pool": "range", "disabled": True}
        with patch.object(wb, "cli", return_value=[]) as cli:
            code, result = self.http("PUT", "/rest/ip/dhcp-server", body)
            self.assertEqual(code, 201)
            self.assertTrue(result[".id"].startswith("*"))
            cli.assert_called_with("ip", "dhcp-server", "add", "interface=br1", "name=office",
                                   "address-pool=range", "lease-time=12h", "disabled=yes")
            self.assertEqual(self.http("PUT", "/rest/ip/dhcp-server", dict(body, disabled="maybe"))[0], 400)
            self.assertEqual(self.http("PUT", "/rest/ip/dhcp-client", {})[0], 405)

    def test_jobs_require_csrf_and_safe_mode_guard(self):
        path = "/rest/system/script"
        job = {"name": "test", "source": ':local x 1' + "\n" + ':put $x'}
        with patch("openros_scripts.repository", return_value={".id": "*1"}) as store, \
             patch.object(management.safe, "guard") as guard:
            self.assertEqual(self.http("PUT", path, job, csrf=False)[0], 403)
            self.assertEqual(self.http("GET", path + "/run")[0], 404)
            self.assertEqual(self.http("POST", path + "/run", {"source": ":put 1"})[0], 400)
            self.assertEqual(self.http("PUT", path, dict(job, owner="other"))[0], 400)
            store.assert_not_called()
            self.assertEqual(self.http("PUT", path, job), (201, {".id": "*1"}))
            guard.assert_called_once_with(["system", "script", "add"])
            store.assert_called_once_with(["add", "name=test", "source=" + job["source"]])
            guard.side_effect = ValueError("Safe Mode")
            self.assertEqual(self.http("DELETE", path + "/*1")[0], 400)
            store.assert_called_once()

    def test_ipv6_routes_and_dynamic_entry_protection(self):
        path = "/rest/ipv6/route"
        route = {"dst-address": "2001:db8:10::/64", "interface": "lan"}
        self.assertEqual(self.http("PUT", path, route)[0], 201)
        self.cli.assert_called_once_with("ipv6", "route", "add", "2001:db8:10::/64", "dev=lan")
        self.cli.return_value = [route]
        config = {"addresses": [], "routes": []}
        with patch("openros_network.load", return_value=config):
            row = self.http("GET", path)[1][0]
            self.assertEqual(row["dynamic"], "true")
            self.assertEqual(self.http("DELETE", path + "/" + row[".id"])[0], 403)
            config["routes"].append(route)
            self.assertEqual(self.http("DELETE", path + "/" + row[".id"])[0], 200)
            self.cli.assert_called_with("ipv6", "route", "remove", "2001:db8:10::/64")

    def test_dhcp_network_and_dns_attributes(self):
        path = "/rest/ip/dhcp-server/network"
        network = {"address": "192.0.2.0/24", "gateway": "192.0.2.1"}
        self.cli.side_effect = [[], network, [network]]
        code, added = self.http("PUT", path, network)
        self.assertEqual(code, 201)
        self.assertTrue(added[".id"].startswith("*"))
        self.cli.side_effect = None
        self.cli.return_value = [network]
        self.assertEqual(self.http("PUT", path, network)[0], 409)
        self.assertEqual(self.http("PATCH", path + "/" + added[".id"], {"dns":"192.0.2.53"})[0], 200)
        self.assertEqual(self.http("DELETE", path + "/" + added[".id"])[0], 200)
        self.cli.assert_called_with("ip", "dhcp-server", "network", "remove", "address=192.0.2.0/24")
        self.assertEqual(self.http("PATCH", "/rest/ip/dns", {"allow-remote-requests": True})[0], 200)
        self.cli.assert_called_with("ip", "dns", "set", "allow-remote-requests=true")

    def test_wire_query_and_error_tags(self):
        words = [["/login", "=name=root", "=password=mock", ".tag=first"],
                 ["/interface/print", "?name=wan", "?>mtu=1450", "?#|", "=.proplist=name", ".tag=q"],
                 ["/system/unsupported/print", ".tag=unsupported"]]
        sock = MemorySocket(b"".join(map(wire.enc_sentence, words)))
        with patch.object(wire, "verify_password", return_value=True), patch.object(wire, "account_revision", return_value=b"active"):
            wire.session(sock)
        out = MemorySocket(sock.outgoing)
        self.assertEqual(wire.read_sentence(out), ["!done", ".tag=first"])
        for name in ("lan", "wan"):
            self.assertEqual(wire.read_sentence(out), ["!re", "=name=" + name, ".tag=q"])
        self.assertEqual(wire.read_sentence(out), ["!done", ".tag=q"])
        trap = wire.read_sentence(out)
        self.assertEqual((trap[0], trap[-1]), ("!trap", ".tag=unsupported"))
        self.assertEqual(wire.read_sentence(out), ["!done", ".tag=unsupported"])
        self.cli.assert_called_once_with("interface", "print")

    def test_account_rotation_closes_wire_session(self):
        sock = MemorySocket(wire.enc_sentence(["/login", "=name=root", "=password=mock"]) +
                            wire.enc_sentence(["/interface/print"]))
        with patch.object(wire, "verify_password", return_value=True), patch.object(
                wire, "account_revision", side_effect=[b"original", b"replaced"]):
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
        with self.assertRaises(ValueError):
            winbox.set_user_password({}, "admin", "")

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
        links = [{"ifname": "bond0", "flags": ["BROADCAST"], "addr_info": []},
                 {"ifname": "lan", "flags": ["BROADCAST"], "address": "00:01:02:03:04:05",
                  "addr_info": [{"local": "192.0.2.1", "prefixlen": 24}]}]
        with patch.object(mndp.subprocess, "run", return_value=Mock(stdout=json.dumps(links))):
            link = mndp.find_link(ipaddress.IPv4Address("192.0.2.1"))
            self.assertEqual(link[0], "lan")
            self.assertIsNone(mndp.find_link(ipaddress.IPv4Address("192.0.2.2")))


if __name__ == "__main__":
    unittest.main()
