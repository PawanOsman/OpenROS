# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The listeners of /ip service: what is open without settings, what is never opened, and how a change is taken."""
import argparse
import contextlib
import io
import itertools
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_listeners as listeners
import openros_management as management
import openros_provider as provider
import openros_sections as sections
import openros_storage as storage

LAN = "192.0.2.1"
PROGRAMS = {"openros-api": ("web", 80, 443), "openros-rosapi": ("api", 8728, 8729)}


def certificate(folder, name):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import datetime
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    (folder / f"{name}.crt").write_bytes(cert.public_bytes(ser.Encoding.PEM))
    (folder / f"{name}.key").write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))


def free_port():
    with socket.create_server(("127.0.0.1", 0)) as sock:
        return sock.getsockname()[1]


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        (self.folder / "certs").mkdir()
        for owner, name, value in (
                (listeners, "PATH", self.folder / "listeners.json"), (listeners, "CERTS", self.folder / "certs"),
                (listeners, "RUN", self.folder), (listeners, "KEYS", self.folder / "authorized_keys"),
                (listeners, "MANAGEMENT", self.folder / "management.conf"), (listeners, "SSHD", self.folder / "sshd.conf"),
                (management.management_config, "__defaults__", (self.folder / "management.conf",)),
                (provider, "RUN", self.folder), (sections, "remember_native", lambda words: None)):
            swap = patch.object(owner, name, value)
            swap.start()
            self.addCleanup(swap.stop)
        self.listen("127.0.0.1")

    def listen(self, address, opted_in=False, **more):
        swap = patch.dict(os.environ, {"OPENROS_LISTEN": address, "OPENROS_ALLOW_INSECURE_LAN": "1" if opted_in else "0", **more})
        swap.start()
        self.addCleanup(swap.stop)

    def keep(self, services=None, ssh=None):
        listeners._keep({"schema": 1, "services": services or {}, "ssh": ssh or {}})

    def change(self, name, **values):
        with patch.object(listeners, "apply"), patch.object(listeners, "settle", return_value=True):
            return listeners.change(name, {key.replace("_", "-"): value for key, value in values.items()})


class Posture(Case):
    def before(self, program):
        """What the start file and the server decided before there was /ip service."""
        name, plain, tls = PROGRAMS[program]
        pair = [str(path) for path in listeners.pair(name)]
        given = all(os.path.isfile(path) for path in pair)
        parser = argparse.ArgumentParser()
        management.add_listener_options(parser)
        args = parser.parse_args(["--tls-cert", pair[0], "--tls-key", pair[1]] if given else [])
        args.tls_port = tls
        try:
            return {(str(args.listen), port, context is not None) for port, context in management.listeners(args, plain)}
        except SystemExit:
            return set()

    def now(self, program):
        return {(address, port, listeners.SERVICES[name][4])
                for name, (address, port, vrf) in listeners.plan(program).items()}

    def test_without_settings_the_same_ports_are_open_as_before(self):
        for listen, opted_in, given in itertools.product(("127.0.0.1", LAN, "0.0.0.0"), (False, True),
                                                         ((), ("web",), ("api",), ("web", "api"))):
            for old in (self.folder / "certs").iterdir():
                old.unlink()
            for name in given:
                certificate(self.folder / "certs", name)
            self.listen(listen, opted_in)
            for empty in (True, False):
                listeners.PATH.unlink(missing_ok=True)
                if not empty:
                    self.keep()
                for program in PROGRAMS:
                    with self.subTest(listen=listen, opted_in=opted_in, given=given, program=program, empty=empty):
                        self.assertEqual(self.now(program), self.before(program))
                self.assertEqual(listeners.plan("openros-winbox"), {"winbox": (listen, 8291, "main")})
                self.assertEqual(listeners.plan("sshd"), {"ssh": (listen, 22, "main")})
                self.assertEqual((listeners.plan("telnetd"), listeners.plan("openros-ftp")), ({}, {}))
        self.assertEqual(listeners.nft_rules().splitlines(), ["table inet openros_services", "delete table inet openros_services"])
        self.assertEqual(listeners.sshd_config().splitlines(), ["ListenAddress 0.0.0.0:22", f"AuthorizedKeysFile {listeners.KEYS}",
                                                                "Include /etc/ssh/sshd_config"])

    def test_a_service_starts_with_its_first_certificate(self):
        """The list shows it as enabled from then on, so enabling it once more would change nothing."""
        self.listen(LAN)
        with patch.object(listeners, "launch") as launch, patch.object(listeners, "running", return_value=False) as running:
            listeners.ready()
            launch.assert_not_called()
            certificate(self.folder / "certs", "web")
            listeners.ready()
            launch.assert_called_once_with("openros-api")
            running.return_value = True
            listeners.ready()
            launch.assert_called_once()

    def test_clear_text_needs_loopback_or_the_opt_in(self):
        self.listen(LAN)
        for name in ("www", "api"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, "clear text.*opt-in OPENROS_ALLOW_INSECURE_LAN=1"):
                    self.change(name, disabled="false")
        self.assertFalse(listeners.PATH.exists())
        # Settings from a backup, or from before the router moved to its LAN address, open nothing either.
        self.keep({name: {"disabled": "false"} for name in ("www", "api", "telnet", "ftp")})
        for program in ("openros-api", "openros-rosapi", "telnetd", "openros-ftp"):
            self.assertEqual(listeners.plan(program), {})
        self.listen(LAN, True)
        self.assertEqual(set(listeners.plan("openros-api")), {"www"})

    def note(self, name):
        with patch.object(listeners, "sockets", return_value=[]):
            return next(row for row in listeners.rows() if row["name"] == name).get(".about", "")

    def test_telnet_and_ftp_open_on_the_network_when_somebody_enables_them(self):
        for name, program in (("telnet", "telnetd"), ("ftp", "openros-ftp")):
            port = str(free_port())
            with self.subTest(name=name), patch.object(listeners.syslog, "syslog") as said:
                self.listen("127.0.0.1")
                self.change(name, disabled="false", port=port)
                self.assertEqual(listeners.plan(program), {name: ("127.0.0.1", int(port), "main")})
                self.assertEqual((said.call_count, self.note(name)), (0, ""))
                # The router gets a LAN address. Nobody was told what that means for this service.
                self.listen("0.0.0.0")
                self.assertEqual(listeners.plan(program), {})
                self.assertIn("until somebody disables and enables it", self.note(name))
                with self.assertRaisesRegex(ValueError, "until somebody disables and enables it"):
                    self.change(name, max_sessions="5")
                self.assertEqual(listeners.plan(program), {})
                self.change(name, disabled="true")
                self.assertEqual((said.call_count, self.note(name)), (0, ""))
                self.change(name, disabled="false")
                self.assertEqual(listeners.plan(program), {name: ("0.0.0.0", int(port), "main")})
                self.assertIn("clear text", said.call_args[0][1])
                self.assertIsNone(self.change(name, max_sessions="7"))
                for text in (said.call_args[0][1], self.note(name), self.change(name, port=str(free_port()))):
                    self.assertRegex(text, "clear text.*Use (SSH|SFTP)")
                self.assertIsNone(__import__("openros_logging").SENSITIVE.search(said.call_args[0][1]))
                # A backup of this router does not open it again, nor does a router that starts with it.
                raw = listeners.PATH.read_bytes()
                closed = listeners.restored(raw)
                self.assertIn("backup", said.call_args[0][1])
                listeners.PATH.write_bytes(closed)
                self.assertEqual(listeners.plan(program), {})
                self.assertIn("backup", self.note(name))
                self.assertEqual(listeners.restored(closed), closed)
                listeners.PATH.write_bytes(raw)
                self.assertNotEqual(listeners.plan(program), {})
                self.change(name, disabled="true")
                self.assertEqual(listeners.plan(program), {})
                self.assertNotIn(listeners.ACCEPTED, listeners.settings()["services"][name])
                self.change(name, disabled=None, port=None, max_sessions=None)
        self.assertEqual(listeners.settings()["services"], {})
        for wrong in ({"ftp": {"clear-text": "yes"}}, {"www": {"clear-text": "accepted"}}, {"api": {"clear-text": "accepted"}}):
            with self.assertRaises(ValueError):
                self.keep(wrong)

    def test_a_bad_certificate_never_opens_clear_text(self):
        secure, plain = free_port(), free_port()
        certificate(self.folder / "certs", "web")
        self.listen("127.0.0.1", OPENROS_WEB_PORT=str(plain), OPENROS_WEB_TLS_PORT=str(secure))
        (self.folder / "certs/web.key").write_text("damaged")
        server = listeners.Listeners("openros-api", None)
        with contextlib.redirect_stderr(io.StringIO()) as said:
            server.follow()
            server.follow()
        self.assertEqual((server.doors, server.waiting), ({}, True))
        self.assertEqual(said.getvalue().count("certificate cannot be used"), 1)
        self.assertFalse(server.mark.exists())
        # Repaired, it serves without a restart. Damaged again, the listeners stay as they are.
        certificate(self.folder / "certs", "web")
        server.follow()
        self.addCleanup(lambda: [door.socket.close() for door in server.doors.values()])
        self.assertEqual(set(server.doors), {"www", "www-ssl"})
        held = dict(server.doors)
        (self.folder / "certs/web.crt").write_text("damaged")
        with contextlib.redirect_stderr(io.StringIO()):
            server.follow()
        self.assertEqual(server.doors, held)
        # A chosen certificate that is gone closes the TLS service. On the LAN nothing takes its place.
        self.listen(LAN)
        self.keep({"www-ssl": {"disabled": "false", "certificate": "gone"}})
        self.assertEqual(listeners.plan("openros-api"), {})
        with self.assertRaisesRegex(ValueError, "no certificate gone"):
            self.change("www-ssl", certificate="gone", port="4443")

    def test_a_server_with_nothing_to_serve_says_why(self):
        self.listen(LAN)
        with contextlib.redirect_stderr(io.StringIO()) as said:
            listeners.serve("openros-api", None)
        self.assertIn("nothing to serve", said.getvalue())
        self.assertIn("www-ssl", said.getvalue())
        listeners.PATH.write_text('{"schema":1,"services":{"www":{"port":"99999"}},"ssh":{}}')
        with self.assertRaises(ValueError):
            listeners.serve("openros-api", None)


class Changes(Case):
    def test_a_new_port_opens_and_the_session_stays(self):
        first, second = free_port(), free_port()
        self.listen("127.0.0.1", OPENROS_WINBOX_PORT=str(first))
        ended = threading.Event()

        def start(connection, address, context, done):
            def run():
                with connection:
                    while data := connection.recv(99):
                        connection.sendall(data)
                done()
            threading.Thread(target=run, daemon=True).start()
        thread = threading.Thread(target=lambda: (listeners.serve("openros-winbox", start), ended.set()), daemon=True)
        with patch.object(listeners, "POLL", .05), contextlib.redirect_stderr(io.StringIO()):
            thread.start()
            session = self.connect(first)
            self.keep({"winbox": {"port": str(second), "max-sessions": "2"}})
            other = self.connect(second)
            with self.assertRaises(OSError):
                socket.create_connection(("127.0.0.1", first), 1).close()
            for sock in (session, other):
                sock.sendall(b"still here")
                self.assertEqual(sock.recv(99), b"still here")
            # Both sessions count, so the limit is reached.
            with socket.create_connection(("127.0.0.1", second), 1) as third:
                self.assertEqual(third.recv(1), b"")
            other.close()
            # A client outside the networks is turned away.
            self.keep({"winbox": {"port": str(second), "available-from": "192.0.2.0/24"}})
            self.wait(lambda: self.folder.joinpath("openros-listeners.openros-winbox").read_text() == listeners.version())
            with socket.create_connection(("127.0.0.1", second), 1) as third:
                self.assertEqual(third.recv(1), b"")
            # Disabled, the program stays for the open session and ends after it.
            self.keep({"winbox": {"disabled": "true"}})
            time.sleep(.2)
            self.assertFalse(ended.is_set())
            session.close()
            self.assertTrue(ended.wait(3))

    def wait(self, ready):
        until = time.monotonic() + 3
        while time.monotonic() < until:
            with contextlib.suppress(OSError):
                if found := ready():
                    return found
            time.sleep(.02)
        self.fail("The listener did not follow")

    def connect(self, port):
        sock = self.wait(lambda: socket.create_connection(("127.0.0.1", port), 1))
        self.addCleanup(sock.close)
        return sock

    def test_one_address_in_place_of_all_closes_the_wide_listener(self):
        port = free_port()
        self.listen("0.0.0.0", OPENROS_WINBOX_PORT=str(port))
        server = listeners.Listeners("openros-winbox", None)
        server.follow()
        self.addCleanup(lambda: server.doors["winbox"].socket.close())
        self.assertEqual(server.doors["winbox"].socket.getsockname(), ("0.0.0.0", port))
        self.listen("127.0.0.1", OPENROS_WINBOX_PORT=str(port))
        server.seen = None
        server.follow()
        self.assertEqual(server.doors["winbox"].socket.getsockname(), ("127.0.0.1", port))
        # An address the router does not have: the listener that works stays.
        self.listen(LAN, OPENROS_WINBOX_PORT=str(port))
        server.seen = None
        with contextlib.redirect_stderr(io.StringIO()):
            server.follow()
        self.assertEqual(server.doors["winbox"].socket.getsockname(), ("127.0.0.1", port))
        self.assertTrue(server.waiting)

    def test_a_port_in_use_and_a_service_that_does_not_follow_change_nothing(self):
        busy = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(busy.close)
        with self.assertRaisesRegex(ValueError, "in use by another service"):
            self.change("winbox", port=str(busy.getsockname()[1]))
        with self.assertRaisesRegex(ValueError, "The api service uses port"):
            self.change("winbox", port="8728")
        self.assertFalse(listeners.PATH.exists())
        self.keep({"winbox": {"max-sessions": "5"}})
        with patch.object(listeners, "apply") as applied, patch.object(listeners, "settle", return_value=False):
            with self.assertRaisesRegex(ValueError, "put back"):
                listeners.change("winbox", {"port": str(free_port())})
        self.assertEqual(applied.call_count, 2)
        self.assertEqual(listeners.settings()["services"], {"winbox": {"max-sessions": "5"}})

    def test_only_what_differs_is_kept_and_reset_goes_back(self):
        port = str(free_port())
        self.change("winbox", port=port, vrf="main", available_from="10.0.0.0/8")
        self.assertEqual(listeners.settings()["services"], {"winbox": {"port": port, "available-from": "10.0.0.0/8"}})
        self.assertEqual(listeners.PATH.stat().st_mode & 0o777, 0o600)
        self.change("winbox", port=None, available_from=None)
        self.assertEqual(listeners.settings()["services"], {})
        with self.assertRaisesRegex(ValueError, "does not use TLS"):
            self.change("api", certificate="web")


class Files(Case):
    def test_only_checked_settings_enter_a_backup(self):
        good = {"schema": 1, "services": {"ssh": {"port": "2222", "available-from": "10.0.0.0/8,fd00::/8"}}, "ssh": {"ciphers": "aes-gcm"}}
        self.assertTrue(storage._managed("openros/listeners.json"))
        listeners.validate_settings(good)
        for part, value in (("services", {"ssh": {"port": "0"}}), ("services", {"ftp": {"certificate": "web"}}), ("services", {"x": {}}),
                            ("services", {"ssh": {"vrf": "a b"}}), ("services", {"ssh": {"available-from": "10.0.0.1; drop"}}),
                            ("services", {"www": {"certificate": "web"}}), ("services", {"www-ssl": {"certificate": "../web"}}),
                            ("services", {"ssh": {"disabled": False}}), ("ssh", {"ciphers": "null"}), ("ssh", {"host-key-size": "1024"}),
                            ("ssh", {"strong-crypto": "true", "ciphers": "aes-cbc"}), ("ssh", {"PermitRootLogin": "yes"})):
            with self.subTest(value=value), self.assertRaises(ValueError):
                listeners.validate_settings({**good, part: value})


class Ssh(Case):
    def lines(self, **ssh):
        kept = {key.replace("_", "-"): value for key, value in ssh.items()}
        return listeners.sshd_config({"schema": 1, "services": {}, "ssh": kept}).splitlines()

    def test_settings_become_lines_before_the_ones_of_the_image(self):
        lines = self.lines(forwarding_enabled="no", strong_crypto="true", host_key_type="rsa",
                           publickey_authentication_options="touch-required")
        self.assertEqual(lines[-1], "Include /etc/ssh/sshd_config")
        for line in ("AllowTcpForwarding no", "PubkeyAuthOptions touch-required", "HostKey /etc/ssh/ssh_host_rsa_key"):
            self.assertIn(line, lines)
        self.assertNotIn("nistp256", "\n".join(lines))

    def test_a_password_is_taken_only_when_chosen(self):
        password = "PasswordAuthentication yes"
        self.assertNotIn(password, self.lines())
        self.assertNotIn(password, self.lines(password_authentication="no"))
        self.assertIn(password, self.lines(password_authentication="yes"))
        self.assertIn(password, self.lines(password_authentication="yes-if-no-key"))
        listeners.KEYS.write_text("# no key\n")
        self.assertIn(password, self.lines(password_authentication="yes-if-no-key"))
        listeners.KEYS.write_text("ssh-ed25519 AAAA me\n")
        self.assertNotIn(password, self.lines(password_authentication="yes-if-no-key"))

    def test_the_packet_rules_are_ones_nft_reads(self):
        self.keep({"ssh": {"port": "2222", "available-from": "10.0.0.0/8,10.1.0.0/16,fd00::/8", "max-sessions": "3"}})
        rules = listeners.nft_rules()
        self.assertIn("tcp dport 2222", rules)
        self.assertIn("ct count over 3", rules)
        try:
            done = subprocess.run(["nft", "-c", "-f", "-"], input=rules, capture_output=True, text=True)
        except (FileNotFoundError, PermissionError):
            self.skipTest("nft cannot be run here")
        self.assertNotIn("syntax error", done.stderr)


if __name__ == "__main__":
    unittest.main()
