# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The ACME and SCEP clients, each against a small server that checks what it gets."""
import base64
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from email.message import Message
import hashlib
import hmac
from importlib.util import find_spec
import json
import os
from pathlib import Path
import ssl
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))

import openros_certificates as store
import openros_crl as crl
import openros_enroll as enroll

NOW = datetime.now(timezone.utc).replace(microsecond=0)
ACME = "https://acme.example/"


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def made(name, public, issuer, key, ca, names=()):
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject if issuer else subject).public_key(public)
               .serial_number(x509.random_serial_number()).not_valid_before(NOW).not_valid_after(NOW + timedelta(days=90))
               .add_extension(x509.BasicConstraints(ca, None), True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False))
    if ca:
        builder = builder.add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), True)
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), False)
    return builder.sign(key, hashes.SHA256())


class AcmeServer:
    """The parts of RFC 8555 that a client meets. show(name, path) fetches the proof."""

    def __init__(self, show, bound=None):
        self.show, self.bound, self.busy = show, bound, True
        self.root_key, self.key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
        self.root = made("Root", self.root_key.public_key(), None, self.root_key, True)
        self.middle = made("Middle", self.key.public_key(), self.root, self.root_key, True)
        self.nonces, self.accounts, self.orders = set(), {}, []

    def headers(self, **values):
        found, nonce = Message(), enroll.b64(os.urandom(12))
        self.nonces.add(nonce)
        for key, value in {"Replay-Nonce": nonce, **values}.items():
            found[key] = value
        return found

    def refuse(self, kind, detail):
        return 400, self.headers(), json.dumps({"type": "urn:ietf:params:acme:error:" + kind, "detail": detail}).encode()

    def __call__(self, url, data=None, kind="", schemes=()):
        path = url.removeprefix(ACME)
        if path == "directory":
            return 200, Message(), json.dumps({name: ACME + name for name in ("newNonce", "newAccount", "newOrder")}).encode()
        if path == "newNonce":
            return 200, self.headers(), b""
        request = json.loads(data)
        head = json.loads(unb64(request["protected"]))
        if kind != "application/jose+json" or head["url"] != url or head["nonce"] not in self.nonces:
            return self.refuse("malformed", "wrong request")
        self.nonces.remove(head["nonce"])
        if self.busy:
            self.busy = False
            return self.refuse("badNonce", "use another nonce")
        owner = head.get("jwk") or self.accounts[head["kid"]]
        point = ec.EllipticCurvePublicNumbers(*(int.from_bytes(unb64(owner[axis]), "big") for axis in "xy"), ec.SECP256R1())
        signature = unb64(request["signature"])
        point.public_key().verify(encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")),
                                  f"{request['protected']}.{request['payload']}".encode(), ec.ECDSA(hashes.SHA256()))
        body = json.loads(unb64(request["payload"])) if request["payload"] else None
        if path == "newAccount":
            if self.bound:
                given = body.get("externalAccountBinding", {"protected": "", "payload": "", "signature": ""})
                digest = hmac.new(self.bound[1], f"{given['protected']}.{given['payload']}".encode(), "sha256").digest()
                if digest != unb64(given["signature"]) or json.loads(unb64(given["protected"]))["kid"] != self.bound[0]:
                    return self.refuse("externalAccountRequired", "The account needs a binding")
            self.accounts[ACME + "account"] = owner
            return 201, self.headers(Location=ACME + "account"), b"{}"
        if path == "newOrder":
            names = [item["value"] for item in body["identifiers"]]
            self.orders.append({"names": names, "tokens": {name: enroll.b64(os.urandom(24)) for name in names}, "status": {}, "chain": None})
            return 201, self.headers(Location=ACME + "order"), self.order()
        order, (what, _, name) = self.orders[-1], path.partition("/")
        if what == "proof":
            challenge = {"type": "http-01", "url": ACME + "challenge/" + name, "token": order["tokens"][name]}
            status = order["status"].get(name, "pending")
            if status == "invalid":
                challenge["error"] = {"detail": "The proof of " + name + " is wrong"}
            return 200, self.headers(), json.dumps({"status": status, "challenges": [{"type": "dns-01"}, challenge]}).encode()
        if what == "challenge":
            thumb = hashlib.sha256(json.dumps({key: owner[key] for key in ("crv", "kty", "x", "y")}, separators=(",", ":")).encode()).digest()
            token = order["tokens"][name]
            right = self.show(name, "/.well-known/acme-challenge/" + token) == f"{token}.{enroll.b64(thumb)}".encode()
            order["status"][name] = "valid" if right else "invalid"
            return 200, self.headers(), b"{}"
        if what == "finalize":
            request = x509.load_der_x509_csr(unb64(body["csr"]))
            assert request.is_signature_valid and all(order["status"].get(name) == "valid" for name in order["names"])
            names = request.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            leaf = made(order["names"][0], request.public_key(), self.middle, self.key, False, list(names))
            order["chain"] = b"".join(cert.public_bytes(enroll.PEM) for cert in (leaf, self.middle))
            return 200, self.headers(), self.order()
        return 200, self.headers(), order["chain"] if what == "chain" else self.order()

    def order(self):
        order = self.orders[-1]
        return json.dumps({"status": "valid" if order["chain"] else "pending", "finalize": ACME + "finalize",
                           "authorizations": [ACME + "proof/" + name for name in order["names"]], "certificate": ACME + "chain"}).encode()


class Folder(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        (self.folder / "certs").mkdir()
        for target, key, value in ((crl, "CERTS", self.folder / "certs"), (enroll, "CHALLENGES", self.folder / "acme"),
                                   (enroll, "start", lambda tables: None), (enroll.time, "sleep", lambda seconds: None),
                                   (enroll, "door", nullcontext), (enroll.provider, "locked", lambda name: nullcontext()),
                                   (crl.provider, "ETC", self.folder)):
            self.enterContext(patch.object(target, key, value))

    def rows(self):
        return {row["name"]: row for row in store.rows()}


class Acme(Folder):
    def show(self, _name, path):
        return (self.folder / "acme" / path.rpartition("/")[2]).read_bytes()

    def serve(self, show=None, **options):
        self.server = AcmeServer(show or self.show, **options)
        self.enterContext(patch.object(enroll, "send", self.server))

    def test_a_certificate_with_its_chain(self):
        self.serve()
        name = enroll.add_acme("Router.Example.org,www.example.org,router.example.org", ACME + "directory", "web-page")["name"]
        self.assertEqual((name, set(self.rows())), ("web-page", {"web-page", "Middle"}))
        row = self.rows()[name]
        self.assertEqual((row["domain-names"], row["acme-status"], row["private-key"], row["subject-alt-name"]),
                         ("router.example.org,www.example.org", "valid", True, "DNS:router.example.org,DNS:www.example.org"))
        self.assertEqual(list((self.folder / "acme").iterdir()), [])
        # What a server of the router sends leads a client that knows only the root to it.
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        client = ssl.create_default_context(cadata=self.server.root.public_bytes(enroll.PEM).decode())
        server.load_cert_chain(*store._files(name))
        store.complete(server, name)
        ends = [ssl.MemoryBIO() for _ in range(2)]
        left = client.wrap_bio(*ends, server_hostname="www.example.org")
        right = server.wrap_bio(ends[1], ends[0], server_side=True)
        for side in (left, right, left, right):
            try:
                side.do_handshake()
            except ssl.SSLWantReadError:
                pass
        self.assertTrue(left.getpeercert())

    def test_a_renewal_keeps_the_item(self):
        self.serve()
        ident = enroll.add_acme("router.example.org", ACME + "directory")[".id"]
        before = self.rows()["router.example.org"]
        with patch.object(store, "unused"):
            store.edit(ident, {"name": "page"})
            with patch.object(enroll.Acme, "register", side_effect=AssertionError("the account is there")):
                enroll.again("page", "acme")
            after = self.rows()["page"]
            self.assertEqual((after[".id"], after["acme-status"]), (ident, "valid"))
            self.assertNotEqual(after["fingerprint"], before["fingerprint"])
            store.remove("page")
        self.assertEqual(crl.DB.load()[crl.ENROLLED], [])

    def test_a_wrong_proof_leaves_nothing(self):
        self.serve(lambda name, path: b"something else")
        with self.assertRaisesRegex(ValueError, "The proof of router.example.org is wrong"):
            enroll.add_acme("router.example.org", ACME + "directory")
        self.assertEqual(self.rows(), {})

    def test_an_account_that_is_bound(self):
        self.serve(bound=("key-7", b"0123456789abcdef"))
        with self.assertRaisesRegex(ValueError, "needs a binding"):
            enroll.add_acme("router.example.org", ACME + "directory")
        enroll.add_acme("router.example.org", ACME + "directory", kid="key-7", mac=base64.b64encode(b"0123456789abcdef").decode())
        self.assertIn("router.example.org", self.rows())

    def test_names_and_addresses(self):
        for names in ("", "*.example.org", "router", "a..b.org", "10.0.0.1"):
            with self.assertRaises(ValueError):
                enroll.domains(names)
        for url in ("http://acme.example/", "https://user@acme.example/", "ftp://a/", "https://acme.example/#a", ""):
            with self.assertRaises(ValueError):
                enroll.place(url)

    def test_when_a_certificate_is_due(self):
        row = {"invalid-before": (NOW - timedelta(days=59)).isoformat(), "invalid-after": (NOW + timedelta(days=31)).isoformat()}
        self.assertFalse(enroll.due({"kind": "acme"}, row, NOW))
        self.assertTrue(enroll.due({"kind": "acme"}, row, NOW + timedelta(days=2)))
        self.assertFalse(enroll.due({"kind": "scep"}, row, NOW + timedelta(days=2)))
        self.assertTrue(enroll.due({"kind": "scep", "transaction": "1"}, {"template": True}, NOW))


@unittest.skipUnless(os.access("/run", os.W_OK) and find_spec("asn1crypto"), "needs /run and the packages of the image")
class Scep(Folder):
    """The client against the parts of the enrollment server of this router."""

    def setUp(self):
        super().setUp()
        import openros_scep_issuer as issuer
        self.issuer, self.wait, self.seen = issuer, False, []
        self.key, self.ca = issuer.generate(issuer._subject("Lab-CA"), NOW, 365)
        store._store("lab-ca", self.ca, self.key)
        self.enterContext(patch.object(enroll, "scep_send", self.answer))
        store.add({"name": "client", "common-name": "client-1", "key-usage": "digital-signature,tls-client"})

    def answer(self, _url, operation, _identity="", message=None):
        import openros_scep as scep
        if operation == "GetCACert":
            return "application/x-x509-ca-cert", self.ca.public_bytes(enroll.DER)
        if operation == "GetCACaps":
            return "text/plain", b"POSTPKIOperation\nSHA-256\nAES\nRenewal\n"
        _, fields, cert, envelope = scep._signer(message)
        self.seen.append(fields["message-type"])
        if fields["message-type"] == "17":
            # A renewal is signed with the old certificate, which this CA issued, and brings a new key.
            cert.verify_directly_issued_by(self.ca)
            request = x509.load_der_x509_csr(self.issuer._open(envelope, "lab-ca"))
        else:
            ticket = {"common-name": "client-1", "transaction-id": fields["transaction-id"]}
            self.issuer.inspect({"ca-certificate": "lab-ca"}, self.ca, cert, fields, envelope, ticket)
            request = cert
        leaf = None if self.wait else self.issuer.issue({}, self.ca, self.key, request, {"common-name": "client-1"})
        with patch.object(self.issuer, "_wrap", lambda _cert, payload, wrap=self.issuer._wrap: wrap(cert, payload)):
            return "application/x-pki-message", self.issuer.reply(self.ca, self.key, cert, fields, leaf)

    def test_a_certificate_and_its_renewal(self):
        name = enroll.add_scep("client", "https://scep.example/scep", name="host")["name"]
        row = self.rows()[name]
        self.assertEqual((row["private-key"], row["issuer"], row["scep-url"]), (True, "CN=Lab-CA", "https://scep.example/scep"))
        enroll.again(name, "scep")
        self.assertEqual(self.seen, ["19", "17"])
        self.assertNotEqual(self.rows()[name]["fingerprint"], row["fingerprint"])

    def test_a_request_that_waits(self):
        self.wait = True
        name = enroll.add_scep("client", "https://scep.example/scep", name="host")["name"]
        row = self.rows()[name]
        self.assertEqual((row["status"], row["private-key"]), ("waits for the CA", False))
        enroll.again(name, "scep")
        self.wait = False
        enroll.again(name, "scep")
        self.assertEqual(self.seen, ["19", "20", "20"])
        self.assertTrue(self.rows()[name]["private-key"])
        self.assertFalse({"secret", "transaction"} & crl.DB.load()[crl.ENROLLED][0].keys())

    def test_a_ca_that_came_without_https_is_not_trusted(self):
        self.assertEqual(enroll.add_scep("client", "http://scep.example/scep")["name"], "client")
        rows = self.rows()
        self.assertEqual((rows["client"]["template"], rows["client"]["ca-fingerprint"]), (False, self.ca.fingerprint(enroll.hashes.SHA256()).hex()))
        self.assertNotIn("client_CA", rows)  # The list of this test has the CA already.
        for name in [name for name in rows if name != "client"]:
            self.assertFalse(rows[name]["trusted"])


if __name__ == "__main__":
    unittest.main()
