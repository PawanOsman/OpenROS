# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The enrollment server on the web service, asked by the SCEP client of this router."""
from importlib.util import find_spec
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_certificates as store  # noqa: E402
import openros_crl as crl  # noqa: E402
import openros_enroll as enroll  # noqa: E402
import openros_provider as provider  # noqa: E402
import openros_scep as scep  # noqa: E402
import openros_scep_web as web  # noqa: E402

PATH = "/scep/lab"
URL = "http://192.0.2.1" + PATH


@unittest.skipUnless(os.access("/run", os.W_OK) and find_spec("asn1crypto"), "needs /run and the packages of the image")
class Server(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for module, name, value in (
                (crl, "CERTS", folder / "certs"), (provider, "ETC", folder), (enroll, "start", lambda tables: None),
                (web, "STATE", folder / "state"), (scep, "TOKENS", folder / "tokens"), (scep, "STATUS", folder / "status"),
                (provider, "RUN", folder), (provider, "worker", lambda *args: None),
                (scep, "_reach", lambda: "listening"), (scep, "_active", scep._configured)):
            self.enterContext(patch.object(module, name, value))
        self.enterContext(patch.object(store, "serving", lambda work: work))
        self.enterContext(patch("openros_listeners.ready"))
        self.enterContext(patch.object(enroll, "scep_send", self.answer))
        store.add({"name": "ca", "common-name": "ca", "key-usage": "key-cert-sign,crl-sign"})
        store.sign("ca")
        self.server = scep.change(scep.SERVER, "add", {"name": "lab", "path": PATH, "ca-certificate": "ca", "disabled": False,
                                                       "days-valid": 1, "request-lifetime": 3600})
        self.address = "192.0.2.2"

    def answer(self, url, operation, _identity="", message=None):
        status, kind, body = web.answer(urlsplit(url).path, "operation=" + operation, "GET" if message is None else "POST",
                                        message or b"", self.address)
        if status != 200:
            raise ValueError(status)
        return kind, body

    def rows(self):
        return {row["name"]: row for row in store.read("certificate")}

    def password(self, minutes=5):
        return scep.change(scep.OTP, "generate", {"minutes-valid": minutes})["password"]

    def client(self, name="client", **values):
        store.add({"name": name, "common-name": name, "key-usage": "digital-signature,tls-client", **values})
        return name

    def test_a_password_makes_one_certificate(self):
        word = self.password(60)
        row = scep.read(scep.OTP)[0]
        self.assertEqual((row["password"], row["used"], 3590 < row["lifetime"] <= 3600), (word, False, True))
        # What would make another CA is left out.
        self.client(**{"subject-alt-name": "DNS:client.test", "key-usage": "digital-signature,key-cert-sign,crl-sign,tls-client"})
        with patch.object(store, "extensions", lambda *args, make=store.extensions: make(*args)):
            self.assertEqual(enroll.add_scep("client", URL, word)["name"], "client")
        made = self.rows()
        self.assertEqual((made["client"]["issuer"], made["client"]["private-key"], made["client"]["key-usage"], made["client"]["authority"]),
                         ("CN=ca", True, "digital-signature,tls-client", False))
        self.assertEqual(made["client"]["subject-alt-name"], "DNS:client.test")
        # The CA knows it, so it can be revoked there. In this test client and CA share their list.
        issued = next(row for name, row in made.items() if name != "client" and row.get("ca") == "ca")
        self.assertEqual((issued["serial-number"], issued["private-key"]), (made["client"]["serial-number"], False))
        self.assertLessEqual(issued["expires-after"], 86400)
        self.assertEqual((scep.read(scep.OTP)[0]["used"], scep.read(scep.REQUEST)[0]["status"]), (True, "authorized"))
        self.client("other")
        self.assertIsNotNone(enroll.add_scep("other", URL, word))
        self.assertEqual(self.rows()["other"]["status"], "waits for the CA")

    def test_a_request_waits_until_it_is_granted(self):
        self.client()
        enroll.add_scep("client", URL)
        self.assertEqual(self.rows()["client"]["status"], "waits for the CA")
        request = scep.read(scep.REQUEST)[0]
        self.assertEqual((request["status"], request["common-name"], request["client-address"], request["authority"]),
                         ("pending", "client", "192.0.2.2", "lab"))
        self.assertFalse({"csr", "leaf", "spki", "path"} & request.keys())
        self.assertIsNone(enroll.again("client", "scep"))
        scep.change(scep.REQUEST, "grant", {".id": request[".id"]})
        enroll.again("client", "scep")
        self.assertEqual((self.rows()["client"]["issuer"], self.rows()["client"]["private-key"]), ("CN=ca", True))
        self.assertEqual(len([row for row in self.rows().values() if row.get("ca") == "ca"]), 1)
        scep.change(scep.REQUEST, "remove", {".id": request[".id"]})
        self.assertEqual(scep.read(scep.REQUEST), [])

    def test_the_holder_of_a_certificate_renews_it(self):
        self.client()
        enroll.add_scep("client", URL, self.password())
        before = self.rows()["client"]
        # The client reads its list, where the CA of this test keeps the same certificate once more.
        enroll.again("client", "scep")
        after = self.rows()["client"]
        self.assertNotEqual((before["fingerprint"], before["skid"]), (after["fingerprint"], after["skid"]))
        for name in [row["name"] for row in self.rows().values() if row.get("ca") == "ca"]:
            with provider.locked("certs"), provider.locked("crl"):
                tables = crl.DB.load()
                store._entry(tables, name, revoked="2026-01-01T00:00:00+00:00")
                store._commit(tables)
        with self.assertRaisesRegex(ValueError, "wants to look"):
            enroll.again("client", "scep")

    def test_a_removed_request_is_refused(self):
        self.client()
        enroll.add_scep("client", URL)
        scep.change(scep.REQUEST, "remove", {".id": scep.read(scep.REQUEST)[0][".id"]})
        with self.assertRaisesRegex(ValueError, "refused"):
            enroll.again("client", "scep")

    def test_only_so_many_wait(self):
        for number in range(web.EACH + 1):
            self.client(f"c{number}")
        with patch.object(store, "private_key", return_value=store.private_key("2048")):
            for number in range(web.EACH):
                enroll.add_scep(f"c{number}", URL)
            with self.assertRaisesRegex(ValueError, "503"):
                enroll.add_scep(f"c{web.EACH}", URL)
            self.address = "192.0.2.3"
            enroll.add_scep(f"c{web.EACH}", URL)
        self.assertEqual(len(scep.read(scep.REQUEST)), web.EACH + 1)

    def test_other_questions(self):
        with self.assertRaises(web.Unknown):
            web.answer("/scep/none", "operation=GetCACaps", "GET", b"", "")
        for query, command, body, status in (("", "GET", b"", 406), ("operation=GetCRL", "GET", b"", 406), ("operation=PKIOperation", "GET", b"", 406),
                                             ("operation=GetNextCACert", "GET", b"", 406), ("operation=PKIOperation", "POST", b"zz", 400),
                                             ("operation=PKIOperation", "POST", b"", 400), ("a=1&" * 9, "GET", b"", 406)):
            self.assertEqual(web.answer(PATH, query, command, body, "")[0], status, query)
        self.assertIn(b"Renewal", web.answer(PATH, "operation=GetCACaps", "GET", b"", "")[2])
        scep.change(scep.SERVER, "disable", {".id": self.server[".id"]})
        with self.assertRaises(web.Unknown):
            web.answer(PATH, "operation=GetCACaps", "GET", b"", "")
        with self.assertRaisesRegex(ValueError, "Enable"):
            self.password()

    def test_the_successor_is_told(self):
        store.add({"name": "next", "common-name": "next", "key-usage": "key-cert-sign,crl-sign"})
        store.sign("next")
        scep.change(scep.SERVER, "set", {".id": self.server[".id"], "next-ca-certificate": "next"})
        self.assertEqual(web.answer(PATH, "operation=GetNextCACert", "GET", b"", "")[1], "application/x-x509-next-ca-cert")
        for name in ("ca", "next"):
            with self.assertRaisesRegex(ValueError, "uses this CA"):
                scep.check_certificate(name)

    def test_what_a_server_needs(self):
        usual = {"name": "b", "ca-certificate": "ca", "disabled": False, "request-lifetime": 3600, "path": "/scep/b"}
        for wrong, said in (({"path": PATH}, "unique"), ({"path": "/other"}, "/scep/"), ({"path": "/scep/../a"}, "/scep/"),
                            ({"path": "/scep/"}, "/scep/"), ({"request-lifetime": 60}, "5 minutes"), ({"days-valid": 0}, "days"),
                            ({"ca-certificate": "ca", "next-ca-certificate": "ca"}, "successor"), ({"sni": "a.test"}, "listener of its own"),
                            ({"ca-certificate": "none-such"}, "")):
            with self.subTest(wrong=wrong), self.assertRaisesRegex((ValueError, OSError), said):
                scep.change(scep.SERVER, "add", {**usual, **wrong})
        self.assertNotIn("port", scep.read(scep.SERVER)[0])

    def test_a_password_ends(self):
        self.password(1)
        with patch.object(web.time, "time", return_value=time.time() + 61):
            self.assertEqual(scep.read(scep.OTP), [])
        self.assertEqual(oct(web.STATE.stat().st_mode & 0o777), "0o600")


if __name__ == "__main__":
    unittest.main()
