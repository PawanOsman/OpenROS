# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Certificates that another server issues for this router: over ACME (RFC 8555, with a file that the web server shows) and
over SCEP (RFC 8894). What was asked for is kept beside the certificates, so that they are renewed in time."""
from base64 import urlsafe_b64decode, urlsafe_b64encode
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import quote, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

import openros_certificates as store
import openros_crl as crl
import openros_provider as provider
import openros_storage as storage
from openros_x509 import same_key, utc

ENROLLED = crl.ENROLLED
PUBLIC = "https://acme-v02.api.letsencrypt.org/directory"
CHALLENGES = Path("/run/openros-acme")
LIMIT = 256 << 10
PATIENCE = 90
DER, PEM = ser.Encoding.DER, ser.Encoding.PEM
SCEP_OID = "2.16.840.1.113733.1.9."


# ---- one request ----
def place(url, schemes=("https",)):
    """The parts of an address that a server or an administrator gave."""
    if not isinstance(url, str) or not re.fullmatch(r"[\x21-\x7e]{8,1024}", url) or "\\" in url:
        raise ValueError("Enter the address of the server")
    parts = urlsplit(url)
    if parts.scheme not in schemes or not parts.hostname or parts.username is not None or parts.fragment:
        raise ValueError("Use an address that starts with " + " or ".join(scheme + "://" for scheme in schemes))
    return parts


def send(url, data=None, kind="", schemes=("https",)):
    """(status, headers, body) of one request. A redirect is not followed, and the server proves its name."""
    parts = place(url, schemes)
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, context=crl.context("fetch"), timeout=15)
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=15)
    try:
        conn.request("POST" if data is not None else "GET", (parts.path or "/") + ("?" + parts.query if parts.query else ""), data,
                     {"User-Agent": "OpenROS", "Accept-Encoding": "identity", **({"Content-Type": kind} if kind else {})})
        reply = conn.getresponse()
        body = reply.read(LIMIT + 1)
        if len(body) > LIMIT:
            raise ValueError("The answer of the server is too long")
        return reply.status, reply.headers, body
    except (OSError, http.client.HTTPException) as error:
        raise ValueError(f"The server {parts.hostname} cannot be reached: {error}") from None
    finally:
        conn.close()


def words(text):
    """What a server says about a failure, fit for a line."""
    return " ".join("".join(c if c.isprintable() else " " for c in str(text)).split())[:200]


# ---- ACME ----
def b64(data):
    return urlsafe_b64encode(data).rstrip(b"=").decode()


class Acme:
    """An account at an ACME server."""

    def __init__(self, directory, key, account=""):
        self.key, self.account, self.nonce = key, account, None
        status, _, body = send(directory)
        try:
            self.urls = json.loads(body)
            for name in ("newNonce", "newAccount", "newOrder"):
                place(self.urls[name])
        except (ValueError, KeyError, TypeError):
            raise ValueError(f"No ACME server answers at this address (status {status})") from None

    def owner(self):
        point = self.key.public_key().public_numbers()
        return {"crv": "P-256", "kty": "EC", "x": b64(point.x.to_bytes(32, "big")), "y": b64(point.y.to_bytes(32, "big"))}

    def thumb(self):
        return b64(hashlib.sha256(json.dumps(self.owner(), sort_keys=True, separators=(",", ":")).encode()).digest())

    def signed(self, url, payload):
        head = b64(json.dumps({"alg": "ES256", "nonce": self.nonce, "url": url,
                               **({"kid": self.account} if self.account else {"jwk": self.owner()})}).encode())
        body = "" if payload is None else b64(json.dumps(payload).encode())
        r, s = decode_dss_signature(self.key.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256())))
        return json.dumps({"protected": head, "payload": body, "signature": b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}).encode()

    def post(self, url, payload=None):
        for _ in range(4):
            if self.nonce is None:
                self.nonce = send(self.urls["newNonce"])[1].get("Replay-Nonce")
            status, headers, body = send(url, self.signed(url, payload), "application/jose+json")
            self.nonce = headers.get("Replay-Nonce")
            if status < 400:
                return headers, body
            try:
                problem = json.loads(body)
                kind, detail = str(problem.get("type", "")), problem.get("detail")
            except (ValueError, AttributeError):
                kind = detail = ""
            if not kind.endswith(":badNonce"):
                break
        raise ValueError("The ACME server refused: " + words(detail or f"status {status}"))

    def ask(self, url, payload=None):
        return json.loads(self.post(url, payload)[1])

    def register(self, kid="", mac=""):
        given = {"termsOfServiceAgreed": True}
        if kid:
            head = b64(json.dumps({"alg": "HS256", "kid": kid, "url": self.urls["newAccount"]}).encode())
            body = b64(json.dumps(self.owner()).encode())
            sign = hmac.new(urlsafe_b64decode(mac + "=" * (-len(mac) % 4)), f"{head}.{body}".encode(), "sha256").digest()
            given["externalAccountBinding"] = {"protected": head, "payload": body, "signature": b64(sign)}
        self.account = self.post(self.urls["newAccount"], given)[0].get("Location") or ""
        place(self.account)

    def wait(self, url, done, until):
        """Ask for an order or a proof until the server has decided."""
        while True:
            found = self.ask(url)
            if found.get("status") in done:
                return found
            if found.get("status") == "invalid":
                faults = [found.get("error") or {}, *(item.get("error") or {} for item in found.get("challenges", ()))]
                raise ValueError("The ACME server refused: " + words(next((item["detail"] for item in faults if item.get("detail")),
                                                                          "it could not verify the names")))
            if time.monotonic() > until:
                raise ValueError("The ACME server did not finish in time")
            time.sleep(2)

    def order(self, names, request):
        """The certificates that the server issues for a signing request, the one for the names first."""
        until = time.monotonic() + PATIENCE
        headers, body = self.post(self.urls["newOrder"], {"identifiers": [{"type": "dns", "value": name} for name in names]})
        order, url, shown = json.loads(body), headers.get("Location"), []
        try:
            for proof in order["authorizations"]:
                found = self.ask(proof)
                if found.get("status") == "valid":
                    continue
                challenge = next((item for item in found["challenges"] if item["type"] == "http-01"), None)
                if challenge is None or not re.fullmatch(r"[A-Za-z0-9_-]{22,128}", challenge["token"]):
                    raise ValueError("The ACME server does not offer a proof over HTTP")
                CHALLENGES.mkdir(mode=0o755, exist_ok=True)
                shown.append(CHALLENGES / challenge["token"])
                storage._write(shown[-1], f"{challenge['token']}.{self.thumb()}".encode())
                self.ask(challenge["url"], {})
                self.wait(proof, ("valid",), until)
            self.ask(order["finalize"], {"csr": b64(request.public_bytes(DER))})
            done = self.wait(url, ("valid",), until)
            return x509.load_pem_x509_certificates(self.post(done["certificate"])[1])
        except (KeyError, TypeError):
            raise ValueError("The ACME server gave an incomplete answer") from None
        finally:
            for path in shown:
                path.unlink(missing_ok=True)


def domains(value):
    names = list(dict.fromkeys(name.strip().rstrip(".").lower() for name in value.split(",") if name.strip()))
    if not names or len(names) > 16:
        raise ValueError("Enter one to 16 domain names")
    for name in names:
        if not re.fullmatch(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])", name):
            raise ValueError("Enter full domain names. The proof over HTTP takes no wildcard")
    return names


class Proof(BaseHTTPRequestHandler):
    """Shows the proof that an ACME server asks for, and nothing else."""
    timeout = 5

    def do_GET(self):
        from openros_site import public_file
        try:
            if not self.path.startswith("/.well-known/acme-challenge/"):
                raise ValueError
            body, kind = public_file(self.path)
        except (ValueError, OSError):
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class Door(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address):
        self.address_family = socket.AF_INET6 if ":" in address else socket.AF_INET
        super().__init__((address, 80), Proof)


def addresses():
    """The addresses of this router that others can reach."""
    found = subprocess.run(["ip", "-j", "address", "show", "up", "scope", "global"], stdout=subprocess.PIPE, timeout=5, check=True)
    return [item["local"] for link in json.loads(found.stdout) for item in link.get("addr_info", ()) if "local" in item and not item.get("tentative")]


@contextmanager
def door():
    """The proof is a file on port 80 of this router. When its web server is not there, the port is open for this one file, and
    only until the certificate is issued."""
    from openros_listeners import plan
    from openros_site import web_allowed
    if any(port == 80 and not ipaddress.ip_address(address).is_loopback for address, port, _ in plan("openros-api").values()):
        if not web_allowed("/.well-known/acme-challenge/x", False):
            raise ValueError("The ACME server asks this router for a proof over HTTP. Let the web server show ACME challenges")
        yield
        return
    servers = []
    for address in addresses():
        try:
            servers.append(Door(address))
        except OSError:
            continue
        threading.Thread(target=servers[-1].serve_forever, daemon=True).start()
    try:
        if not servers:
            raise ValueError("The ACME server asks this router for a proof on port 80, which no address of the router has free")
        yield
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


def acme_request(names, key):
    return (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, names[0][:64])]))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name) for name in names]), critical=False)
            .sign(key, hashes.SHA256()))


def acme_get(row):
    """Order a certificate for what a row of the table says. Return the key with the certificates."""
    names, account = row["names"].split(","), ser.load_pem_private_key(row["secret"].encode(), None)
    key = store.private_key("prime256v1")
    with door():
        found = Acme(row["url"], account, row["account"]).order(names, acme_request(names, key))
    if not found or not same_key(found[0], key) or set(names) - set(
            crl._extension(found[0], x509.SubjectAlternativeName).get_values_for_type(x509.DNSName)):
        raise ValueError("The ACME server issued another certificate than was asked for")
    return key, found


def add_acme(names, directory="", name="", kid="", mac=""):
    names, directory = domains(names), directory or PUBLIC
    if bool(kid) != bool(mac) or not re.fullmatch(r"[A-Za-z0-9_=+/-]*", mac):
        raise ValueError("An external account needs both its key ID and its key")
    place(directory)
    if name:
        store._name(name)
    with provider.locked("certs"), provider.locked("crl"):
        known = next((row for row in crl.DB.load()[ENROLLED] if row["kind"] == "acme" and row["url"] == directory and not kid), None)
    if known:
        row = {field: known[field] for field in ("kind", "url", "secret", "account")}
    else:
        account = Acme(directory, ec.generate_private_key(ec.SECP256R1()))
        account.register(kid, mac.replace("+", "-").replace("/", "_").rstrip("="))
        row = {"kind": "acme", "url": directory, "account": account.account, "secret": plain(account.key)}
    row["names"] = ",".join(names)
    key, found = acme_get(row)
    return keep(name or names[0], row, key, found)


def plain(key):
    return key.private_bytes(PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()).decode()


# ---- SCEP ----
def scep_send(url, operation, identity="", message=None):
    """One operation of a SCEP server, whose address may have a query of its own."""
    target = f"{url}{'&' if '?' in url else '?'}operation={operation}"
    if message is None and identity:
        target += "&message=" + quote(identity, safe="")
    status, headers, body = send(target, message, "application/x-pki-message" if message is not None else "", ("https", "http"))
    if status != 200 or not body:
        raise ValueError(f"The SCEP server refused {operation} (status {status})")
    return headers.get_content_type(), body


def authority(url, identity=""):
    """(the CA, the certificate that requests are sealed for, what the server can do)."""
    from asn1crypto import cms
    kind, body = scep_send(url, "GetCACert", identity)
    if kind == "application/x-x509-ca-ra-cert":
        found = [x509.load_der_x509_certificate(item.dump()) for item in cms.ContentInfo.load(body)["content"]["certificates"]]
    else:
        found = [x509.load_der_x509_certificate(body)]

    def is_ca(cert):
        basic = crl._extension(cert, x509.BasicConstraints)
        return basic and basic.ca
    ca = next((cert for cert in found if is_ca(cert)), None)
    if ca is None:
        raise ValueError("The SCEP server shows no CA")
    helper = next((cert for cert in found if cert is not ca), ca)
    for cert in (ca, helper):
        if not isinstance(cert.public_key(), rsa.RSAPublicKey):
            raise ValueError("SCEP needs a CA with an RSA key")
    if helper is not ca:
        helper.verify_directly_issued_by(ca)
    try:
        can = {word.strip().lower() for word in scep_send(url, "GetCACaps", identity)[1].decode("ascii", "replace").splitlines()}
    except ValueError:
        can = set()
    if not {"sha-256", "aes", "scepstandard"} & can:
        raise ValueError("The SCEP server knows only old ciphers and digests, which are not used")
    return ca, helper, can


def scep_message(kind, sealed, key, cert, transaction):
    """A signed request, and the nonce that its answer has to repeat."""
    from asn1crypto import cms, core, x509 as asn
    own, nonce = asn.Certificate.load(cert.public_bytes(DER)), os.urandom(16)
    said = cms.CMSAttributes([
        cms.CMSAttribute({"type": "content_type", "values": ["data"]}),
        cms.CMSAttribute({"type": "message_digest", "values": [hashlib.sha256(sealed).digest()]}),
        cms.CMSAttribute({"type": SCEP_OID + "2", "values": [core.PrintableString(kind)]}),
        cms.CMSAttribute({"type": SCEP_OID + "7", "values": [core.PrintableString(transaction)]}),
        cms.CMSAttribute({"type": SCEP_OID + "5", "values": [core.OctetString(nonce)]})])
    signer = cms.SignerInfo({
        "version": "v1", "sid": {"issuer_and_serial_number": {"issuer": own.issuer, "serial_number": cert.serial_number}},
        "digest_algorithm": {"algorithm": "sha256"}, "signed_attrs": said, "signature_algorithm": {"algorithm": "rsassa_pkcs1v15"},
        "signature": key.sign(said.dump(), padding.PKCS1v15(), hashes.SHA256())})
    return cms.ContentInfo({"content_type": "signed_data", "content": {
        "version": "v1", "digest_algorithms": [{"algorithm": "sha256"}], "encap_content_info": {"content_type": "data", "content": sealed},
        "certificates": [own], "signer_infos": [signer]}}).dump(), nonce.hex()


def unseal(data, key, cert):
    """The certificates in the answer, which only our key opens."""
    from asn1crypto import cms
    sealed = cms.ContentInfo.load(data)["content"]["encap_content_info"]["content"].native
    with tempfile.TemporaryDirectory(dir="/run", prefix="openros-scep-client-") as folder:
        public, private = Path(folder) / "own.crt", Path(folder) / "own.key"
        storage._write(public, cert.public_bytes(PEM))
        storage._write(private, plain(key).encode())
        opened = subprocess.run(["openssl", "cms", "-decrypt", "-binary", "-inform", "DER", "-recip", str(public), "-inkey", str(private)],
                                input=sealed, timeout=10, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if opened.returncode:
        raise ValueError("The answer of the SCEP server cannot be opened")
    return [x509.load_der_x509_certificate(item.dump()) for item in cms.ContentInfo.load(opened.stdout)["content"]["certificates"]]


def scep_ask(row, key, cert, request):
    """Send a request, or ask again for one that waits. Return the certificates, or None while the CA has not decided."""
    from openros_scep import _verified_reply
    from openros_scep_issuer import Poll, _wrap
    from asn1crypto import x509 as asn
    ca, helper, can = authority(row["url"], row.get("identity", ""))
    if row.get("pin") and row["pin"] != ca.fingerprint(hashes.SHA256()).hex():
        raise ValueError("The SCEP server shows another CA than before")
    row["pin"] = ca.fingerprint(hashes.SHA256()).hex()
    if row.get("transaction"):
        kind, inner = "20", Poll({"issuer": asn.Name.load(ca.subject.public_bytes()), "subject": asn.Name.load(cert.subject.public_bytes())}).dump()
    else:
        kind = "17" if cert.issuer != cert.subject and "renewal" in can else "19"
        row["transaction"] = hashlib.sha256(request.public_key().public_bytes(DER, ser.PublicFormat.SubjectPublicKeyInfo) + os.urandom(8)).hexdigest()[:40]
        inner = request.public_bytes(DER)
    message, nonce = scep_message(kind, _wrap(helper, inner), key, cert, row["transaction"])
    kind, body = scep_send(row["url"], "PKIOperation", "", message)
    if kind != "application/x-pki-message":
        raise ValueError("The SCEP server gave an answer of another kind")
    status = _verified_reply(body, helper.public_bytes(DER), {"transaction-id": row["transaction"], "sender-nonce": nonce})
    if status.startswith("poll"):
        return None
    if status.startswith("rejected"):
        raise ValueError("The CA refused the request")
    return [*unseal(body, key, cert), ca]


def scep_request(asked, key, challenge=""):
    builder = x509.CertificateSigningRequestBuilder().subject_name(store.subject(asked))
    for extension, critical in store.extensions(asked, key.public_key()):
        # The CA works out the identifier of the key itself, and some refuse a request that has one.
        if not isinstance(extension, x509.SubjectKeyIdentifier):
            builder = builder.add_extension(extension, critical=critical)
    if challenge:
        builder = builder.add_attribute(x509.oid.AttributeOID.CHALLENGE_PASSWORD, challenge.encode())
    return builder.sign(key, hashes.SHA256())


def own_certificate(request, key):
    """A new client signs its request with a certificate that it made itself."""
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder().subject_name(request.subject).issuer_name(request.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=30))
            .sign(key, hashes.SHA256()))


def add_scep(template, url, challenge="", name="", identity="", refresh=True):
    place(url, ("https", "http"))
    if not re.fullmatch(r"[ -~]{0,255}", challenge) or not re.fullmatch(r"[ -~]{0,128}", identity):
        raise ValueError("Use plain characters for the challenge password and the CA identity")
    with provider.locked("certs"):
        asked = store._find(crl.DB.load(), template)
    if not asked.get("template"):
        raise ValueError("Select a template")
    if asked.get("key-size", "2048") in store.CURVES:
        raise ValueError("SCEP needs an RSA key")
    key = store.private_key(asked.get("key-size", "2048"))
    request = scep_request(asked, key, challenge)
    cert = own_certificate(request, key)
    row = {"kind": "scep", "url": url, "names": "", "identity": identity, "refresh": refresh}
    # Without a name of its own, the certificate takes the place of its template.
    place_ = "" if name else asked[".id"]
    found = scep_ask(row, key, cert, request)
    if found is None:
        # The CA wants to look at the request. The worker asks again, with the same key and certificate.
        row.update(secret=plain(key) + cert.public_bytes(PEM).decode(), status="waits for the CA")
        return keep(name or asked["name"], row, replace=place_)
    done(row)
    return keep(name or asked["name"], row, key, found, place_)


def done(row):
    for field in ("transaction", "secret"):
        row.pop(field, None)


# ---- keeping ----
def keep(name, row, key=None, found=(), replace=""):
    """Store an issued certificate with those above it, and what it takes to renew it. replace: the identifier of the old one."""
    with provider.locked("certs"), provider.locked("crl"):
        tables = crl.DB.load()
        entry = next((item for item in tables[store.ENTRIES] if item["key"] == replace), None)
        if replace and entry is None:
            raise ValueError("The certificate is gone")
        stem = entry["name"] if entry else store._free(tables, re.sub(r"[^A-Za-z0-9_.-]", "_", name))
        entry = store._entry(tables, stem)
        kept = next((item for item in tables[ENROLLED] if item["key"] == entry["key"]), None)
        if kept is None:
            kept = {".id": "*" + secrets.token_hex(4).upper(), "key": entry["key"]}
            tables[ENROLLED].append(kept)
        else:
            for field in kept.keys() - {".id", "key"}:
                del kept[field]
        kept.update({field: value for field, value in row.items() if field not in (".id", "key") and value not in ("", None, False)})
        if found:
            if not same_key(found[0], key):
                raise ValueError("The certificate that was issued has another key")
            kept["status"] = "valid"
            if entry.pop("template", None):
                for field in entry.keys() - {".id", "name", "key", "trusted", "trust-store"}:
                    del entry[field]
            store._store(stem, found[0], key)
            known = {item.get("fingerprint") for item in store.rows(tables)}
            for cert in found[1:]:
                said = store.describe(cert, "new")
                if said["fingerprint"] not in known:
                    named = stem + "_CA" if row["kind"] == "scep" else said["common-name"] or "authority"
                    above = store._free(tables, re.sub(r"[^A-Za-z0-9_.-]", "_", named).strip("._-") or "authority")
                    store._store(above, cert, None)
                    store._entry(tables, above)
                    known.add(said["fingerprint"])
        else:
            # Until the CA answers, the certificate is a line that says so.
            entry["template"] = True
            entry.setdefault("common-name", stem[:64])
        store._commit(tables)
    start(tables)
    return {".id": entry["key"], "name": stem}


def note(ident, status):
    with provider.locked("crl"):
        tables = crl.DB.load()
        for row in tables[ENROLLED]:
            if row["key"] == ident:
                row["status"] = words(status)
        store._commit(tables)


def renew(row, name):
    """Get a certificate anew, or ask again for one that waits."""
    if row["kind"] == "acme":
        key, found = acme_get(row)
        return keep(name, row, key, found, row["key"])
    row = dict(row)
    if row.get("transaction"):
        private, _, rest = row["secret"].partition("-----BEGIN CERTIFICATE-----")
        key, cert = ser.load_pem_private_key(private.encode(), None), x509.load_pem_x509_certificate(("-----BEGIN CERTIFICATE-----" + rest).encode())
        found = scep_ask(row, key, cert, None)
        if found is None:
            return None
    else:
        with provider.locked("certs"):
            old = store._load(name)
            signer = ser.load_pem_private_key(storage._read(store._files(name)[1]), None)
            asked = store._find(crl.DB.load(), name)
        key = store.private_key(asked["key-size"])
        found = scep_ask(row, signer, old, scep_request(asked, key))
        if found is None:
            raise ValueError("The CA wants to look at the renewal. Approve it there and renew the certificate again")
    done(row)
    return keep(name, row, key, found, row["key"])


def again(ref, kind):
    """Renew one certificate now."""
    with provider.locked("certs"), provider.locked("crl"):
        tables = crl.DB.load()
        found = store._find(tables, ref)
        row = next((row for row in tables[ENROLLED] if row["key"] == found[".id"] and row["kind"] == kind), None)
    if row is None:
        raise ValueError(f"This certificate does not come from {'an ACME' if kind == 'acme' else 'a SCEP'} server")
    return renew(row, found["name"])


def due(row, certificate, now):
    if row.get("transaction"):
        return True
    if certificate.get("template") or row["kind"] == "scep" and not row.get("refresh"):
        return False
    start_, end = (datetime.fromisoformat(certificate[key]) for key in ("invalid-before", "invalid-after"))
    return end - now < (end - start_) / 3


def start(tables):
    if tables[ENROLLED]:
        provider.worker(__file__, "enroll")


def _worker():
    waits = {}
    while True:
        try:
            with provider.locked("certs"), provider.locked("crl"):
                tables = crl.DB.load()
                names = {row[".id"]: row for row in store.rows(tables)}
            now = datetime.now(timezone.utc)
            for row in tables[ENROLLED]:
                ident = row["key"]
                if ident not in names or waits.get(ident, 0) > time.monotonic() or not due(row, names[ident], now):
                    continue
                waits[ident] = time.monotonic() + (30 if row.get("transaction") else 6 * 3600)
                try:
                    renew(row, names[ident]["name"])
                except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
                    note(ident, "failed: " + str(error))
        except (ValueError, OSError):
            pass
        time.sleep(20)


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    _worker()
