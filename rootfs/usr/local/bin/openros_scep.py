# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Restricted HTTPS SCEP enrollment, dedicated local CA or pinned upstream. The servers at a path of the web service are in
openros_scep_web."""
from datetime import datetime, timezone
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress as ip
import json
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, quote, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser

import openros_provider as provider
import openros_reverse as tls
import openros_scep_web as web
import openros_storage as storage
from openros_x509 import valid_at

SERVER, RA, REQUEST, OTP = ("certificate/" + name for name in ("scep-server", "scep-ra", "scep-request", "otp"))
SCHEMAS = {
    RA: (provider.EDIT, "*name *server #port *path upstream-ca *ca-fingerprint fingerprint-algorithm "
         "ca-identity #ra-transaction-lifetime ?disabled !req-fingerprint"),
    SERVER: (provider.EDIT, "*name authority ca-certificate next-ca-certificate #days-valid certificate sni "
             "listen-address #port *path #request-lifetime ?disabled !status !ca-fingerprint"),
    REQUEST: ("grant remove", "!authority !created !req-fingerprint !public-key-sha256 !client-address !status !expires "
              "!transaction-id !message-type !country !state !locality !origanization !organization !unit "
              "!common-name !serial-number !email !subject-alt-name !identity-source !csr-sha256 !issued-serial !issued-sha256 !issued-at"),
    OTP: ("add generate remove", "authority client-address common-name public-key-sha256 #lifetime #minutes-valid "
          "!password !expires !used !status"),
}
HINTS = {
    RA: "HTTPS SCEP backend. Enter a DNS name, enrollment path and lowercase SHA-256, SHA-384 or SHA-512 digest of its single DER CA certificate. Optional CA identity selects an issuer. The lifetime in seconds caps each link.",
    SERVER: "With a CA certificate and a path that starts with /scep/, the server answers on the web service, and a client brings a one-time password or waits for Grant. With a listen address, a name and an HTTPS certificate it has a listener of its own, for clients that are known beforehand, and signs with a scep-ca certificate or asks an upstream authority. Changes invalidate its links.",
    REQUEST: "Check identity source, transaction and key before Grant. Local requests require a matching verified CSR. Upstream identities are signer claims. Remove withdraws a link. Revoke an issued client by serial in CRL.",
    OTP: "Generate a password with minutes-valid for the servers on the web service. For a server with a listener of its own, enter that server and the client address. Local enrollment there also requires the exact Common Name and SHA256 digest of DER SubjectPublicKeyInfo obtained independently. The secret URL is returned once.",
}
DEFAULTS = {RA: {"disabled": True, "port": 443, "upstream-ca": "system"},
            SERVER: {"disabled": True, "port": 8445, "request-lifetime": 300}}
SINGLE = set()
TOKENS = Path("/run/openros-scep-tickets")
STATUS = Path("/run/openros-scep-status")
MAX = 128 << 10


def _private(value):
    addr = ip.IPv4Address(value)
    if not any(addr in net for net in tls.PRIVATE):
        raise ValueError("Choose one private IPv4 address")
    return str(addr)


def _validate(t):
    if len(t[SERVER]) > 8 or len(t[RA]) > 8:
        raise ValueError("At most eight servers and authorities")
    for ra in t[RA]:
        tls._dns(ra["server"])
        provider.label(ra["upstream-ca"])
        algorithm = ra.get("fingerprint-algorithm", "sha256")
        if algorithm not in ("sha256", "sha384", "sha512"):
            raise ValueError("Select SHA-256, SHA-384 or SHA-512")
        if not 60 <= ra.get("ra-transaction-lifetime", 900) <= 86400:
            raise ValueError("RA transaction lifetime is 60 seconds to one day")
        if ra.get("ca-identity"):
            provider.label(ra["ca-identity"])
        if (not 1 <= ra["port"] <= 65535 or not re.fullmatch(r"[a-f0-9]+", ra["ca-fingerprint"])
                or len(ra["ca-fingerprint"]) != hashlib.new(algorithm).digest_size * 2
                or not ra["path"].startswith("/") or len(ra["path"]) > 192
                or any(not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", part)
                       for part in ra["path"][1:].removesuffix("/").split("/"))):
            raise ValueError("Use an absolute SCEP path, valid port and a matching lowercase CA fingerprint")
    authorities = {r["name"]: r for r in t[RA]}
    active, paths = 0, [server["path"] for server in t[SERVER] if web.on_web(server)]
    if len(paths) != len(set(paths)):
        raise ValueError("Path must be unique")
    for server in t[SERVER]:
        if web.on_web(server):
            web.check(server)
            continue
        if not all(server.get(key) for key in ("certificate", "sni", "listen-address")):
            raise ValueError("A listener of its own needs an address, a name and an HTTPS certificate")
        _private(server["listen-address"])
        tls._dns(server["sni"])
        provider.label(server["certificate"])
        provider.label(server["path"])
        if not 1024 <= server["port"] <= 65535 or not 60 <= server["request-lifetime"] <= 86400:
            raise ValueError("Set port 1024–65535 and a lifetime of 60 seconds to one day")
        if server.get("ca-certificate"):
            if (server.get("authority") or server["certificate"] == provider.label(server["ca-certificate"])
                    or not 1 <= server.get("days-valid", 30) <= 365):
                raise ValueError("Select a dedicated SCEP CA, separate HTTPS certificate and lifetime 1–365 days")
            if server.get("next-ca-certificate") and provider.label(server["next-ca-certificate"]) in (
                    server["certificate"], server["ca-certificate"]):
                raise ValueError("Select a different successor CA")
        elif server.get("authority") not in authorities or server.get("next-ca-certificate") or "days-valid" in server:
            raise ValueError("Select a registration authority")
        if not server["disabled"]:
            if not server.get("ca-certificate") and authorities[server["authority"]]["disabled"]:
                raise ValueError("Enable the registration authority first")
            active += 1
    if active > 1:
        raise ValueError("Only one enrollment listener can be active")


DB = provider.Database("scep", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def on_web_rows():
    """The servers at a path of the web service, also the disabled ones."""
    return [row for row in DB.load()[SERVER] if web.on_web(row)]


def _configured(t):
    s = next((r for r in t[SERVER] if not r["disabled"] and not web.on_web(r)), None)
    if s:
        if s.get("ca-certificate"):
            return s, {}
        return s, next(r for r in t[RA] if r["name"] == s["authority"])
    return None


def _active(t):
    from openros_site import web_allowed
    return _configured(t) if web_allowed("/scep", True) else None


def check_certificate(name):
    if any(name in (row["ca-certificate"], row.get("next-ca-certificate")) for row in on_web_rows()):
        raise ValueError("A SCEP server uses this CA")
    current = _configured(DB.load())
    if current and name in (current[0]["certificate"], current[1].get("upstream-ca"),
                            current[0].get("ca-certificate"), current[0].get("next-ca-certificate")):
        raise ValueError("Disable enrollment before removing an active TLS credential")


def _context(config):
    s, ra = config
    cert, key, trusted = tls._certificate({**s, "upstream-ca": ra.get("upstream-ca", "system")})
    frontend = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    frontend.minimum_version = ssl.TLSVersion.TLSv1_2
    frontend.load_cert_chain(cert, key)
    if s.get("ca-certificate"):
        from openros_scep_issuer import authority
        authority(s["ca-certificate"])
        if s.get("next-ca-certificate"):
            authority(s["next-ca-certificate"])
        return frontend, None
    from openros_crl import context
    backend = context("www", None if trusted == tls.BUNDLE else trusted)
    backend.minimum_version = ssl.TLSVersion.TLSv1_2
    return frontend, backend


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _revision(config):
    return _hash(json.dumps(config, sort_keys=True).encode())


def _tickets():
    try:
        rows = json.loads(storage._read(TOKENS, 1 << 20))
    except FileNotFoundError:
        return []
    return [r for r in rows if r["deadline"] > time.monotonic() and r["expires"] > time.time()]


def _save(rows):
    storage._write(TOKENS, json.dumps(rows).encode())


def _status(config):
    try:
        info = json.loads(storage._read(STATUS))
        if info["revision"] == _revision(config) and time.monotonic() - info["stamp"] < 60:
            return info["status"]
    except (ValueError, KeyError, OSError):
        pass
    return "waiting for listener"


def _reach():
    """Whether clients can come to the servers on the web service."""
    from openros_site import web_allowed
    if not web_allowed("/scep", True):
        return "web service disabled"
    import openros_listeners as listeners
    return "listening" if listeners.plan("openros-api") else "The services www and www-ssl are off"


def read(path):
    with provider.locked(DB.name):
        t = DB.load()
        config = _active(t)
        if path == SERVER:
            rows, reached = [], _reach() if any(web.on_web(row) for row in t[path]) else ""
            for item in t[path]:
                own = web.on_web(item)
                row = {**item, "status": "disabled" if item["disabled"] else reached if own else
                       _status(config) if config else "web service disabled"}
                if own:
                    del row["port"]
                if item.get("ca-certificate"):
                    row.setdefault("days-valid", 1 if own else 30)
                    try:
                        data = storage._read(tls.CERTS / (item["ca-certificate"] + ".crt"), 131072)
                        row["ca-fingerprint"] = _hash(x509.load_pem_x509_certificate(data).public_bytes(ser.Encoding.DER))
                    except (OSError, ValueError):
                        row["ca-fingerprint"] = ""
                rows.append(row)
            return rows
        if path == RA:
            latest = next((r["req-fingerprint"] for r in reversed(_tickets())
                           if config and r["revision"] == _revision(config) and "req-fingerprint" in r), "")
            return [{"fingerprint-algorithm": "sha256", "ra-transaction-lifetime": 900, **r,
                     "req-fingerprint": latest if config and r["name"] == config[1]["name"] else ""} for r in t[path]]
        fields = {".id", "authority", "client-address", "expires", "status"}
        fields |= {"used", "lifetime", "common-name", "public-key-sha256"} if path == OTP else {
            "req-fingerprint", "created", "public-key-sha256", "transaction-id", "message-type",
            "country", "state", "locality", "origanization", "organization", "unit", "common-name",
            "serial-number", "email", "identity-source", "csr-sha256", "issued-serial", "issued-sha256", "issued-at"}
        servers = [row for row in t[SERVER] if web.on_web(row)]
        return [{k: v for k, v in row.items() if k in fields} for row in _tickets()
                if row["revision"] == _revision(config) and (path == OTP or "req-fingerprint" in row)] + (
                    web.passwords(servers) if path == OTP else web.requests(servers))


def _start(t, previous=None):
    config = _active(t)
    if config:
        _context(config)
    for row in t[SERVER] if previous is not None else ():
        for name in (row["ca-certificate"], row.get("next-ca-certificate")) if web.on_web(row) and not row["disabled"] else ():
            name and web.authority(name)
    if _configured(t):
        provider.worker(__file__, DB.name)
    if previous is not None and _configured(t) != _configured(previous):
        _save([])
        STATUS.unlink(missing_ok=True)


def boot():
    with provider.locked(DB.name):
        _start(DB.load())


def change(path, verb, attrs):
    if path in (SERVER, RA):
        if path == SERVER and verb == "add" and any(row["path"] == attrs.get("path") for row in on_web_rows()):
            raise ValueError("Path must be unique")
        return DB.change(path, verb, attrs, apply=_start)
    with provider.locked(DB.name):
        t = DB.load()
        config, servers = _active(t), [row for row in t[SERVER] if web.on_web(row)]
        if path == OTP and verb in ("add", "generate") and not attrs.get("authority"):
            if attrs.keys() - {"minutes-valid"}:
                raise ValueError("Name the server that the client may use")
            if not any(not row["disabled"] for row in servers):
                raise ValueError("Enable an enrollment server first")
            return web.generate(servers, attrs.get("minutes-valid", 5))
        if verb in ("remove", "grant") and set(attrs) == {".id"} and (done := web.change(servers, path, verb, attrs[".id"])):
            return done
        if not config:
            raise ValueError("Enable an enrollment server")
        s, _ = config
        rows = [r for r in _tickets() if r["revision"] == _revision(config)]
        if path == OTP and verb in ("add", "generate"):
            if (len(rows) >= 64 or attrs.keys() - {"authority", "client-address", "lifetime", "common-name", "public-key-sha256"}
                    or attrs.get("authority") != s["name"] or not attrs.get("client-address")
                    or _status(config) != "listening"):
                raise ValueError("Select the listening server and one client address. At most 64 live links")
            addr = _private(attrs["client-address"])
            token = secrets.token_hex(24)
            maximum = min(s["request-lifetime"], config[1].get("ra-transaction-lifetime", 900))
            lifetime = attrs.get("lifetime", maximum)
            if not 30 <= lifetime <= maximum:
                raise ValueError(f"Select a link lifetime from 30 to {maximum} seconds")
            row = {".id": "*" + secrets.token_hex(4).upper(), "authority": s["name"], "client-address": addr,
                   "lifetime": lifetime,
                   "status": "unused", "used": False, "digest": _hash(token.encode()), "revision": _revision(config),
                   "expires": int(time.time()) + lifetime, "deadline": time.monotonic() + lifetime}
            if s.get("ca-certificate"):
                import openros_scep_issuer as issuer
                issuer._subject(attrs.get("common-name", ""))
                if not re.fullmatch("[0-9a-f]{64}", attrs.get("public-key-sha256", "")):
                    raise ValueError("Use the independently confirmed SHA256 of the client's public key")
                ca, _ = issuer.authority(s["ca-certificate"])
                row.update({"common-name": attrs["common-name"], "public-key-sha256": attrs["public-key-sha256"],
                            "issuer": _hash(ca.public_bytes(ser.Encoding.DER))})
            elif attrs.get("common-name") or attrs.get("public-key-sha256"):
                raise ValueError("The upstream CA manages its own identity policy")
            _save([*rows, row])
            return {".id": row[".id"], "expires": row["expires"],
                    "enrollment-url": f'https://{s["sni"]}:{s["port"]}/{s["path"]}/{token}'}
        choices = [r for r in rows if r[".id"] == attrs.get(".id")]
        if len(choices) != 1 or set(attrs) != {".id"}:
            raise ValueError("Select one current enrollment link")
        row = choices[0]
        if verb == "remove":
            rows.remove(row)
        elif path == REQUEST and verb == "grant" and row["status"] == "pending":
            row["status"] = "approved"
        else:
            raise ValueError("Only pending enrollments can be approved")
        _save(rows)
        return {".id": row[".id"], "status": "removed" if verb == "remove" else row["status"]}


def _signed_fields(data, cert, *, response=False):
    from asn1crypto import cms
    from cryptography.x509.oid import NameOID
    content = cms.ContentInfo.load(data, strict=True)
    if content["content_type"].native != "signed_data" or len(content["content"]["signer_infos"]) != 1:
        raise ValueError("Expected one SCEP signing identity")
    result = {"identity-source": "signer certificate, unverified"}
    signer = content["content"]["signer_infos"][0]
    if signer["digest_algorithm"]["algorithm"].native not in ("sha256", "sha384", "sha512"):
        raise ValueError("Use a SHA-2 CMS digest")
    keys = {"2.16.840.1.113733.1.9.7": "transaction-id", "2.16.840.1.113733.1.9.2": "message-type",
            "2.16.840.1.113733.1.9.5": "sender-nonce", "2.16.840.1.113733.1.9.6": "recipient-nonce",
            "2.16.840.1.113733.1.9.3": "pki-status"}
    for attr in content["content"]["signer_infos"][0]["signed_attrs"]:
        key = keys.get(attr["type"].dotted)
        if not key:
            continue
        values = attr["values"]
        if key in result or len(values) != 1:
            raise ValueError("Duplicate SCEP attribute")
        value = values[0].native
        if key in ("sender-nonce", "recipient-nonce"):
            if not isinstance(value, bytes) or len(value) != 16:
                raise ValueError("Expected a 16-byte sender nonce")
            value = value.hex()
        if not isinstance(value, str) or not re.fullmatch(r"[ -~]{1,128}", value):
            raise ValueError("Invalid SCEP attribute")
        result[key] = value
    if response:
        if (result.get("message-type") != "3" or result.get("pki-status") not in ("0", "2", "3")
                or not result.get("sender-nonce")):
            raise ValueError("Invalid CertRep")
        return result
    if ("transaction-id" not in result or "sender-nonce" not in result or "pki-status" in result
            or result.get("message-type") not in ("17", "19", "20")):
        raise ValueError("Expected an enrollment or renewal transaction")
    for key, oid in (("country", NameOID.COUNTRY_NAME), ("state", NameOID.STATE_OR_PROVINCE_NAME),
                     ("locality", NameOID.LOCALITY_NAME), ("organization", NameOID.ORGANIZATION_NAME),
                     ("unit", NameOID.ORGANIZATIONAL_UNIT_NAME), ("common-name", NameOID.COMMON_NAME),
                     ("serial-number", NameOID.SERIAL_NUMBER), ("email", NameOID.EMAIL_ADDRESS)):
        attributes = cert.subject.get_attributes_for_oid(oid)
        if attributes:
            value = attributes[0].value
            if isinstance(value, str) and value.isprintable() and len(value) <= 128:
                result[key] = value
    if "organization" in result:
        result["origanization"] = result["organization"]  # RouterOS field spelling
    return result


def _signer(data):
    # Check the outer CMS signature and derive the key fingerprint from its
    # actual signer. Trust is decided independently by the operator and CA.
    with tempfile.TemporaryDirectory(dir="/run", prefix="openros-scep-") as d:
        signer = Path(d) / "signer.pem"
        cp = subprocess.run(["openssl", "cms", "-verify", "-binary", "-inform", "DER",
                             "-noverify", "-signer", str(signer)], input=data, timeout=4,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if cp.returncode or not cp.stdout or len(cp.stdout) > MAX:
            raise ValueError
        pem = storage._read(signer, MAX)
        if pem.count(b"BEGIN CERTIFICATE") != 1:
            raise ValueError
        cert = x509.load_pem_x509_certificate(pem)
        spki = cert.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
        return _hash(spki), _signed_fields(data, cert), cert, cp.stdout


def _verified_reply(data, issuer_der, request):
    from asn1crypto import cms
    issuer = x509.load_der_x509_certificate(issuer_der)
    fields = _signed_fields(data, issuer, response=True)
    if (fields.get("transaction-id") != request["transaction-id"]
            or fields.get("recipient-nonce") != request["sender-nonce"]):
        raise ValueError("Mismatched SCEP response")
    enclosed = cms.ContentInfo.load(data, strict=True)["content"]["encap_content_info"]["content"].native
    if bool(enclosed) != (fields["pki-status"] == "0"):
        raise ValueError("Invalid CertRep payload")
    with tempfile.TemporaryDirectory(dir="/run", prefix="openros-scep-reply-") as d:
        pem = Path(d) / "pinned-issuer.pem"
        storage._write(pem, issuer.public_bytes(ser.Encoding.PEM))
        # Force the signer lookup to the exact previously pinned certificate.
        args = ["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-nointern", "-noverify", "-certfile", str(pem)]
        if enclosed is None:
            args.extend(["-content", "/dev/null"])
        cp = subprocess.run(args, input=data, timeout=4, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if cp.returncode or cp.stdout != (enclosed or b""):
            raise ValueError("SCEP reply was not signed by the pinned CA")
    return {"0": "issued by upstream", "2": "rejected by upstream", "3": "poll upstream"}[fields["pki-status"]]


def _forward(server, op, body=None):
    ra = server.config[1]
    conn = http.client.HTTPSConnection(ra["server"], ra["port"], context=server.backend, timeout=6)
    try:
        method = "POST" if body is not None else "GET"
        headers = {"Content-Type": "application/x-pki-message"} if body is not None else {}
        target = ra["path"] + "?operation=" + op
        if op in ("GetCACert", "GetCACaps") and ra.get("ca-identity"):
            target += "&message=" + quote(ra["ca-identity"], safe="")
        conn.request(method, target, body, headers)
        reply = conn.getresponse()
        if reply.status != 200:
            raise ValueError
        content = reply.read(MAX + 1)
        if not 0 < len(content) <= MAX:
            raise ValueError
        kind = reply.headers.get_content_type()
        if op == "GetCACert":
            digest = hashlib.new(ra.get("fingerprint-algorithm", "sha256"), content).hexdigest()
            if kind != "application/x-x509-ca-cert" or digest != ra["ca-fingerprint"]:
                raise ValueError
            ca = x509.load_der_x509_certificate(content)
            if not valid_at(ca, datetime.now(timezone.utc)) or not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError
        elif op == "GetCACaps":
            offered = {k.strip().lower() for k in content.decode("ascii").splitlines()}
            if "scepstandard" not in offered and not {"postpkioperation", "sha-256", "aes"} <= offered:
                raise ValueError
            content = b"POSTPKIOperation\r\nSHA-256\r\nAES\r\n"
            kind = "text/plain"
        elif kind != "application/x-pki-message":
            raise ValueError
        return kind, content
    finally:
        conn.close()


class Enrollment(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _ticket(self, stage="lookup", fingerprint=None, spki=None, fields=None, issued=None, outcome=None):
        with provider.locked(DB.name):
            config = _active(DB.load())
            if not config or config != self.server.config:
                raise ValueError
            rows = _tickets()
            row = next((r for r in rows if secrets.compare_digest(r["digest"], self.digest)
                        and r["revision"] == _revision(config) and r["client-address"] == self.client_address[0]), None)
            if not row or row["used"] and stage != "response":
                raise ValueError
            if stage == "response":
                if row["status"] != "submitted" or row.get("public-key-sha256") != spki:
                    raise ValueError
                row.update(used=outcome != "poll upstream", status=outcome)
                _save(rows)
                return row["status"]
            if stage == "poll":
                if (row["status"] != "poll upstream" or row["public-key-sha256"] != spki
                        or row["transaction-id"] != fields["transaction-id"] or row["sender-nonce"] == fields["sender-nonce"]):
                    raise ValueError
                row.update(used=True, status="submitted")
                row["sender-nonce"] = fields["sender-nonce"]
                _save(rows)
                return row["status"]
            if stage == "snapshot":
                return row
            if stage == "request":
                if row["status"] == "unused":
                    if any(t.get("transaction-id") == fields["transaction-id"] and t["revision"] == row["revision"]
                           for t in rows):
                        raise ValueError("Transaction already associated with another link")
                    if row.get("issuer") and (not fields.get("csr-sha256") or row["public-key-sha256"] != spki
                            or fields["common-name"] != row["common-name"]):
                        raise ValueError
                    row.update({**fields, "req-fingerprint": fingerprint, "public-key-sha256": spki,
                                "created": int(time.time()), "status": "pending"})
                    _save(rows)
                if spki != row.get("public-key-sha256") or fingerprint != row.get("req-fingerprint"):
                    raise ValueError
            if stage == "consume":
                if row["status"] != "approved" or fingerprint != row.get("req-fingerprint"):
                    raise ValueError
                row.update(used=True, status="submitted")
                if issued:
                    row.update({"status": "issued", "issued-at": int(time.time()),
                                "issued-sha256": _hash(issued.public_bytes(ser.Encoding.DER)),
                                "issued-serial": format(issued.serial_number, "x")})
                _save(rows)
            return row["status"]

    def _local(self, op, request=None):
        import openros_scep_issuer as issuer
        s = self.server.config[0]
        with provider.locked("certs"):
            ticket = self._ticket("snapshot")
            ca, key = issuer.authority(s["ca-certificate"])
            public = ca.public_bytes(ser.Encoding.DER)
            if _hash(public) != ticket["issuer"]:
                raise ValueError
            if op == "GetCACert":
                return "application/x-x509-ca-cert", public
            if op == "GetCACaps":
                capabilities = b"POSTPKIOperation\r\nSHA-256\r\nAES\r\n"
                if s.get("next-ca-certificate"):
                    capabilities += b"GetNextCACert\r\n"
                return "text/plain", capabilities
            if op == "GetNextCACert" and s.get("next-ca-certificate"):
                successor, _ = issuer.authority(s["next-ca-certificate"])
                return "application/x-x509-next-ca-cert", issuer.next_ca(ca, key, successor)
            if op != "PKIOperation" or not request:
                raise ValueError
            fingerprint, spki, fields, cert, envelope = request
            # Source address and bearer URL alone never authorize private-key
            # operations. Match the out-of-band SPKI before opening any CSR.
            if not secrets.compare_digest(spki, ticket["public-key-sha256"]):
                raise ValueError
            issuer.inspect(s, ca, cert, fields, envelope, ticket)
            if fields["message-type"] == "19":
                self._ticket("request", fingerprint, spki, fields)
                ticket = self._ticket("snapshot")
            if ticket["status"] not in ("pending", "approved") or not ticket.get("csr-sha256"):
                raise ValueError
            if ticket["status"] == "pending":
                return "application/x-pki-message", issuer.reply(ca, key, cert, fields)
            leaf = issuer.issue(s, ca, key, cert, ticket)
            response = issuer.reply(ca, key, cert, fields, leaf)
            # Recheck approval, ticket expiry and configuration under the
            # provider lock before releasing any issued certificate.
            self._ticket("consume", ticket["req-fingerprint"], issued=leaf)
            return "application/x-pki-message", response

    def _serve(self):
        s, _ = self.server.config
        url = urlsplit(self.path)
        parsed = parse_qs(url.query, max_num_fields=2, keep_blank_values=True)
        prefix = "/" + s["path"] + "/"
        if (url.scheme or url.netloc or url.fragment or not url.path.startswith(prefix)
                or not re.fullmatch("[0-9a-f]{48}", url.path[len(prefix):])
                or set(parsed) - {"operation", "message"} or len(parsed.get("operation", [])) != 1
                or self.headers.get("Transfer-Encoding")):
            raise ValueError
        op = parsed["operation"][0]
        self.digest = _hash(url.path[len(prefix):].encode())
        self._ticket()
        if self.command == "GET" and op in ("GetCACert", "GetCACaps", "GetNextCACert"):
            if s.get("ca-certificate"):
                return self._local(op)
            if op == "GetNextCACert":
                raise ValueError
            return _forward(self.server, op)
        lengths = self.headers.get_all("Content-Length", [])
        if (self.command != "POST" or op != "PKIOperation" or "message" in parsed or
                self.headers.get_content_type() != "application/x-pki-message" or len(lengths) != 1
                or not lengths[0].isdecimal() or not 1 <= int(lengths[0]) <= MAX):
            raise ValueError
        body = self.rfile.read(int(lengths[0]))
        if len(body) != int(lengths[0]):
            raise ValueError
        fingerprint = _hash(body)
        spki, fields, cert, envelope = _signer(body)
        if s.get("ca-certificate"):
            return self._local(op, (fingerprint, spki, fields, cert, envelope))
        if fields["message-type"] != "20":
            self._ticket("request", fingerprint, spki, fields)
            deadline = time.monotonic() + 30
            while self._ticket() != "approved":
                if time.monotonic() >= deadline:
                    raise ValueError
                time.sleep(0.5)
        _, ca = _forward(self.server, "GetCACert")
        if fields["message-type"] == "20":
            self._ticket("poll", spki=spki, fields=fields)
        else:
            self._ticket("consume", fingerprint)
        kind, data = _forward(self.server, op, body)
        self._ticket("response", spki=spki, outcome=_verified_reply(data, ca, fields))
        return kind, data

    def _handle(self):
        try:
            kind, data = self._serve()
            code = 200
        except Exception:
            code, kind, data = 403, "text/plain", b"Enrollment unavailable"
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    do_GET = do_POST = _handle


class Listener(HTTPServer):
    def get_request(self):
        sock, addr = super().get_request()
        try:
            sock.settimeout(5)
            if not any(row["client-address"] == addr[0] and not row["used"] for row in _tickets()):
                raise ConnectionRefusedError
            return self.frontend.wrap_socket(sock, server_side=True), addr
        except Exception:
            sock.close()
            raise

    def handle_error(self, *args):
        pass


def _worker():
    listener = None
    while True:
        try:
            with provider.locked(DB.name):
                config = _active(DB.load())
            if listener and config != listener.config:
                listener.server_close()
                listener = None
            if not config:
                time.sleep(2)
                continue
            if not listener:
                front, back = _context(config)
                s, _ = config
                listener = Listener((s["listen-address"], s["port"]), Enrollment)
                listener.config, listener.frontend, listener.backend = config, front, back
                listener.timeout = 2
            storage._write(STATUS, json.dumps({"revision": _revision(config), "stamp": time.monotonic(),
                                               "status": "listening"}).encode())
            listener.handle_request()
        except Exception:
            if listener:
                listener.server_close()
                listener = None
            STATUS.unlink(missing_ok=True)
            time.sleep(2)


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    _worker()
