# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Enrollment at a path of the web service. A client proves itself with a one-time password, or it waits until the
administrator grants its request. A certificate from here may be renewed by the one who holds its key."""
from base64 import b64decode, b64encode
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess
import threading
import time
from urllib.parse import parse_qs

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa

import openros_provider as provider
import openros_storage as storage
from openros_x509 import valid_at

STATE = Path("/run/openros-scep-web")
SERVER, REQUEST, OTP = "certificate/scep-server", "certificate/scep-request", "certificate/otp"
DER, PEM = ser.Encoding.DER, ser.Encoding.PEM
LIMIT = 64 << 10
# How many requests may wait, in all and from one address, and how many passwords there may be.
WAITING, EACH, PASSWORDS = 64, 8, 64
TURNS = threading.BoundedSemaphore(3)
# Reasons for a refusal, as RFC 8894 counts them.
BAD_REQUEST, BAD_ID = 2, 4


class Unknown(ValueError):
    """There is no server at this path."""


class Busy(ValueError):
    """Too much is going on to take another request."""


def on_web(row):
    """Whether a server answers on the web service. The others have an address, a name and a certificate of their own."""
    return not any(row.get(key) for key in ("certificate", "sni", "listen-address"))


def check(row):
    if not row.get("ca-certificate") or row.get("authority"):
        raise ValueError("Select a CA of this router")
    if not re.fullmatch(r"/scep(/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}){1,4}", row["path"]):
        raise ValueError("Path must start with /scep/")
    if row.get("next-ca-certificate") == row["ca-certificate"]:
        raise ValueError("Select a different successor CA")
    if not 1 <= row.get("days-valid", 1) <= 36500:
        raise ValueError("Use 1 to 36500 days")
    if not 300 <= row["request-lifetime"] < 1 << 32:
        raise ValueError("The lifetime of a request is 5 minutes or more")


def authority(name):
    """The certificate and the key of the CA. Clients seal their requests for it, which only an RSA key can open."""
    import openros_certificates as store
    cert, key = store.signer(name)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("SCEP needs a CA with an RSA key")
    return cert, key


# ---- what is known of passwords and requests ----
def _load(servers):
    try:
        found = json.loads(storage._read(STATE, 4 << 20))
    except (FileNotFoundError, ValueError):
        found = {"last": 0, "passwords": [], "requests": []}
    now, paths = time.time(), {row["path"] for row in servers}
    return {"last": found["last"], "passwords": [row for row in found["passwords"] if row["expires"] > now],
            "requests": [row for row in found["requests"] if row["expires"] > now and row["path"] in paths]}


def _keep(state):
    storage._write(STATE, json.dumps(state).encode())


def _ident(state):
    """The next number of an item, so that the oldest is listed first."""
    state["last"] = state.get("last", 0) + 1
    return f"*{state['last']:X}"


def passwords(servers):
    now = time.time()
    return [{".id": row[".id"], "password": row["password"], "expires": int(row["expires"]), "used": row["used"],
             "lifetime": max(0, int(row["expires"] - now)), "status": "used" if row["used"] else "unused"}
            for row in _load(servers)["passwords"]]


def requests(servers):
    names = {row["path"]: row["name"] for row in servers}
    return [{**{key: value for key, value in row.items() if key not in ("path", "csr", "leaf", "spki", "address")},
             "authority": names[row["path"]], "client-address": row["address"]} for row in _load(servers)["requests"]]


def generate(servers, minutes):
    if not 1 <= minutes <= 1 << 22:
        raise ValueError("A password is valid for a minute or longer")
    state = _load(servers)
    if len(state["passwords"]) >= PASSWORDS:
        raise ValueError("Remove a password first. There are as many as the router keeps")
    row = {".id": _ident(state), "password": secrets.token_hex(10), "expires": time.time() + 60 * minutes, "used": False}
    state["passwords"].append(row)
    _keep(state)
    return {".id": row[".id"], "password": row["password"], "expires": int(row["expires"])}


def change(servers, path, verb, ident):
    """Grant or remove one item. None when it is not kept here."""
    state = _load(servers)
    table = state["passwords" if path == OTP else "requests"]
    row = next((row for row in table if row[".id"] == ident), None)
    if row is None:
        return None
    if verb == "remove":
        table.remove(row)
    elif path == REQUEST and verb == "grant" and row["status"] in ("pending", "granted"):
        row["status"] = "granted"
    else:
        raise ValueError("Only a request that waits can be granted")
    _keep(state)
    return {".id": ident, "status": "removed" if verb == "remove" else row["status"]}


# ---- what a client asks for ----
def _asked(csr):
    """The certificate that a request describes, with what this router signs. It never makes another CA."""
    import openros_certificates as store
    public = csr.public_key()
    if not csr.is_signature_valid or not isinstance(public, rsa.RSAPublicKey) or not 2048 <= public.key_size <= 8192:
        raise ValueError("Expected a signed request for an RSA key of 2048 bits or more")
    row = {"key-usage": ",".join(word for word in store.usage_of(csr) if word not in ("key-cert-sign", "crl-sign")),
           "subject-alt-name": ",".join(store.names_of(csr))}
    for field, (_, oid) in store.SUBJECT.items():
        row[field] = next((str(item.value) for item in csr.subject.get_attributes_for_oid(oid)), "")
    store.check({"name": "request", "key": "*00000000", **row})
    store.subject(row)
    return {key: value for key, value in row.items() if value}


def _challenge(csr):
    try:
        value = csr.attributes.get_attribute_for_oid(x509.oid.AttributeOID.CHALLENGE_PASSWORD).value
    except x509.AttributeNotFound:
        return b""
    return value if isinstance(value, bytes) else str(value).encode()


def _password(state, given):
    """Use up the password that was given. One password makes one certificate."""
    for row in state["passwords"]:
        if not row["used"] and given and secrets.compare_digest(row["password"].encode(), given):
            row["used"] = True
            return True
    return False


def _renews(cert, ca, server, asked):
    """Whether the signer holds a certificate of this CA for the same subject that is in force."""
    import openros_certificates as store
    try:
        cert.verify_directly_issued_by(ca)
    except (ValueError, TypeError, InvalidSignature):
        return False
    print_ = cert.fingerprint(hashes.SHA256()).hex(":")
    in_force = any(row.get("fingerprint") == print_ and row.get("ca") == server["ca-certificate"] and not row.get("revoked")
                   for row in store.rows())
    old = {field: next((str(item.value) for item in cert.subject.get_attributes_for_oid(oid)), "")
           for field, (_, oid) in store.SUBJECT.items()}
    return (in_force and valid_at(cert, datetime.now(timezone.utc)) and all(asked.get(field, "") == value for field, value in old.items())
            and asked.get("subject-alt-name", "") == ",".join(store.names_of(cert)))


def _issue(server, row, csr):
    """Sign, and list the certificate with the others of the CA. The caller holds the locks."""
    import openros_certificates as store
    import openros_crl as crl
    tables = crl.DB.load()
    name, asked = server["ca-certificate"], _asked(csr)
    issuer, key = authority(name)
    stem = store._free(tables, re.sub(r"[^A-Za-z0-9_.-]", "_", asked["common-name"]).strip("_.-") or "scep-client")
    store._entry(tables, stem, ca=name)
    inherited = next((entry.get("crl-hosts", "") for entry in tables[store.ENTRIES] if entry["name"] == name), "")
    leaf = store._issue(asked, csr.public_key(), store.subject(asked), server.get("days-valid", 1), name, issuer, key, inherited,
                        "", datetime.now(timezone.utc).replace(microsecond=0))
    store._store(stem, leaf, None)
    try:
        store._commit(tables)
    except Exception:
        store._files(stem)[0].unlink(missing_ok=True)
        raise
    row["leaf"] = leaf.public_bytes(PEM).decode()
    return leaf


def _enroll(server, ca, state, found, address):
    """The request of a client, new or known. Return it, or the number of a reason to refuse."""
    import openros_scep_issuer as issuer
    from asn1crypto import x509 as asn
    spki, fields, cert, envelope = found
    data = issuer._open(envelope, server["ca-certificate"])
    known = next((row for row in state["requests"] if row["transaction-id"] == fields["transaction-id"]
                  and row["path"] == server["path"]), None)
    if fields["message-type"] == "20":
        said = issuer.Poll.load(data, strict=True)
        if known is None or known["spki"] != spki or said["issuer"].native != asn.Name.load(ca.subject.public_bytes()).native:
            return BAD_ID
        return known
    csr = x509.load_der_x509_csr(data)
    asked, print_ = _asked(csr), hashlib.sha256(data).hexdigest()
    if fields["message-type"] == "19" and csr.public_key().public_numbers() != cert.public_key().public_numbers():
        return BAD_REQUEST
    if known:
        # The answer got lost, and the client asks again.
        return known if known["spki"] == spki and known["req-fingerprint"] == print_ else BAD_REQUEST
    renewed = fields["message-type"] == "17" and _renews(cert, ca, server, asked)
    granted = renewed or _password(state, _challenge(csr))
    if not granted:
        waiting = [row for row in state["requests"] if row["status"] == "pending"]
        if len(waiting) >= WAITING or sum(row["address"] == address for row in waiting) >= EACH:
            raise Busy("Too many requests wait")
    now = time.time()
    row = {".id": _ident(state), "path": server["path"], "address": address, "transaction-id": fields["transaction-id"], "spki": spki,
           "req-fingerprint": print_, "csr": b64encode(data).decode(), "created": int(now), "expires": now + server["request-lifetime"],
           "status": "authorized" if granted else "pending",
           **{key: value for key, value in asked.items() if key != "key-usage"}}
    # Finished ones make room for a new one.
    finished = [row for row in state["requests"] if row["status"] != "pending"]
    for old in finished[:max(0, len(finished) - 4 * WAITING)]:
        state["requests"].remove(old)
    state["requests"].append(row)
    return row


def _operate(server, body, address):
    import openros_scep as scep
    import openros_scep_issuer as issuer
    try:
        spki, fields, cert, envelope = scep._signer(body)
        if not isinstance(cert.public_key(), rsa.RSAPublicKey) or not 2048 <= cert.public_key().key_size <= 8192:
            raise ValueError("Expected an RSA key")
    except (UnsupportedAlgorithm, ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError) as error:
        raise ValueError("Not a SCEP message") from error
    with provider.locked("certs"), provider.locked("crl"), provider.locked(scep.DB.name):
        ca, key = authority(server["ca-certificate"])
        servers = scep.on_web_rows()
        state, leaf = _load(servers), None
        try:
            row = _enroll(server, ca, state, (spki, fields, cert, envelope), address)
            if isinstance(row, dict) and row["status"] != "pending":
                leaf = (x509.load_pem_x509_certificate(row["leaf"].encode()) if row.get("leaf")
                        else _issue(server, row, x509.load_der_x509_csr(b64decode(row["csr"]))))
        except Busy:
            raise
        except (UnsupportedAlgorithm, x509.DuplicateExtension, ValueError, TypeError, KeyError):
            row = BAD_REQUEST
        _keep(state)
        return issuer.reply(ca, key, cert, fields, leaf, refused=row if isinstance(row, int) else None)


def answer(path, query, command, body, address):
    """(HTTP status, media type, content) for a request to this path."""
    import openros_scep as scep
    import openros_scep_issuer as issuer
    server = next((row for row in scep.on_web_rows() if row["path"] == path and not row["disabled"]), None)
    if server is None:
        raise Unknown("Not Found")
    try:
        asked = parse_qs(query, max_num_fields=4, keep_blank_values=True).get("operation", [])
    except ValueError:
        asked = []
    operation, successor = asked[0] if len(asked) == 1 else "", server.get("next-ca-certificate")
    with provider.locked("certs"):
        ca, key = authority(server["ca-certificate"])
        if command == "GET" and operation == "GetCACert":
            return 200, "application/x-x509-ca-cert", ca.public_bytes(DER)
        if command == "GET" and operation == "GetCACaps":
            words = ("SHA-256", "SHA-384", "SHA-512", "AES", "Renewal", "SCEPStandard", "POSTPKIOperation", *(("GetNextCACert",) if successor else ()))
            return 200, "text/plain", "\n".join(words).encode()
        if command == "GET" and operation == "GetNextCACert" and successor:
            return 200, "application/x-x509-next-ca-cert", issuer.next_ca(ca, key, authority(successor)[0])
    if command != "POST" or operation != "PKIOperation":
        return 406, "text/plain", b"Not Acceptable"
    if not 0 < len(body) <= LIMIT:
        return 400, "text/plain", b"Bad Request"
    if not TURNS.acquire(timeout=5):
        return 503, "text/plain", b"Service Unavailable"
    try:
        return 200, "application/x-pki-message", _operate(server, body, address)
    except Busy:
        return 503, "text/plain", b"Service Unavailable"
    except ValueError:
        return 400, "text/plain", b"Bad Request"
    finally:
        TURNS.release()
