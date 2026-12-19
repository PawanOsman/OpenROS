# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Explicitly paired OpenROS peers. No incoming command or configuration execution."""
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import selectors
import socket
import ssl
import stat
import sys
import tempfile
import threading
import time

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU

import openros_network as net
import openros_provider as provider
import openros_storage as storage
from openros_x509 import same_key, utc, valid_at

ROOT = "system/figman/"
CONNECT, IDENTITY, PEER, STORE, LOCAL, REMOTE, ACCEPT = [
    ROOT + k for k in ("connect", "generate-id", "peer", "store", "local", "remote", "accept")]
CMR, BACKUP = "system/cmr-client", "file/cloud-backup"
SINGLE = {IDENTITY, CMR}
CERT_STATUS = "!expires !valid-from !validity !serial !key-type"
REVIEW = ("!~blob !~peer-blob !peer-params !ldescription !rdescription !received !local-digest "
          "!peer-digest !differences !~changed-keys !review-expires !sys-bundle-id !local-bundle-id")
PAIR = ("paired-controller", "controller-identity", "saved-addresses", "paired-local-id", "paired-port", "paired-at")
SCHEMAS = {
    IDENTITY: ("generate-id verify", "#days-valid !id !certificate " + CERT_STATUS),
    PEER: ("add set remove verify reset-counters", "*name *certificate ?transient !trusted !peer-id !address !connection-count "
           "!rx-bytes !tx-bytes !last-contact !links !permissions " + CERT_STATUS),
    CONNECT: (provider.EDIT + " refresh", "*name *peer-id *local-id connect-to listen #port ?disabled expected-identity "
              "!state !last-contact !last-attempt !latency-ms !identity !redundant-id"),
    STORE: ("add set remove copy-to", "*name *~blob destination if-digest !digest !bytes !local-references "
            "!remote-references !keys"),
    LOCAL: (provider.EDIT + " refresh discard", "*tag *peer *store params ?disabled !digest " + REVIEW),
    REMOTE: (provider.EDIT + " refresh commit discard", "*tag *peer *store ?disabled expected-sha256 expected-params !digest " + REVIEW),
    ACCEPT: (provider.EDIT, "*tag *peer-id *local-id *action ?disabled store params expected-sha256 #max-size comment"),
    CMR: ("set pair forget refresh", "?disabled connection !local-id !peer-id !paired-controller !status "
          "!controller-identity !controller-addresses !pairing-requirement !saved-addresses !paired-at !last-contact"),
    BACKUP: ("add remove upload download refresh verify", "*+name *+connection expected-sha256 ?require-archive-check "
             "secret-download-key !archive-authenticated !verified-files !size !date !status !sha256 "
             "!download-name !verified-at !format-version !peer-id"),
}
SECRET_FIELDS = {BACKUP: {"secret-download-key"}}
HINTS = {
    IDENTITY: "Generate one local TLS identity. Exchange public certificates out of band. Confirm both fingerprints before enabling.",
    PEER: "Paste a remote OpenROS FigMan public certificate. Verify its SHA-256 peer ID independently. "
          "Transient limits trust to this boot. Set Transient again to authorize the next boot session.",
    CONNECT: "Private IPv4 only. Select local and peer IDs. Set exactly one of Listen or Connect To. Refresh checks a remote peer.",
    STORE: "Named JSON object up to 16 KiB. Use non-sensitive data. Copy To creates an independent store. "
           "Set with If Digest to protect an edit against concurrent changes.",
    LOCAL: "Publish a named store under one tag to a pinned peer with action read. Refresh compares an authorized "
           "publication with the same tag on the other peer. Discard clears the comparison.",
    REMOTE: "Refresh stages a peer object in RAM for 15 minutes. Review the differences. Commit changes the local "
            "store unless it changed or is actively published. Discard drops the staged object.",
    ACCEPT: "Allow one pinned peer and tag. Actions read and backup control published records and backup slots. "
            "Sync-read reads a public exchange file. Sync-write delivers only to the private review inbox. Default deny.",
    CMR: "Choose an outgoing OpenROS connection. Pair saves the verified identities and endpoint. Refresh checks "
         "the pairing. Forget clears it. No remote shell.",
    BACKUP: "Select a password-protected local backup by stem and outgoing connection. Peer must accept action backup for "
            "this name. Download saves a new file. Verify compares a fresh copy against the saved encrypted bytes. "
            "Supply the portable backup password in Secret Download Key with Upload, Download or Verify to "
            "authenticate the whole archive locally. Require Archive Check enforces this on all three actions.",
}
# The key is generated internally. Neither management schema nor read responses contain it.
INTERNAL = {**SCHEMAS, IDENTITY: ("", "certificate key"),
            PEER: (SCHEMAS[PEER][0], SCHEMAS[PEER][1] + " boot-id"),
            CMR: (SCHEMAS[CMR][0], "?disabled connection paired-controller controller-identity saved-addresses "
                  "paired-local-id #paired-port paired-at"),
            STORE: (SCHEMAS[STORE][0], "*name *~blob"),
            BACKUP: (SCHEMAS[BACKUP][0], "*name *connection peer-id local-id expected-sha256 ?require-archive-check")}
DEFAULTS = {IDENTITY: {"certificate": "", "key": ""}, PEER: {}, STORE: {},
            CONNECT: {"disabled": True, "port": 54321, "connect-to": "", "listen": ""},
            LOCAL: {"disabled": True, "params": ""}, REMOTE: {"disabled": True}, ACCEPT: {"disabled": True},
            CMR: {"disabled": True, "connection": ""}, BACKUP: {}}
STATE = Path("/run/openros-figman")
VAULT = Path("/rw/.figman-vault")
PRIVATE = tuple(ip.IPv4Network(s) for s in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
MAX = storage.LIMIT + 128


def _certificate(value, live=False):
    try:
        return _parse_certificate(value, live)
    except (x509.ExtensionNotFound, x509.DuplicateExtension, InvalidSignature, UnsupportedAlgorithm, TypeError) as exc:
        raise ValueError("Invalid peer certificate") from exc


def _parse_certificate(value, live):
    raw = base64.b64decode(value, validate=True)
    cert = x509.load_der_x509_certificate(raw)
    if (cert.public_bytes(ser.Encoding.DER) != raw or cert.issuer != cert.subject
            or not isinstance(cert.public_key(), ec.EllipticCurvePublicKey)
            or cert.public_key().key_size != 256 or cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca):
        raise ValueError("Use the public certificate of an OpenROS peer")
    if not isinstance(cert.public_key().curve, ec.SECP256R1) or not isinstance(cert.signature_hash_algorithm, hashes.SHA256):
        raise ValueError("Expected an OpenROS P-256 peer identity")
    cert.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
    if live and not valid_at(cert, datetime.now(timezone.utc)):
        raise ValueError("Check the clock and the validity of both certificates")
    return cert


def _fingerprint(value):
    return hashlib.sha256(base64.b64decode(value, validate=True)).hexdigest() if value else ""


def _identity(tables):
    return _fingerprint(tables[IDENTITY][0]["certificate"])


def _generate(days=730):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "OpenROS peer " + os.urandom(8).hex())])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=net.number(days, 1, 730)))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([EKU.CLIENT_AUTH, EKU.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    raw = key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    return {"certificate": base64.b64encode(cert.public_bytes(ser.Encoding.DER)).decode(),
            "key": base64.b64encode(raw).decode()}


def _object(blob, *, legacy=False):
    if not isinstance(blob, str) or len(blob.encode()) > 16384:
        raise ValueError("The JSON object exceeds 16 KiB")
    try:
        def unique(items):
            obj = dict(items)
            if len(obj) != len(items):
                raise ValueError
            return obj
        value = json.loads(blob, object_pairs_hook=None if legacy else unique)
        if not isinstance(value, dict):
            raise ValueError
        json.dumps(value, allow_nan=False)
    except (RecursionError, ValueError):
        raise ValueError("Supply a JSON object with unique keys and finite values") from None
    return blob


def _digest(value):
    return hashlib.sha256(value if isinstance(value, bytes) else value.encode()).hexdigest()


def _authorize_bytes(rule, payload):
    if (len(payload) > rule.get("max-size", MAX) or
            rule.get("expected-sha256") and _digest(payload) != rule["expected-sha256"]):
        raise ValueError("Object does not match the approved size or SHA256 digest")


def _publication(rule, item, blob):
    if (rule.get("store") and item["store"] != rule["store"]
            or rule.get("params") and item["params"] != rule["params"]):
        raise ValueError("This store or parameter set is outside the approved publication")
    _authorize_bytes(rule, blob.encode())


def _bundle(blob, params):
    return _digest(json.dumps([json.loads(blob), params], sort_keys=True, separators=(",", ":")))


def _boot_id():
    return _digest(Path("/proc/sys/kernel/random/boot_id").read_bytes())


def _trusted(peer):
    return not peer.get("transient") or peer.get("boot-id") == _boot_id()


def _authorized_peer(t, pin):
    peer = next((r for r in t[PEER] if _fingerprint(r["certificate"]) == pin), None)
    if not peer or not _trusted(peer):
        raise ValueError("Peer is missing or its temporary authorization has expired")
    return peer


def _validate(t):
    row = t[IDENTITY][0]
    local = _identity(t)
    if local:
        key = ser.load_der_private_key(base64.b64decode(row["key"], validate=True), None)
        if not same_key(_certificate(row["certificate"]), key):
            raise ValueError("Inconsistent peer identity")
    elif row["key"]:
        raise ValueError("Missing peer identity")
    if any(len(rows) > 64 for rows in t.values()) or len(t[CONNECT]) > 16:
        raise ValueError("Too many FigMan objects")
    peers = set()
    for peer in t[PEER]:
        if (peer.get("transient") and not re.fullmatch("[a-f0-9]{64}", peer.get("boot-id", ""))
                or not peer.get("transient") and peer.get("boot-id")):
            raise ValueError("Authorize this temporary peer again")
        _certificate(peer["certificate"])
        pin = _fingerprint(peer["certificate"])
        if not local or pin in peers or pin == local:
            raise ValueError("Generate a local identity and select a unique remote certificate")
        peers.add(pin)
    stores = {r["name"] for r in t[STORE]}
    for s in t[STORE]:
        _object(s["blob"], legacy=True)
    endpoints, outgoing, seen, targets = set(), {}, set(), set()
    for r in t[CONNECT]:
        if r.get("expected-identity") and (r["listen"] or len(r["expected-identity"]) > 255
                                           or not r["expected-identity"].isprintable()):
            raise ValueError("Use a printable controller name on an outgoing connection")
        if r["local-id"] != local or r["peer-id"] not in peers or bool(r["listen"]) == bool(r["connect-to"]):
            raise ValueError("Choose both identities and one connection direction")
        addr = ip.IPv4Address(r["listen"] or r["connect-to"])
        if not any(addr in n for n in PRIVATE):
            raise ValueError("Use an RFC 1918 address on the management network")
        net.number(r["port"], 1024, 65535)
        if r["connect-to"]:
            if not r["disabled"] and r["peer-id"] in targets:
                raise ValueError("Enable only one outgoing connection to a peer")
            if not r["disabled"]:
                targets.add(r["peer-id"])
            outgoing[r["name"]] = r
        elif not r["disabled"]:
            endpoint = addr, r["port"]
            if endpoint in endpoints:
                raise ValueError("Use a separate listener port or address per peer")
            endpoints.add(endpoint)
    for r in t[BACKUP] + t[ACCEPT] + t[REMOTE]:
        if r.get("expected-sha256") and not re.fullmatch("[a-f0-9]{64}", r["expected-sha256"]):
            raise ValueError("Expected SHA256 must contain exactly 64 lowercase hex digits")
    for p in (LOCAL, REMOTE, ACCEPT):
        for r in t[p]:
            tag = provider.label(r["tag"])
            if p == ACCEPT:
                if (r["local-id"] != local or r["peer-id"] not in peers
                        or r["action"] not in ("read", "backup", "sync-read", "sync-write")):
                    raise ValueError("Select pinned identities and one read, backup, sync-read or sync-write action")
                if r["action"].startswith("sync-"):
                    import openros_exchange_store as exchange
                    exchange.filename(tag)
                if (r.get("store") and r["store"] not in stores or len(r.get("params", "").encode()) > 512
                        or (r.get("store") or r.get("params")) and r["action"] != "read"):
                    raise ValueError("Choose an existing store and publication parameters with read access")
                if "max-size" in r:
                    cap = MAX if r["action"] == "backup" else 16384 if r["action"] == "read" else 1 << 20
                    net.number(r["max-size"], 1, cap)
                ref = r["peer-id"], r["action"]
            else:
                if r["store"] not in stores:
                    raise ValueError("Select a local data store")
                ref = r["peer"]
                if ref not in peers:
                    raise ValueError("Select the peer by its fingerprint")
                if p == LOCAL and len(r["params"].encode()) > 512:
                    raise ValueError("Use at most 512 bytes of publication parameters")
                if p == REMOTE and len(r.get("expected-params", "").encode()) > 512:
                    raise ValueError("Use at most 512 bytes of expected publication parameters")
            if (p, ref, tag) in seen:
                raise ValueError("Duplicate peer and tag")
            seen.add((p, ref, tag))
    cmr = t[CMR][0]
    if (cmr["connection"] or not cmr["disabled"]) and cmr["connection"] not in outgoing:
        raise ValueError("Select an outgoing FigMan connection")
    if any(key in cmr for key in PAIR):
        link = outgoing.get(cmr["connection"], {})
        if (not all(cmr.get(k) for k in PAIR) or cmr["paired-controller"] != link.get("peer-id")
                or cmr["paired-local-id"] != link.get("local-id") or cmr["paired-port"] != link.get("port")
                or cmr["saved-addresses"] != link.get("connect-to") or len(cmr["controller-identity"]) > 255):
            raise ValueError("Forget the current controller before changing its paired endpoint or identities")
    if any(r["connection"] not in outgoing or r["name"].endswith(".backup") for r in t[BACKUP]):
        raise ValueError("Use an outgoing connection and backup name without extension")
    for slot in t[BACKUP]:
        provider.label(slot["name"])
        link = outgoing[slot["connection"]]
        if ("peer-id" in slot or "local-id" in slot) and any(
                slot.get(k) != link[k] for k in ("peer-id", "local-id")):
            raise ValueError("Remove backup mappings before changing a paired identity")


DB = provider.Database("figman", INTERNAL, DEFAULTS, SINGLE, _validate,
                       secrets_map={IDENTITY: {"key"}, PEER: {"boot-id"}})
validate_settings = DB.validate_settings


def _find(rows, **fields):
    matches = [r for r in rows if all(r.get(k) == v for k, v in fields.items())]
    if len(matches) != 1:
        raise ValueError("Select one matching enabled record")
    return matches[0]


def _secure_dir(folder):
    folder.mkdir(mode=0o700, exist_ok=True)
    st = folder.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & 0o077:
        raise ValueError("FigMan storage must be a private directory")


def _cache_key(row):
    return _digest(json.dumps(row, sort_keys=True))


def _state(row):
    try:
        return json.loads(storage._read(STATE / _cache_key(row), 65536))
    except FileNotFoundError:
        return {}


def _save(row, **values):
    _secure_dir(STATE)
    storage._write(STATE / _cache_key(row), json.dumps(values, ensure_ascii=False).encode())


def _discard(row):
    (STATE / _cache_key(row)).unlink(missing_ok=True)


def _cert_details(value, verify=False):
    if not value:
        if verify:
            raise ValueError("Generate a local identity first")
        return {"validity": "missing"}
    cert = _certificate(value, verify)
    start, end = utc(cert, "not_valid_before"), utc(cert, "not_valid_after")
    now = datetime.now(timezone.utc)
    return {"expires": end.isoformat(), "valid-from": start.isoformat(),
            "validity": "expired" if now >= end else "not yet valid" if now < start else "valid",
            "serial": format(cert.serial_number, "X"), "key-type": cert.public_key().curve.name}


def _context(t, pin, server):
    identity = t[IDENTITY][0]
    local = _certificate(identity["certificate"], True)
    peer = _authorized_peer(t, pin)
    remote = _certificate(peer["certificate"], True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if not server:
        ctx.check_hostname = False  # Exact end certificate checked before sending the HTTP request.
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=remote.public_bytes(ser.Encoding.PEM).decode())
    raw = ser.load_der_private_key(base64.b64decode(identity["key"]), None)
    with tempfile.TemporaryDirectory(dir="/run", prefix="openros-figman-key-") as d:
        file = Path(d) / "identity.pem"
        storage._write(file, raw.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
                       + local.public_bytes(ser.Encoding.PEM))
        ctx.load_cert_chain(str(file))
    return ctx


def _account(t, link, address, received, sent):
    pin = link["peer-id"]
    peer = next(r for r in t[PEER] if _fingerprint(r["certificate"]) == pin)
    with provider.locked("figman-stats"):
        old = _state(peer)
        _save(peer, address=address, **{"connection-count": old.get("connection-count", 0) + 1,
              "last-contact": int(time.time()),
              "rx-bytes": old.get("rx-bytes", 0) + received, "tx-bytes": old.get("tx-bytes", 0) + sent})
        if link["listen"]:
            _save(link, **{**_state(link), "last-contact": int(time.time())})


def _expire(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _request(t, link, method, resource, body=None):
    if link["disabled"] or not link["connect-to"]:
        raise ValueError("Enable an outgoing connection first")
    if resource != "hello" and link.get("expected-identity"):
        _hello(t, link)
    host = link["connect-to"]
    conn = http.client.HTTPSConnection(host, link["port"], context=_context(t, link["peer-id"], False), timeout=8)
    timer = None
    try:
        conn.connect()
        if _digest(conn.sock.getpeercert(binary_form=True)) != link["peer-id"]:
            raise ValueError("Unrecognized peer certificate")
        timer = threading.Timer(30 if resource.startswith("vault/") else 10, _expire, (conn.sock,))
        timer.daemon = True
        timer.start()
        conn.request(method, "/openros/v1/" + resource, body, {"Connection": "close"})
        resp = conn.getresponse()
        if resp.status != 200:
            raise ValueError("Peer declined this operation or the object is unavailable")
        limit = MAX if resource.startswith("vault/") and method == "GET" else 65536
        if resource.startswith(("sync/", "sync-checked/", "sync-receipt/")):
            limit = (1 << 20) + 32 if method == "GET" else 2048
        expected = resp.length
        if (resp.getheader("Transfer-Encoding") or expected is None or not 1 <= expected <= limit
                or len(resp.headers.get_all("Content-Length", [])) != 1):
            raise ValueError("Invalid transfer response length")
        data = resp.read(limit + 1)
        if len(data) != expected:
            raise ValueError("Peer object missing bytes or exceeds size limit")
        _account(t, link, host, len(data), len(body or b""))
        _save(link, **{**_state(link), "state": "contacted", "last-contact": int(time.time())})
        return data
    finally:
        if timer is not None:
            timer.cancel()
        conn.close()


def _sync_target(row):
    t = DB.load()
    link = _find(t[CONNECT], name=row["connection"])
    peer = _find(t[PEER], name=row["user"])
    if (link["disabled"] or link["connect-to"] != row["remote-address"] or link["peer-id"] != row["peer-id"]
            or link["local-id"] != row["local-id"] or _fingerprint(peer["certificate"]) != row["peer-id"]):
        raise ValueError("Connection settings have changed. Re-select the peer")
    return t, link


def send_file(row, data):
    t, link = _sync_target(row)
    body = hashlib.sha256(data).digest() + data
    operation = "sync/"
    if row.get("destination-sha256"):
        # A distinct operation makes older receivers reject guarded writes.
        operation = "sync-checked/"
        body = row["destination-sha256"].encode("ascii") + b"\n" + body
    receipt = json.loads(_request(t, link, "PUT", operation + provider.label(row["remote-path"]), body))
    if (not isinstance(receipt, dict) or receipt.get("sha256") != _digest(data) or receipt.get("size") != len(data)
            or receipt.get("status") not in ("copied", "unchanged")):
        raise ValueError("Invalid peer receipt")
    return {"size": len(data), "sha256": _digest(data), "status": "delivered to peer inbox"}


def verify_file(row, data):
    t, link = _sync_target(row)
    receipt = json.loads(_request(t, link, "GET", "sync-receipt/" + provider.label(row["remote-path"])))
    return isinstance(receipt, dict) and receipt == {"size": len(data), "sha256": _digest(data)}


def receive_file(row):
    t, link = _sync_target(row)
    body = _request(t, link, "GET", "sync/" + provider.label(row["remote-path"]))
    if len(body) < 32 or hashlib.sha256(body[32:]).digest() != body[:32]:
        raise ValueError("Peer file digest mismatch")
    return body[32:]


def _sync_incoming(link, tag, body, operation):
    import openros_exchange as exchange
    store = exchange.store
    # Refuse a crossed transfer instead of waiting on the remote worker's
    # outgoing job. Re-check authorization after receiving any upload.
    with provider.locked("exchange", wait=False):
        current = DB.load()
        if link not in current[CONNECT] or _identity(current) != link["local-id"]:
            raise ValueError
        receipt = operation == "sync-receipt"
        rule = _find(current[ACCEPT], **{"peer-id": link["peer-id"], "tag": tag, "disabled": False,
                                        "action": "sync-write" if body is not None or receipt else "sync-read"})
        if not exchange.DB.load()[exchange.ENGINE][0]["enabled"]:
            raise ValueError
        name = store.received_name(link["peer-id"], tag)
        if receipt:
            blob = store._read(store.INBOX, name)
            _authorize_bytes(rule, blob)
            return json.dumps({"size": len(blob), "sha256": _digest(blob)}).encode()
        if body is None:
            blob = store._read(store.PUBLISHED, tag)
            _authorize_bytes(rule, blob)
            return hashlib.sha256(blob).digest() + blob
        expected = ""
        if operation == "sync-checked":
            prefix, sep, body = body.partition(b"\n")
            if not sep or not re.fullmatch(b"missing|[a-f0-9]{64}", prefix):
                raise ValueError
            expected = prefix.decode("ascii")
        if len(body) < 32 or hashlib.sha256(body[32:]).digest() != body[:32]:
            raise ValueError
        _authorize_bytes(rule, body[32:])
        return json.dumps(store.deposit((store.INBOX, name), body[32:], expected)).encode()


def _backup_path(pin, tag):
    if not storage.status()["persistent"]:
        raise ValueError("A persistent data disk is required")
    _secure_dir(VAULT)
    return VAULT / (pin + "-" + _digest(tag) + ".backup")


def _sealed(data):
    if not data.startswith(storage.MAGIC + b"P") or not len(storage.MAGIC) + 45 < len(data) <= MAX:
        raise ValueError("Only password-protected OpenROS backups are accepted")
    return data


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _respond(self, data, status=200):
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def _serve(self):
        try:
            link = self.server.link
            pin = _digest(self.connection.getpeercert(binary_form=True))
            if pin != link["peer-id"]:
                raise ValueError
            # Recheck every operation so disabling an ACL takes effect immediately.
            t = DB.load()
            if link not in t[CONNECT] or _identity(t) != link["local-id"] or self.headers.get("Transfer-Encoding"):
                raise ValueError
            _authorized_peer(t, pin)
            if self.path.startswith("/openros/v1/measure/"):
                import openros_link_measure as measure
                measure.receive(self, pin)
                return
            match = re.fullmatch(r"/openros/v1/(hello|read|vault|info|sync|sync-checked|sync-receipt)(?:/([A-Za-z0-9_][A-Za-z0-9_.-]{0,62}))?", self.path)
            if not match:
                raise ValueError
            operation, tag = match.groups()
            data = None
            if self.command == "PUT":
                if operation not in ("vault", "sync", "sync-checked") or len(self.headers.get_all("Content-Length", [])) != 1:
                    raise ValueError
                length = net.number(self.headers["Content-Length"], 1, MAX if operation == "vault" else (1 << 20)+97)
            elif operation == "sync-checked" or self.headers.get("Content-Length") not in (None, "0"):
                raise ValueError
            if operation == "hello" and not tag:
                out = json.dumps({"id": _identity(t), "identity": socket.gethostname()}).encode()
            else:
                if operation.startswith("sync"):
                    action = "sync-write" if self.command == "PUT" or operation == "sync-receipt" else "sync-read"
                else:
                    action = "read" if operation == "read" else "backup"
                rule = _find(t[ACCEPT], **{"peer-id": pin, "tag": tag, "action": action, "disabled": False})
                if self.command == "PUT":
                    overhead = {"sync-checked": 97, "sync": 32, "vault": 0}[operation]
                    if length > rule.get("max-size", MAX) + overhead:
                        raise ValueError
                    deadline = threading.Timer(30 if operation == "vault" else 10, _expire, (self.connection,))
                    deadline.daemon = True
                    deadline.start()
                    try:
                        data = self.rfile.read(length)
                    finally:
                        deadline.cancel()
                    if len(data) != length:
                        raise ValueError
                if operation.startswith("sync"):
                    out = _sync_incoming(link, tag, data, operation)
                elif operation == "read":
                    item = _find(t[LOCAL], tag=tag, peer=pin, disabled=False)
                    store = _find(t[STORE], name=item["store"])
                    _publication(rule, item, store["blob"])
                    out = json.dumps({"blob": store["blob"], "params": item["params"]}, ensure_ascii=False).encode()
                elif operation in ("info", "vault"):
                    target = _backup_path(pin, tag)
                    if self.command == "PUT":
                        if shutil_free() < len(data) + (32 << 20):
                            raise ValueError
                        _sealed(data)
                        with provider.locked("figman-vault"):
                            current = DB.load()
                            if link not in current[CONNECT] or _identity(current) != link["local-id"]:
                                raise ValueError
                            rule = _find(current[ACCEPT], **{"peer-id": pin, "tag": tag, "action": "backup", "disabled": False})
                            _authorize_bytes(rule, data)
                            if target.exists() and _digest(storage._read(target, MAX)) != _digest(data):
                                raise ValueError("Use a new slot for a different snapshot")
                            if not target.exists():
                                if sum(f.lstat().st_size for f in VAULT.glob("*.backup")) + length > 256 << 20:
                                    raise ValueError
                                storage._write(target, data)
                    payload = _sealed(storage._read(target, MAX))
                    _authorize_bytes(rule, payload)
                    out = payload if operation == "vault" and self.command == "GET" else json.dumps({
                        "size": len(payload), "date": int(target.stat().st_mtime), "sha256": _digest(payload)}).encode()
                else:
                    raise ValueError
        except Exception:
            self._respond(b"", 403)
            return
        self._respond(out)
        _account(t, link, self.client_address[0], len(data or b""), len(out))

    do_GET = do_PUT = _serve


def shutil_free():
    info = os.statvfs(VAULT)
    return info.f_bavail * info.f_frsize


class Server(HTTPServer):
    def get_request(self):
        sock, addr = super().get_request()
        try:
            sock.settimeout(6)
            secure = self.ctx.wrap_socket(sock, server_side=True)
            if _digest(secure.getpeercert(binary_form=True)) != self.link["peer-id"]:
                secure.close()
                raise ConnectionAbortedError
            return secure, addr
        except Exception:
            sock.close()
            raise

    def handle_error(self, *args):
        pass


def _listen(t):
    pins = {_fingerprint(row["certificate"]) for row in t[PEER] if _trusted(row)}
    return [r for r in t[CONNECT] if r["listen"] and not r["disabled"] and r["peer-id"] in pins]


def _worker():
    servers = {}
    with selectors.DefaultSelector() as selector:
        while True:
            try:
                t = DB.load()
                wanted = {_cache_key(r): r for r in _listen(t)}
            except Exception:
                wanted = {}
            for key in servers.keys() - wanted.keys():
                s = servers.pop(key)
                selector.unregister(s)
                s.server_close()
            for key, r in wanted.items():
                if key not in servers:
                    try:
                        ctx = _context(t, r["peer-id"], True)
                        s = Server((r["listen"], r["port"]), Handler)
                        s.link, s.ctx = r, ctx
                        selector.register(s, selectors.EVENT_READ)
                        servers[key] = s
                    except Exception:
                        _save(r, state="listener unavailable", at=time.monotonic())
                        continue
                _save(r, **{**_state(r), "state": "listening", "at": time.monotonic()})
            for key, _ in selector.select(timeout=2):
                key.fileobj.handle_request()


def _start(t, previous=None):
    if previous:
        old = {row["name"]:row for row in previous[CONNECT]}
        for slot in t[BACKUP]:
            if "peer-id" not in slot and slot["connection"] in old:
                link = _find(t[CONNECT], name=slot["connection"])
                if any(link[key] != old[slot["connection"]][key] for key in ("local-id", "peer-id")):
                    raise ValueError("Remove backup mappings before changing a paired identity")
        changed_stores = {r["name"] for r in previous[STORE] if r not in t[STORE]}
        changed_peers = {r["peer-id"] for r in previous[CONNECT] if r not in t[CONNECT]}
        for path in (LOCAL, REMOTE, CONNECT, CMR, BACKUP, PEER):
            for saved in previous[path]:
                if (saved not in t[path] or saved.get("store") in changed_stores
                        or saved.get("peer") in changed_peers):
                    _discard(saved)
    if _listen(t):
        provider.worker(__file__, "figman")


def boot():
    with provider.locked(DB.name):
        _start(DB.load())


def _remote(t, row):
    if row["disabled"]:
        raise ValueError("Enable this subscription first")
    link = _find(t[CONNECT], **{"peer-id": row["peer"], "listen": "", "disabled": False})
    _discard(row)
    current = _find(t[STORE], name=row["store"])
    try:
        reply = json.loads(_request(t, link, "GET", "read/" + row["tag"]))
    except (OSError, RecursionError, http.client.HTTPException):
        raise ValueError("Publication transfer failed") from None
    if not isinstance(reply, dict) or set(reply) != {"blob", "params"}:
        raise ValueError("Invalid publication response")
    blob, params = _object(reply["blob"]), reply["params"]
    if not isinstance(params, str) or len(params.encode()) > 512 or params and not params.isprintable():
        raise ValueError("Invalid publication parameters")
    _authorize_bytes(row, blob.encode())
    if row.get("expected-params") and row["expected-params"] != params:
        raise ValueError("Peer publication parameters differ from the subscription")
    now = int(time.time())
    _save(row, **{"peer-blob": blob, "peer-params": params, "received": now,
                  "digest": _digest(blob), "previous": _digest(current["blob"]),
                  "link": _cache_key(link), "review-expires": now + 900, "at": time.monotonic()})


def _review_state(t, row, review, blob):
    if row["disabled"]:
        return "paused"
    if not review or not review.get("link"):
        return "refresh required"
    if (not 0 <= time.monotonic() - review.get("at", -1000) < 900
            or int(time.time()) >= review["review-expires"]):
        return "expired"
    if review["previous"] != _digest(blob):
        return "local store changed"
    if not any(_fingerprint(p["certificate"]) == row["peer"] and _trusted(p) for p in t[PEER]):
        return "peer trust expired"
    if not any(review["link"] == _cache_key(link) and not link["disabled"] for link in t[CONNECT]):
        return "connection changed"
    if review["digest"] != _digest(review["peer-blob"]):
        return "refresh required"
    return "staged"


def _comparison(t, path, row, review):
    blob = _find(t[STORE], name=row["store"])["blob"]
    state = _review_state(t, row, review, blob)
    row.update({"blob": blob, "local-digest": _digest(blob), "rdescription": state})
    row["local-bundle-id"] = _bundle(blob, row.get("params", ""))
    if path == LOCAL:
        rule = next((acl for acl in t[ACCEPT] if not acl["disabled"] and acl["peer-id"] == row["peer"]
                     and acl["tag"] == row["tag"] and acl["action"] == "read"), None)
        try:
            if rule:
                _publication(rule, row, blob)
        except ValueError:
            rule = None
        listening = any(link["peer-id"] == row["peer"] and not link["disabled"] and link["listen"]
                        for link in t[CONNECT])
        row.update(digest=row["local-digest"], ldescription="paused" if row["disabled"] else
                   "read permission required" if not rule else "listener required" if not listening
                   else "publication enabled")
    else:
        row["ldescription"] = "publication enabled" if _published(t, row["store"]) else "local store"
    if state != "staged":
        return
    for key in ("peer-blob", "peer-params", "received", "review-expires"):
        row[key] = review[key]
    row["peer-digest"] = review["digest"]
    row["sys-bundle-id"] = _bundle(review["peer-blob"], review["peer-params"])
    if path == REMOTE:
        row["digest"] = review["digest"]
    local, remote = json.loads(blob), json.loads(review["peer-blob"])
    changed = sorted(k for k in local.keys() & remote.keys()
                     if json.dumps(local[k], sort_keys=True) != json.dumps(remote[k], sort_keys=True))
    row["changed-keys"] = json.dumps({"added": sorted(remote.keys() - local.keys()), "changed": changed,
                                      "removed": sorted(local.keys() - remote.keys())}, separators=(",", ":"))
    row["differences"] = (f"{len(remote.keys() - local.keys())} added, {len(changed)} changed, "
                          f"{len(local.keys() - remote.keys())} removed")


def _published(t, store):
    return any(not item["disabled"] and item["store"] == store for item in t[LOCAL])


def _transfer(t, row, verb, password=None):
    link = _find(t[CONNECT], name=row["connection"])
    tag = row["name"]
    if not storage.status()["persistent"]:
        raise ValueError("Use a persistent data disk for transfers")
    prior = _state(row)
    if verb != "refresh" and row.get("require-archive-check") and not password:
        raise ValueError("This mapping requires the portable backup password")
    if password is not None and (not isinstance(password, str) or not password or len(password.encode()) > 512):
        raise ValueError("Supply the portable backup password")
    authenticated = {}

    def check(payload):
        _authorize_bytes(row, payload)
        if password is not None:
            # Decrypt and validate the archive only on this appliance. Keep
            # neither file contents nor credentials in receipts or settings.
            count = len(storage._open(payload, password))
            authenticated.update({"archive-authenticated": True, "verified-files": count})
    if prior and prior.get("peer-id") and prior["peer-id"] != link["peer-id"]:
        raise ValueError("Connection peer changed. Review this backup mapping before transferring")
    if verb == "verify":
        for key in ("verified-at", "archive-authenticated", "verified-files"):
            prior.pop(key, None)
        _save(row, **{**prior, "status": "verification incomplete"})
    if verb == "upload":
        src = storage.RW / (tag + ".backup")
        data = _sealed(storage._read(src, MAX))
        check(data)
        meta = json.loads(_request(t, link, "PUT", "vault/" + tag, data))
        if not isinstance(meta, dict) or meta.get("sha256") != _digest(data) or meta.get("size") != len(data):
            raise ValueError("Peer receipt does not match snapshot")
    else:
        meta = json.loads(_request(t, link, "GET", "info/" + tag))
    if not isinstance(meta, dict) or set(meta) != {"sha256", "size", "date"}:
        raise ValueError("Invalid peer metadata")
    digest = meta["sha256"]
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Invalid snapshot digest")
    if row.get("expected-sha256") and digest != row["expected-sha256"]:
        raise ValueError("Snapshot digest differs from the approved backup")
    result = {"size": net.number(meta["size"], 1, MAX), "date": net.number(meta["date"], 0, 2**40),
              "sha256": digest, "status": "stored on peer", "peer-id": link["peer-id"], "format-version": "OpenROS v1"}
    if prior.get("sha256") == digest:
        result.update({key: prior[key] for key in ("download-name", "verified-at") if key in prior})
        if verb == "refresh":
            result.update({key: prior[key] for key in ("archive-authenticated", "verified-files") if key in prior})
    if verb in ("download", "verify"):
        data = _sealed(_request(t, link, "GET", "vault/" + tag))
        if _digest(data) != digest or len(data) != result["size"]:
            raise ValueError("Download differs from snapshot metadata")
        check(data)
    if verb == "verify":
        filename = result.get("download-name", tag + ".backup")
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\.backup", filename):
            raise ValueError("Invalid local backup filename")
        if storage._read(storage.RW / filename, MAX) != data:
            raise ValueError("Local sealed backup differs from the peer copy")
        result.update({"status": "sealed bytes match", "verified-at": int(time.time())})
    if verb == "download":
        result.pop("verified-at", None)
        usage = os.statvfs(storage.RW)
        if usage.f_bavail * usage.f_frsize < len(data) + (32 << 20):
            raise ValueError("Insufficient disk space for this backup")
        dest = storage.RW / ("received-" + tag + "-" + os.urandom(4).hex() + ".backup")
        fd, tmp = tempfile.mkstemp(dir=storage.RW)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.link(tmp, dest)
            storage._flush(storage.RW)
        finally:
            os.unlink(tmp)
        result.update({"download-name": dest.name, "status": "downloaded, verify locally before restore"})
    if authenticated:
        result.update(authenticated)
        if verb == "download":
            result["status"] = "authenticated backup downloaded"
    _save(row, **result)
    return {".id": row[".id"], **result}


def _hello(t, link):
    start = time.monotonic()
    attempt = int(time.time())
    try:
        data = json.loads(_request(t, link, "GET", "hello"))
        if (not isinstance(data, dict) or data.get("id") != link["peer-id"]
                or not isinstance(data.get("identity"), str) or not data["identity"].isprintable()
                or len(data["identity"]) > 255 or link.get("expected-identity") and
                link["expected-identity"] != data["identity"]):
            raise ValueError("Invalid peer response")
    except (OSError, ValueError, RecursionError, http.client.HTTPException):
        _save(link, **{**_state(link), "state": "contact failed", "last-attempt": attempt, "latency-ms": ""})
        raise ValueError("Unable to verify the selected controller") from None
    _save(link, **{**_state(link), "identity": data["identity"], "last-attempt": attempt,
                   "latency-ms": round((time.monotonic() - start) * 1000)})
    return data


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported FigMan operation")
    if path == STORE and verb == "copy-to":
        if attrs.keys() != {".id", "destination"}:
            raise ValueError("Select a store and a new destination name")
        def clone(p, values):
            source = _find(DB.load()[STORE], **{".id": attrs[".id"]})
            values["blob"] = source["blob"]
        return DB.change(STORE, "add", {"name": provider.label(attrs["destination"])}, prepare=clone)
    if verb in ("generate-id", "forget", "pair", "refresh", "commit", "download", "upload", "verify",
                "reset-counters", "discard"):
        password = None
        days = 730
        if path == IDENTITY and verb == "generate-id":
            attrs = dict(attrs)
            days = attrs.pop("days-valid", 730)
        if path == BACKUP and verb in ("verify", "download", "upload"):
            attrs = dict(attrs)
            password = attrs.pop("secret-download-key", None)
        if set(attrs) - {".id"}:
            raise ValueError("This action only accepts a selector")
        if path in SINGLE and attrs.get(".id", "*1") != "*1":
            raise ValueError("Invalid settings identifier")
        with provider.locked(DB.name):
            t = DB.load()
            r = t[path][0] if path in SINGLE else _find(t[path], **{".id": attrs.get(".id")})
            if verb == "verify" and path in (IDENTITY, PEER):
                field = "id" if path == IDENTITY else "peer-id"
                return {".id": r[".id"], "verified": True, field: _fingerprint(r["certificate"]),
                        **_cert_details(r["certificate"], True)}
            if verb == "reset-counters":
                with provider.locked("figman-stats"):
                    _save(r, **{**_state(r), "connection-count": 0, "rx-bytes": 0, "tx-bytes": 0})
                return {".id": r[".id"]}
            if verb == "discard":
                _discard(r)
                return {".id": r[".id"], "discarded": True}
            if path == IDENTITY:
                if t[PEER] or t[CONNECT]:
                    raise ValueError("Remove peer references before rotating an identity")
                r.update(_generate(days))
                result = {"id": _identity(t)}
            elif path == CMR:
                if verb == "forget":
                    _discard(r)
                    for key in PAIR:
                        r.pop(key, None)
                    r.update({"connection": "", "disabled": True})
                else:
                    link = _find(t[CONNECT], name=r["connection"])
                    if verb == "refresh" and (r["disabled"] or not r.get("paired-controller")):
                        raise ValueError("Pair this controller first")
                    data = _hello(t, link)
                    if r.get("paired-controller") and r["controller-identity"] != data["identity"]:
                        raise ValueError("Controller name changed. Verify the new identity and pair again")
                    r.update({"disabled": False, "paired-controller": data["id"], "paired-local-id": link["local-id"],
                              "controller-identity": data["identity"], "saved-addresses": link["connect-to"],
                              "paired-port": link["port"]})
                    if verb == "pair":
                        r["paired-at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
                result = {".id": "*1"}
            elif path in (REMOTE, LOCAL) and verb == "refresh":
                _remote(t, r)
                return {".id": r[".id"]}
            elif path == REMOTE:
                review = _state(r)
                dest = _find(t[STORE], name=r["store"])
                if _review_state(t, r, review, dest["blob"]) != "staged":
                    raise ValueError("Refresh this object and review it before committing")
                if _published(t, r["store"]):
                    raise ValueError("Pause local publications of this store before committing")
                dest["blob"] = _object(review["peer-blob"])
                result = {".id": r[".id"], "digest": review["digest"]}
            elif path == BACKUP:
                return _transfer(t, r, verb, password)
            else:
                if r["listen"]:
                    if r["disabled"]:
                        raise ValueError("Enable the listener first")
                    _start(t)
                    cache = _state(r)
                    return {".id": r[".id"], "state": cache.get("state", "starting")
                            if time.monotonic() - cache.get("at", -100) < 15 else "starting"}
                _hello(t, r)
                return {".id": r[".id"]}
            data = {"schema": 1, "tables": t}
            validate_settings(data)
            storage._write(DB.path, json.dumps(data, ensure_ascii=False).encode())
            if path == REMOTE:
                for item in t[LOCAL] + t[REMOTE]:
                    if item["store"] == r["store"]:
                        _discard(item)
            return result
    if path == CMR and attrs.get("disabled") is False:
        raise ValueError("Use Pair to verify a selected controller")
    if path == IDENTITY or "key" in attrs:
        raise ValueError("Use Generate ID")
    def prepare(p, values):
        if p == PEER:
            if "boot-id" in values or verb == "set" and set(values) != {"transient"}:
                raise ValueError("Edit only temporary authorization. Replace certificates by removing the peer")
            if "transient" in values:
                values["boot-id"] = _boot_id() if values["transient"] else ""
        if p == CMR:
            if set(values) - {"disabled", "connection"}:
                raise ValueError("Pair to save controller details")
            if "connection" in values:
                current = DB.load()[CMR][0]
                if current.get("paired-controller") and current["connection"] != values["connection"]:
                    raise ValueError("Forget the paired controller before selecting a new connection")
                values["disabled"] = True
        if p == STORE:
            if "blob" in values:
                _object(values["blob"])
            if "destination" in values:
                raise ValueError("Use Copy To to create a separate store")
            if "if-digest" in values:
                expected = values.pop("if-digest")
                if verb != "set" or not values:
                    raise ValueError("Supply If Digest with store edits only")
                source = _find(DB.load()[STORE], **{".id": attrs.get(".id")})
                if expected != _digest(source["blob"]):
                    raise ValueError("Store changed. Review it again before saving")
        if p == BACKUP:
            if "secret-download-key" in values:
                raise ValueError("Supply the password on a transfer or verification action only")
            link = _find(DB.load()[CONNECT], name=values.get("connection"))
            values.update({"peer-id": link["peer-id"], "local-id": link["local-id"]})
    return DB.change(path, verb, attrs, apply=_start, prepare=prepare)


def read(path):
    with provider.locked(DB.name):
        t = DB.load()
        rows = []
        for entry in t[path]:
            row = DB.public(path, entry)
            cache = _state(entry)
            if path in (IDENTITY, PEER):
                cert = row["certificate"]
                row["id" if path == IDENTITY else "peer-id"] = _fingerprint(cert)
                row.update(_cert_details(cert))
                if path == PEER:
                    row["trusted"] = _trusted(entry) and row["validity"] == "valid"
                    row.update({"connection-count": 0, "rx-bytes": 0, "tx-bytes": 0,
                                "links": sum(r["peer-id"] == row["peer-id"] for r in t[CONNECT]),
                                "permissions": sum(r["peer-id"] == row["peer-id"] and not r["disabled"]
                                                   for r in t[ACCEPT])})
                    row.update(cache)
            elif path == CONNECT:
                row["redundant-id"] = ",".join(other[".id"] for other in t[CONNECT]
                    if other[".id"] != row[".id"] and other["peer-id"] == row["peer-id"]
                    and bool(other["listen"]) == bool(row["listen"]))
                row.update({k: cache[k] for k in ("last-attempt", "latency-ms", "last-contact", "identity") if k in cache})
                if row["disabled"]:
                    row["state"] = "disabled"
                elif not any(_fingerprint(p["certificate"]) == row["peer-id"] and _trusted(p) for p in t[PEER]):
                    row["state"] = "peer trust expired"
                elif row["listen"] and time.monotonic() - cache.get("at", -100) > 15:
                    row["state"] = "listener inactive"
                else:
                    row["state"] = cache.get("state", "ready")
            elif path == STORE:
                row.update({"digest": _digest(row["blob"]), "bytes": len(row["blob"].encode()),
                            "keys": len(json.loads(row["blob"])),
                            "local-references": sum(r["store"] == row["name"] for r in t[LOCAL]),
                            "remote-references": sum(r["store"] == row["name"] for r in t[REMOTE])})
            elif path in (LOCAL, REMOTE):
                _comparison(t, path, row, cache)
            elif path == CMR:
                link = next((r for r in t[CONNECT] if r["name"] == row["connection"]), {})
                latest = _state(link) if link else {}
                row.pop("paired-local-id", None)
                row.pop("paired-port", None)
                status = ("disabled" if row["disabled"] else "pair again" if not row.get("paired-controller") else
                          "connection disabled" if link.get("disabled") else "contact failed"
                          if latest.get("state") == "contact failed" else "paired, refresh required"
                          if not latest.get("last-contact") else "paired")
                row.update({"local-id": _identity(t), "peer-id": link.get("peer-id", ""), "pairing-requirement": "pinned mutual TLS",
                            "controller-addresses": link.get("connect-to", ""), "status": status,
                            "last-contact": latest.get("last-contact", "")})
            elif path == BACKUP:
                row.pop("local-id", None)
                row.update({"status": "refresh required", **cache})
            rows.append(row)
        return rows


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    _worker()
