# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Signed full CRLs, bounded updates and built-in trust store policy."""
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import secrets
import stat
import ssl
import sys
import time

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa

import openros_provider as provider
import openros_storage as storage
from openros_x509 import valid_at, utc

SETTINGS = "certificate/settings"
CRL = "certificate/crl"
SINGLE = {SETTINGS}
SCHEMAS = {
    SETTINGS: ("set", "?use-crl ?check-client-crl ?crl-download crl-store builtin-trust-store-group builtin-trust-store-custom !current-defaults !scope"),
    CRL: ("add set remove download flush generate revoke verify", "+certificate ~pem url serial-number reason #days-valid !num !revoked !next-update !last-update !akid !signature "
          "!fingerprint !status"),
}
HINTS = {
    SETTINGS: "Use CRL enforces OpenVPN checks. Check Client CRL also requires a current list when a local issuer file is selected by a managed TLS client. Use system storage for enforcement. Download opts into saved HTTPS updates.",
    CRL: "Import a full PEM or HTTPS CRL. An address alone waits for Download, which finds the CA that signed the list. Generate signs or renews the list of a local CA retaining every revocation. Revoke takes an issued hexadecimal serial number. Verify can look up a serial. Keep a copy of each locally issued list.",
}
CERTS = Path("/etc/openros/certs")
SUFFIX = ".crl.pem"
LIMIT = 32768
# Keep the highest accepted version even after an operator removes a file.
# This table is internal. Only SETTINGS and CRL are exposed to management.
VERSIONS = "_versions"
# Addresses of lists that no CA on this router has signed yet, or that were never downloaded.
SOURCES = "_sources"
# What openros_certificates knows about each certificate beside its files.
ENTRIES = "_entries"
# What openros_enroll needs to get a certificate from another server again.
ENROLLED = "_enrolled"
INTERNAL = {SETTINGS: SCHEMAS[SETTINGS],
            VERSIONS: ("", "*certificate *number *issued *issuer *fingerprint url"),
            SOURCES: ("", "*url reason"),
            ENTRIES: ("", "*name *key ?template country state locality organization unit common-name subject-alt-name "
                      "digest-algorithm key-size #days-valid key-usage ?trusted trust-store ca crl-hosts revoked ?no-key-export"),
            ENROLLED: ("", "*key *kind *url names identity ?refresh status account transaction pin ~secret")}
DEFAULTS = {SETTINGS: {"use-crl": False}, VERSIONS: {}, ENTRIES: {}, SOURCES: {}, ENROLLED: {}}
HEX = re.compile("[0-9a-f]{64}")
RAM = Path("/run/openros-crls")
CLIENTS = {"dns", "fetch", "email", "mqtt", "tr069", "api", "www", "syslog"}
# Every service that can be named in a trust store. Those outside CLIENTS always ask for one explicit CA.
SERVICES = ("ipsec", "wpa-eap", "capsman", "fetch", "sstp", "ovpn", "mqtt", "email", "netwatch", "radius", "container",
            "userman", "lora", "openflow", "tr069", "dot1x", "dns", "www", "api", "reverse-proxy", "wiliot", "syslog")
OPTIONS = {"crl-store": "system", "crl-download": False, "builtin-trust-store-group": "default",
           "builtin-trust-store-custom": ""}


def _name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", value):
        raise ValueError("Use a local CA certificate name")
    return value


def _id(ca):
    return "*" + hashlib.sha256(ca.encode()).hexdigest()[:8].upper()


def _validate(tables):
    from openros_https import endpoint
    cfg = {**OPTIONS, **tables[SETTINGS][0]}
    if cfg["crl-store"] not in ("system", "ram"):
        raise ValueError("Choose system or ram")
    if cfg["crl-store"] == "ram" and (cfg["use-crl"] or cfg.get("check-client-crl")):
        raise ValueError("Enforced revocation checks require system storage across restarts")
    if cfg["builtin-trust-store-group"] not in ("default", "all", "custom", "untrusted"):
        raise ValueError("Choose default, all, custom or untrusted")
    custom = cfg["builtin-trust-store-custom"].split(",") if cfg["builtin-trust-store-custom"] else []
    if set(custom) - set(SERVICES) or len(custom) != len(set(custom)):
        raise ValueError("Select distinct names from " + ",".join(sorted(SERVICES)))
    if len(tables[VERSIONS]) > 256:
        raise ValueError("At most 256 CRL issuers")
    for row in tables[VERSIONS]:
        if (row[".id"] != _id(_name(row["certificate"])) or not HEX.fullmatch(row["issuer"])
                or not HEX.fullmatch(row["fingerprint"]) or not re.fullmatch(r"0|[1-9][0-9]{0,47}", row["number"])
                or int(row["number"]) >= 1 << 159
                or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00", row["issued"])):
            raise ValueError("Invalid saved CRL version")
        datetime.fromisoformat(row["issued"])
        if row.get("url"):
            endpoint(row["url"])
    if len(tables[SOURCES]) > 64:
        raise ValueError("At most 64 lists can wait for their download")
    for row in tables[SOURCES]:
        if not re.fullmatch(r"https?://[\x21-\x7e]{1,1000}", row["url"]):
            raise ValueError("Enter the http or https address of the list")
    if tables[ENTRIES]:
        from openros_certificates import check
        for row in tables[ENTRIES]:
            check(row)
        if len({row["key"] for row in tables[ENTRIES]}) != len(tables[ENTRIES]):
            raise ValueError("Duplicate certificate identifier")
    for row in tables[ENROLLED]:
        if (row["kind"] not in ("acme", "scep") or not re.fullmatch(r"\*[0-9A-F]{8,12}", row["key"])
                or not re.fullmatch(r"https?://[\x21-\x7e]{1,1020}", row["url"])):
            raise ValueError("Invalid saved enrollment")


class Store(provider.Database):
    def validate_settings(self, data):
        # Settings saved before templates existed have no table for them.
        if isinstance(data, dict) and isinstance(data.get("tables"), dict):
            data["tables"].setdefault(ENTRIES, [])
            data["tables"].setdefault(SOURCES, [])
            data["tables"].setdefault(ENROLLED, [])
        super().validate_settings(data)


DB = Store("crl", INTERNAL, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def builtin(name, tables=None):
    cfg = {**OPTIONS, **(tables or DB.load())[SETTINGS][0]}
    group = cfg["builtin-trust-store-group"]
    return group in ("all", "default") or (group == "custom" and name in cfg["builtin-trust-store-custom"].split(","))


def publish_trust(tables=None):
    # The resolver drops privileges and must never read the certificate database.
    marker = Path("/run/openros-doh-trust")
    if builtin("dns", tables):
        storage._write(marker, b"enabled\n")
    else:
        marker.unlink(missing_ok=True)


def context(service, ca=None):
    from openros_certificates import anchors
    tables = DB.load()
    trusted = [] if ca else anchors(service, tables)
    if ca is None and not builtin(service, tables):
        if not trusted:
            raise ValueError("Built-in trust is disabled for " + service + ". Select an explicit CA or change certificate settings.")
        ctx = ssl.create_default_context(cadata="".join(trusted))
    else:
        ctx = ssl.create_default_context(cafile=str(ca) if ca else None)
        if trusted:
            ctx.load_verify_locations(cadata="".join(trusted))
    if ca and tables[SETTINGS][0].get("check-client-crl"):
        path = Path(ca)
        if path.parent != CERTS or path.suffix != ".crt":
            raise ValueError("Choose an explicit local issuer for client CRL checks")
        issuer = _name(path.stem)
        crl = _location(tables, issuer)
        row, version, _ = _inspect(issuer, _read(path, 131072), _read(crl, LIMIT))
        _check_saved(tables, issuer, version)
        _current(row)
        ctx.load_verify_locations(cafile=str(crl))
        ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    return ctx


def _location(tables, ca):
    root = RAM if tables[SETTINGS][0].get("crl-store") == "ram" else CERTS
    return root / (_name(ca) + SUFFIX)


def _version(tables, ca):
    return next((r for r in tables[VERSIONS] if r["certificate"] == ca), None)


def _read(path, limit):
    directory = path.parent.lstat()
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or directory.st_mode & 0o022:
        raise ValueError("Unsafe certificate directory")
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0 or info.st_mode & 0o022):
        raise ValueError("Unsafe certificate or CRL file")
    return storage._read(path, limit)


def _single_pem(data, label, limit, loader):
    marker = label.encode("ascii")
    if (len(data) > limit or not re.fullmatch(
            rb"-----BEGIN " + marker + rb"-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END " + marker + rb"-----",
            data.strip())):
        raise ValueError("Supply exactly one PEM " + label)
    # Pass the exact same object to cryptography and the OpenVPN file reader.
    # Forbid trailing objects even when hidden inside a single pair of markers.
    der = base64.b64decode(b"".join(data.strip().splitlines()[1:-1]), validate=True)
    parsed = loader(der)
    if parsed.public_bytes(serialization.Encoding.DER) != der:
        raise ValueError("Unexpected data inside PEM object")
    return parsed


def _extension(obj, kind):
    try:
        return obj.extensions.get_extension_for_class(kind).value
    except x509.ExtensionNotFound:
        return None


def _verify(ca, cert_data, data):
    cert = _single_pem(cert_data, "CERTIFICATE", 131072, x509.load_der_x509_certificate)
    crl = _single_pem(data, "X509 CRL", LIMIT, x509.load_der_x509_crl)
    basic = _extension(cert, x509.BasicConstraints)
    usage = _extension(cert, x509.KeyUsage)
    if not basic or not basic.ca or usage and not usage.crl_sign:
        raise ValueError("The selected certificate is not authorized to sign CRLs")
    if not len(cert.subject) or crl.issuer != cert.subject:
        raise ValueError("The CRL issuer differs from the selected CA")
    key = cert.public_key()
    if (isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048
            or isinstance(key, ec.EllipticCurvePublicKey) and key.key_size >= 256):
        if crl.signature_hash_algorithm.name not in ("sha256", "sha384", "sha512"):
            raise ValueError("Select a CRL signed with SHA-256, SHA-384 or SHA-512")
    elif not isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        raise ValueError("Unsupported CRL verification key")
    if not crl.is_signature_valid(key):
        raise ValueError("CRL signature does not match the selected issuer")
    if any(ext.critical or isinstance(ext.value, (x509.DeltaCRLIndicator, x509.IssuingDistributionPoint))
           for ext in crl.extensions):
        raise ValueError("Only complete, direct CRLs without critical extensions are supported")
    authority = _extension(crl, x509.AuthorityKeyIdentifier)
    if authority:
        subject = _extension(cert, x509.SubjectKeyIdentifier)
        expected = subject.digest if subject else x509.SubjectKeyIdentifier.from_public_key(key).digest
        if (authority.key_identifier is not None and authority.key_identifier != expected
                or authority.authority_cert_serial_number is not None and
                authority.authority_cert_serial_number != cert.serial_number
                or authority.authority_cert_issuer is not None and
                x509.DirectoryName(cert.issuer) not in authority.authority_cert_issuer):
            raise ValueError("The authority identifier does not match the CA")
    number = _extension(crl, x509.CRLNumber)
    if number is None or not 0 <= number.crl_number < 1 << 159:
        raise ValueError("A non-negative CRL number up to 20 DER octets is required")
    issued, expires = utc(crl, "last_update"), utc(crl, "next_update")
    if not expires or not issued < expires or not valid_at(cert, issued):
        raise ValueError("Invalid CRL validity period or issuance outside the CA validity period")
    serials = set()
    for entry in crl:
        if (entry.serial_number <= 0 or entry.serial_number in serials or utc(entry, "revocation_date") > issued
                or any(ext.critical or isinstance(ext.value, x509.CertificateIssuer) for ext in entry.extensions)):
            raise ValueError("Unsupported, duplicate or invalid CRL entry")
        reason = _extension(entry, x509.CRLReason)
        if reason and reason.reason == x509.ReasonFlags.remove_from_crl:
            raise ValueError("Delta revocation entries are unsupported")
        serials.add(entry.serial_number)
    now = datetime.now(timezone.utc)
    status = ("CA outside validity period" if not valid_at(cert, now) else
              "not yet valid" if now < issued else "expired" if now >= expires else "current")
    key_id = authority.key_identifier if authority else None
    fingerprint = crl.fingerprint(hashes.SHA256()).hex()
    version = {".id": _id(ca), "certificate": ca, "number": str(number.crl_number),
               "issued": issued.isoformat(), "issuer": cert.fingerprint(hashes.SHA256()).hex(),
               "fingerprint": fingerprint}
    record = {".id": _id(ca), "certificate": ca, "num": str(number.crl_number), "revoked": len(serials),
              "last-update": issued.isoformat(), "next-update": expires.isoformat(),
              "akid": key_id.hex(":") if key_id else "", "signature": crl.signature.hex(),
              "fingerprint": fingerprint, "status": status}
    return record, version, crl.public_bytes(serialization.Encoding.PEM)


def _inspect(ca, cert_data, data):
    try:
        return _verify(ca, cert_data, data)
    except (InvalidSignature, UnsupportedAlgorithm, TypeError, AttributeError, x509.DuplicateExtension,
            x509.UnsupportedGeneralNameType, OverflowError) as exc:
        raise ValueError("Unsupported certificate, signature or CRL encoding") from exc


def _current(record):
    if record["status"] != "current":
        raise ValueError("The selected CRL is " + record["status"])


def _check_saved(tables, ca, version):
    previous = _version(tables, ca)
    if previous is not None and any(previous[k] != v for k, v in version.items()):
        raise ValueError("CRL differs from the saved issuer, version or fingerprint")


def required_file(ca):
    """Called by OpenVPN with the shared certs lock already held."""
    tables = DB.load()
    if not tables[SETTINGS][0]["use-crl"]:
        return None
    ca = _name(ca)
    path = _location(tables, ca)
    try:
        record, version, _ = _inspect(ca, _read(CERTS / (ca + ".crt"), 131072), _read(path, LIMIT))
    except OSError:
        raise ValueError("A readable local CA certificate and CRL are required for OpenVPN") from None
    _current(record)
    _check_saved(tables, ca, version)
    return str(path)


def client_bundle(ca, require_crl):
    """Return only the selected public issuer and, when requested, a fresh signed CRL."""
    ca = _name(ca)
    with provider.locked("certs"), provider.locked("crl"):
        pem = _read(CERTS / (ca + ".crt"), 131072)
        cert = _single_pem(pem, "CERTIFICATE", 131072, x509.load_der_x509_certificate)
        basic = _extension(cert, x509.BasicConstraints)
        if not basic or not basic.ca:
            raise ValueError("A public CA certificate is required")
        bundle = cert.public_bytes(serialization.Encoding.PEM)
        if require_crl:
            tables = DB.load()
            row, version, signed = _inspect(ca, pem, _read(_location(tables, ca), LIMIT))
            _current(row)
            _check_saved(tables, ca, version)
            bundle += signed
        return bundle.decode("ascii")


def validate_archive(files):
    """Validate signed snapshot data against the snapshot's own public CAs."""
    data = json.loads(files["openros/crl.json"]) if "openros/crl.json" in files else DB.empty()
    validate_settings(data)
    tables = data["tables"]
    for path, raw in files.items():
        if not path.startswith("openros/certs/") or not path.endswith(SUFFIX):
            continue
        ca = _name(path[len("openros/certs/"):-len(SUFFIX)])
        cert = files.get("openros/certs/" + ca + ".crt")
        if cert is None:
            raise ValueError("A CRL in the backup lacks its public CA certificate")
        record, version, _ = _inspect(ca, cert, raw)
        _check_saved(tables, ca, version)
        if tables[SETTINGS][0]["use-crl"] or tables[SETTINGS][0].get("check-client-crl"):
            _current(record)


def _names(tables):
    directory = _location(tables, "example").parent
    names = {file.name[:-len(SUFFIX)] for file in directory.glob("*" + SUFFIX)
             if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", file.name[:-len(SUFFIX)])}
    names.update(r["certificate"] for r in tables[VERSIONS] if r.get("url"))
    return sorted(names)


def _record(tables, ca):
    try:
        cert = _read(CERTS / (ca + ".crt"), 131072)
        row, version, _ = _inspect(ca, cert, _read(_location(tables, ca), LIMIT))
        _check_saved(tables, ca, version)
        return row
    except FileNotFoundError:
        return {".id": _id(ca), "certificate": ca, "status": "missing CA or CRL"}
    except (ValueError, OSError):
        return {".id": _id(ca), "certificate": ca, "status": "invalid, untrusted or missing issuer"}


def read(path):
    with provider.locked("certs"):
        tables = DB.load()
        if path == SETTINGS:
            return [{**OPTIONS, **tables[SETTINGS][0], "current-defaults": ",".join(sorted(CLIENTS)),
                     "scope": "OpenVPN and explicit local issuers in managed TLS client contexts"}]
        if path == CRL:
            return [{**_record(tables, ca), "url": (_version(tables, ca) or {}).get("url", "")}
                    for ca in _names(tables)] + [{".id": row[".id"], "url": row["url"], "status": row.get("reason", "not downloaded")}
                                                 for row in tables[SOURCES]]
    raise ValueError("Unknown revocation list view")


def _idle():
    import openros_ovpn
    if openros_ovpn.in_use():
        raise ValueError("Stop OpenVPN profiles before changing the revocation policy")


def _resolve(tables, ref):
    choices = [ca for ca in _names(tables) if _id(ca) == ref]
    if len(choices) != 1:
        raise ValueError("Select one existing CRL")
    return choices[0]


def _install(tables, ca, payload, url=None):
    if not isinstance(payload, str) or not payload.isascii():
        raise ValueError("Supply an ASCII PEM revocation list")
    try:
        cert = _read(CERTS / (ca + ".crt"), 131072)
    except OSError:
        raise ValueError("Install the selected public CA certificate first") from None
    row, version, canonical = _inspect(ca, cert, payload.encode())
    _current(row)
    if len(canonical) > LIMIT:
        raise ValueError("Canonical CRL exceeds 32 KiB")
    target = _location(tables, ca)
    if target.parent == RAM:
        RAM.mkdir(mode=0o700, exist_ok=True)
        st = RAM.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
            raise ValueError("Unsafe RAM CRL directory")
    saved = _version(tables, ca)
    try:
        old_data = _read(target, LIMIT)
    except FileNotFoundError:
        old_data = None
    previous = None
    if old_data is not None:
        try:
            _, previous, _ = _inspect(ca, cert, old_data)
        except ValueError:
            if saved is None:
                raise ValueError("An unmanaged invalid CRL must be removed before import") from None
    # Commit the version first. A failed second write blocks profile startup.
    # Repair an interrupted update over a prior file only with its exact digest.
    for baseline in (previous, saved):
        if baseline is None or all(baseline[k] == v for k,v in version.items()):
            continue
        if (baseline["issuer"] != version["issuer"] or int(version["number"]) <= int(baseline["number"])
                or version["issued"] < baseline["issued"]):
            raise ValueError("Use the same issuer with a higher CRL number and no earlier issue date")
    version["url"] = (saved or {}).get("url", "") if url is None else url
    if saved == version and old_data == canonical:
        return row
    if saved is not None:
        tables[VERSIONS].remove(saved)
    tables[VERSIONS].append(version)
    data = {"schema": 1, "tables": tables}
    validate_settings(data)
    storage._write(DB.path, (json.dumps(data, sort_keys=True) + "\n").encode())
    storage._write(target, canonical)
    return row


def public_der(ca):
    with provider.locked("certs"):
        tables = DB.load()
        record = _record(tables, _name(ca))
        _current(record)
        data = _read(_location(tables, ca), LIMIT)
        return x509.load_pem_x509_crl(data).public_bytes(serialization.Encoding.DER)


def _download(url):
    from openros_https import fetch
    if not url.startswith("https:"):
        raise ValueError("Only lists at an https address are downloaded")
    if not builtin("fetch"):
        raise ValueError("Enable built-in fetch trust for CRL updates")
    data = fetch(url, limit=LIMIT)
    if data.startswith(b"-----BEGIN "):
        return data.decode("ascii")
    crl = x509.load_der_x509_crl(data)
    if crl.public_bytes(serialization.Encoding.DER) != data:
        raise ValueError("Expected one canonical DER CRL")
    return crl.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _store(tables):
    data = {"schema": 1, "tables": tables}
    validate_settings(data)
    storage._write(DB.path, (json.dumps(data, sort_keys=True) + "\n").encode())


def _signer(pem):
    """The CA on this router that a list names as its issuer."""
    listed = x509.load_pem_x509_crl(pem.encode("ascii"))
    for file in sorted(CERTS.glob("*.crt")):
        try:
            if x509.load_pem_x509_certificate(_read(file, 131072)).subject == listed.issuer:
                return _name(file.stem)
        except (ValueError, OSError):
            continue
    raise ValueError("Import the CA that signs this list first")


def _source(attrs, ref=None):
    """Keep the address of a list. The list itself comes with the next download."""
    with provider.locked("certs"), provider.locked("crl"):
        tables = DB.load()
        row = next((row for row in tables[SOURCES] if row[".id"] == ref), None)
        if ref is None:
            row = {".id": "*" + secrets.token_hex(4).upper()}
            tables[SOURCES].append(row)
        if any(other is not row and other.get("url") == attrs["url"] for other in tables[SOURCES] + tables[VERSIONS]):
            raise ValueError("There is an entry with this address already")
        row["url"] = attrs["url"]
        row.pop("reason", None)
        _store(tables)
        return {".id": row[".id"]}


def _adopt(ref):
    """Download a list for the first time and give it to the CA that signed it."""
    with provider.locked("crl"):
        url = next(row["url"] for row in DB.load()[SOURCES] if row[".id"] == ref)
    reason = found = None
    try:
        pem = _download(url)
        ca = _signer(pem)
    except (ValueError, OSError) as error:
        reason = str(error) if isinstance(error, ValueError) else "The list cannot be downloaded"
    with provider.locked("certs"), provider.locked("crl"):
        tables = DB.load()
        row = next((row for row in tables[SOURCES] if row[".id"] == ref and row["url"] == url), None)
        if row is None:
            raise ValueError("The entry changed during the download")
        if reason is None:
            tables[SOURCES].remove(row)
            try:
                found = _install(tables, ca, pem, url)
            except ValueError as error:
                tables, reason = DB.load(), str(error)
                row = next(row for row in tables[SOURCES] if row[".id"] == ref)
        if reason is not None:
            row["reason"] = reason
            _store(tables)
    if reason is not None:
        raise ValueError(reason)
    return found


def _refresh(ca, url, *, automatic=False):
    # Do not wait for a network request with the management database locked.
    pem = _download(url)
    with provider.locked("certs"), provider.locked("crl"):
        tables = DB.load()
        saved = _version(tables, ca)
        if (not saved or saved.get("url") != url
                or automatic and not tables[SETTINGS][0].get("crl-download")):
            raise ValueError("Subscription changed during download")
        return _install(tables, ca, pem, url)


def _activate(t, previous=None):
    config = t[SETTINGS][0]
    if previous and config.get("crl-store", "system") != previous[SETTINGS][0].get("crl-store", "system"):
        if any(_location(previous, ca).exists() for ca in _names(previous)):
            raise ValueError("Flush installed CRLs before switching storage")
    if config.get("crl-download"):
        provider.worker(__file__, "crl")
    if t[ENROLLED]:
        from openros_enroll import start
        start(t)
    publish_trust(t)


def boot():
    with provider.locked("certs"):
        _activate(DB.load())


def _worker():
    due = {}
    while True:
        try:
            with provider.locked("crl"):
                tables = DB.load()
            sources = {(r["certificate"], r["url"]) for r in tables[VERSIONS] if r.get("url")
                       and tables[SETTINGS][0].get("crl-download")}
            if tables[SETTINGS][0].get("crl-download"):
                sources |= {(None, row[".id"]) for row in tables[SOURCES]}
            due = {key: when for key, when in due.items() if key in sources}
            for pair in sources:
                if due.get(pair, 0) > time.monotonic():
                    continue
                try:
                    _refresh(*pair, automatic=True) if pair[0] else _adopt(pair[1])
                    due[pair] = time.monotonic() + 3600
                except (ValueError, OSError):
                    due[pair] = time.monotonic() + 300
        except (ValueError, OSError):
            pass
        time.sleep(15)


REASONS = {"key-compromise": x509.ReasonFlags.key_compromise,
           "superseded": x509.ReasonFlags.superseded,
           "cessation-of-operation": x509.ReasonFlags.cessation_of_operation,
           "affiliation-changed": x509.ReasonFlags.affiliation_changed}


def _serial(text):
    if not isinstance(text, str) or not re.fullmatch(r"[A-Fa-f0-9]{1,40}", text) or not 0 < int(text, 16) < 1 << 159:
        raise ValueError("Use a positive hexadecimal certificate serial number")
    return int(text, 16)


def _signed_list(tables, ca, verb, attrs):
    from openros_certificates import signer
    if tables[SETTINGS][0].get("crl-store") == "ram":
        raise ValueError("Use system storage for local signing")
    days = attrs.get("days-valid", 7)
    if type(days) is not int or not 1 <= days <= 30:
        raise ValueError("Use a revocation list lifetime of 1–30 days")
    saved = _version(tables, ca)
    if saved and saved.get("url"):
        raise ValueError("Choose a local CA without remote CRL updates")
    issuer, key = signer(ca, "crl_sign")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    expires = min(utc(issuer, "not_valid_after"), now + timedelta(days=days))
    path = _location(tables, ca)
    prior = None
    number = 1
    if path.exists():
        row, version, pem = _inspect(ca, issuer.public_bytes(serialization.Encoding.PEM), _read(path, LIMIT))
        _check_saved(tables, ca, version)
        prior = x509.load_pem_x509_crl(pem)
        number = int(row["num"]) + 1
    elif saved or verb == "revoke":
        raise ValueError("Generate an initial list or restore the last signed CRL before continuing")
    builder = (x509.CertificateRevocationListBuilder().issuer_name(issuer.subject)
               .last_update(now).next_update(expires)
               .add_extension(x509.CRLNumber(number), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()), critical=False))
    if prior is not None:
        for entry in prior:
            builder = builder.add_revoked_certificate(entry)
    if verb == "revoke":
        serial = _serial(attrs.get("serial-number"))
        reason = REASONS.get(attrs.get("reason"))
        if not reason:
            raise ValueError("Choose a revocation reason")
        if prior.get_revoked_certificate_by_serial_number(serial) is not None:
            raise ValueError("This certificate has already been revoked")
        revoked = (x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(now)
                   .add_extension(x509.CRLReason(reason), critical=False).build())
        builder = builder.add_revoked_certificate(revoked)
    result = builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii")
    return _install(tables, ca, result, "")


def change(path, verb, attrs):
    if path == SETTINGS and verb == "set":
        with provider.locked("certs"):
            if "use-crl" in attrs or "crl-store" in attrs:
                _idle()
            return DB.change(path, verb, attrs, apply=_activate)
    if path != CRL:
        raise ValueError("Unsupported CRL operation")
    if verb in ("verify", "generate", "revoke"):
        allowed = {"generate": {"certificate", "days-valid"}, "verify": {".id", "serial-number"},
                   "revoke": {".id", "serial-number", "reason", "days-valid"}}[verb]
        if attrs.keys() - allowed:
            raise ValueError("Unexpected revocation parameters")
        with provider.locked("certs"), provider.locked("crl"):
            tables = DB.load()
            ca = _name(attrs.get("certificate")) if verb == "generate" else _resolve(tables, attrs.get(".id"))
            if verb != "verify":
                return _signed_list(tables, ca, verb, attrs)
            row, version, pem = _inspect(ca, _read(CERTS / (ca + ".crt"), 131072), _read(_location(tables, ca), LIMIT))
            _check_saved(tables, ca, version)
            _current(row)
            if attrs.get("serial-number"):
                serial = _serial(attrs["serial-number"])
                entry = x509.load_pem_x509_crl(pem).get_revoked_certificate_by_serial_number(serial)
                row.update({"serial-number": format(serial, "x"), "listed": entry is not None})
                if entry is not None:
                    reason = _extension(entry, x509.CRLReason)
                    row.update({"revoked-at": utc(entry, "revocation_date").isoformat(),
                                "reason": reason.reason.name.replace("_", "-") if reason else "unspecified"})
            return row
    if verb == "add" and attrs.keys() == {"url"}:
        return _source(attrs)
    with provider.locked("crl"):
        waiting = attrs.get(".id") in {row[".id"] for row in DB.load()[SOURCES]}
    if waiting:
        if verb == "set" and attrs.keys() == {".id", "url"}:
            return _source(attrs, attrs[".id"])
        if verb == "download":
            return _adopt(attrs[".id"])
        if verb == "remove":
            with provider.locked("certs"), provider.locked("crl"):
                tables = DB.load()
                tables[SOURCES] = [row for row in tables[SOURCES] if row[".id"] != attrs[".id"]]
                _store(tables)
            return {".id": attrs[".id"], "removed": True}
    if verb == "download" and attrs.keys() == {".id"}:
        with provider.locked("crl"):
            tables = DB.load()
            ca = _resolve(tables, attrs[".id"])
            url = (_version(tables, ca) or {}).get("url")
            if not url:
                raise ValueError("Set a verified HTTPS URL first")
        return _refresh(ca, url)
    if verb in ("add", "set"):
        selector = "certificate" if verb == "add" else ".id"
        if selector not in attrs or attrs.keys() - {selector, "pem", "url"} or bool(attrs.get("pem")) == bool(attrs.get("url")):
            raise ValueError("Supply an issuer or selector and exactly one PEM or HTTPS source")
        url = attrs.get("url", "")
        pem = _download(url) if url else attrs["pem"]
        with provider.locked("certs"), provider.locked("crl"):
            tables = DB.load()
            ca = _name(attrs[selector]) if verb == "add" else _resolve(tables, attrs[selector])
            if verb == "add" and ca in _names(tables):
                raise ValueError("Choose the existing list and edit its source")
            return _install(tables, ca, pem, url)
    if verb in ("remove", "flush") and attrs.keys() == {".id"}:
        with provider.locked("certs"), provider.locked("crl"):
            tables = DB.load()
            if tables[SETTINGS][0]["use-crl"] or tables[SETTINGS][0].get("check-client-crl"):
                raise ValueError("Disable Use CRL before removing revocation data")
            _idle()
            ca = _resolve(tables, attrs[".id"])
            target = _location(tables, ca)
            version = _version(tables, ca)
            if verb == "remove" and version and version.get("url"):
                version.pop("url")
                storage._write(DB.path, json.dumps({"schema": 1, "tables": tables}).encode())
            if target.exists():
                _read(target, LIMIT)
                target.unlink()
                storage._flush(target.parent)
            return {".id": attrs[".id"], "removed": verb == "remove", "flushed": True}
    raise ValueError("Select one certificate revocation list")


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    _worker()
