# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The local certificate store: templates, signing, import, export and revocation.

A certificate is a pair of files, NAME.crt and NAME.key. A template has no files until it is signed. What a file
cannot tell, such as the issuing CA, the trust settings and the templates, is kept beside the CRL settings."""
from datetime import datetime, timedelta, timezone
import functools
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

import openros_crl as crl
import openros_network as net
import openros_provider as provider
import openros_storage as storage
from openros_x509 import same_key, utc, valid_at

ENTRIES = crl.ENTRIES
PEM = ser.Encoding.PEM
SUBJECT = {"country": ("C", NameOID.COUNTRY_NAME), "state": ("ST", NameOID.STATE_OR_PROVINCE_NAME),
           "locality": ("L", NameOID.LOCALITY_NAME), "organization": ("O", NameOID.ORGANIZATION_NAME),
           "unit": ("OU", NameOID.ORGANIZATIONAL_UNIT_NAME), "common-name": ("CN", NameOID.COMMON_NAME)}
SHORT = {oid: short for short, oid in SUBJECT.values()}
DIGESTS = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
CURVES = {"prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
SIZES = {"2048", "4096", "8192", "16384", *CURVES}
# In the order of the bits in the certificate.
BASIC = ("digital-signature", "content-commitment", "key-encipherment", "data-encipherment", "key-agreement",
         "key-cert-sign", "crl-sign", "encipher-only", "decipher-only")
EXTENDED = {"dvcs": ObjectIdentifier("1.3.6.1.5.5.7.3.10"), "ocsp-sign": ExtendedKeyUsageOID.OCSP_SIGNING,
            "timestamp": ExtendedKeyUsageOID.TIME_STAMPING, "email-protect": ExtendedKeyUsageOID.EMAIL_PROTECTION,
            "code-sign": ExtendedKeyUsageOID.CODE_SIGNING, "tls-client": ExtendedKeyUsageOID.CLIENT_AUTH,
            "tls-server": ExtendedKeyUsageOID.SERVER_AUTH}
USAGES = (*BASIC, *EXTENDED)
USUAL = "digital-signature,key-encipherment,data-encipherment,key-cert-sign,crl-sign,tls-server,tls-client"
TEMPLATE = {"key-size": "2048", "days-valid": 365, "key-usage": USUAL}
EDITABLE = {*SUBJECT, "subject-alt-name", "digest-algorithm", "key-size", "days-valid", "key-usage"}
TRUST = {"trusted", "trust-store"}
NAME = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}")
PROTECTED = ("web", "api")
BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n.+?-----END \1-----", re.S)


def _key(name):
    return "*" + hashlib.sha256(name.encode()).hexdigest()[:12].upper()


def _name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value) or value.endswith(".crl"):
        raise ValueError("Use letters, digits, dots, dashes and underscores for the certificate name")
    return value


def _words(value, allowed, what):
    words = [word for word in value.split(",") if word]
    if set(words) - set(allowed) or len(words) != len(set(words)):
        raise ValueError(f"Unknown {what}. Choose from " + ",".join(allowed))
    return words


def alternative(value):
    kind, sep, rest = value.strip().partition(":")
    if not sep or kind.upper() not in ("DNS", "IP", "EMAIL"):
        rest = value.strip()
        try:
            kind = "IP"
            ipaddress.ip_address(rest)
        except ValueError:
            kind = "DNS"
    if kind.upper() == "IP":
        if "%" in rest:
            raise ValueError("Expected an unscoped IP address")
        return x509.IPAddress(ipaddress.ip_address(rest))
    if kind.upper() == "EMAIL":
        if len(rest) > 254 or not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+", rest):
            raise ValueError("Expected an e-mail address")
        return x509.RFC822Name(rest)
    if len(rest) > 253 or not all(re.fullmatch(r"\*|[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part)
                                  for part in rest.split(".")) or "*" in rest[1:]:
        raise ValueError("Expected a valid DNS name")
    return x509.DNSName(rest)


def alternatives(value):
    names = [alternative(part) for part in value.split(",") if part.strip()]
    if len(names) > 16:
        raise ValueError("At most 16 alternative names are allowed")
    return names


def check(row):
    """Check one stored entry, also when it comes from a backup."""
    _name(row["name"])
    if not re.fullmatch(r"\*[0-9A-F]{8,12}", row["key"]):
        raise ValueError("Invalid certificate identifier")
    for field in SUBJECT:
        if len(row.get(field, "")) > 64 or not row.get(field, "").isprintable():
            raise ValueError(f"Use at most 64 printable characters for the {field}")
    if row.get("country") and not re.fullmatch("[A-Za-z]{2}", row["country"]):
        raise ValueError("Use a country code of two letters")
    alternatives(row.get("subject-alt-name", ""))
    if row.get("digest-algorithm", "sha256") not in DIGESTS:
        raise ValueError("Sign with sha256, sha384 or sha512. Clients reject older digests")
    if row.get("key-size", "2048") not in SIZES:
        raise ValueError("Choose a key of 2048 bits or more, or one of " + ", ".join(CURVES))
    if not 1 <= row.get("days-valid", 1) <= 36500:
        raise ValueError("Use 1 to 36500 days")
    usage = _words(row.get("key-usage", ""), USAGES, "key usage")
    if {"encipher-only", "decipher-only"} & set(usage) and "key-agreement" not in usage:
        raise ValueError("Encipher only and decipher only need key agreement")
    if row.get("trust-store", "all") != "all":
        _words(row["trust-store"], crl.SERVICES, "trust store")
    if row.get("ca"):
        _name(row["ca"])
    if row.get("revoked"):
        datetime.fromisoformat(row["revoked"])
    if len(row.get("crl-hosts", "").split(",")) > 4:
        raise ValueError("Use at most four CRL hosts")


# ---- reading ----
def _extension(cert, kind):
    return crl._extension(cert, kind)


def kind_of(key):
    """The key type and size in the words of the console."""
    if isinstance(key, (rsa.RSAPublicKey, dsa.DSAPublicKey)):
        return "rsa" if isinstance(key, rsa.RSAPublicKey) else "dsa", str(key.key_size)
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ec", {"secp256r1": "prime256v1"}.get(key.curve.name, key.curve.name)
    return type(key).__name__.removesuffix("PublicKey").strip("_").lower(), ""


def usage_of(cert):
    usage, extended = _extension(cert, x509.KeyUsage), _extension(cert, x509.ExtendedKeyUsage)
    words = []
    if usage:
        fields = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment", "key_agreement",
                  "key_cert_sign", "crl_sign") + (("encipher_only", "decipher_only") if usage.key_agreement else ())
        words = [word for word, field in zip(BASIC, fields) if getattr(usage, field)]
    return words + [word for word, oid in EXTENDED.items() if extended and oid in extended]


def names_of(cert):
    try:
        names = _extension(cert, x509.SubjectAlternativeName)
    except ValueError:
        return []
    kinds = ((x509.DNSName, "DNS:"), (x509.IPAddress, "IP:"), (x509.RFC822Name, "email:"))
    return [label + str(value) for kind, label in kinds if names for value in names.get_values_for_type(kind)]


def distinguished(name):
    return [f"{SHORT.get(item.oid, item.rfc4514_attribute_name)}={item.value}" for item in name]


def describe(cert, name):
    now = datetime.now(timezone.utc)
    start, end = utc(cert, "not_valid_before"), utc(cert, "not_valid_after")
    subject = {}
    for field, (_, oid) in SUBJECT.items():
        values = cert.subject.get_attributes_for_oid(oid)
        if values:
            subject[field] = str(values[0].value)
    usage = usage_of(cert)
    basic, own = _extension(cert, x509.BasicConstraints), _extension(cert, x509.SubjectKeyIdentifier)
    issuer = _extension(cert, x509.AuthorityKeyIdentifier)
    kind, size = kind_of(cert.public_key())
    algorithm = cert.signature_hash_algorithm
    row = {".id": _key(name), "name": name, "common-name": cert.subject.rfc4514_string(), **subject,
           "issuer": ",".join(distinguished(cert.issuer)), "subject-alt-name": ",".join(names_of(cert)),
           "digest-algorithm": algorithm.name if algorithm else "", "key-type": kind, "key-size": size,
           "key-usage": ",".join(usage), "usage": ",".join(word for word in ("tls-client", "tls-server") if word in usage),
           "days-valid": (end - start).days, "serial-number": format(cert.serial_number, "X"),
           "fingerprint": cert.fingerprint(hashes.SHA256()).hex(":"), "skid": own.digest.hex() if own else "",
           "akid": (issuer.key_identifier or b"").hex() if issuer else "",
           "invalid-before": start.isoformat(), "invalid-after": end.isoformat(),
           "expires-after": max(0, int((end - now).total_seconds())), "expired": now > end,
           "status": "expired" if now > end else "not yet valid" if now < start else "valid dates",
           "_ca": bool(basic and basic.ca)}
    if row["_ca"] and basic.path_length == 0 and {"key-cert-sign", "key-encipherment"} <= set(usage):
        row["usage"] = "scep-ca"
    return row


def builtin():
    bundle = Path("/etc/ssl/certs/ca-certificates.crt")
    if not bundle.is_file():
        return []
    return [{**describe(cert, "ca-" + str(number)), "dynamic": True}
            for number, cert in enumerate(x509.load_pem_x509_certificates(bundle.read_bytes()))]


def _load(name):
    return x509.load_pem_x509_certificate(storage._read(crl.CERTS / (name + ".crt"), 131072))


def rows(tables=None):
    """Every certificate and template. The caller holds the lock."""
    tables = tables or crl.DB.load()
    entries = {row["name"]: row for row in tables[ENTRIES]}
    issued = {row["key"]: row for row in tables[crl.ENROLLED]}
    found = []
    for file in sorted(crl.CERTS.glob("*.crt")):
        name = file.stem
        if not re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}", name):
            continue
        entry = entries.pop(name, {})
        try:
            row = describe(_load(name), name)
        except (OSError, ValueError, UnsupportedAlgorithm, x509.DuplicateExtension):
            found.append({".id": entry.get("key", _key(name)), "name": name, "status": "unreadable", "dynamic": True})
            continue
        key = (crl.CERTS / (name + ".key")).is_file()
        row.update({".id": entry.get("key", row[".id"]), "private-key": key, "template": False,
                    "authority": row["_ca"] and key,
                    "issued": bool(entry.get("ca")) and not entry.get("revoked"), "ca": entry.get("ca", ""),
                    "crl": crl._location(tables, name).is_file() if NAME.fullmatch(name) else False,
                    "trusted": entry.get("trusted", False), "trust-store": entry.get("trust-store", "all"),
                    "revoked": entry.get("revoked", ""), "ca-crl-host": entry.get("crl-hosts", ""),
                    "dynamic": name in PROTECTED})
        if entry.get("revoked"):
            row["status"] = "revoked"
        row.update(_enrolled(issued.get(row[".id"])))
        found.append(row)
    for entry in entries.values():
        if entry.get("template"):
            found.append({".id": entry["key"], "status": "template", "private-key": False, "dynamic": False,
                          "trusted": False, "trust-store": "all", **{key: value for key, value in entry.items() if key not in (".id", "key")},
                          **_enrolled(issued.get(entry["key"]))})
    return found


def _enrolled(row):
    """What is shown of the server that a certificate comes from."""
    if row is None:
        return {}
    if row["kind"] == "acme":
        return {"directory-url": row["url"], "domain-names": row["names"], "acme-status": row.get("status", "")}
    return {"scep-url": row["url"], "ca-fingerprint": row.get("pin", ""),
            **({"status": row["status"]} if row.get("status", "valid") != "valid" else {})}


def chain(name):
    """The certificates on the router that lead from this one to its root, which clients have themselves."""
    with provider.locked("certs"):
        known = {}
        for path in crl.CERTS.glob("*.crt"):
            try:
                cert = _load(path.stem)
            except (OSError, ValueError):
                continue
            known.setdefault(cert.subject, []).append(cert)
        found, cert = [], _load(name)
    while cert.issuer != cert.subject and len(found) < 8:
        for above in known.get(cert.issuer, ()):
            try:
                cert.verify_directly_issued_by(above)
                break
            except (ValueError, TypeError, InvalidSignature):
                continue
        else:
            break
        if above.issuer != above.subject:
            found.append(above.public_bytes(PEM).decode("ascii"))
        cert = above
    return "".join(found)


def complete(context, name):
    """Let a server send the certificates between its own one and the root along with it."""
    try:
        above = chain(name)
    except (OSError, ValueError):
        return
    if above:
        context.load_verify_locations(cadata=above)


def _public(found):
    return [{key: value for key, value in row.items() if key[0] != "_"} for row in found]


def read(path):
    if path.endswith("/built-in"):
        return _public(builtin())
    with provider.locked("certs"):
        return _public(rows())


def anchors(service, tables):
    """The certificates that the administrator trusts for one service."""
    found = []
    for entry in tables[ENTRIES]:
        if (not entry.get("trusted") or entry.get("template") or entry.get("revoked")
                or entry.get("trust-store") and service not in entry["trust-store"].split(",")):
            continue
        try:
            cert = _load(entry["name"])
        except (OSError, ValueError):
            continue
        basic = _extension(cert, x509.BasicConstraints)
        if cert.issuer == cert.subject or basic and basic.ca:
            found.append(cert.public_bytes(PEM).decode("ascii"))
    return found


# ---- storing ----
def _commit(tables):
    data = {"schema": 1, "tables": tables}
    crl.validate_settings(data)
    storage._write(crl.DB.path, (json.dumps(data, sort_keys=True) + "\n").encode())


def _entry(tables, name, **values):
    """The stored entry of a certificate, made when it has none."""
    row = next((row for row in tables[ENTRIES] if row["name"] == name), None)
    if row is None:
        key = _key(name)
        if any(other["key"] == key for other in tables[ENTRIES]):
            key = "*" + secrets.token_hex(6).upper()
        row = {".id": "*" + secrets.token_hex(4).upper(), "name": name, "key": key}
        tables[ENTRIES].append(row)
    row.update(values)
    for field in [field for field, value in row.items() if value == "" or value is False]:
        del row[field]
    return row


def _files(name):
    return crl.CERTS / (name + ".crt"), crl.CERTS / (name + ".key")


def _vacant(tables, name):
    _name(name)
    if (any(path.exists() or path.is_symlink() for path in _files(name))
            or any(row["name"] == name for row in tables[ENTRIES])):
        raise ValueError("A certificate with this name already exists")


def _free(tables, stem, numbered=False):
    """A name that is not taken: the stem itself or, for a file, the stem with a number."""
    stem = _name(stem[:57].rstrip("."))
    for name in ([] if numbered else [stem]) + [f"{stem}_{number}" for number in range(1024)]:
        try:
            _vacant(tables, name)
            return name
        except ValueError:
            continue
    raise ValueError("Too many certificates with this name")


def _store(name, cert, key):
    crl.CERTS.mkdir(mode=0o700, parents=True, exist_ok=True)
    public, private = _files(name)
    if key is not None:
        storage._write(private, key.private_bytes(PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    try:
        storage._write(public, cert.public_bytes(PEM))
    except Exception:
        if key is not None:
            private.unlink(missing_ok=True)
        raise


def _find(tables, ref):
    row = next((row for row in rows(tables) if ref and ref in (row[".id"], row["name"])), None)
    if row is None:
        raise ValueError("Select one existing certificate")
    return row


def unused(name):
    """Raise when an active service needs this certificate."""
    from importlib import import_module
    if name in crl._names(crl.DB.load()):
        raise ValueError("Remove the revocation list of this CA first")
    for module in ("reverse", "ovpn", "ppp_tunnels", "keymat", "webcache", "scep", "radius", "extras"):
        import_module("openros_" + module).check_certificate(name)


# ---- signing ----
def private_key(size):
    """A new key, made in a process of its own because a large one takes long."""
    options = (["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:" + CURVES[size]] if size in CURVES
               else ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:" + str(int(size))])
    made = subprocess.run(["openssl", "genpkey", *options], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=1800)
    if made.returncode:
        raise ValueError("The key could not be made")
    return ser.load_pem_private_key(made.stdout, password=None)


def subject(row):
    if not row.get("common-name"):
        raise ValueError("Set a Common Name first")
    return x509.Name([x509.NameAttribute(oid, row[field].upper() if field == "country" else row[field])
                      for field, (_, oid) in SUBJECT.items() if row.get(field)])


def extensions(row, public):
    usage = _words(row.get("key-usage", ""), USAGES, "key usage")
    authority = "key-cert-sign" in usage
    yield x509.BasicConstraints(ca=authority, path_length=None), True
    if set(usage) & set(BASIC):
        yield x509.KeyUsage(*(word in usage for word in BASIC)), True
    if set(usage) & EXTENDED.keys():
        yield x509.ExtendedKeyUsage([oid for word, oid in EXTENDED.items() if word in usage]), False
    names = alternatives(row.get("subject-alt-name", ""))
    if names:
        yield x509.SubjectAlternativeName(names), False
    yield x509.SubjectKeyIdentifier.from_public_key(public), False


def signer(name, purpose="key_cert_sign"):
    """The certificate and the key of a local CA."""
    cert = crl._single_pem(crl._read(crl.CERTS / (crl._name(name) + ".crt"), 131072), "CERTIFICATE", 131072,
                           x509.load_der_x509_certificate)
    path = crl.CERTS / (name + ".key")
    if not path.is_file():
        raise ValueError("The key of this CA is not on the router")
    if path.lstat().st_mode & 0o077:
        raise ValueError("Use a protected local signing key")
    key = ser.load_pem_private_key(crl._read(path, 32768), password=None)
    basic, usage = _extension(cert, x509.BasicConstraints), _extension(cert, x509.KeyUsage)
    if not basic or not basic.ca or usage and not getattr(usage, purpose):
        raise ValueError("This certificate may not sign others")
    if not same_key(cert, key):
        raise ValueError("The key does not belong to this CA")
    if not valid_at(cert, datetime.now(timezone.utc)):
        raise ValueError("The CA is outside its validity period")
    return cert, key


def hosts_of(value):
    """The hosts that will publish the revocation list of a new CA."""
    hosts = [host.strip() for host in value if host.strip()]
    for host in hosts:
        name = alternative(host)
        if not isinstance(name, (x509.DNSName, x509.IPAddress)):
            raise ValueError("Use DNS names or addresses for the CRL hosts")
    return hosts


def _points(issuer, hosts):
    urls = [f"http://{'[' + host + ']' if ':' in host else host}/crl/{issuer}.crl" for host in hosts]
    return x509.CRLDistributionPoints([x509.DistributionPoint([x509.UniformResourceIdentifier(url)], None, None, None)
                                       for url in urls])


def _issue(row, public, name, days, ca, issuer, issuer_key, inherited, digest, now):
    """A certificate with what row asks for. Without an issuer it is signed by its own key."""
    end = now + timedelta(days=days)
    if issuer is not None:
        end = min(end, utc(issuer, "not_valid_after"))
    builder = (x509.CertificateBuilder().subject_name(name).public_key(public)
               .issuer_name(issuer.subject if issuer else name).serial_number(x509.random_serial_number())
               .not_valid_before(now).not_valid_after(end))
    for extension, critical in extensions(row, public):
        builder = builder.add_extension(extension, critical=critical)
    if issuer is not None:
        own = _extension(issuer, x509.SubjectKeyIdentifier)
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(own) if own else
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()), critical=False)
    if inherited:
        builder = builder.add_extension(_points(ca, inherited.split(",")), critical=False)
    return builder.sign(issuer_key, DIGESTS[digest or "sha256"]())


def serving(work):
    """The router's HTTPS and API services may have waited for the certificate that this makes."""
    @functools.wraps(work)
    def run(*args, **kwargs):
        import openros_listeners as listeners
        result = work(*args, **kwargs)
        try:
            with provider.locked("listeners"):
                listeners.ready()
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            # The certificate is made. What is wrong with the services shows in /ip service.
            print(f"certificates: the services were not looked at ({exc})", file=sys.stderr)
        return result
    return run


@serving
def sign(ref, ca="", hosts=(), progress=lambda text: None):
    """Turn a template into a certificate, signed by a local CA or by its own key."""
    hosts = hosts_of(hosts)
    with provider.locked("certs"):
        row = _find(crl.DB.load(), ref)
        if not row.get("template"):
            raise ValueError("This certificate is signed already")
        name = row["name"]
        if ca:
            signer(ca)
            if hosts and "key-cert-sign" not in row.get("key-usage", ""):
                raise ValueError("A CRL host is set when a CA is signed")
    if not row.get("common-name"):
        raise ValueError("Set a Common Name first")
    progress("generating key")
    key = private_key(row.get("key-size", "2048"))
    progress("signing")
    with provider.locked("certs"), provider.locked("crl"):
        tables = crl.DB.load()
        if _find(tables, name) != row:
            raise ValueError("The template changed while its key was made. Sign it again")
        now = datetime.now(timezone.utc).replace(microsecond=0)
        issuer, issuer_key = signer(ca) if ca else (None, key)
        # The hosts of a CA are written into the certificates that it issues.
        inherited = next((entry.get("crl-hosts", "") for entry in tables[ENTRIES] if ca and entry["name"] == ca), "")
        cert = _issue(row, key.public_key(), subject(row), row.get("days-valid", 365), ca, issuer, issuer_key, inherited,
                      row.get("digest-algorithm"), now)
        entry = _entry(tables, name)
        kept = {field: entry[field] for field in (".id", "name", "key", "trusted", "trust-store") if field in entry}
        entry.clear()
        entry.update(kept)
        if ca:
            entry["ca"] = ca
        if hosts:
            entry["crl-hosts"] = ",".join(hosts)
        check(entry)
        _store(name, cert, key)
        try:
            _commit(tables)
        except Exception:
            for path in _files(name):
                path.unlink(missing_ok=True)
            raise
        return {".id": entry["key"], "name": name}


def request(ref, passphrase, challenge="", size="", progress=lambda text: None):
    """Write a signing request and its new, encrypted key to the files of the router."""
    _phrase(passphrase)
    with provider.locked("certs"):
        row = _find(crl.DB.load(), ref)
    if not row.get("template"):
        raise ValueError("Select a template")
    size = size or row.get("key-size", "2048")
    if size not in SIZES:
        raise ValueError("Choose a key of 2048 bits or more, or one of " + ", ".join(CURVES))
    name = subject(row)
    names = ("certificate-request.pem", "certificate-request_key.pem")
    for file in names:
        _absent(file)
    progress("generating key")
    key = private_key(size)
    builder = x509.CertificateSigningRequestBuilder().subject_name(name)
    for extension, critical in extensions(row, key.public_key()):
        builder = builder.add_extension(extension, critical=critical)
    if challenge:
        builder = builder.add_attribute(x509.oid.AttributeOID.CHALLENGE_PASSWORD, challenge.encode())
    made = builder.sign(key, DIGESTS[row.get("digest-algorithm") or "sha256"]())
    _write_file(names[1], key.private_bytes(PEM, ser.PrivateFormat.PKCS8,
                                            ser.BestAvailableEncryption(passphrase.encode())))
    _write_file(names[0], made.public_bytes(PEM))
    return {"files": ",".join(names)}


def _requested(made):
    """What a signing request may ask for, checked like a template of our own."""
    if not made.is_signature_valid:
        raise ValueError("The signing request is damaged")
    kind, size = kind_of(made.public_key())
    if size not in SIZES and not (kind == "rsa" and int(size) >= 2048):
        raise ValueError("The request holds a key that is too small, or of a kind that is not supported")
    basic = _extension(made, x509.BasicConstraints)
    if basic and basic.ca:
        raise ValueError("The request asks for a CA. Requests are signed for hosts and users only")
    row = {"key-usage": ",".join(word for word in usage_of(made) if word not in ("key-cert-sign", "crl-sign")),
           "subject-alt-name": ",".join(names_of(made))}
    for field, (_, oid) in SUBJECT.items():
        row[field] = next((item.value for item in made.subject.get_attributes_for_oid(oid)), "")
    check({"name": "request", "key": "*00000000", **row})
    return row


def sign_request(file, ca, days=365, digest=""):
    """Issue a certificate for a signing request in the files of the router. Its key stays where it was made."""
    data = _read_file(file)
    try:
        made = (x509.load_pem_x509_csr if b"-----BEGIN " in data else x509.load_der_x509_csr)(data)
        row = _requested(made)
    except (UnsupportedAlgorithm, x509.DuplicateExtension):
        raise ValueError("The file uses a key or an encoding that is not supported") from None
    if (digest or "sha256") not in DIGESTS or not 1 <= days <= 36500:
        raise ValueError("Sign with sha256, sha384 or sha512, for 1 to 36500 days")
    with provider.locked("certs"), provider.locked("crl"):
        tables = crl.DB.load()
        issuer, issuer_key = signer(ca)
        now = datetime.now(timezone.utc).replace(microsecond=0)
        for other in rows(tables):
            if row["common-name"] and other.get("common-name") == row["common-name"] and other.get("ca") == ca and other["issued"]:
                raise ValueError("This CA has issued a valid certificate with the same common name already")
        stem = _free(tables, re.sub(r"[^A-Za-z0-9_.-]", "_", row["common-name"]).strip("_.-") or "certificate-request")
        entry = _entry(tables, stem, ca=ca)
        inherited = next((other.get("crl-hosts", "") for other in tables[ENTRIES] if other["name"] == ca), "")
        cert = _issue(row, made.public_key(), subject(row), days, ca, issuer, issuer_key, inherited, digest, now)
        _store(stem, cert, None)
        try:
            _commit(tables)
        except Exception:
            _files(stem)[0].unlink(missing_ok=True)
            raise
        return {".id": entry["key"], "name": stem}


# ---- files ----
def _phrase(value):
    if not 8 <= len(value.encode()) <= 255:
        raise ValueError("Use a passphrase of at least 8 characters to protect the key")


def _absent(name):
    import openros_files as files
    with files._directory() as directory:
        if directory is not None and any(row["name"] == name for row in files._listing(directory)):
            raise ValueError(f"Remove or rename {name} in Files first")


def _write_file(name, data):
    import openros_files as files
    with files._directory(write=True) as directory:
        items = files._listing(directory)
        files._save(directory, items, files._name(name), data, next((row for row in items if row["name"] == name), None))


def _read_file(name):
    import openros_files as files
    with files._directory() as directory:
        if directory is None:
            raise ValueError("There is no such file on the router")
        try:
            with files._open(directory, name) as (fd, info):
                with open(fd, "rb", closefd=False) as source:
                    return source.read(info.st_size)
        except FileNotFoundError:
            raise ValueError("There is no such file on the router") from None


def _private(data, passphrase, loader):
    """One key from a file. An unencrypted key does not mind a passphrase."""
    try:
        return loader(data, password=None)
    except TypeError:
        pass
    if not passphrase:
        raise ValueError("The key in this file needs its passphrase")
    try:
        return loader(data, password=passphrase.encode())
    except (ValueError, TypeError):
        raise ValueError("The passphrase does not fit this file") from None


def parse(data, passphrase=""):
    """The certificates and the keys in a PEM, DER or PKCS12 file."""
    certs, keys = [], []
    if b"-----BEGIN " in data:
        for block in BLOCK.finditer(data):
            if block[1] == b"CERTIFICATE":
                certs.append(x509.load_pem_x509_certificate(block[0] + b"\n"))
            elif block[1].endswith(b"PRIVATE KEY"):
                keys.append(_private(block[0] + b"\n", passphrase, ser.load_pem_private_key))
        return certs, keys
    try:
        return [x509.load_der_x509_certificate(data)], []
    except ValueError:
        pass
    for phrase in dict.fromkeys((passphrase.encode() or None, None, b"")):
        try:
            key, cert, more = pkcs12.load_key_and_certificates(data, phrase)
            return [item for item in (cert, *more) if item is not None], [key] if key is not None else []
        except ValueError:
            continue
    try:
        return [], [_private(data, passphrase, ser.load_der_private_key)]
    except ValueError:
        raise ValueError("The file holds no certificate or key, or the passphrase does not fit") from None


@serving
def load(file, passphrase="", name="", trusted=True, store="all", sealed=False):
    """Import a file. Returns how many certificates and keys were new."""
    try:
        certs, keys = parse(_read_file(file), passphrase)
    except (UnsupportedAlgorithm, x509.DuplicateExtension):
        raise ValueError("The file uses a key or an encoding that is not supported") from None
    if not certs and not keys or len(certs) > 64:
        raise ValueError("The file holds no certificate or key" if not certs else "Import at most 64 certificates at once")
    if name:
        _name(name)
    with provider.locked("certs"), provider.locked("crl"):
        tables = crl.DB.load()
        known, made, attached, left = {}, [], [], list(keys)
        for path in crl.CERTS.glob("*.crt"):
            try:
                known[path.stem] = _load(path.stem)
            except (OSError, ValueError):
                continue
        prints = {cert.fingerprint(hashes.SHA256()): stem for stem, cert in known.items()}
        try:
            for cert in certs:
                if cert.fingerprint(hashes.SHA256()) in prints:
                    continue
                describe(cert, "new")
                key = next((key for key in left if same_key(cert, key)), None)
                stem = _free(tables, name) if name else _free(tables, re.sub(r"[^A-Za-z0-9_.-]", "_", file), True)
                _store(stem, cert, key)
                made.append(stem)
                _entry(tables, stem, trusted=trusted, **{"trust-store": store if store != "all" else "",
                                                       "no-key-export": bool(sealed and key)})
                prints[cert.fingerprint(hashes.SHA256())] = stem
                if key is not None:
                    left.remove(key)
                    attached.append(None)
            for key in list(left):
                stem = next((stem for stem, cert in known.items()
                             if same_key(cert, key) and not _files(stem)[1].exists()), None)
                if stem is None:
                    continue
                storage._write(_files(stem)[1], key.private_bytes(PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
                attached.append(stem)
                left.remove(key)
                if sealed:
                    _entry(tables, stem, **{"no-key-export": True})
            if not made and not attached:
                raise ValueError("Everything in this file is on the router already" if certs else
                                 "No certificate on the router belongs to this key. Import the certificate first")
            _commit(tables)
        except Exception:
            for stem in made:
                for path in _files(stem):
                    path.unlink(missing_ok=True)
            for stem in filter(None, attached):
                _files(stem)[1].unlink(missing_ok=True)
            raise
    return {"certificates-imported": len(made), "private-keys-imported": len(attached),
            "keys-with-no-certificate": len(left)}


def export(ref, kind="pem", passphrase="", file=""):
    """Write a certificate to the files of the router. The key goes along only under a passphrase."""
    with provider.locked("certs"):
        tables = crl.DB.load()
        row = _find(tables, ref)
        name = row["name"]
        if row.get("template") or row.get("status") == "unreadable":
            raise ValueError("Sign the certificate before you export it")
        cert, key = _load(name), None
        sealed = any(entry["name"] == name and entry.get("no-key-export") for entry in tables[ENTRIES])
        if passphrase:
            _phrase(passphrase)
            path = _files(name)[1]
            if sealed:
                raise ValueError("The key of this certificate was imported with No Key Export")
            if path.is_file():
                key = ser.load_pem_private_key(storage._read(path, 32768), password=None)
    base = file or "cert_export_" + name
    if kind == "pkcs12":
        lock = ser.BestAvailableEncryption(passphrase.encode()) if passphrase else ser.NoEncryption()
        made = {base + ".p12": pkcs12.serialize_key_and_certificates(name.encode(), key, cert, None, lock)}
    elif kind == "pem":
        made = {base + ".crt": cert.public_bytes(PEM)}
        if key is not None:
            made[base + ".key"] = key.private_bytes(PEM, ser.PrivateFormat.PKCS8,
                                                    ser.BestAvailableEncryption(passphrase.encode()))
    else:
        raise ValueError("Export as pem or pkcs12")
    for target, data in made.items():
        _write_file(target, data)
    return {"files": ",".join(made)}


# ---- changes ----
def create(attrs):
    """A finished certificate in one step: its own key signs it."""
    from openros_scep_issuer import generate
    name, usage = _name(attrs["name"]), attrs["usage"]
    if usage not in ("tls-server", "tls-client", "scep-ca"):
        raise ValueError("Use tls-server, tls-client or scep-ca")
    if attrs.keys() - {"name", "usage", "common-name", "subject-alt-name", "days-valid"}:
        raise ValueError("Leave out usage to make a template with these properties")
    common = attrs.get("common-name") or name
    if len(common) > 64:
        raise ValueError("Common Name exceeds 64 characters")
    days = net.number(attrs.get("days-valid", 365), 1, 3650)
    now = datetime.now(timezone.utc)
    whole = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])
    if usage == "scep-ca":
        if attrs.get("subject-alt-name") or name in PROTECTED or not common.isprintable():
            raise ValueError("Use a dedicated SCEP CA name with no alternate names")
        private, cert = generate(whole, now, days)
    else:
        private = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder().subject_name(whole).issuer_name(whole)
                .public_key(private.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=days))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName(alternatives(attrs.get("subject-alt-name") or common)), critical=False)
                .add_extension(x509.ExtendedKeyUsage([EXTENDED[usage]]), critical=False)
                .sign(private, hashes.SHA256()))
    with provider.locked("certs"):
        _vacant(crl.DB.load(), name)
        _store(name, cert, private)
        return next(row for row in _public(rows()) if row["name"] == name)


def add(attrs):
    """A template. It becomes a certificate when it is signed."""
    if attrs.get("usage"):
        return create(attrs)
    attrs = {key: value for key, value in attrs.items() if value != "" and key != "usage"}
    if attrs.keys() - EDITABLE - TRUST - {"name"}:
        raise ValueError("These properties belong to a signed certificate")
    with provider.locked("certs"), provider.locked("crl"):
        tables = crl.DB.load()
        name = _name(attrs.pop("name", "") or _free(tables, "cert1"))
        _vacant(tables, name)
        store = attrs.pop("trust-store", "all")
        row = _entry(tables, name, template=True, **{**TEMPLATE, **attrs, "trust-store": "" if store == "all" else store})
        check(row)
        _commit(tables)
        return {".id": row["key"], "name": name}


def edit(ref, attrs):
    with provider.locked("certs"), provider.locked("crl"):
        tables = crl.DB.load()
        row = _find(tables, ref)
        old = row["name"]
        changes = {key: value for key, value in attrs.items() if value != row.get(key, "" if key != "trusted" else False)}
        if not changes:
            return {".id": row[".id"]}
        if row.get("status") == "unreadable":
            raise ValueError("This certificate cannot be read")
        if not row.get("template") and changes.keys() - TRUST - {"name"}:
            raise ValueError("A signed certificate cannot be changed. Only its name and trust settings can")
        if changes.keys() - EDITABLE - TRUST - {"name"}:
            raise ValueError("Unknown certificate property")
        entry = _entry(tables, old)
        name = changes.pop("name", old)
        if name != old:
            if old in PROTECTED:
                raise ValueError("The router uses this certificate under its name")
            _vacant(tables, name)
            if not row.get("template"):
                unused(old)
        if changes.get("trust-store") == "all":
            changes["trust-store"] = ""
        _entry(tables, old, **changes)
        entry["name"] = name
        if entry.get("template"):
            entry.setdefault("days-valid", 365)
        check(entry)
        for other in tables[ENTRIES]:
            if other.get("ca") == old:
                other["ca"] = name
        moved = []
        try:
            if name != old and not row.get("template"):
                for source, target in zip(_files(old), _files(name)):
                    if source.exists():
                        source.rename(target)
                        moved.append((source, target))
            _commit(tables)
        except Exception:
            for source, target in moved:
                target.rename(source)
            raise
        return {".id": entry["key"]}


def remove(ref):
    with provider.locked("certs"), provider.locked("crl"):
        tables = crl.DB.load()
        row = _find(tables, ref)
        name = row["name"]
        if row["dynamic"]:
            raise ValueError("Unknown or protected certificate")
        if not row.get("template"):
            _release(tables, row)
        before = json.dumps(tables)
        tables[ENTRIES] = [entry for entry in tables[ENTRIES] if entry["name"] != name]
        tables[crl.ENROLLED] = [kept for kept in tables[crl.ENROLLED] if kept["key"] != row[".id"]]
        for entry in tables[ENTRIES]:
            if entry.get("ca") == name:
                del entry["ca"]
        if row.get("authority"):
            tables[crl.VERSIONS] = [saved for saved in tables[crl.VERSIONS] if saved["certificate"] != name]
        if json.dumps(tables) != before:
            _commit(tables)
        for path in _files(name):
            path.unlink(missing_ok=True)
        return {".id": row[".id"], "removed": True}


def _release(tables, row):
    """Check that nothing needs a certificate. The list that a CA signed itself goes away with it."""
    name, saved = row["name"], crl._version(tables, row["name"]) or {}
    path = crl._location(tables, name) if row.get("authority") and not saved.get("url") else None
    if path is None or not path.exists():
        return unused(name)
    data = storage._read(path, crl.LIMIT)
    path.unlink()
    try:
        unused(name)
    except ValueError:
        storage._write(path, data)
        raise


def revoke(ref, reason="cessation-of-operation"):
    """Put an issued certificate on the revocation list of its CA."""
    with provider.locked("certs"), provider.locked("crl"):
        tables = crl.DB.load()
        row = _find(tables, ref)
        if row.get("revoked"):
            raise ValueError("This certificate has already been revoked")
        ca = row.get("ca")
        if not ca:
            raise ValueError("This certificate was not issued by a CA on this router")
        signer(ca, "crl_sign")
        if not crl._location(tables, ca).exists() and not crl._version(tables, ca):
            crl._signed_list(tables, ca, "generate", {"certificate": ca, "days-valid": 30})
            tables = crl.DB.load()
        _entry(tables, row["name"], revoked=datetime.now(timezone.utc).replace(microsecond=0).isoformat())
        crl._signed_list(tables, ca, "revoke", {"serial-number": row["serial-number"], "reason": reason, "days-valid": 30})
        return {".id": row[".id"]}


def change(verb, attrs):
    attrs = dict(attrs)
    if verb == "add" and ".id" not in attrs:
        return add(attrs)
    if verb in ("add-acme", "add-scep", "acme-renew", "scep-renew"):
        import openros_enroll as enroll
        if verb == "add-acme" and attrs.keys() <= {"domain-names", "directory-url", "name", "eab-kid", "eab-key-b64"}:
            return enroll.add_acme(attrs.get("domain-names", ""), attrs.get("directory-url", ""), attrs.get("name", ""), attrs.get("eab-kid", ""),
                                   attrs.get("eab-key-b64", ""))
        if verb == "add-scep" and attrs.keys() <= {".id", "scep-url", "challenge-password", "name", "ca-identity", "refresh"}:
            return enroll.add_scep(attrs.get(".id", ""), attrs.get("scep-url", ""), attrs.get("challenge-password", ""),
                                   attrs.get("name", ""), attrs.get("ca-identity", ""), attrs.get("refresh", True))
        if attrs.keys() == {".id"}:
            return enroll.again(attrs[".id"], verb[:4])
        raise ValueError("Invalid certificate operation")
    if verb == "sign-certificate-request" and attrs.keys() <= {"file-name", "ca", "days-valid", "digest-algorithm"}:
        return sign_request(attrs.get("file-name", ""), attrs.get("ca", ""), int(attrs.get("days-valid", 365)), attrs.get("digest-algorithm", ""))
    ref = attrs.pop(".id", "") or attrs.pop("template", "")
    if verb == "import" and not ref and attrs.get("file-name"):
        return load(attrs["file-name"], attrs.get("passphrase", ""), attrs.get("name", ""), attrs.get("trusted", True),
                    attrs.get("trust-store", "all"), attrs.get("no-key-export", False))
    allowed = {"set": EDITABLE | TRUST | {"name"}, "remove": set(), "sign": {"ca", "ca-crl-host"},
               "issued-revoke": {"reason"}, "export-certificate": {"type", "export-passphrase", "file-name"},
               "create-certificate-request": {"key-passphrase", "challenge-password"}}.get(verb)
    if allowed is None or not ref or attrs.keys() - allowed:
        raise ValueError("Invalid certificate operation")
    if verb == "set":
        return edit(ref, attrs)
    if verb == "remove":
        return remove(ref)
    if verb == "sign":
        return sign(ref, attrs.get("ca", ""), attrs.get("ca-crl-host", "").split(","))
    if verb == "issued-revoke":
        return revoke(ref, attrs.get("reason") or "cessation-of-operation")
    if verb == "export-certificate":
        return export(ref, attrs.get("type") or "pem", attrs.get("export-passphrase", ""), attrs.get("file-name", ""))
    return request(ref, attrs.get("key-passphrase", ""), attrs.get("challenge-password", ""))
