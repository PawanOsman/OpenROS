# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Local account, certificate, SSH and bounded change history providers."""
from base64 import b64decode, b64encode
from datetime import datetime, timedelta, timezone
import fcntl
import grp
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import time

import openros_network as net
import openros_storage as storage

CERTS = Path("/etc/openros/certs")
HISTORY = Path("/run/openros-history.json")
SCHEMAS = {
    "certificate": ("add remove", "*name common-name subject-alt-name #days-valid usage !issuer !invalid-before "
                    "!invalid-after !fingerprint !key-type !serial-number !expires-after !status !dynamic"),
    "certificate/built-in": ("", "!name !common-name !issuer !invalid-after !fingerprint !key-type !serial-number"),
    "user/group": ("", "!name !gid !members"),
    "user/active": ("", "!name !via !when !address"),
    "user/ssh-keys": ("", "!user !key-type !fingerprint"),
    "ip/ssh": ("", "!port !password-authentication !public-key-authentication !root-login !forwarding-enabled "
               "!max-auth-tries !host-key-type"),
    "system/history": ("", "!time !menu !action !via !undoable"),
}
SINGLE = {"ip/ssh"}
HINTS = {
    "certificate": "Create a self-signed TLS client or server certificate with DNS or IP SANs. Use scep-ca for a separate RSA enrollment authority with no SAN. Keep its key private. Web and API certificates are protected from removal.",
    "certificate/built-in": "Trust anchors from the Linux system certificate bundle.",
    "user/group": "Local Linux groups and members, including primary group membership.",
    "user/active": "Local system login records from utmp. Management protocol sessions are separate.",
    "ip/ssh": "OpenSSH server settings on this router. Listener status is available in IP Services.",
    "system/history": "Last 256 successful OpenROS menu changes this boot. Values and command text are never recorded. Safe Mode rollback is separate.",
}


def _key(name):
    return "*" + hashlib.sha256(name.encode()).hexdigest()[:12].upper()


def _describe(cert, name, *, protected=False):
    from cryptography.hazmat.primitives import hashes
    from cryptography import x509
    now = datetime.now(timezone.utc)
    def cn(subject):
        values = subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        return values[0].value if values else subject.rfc4514_string()
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = ["DNS:" + s for s in san.get_values_for_type(x509.DNSName)]
        names += ["IP:" + str(a) for a in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        names = []
    from openros_x509 import utc, key_description
    from cryptography.x509.oid import ExtendedKeyUsageOID
    try:
        extensions = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        usage = ",".join(k for k, oid in (("tls-client", ExtendedKeyUsageOID.CLIENT_AUTH),
                                           ("tls-server", ExtendedKeyUsageOID.SERVER_AUTH)) if oid in extensions)
    except x509.ExtensionNotFound:
        usage = ""
        if not protected:
            try:
                basic = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
                purpose = cert.extensions.get_extension_for_class(x509.KeyUsage).value
                if basic.ca and basic.path_length == 0 and purpose.key_cert_sign and purpose.key_encipherment:
                    usage = "scep-ca"
            except x509.ExtensionNotFound:
                pass
    start, end = utc(cert, "not_valid_before"), utc(cert, "not_valid_after")
    return {".id": _key(name), "name": name, "common-name": cn(cert.subject), "issuer": cn(cert.issuer),
            "subject-alt-name": ",".join(names), "serial-number": format(cert.serial_number, "X"),
            "invalid-before": start.isoformat(), "invalid-after": end.isoformat(), "days-valid": (end-start).days,
            "key-type": key_description(cert), "usage": usage,
            "fingerprint": cert.fingerprint(hashes.SHA256()).hex(":"),
            "expires-after": max(0, int((end-now).total_seconds())),
            "status": "expired" if now > end else "not yet valid" if now < start else "valid dates",
            "dynamic": protected}


def _certs(builtin=False):
    from cryptography import x509
    if builtin:
        bundle = Path("/etc/ssl/certs/ca-certificates.crt")
        if not bundle.is_file():
            return []
        return [_describe(cert, "ca-" + str(i), protected=True)
                for i, cert in enumerate(x509.load_pem_x509_certificates(bundle.read_bytes()))]
    rows = []
    for file in sorted(CERTS.glob("*.crt")):
        if not re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}", file.stem):
            continue
        try:
            cert = x509.load_pem_x509_certificate(storage._read(file, 131072))
            rows.append(_describe(cert, file.stem, protected=file.stem in ("web", "api")))
        except (OSError, ValueError):
            rows.append({".id": _key(file.stem), "name": file.stem, "status": "unreadable", "dynamic": True})
    return rows


def _alternative(text):
    from cryptography import x509
    kind, sep, value = text.strip().partition(":")
    if not sep or kind.upper() not in ("DNS", "IP"):
        value = text.strip()
        try:
            kind = "IP"
            ipaddress.ip_address(value)
        except ValueError:
            kind = "DNS"
    if kind.upper() == "IP":
        if "%" in value:
            raise ValueError("Expected an unscoped IP address")
        return x509.IPAddress(ipaddress.ip_address(value))
    if len(value) > 253 or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part)
                                   for part in value.split(".")):
        raise ValueError("Expected a valid DNS name")
    return x509.DNSName(value)


def _create(opts):
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec
    name = opts["name"]
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}", name):
        raise ValueError("Expected a simple certificate name")
    cn = opts.get("common-name") or name
    if len(cn) > 64:
        raise ValueError("Common Name exceeds 64 characters")
    usage = opts.get("usage", "tls-server")
    alt = [] if usage == "scep-ca" else [_alternative(s) for s in (opts.get("subject-alt-name") or cn).split(",")]
    if len(alt) > 16:
        raise ValueError("At most 16 alternative names are allowed")
    purposes = {"tls-client": ExtendedKeyUsageOID.CLIENT_AUTH, "tls-server": ExtendedKeyUsageOID.SERVER_AUTH}
    if usage not in purposes and usage != "scep-ca":
        raise ValueError("Use tls-server, tls-client or scep-ca")
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])
    days = net.number(opts.get("days-valid", 365), 1, 3650)
    now = datetime.now(timezone.utc)
    if usage == "scep-ca":
        from openros_scep_issuer import generate
        if opts.get("subject-alt-name") or name in ("web", "api") or not cn.isprintable():
            raise ValueError("Use a dedicated SCEP CA name with no alternate names")
        private, cert = generate(subject, now, days)
    else:
        private = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(private.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=days))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName(alt), critical=False)
                .add_extension(x509.ExtendedKeyUsage([purposes[usage]]), critical=False)
                .sign(private, hashes.SHA256()))
    public = _describe(cert, name, protected=name in ("web", "api"))
    CERTS.mkdir(mode=0o700, parents=True, exist_ok=True)
    keyfile, crtfile = CERTS/(name+".key"), CERTS/(name+".crt")
    if any(p.exists() or p.is_symlink() for p in (keyfile, crtfile)):
        raise ValueError("Certificate or key exists")
    storage._write(keyfile, private.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    try:
        storage._write(crtfile, cert.public_bytes(ser.Encoding.PEM))
    except Exception:
        keyfile.unlink(missing_ok=True)
        raise
    return public


def change(path, verb, attrs):
    if path != "certificate":
        raise ValueError("Read-only administration view")
    with Path("/run/openros-certs.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if verb == "add" and ".id" not in attrs:
            return _create(attrs)
        if verb == "remove" and set(attrs) == {".id"}:
            row = next((r for r in _certs() if r[".id"] == attrs[".id"]), None)
            if not row or row["dynamic"]:
                raise ValueError("Unknown or protected certificate")
            from openros_reverse import check_certificate as check_reverse
            from openros_ovpn import check_certificate as check_ovpn
            check_reverse(row["name"])
            check_ovpn(row["name"])
            from openros_ppp_tunnels import check_certificate as check_ppp_tunnels
            check_ppp_tunnels(row["name"])
            from openros_keymat import check_certificate as check_keymat
            check_keymat(row["name"])
            from openros_webcache import check_certificate as check_webcache
            check_webcache(row["name"])
            from openros_scep import check_certificate as check_scep
            check_scep(row["name"])
            from openros_radius import check_certificate as check_radius
            check_radius(row["name"])
            import openros_crl
            if row["name"] in openros_crl._names(openros_crl.DB.load()):
                raise ValueError("Remove the issuer's CRL before removing this CA")
            cert, key = (CERTS / (row["name"] + ext) for ext in (".crt", ".key"))
            cert.unlink()
            key.unlink(missing_ok=True)
            return {".id": row[".id"]}
        raise ValueError("Invalid certificate operation")


def _ssh_keys():
    try:
        data = storage._read(Path("/etc/openros/authorized_keys")).decode("utf-8", "replace")
    except FileNotFoundError:
        return []
    result = []
    for line in data.splitlines():
        if line.lstrip().startswith("#"):
            continue
        parts = line.split()
        for index, part in enumerate(parts[:-1]):
            if not part.startswith(("ssh-", "ecdsa-", "sk-")):
                continue
            try:
                raw = b64decode(parts[index+1], validate=True)
            except ValueError:
                continue
            if raw[4:4 + len(part)] == part.encode():
                digest = b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
                result.append({"user": "OpenROS", "key-type": part, "fingerprint": "SHA256:" + digest})
                break
    return result


def _ssh():
    cp = subprocess.run(["/usr/sbin/sshd", "-T"], capture_output=True, text=True, timeout=5)
    if cp.returncode:
        raise ValueError("Effective OpenSSH settings unavailable")
    props = dict(line.split(" ", 1) for line in cp.stdout.splitlines() if " " in line)
    keys = {"port": "port", "password-authentication": "passwordauthentication",
            "public-key-authentication": "pubkeyauthentication", "root-login": "permitrootlogin",
            "forwarding-enabled": "allowtcpforwarding", "max-auth-tries": "maxauthtries",
            "host-key-type": "hostkeyalgorithms"}
    return {k: props.get(v, "") for k,v in keys.items()}


def record(path, action, via):
    # Only callers with a resolved registry entry and an advertised action
    # may append an event. Never log arguments, selectors, errors or secrets.
    try:
        with Path("/run/openros-menu-history.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            rows = json.loads(HISTORY.read_text()) if HISTORY.exists() else []
            rows.append({".id": "*" + os.urandom(6).hex().upper(), "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                         "menu": path, "action": action, "via": via, "undoable": False})
            net.atomic(HISTORY, json.dumps(rows[-256:]))
    except (OSError, ValueError):
        pass


def read(path):
    if path in ("certificate", "certificate/built-in"):
        return _certs(path.endswith("/built-in"))
    if path == "ip/ssh":
        return [_ssh()]
    if path == "system/history":
        return list(reversed(json.loads(HISTORY.read_text()))) if HISTORY.exists() else []
    if path == "user/ssh-keys":
        return _ssh_keys()
    if path == "user/group":
        users = pwd.getpwall()
        return [{"name": g.gr_name, "gid": g.gr_gid,
                 "members": ",".join(sorted(set(g.gr_mem) | {u.pw_name for u in users if u.pw_gid == g.gr_gid}))}
                for g in grp.getgrall()]
    if path == "user/active":
        cp = subprocess.run(["who"], capture_output=True, text=True, timeout=5, check=True)
        return [{"name": p[0], "via": p[1], "when": " ".join(p[2:4]), "address": p[4].strip("()") if len(p)>4 else ""}
                for line in cp.stdout.splitlines() if len(p:=line.split()) >= 4]
    raise ValueError("Unknown administration view")
