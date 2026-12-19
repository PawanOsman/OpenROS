# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Store passphrase-protected OpenSSH client identities without accepting passphrases."""
import base64
import hashlib
from io import BytesIO
import os
from pathlib import Path
import stat
import textwrap

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

import openros_provider as provider
import openros_storage as storage

BASE = "user/ssh-keys/private"
DIR = Path("/etc/openros/client-keys")
SCHEMAS = {BASE: ("add set remove import-key export-public-key", "*name *~encrypted-key !user !info !key-type !bits !cipher !kdf-rounds !public-key !fingerprint !identity-file")}
SECRET_FIELDS = {BASE: {"encrypted-key"}}
HINTS = {BASE: "Import a passphrase-protected OpenSSH Ed25519, ECDSA or RSA client identity. The local administrator can select the identity file in OpenSSH. Only the outer envelope and public key are checked here. Never enter a passphrase."}
BEGIN = "-----BEGIN OPENSSH PRIVATE KEY-----"
END = "-----END OPENSSH PRIVATE KEY-----"
LIMIT = 16384


def _take(reader, n):
    blob = reader.read(n)
    if n > LIMIT or len(blob) != n:
        raise ValueError("Truncated OpenSSH identity")
    return blob


def _number(reader):
    return int.from_bytes(_take(reader, 4), "big")


def _string(reader):
    return _take(reader, _number(reader))


def _armor(value):
    line = value.strip().removeprefix(BEGIN).removesuffix(END)
    raw = base64.b64decode("".join(line.split()), validate=True)
    return (BEGIN + "\n" + "\n".join(textwrap.wrap(base64.b64encode(raw).decode(), 70)) + "\n" + END + "\n").encode()


def inspect_identity(name, data):
    provider.label(name)
    if len(data) > LIMIT or _armor(data.decode("ascii")) != data:
        raise ValueError("Use a canonical encrypted OpenSSH key")
    stream = BytesIO(base64.b64decode(b"".join(data.splitlines()[1:-1]), validate=True))
    magic = b"openssh-key-v1\0"
    if _take(stream,len(magic))!=magic:
        raise ValueError("Expected an OpenSSH identity")
    cipher = _string(stream)
    if cipher not in (b"aes256-ctr",b"aes256-gcm@openssh.com") or _string(stream)!=b"bcrypt":
        raise ValueError("Use an encrypted OpenSSH bcrypt identity with AES-256 CTR or GCM")
    params = BytesIO(_string(stream))
    salt, rounds = _string(params), _number(params)
    if (len(salt) != 16 or not 1 <= rounds <= 10000 or params.read(1)
            or _number(stream) != 1):
        raise ValueError("Use one identity with valid OpenSSH encryption parameters")
    public, private = _string(stream), _string(stream)
    if cipher==b"aes256-gcm@openssh.com":
        _take(stream,16)
    if stream.read(1) or len(private) < 64 or len(private) % 16:
        raise ValueError("Invalid OpenSSH encrypted data")
    kind = _string(BytesIO(public))
    if kind not in (b"ssh-ed25519", b"ssh-rsa", b"ecdsa-sha2-nistp256", b"ecdsa-sha2-nistp384", b"ecdsa-sha2-nistp521"):
        raise ValueError("Select an Ed25519, NIST ECDSA or RSA key")
    key = serialization.load_ssh_public_key(kind + b" " + base64.b64encode(public))
    if isinstance(key, ed25519.Ed25519PublicKey):
        bits = 256
    elif isinstance(key, ec.EllipticCurvePublicKey):
        bits = key.key_size
    elif isinstance(key, rsa.RSAPublicKey) and key.key_size >= 3072:
        bits = key.key_size
    else:
        raise ValueError("RSA identities require at least 3072 bits")
    digest = hashlib.sha256(public).digest()
    return {".id": "*" + hashlib.sha256(name.encode() + digest).hexdigest()[:12].upper(), "user": "root",
            "name": name, "info": "encrypted client identity", "key-type": kind.decode(), "bits": bits,
            "cipher":cipher.decode(), "kdf-rounds":rounds,
            "public-key": kind.decode() + " " + base64.b64encode(public).decode(),
            "fingerprint": "SHA256:" + base64.b64encode(digest).decode().rstrip("="),
            "identity-file": str(DIR / (name + ".key"))}


def _list():
    if not DIR.exists() and not DIR.is_symlink():
        return []
    st = DIR.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o077 or st.st_uid:
        raise ValueError("Untrusted SSH client-key directory")
    rows = []
    for path in sorted(DIR.glob("*.key")):
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_uid or st.st_nlink != 1:
            raise ValueError("Untrusted SSH identity file")
        rows.append(inspect_identity(path.stem, storage._read(path, LIMIT)))
    return rows


def read(path):
    with provider.locked("ssh-client-keys"):
        return _list()


def change(path, verb, attrs):
    with provider.locked("ssh-client-keys"):
        rows = _list()
        if verb in ("export-public-key","set"):
            current = next((r for r in rows if r[".id"]==attrs.get(".id")),None)
            if not current:
                raise ValueError("Select an existing identity")
            if verb=="export-public-key" and set(attrs)=={".id"}:
                return {k:current[k] for k in (".id","name","public-key","fingerprint")}
            if verb!="set" or set(attrs)-{".id","name","encrypted-key"}:
                raise ValueError("Edit the key name or supply a replacement encrypted key")
            name = attrs.get("name",current["name"])
            old = Path(current["identity-file"])
            if name!=current["name"] and "encrypted-key" in attrs:
                raise ValueError("Rename and rotate an identity in separate operations")
            raw = _armor(attrs["encrypted-key"]) if "encrypted-key" in attrs else storage._read(old,LIMIT)
            item = inspect_identity(name,raw)
            if any(r is not current and r["fingerprint"]==item["fingerprint"] for r in rows):
                raise ValueError("This identity is already stored")
            if name!=current["name"]:
                target = Path(item["identity-file"])
                if target.is_symlink() or target.exists():
                    raise ValueError("Choose an unused name")
                old.rename(target)
                storage._flush(DIR)
            else:
                storage._write(old,raw)
            return item
        if verb in ("add", "import-key") and set(attrs) == {"name", "encrypted-key"}:
            raw = _armor(attrs["encrypted-key"])
            item = inspect_identity(attrs["name"], raw)
            if len(rows) >= 32 or any(r["name"] == item["name"] or r["fingerprint"] == item["fingerprint"] for r in rows):
                raise ValueError("Use a new identity and name. Up to 32 identities")
            DIR.mkdir(mode=0o700, exist_ok=True)
            file = Path(item["identity-file"])
            if file.exists() or file.is_symlink():
                raise ValueError("Identity already exists")
            storage._write(file, raw)
            return item
        if verb == "remove" and set(attrs) == {".id"}:
            matches = [r for r in rows if r[".id"] == attrs[".id"]]
            if len(matches) == 1:
                os.unlink(matches[0]["identity-file"])
                storage._flush(DIR)
                return {".id": attrs[".id"], "removed": True}
        raise ValueError("Select an existing key or supply a name and encrypted identity")
