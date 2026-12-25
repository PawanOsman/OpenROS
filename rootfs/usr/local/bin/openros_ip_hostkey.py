# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The host key of the SSH server: make a new one, copy it to the file store or take one from there."""
import subprocess
from pathlib import Path

import openros_network as net
import openros_provider as provider

DIRECTORY = Path("/etc/ssh")
KINDS = ("ed25519", "rsa")


def _path(kind):
    return DIRECTORY / f"ssh_host_{kind}_key"


def current():
    """Kind and size of each host key the server offers. Size is empty for a kind that has only one."""
    from cryptography.hazmat.primitives.serialization import load_ssh_public_key
    result = {}
    for kind in KINDS:
        try:
            key = load_ssh_public_key(_path(kind).with_suffix(".pub").read_bytes())
        except (OSError, ValueError):
            continue
        result[kind] = str(getattr(key, "key_size", ""))
    return result


def _kind(key):
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return "ed25519"
    if isinstance(key, rsa.RSAPrivateKey) and 2048 <= key.key_size <= 8192:
        return "rsa"
    raise ValueError("Use an Ed25519 key or an RSA key of 2048 to 8192 bits")


def _install(key):
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
    target = _path(_kind(key))
    private = key.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption())
    public = key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
    net.atomic(target, private.decode())
    net.atomic(target.with_suffix(".pub"), public.decode() + "\n")
    target.with_suffix(".pub").chmod(0o644)


def _reload():
    # The listener reads its keys again. Open sessions are processes of their own and stay.
    subprocess.run(["pkill", "-HUP", "-x", "sshd"], capture_output=True, timeout=5)


def regenerate():
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
    import openros_listeners
    chosen = openros_listeners.settings()["ssh"]
    with provider.locked("ssh-host-key"):
        kinds = {chosen.get("host-key-type", "ed25519"): "", **current()}
        for kind, size in kinds.items():
            _install(ed25519.Ed25519PrivateKey.generate() if kind == "ed25519" else rsa.generate_private_key(
                public_exponent=65537, key_size=int(chosen.get("host-key-size") or size or 2048)))
        _reload()


def export(prefix, passphrase, save):
    """save(name, contents) puts a file into the file store."""
    from cryptography.hazmat.primitives import serialization as s
    if not prefix:
        raise ValueError("Enter a prefix for the names of the files")
    lock = s.BestAvailableEncryption(passphrase.encode()) if passphrase else s.NoEncryption()
    with provider.locked("ssh-host-key"):
        keys = {kind: s.load_ssh_private_key(_path(kind).read_bytes(), None) for kind in current()}
    if not keys:
        raise ValueError("The SSH server has no host key yet")
    for kind, key in keys.items():
        save(f"{prefix}_{kind}.pem", key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, lock).decode())
        save(f"{prefix}_{kind}_pub.pem",
             key.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo).decode())


def replace(contents, passphrase):
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization as s
    data = contents.encode()
    load = s.load_ssh_private_key if b"BEGIN OPENSSH PRIVATE KEY" in data else s.load_pem_private_key
    try:
        key = load(data, passphrase.encode() or None)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise ValueError("This file has no private key that opens with this passphrase") from None
    with provider.locked("ssh-host-key"):
        _install(key)
        _reload()
