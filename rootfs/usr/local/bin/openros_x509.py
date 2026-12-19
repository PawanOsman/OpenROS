# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Shared certificate policy helpers for distribution versions of cryptography."""
from datetime import timezone


def utc(obj, field):
    # Older cryptography reports naive UTC dates. Newer releases expose aware
    # values directly. next_update may be absent on a CRL.
    try:
        return getattr(obj, field + "_utc")
    except AttributeError:
        value = getattr(obj, field)
        return None if value is None else value.replace(tzinfo=timezone.utc)


def valid_at(cert, when):
    return utc(cert, "not_valid_before") <= when < utc(cert, "not_valid_after")


def key_description(cert):
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448, dsa
    key = cert.public_key()
    if isinstance(key, ec.EllipticCurvePublicKey):
        return key.curve.name
    if hasattr(cert, "public_key_algorithm_oid"):
        return cert.public_key_algorithm_oid.dotted_string
    for kind, oid in ((rsa.RSAPublicKey, "1.2.840.113549.1.1.1"), (ed25519.Ed25519PublicKey, "1.3.101.112"),
                      (ed448.Ed448PublicKey, "1.3.101.113"), (dsa.DSAPublicKey, "1.2.840.10040.4.1")):
        if isinstance(key, kind):
            return oid
    return "unknown"


def same_key(certificate, private):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    encoding = (Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return certificate.public_key().public_bytes(*encoding) == private.public_key().public_bytes(*encoding)
