# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Pinned, explicitly approved RSA client enrollment for a dedicated local SCEP CA."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import hashlib
import os
import re
import subprocess
import tempfile

from asn1crypto import cms, core, x509 as asn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU, NameOID

import openros_storage as storage
from openros_x509 import same_key, utc, valid_at

OID = "2.16.840.1.113733.1.9."
DER = ser.Encoding.DER


def generate(subject, now, days):
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    public = key.public_key()
    ca = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(public)
          .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
          .not_valid_after(now + timedelta(days=days))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(True, False, True, False, False, True, True, None, None), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
          .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public), critical=False)
          .sign(key, hashes.SHA256()))
    return key, ca


def authority(name):
    import openros_crl as crl
    root = crl.CERTS
    issuer = crl._name(name)
    certdata = crl._read(root / (issuer + ".crt"), 131072)
    ca = crl._single_pem(certdata, "CERTIFICATE", 131072, x509.load_der_x509_certificate)
    path = root / (issuer + ".key")
    if path.lstat().st_mode & 0o077:
        raise ValueError("Use a protected local signing key")
    key = ser.load_pem_private_key(crl._read(path, 32768), password=None)
    basic = crl._extension(ca, x509.BasicConstraints)
    usage = crl._extension(ca, x509.KeyUsage)
    if (not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 3072 or not same_key(ca, key)
            or ca.subject != ca.issuer or not valid_at(ca, datetime.now(timezone.utc))
            or not basic or not basic.ca or basic.path_length != 0
            or not usage or not (usage.key_cert_sign and usage.crl_sign and usage.digital_signature and usage.key_encipherment)
            or crl._extension(ca, x509.NameConstraints) or crl._extension(ca, x509.ExtendedKeyUsage)
            or ca.signature_hash_algorithm.name not in ("sha256", "sha384", "sha512")):
        raise ValueError("Select a dedicated local SCEP CA")
    ca.public_key().verify(ca.signature, ca.tbs_certificate_bytes, padding.PKCS1v15(), ca.signature_hash_algorithm)
    return ca, key


def _certset(leaf):
    return cms.ContentInfo({"content_type": "signed_data", "content": {
        "version": "v1", "digest_algorithms": [], "encap_content_info": {"content_type": "data"},
        "certificates": [asn.Certificate.load(leaf.public_bytes(DER))], "signer_infos": []}}).dump()


def next_ca(ca, key, successor):
    body = _certset(successor)
    return (pkcs7.PKCS7SignatureBuilder().set_data(body).add_signer(ca, key, hashes.SHA256())
            .sign(DER, [pkcs7.PKCS7Options.Binary]))


def _cms(args, data):
    cp = subprocess.run(["openssl", "cms", *args], input=data, timeout=5,
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if cp.returncode or not 1 <= len(cp.stdout) <= 65536:
        raise ValueError("Invalid SCEP envelope")
    return cp.stdout


def _open(data, name):
    from openros_crl import CERTS, _name
    # Only decrypt a signed request after the sender public key has been
    # matched against the independent ticket pin. No password prompts.
    envelope = cms.ContentInfo.load(data, strict=True)
    if envelope["content_type"].native != "enveloped_data":
        raise ValueError
    sealed = envelope["content"]["encrypted_content_info"]
    recipients = envelope["content"]["recipient_infos"]
    if (len(recipients) != 1 or recipients[0].name != "ktri"
            or recipients[0].chosen["key_encryption_algorithm"]["algorithm"].dotted != "1.2.840.113549.1.1.1"
            or sealed["content_type"].native != "data"
            or sealed["content_encryption_algorithm"]["algorithm"].native not in ("aes128_cbc", "aes256_cbc")):
        raise ValueError
    prefix = str(CERTS / _name(name))
    return _cms(["-decrypt", "-binary", "-inform", "DER", "-recip", prefix + ".crt",
                 "-inkey", prefix + ".key", "-passin", "pass:"], data)


def _wrap(cert, payload):
    with tempfile.TemporaryDirectory(dir="/run", prefix="scep-reply-") as folder:
        public = Path(folder) / "recipient.pem"
        storage._write(public, cert.public_bytes(ser.Encoding.PEM))
        return _cms(["-encrypt", "-binary", "-aes-256-cbc", "-outform", "DER", str(public)], payload)


class Poll(core.Sequence):
    _fields = [("issuer", asn.Name), ("subject", asn.Name)]


def _subject(cn):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", cn):
        raise ValueError("Enter the approved client Common Name")
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def inspect(config, ca, cert, fields, envelope, ticket):
    public = cert.public_key()
    subject = _subject(ticket["common-name"])
    if (not isinstance(public, rsa.RSAPublicKey) or not 2048 <= public.key_size <= 4096
            or public.public_numbers().e != 65537 or cert.subject != subject or cert.issuer != subject
            or not valid_at(cert, datetime.now(timezone.utc))
            or cert.signature_hash_algorithm.name not in ("sha256", "sha384", "sha512")):
        raise ValueError
    public.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
    data = _open(envelope, config["ca-certificate"])
    if fields["message-type"] == "20":
        poll = Poll.load(data, strict=True)
        if (poll["issuer"].native != asn.Name.load(ca.subject.public_bytes()).native
                or poll["subject"].native != asn.Name.load(subject.public_bytes()).native
                or fields["transaction-id"] != ticket.get("transaction-id")):
            raise ValueError
        return
    if fields["message-type"] != "19":
        raise ValueError
    csr = x509.load_der_x509_csr(data)
    if (not csr.is_signature_valid or csr.public_key().public_numbers() != public.public_numbers()
            or csr.subject != subject or csr.signature_hash_algorithm.name not in ("sha256", "sha384", "sha512")):
        raise ValueError
    for ext in csr.extensions:
        if isinstance(ext.value, x509.BasicConstraints) and not ext.value.ca:
            continue
        if isinstance(ext.value, x509.ExtendedKeyUsage) and list(ext.value) == [EKU.CLIENT_AUTH]:
            continue
        if (isinstance(ext.value, x509.KeyUsage) and ext.value.digital_signature
                and not any((ext.value.key_cert_sign, ext.value.crl_sign, ext.value.key_agreement, ext.value.data_encipherment,
                             ext.value.content_commitment))):
            continue
        raise ValueError("Requested extension outside the approved client profile")
    fields.update({"identity-source": "verified PKCS#10 and ticket key pin", "csr-sha256": hashlib.sha256(data).hexdigest()})


def issue(config, ca, key, cert, ticket):
    now = datetime.now(timezone.utc)
    expires = min(utc(ca, "not_valid_after"), now + timedelta(days=config.get("days-valid", 30)))
    if expires - now < timedelta(minutes=5):
        raise ValueError("Issuer expires too soon")
    return (x509.CertificateBuilder().subject_name(_subject(ticket["common-name"])).issuer_name(ca.subject)
            .public_key(cert.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(max(utc(ca, "not_valid_before"), now - timedelta(minutes=1))).not_valid_after(expires)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, None, None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([EKU.CLIENT_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(cert.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False)
            .sign(key, hashes.SHA256()))


def reply(ca, key, cert, fields, leaf=None, refused=None):
    """The answer to a request: the certificate, that it waits, or the number of a reason why there is none."""
    payload = _wrap(cert, _certset(leaf)) if leaf is not None else b""
    authority_der = asn.Certificate.load(ca.public_bytes(DER))
    attrs = cms.CMSAttributes([
        cms.CMSAttribute({"type": "content_type", "values": ["data"]}),
        cms.CMSAttribute({"type": "message_digest", "values": [hashlib.sha256(payload).digest()]}),
        cms.CMSAttribute({"type": OID + "2", "values": [core.PrintableString("3")]}),
        cms.CMSAttribute({"type": OID + "3", "values": [core.PrintableString("0" if leaf else "3" if refused is None else "2")]}),
        *([cms.CMSAttribute({"type": OID + "4", "values": [core.PrintableString(str(refused))]})] if refused is not None else []),
        cms.CMSAttribute({"type": OID + "7", "values": [core.PrintableString(fields["transaction-id"])]}),
        cms.CMSAttribute({"type": OID + "5", "values": [core.OctetString(os.urandom(16))]}),
        cms.CMSAttribute({"type": OID + "6", "values": [core.OctetString(bytes.fromhex(fields["sender-nonce"]))]})])
    signature = key.sign(attrs.dump(), padding.PKCS1v15(), hashes.SHA256())
    signer = cms.SignerInfo({"version": "v1", "sid": {"issuer_and_serial_number": {
        "issuer": authority_der.issuer, "serial_number": ca.serial_number}},
        "digest_algorithm": {"algorithm": "sha256"}, "signed_attrs": attrs,
        "signature_algorithm": {"algorithm": "rsassa_pkcs1v15"}, "signature": signature})
    content = {"content_type": "data"}
    if payload:
        content["content"] = payload
    return cms.ContentInfo({"content_type": "signed_data", "content": {
        "version": "v1", "digest_algorithms": [{"algorithm": "sha256"}], "encap_content_info": content,
        "certificates": [authority_der], "signer_infos": [signer]}}).dump()
