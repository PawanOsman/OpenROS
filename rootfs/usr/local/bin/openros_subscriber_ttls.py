# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Explicit EAP-TTLS policy for the private FreeRADIUS 3 service."""
from datetime import datetime, timezone
from pathlib import Path
import re
import stat

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU
from cryptography.hazmat.primitives import serialization as ser

import openros_storage as storage
from openros_x509 import same_key, valid_at


def credential(name):
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}", name) or name in ("api", "web"):
        raise ValueError("Choose a dedicated TLS server certificate")
    base = Path("/etc/openros/certs")
    files = [base / (name + suffix) for suffix in (".crt", ".key")]
    if base.is_symlink():
        raise ValueError("Unexpected certificate directory")
    for path in files:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_nlink != 1 or st.st_mode & (0o077 if path.suffix == ".key" else 0o022):
            raise ValueError("Unsafe managed EAP credential")
    chain = x509.load_pem_x509_certificates(storage._read(files[0], 131072))
    key = ser.load_pem_private_key(storage._read(files[1], 32768), password=None)
    if not 1 <= len(chain) <= 4 or any(not valid_at(c, datetime.now(timezone.utc)) for c in chain):
        raise ValueError("Choose a currently valid EAP certificate chain")
    leaf = chain[0]
    try:
        if (not same_key(leaf, key) or leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                or EKU.SERVER_AUTH not in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                or not leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)):
            raise ValueError("Use a matching serverAuth leaf with a DNS SAN")
    except x509.ExtensionNotFound:
        raise ValueError("EAP requires a dedicated server certificate with explicit constraints") from None
    return {"ttls.crt": b"".join(cert.public_bytes(ser.Encoding.PEM) for cert in chain),
            "ttls.key": key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())}


def modules(folder):
    return f"""    files openros_inner {{
        filename = {folder}/authorize-inner
    }}
    eap {{
        default_eap_type = ttls
        timer_expire = 60
        ignore_unknown_eap_types = no
        max_sessions = 128
        tls-config openros-tls {{
            private_key_file = {folder}/ttls.key
            certificate_file = {folder}/ttls.crt
            auto_chain = no
            tls_min_version = "1.2"
            tls_max_version = "1.2"
            cipher_list = "ECDHE+AESGCM:ECDHE+CHACHA20"
            fragment_size = 1024
            include_length = yes
            cache {{
                enable = no
            }}
        }}
        ttls {{
            tls = openros-tls
            copy_request_to_tunnel = no
            use_tunneled_reply = yes
            virtual_server = "openros-inner"
        }}
    }}"""


DISPATCH = """        if (&EAP-Message) {
            if (&User-Password || &CHAP-Password) {
                reject
            }
            eap
            return
        }"""

AUTH = """        Auth-Type eap {
            eap
        }"""

REJECT = """    post-auth {
        Post-Auth-Type REJECT {
            if (&EAP-Message) {
                eap
            }
        }
    }"""


def inner(guard):
    # The NAS-supplied caller takes precedence over AVPs from the client.
    # Keep the identity used by NAS accounting and the authenticated name
    # identical. A tunneled packet never recursively invokes EAP.
    return """server openros-inner {
    authorize {
        if (!&User-Name || !&outer.request:User-Name || &User-Name != &outer.request:User-Name || &EAP-Message) {
            reject
        }
        if ((&User-Password && &CHAP-Password) || (!&User-Password && !&CHAP-Password)) {
            reject
        }
        update request {
            Calling-Station-Id !* ANY
        }
        if (&outer.request:Calling-Station-Id) {
            update request {
                Calling-Station-Id := &outer.request:Calling-Station-Id
            }
        }
        chap
        openros_inner
        if (!&control:Cleartext-Password) {
            reject
        }
""" + guard + """
        expiration
        logintime
        pap
    }
    authenticate {
        Auth-Type PAP {
            pap
        }
        Auth-Type CHAP {
            chap
        }
    }
}"""
