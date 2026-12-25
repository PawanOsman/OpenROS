# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""EAP for the private FreeRADIUS 3 service: MSCHAPv2 as it is, or inside of TTLS and PEAP, and TLS with user certificates."""
from datetime import datetime, timezone
from pathlib import Path
import re
import stat

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU
from cryptography.hazmat.primitives import serialization as ser

import openros_storage as storage
from openros_subscriber import TYPES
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
        if not same_key(leaf, key) or EKU.SERVER_AUTH not in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            raise ValueError("Use a certificate with its key and the key usage tls-server")
    except x509.ExtensionNotFound:
        raise ValueError("EAP needs a certificate with the key usage tls-server") from None
    return {"ttls.crt": b"".join(cert.public_bytes(ser.Encoding.PEM) for cert in chain),
            "ttls.key": key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())}


def modules(folder, certificate, clients):
    """EAP. certificate: there is one for the server, which the methods with a tunnel need. clients: there is a CA for the
    certificates of users."""
    tls = f"""            private_key_file = {folder}/ttls.key
            certificate_file = {folder}/ttls.crt
            auto_chain = no
            tls_min_version = "1.2"
            tls_max_version = "1.2"
            cipher_list = "ECDHE+AESGCM:ECDHE+CHACHA20"
            fragment_size = 1024
            include_length = yes
            cache {{
                enable = no
            }}"""
    result = f"""    files openros_eap {{
        filename = {folder}/authorize-eap
    }}
    files openros_accept {{
        postauth_usersfile = {folder}/accept
    }}
    files openros_ttls {{
        filename = {folder}/authorize-ttls
    }}
    files openros_peap {{
        filename = {folder}/authorize-peap
    }}
    eap openros_tunneled {{
        default_eap_type = mschapv2
        timer_expire = 60
        ignore_unknown_eap_types = no
        max_sessions = 128
        mschapv2 {{
        }}
    }}
    eap {{
        default_eap_type = {"peap" if certificate else "mschapv2"}
        timer_expire = 60
        ignore_unknown_eap_types = no
        max_sessions = 128
        mschapv2 {{
        }}
"""
    if certificate:
        result += f"""        tls-config openros-tls {{
{tls}
        }}
        ttls {{
            tls = openros-tls
            copy_request_to_tunnel = no
            use_tunneled_reply = yes
            virtual_server = "openros-ttls"
        }}
        peap {{
            tls = openros-tls
            default_eap_type = mschapv2
            copy_request_to_tunnel = no
            use_tunneled_reply = yes
            virtual_server = "openros-peap"
        }}
"""
    if certificate and clients:
        result += f"""        tls-config openros-users {{
{tls}
            ca_file = {folder}/users.pem
            check_cert_cn = "%{{User-Name}}"
        }}
        tls {{
            tls = openros-users
        }}
"""
    return result + "    }"


# The method that a packet speaks is the fifth byte of its EAP message.
SPOKEN = '"%{hex:&EAP-Message[0]}" =~ /^02.{6}'
WHOLE = SPOKEN + "(0d|1a)/"
LIMITS = ("Session-Timeout", "Idle-Timeout", "Mikrotik-Rate-Limit",
          *(f"Mikrotik-{way}-Limit{high}" for way in ("Recv", "Xmit", "Total") for high in ("", "-Gigawords")))


def dispatch(certificate, clients, guard):
    """A user gets the methods of its group only. Inside a tunnel the user is checked once more."""
    missing = (["eap-ttls", "eap-peap"] if not certificate else []) + (["eap-tls"] if not certificate or not clients else [])
    lines = ["if (&EAP-Message) {", "    if (&User-Password || &CHAP-Password || &MS-CHAP-Challenge) {", "        reject", "    }",
             "    openros_eap"]
    if missing:
        lines += ["    update control {", *(f"        {TYPES[name][1]} !* ANY" for name in missing), "    }"]
    marks = [mark for _, mark in TYPES.values()]
    lines += [f"    if ({' && '.join('!&control:' + mark for mark in marks)}) {{", "        reject", "    }",
              f"    if ({SPOKEN}01/) {{"]
    for at, name in enumerate(("eap-peap", "eap-ttls", "eap-mschap2", "eap-tls")):
        code, mark = TYPES[name]
        lines += [f"        {'els' if at else ''}if (&control:{mark}) {{", "            update control {",
                  f"                EAP-Type := {int(code, 16)}", "            }", "        }"]
    lines.append("    }")
    for code, mark in TYPES.values():
        lines += [f"    if ({SPOKEN}{code}/ && !&control:{mark}) {{", "        reject", "    }"]
    lines += [f"    if ({WHOLE}) {{", *("    " + line[4:] for line in guard.splitlines()), "        expiration", "        logintime",
              "    }", "    eap", "    return", "}"]
    return "\n".join("        " + line for line in lines)


ONE_TIME = """        if (&control:TOTP-Secret) {
            if (!(&User-Password =~ /^(.+)([0-9]{6})$/)) {
                reject
            }
            update request {
                TOTP-Password := "%{2}"
                User-Password := "%{1}"
            }
            totp.authenticate
            if (!ok) {
                reject
            }
        }"""

CREDENTIALS = ("User-Password", "CHAP-Password", "MS-CHAP-Challenge")
# Two different credentials in one request could be checked against different rules.
SINGLE = " || ".join(f"(&{first} && &{second})" for at, first in enumerate(CREDENTIALS) for second in CREDENTIALS[at + 1:])

AUTH = """        Auth-Type PAP {
            pap
        }
        Auth-Type CHAP {
            chap
        }
        Auth-Type MS-CHAP {
            mschap
        }"""

POST = f"""        if (&EAP-Message && {WHOLE}) {{
            openros_accept
        }}
        Post-Auth-Type Challenge {{
            update reply {{
{chr(10).join("                " + name + " !* ANY" for name in LIMITS)}
            }}
        }}"""

# A refusal carries nothing but the end of the EAP conversation.
KEEP = """            if (&reply:EAP-Message) {
                update control {
                    Tmp-Octets-0 := &reply:EAP-Message
                }
            }"""
REJECT = """            if (&control:Tmp-Octets-0) {
                update reply {
                    EAP-Message := &control:Tmp-Octets-0
                }
            }
            elsif (&EAP-Message) {
                eap
            }"""


def tunnel(kind, guard):
    """The user inside a tunnel. The caller that the NAS reports counts, not what the client says of itself. The name must
    be the one outside, which accounting uses, unless the outer one belongs to a group that is only for that."""
    peap = kind == "peap"
    wrong = "!&EAP-Message" if peap else f"&EAP-Message || !({' || '.join('&' + name for name in CREDENTIALS)}) || {SINGLE}"
    return f"""server openros-{kind} {{
    authorize {{
        if (!&User-Name || !&outer.request:User-Name || {wrong}) {{
            reject
        }}
        if (&User-Name != &outer.request:User-Name && !&outer.control:Tmp-Integer-6) {{
            reject
        }}
        update request {{
            Calling-Station-Id !* ANY
        }}
        if (&outer.request:Calling-Station-Id) {{
            update request {{
                Calling-Station-Id := &outer.request:Calling-Station-Id
            }}
        }}
{"" if peap else "        chap" + chr(10) + "        mschap"}
        openros_{kind}
        if (!&control:Cleartext-Password) {{
            reject
        }}
{"" if peap else ONE_TIME}
{guard}
        expiration
        logintime
        {"openros_tunneled" if peap else "pap"}
    }}
    authenticate {{
{AUTH}
{"        openros_tunneled" if peap else ""}
    }}
    post-auth {{
        if (&User-Name != &outer.request:User-Name) {{
            update reply {{
                User-Name := &request:User-Name
            }}
        }}
    }}
}}"""
