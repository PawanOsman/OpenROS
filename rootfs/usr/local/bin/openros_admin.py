# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Local account, certificate, SSH and bounded change history providers."""
from base64 import b64decode, b64encode
import fcntl
import grp
import hashlib
import json
import os
from contextvars import ContextVar
from pathlib import Path
import pwd
import re
import subprocess
import time

import openros_network as net
import openros_storage as storage

HISTORY = Path("/run/openros-history.json")
SCHEMAS = {
    "certificate": ("add set remove sign import export-certificate create-certificate-request sign-certificate-request issued-revoke "
                    "add-acme acme-renew add-scep scep-renew",
                    "name common-name subject-alt-name #days-valid usage country state locality organization unit "
                    "digest-algorithm key-size key-usage ?trusted trust-store !issuer !invalid-before !invalid-after "
                    "!fingerprint !key-type !serial-number !skid !akid !expires-after !revoked !status !template !private-key "
                    "!crl !authority !issued !expired !dynamic ca ca-crl-host reason file-name passphrase ?no-key-export "
                    "type export-passphrase key-passphrase challenge-password directory-url domain-names eab-kid eab-key-b64 "
                    "scep-url ca-identity ?refresh !acme-status !ca-fingerprint"),
    "certificate/built-in": ("", "!name !common-name !country !state !locality !organization !unit !issuer "
                             "!subject-alt-name !digest-algorithm !key-type !key-size !key-usage !days-valid !invalid-before "
                             "!invalid-after !expires-after !serial-number !fingerprint !skid !akid"),
    "user/group": ("", "!name !gid !members"),
    "user/active": ("", "!name !via !when !address"),
    "user/ssh-keys": ("", "!user !key-type !fingerprint"),
    "ip/ssh": ("set", "ciphers forwarding-enabled password-authentication publickey-authentication-options ?strong-crypto "
               "host-key-size host-key-type"),
    "system/history": ("", "!time !menu !action !by !via !undoable !redoable"),
}
SINGLE = {"ip/ssh"}
SECRET_FIELDS = {"certificate": {"passphrase", "export-passphrase", "key-passphrase", "challenge-password", "eab-key-b64"}}
HINTS = {
    "certificate": "Add makes a template and Sign turns it into a certificate, signed by itself or by a local CA. Set usage to get a finished self-signed certificate at once. Private keys stay on the router: Export writes them only under a passphrase, to a file.",
    "certificate/built-in": "Trust anchors from the Linux system certificate bundle.",
    "user/group": "Local Linux groups and members, including primary group membership.",
    "user/active": "Local system login records from utmp. Management protocol sessions are separate.",
    "ip/ssh": "OpenSSH server settings on this router. Its port and who may connect are set in IP Services.",
    "system/history": "The last 100 changes since the start of the router, with the commands that take each back and make it again. Undo and Redo go through them. Secrets are not shown.",
}


def change(path, verb, attrs):
    if path == "ip/ssh" and verb == "set":
        import openros_listeners
        return openros_listeners.change_ssh(attrs)
    if path != "certificate":
        raise ValueError("Read-only administration view")
    from openros_certificates import change as certificate
    return certificate(verb, attrs)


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


# (via, user) of the session this thread works for, when it knows them.
ACTOR = ContextVar("history_actor", default=None)


def record(path, action, via):
    """A backend tells that it changed a menu. The history knows more when it watched the change."""
    from openros_journal import note
    note(path, action, via)


def read(path):
    if path in ("certificate", "certificate/built-in"):
        from openros_certificates import read as certificates
        return certificates(path)
    if path == "ip/ssh":
        import openros_listeners
        return [openros_listeners.ssh_row()]
    if path == "system/history":
        from openros_journal import rows
        return rows()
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
