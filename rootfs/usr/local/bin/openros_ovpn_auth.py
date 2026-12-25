# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Fixed OpenVPN via-file callback. No user-supplied program or arguments."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys

RUN = Path("/run/openros-ovpn")


def verifier(password, salt=None):
    salt = salt or os.urandom(16)
    digest = hashlib.scrypt(password, salt=salt, n=16384, r=8, p=1, dklen=32)
    return salt.hex() + "$" + digest.hex()


def _read(path, maximum):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as fh:
        info = os.fstat(fh.fileno())
        if (info.st_uid or info.st_mode & 0o077 or not stat.S_ISREG(info.st_mode) or
                info.st_nlink != 1 or not 0 < info.st_size <= maximum):
            raise ValueError
        return fh.read(maximum + 1)


def authenticate(args):
    if (len(args) != 2 or not re.fullmatch(r"ovs[0-9a-f]{1,8}", args[0])
            or os.geteuid() or os.environ.get("script_type") != "user-pass-verify"):
        return False
    folder = RUN / args[0]
    path = Path(args[1])
    if path.parent != folder / "prompt":
        return False
    for directory in (RUN, folder, path.parent):
        info = directory.lstat()
        if info.st_uid or info.st_mode & 0o077 or not stat.S_ISDIR(info.st_mode):
            return False
    user, password = _read(path, 512).splitlines()
    user = user.decode("ascii")
    accounts = json.loads(_read(folder / "users.json", 131072))
    # A client certificate has to be the one of this user. A server that asks for none leaves the password alone to decide.
    if accounts["certificates"] and user != os.environ.get("common_name") or not 12 <= len(password) <= 120:
        return False
    expected = accounts["users"][user]
    salt = bytes.fromhex(expected.split("$")[0])
    return hmac.compare_digest(expected, verifier(password, salt))


if __name__ == "__main__":
    try:
        accepted = authenticate(sys.argv[1:])
    except (KeyError, OSError, ValueError, TypeError, MemoryError):
        accepted = False
    sys.exit(0 if accepted else 1)
