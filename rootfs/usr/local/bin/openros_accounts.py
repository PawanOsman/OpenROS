# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Account provisioning for the console, WinBox and authenticated APIs."""
from __future__ import annotations

from getpass import getpass
import fcntl
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from openros_management import verify_password
from openros_network import atomic
from openros_storage import sync_auth

USERS = Path("/etc/openros/winbox-users.json")


def configured():
    entry = next(s for s in Path("/etc/shadow").read_text().splitlines() if s.startswith("root:"))
    return entry.split(":")[1].startswith("$")


def authenticate():
    if not configured():
        print("Local setup mode. Run password to set the administrator password.")
        return
    while not verify_password("root", getpass("Password: ")):
        print("Login failed.")
        time.sleep(2)


def records(strict=False):
    """The WinBox accounts by name, each with its salt and password verifier."""
    try:
        data = json.loads(USERS.read_text())
        if not isinstance(data, dict):
            raise ValueError("Expected accounts by name")
        return data
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        if strict:
            raise
        return {}


def verifier(user, password, salt=None):
    """The salt and verifier of a WinBox password. With the salt of a record, to compare the two."""
    server = sys.modules.get("openros_winbox_server")
    if server is None:
        # The server has no .py suffix, so it cannot be imported by name.
        loader = SourceFileLoader("openros_winbox_server", "/usr/local/bin/openros-winbox")
        server = module_from_spec(spec_from_loader("openros_winbox_server", loader))
        loader.exec_module(server)
        sys.modules["openros_winbox_server"] = server
    if salt is not None:
        return {"salt": salt, "xg": server.make_validator(user, password, bytes.fromhex(salt)).hex()}
    found = {}
    server.set_user_password(found, user, password)
    return found[user]


def change(user, password):
    if not re.fullmatch(r"[A-Za-z_][a-zA-Z0-9_-]{0,30}", user):
        raise ValueError("invalid username")
    if len(password) < 12 or len(password.encode()) > 128 or any(ch in password for ch in "\n:\r\0"):
        raise ValueError("use 12 to 128 bytes without colons, newlines or NUL")
    admin = user in ("admin", "root")
    with Path("/run/openros-password.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        from openros_site import check_password
        check_password(password)
        name = "admin" if admin else user
        winbox = admin or name in records()
        record = verifier(name, password) if winbox else {}
        if admin or not winbox:
            subprocess.run(["chpasswd"], input=f"{'root' if admin else user}:{password}\n", text=True, check=True)
            sync_auth()
        if winbox:
            data = records()
            # Keep the group and the other accounts. A new password also ends an expired one.
            data[name] = {**{k: v for k, v in data.get(name, {}).items() if k != "expired"}, **record}
            atomic(USERS, json.dumps(data, indent=2))
        os.sync()


def _own_password(user):
    """The password of another account than the administrator's, which has to give the one it has."""
    from openros_rights import check
    from openros_system_accounts import matches
    check("", "password")
    old = getpass("Old password: ")
    new = getpass("New password: ")
    if new != getpass("Repeat password: "):
        raise ValueError("passwords do not match")
    if not matches(user, old):
        time.sleep(2)
        raise ValueError("the old password is wrong")
    change(user, new)
    print("Password updated.")


def password_command(args):
    from openros_system_accounts import ADMIN, acting
    if acting() != ADMIN:
        if args:
            raise ValueError("usage: password")
        return _own_password(acting())
    if args == ["--stdin"]:
        password = sys.stdin.readline().rstrip("\r\n")
    elif not args:
        password = getpass("New password: ")
        if password != getpass("Repeat password: "):
            raise ValueError("passwords do not match")
    else:
        raise ValueError("usage: password [--stdin]")
    change("root", password)
    print("Administrator password updated (root and WinBox admin).")
