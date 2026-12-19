# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Account provisioning for the console, WinBox and authenticated APIs."""
from __future__ import annotations

from getpass import getpass
import fcntl
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from openros_management import verify_password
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
        if admin:
            # Build a new WinBox verifier without putting the password in argv.
            tmp = USERS.with_suffix(".new")
            tmp.unlink(missing_ok=True)
            subprocess.run(["/usr/local/bin/openros-winbox", "--users", str(tmp),
                            "--set-password-stdin", "admin"], input=password + "\n",
                           text=True, check=True, stdout=subprocess.DEVNULL)
        try:
            account = "root" if admin else user
            subprocess.run(["chpasswd"], input=f"{account}:{password}\n", text=True, check=True)
            sync_auth()
            if admin:
                os.replace(tmp, USERS)
            os.sync()
        finally:
            if admin:
                tmp.unlink(missing_ok=True)


def password_command(args):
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
