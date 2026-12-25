#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Run the documented two-NIC LAN example on a private copy of the QCOW2 disk."""
import argparse
import os
from pathlib import Path
import secrets
import select
import sys
import time

from test_iso import default_iso, boot, CheckFailed, passed, refused
from test_recovery import reboot_and_login

ROOT = Path(__file__).resolve().parents[1]


def ask(g, question, answer):
    deadline = time.monotonic() + 40
    data = bytearray()
    while question not in data:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([g.process.stdout], [], [], left)[0]:
            raise CheckFailed("timeout waiting for console password prompt")
        chunk = os.read(g.process.stdout.fileno(), 16384)
        if not chunk or b"openros> " in chunk:
            raise CheckFailed("missing password prompt")
        data.extend(chunk)
    g.send(answer)


def setup(g):
    g.cli("system storage", pattern=r'"persistent":\s*true')
    password = secrets.token_hex(16)
    g.send("password")
    ask(g, b"New password: ", password)
    ask(g, b"Repeat password: ", password)
    if "Administrator password updated" not in g.prompt("initial setup"):
        raise CheckFailed("interactive password setup failed")
    g.send("quit")
    ask(g, b"Password: ", password)
    g.prompt("authenticated console")
    passed("Interactive password setup, logout and authenticated login")
    g.cli("/system identity set name=lab-router")
    text = (ROOT / "README.md").read_text()
    block = text.split("## Configure an isolated LAN", 1)[1].split("\x60\x60\x60text\n", 1)[1].split("\x60\x60\x60", 1)[0]
    if not block.startswith("/interface enable ether2") or "lease add" not in block:
        raise CheckFailed("LAN example missing")
    for line in block.splitlines():
        g.send(line)
        if refused(g.prompt("README example")):
            raise CheckFailed("README example failed on " + line)
    g.cli("ip dhcp-server lease print", pattern="192.168.88.55")
    g.cli("system backup save name=baseline")
    g.cli("system backup verify name=baseline")
    g.cli("/export file=lab")
    g.cli("/import file-name=lab.rsc dry-run", pattern="syntax checked")
    passed("Two-adapter LAN, reservation, backup and text export from README")

    g.check("provision test SSH identity", "umask 077; ssh-keygen -q -t ed25519 -N '' -f /rw/testkey; "
            "cp /rw/testkey.pub /etc/openros/authorized_keys; "
            "echo 192.168.88.1 $(cat /etc/ssh/ssh_host_ed25519_key.pub) >/rw/testhosts")
    g.check("provision isolated management address", "umask 077; mkdir -p /etc/openros/certs; "
            "cd /etc/openros/certs; openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=lab-router "
            "-addext subjectAltName=IP:192.168.88.1 -keyout web.key -out web.crt >/dev/null 2>&1; "
            "cp web.key api.key; cp web.crt api.crt; "
            "sed -i 's/^OPENROS_LISTEN=.*/OPENROS_LISTEN=192.168.88.1/' /etc/openros/management.conf")
    reboot_and_login(g, password)
    g.cli("system identity print", pattern="lab-router")
    g.cli("ip dhcp-server lease print", pattern="192.168.88.55")
    g.check("HTTPS login required", "curl --cacert /etc/openros/certs/web.crt --connect-timeout 4 -s "
            "-o /dev/null -w '%{http_code}' https://192.168.88.1/", pattern="401")
    g.check("encrypted API listener", "ss -ltnH", pattern=r"192\.168\.88\.1:8729\b")
    g.check("no cleartext listeners", "if ss -ltnH | grep -Eq ':(80|8728) '; then exit 1; fi")
    g.check("SSH policy", "sshd -T | grep '^passwordauthentication no$'")
    g.check("SSH login", "ssh -o BatchMode=yes -o IdentitiesOnly=yes -i /rw/testkey "
            "-o UserKnownHostsFile=/rw/testhosts -o StrictHostKeyChecking=yes "
            "root@192.168.88.1 hostname", pattern="^lab-router$")
    passed("Template reboot, persisted TLS on private LAN and key-only SSH login")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=default_iso(), help="defaults to the configured release")
    parser.add_argument("--template", type=Path, default=ROOT / "build/openros-data-blank.qcow2")
    args = parser.parse_args()
    try:
        with boot(args.iso.resolve(strict=True), False, template=args.template, second_nic=True) as guest:
            setup(guest)
    except (CheckFailed, OSError) as exc:
        print("FAIL", exc, file=sys.stderr)
        sys.exit(1)
