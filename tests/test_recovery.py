#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Exercise OpenROS recovery in a disposable QEMU guest.

Run with python3 oss/tests/test_recovery.py [--iso path/to/openros.iso] [--uefi].
Like test_iso.py, this only uses a private scratch disk and a restricted NIC.
"""
import argparse
import os
from pathlib import Path
import secrets
import select
import subprocess
import sys
import time

from test_iso import default_iso, CheckFailed, boot, passed


def set_password(g, password):
    g.check("provision local login", f"printf '%s\\n' '{password}' | openros password --stdin")


def reboot_and_login(g, password):
    old = g.check("read boot ID", "cat /proc/sys/kernel/random/boot_id").strip()
    g.send("!openros system reboot && sleep 15")
    # Do not log the console or put any secret in a failure message.
    deadline = time.monotonic() + 180
    buf = bytearray()
    while b"Password: " not in buf:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([g.process.stdout], [], [], left)[0]:
            raise CheckFailed("waiting for login after reboot timed out")
        chunk = os.read(g.process.stdout.fileno(), 16384)
        if not chunk:
            raise CheckFailed("serial console disconnected during reboot")
        buf.extend(chunk)
        if b"openros> " in buf:
            raise CheckFailed("restored login was not protected")
    g.send(password)
    g.prompt("login with restored password")
    if g.check("read new boot ID", "cat /proc/sys/kernel/random/boot_id").strip() == old:
        raise CheckFailed("no new kernel boot after restore")


def restored(g, identity):
    g.cli("system storage --json", pattern=r'"restore_pending":\s*false')
    g.check("restored identity", "hostname", pattern=rf"^{identity}$")
    g.check("restored WireGuard state", 'test "$(wg show wgbackup public-key)" = "$(cat /rw/wg.pub)"; '
            'test "$(stat -c %a /etc/wireguard/wgbackup.key)" = 600')
    g.check("restored SSH host identity", "cmp /rw/host.pub /etc/ssh/ssh_host_ed25519_key.pub")
    g.check("restored interface address", "ip -4 -o addr show dev wgbackup | cat", pattern=r"10\.80\.1\.1/24")
    g.check("removed stale interface", "test ! -e /sys/class/net/wgstale; "
            "test ! -f /etc/wireguard/wgstale.key")
    g.check("no pending restore", "test ! -e /rw/.restore")


def recovery(g):
    g.cli("system storage --json", pattern=r'"persistent":\s*true')
    g.check("restricted data mount", "grep ' /rw ' /proc/self/mounts",
            pattern=r" /rw ext4 (?=.*\brw\b)(?=.*\bnosuid\b)(?=.*\bnodev\b)(?=.*\bnoexec\b)")
    first, second, export = (secrets.token_hex(16) for _ in range(3))
    set_password(g, first)
    g.cli("system identity set localbackup")
    g.cli("interface add wireguard name=wgbackup listen-port=51888")
    g.cli("ip address add wgbackup 10.80.1.1/24")
    g.check("record public identities", "ssh-keygen -A; cp /etc/ssh/ssh_host_ed25519_key.pub /rw/host.pub; "
            "wg show wgbackup public-key > /rw/wg.pub; test -s /rw/wg.pub")
    g.cli("system backup save name=local --json", pattern=r'"protection":\s*"device"')
    g.cli("system backup verify name=local --json", pattern=r'"verified":\s*true')
    g.check("protected device key and file modes", 'test "$(stat -c %a /rw/.backup-key)" = 600; '
            'test "$(stat -c %a /rw/local.backup)" = 600')
    passed("Device-encrypted recovery file, permissions and verification")

    set_password(g, second)
    g.cli("system identity set portablebackup")
    g.cli(f"system backup save name=portable password={export} --json", pattern=r'"protection":\s*"password"')
    g.cli(f"system backup verify name=portable password={export} --json", pattern=r'"verified":\s*true')
    g.cli("system backup print", pattern=r"portable\.backup")
    g.cli("system backup load name=portable password=wrong", status=1)
    g.cli("system backup save name=../escape", status=1)
    g.check("mutate a copy inside the guest",
            """python3 -c 'from pathlib import Path; b=bytearray(Path("/rw/local.backup").read_bytes()); """
            """b[-1] ^= 1; Path("/rw/changed.backup").write_bytes(b)'""")
    g.cli("system backup load name=changed", status=1)
    g.check("rejection kept state", 'test ! -e /rw/.restore; test "$(hostname)" = portablebackup')
    passed("Rejected a wrong password, invalid filename and modified ciphertext")

    g.cli("interface remove wgbackup")
    g.cli("interface add wireguard name=wgstale")
    g.cli("system identity set changed")
    g.cli("system backup load name=local --json", pattern=r'"reboot_required":\s*true')
    g.cli("system storage --json", pattern=r'"restore_pending":\s*true')
    g.check("active state until reboot", 'test "$(hostname)" = changed; test ! -e /etc/wireguard/wgbackup.key')
    reboot_and_login(g, first)
    restored(g, "localbackup")
    g.cli("system backup verify name=local")
    passed("Restored device backup, original login, WireGuard and SSH keys across reboot")

    # Simulate a replacement appliance with no copy of the original device key.
    # Only the private test guest is changed and its disk is discarded on exit.
    g.check("retire scratch guest key", "mv /rw/.backup-key /rw/.previous-key")
    g.cli("system backup verify name=local", status=1)
    g.cli(f"system backup load name=portable password={export} --json", pattern=r'"reboot_required":\s*true')
    reboot_and_login(g, second)
    restored(g, "portablebackup")
    g.cli("system backup verify name=local", status=1)
    passed("Portable password recovery onto a new device key, including the second login")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=default_iso(), help="defaults to the configured release")
    parser.add_argument("--uefi", action="store_true")
    args = parser.parse_args()
    if not args.iso.is_file():
        parser.error("--iso must be a regular file")
    try:
        with boot(args.iso.resolve(), args.uefi) as guest:
            recovery(guest)
    except (CheckFailed, OSError, subprocess.CalledProcessError) as exc:
        print("FAIL", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
