#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Exercise Safe Mode transactions in one disposable OpenROS VM."""
import argparse
from pathlib import Path
import subprocess
import sys

from test_iso import default_iso, CheckFailed, boot, passed
from test_management_iso import upload

GUEST = r'''
import os
from pathlib import Path
import subprocess
import sys
import time
sys.path.insert(0, "/usr/local/bin")
import openros_safemode as safe


def command(*args):
    return subprocess.check_output(args, text=True, timeout=30).strip()


def cli(line, reject=False):
    result = subprocess.run(["openros", *line.split()], capture_output=True, text=True,
                            env=safe.environment(), timeout=30)
    if (result.returncode == 0) == reject:
        raise RuntimeError("unexpected command result: " + line + " " + result.stderr[:140])


token = safe.new_owner()
marker = Path("/rw/.safe-mode")
if sys.argv[1] in ("crash", "reboot"):
    safe.begin(token)
    with safe.session(token):
        cli("system identity set transient")
    if sys.argv[1] == "reboot":
        os.sync()
        os.execl("/bin/busybox", "busybox", "reboot", "-f")
    os._exit(0)

cli("system identity set before")
cli("interface add dummy name=lab")
cli("ip address add lab 192.0.2.1/24")
cli("interface add wireguard name=keptwg listen-port=51519")
public = command("wg", "show", "keptwg", "public-key")
safe.begin(token)
assert marker.exists()
# What another session changes goes back with the rest.
cli("ip firewall filter add chain=input protocol=tcp dst-port=12346 action=drop")
assert "12346" in command("nft", "list", "table", "inet", "openros")
with safe.session(token):
    cli("system identity set provisional")
    cli("ip address remove lab 192.0.2.1/24")
    cli("ip address add lab 198.51.100.1/24")
    cli("interface set lab mtu=1300")
    cli("interface remove keptwg")
    cli("interface add wireguard name=tempwg listen-port=51520")
    cli("ip firewall filter add chain=input protocol=tcp dst-port=12345 action=drop")
    cli("system scheduler add name=denied on-event=lab", reject=True)
    assert command("hostname") == "provisional"
    assert "12345" in command("nft", "list", "table", "inet", "openros")
    assert "198.51.100.1/24" in command("ip", "-o", "addr", "show", "dev", "lab")
safe.disconnect(safe.new_owner())
assert marker.exists()
safe.disconnect(token)
assert not marker.exists() and command("hostname") == "before"
assert not {"12345", "12346"} & set(command("nft", "list", "table", "inet", "openros").split())
assert "mtu 1500" in command("ip", "link", "show", "dev", "lab")
addresses = command("ip", "-o", "addr", "show", "dev", "lab")
assert "192.0.2.1/24" in addresses and "198.51.100.1/24" not in addresses
assert command("wg", "show", "keptwg", "public-key") == public
assert not Path("/sys/class/net/tempwg").exists() and not Path("/etc/wireguard/tempwg.key").exists()
safe.begin(token)
other = safe.new_owner()
with safe.session(token):
    cli("system identity set committed")
# Another session takes it over and keeps the changes, and the end of the first one changes nothing.
safe.begin(other, ("api", "admin"), "release")
safe.disconnect(token)
assert marker.exists() and command("hostname") == "committed"
with safe.session(other):
    cli("system identity set theirs")
safe.rollback(token, safe.holder()["id"])
assert command("hostname") == "committed"
subprocess.run([sys.executable, "-B", __file__, "crash"], timeout=30, check=True)
for _ in range(100):
    if not marker.exists():
        break
    time.sleep(.1)
assert not marker.exists() and command("hostname") == "committed"
print("PASS transaction")
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=default_iso())
    parser.add_argument("--uefi", action="store_true")
    args = parser.parse_args()
    if not args.iso.is_file():
        parser.error("--iso must be a regular file")
    try:
        with boot(args.iso.resolve(), args.uefi) as g:
            upload(g, "safe_test.py", GUEST.encode())
            g.check("safe mode", "python3 -B /run/safe_test.py test", pattern="PASS transaction", timeout=180)
            passed("Changes of every session, take-over, live disconnect, WireGuard keys, firewall, commit and process death")
            old = g.check("current boot", "cat /proc/sys/kernel/random/boot_id").strip()
            g.send("!python3 -B /run/safe_test.py reboot && sleep 30")
            g.prompt("Safe Mode recovery boot", 160)
            if old == g.check("next boot", "cat /proc/sys/kernel/random/boot_id").strip():
                raise CheckFailed("guest did not reboot")
            g.check("restored state", 'test ! -e /rw/.safe-mode; test "$(hostname)" = committed; '
                    'test -d /sys/class/net/keptwg; test ! -e /sys/class/net/tempwg')
            passed("Reboot recovered the last committed configuration")
    except (CheckFailed, OSError, subprocess.CalledProcessError) as exc:
        print("FAIL", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
