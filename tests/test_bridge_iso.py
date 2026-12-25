#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Boot an image with two ports on one cable. A new bridge must break that loop, also after a restart."""
import argparse
import subprocess
import sys
from pathlib import Path

from test_iso import CheckFailed, boot, default_iso, passed

STATES = "bridge -d link show | grep -E 'ether[23]' | grep -oE 'state (forwarding|blocking|disabled|listening|learning)' | sort | tr '\\n' ' '"


def ring(g, when):
    g.check("kernel leaves the protocol to OpenROS " + when, "cat /sys/class/net/ring/bridge/stp_state", pattern=r"^2$")
    g.cli("script-eval ':put [/interface/bridge get ring protocol-mode]'", pattern=r"^rstp$")
    # The port that stays closed is found within the first seconds.
    g.check("one closed port " + when, f"for n in $(seq 40); do s=$({STATES}); [ \"$s\" = 'state blocking state forwarding ' ] && break; "
            "sleep 0.5; done; echo \"$s\"", pattern=r"^state blocking state forwarding $", timeout=40)
    g.check("a broadcast that does not circle " + when,
            "ip neigh flush dev ring; ping -n -c 3 -W 1 192.0.2.77 >/dev/null 2>&1 || true; "
            "a=$(cat /sys/class/net/ether2/statistics/rx_packets); sleep 2; b=$(cat /sys/class/net/ether2/statistics/rx_packets); "
            "[ $((b - a)) -lt 200 ] && echo quiet", pattern=r"^quiet$")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=default_iso(), help="defaults to the configured release")
    parser.add_argument("--uefi", action="store_true", help="boot with OVMF instead of BIOS")
    args = parser.parse_args()
    if not args.iso.is_file():
        parser.error("--iso must be a regular file")
    try:
        with boot(args.iso.resolve(), args.uefi, second_nic=2) as g:
            g.check("every port of a new router works", "ip -br link show up | grep -o 'ether[23]' | sort | tr '\\n' ' '", pattern=r"^ether2 ether3 $")
            for line in ("/interface bridge add name=ring", "/interface bridge port add bridge=ring interface=ether2",
                         "/interface bridge port add bridge=ring interface=ether3", "/ip address add address=192.0.2.1/24 interface=ring"):
                g.cli(f"script-eval '{line}'")
            ring(g, "after it was made")
            passed("A new bridge closes one port of a loop")
            g.reboot()
            ring(g, "after the restart")
            passed("The loop stays broken after a restart")
    except (CheckFailed, OSError, subprocess.CalledProcessError) as exc:
        print("FAIL", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
