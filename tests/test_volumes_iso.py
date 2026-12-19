#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""OpenROS volume selection tests. Uses only disposable images, never host disks.

Run python3 oss/tests/test_volumes_iso.py [--iso path/to/openros.iso] on Linux
with qemu-system-x86_64 and e2fsprogs installed. No root access required.
"""
import argparse
import os
from pathlib import Path
import pwd
import select
import subprocess
import sys
import tempfile
import time

from test_iso import default_iso, CheckFailed, Guest, passed


def rejected(process, reason):
    deadline = time.monotonic() + 120
    data = bytearray()
    while b"No services started" not in data:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([process.stdout], [], [], left)[0]:
            raise CheckFailed("expected storage refusal, timed out")
        chunk = os.read(process.stdout.fileno(), 8192)
        if not chunk:
            raise CheckFailed("lost the console before storage refusal")
        data.extend(chunk)
        if b"openros> " in data:
            raise CheckFailed("accepted an unsuitable volume")
    if reason not in data:
        raise CheckFailed("unexpected storage refusal reason")


def case(iso, mode):
    with tempfile.TemporaryDirectory(prefix="openros-volume-") as tmp:
        root = Path(tmp)
        cmd = ["qemu-system-x86_64", "-machine", "pc,accel=kvm:tcg", "-cpu", "max",
               "-m", "1024", "-smp", "2", "-boot", "order=d", "-cdrom", str(iso),
               "-nic", "none", "-display", "none", "-monitor", "none", "-serial", "stdio"]
        kwargs = {"cwd": root}
        disk, seed = root / "test.raw", root / "seed"
        if mode != "no-disk":
            seed.mkdir()
            if mode in ("nonempty", "other-label"):
                (seed / ".staging").mkdir()
                (seed / ".staging/notes").write_text("preserve me")
            elif mode == "bad-marker":
                (seed / ".openros-volume").write_text("foreign")
            else:
                (seed / "portable.backup").write_text("no auto-import")
            with disk.open("xb") as f:
                f.truncate(128 << 20)
            cmd.extend(["-drive", f"if=virtio,format=raw,file={disk}"])
        if os.geteuid() == 0:
            user = pwd.getpwnam("nobody")
            kvm = Path("/dev/kvm")
            kwargs.update(user=user.pw_uid, group=user.pw_gid,
                          extra_groups=[kvm.stat().st_gid] if kvm.exists() else [])
            for path in [*root.rglob("*"), root]:
                os.chown(path, user.pw_uid, user.pw_gid)
        if disk.exists():
            label = "OTHER" if mode == "other-label" else "OPENROS-DATA"
            subprocess.run(["mkfs.ext4", "-q", "-F", "-L", label, "-d", seed, disk], check=True, **kwargs)
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, **kwargs) as process:
            try:
                if mode == "nonempty":
                    rejected(process, b"refusing to initialize a nonempty")
                elif mode == "bad-marker":
                    rejected(process, b"invalid OpenROS volume marker")
                else:
                    g = Guest(process)
                    g.prompt(mode, 120)
                    if mode == "portable":
                        g.cli("system storage --json", pattern=r'"persistent":\s*true')
                        g.check("preserved portable backup", 'test -s /rw/.openros-volume; '
                                'test "$(cat /rw/portable.backup)" = "no auto-import"; test ! -e /rw/.restore; sync')
                    else:
                        g.cli("system storage --json", pattern=r'"persistent":\s*false')
                        if mode == "no-disk":
                            g.check("temporary write", "touch /rw/ram-only")
                            g.reboot()
                            g.check("temporary write cleared", "test ! -e /rw/ram-only")
            finally:
                process.terminate()
                try:
                    process.wait(5)
                except subprocess.TimeoutExpired:
                    process.kill()

        def inspect(query):
            return subprocess.check_output(["debugfs", "-R", query, disk],
                                           stderr=subprocess.DEVNULL, text=True, **kwargs)

        if mode in ("nonempty", "other-label"):
            if ".openros-volume" in inspect("ls -l /") or inspect("cat /.staging/notes") != "preserve me":
                raise CheckFailed("unrelated data changed")
        if mode == "bad-marker" and inspect("cat /.openros-volume") != "foreign":
            raise CheckFailed("unknown marker overwritten")
        passed("Volume test " + mode)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=default_iso(), help="defaults to the configured release")
    args = parser.parse_args()
    if not args.iso.is_file():
        parser.error("select one OpenROS image using --iso")
    try:
        for mode in ("no-disk", "nonempty", "bad-marker", "other-label", "portable"):
            case(args.iso.resolve(), mode)
    except (CheckFailed, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f"FAIL {exc}")
