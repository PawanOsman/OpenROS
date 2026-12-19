# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Stage only operator-selected firmware for the OpenROS Linux 6.12.122 kernel.

Run from the private directory created by build.sh. A manifest can only
select predefined names. The input root and Kconfig settings are fixed.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import stat
import struct
import sys


KERNEL = "6.12.122"
ROOT = "/etc/openros-build/switch-firmware"
ACK = "I_ACCEPT_AUTOMATIC_DEVICE_FLASH"
PRESTERA = {
    f"mrvl/prestera/mvsw_prestera_fw{variant}-v4.{minor}.img": minor
    for variant in ("", "_arm64") for minor in (0, 1)
}
SPECTRUM = {
    "mellanox/mlxsw_spectrum-13.2010.1006.mfa2",
    "mellanox/mlxsw_spectrum2-29.2010.1006.mfa2",
    "mellanox/mlxsw_spectrum3-30.2010.1006.mfa2",
}
LINECARD = "mellanox/lc_ini_bundle_2010_1006.bin"
ALLOWED = set(PRESTERA) | SPECTRUM | {LINECARD}
MAX_IMAGE = 64 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
DIRECTORY = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW


@contextmanager
def directory(parts, *, workspace=False):
    """Open every component relative to a trusted fd. Never follow symlinks."""
    fd = os.open("/", DIRECTORY)
    try:
        for part in parts:
            if part in ("", ".", "..") or "/" in part:
                raise ValueError("noncanonical directory component")
            child = os.open(part, DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
            metadata = os.fstat(fd)
            sticky_parent = workspace and metadata.st_mode & stat.S_ISVTX
            if metadata.st_uid or (metadata.st_mode & 0o022 and not sticky_parent):
                raise ValueError("use root-owned directories without group or other write access")
        yield fd
    finally:
        os.close(fd)


def read_input(name, limit):
    components = (ROOT + "/" + name).split("/")[1:]
    with directory(components[:-1]) as parent:
        before = os.stat(components[-1], dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("expected a regular file: " + name)
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(components[-1], flags, dir_fd=parent)
        try:
            info = os.fstat(fd)
            if (not os.path.samestat(before, info) or not stat.S_ISREG(info.st_mode)
                    or info.st_nlink != 1 or info.st_uid
                    or info.st_mode & 0o022 or not 0 < info.st_size <= limit):
                raise ValueError("expected a bounded, root-owned, non-writable-by-others regular file: " + name)
            with os.fdopen(fd, "rb", closefd=False) as stream:
                content = stream.read(info.st_size + 1)
            if len(content) != info.st_size:
                raise ValueError("file changed during staging: " + name)
            return content
        finally:
            os.close(fd)


def selection():
    entries = {}
    for number, line in enumerate(read_input("manifest.sha256", 8192).decode("ascii").splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"([0-9a-fA-F]{64})  ([a-zA-Z0-9_./-]+)", line)
        if not match or match[2] not in ALLOWED or match[2] in entries:
            raise ValueError(f"invalid, unsupported or duplicate entry on manifest line {number}")
        entries[match[2]] = match[1].lower()
    if not entries:
        raise ValueError("the explicit firmware selection is empty")
    if SPECTRUM.intersection(entries):
        print("WARNING: mlxsw may automatically flash persistent device firmware at boot.", file=sys.stderr)
        if os.environ.get("OPENROS_MLXSW_FLASH_ACK") != ACK:
            raise ValueError("MFA2 requires explicit flash acknowledgement. See docs/SWITCH-FIRMWARE.md")
    elif os.environ.get("OPENROS_MLXSW_FLASH_ACK"):
        raise ValueError("remove the automatic flash acknowledgement when no MFA2 file is selected")
    return entries


def check_header(name, data):
    # Header checks catch mistaken containers and compression, not authenticity.
    if name in PRESTERA:
        if len(data) <= 16:
            raise ValueError("truncated Prestera firmware: " + name)
        magic, version = struct.unpack_from(">II", data)
        if magic != 0x351D9D06 or version // 1000 != 4000 + PRESTERA[name]:
            raise ValueError("Prestera image header or revision does not match " + name)
    elif name in SPECTRUM:
        if len(data) <= 16 or not data.startswith(b"MLNX.MFA2.XZ.00!"):
            raise ValueError("expected an unwrapped MFA2 archive: " + name)
    elif name == LINECARD:
        if not data.startswith(b"NVLCINI+") or len(data) <= 8:
            raise ValueError("expected a line card INI bundle")
        offset = 8
        while offset < len(data):
            size = int.from_bytes(data[offset:offset + 2], "little")
            offset += size + 2
            if size < 28 or size % 4 or offset > len(data):
                raise ValueError("invalid line card INI record")


def write(path, contents):
    with path.open("xb") as stream:
        stream.write(contents)


def main():
    if len(sys.argv) != 3 or sys.argv[1] != KERNEL or os.geteuid() != 0:
        raise ValueError("operator firmware is supported only by the root Linux 6.12.122 build")
    workspace = sys.argv[2]
    if not workspace.startswith("/") or not re.fullmatch(r"\.switch-firmware\.[a-zA-Z0-9]{10}", Path(workspace).name):
        raise ValueError("expected the private build staging directory")
    with directory(workspace.split("/")[1:], workspace=True) as fd:
        if os.fstat(fd).st_mode & 0o077 or not os.path.samestat(os.fstat(fd), os.stat(".")):
            raise ValueError("unsafe build staging directory")
    os.umask(0o077)
    selected = selection()
    names = sorted(selected)
    total = 0
    blobs = Path("blobs")
    blobs.mkdir()
    for name in names:
        data = read_input(name, min(MAX_IMAGE, MAX_TOTAL - total))
        if hashlib.sha256(data).hexdigest() != selected[name]:
            raise ValueError("SHA-256 mismatch: " + name)
        check_header(name, data)
        total += len(data)
        target = blobs / name
        target.parent.mkdir(parents=True, exist_ok=True)
        write(target, data)
        del data
    settings = ['CONFIG_EXTRA_FIRMWARE="' + " ".join(names) + '"',
                'CONFIG_EXTRA_FIRMWARE_DIR=".openros-switch-firmware"']
    requirements = ["CONFIG_FW_LOADER=y"]
    if set(PRESTERA).intersection(names):
        requirements.extend(["CONFIG_PRESTERA=y", "CONFIG_PRESTERA_PCI=y"])
    if SPECTRUM.intersection(names) or LINECARD in names:
        requirements.extend(["CONFIG_MLXSW_CORE=y", "CONFIG_MLXSW_PCI=y", "CONFIG_MLXSW_SPECTRUM=y",
                             "CONFIG_MLXFW=y"])
    write(Path("firmware.config"), ("\n".join(settings) + "\n").encode("ascii"))
    write(Path("expected.config"), ("\n".join(requirements + settings) + "\n").encode("ascii"))
    manifest = [f"# OpenROS built-in switch firmware for Linux {KERNEL}"]
    if SPECTRUM.intersection(names):
        manifest.append("# WARNING: mlxsw may automatically flash persistent device firmware at boot.")
    manifest.extend(selected[name] + "  " + name for name in names)
    write(Path("kernel-firmware.txt"), ("\n".join(manifest) + "\n").encode("ascii"))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit("Switch firmware selection failed: " + str(error)) from None
