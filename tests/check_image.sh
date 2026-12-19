#!/usr/bin/env bash
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
# Validate a full release locally without mounting or booting the ISO.
set -euo pipefail
cd "$(dirname "$0")/../build"
. ../config/release.conf
iso="openros-${OPENROS_VERSION}-x86_64.iso"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
sha256sum -c SHA256SUMS
xorriso -indev "$iso" -report_el_torito plain > "$work/boot" 2>"$work/xorriso.log"
grep -E 'El Torito boot img.*BIOS +y' "$work/boot"
grep -E 'El Torito boot img.*UEFI +y' "$work/boot"
xorriso -osirrox on -indev "$iso" -extract /boot "$work/bootdir" \
    -extract /system.sqfs "$work/system.sqfs" >>"$work/xorriso.log" 2>&1
cmp vmlinuz "$work/bootdir/vmlinuz"
cmp initramfs.cpio.xz "$work/bootdir/initramfs.cpio.xz"
cmp kernel.config "$work/bootdir"/config-*
cmp system.sqfs "$work/system.sqfs"
echo "PASS boot files, kernel configuration and root filesystem match the ISO"
unsquashfs -ll system.sqfs > "$work/files"
if grep -E 'squashfs-root/(usr/share/openros/skins/|etc/(openros/(setup.d/10-default-password|winbox-users.json|authorized_keys|scripts.json|scheduler.json)|ssh/ssh_host_|ssl/private/.*\.key|wireguard/.*\.key))' "$work/files"; then
    echo "Unexpected identities, setup scripts or skins" >&2
    exit 1
fi
if grep -E '^[-d].......w[^tT]' "$work/files"; then
    echo "Unexpected world-writable paths" >&2
    exit 1
fi
unsquashfs -cat system.sqfs etc/shadow | awk -F: '$1 == "root" && $2 == "!" { locked=1 } END { exit !locked }'
unsquashfs -cat system.sqfs etc/openros/management.conf | grep -Fx 'OPENROS_LISTEN=127.0.0.1'
echo "PASS locked root, local management, file permissions and absent shared identities"
unsquashfs -cat system.sqfs var/lib/dpkg/status > "$work/status"
python3 - "$work/status" <<'PY'
from pathlib import Path
import sys
requested = {line.partition("#")[0].strip() for line in Path("../config/packages.list").read_text().splitlines()} - {""}
installed = set()
for row in Path(sys.argv[1]).read_text().split("\n\n"):
    if "\nStatus: install ok installed\n" in row:
        installed.add(row.splitlines()[0].removeprefix("Package: "))
if requested - installed:
    sys.exit("Missing packages " + ", ".join(sorted(requested - installed)))
print("PASS", len(requested), "distinct requested packages,", len(installed), "total installed")
PY
