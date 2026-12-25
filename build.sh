#!/usr/bin/env bash
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
# OpenROS build script.
#
# Builds, from source, everything needed for a bootable hybrid BIOS/UEFI ISO
# with a RouterOS-style CLI over open-source components:
#   1. Linux kernel (single bzImage, no modules) from x86_64_defconfig + config/kernel.config
#   2. busybox-based initramfs
#   3. Root filesystem: debootstrap(minbase) + config/packages.list (nftables, FRR,
#      strongSwan, hostapd, WireGuard, dnsmasq, FreeRADIUS, Open vSwitch, Samba,
#      NUT, mosquitto, ...) + the openros CLI/API layer from rootfs/
#   4. ISO 9660 image with ISOLINUX (BIOS) and GRUB standalone (UEFI)
#
# Usage (inside WSL2/Ubuntu as root):
#   bash oss/build.sh              normal build (reuses caches)
#   bash oss/build.sh --clean      remove build/ and all cached kernel/rootfs state
#   bash oss/build.sh --rebuild-kernel
#   bash oss/build.sh --kernel-only
#   bash oss/build.sh --rebuild-rootfs
#
# Environment overrides:
#   KERNEL_VERSION   Linux version to build (default 6.12.122)
#   KERNEL_TARBALL   local path to a kernel .tar.xz instead of downloading
#   OPENROS_CACHE    cache directory (default ~/.cache/openros)
#   ROOTFS_MINIMAL=1 skip debootstrap; build the busybox-only rootfs (fast)
#   OPENROS_FRR=auto use pinned FRR on supported Ubuntu amd64 releases
#   OPENROS_FRR=pinned require those archives, or use distro for stock packages
#   OPENROS_SWITCH_FIRMWARE=1 embed approved, operator-supplied files only
#   WARNING: mlxsw MFA2 archives may cause automatic device flashing at boot.
#   See docs/SWITCH-FIRMWARE.md for the separate required acknowledgement.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="${1:-build}"

KERNEL_VERSION="${KERNEL_VERSION:-6.12.122}"
KERNEL_URL="https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${KERNEL_VERSION}.tar.xz"
CACHE="${OPENROS_CACHE:-$HOME/.cache/openros}"
NPROC="${NPROC:-$(nproc 2>/dev/null || echo 4)}"
ROOTFS_MINIMAL="${ROOTFS_MINIMAL:-0}"

# Build in native Linux storage (not on /mnt/c) for speed; copy results back.
WORK="${OPENROS_WORK:-/tmp/openros-build-$(id -u)}"
OUT="$WORK/out"

log() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root inside WSL/Linux (e.g. wsl -e bash oss/build.sh)"
[ -f "$HERE/config/release.conf" ] || die "config/release.conf missing"
# shellcheck source=config/release.conf
. "$HERE/config/release.conf"
IMAGE_NAME="openros-${OPENROS_VERSION}-x86_64.iso"

if [ "$MODE" = "--clean" ]; then
    log "cleaning $WORK, $HERE/build and $CACHE/rootfs"
    rm -rf "$WORK" "$HERE/build" "$CACHE/rootfs"
    exit 0
fi

mkdir -p "$WORK" "$OUT" "$CACHE"

# No host firmware search or download. A private snapshot is made before
# consulting any kernel cache, even when reusing a previous firmware build.
SWITCH_FW_MODE="${OPENROS_SWITCH_FIRMWARE:-0}"
FW_STAGE=""
FW_EMBED=""
FW_CONFIG=()
KROOT="$WORK"
cleanup_switch_firmware() {
    if [ -n "$FW_EMBED" ]; then rm -rf -- "$FW_EMBED"; fi
    if [ -n "$FW_STAGE" ]; then rm -rf -- "$FW_STAGE"; fi
    FW_EMBED=""
    FW_STAGE=""
}
if grep -Eq '^CONFIG_EXTRA_FIRMWARE(_DIR)?=' "$HERE/config/kernel.config"; then
    die "select built-in firmware via the approved manifest, not config/kernel.config"
fi
case "$SWITCH_FW_MODE" in
    0)
        [ -z "${OPENROS_MLXSW_FLASH_ACK:-}" ] || die "remove the flash acknowledgement when firmware is disabled"
        firmware_hash="disabled"
        ;;
    1)
        command -v python3 >/dev/null || die "the optional switch firmware build requires local Python 3"
        FW_STAGE="$(mktemp -d "$WORK/.switch-firmware.XXXXXXXXXX")"
        trap cleanup_switch_firmware EXIT
        ( cd "$FW_STAGE" && python3 -I -B "$HERE/tools/switch-firmware.py" "$KERNEL_VERSION" "$FW_STAGE" )
        FW_CONFIG=("$FW_STAGE/firmware.config")
        # Keep embedded objects and generated assembly separate from the
        # stock tree and from every other set of requested names and bytes.
        firmware_hash="$(cat "$FW_STAGE/kernel-firmware.txt" "$FW_STAGE/expected.config" \
                              "$HERE/tools/switch-firmware.py" | sha256sum | cut -d' ' -f1)"
        KROOT="$WORK/switch-fw-$firmware_hash"
        [ ! -L "$KROOT" ] || die "refusing a linked firmware build cache"
        if [ ! -e "$KROOT" ]; then mkdir -m 0700 "$KROOT"; fi
        [ -d "$KROOT" ] && [ "$(stat -c '%u:%a' "$KROOT")" = "0:700" ] \
            || die "expected a private root-owned firmware build cache"
        log "embedding approved switch firmware (manifest $firmware_hash)"
        ;;
    *) die "OPENROS_SWITCH_FIRMWARE accepts only 0 or 1" ;;
esac

# ---------------------------------------------------------------------------
# 0. Build dependencies
# ---------------------------------------------------------------------------
log "checking build dependencies"
MISSING=()
for t in gcc make ld bison flex xz cpio xorriso mksquashfs grub-mkstandalone \
         mformat mcopy mkfs.fat busybox debootstrap chroot file; do
    command -v "$t" >/dev/null 2>&1 || MISSING+=("$t")
done
[ -f /usr/lib/ISOLINUX/isolinux.bin ] || MISSING+=(isolinux.bin)
[ -f /usr/lib/ISOLINUX/isohdpfx.bin ] || MISSING+=(isohdpfx.bin)
if [ "${#MISSING[@]}" -gt 0 ]; then
    log "installing build dependencies: ${MISSING[*]}"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends \
        build-essential bison flex libssl-dev libelf-dev bc xz-utils cpio \
        xorriso isolinux syslinux-common mtools dosfstools busybox-static \
        grub-efi-amd64-bin grub-common squashfs-tools debootstrap >/dev/null
fi
BUSYBOX="$(command -v busybox)"
[ -x "$BUSYBOX" ] || die "busybox not found"
if ! file -b "$BUSYBOX" | grep -q "statically linked"; then
    die "busybox at $BUSYBOX is not static; install busybox-static"
fi
UBUNTU_RELEASE="$(lsb_release -cs 2>/dev/null || echo noble)"

# ---------------------------------------------------------------------------
# 1. Kernel
# ---------------------------------------------------------------------------
log "preparing Linux ${KERNEL_VERSION} source"
KSRC="$KROOT/linux-${KERNEL_VERSION}"
[ ! -L "$KSRC" ] || die "refusing a linked kernel source tree"
KBUILD="$KSRC/.openros-built"

kernel_hash="$({ printf 'kernel=%s\nfirmware=%s\n' "$KERNEL_VERSION" "$firmware_hash"; \
                 cat "$HERE/config/kernel.config"; } | sha256sum | cut -d' ' -f1)"
require_firmware_config() {
    local setting
    if [ "$SWITCH_FW_MODE" = 1 ]; then
        while IFS= read -r setting; do
            grep -Fxq -- "$setting" "$KSRC/.config" || die "missing kernel firmware setting: $setting"
        done < "$FW_STAGE/expected.config"
    elif grep -Eq '^CONFIG_EXTRA_FIRMWARE="[^"]+' "$KSRC/.config"; then
        die "unexpected built-in firmware in the default kernel"
    fi
}
if [ "$MODE" != "--rebuild-kernel" ] && [ -f "$KBUILD" ] && [ "$(cat "$KBUILD")" = "$kernel_hash" ] && [ -f "$KSRC/arch/x86/boot/bzImage" ]; then
    require_firmware_config
    log "reusing already-built kernel at $KSRC"
else
    TARBALL="${KERNEL_TARBALL:-$CACHE/linux-${KERNEL_VERSION}.tar.xz}"
    if [ ! -f "$TARBALL" ]; then
        log "downloading $KERNEL_URL"
        curl -fL --retry 3 -o "$TARBALL.part" "$KERNEL_URL"
        mv "$TARBALL.part" "$TARBALL"
    fi
    log "verifying tarball integrity (xz -t)"
    xz -t "$TARBALL" || die "corrupt kernel tarball $TARBALL"
    if [ ! -d "$KSRC" ] || [ "$MODE" = "--rebuild-kernel" ]; then
        log "extracting kernel source into $KROOT"
        rm -rf "$KSRC"
        tar -C "$KROOT" -xf "$TARBALL"
    fi

    [ -d "$KSRC" ] && [ ! -L "$KSRC" ] || die "expected a kernel source directory"
    if [ "$SWITCH_FW_MODE" = 1 ]; then
        target="$KSRC/.openros-switch-firmware"
        [ ! -e "$target" ] && [ ! -L "$target" ] || die "firmware staging path already exists, use --rebuild-kernel"
        mv -T -- "$FW_STAGE/blobs" "$target"
        FW_EMBED="$target"
    fi
    # A failed reconfiguration must never leave the previous success stamp.
    rm -f "$KBUILD"
    log "configuring kernel (x86_64_defconfig + config/kernel.config)"
    make -C "$KSRC" ARCH=x86_64 x86_64_defconfig >/dev/null
    "$KSRC/scripts/kconfig/merge_config.sh" -m -O "$KSRC" \
        "$KSRC/.config" "$HERE/config/kernel.config" "${FW_CONFIG[@]}" >/dev/null
    make -C "$KSRC" ARCH=x86_64 olddefconfig >/dev/null
    require_firmware_config

    for opt in CONFIG_SQUASHFS CONFIG_OVERLAY_FS CONFIG_BLK_DEV_INITRD \
               CONFIG_EFI_STUB CONFIG_ISO9660_FS CONFIG_VIRTIO_NET \
               CONFIG_VETH CONFIG_BRIDGE CONFIG_NF_TABLES CONFIG_WIREGUARD \
               CONFIG_L2TP CONFIG_PPPOL2TP CONFIG_PPP_MULTILINK CONFIG_MPLS CONFIG_NF_FLOW_TABLE \
               CONFIG_PPTP CONFIG_PPP_MPPE CONFIG_PPP_ASYNC CONFIG_NET_IPGRE_DEMUX \
               CONFIG_NFT_FIB CONFIG_NFT_SOCKET CONFIG_NFT_LIMIT CONFIG_BRIDGE_VLAN_FILTERING \
               CONFIG_NF_CONNTRACK_SIP CONFIG_NF_NAT_SIP \
               CONFIG_NET_SCH_HFSC CONFIG_NET_CLS_U32 CONFIG_BPF_JIT \
               CONFIG_CFG80211 CONFIG_MAC80211 CONFIG_MAC80211_MESH \
               CONFIG_CGROUP_BPF CONFIG_NET_VRF CONFIG_INET_ESP CONFIG_NFT_FLOW_OFFLOAD \
               CONFIG_OPENVSWITCH CONFIG_NFT_NAT CONFIG_NFT_MASQ CONFIG_EXT4_FS \
               CONFIG_ZRAM CONFIG_ZRAM_BACKEND_ZSTD CONFIG_LRU_GEN; do
        grep -q "^${opt}=y" "$KSRC/.config" || die "$opt was not enabled in the kernel config"
    done
    grep -q "^CONFIG_MODULES=y" "$KSRC/.config" && die "modules should be disabled for the single-image kernel"

    log "building bzImage with -j$NPROC (this takes a few minutes)"
    make -C "$KSRC" ARCH=x86_64 -j"$NPROC" bzImage >"$WORK/kernel-build.log" 2>&1 \
        || { tail -40 "$WORK/kernel-build.log"; die "kernel build failed (log: $WORK/kernel-build.log)"; }
    echo "$kernel_hash" > "$KBUILD"
    log "kernel built: $(du -h "$KSRC/arch/x86/boot/bzImage" | cut -f1)"
fi
cp "$KSRC/arch/x86/boot/bzImage" "$OUT/vmlinuz"
cp "$KSRC/System.map" "$OUT/System.map"
cp "$KSRC/.config" "$OUT/kernel.config"
if [ "$SWITCH_FW_MODE" = 1 ]; then
    install -m 0644 "$FW_STAGE/kernel-firmware.txt" "$OUT/kernel-firmware.txt"
    cleanup_switch_firmware
    trap - EXIT
else
    printf '# No optional switch firmware embedded\n' > "$OUT/kernel-firmware.txt"
fi
if [ "$MODE" = "--kernel-only" ]; then exit 0; fi

# ---------------------------------------------------------------------------
# 2. Initramfs
# ---------------------------------------------------------------------------
log "building initramfs"
INITRD_STAGE="$WORK/initramfs-root"
rm -rf "$INITRD_STAGE"
mkdir -p "$INITRD_STAGE"/{bin,sbin,etc,proc,sys,dev,tmp,mnt,rootfs,newroot,run}

cp "$BUSYBOX" "$INITRD_STAGE/bin/busybox"
chmod 0755 "$INITRD_STAGE/bin/busybox"
for applet in $("$BUSYBOX" --list); do
    [ "$applet" = "busybox" ] && continue
    ln -sf /bin/busybox "$INITRD_STAGE/bin/$applet"
done
for applet in mount umount switch_root losetup modprobe insmod sleep; do
    ln -sf /bin/busybox "$INITRD_STAGE/sbin/$applet"
done
install -m 0755 "$HERE/initramfs/init" "$INITRD_STAGE/init"

# Single-threaded XZ with CRC32: multi-threaded (-T0) streams use block sizes
# the kernel's in-kernel XZ decoder rejects ("settings not supported").
( cd "$INITRD_STAGE" && find . -print0 | cpio --null -o -H newc --quiet \
    | xz -9 --check=crc32 --threads=1 > "$OUT/initramfs.cpio.xz" )
log "initramfs built: $(du -h "$OUT/initramfs.cpio.xz" | cut -f1)"

# ---------------------------------------------------------------------------
# 3. Root filesystem
# ---------------------------------------------------------------------------
ROOT_STAGE="$WORK/rootfs-stage"
ROOT_CACHE="$CACHE/rootfs"

build_rootfs_minimal() {
    rm -rf "$ROOT_STAGE"
    mkdir -p "$ROOT_STAGE"
    mkdir -p "$ROOT_STAGE"/{bin,sbin}
    copy_overlay "$HERE/rootfs" "$ROOT_STAGE"
    install -m 0755 "$HERE/rootfs/sbin/init" "$ROOT_STAGE/sbin/init"
    cp "$BUSYBOX" "$ROOT_STAGE/bin/busybox"
    chmod 0755 "$ROOT_STAGE/bin/busybox"
    for applet in $("$BUSYBOX" --list); do
        [ "$applet" = "busybox" ] && continue
        if [ ! -e "$ROOT_STAGE/bin/$applet" ] && [ ! -L "$ROOT_STAGE/bin/$applet" ]; then
            ln -sf busybox "$ROOT_STAGE/bin/$applet"
        fi
        if [ ! -e "$ROOT_STAGE/sbin/$applet" ] && [ ! -L "$ROOT_STAGE/sbin/$applet" ]; then
            ln -sf ../bin/busybox "$ROOT_STAGE/sbin/$applet"
        fi
    done
    mkdir -p "$ROOT_STAGE"/{proc,sys,dev,tmp,run,root,var/log,var/tmp}
    # Minimal-mode account/network files (the full rootfs gets these from Ubuntu).
    cat > "$ROOT_STAGE/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
nobody:x:65534:65534:nobody:/:/bin/false
EOF
    printf 'root:x:0:\ntty:x:5:\nnogroup:x:65534:\n' > "$ROOT_STAGE/etc/group"
    printf 'root:!:19000:0:99999:7:::\n' > "$ROOT_STAGE/etc/shadow"
    printf '127.0.0.1   localhost openros\n::1         localhost ip6-localhost ip6-loopback\n' > "$ROOT_STAGE/etc/hosts"
    printf 'nameserver 1.1.1.1\nnameserver 9.9.9.9\n' > "$ROOT_STAGE/etc/resolv.conf"
    cat > "$ROOT_STAGE/etc/inittab" <<'EOF'
::sysinit:/etc/openros/rc.boot
console::respawn:/bin/openros-console
::ctrlaltdel:/sbin/reboot
::shutdown:/bin/umount -a -r
EOF
    printf "export PATH=/sbin:/bin:/usr/sbin:/usr/bin\nexport PS1='openros:\\w# '\nexport HOME=/root\n" > "$ROOT_STAGE/etc/profile"
    printf '#!/bin/busybox sh\nexec /bin/busybox sh -l\n' > "$ROOT_STAGE/sbin/sh"
    chmod 0755 "$ROOT_STAGE/sbin/sh"
    chmod 0600 "$ROOT_STAGE/etc/shadow"
}

# Install files individually. On WSL, cp -a would copy the Windows mount's
# mode 0777 onto /etc and /usr, and replace Ubuntu's merged-/usr symlinks.
copy_overlay() {
    local src="$1" dst="$2" entry rel mode
    while IFS= read -r -d '' entry; do
        rel="${entry#"$src"/}"
        case "$rel" in
            usr/share/openros/skins/*|*/__pycache__/*|*.pyc|etc/openros/setup.d/10-default-password) continue ;;
            sbin/init) continue ;; # installed after removing the systemd symlink
            etc/openros/rc.boot|etc/openros/supervise|etc/openros/services.d/*|etc/openros/setup.d/*|etc/openros/udhcpc.script|bin/*|sbin/bridge-stp|usr/local/bin/openros|usr/local/bin/openros-*) mode=0755 ;;
            *) mode=0644 ;;
        esac
        install -D -m "$mode" "$entry" "$dst/$rel"
    done < <(find "$src" -type f -print0)
}

build_rootfs_full() {
    local base="$ROOT_CACHE/base"
    local pkgs=()
    local frr_mode="${OPENROS_FRR:-auto}" frr_lock="$HERE/config/frr.lock"
    case "$frr_mode:$UBUNTU_RELEASE" in
        auto:noble|auto:jammy|auto:resolute|pinned:noble|pinned:jammy|pinned:resolute) frr_mode=pinned ;;
        distro:*|auto:*) frr_mode=distro ;;
        *) die "OPENROS_FRR must be auto, distro or pinned (pinned supports jammy, noble and resolute)" ;;
    esac
    while IFS= read -r line; do
        line="${line%%#*}"
        line="$(echo "$line" | xargs)"
        if [ "$frr_mode" = pinned ] && { [ "$line" = frr ] || [ "$line" = frr-rpki-rtrlib ]; }; then
            continue
        fi
        [ -n "$line" ] && pkgs+=("$line")
    done < <(cat "$HERE/config/packages.list" | sort -u)

    if [ "$MODE" = "--rebuild-rootfs" ] || [ ! -f "$base/.openros-debootstrap" ]; then
        log "debootstrap ${UBUNTU_RELEASE} minbase into $base (this takes ~1 minute)"
        rm -rf "$base"
        mkdir -p "$base"
        debootstrap --variant=minbase --components=main,universe,multiverse \
            --include=ca-certificates,busybox-static,locales \
            "$UBUNTU_RELEASE" "$base" http://archive.ubuntu.com/ubuntu/ >"$WORK/debootstrap.log" 2>&1 \
            || { tail -20 "$WORK/debootstrap.log"; die "debootstrap failed"; }
        touch "$base/.openros-debootstrap"
    fi

    local stamp="$ROOT_CACHE/packages.stamp"
    local want
    want="$({ printf 'frr=%s:%s\n' "$UBUNTU_RELEASE" "$frr_mode"; cat "$HERE/config/packages.list" "$frr_lock" "$HERE/tools/install-accel-ppp.sh" "$HERE/tools/install-lpac.sh"; } | sha256sum | cut -d' ' -f1)"
    if [ -f "$base/.openros-frr" ] && [ "$(cat "$base/.openros-frr")" != "$UBUNTU_RELEASE:$frr_mode" ]; then
        die "FRR channel or release changed. Use --rebuild-rootfs to avoid a mixed package cache"
    fi
    if [ "$MODE" = "--rebuild-rootfs" ] || [ ! -f "$stamp" ] || [ "$(cat "$stamp")" != "$want" ]; then
        if [ "$frr_mode" = pinned ]; then
            local dist sha archive dest count=0
            [ "$(chroot "$base" dpkg --print-architecture)" = amd64 ] || die "FRR pins require amd64"
            grep -Fxq "VERSION_CODENAME=$UBUNTU_RELEASE" "$base/etc/os-release" || die "Rebuild the rootfs for this Ubuntu release"
            log "staging pinned FRR 10.6.2, RPKI module and libyang3 for $UBUNTU_RELEASE"
            while read -r dist sha archive; do
                [ "$dist" = "$UBUNTU_RELEASE" ] || continue
                [[ "$sha" =~ ^[[:xdigit:]]{64}$ && "$archive" =~ ^pool/frr-10\.6/[a-z0-9/._~-]+_amd64\.deb$ ]] \
                    || die "invalid FRR archive pin"
                dest="$base/tmp/${archive##*/}"
                curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 \
                    "https://deb.frrouting.org/frr/$archive" -o "$dest.part"
                printf '%s  %s\n' "$sha" "$dest.part" | sha256sum --check --status - || die "FRR digest mismatch: $archive"
                mv -f "$dest.part" "$dest"
                pkgs+=("/tmp/${archive##*/}")
                count=$((count + 1))
            done < "$frr_lock"
            [ "$count" = 3 ] || die "incomplete FRR package set"
        fi
        log "installing ${#pkgs[@]} packages into the rootfs (apt, first run downloads ~300 MB)"
        # chroot needs working resolv.conf and mount points
        cp /etc/resolv.conf "$base/etc/resolv.conf"
        mountpoint -q "$base/proc" || mount -t proc proc "$base/proc"
        mountpoint -q "$base/sys"  || mount -t sysfs sysfs "$base/sys"
        mountpoint -q "$base/dev"  || mount --bind /dev "$base/dev"
        mountpoint -q "$base/dev/pts" || mount --bind /dev/pts "$base/dev/pts"
        cat > "$base/tmp/openros-install.sh" <<EOF
#!/bin/sh
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
if ! apt-get install -y -qq --no-install-recommends ${pkgs[*]} > /tmp/apt-install.log 2>&1; then
    tail -n 30 /tmp/apt-install.log
    exit 1
fi
tail -n 5 /tmp/apt-install.log
apt-get clean
rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb
EOF
        chmod +x "$base/tmp/openros-install.sh"
        if ! chroot "$base" /tmp/openros-install.sh; then
            umount "$base/dev/pts" "$base/dev" "$base/sys" "$base/proc" 2>/dev/null || true
            rm -f "$stamp"
            die "package install failed"
        fi
        rm -f "$base/tmp/openros-install.sh"
        if ! bash "$HERE/tools/install-accel-ppp.sh" "$base"; then
            umount "$base/dev/pts" "$base/dev" "$base/sys" "$base/proc" 2>/dev/null || true
            rm -f "$stamp"
            die "PPP service installation failed"
        fi
        if ! bash "$HERE/tools/install-lpac.sh" "$base"; then
            umount "$base/dev/pts" "$base/dev" "$base/sys" "$base/proc" 2>/dev/null || true
            rm -f "$stamp"
            die "eSIM provider installation failed"
        fi
        if [ "$frr_mode" = pinned ]; then
            for dest in "${pkgs[@]}"; do
                case "$dest" in /tmp/*_amd64.deb) rm -f -- "$base$dest" ;; esac
            done
        fi
        echo "$UBUNTU_RELEASE:$frr_mode" > "$base/.openros-frr"
        umount "$base/dev/pts" "$base/dev" "$base/sys" "$base/proc" 2>/dev/null || true
        echo "$want" > "$stamp"
    fi

    log "assembling rootfs from debootstrap base + overlay"
    rm -rf "$ROOT_STAGE"
    cp -a "$base" "$ROOT_STAGE"
    rm -rf "$ROOT_STAGE"/proc/* "$ROOT_STAGE"/sys/* "$ROOT_STAGE"/dev/* "$ROOT_STAGE"/tmp/* 2>/dev/null || true
    # Overlay files take precedence over the Ubuntu base (merged-/usr aware).
    copy_overlay "$HERE/rootfs" "$ROOT_STAGE"

    # OpenROS runtime directories and permissions
    mkdir -p "$ROOT_STAGE"/{proc,sys,dev,tmp,run,root,var/log,var/tmp,etc/openros/services.d,etc/openros/setup.d}
    chmod 1777 "$ROOT_STAGE/tmp" "$ROOT_STAGE/var/tmp"
    chmod 0700 "$ROOT_STAGE/root"
    chmod 0755 "$ROOT_STAGE/usr/local/bin/openros" "$ROOT_STAGE/usr/local/bin/openros-api"
    # Ensure our PID 1 is the one used.
    rm -f "$ROOT_STAGE/sbin/init" "$ROOT_STAGE/usr/sbin/init"
    cp "$HERE/rootfs/sbin/init" "$ROOT_STAGE/sbin/init"
    chmod 0755 "$ROOT_STAGE/sbin/init"

    # Full mode: the console is the Python RouterOS-style CLI; the minimal
    # busybox-shell console stays in place only for ROOTFS_MINIMAL=1.
    install -m 0755 "$HERE/rootfs/usr/local/bin/openros-console" "$ROOT_STAGE/bin/openros-console"
    chmod 0755 "$ROOT_STAGE/bin/openros-console"
    # openros-api serves the dashboard and REST endpoints
    # (replacing Ubuntu's lighttpd/nginx default sites). Drop the busybox-httpd
    # service from the table.
    sed -i '/^httpd$/d' "$ROOT_STAGE/etc/openros/services"
    mkdir -p "$ROOT_STAGE/etc/profile.d"
    install -m 0644 "$HERE/rootfs/etc/openros/profile.d/openros.sh" "$ROOT_STAGE/etc/profile.d/openros.sh"
    # Never ship build-machine identities, host keys, resolver data or SSH credentials.
    rm -f "$ROOT_STAGE"/etc/ssh/ssh_host_* "$ROOT_STAGE"/etc/ssl/private/ssl-cert-snakeoil.key \
        "$ROOT_STAGE"/etc/ssl/certs/ssl-cert-snakeoil.pem "$ROOT_STAGE"/var/lib/dbus/machine-id \
        "$ROOT_STAGE"/etc/{machine-id,resolv.conf} "$ROOT_STAGE"/var/lib/systemd/random-seed
    : > "$ROOT_STAGE/etc/machine-id"
    printf 'nameserver 127.0.0.1\n' > "$ROOT_STAGE/etc/resolv.conf"
    echo openros > "$ROOT_STAGE/etc/hostname"
    printf '127.0.0.1 localhost openros\n::1 localhost ip6-localhost\n' > "$ROOT_STAGE/etc/hosts"
    sed -i 's/^root:[^:]*/root:!/' "$ROOT_STAGE/etc/shadow"
    chmod 0700 "$ROOT_STAGE/etc/openros" "$ROOT_STAGE/etc/wireguard"
    sed -i -E 's/^(bgpd|ospfd|ospf6d|ripd|ripngd|bfdd|ldpd)=no/\1=yes/' "$ROOT_STAGE/etc/frr/daemons"
    cat >> "$ROOT_STAGE/etc/frr/daemons" <<'EOF'

if grep -Eq '^[[:space:]]*(ip (pim|igmp)|router pim)([[:space:]]|$)' /etc/frr/frr.conf 2>/dev/null; then
    pimd=yes
fi
if grep -Eq '^[[:space:]]*(ipv6 (pim|mld)|router pim6)([[:space:]]|$)' /etc/frr/frr.conf 2>/dev/null; then
    pim6d=yes
fi
if grep -Eq '^[[:space:]]*(ip router isis|ipv6 router isis|router isis)([[:space:]]|$)' /etc/frr/frr.conf 2>/dev/null; then
    isisd=yes
fi
EOF
    sed -i -E '/^bgpd_options=.*-M rpki/! s/^(bgpd_options="[^"]*)"/\1 -M rpki"/' "$ROOT_STAGE/etc/frr/daemons"
    # FRR is opt-in. Only its local control sockets are configured by default.
    # SSH keys are generated on the router. Remote password access is off.
    mkdir -p "$ROOT_STAGE/etc/ssh/sshd_config.d"
    cat > "$ROOT_STAGE/etc/ssh/sshd_config.d/openros.conf" <<'EOF'
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
X11Forwarding no
UsePAM no
Subsystem openros-serial /usr/bin/python3 -I -B /usr/local/bin/openros-serial-subsystem
EOF
}

if [ "$ROOTFS_MINIMAL" = "1" ]; then
    log "building minimal busybox-only rootfs"
    build_rootfs_minimal
else
    log "building full OpenROS rootfs (Ubuntu userland and networking packages)"
    build_rootfs_full
fi

# Shared rootfs finishing: identity files, permissions, feature manifest
mkdir -p "$ROOT_STAGE/etc/openros/services.d" "$ROOT_STAGE/etc/openros/profile.d" "$ROOT_STAGE/www/openros"
# /sbin/init and the service scripts are #!/bin/busybox sh; make sure the static
# busybox is at /bin/busybox in every mode.
[ -x "$ROOT_STAGE/bin/busybox" ] || { cp "$BUSYBOX" "$ROOT_STAGE/bin/busybox"; chmod 0755 "$ROOT_STAGE/bin/busybox"; }
for f in "$ROOT_STAGE"/etc/openros/rc.boot "$ROOT_STAGE"/etc/openros/services.d/* \
         "$ROOT_STAGE"/sbin/init "$ROOT_STAGE"/sbin/sh "$ROOT_STAGE"/bin/openros-console \
         "$ROOT_STAGE"/usr/local/bin/openros "$ROOT_STAGE"/usr/local/bin/openros-*; do
    [ -e "$f" ] && chmod 0755 "$f"
done
printf '%s (%s) x86_64\n' "$OPENROS_VERSION" "$OPENROS_CODENAME" > "$ROOT_STAGE/etc/openros/version"
printf '%s %s (%s)\n' "$OPENROS_NAME" "$OPENROS_VERSION" "$OPENROS_CODENAME" > "$ROOT_STAGE/etc/openros-release"
install -m 0644 "$HERE/LICENSE" "$ROOT_STAGE/etc/openros/LICENSE"
install -m 0644 "$HERE/config/features.conf" "$ROOT_STAGE/etc/openros/features"
cp "$ROOT_STAGE/etc/openros/version" "$ROOT_STAGE/www/openros/version"
# The older names of the time zones, such as Asia/Calcutta. The zone data knows them, Debian ships their files apart.
ZONES="$ROOT_STAGE/usr/share/zoneinfo"
if [ -f "$ZONES/tzdata.zi" ]; then
    while read -r _ target name; do
        if [ -f "$ZONES/$target" ] && [ ! -e "$ZONES/$name" ]; then
            mkdir -p "$(dirname "$ZONES/$name")"
            ln -sr "$ZONES/$target" "$ZONES/$name"
        fi
    done < <(grep '^L ' "$ZONES/tzdata.zi")
fi
if [ "$ROOTFS_MINIMAL" != "1" ]; then
    # Capture what this image actually contains, including dependencies.
    # Never query host dpkg or use a network package feed on the running router.
    chroot "$ROOT_STAGE" /usr/bin/python3 -B - "$OPENROS_VERSION" "$KERNEL_VERSION" \
        < "$HERE/tools/package-index.py"
fi

if [ "$ROOTFS_MINIMAL" != "1" ]; then
    # Every console line starts Python. Compiled modules make that several times faster. The hash of the source is
    # checked, so a module that was changed on the router is still the one that runs.
    PYTHONHASHSEED=0 chroot "$ROOT_STAGE" /usr/bin/python3 -m compileall -q --invalidation-mode checked-hash \
        /usr/local/bin || die "a Python module does not compile"
fi

if find "$ROOT_STAGE" -xdev \( -type f -perm -0002 -o -type d -perm -0002 ! -perm -1000 \) -print -quit | grep -q .; then
    die "refusing to package world-writable files or unprotected directories"
fi
log "building SquashFS root filesystem"
mksquashfs "$ROOT_STAGE" "$OUT/system.sqfs" \
    -comp xz -b 262144 -noappend -no-xattrs -quiet
log "rootfs built: $(du -h "$OUT/system.sqfs" | cut -f1)"

# ---------------------------------------------------------------------------
# 4. Bootable ISO (BIOS + UEFI)
# ---------------------------------------------------------------------------
log "assembling ISO tree"
ISODIR="$WORK/iso"
rm -rf "$ISODIR"
mkdir -p "$ISODIR"/{isolinux,boot,EFI/BOOT}
cp /usr/lib/ISOLINUX/isolinux.bin "$ISODIR/isolinux/"
cp /usr/lib/syslinux/modules/bios/ldlinux.c32 "$ISODIR/isolinux/"
cp "$HERE/config/isolinux.cfg" "$ISODIR/isolinux/isolinux.cfg"

cp "$OUT/vmlinuz" "$ISODIR/boot/vmlinuz"
cp "$OUT/initramfs.cpio.xz" "$ISODIR/boot/initramfs.cpio.xz"
cp "$OUT/system.sqfs" "$ISODIR/system.sqfs"
cp "$HERE/LICENSE" "$ISODIR/LICENSE.txt"
cp "$OUT/kernel.config" "$ISODIR/boot/config-${KERNEL_VERSION}-openros"
cp "$OUT/kernel-firmware.txt" "$ISODIR/boot/kernel-firmware.txt"

log "building UEFI boot image (GRUB standalone inside a FAT ESP image)"
grub-mkstandalone -O x86_64-efi \
    -o "$ISODIR/EFI/BOOT/BOOTX64.EFI" \
    "boot/grub/grub.cfg=$HERE/config/grub.cfg" >/dev/null
# Firmware is most reliable booting a FAT EFI System Partition image via the
# El Torito UEFI entry (same layout Ubuntu/Fedora use).
EFI_STAGE="$WORK/efi-stage"
rm -rf "$EFI_STAGE"
mkdir -p "$EFI_STAGE/EFI/BOOT"
cp "$ISODIR/EFI/BOOT/BOOTX64.EFI" "$EFI_STAGE/EFI/BOOT/"
EFI_IMG="$ISODIR/EFI/BOOT/efi.img"
rm -f "$EFI_IMG"
# 40 MB gives >= 65525 clusters so FAT32 is spec-compliant; OVMF rejects
# under-sized FAT32 volumes. mmd/mcopy keep the tree clean for any firmware.
dd if=/dev/zero of="$EFI_IMG" bs=1M count=40 status=none
mkfs.fat -F 32 -n OPENROS "$EFI_IMG" >/dev/null
mmd -i "$EFI_IMG" ::/EFI ::/EFI/BOOT
mcopy -i "$EFI_IMG" "$EFI_STAGE/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
# keep the loose BOOTX64.EFI too: some firmware/UEFI shells scan /EFI/BOOT
cp "$EFI_STAGE/EFI/BOOT/BOOTX64.EFI" "$ISODIR/EFI/BOOT/BOOTX64.EFI"

log "creating hybrid ISO"
xorriso -as mkisofs \
    -r -J -V "OPENROS" \
    -isohybrid-mbr /usr/lib/ISOLINUX/isohdpfx.bin \
    -c isolinux/boot.cat \
    -b isolinux/isolinux.bin -no-emul-boot -boot-load-size 4 -boot-info-table \
    -eltorito-alt-boot -e EFI/BOOT/efi.img -no-emul-boot -isohybrid-gpt-basdat \
    -o "$OUT/$IMAGE_NAME" "$ISODIR" >/dev/null 2>&1

# ---------------------------------------------------------------------------
# 5. Publish artifacts
# ---------------------------------------------------------------------------
log "publishing artifacts to $HERE/build"
mkdir -p "$HERE/build"
cp "$OUT/vmlinuz" "$OUT/initramfs.cpio.xz" "$OUT/system.sqfs" "$OUT/$IMAGE_NAME" "$HERE/build/"
cp "$OUT/System.map" "$OUT/kernel.config" "$OUT/kernel-firmware.txt" "$HERE/build/"
(
    cd "$HERE/build"
    sha256sum vmlinuz initramfs.cpio.xz system.sqfs kernel-firmware.txt "$IMAGE_NAME" > SHA256SUMS
    if [ -f openros-data-blank.qcow2 ]; then
        sha256sum openros-data-blank.qcow2 >> SHA256SUMS
    fi
)

echo
log "OpenROS build complete"
ls -lh "$HERE/build"
echo
log "boot in QEMU:"
echo "  BIOS: qemu-system-x86_64 -m 1024 -cdrom $HERE/build/$IMAGE_NAME -nographic"
echo "  UEFI: qemu-system-x86_64 -m 1024 -bios /usr/share/ovmf/OVMF.fd -cdrom $HERE/build/$IMAGE_NAME -nographic"
