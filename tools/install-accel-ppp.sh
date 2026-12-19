#!/bin/bash
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
# Called inside the full rootfs stage. Never add a compiler to the boot image.
set -euo pipefail
base="$(realpath -e -- "$1")"
[ "$base" != / ] && [ -f "$base/etc/debian_version" ] || exit 1
work="$(mktemp -d -- "$base/tmp/openros-accel.XXXXXXXX")"
cleanup() {
    if mountpoint -q "$work/dev"; then umount "$work/dev" || return 1; fi
    if mountpoint -q "$work/proc"; then umount "$work/proc" || return 1; fi
    rm -rf --one-file-system -- "$work"
}
trap cleanup EXIT
mkdir -p "$work"/{tmp,dev,proc,run,sys,root,var/lib/apt/lists/partial}
chmod 1777 "$work/tmp"
# Only the base system and apt metadata are copied, excluding mounted trees.
for part in bin usr etc sbin var lib lib64 opt; do
    if [ -e "$base/$part" ]; then cp -a --reflink=auto "$base/$part" "$work/"; fi
done
mount -t proc proc "$work/proc"
mount --bind /dev "$work/dev"
chroot "$work" /bin/bash -es <<'BUILD_ACCEL'
set -o pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
apt-get update -qq
apt-get install --no-install-recommends -y -qq build-essential cmake git ca-certificates \
    libssl-dev libpcre2-dev linux-libc-dev python3
cd /tmp
# accel-ppp 1.14.0, pinned to the release commit.
rev=048d31cb446879e0d1a1471b4ab99135a92bf289
git init -q source
git -C source fetch --no-tags --depth=1 https://github.com/accel-ppp/accel-ppp.git "$rev"
git -C source checkout -q --detach "$rev"
# This private copy only accepts TLS SSTP. Require peer verification when
# a CA is configured, and never switch to cleartext on TLS setup failure.
python3 -I - <<'HARDEN_SSTP'
from pathlib import Path
p = Path("source/accel-pppd/ctrl/sstp/sstp.c")
s = p.read_text()
def once(old, new):
    global s
    if s.count(old) != 1:
        raise SystemExit("Unexpected pinned SSTP source")
    s = s.replace(old, new)
marker = 'opt = conf_get_opt("sstp", "ssl-ca-file");'
once(marker, marker + """
        if (opt)
            SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);""")
marker = 'opt = conf_get_opt("sstp", "ssl-ciphers");'
once(marker, """opt = conf_get_opt("sstp", "ssl-ciphersuites");
        if (!opt || SSL_CTX_set_ciphersuites(ssl_ctx, opt) != 1)
            goto error;
        """ + marker)
once('conn->stream = stream_init(conn->hnd.fd);', 'goto error; /* TLS required */')
once('old_ctx = serv->ssl_ctx;', """if (!ssl_ctx)
        goto error;
    old_ctx = serv->ssl_ctx;""")
# The generated configuration always requires TLS. Abort on initialization
# failure instead of exposing a listener with no valid context.
once("error:\n\tif (ssl_ctx)", "error:\n\tif (!serv->ssl_ctx) exit(EXIT_FAILURE);\n\tif (ssl_ctx)")
p.write_text(s)
HARDEN_SSTP
prefix=/usr/local/libexec/openros-accel
cmake -S source -B out -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_BUILD_TYPE=Release \
    -DLIB_SUFFIX= -DRADIUS=FALSE -DSHAPER=FALSE -DIGNORE_GIT=TRUE
cmake --build out --parallel 2
DESTDIR=/tmp/staged cmake --install out
install -Dm755 "/tmp/staged$prefix/sbin/accel-pppd" "/tmp/result/sbin/accel-pppd"
for module in triton auth_mschap_v2 pptp sstp chap-secrets connlimit; do
    install -Dm755 "/tmp/staged$prefix/lib/accel-ppp/lib$module.so" "/tmp/result/lib/accel-ppp/lib$module.so"
done
install -Dm644 source/COPYING /tmp/result/COPYING
printf '%s\n' "$rev" > /tmp/result/revision
BUILD_ACCEL
mkdir -p "$base/usr/local/libexec/openros-accel"
cp -a "$work/tmp/result/." "$base/usr/local/libexec/openros-accel/"
